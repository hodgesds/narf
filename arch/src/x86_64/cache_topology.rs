// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! x86_64 cache topology — CPUID(4) / CPUID(0x8000_001D).
//!
//! Spec: `arch/specification/irq-cache-numa.md` §4.

#![cfg(target_arch = "x86_64")]
#![allow(dead_code)]

extern crate alloc;

use self::alloc::vec::Vec;
use crate::x86_64::cpuid::cpuid;
use crate::x86_64::ident::{self, Vendor};
use narf_lib::percpu::{current_cpu, MAX_CPUS};
use narf_lib::sync::{without_interrupts, OnceLock};

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CacheKind {
    Data,
    Instruction,
    Unified,
}

#[derive(Copy, Clone, Debug)]
pub struct CacheLevel {
    pub level: u8,
    pub kind: CacheKind,
    pub line_bytes: u16,
    pub partitions: u16,
    pub ways: u16,
    pub sets: u32,
    pub size_bytes: u32,
    pub fully_assoc: bool,
    pub apic_ids_sharing: u16,
}

fn decode(eax: u32, ebx: u32, ecx: u32) -> Option<CacheLevel> {
    let kind = match eax & 0x1F {
        0 => return None,
        1 => CacheKind::Data,
        2 => CacheKind::Instruction,
        3 => CacheKind::Unified,
        _ => return None,
    };
    let level = ((eax >> 5) & 0x7) as u8;
    let fully_assoc = eax & (1 << 9) != 0;
    let sharing = (((eax >> 14) & 0xFFF) + 1) as u16;
    let line = ((ebx & 0xFFF) + 1) as u16;
    let parts = (((ebx >> 12) & 0x3FF) + 1) as u16;
    let ways = (((ebx >> 22) & 0x3FF) + 1) as u16;
    let sets = ecx.checked_add(1)?;
    let size = u32::from(line)
        .checked_mul(u32::from(parts))?
        .checked_mul(u32::from(ways))?
        .checked_mul(sets)?;
    Some(CacheLevel {
        level,
        kind,
        line_bytes: line,
        partitions: parts,
        ways,
        sets,
        size_bytes: size,
        fully_assoc,
        apic_ids_sharing: sharing,
    })
}

/// True if this CPU actually implements the cache-topology CPUID leaf
/// that [`levels`] reads — Intel leaf `4`, AMD/Hygon leaf
/// `0x8000_001D` (the latter gated on CPUID.8000_0001:ECX[22],
/// TopologyExtensions). QEMU's `qemu64` TCG model (what GitHub Actions'
/// runner exposes) implements neither, so cache enumeration there
/// legitimately yields zero levels. Callers use this to tell "the CPU
/// has no cache-topology leaf" (skip) apart from "the leaf exists but
/// enumerated nothing" (a real fault).
pub fn leaf_supported() -> bool {
    match ident::read().vendor {
        Vendor::Amd | Vendor::Hygon => {
            // SAFETY: extended leaf 0x8000_0000 is always defined; it
            // reports the highest supported extended leaf in EAX.
            let (max_ext, _, _, _) = unsafe { cpuid(0x8000_0000, 0) };
            if max_ext < 0x8000_001D {
                return false;
            }
            // SAFETY: 0x8000_0001 is defined (max_ext ≥ 0x8000_001D).
            let (_, _, ecx, _) = unsafe { cpuid(0x8000_0001, 0) };
            ecx & (1 << 22) != 0 // TopologyExtensions
        }
        _ => {
            // SAFETY: leaf 0 is always defined; EAX = highest basic leaf.
            let (max_basic, _, _, _) = unsafe { cpuid(0, 0) };
            max_basic >= 4
        }
    }
}

/// Iterate cache levels until the sentinel sub-leaf (cache type = 0).
pub fn levels<F: FnMut(CacheLevel)>(mut f: F) {
    let leaf = match ident::read().vendor {
        Vendor::Amd | Vendor::Hygon => 0x8000_001Du32,
        _ => 4u32,
    };
    let mut sub = 0u32;
    loop {
        // SAFETY: leaf 0 / 0x8000_0000 always defined; valid
        // sub-leaves stop at the first cache-type-0 sentinel.
        // SAFETY: Valid memory or trusted environment
        let (eax, ebx, ecx, _) = unsafe { cpuid(leaf, sub) };
        match decode(eax, ebx, ecx) {
            Some(c) => f(c),
            None => break,
        }
        sub += 1;
        if sub > 16 {
            break;
        } // architectural soft cap
    }
}

/// A deterministic cache leaf sampled on its owning logical CPU.
#[derive(Clone, Copy, Debug)]
pub struct CpuCache {
    pub geometry: CacheLevel,
    /// Linux cache ID within a level and type. IDs need not be contiguous.
    pub id: u32,
    sharing_width: u16,
    sharing_group: u32,
}

impl CpuCache {
    /// Linux x86 cacheinfo (arch/x86/kernel/cpu/cacheinfo.c)
    /// separates the user-visible cache ID from AMD's actual sharing group.
    fn new(
        geometry: CacheLevel,
        apic: u32,
        vendor: Vendor,
        ccx_l3: bool,
        legacy_node: Option<u32>,
    ) -> Self {
        let sharing = geometry.apic_ids_sharing;
        let id_width = sharing.next_power_of_two();
        let sharing_width = if geometry.level == 3 && ccx_l3 {
            8
        } else if geometry.level != 3 && matches!(vendor, Vendor::Amd | Vendor::Hygon) {
            sharing
        } else {
            id_width
        };
        Self {
            geometry,
            id: apic / u32::from(id_width),
            sharing_width,
            sharing_group: if geometry.level == 3 {
                legacy_node.unwrap_or(apic / u32::from(sharing_width))
            } else {
                apic / u32::from(sharing_width)
            },
        }
    }

    pub fn shares_with(&self, other: &Self) -> bool {
        self.geometry.level == other.geometry.level
            && self.geometry.kind == other.geometry.kind
            && self.sharing_width == other.sharing_width
            && self.sharing_group == other.sharing_group
    }

    /// Linux calc_cache_topo_id() gives an Intel L2 cluster its APIC base.
    /// Cache index IDs use the same high bits shifted down to bit zero.
    fn cluster_id(&self, vendor: Vendor) -> Option<u32> {
        (self.geometry.level == 2
            && matches!(vendor, Vendor::Intel | Vendor::Centaur | Vendor::Zhaoxin))
        .then(|| self.id * u32::from(self.geometry.apic_ids_sharing.next_power_of_two()))
    }
}

/// The last-level cache of one CPU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LastLevelCache {
    /// Opaque identity: equal exactly for the CPUs that share the cache.
    pub id: u64,
    /// Its size. CPUs of one machine can differ: AMD puts extra L3 on one of
    /// two dies, and an Intel low-power core has no L3 at all.
    pub bytes: u64,
}

#[derive(Default)]
struct CpuCaches {
    leaves: Vec<CpuCache>,
    llc: Option<LastLevelCache>,
    cluster: Option<u32>,
    amd_die_node: Option<u32>,
    core: Option<u32>,
}

static CPU_CACHES: [OnceLock<CpuCaches>; MAX_CPUS] = [const { OnceLock::new() }; MAX_CPUS];

fn apic_id(amd_apic: Option<u32>) -> u32 {
    // Prefer an extended APIC ID. Legacy leaf 1 is only an eight-bit fallback.
    if let Some(leaf) = super::smt_topology::extended_topo_leaf() {
        // SAFETY: the topology selector validated the leaf and subleaf zero.
        return unsafe { cpuid(leaf, 0) }.3;
    }
    amd_apic.unwrap_or_else(|| {
        // SAFETY: leaf 1 exists on supported Intel/AMD CPUs.
        unsafe { cpuid(1, 0) }.1 >> 24
    })
}

fn amd_die_node(ecx: u32) -> Option<u32> {
    ((ecx >> 8) & 7 != 0).then_some(ecx & 0xff)
}

impl CpuCaches {
    fn discover() -> Self {
        let ident = ident::read();
        let mut result = Self {
            core: super::smt_topology::core_id(&ident),
            ..Self::default()
        };
        if !leaf_supported() {
            return result;
        }
        let mut amd_apic = None;
        let mut legacy_node = None;
        if matches!(ident.vendor, Vendor::Amd | Vendor::Hygon) {
            // SAFETY: the maximum extended leaf query is unconditional.
            let (max, _, _, _) = unsafe { cpuid(0x8000_0000, 0) };
            if max >= 0x8000_001e {
                // SAFETY: leaf_supported checked TopologyExtensions for AMD/Hygon.
                let (id, _, ecx, _) = unsafe { cpuid(0x8000_001e, 0) };
                amd_apic = Some(id);
                result.amd_die_node = amd_die_node(ecx);
                if ident.vendor == Vendor::Amd && ident.family < 0x17 {
                    legacy_node = Some(ecx & 0xff);
                }
            }
        }
        let apic = apic_id(amd_apic);
        let ccx = ident.vendor == Vendor::Hygon
            || (ident.vendor == Vendor::Amd && ident.family == 0x17 && ident.model <= 0x1f);
        levels(|level| {
            let cache = CpuCache::new(level, apic, ident.vendor, ccx, legacy_node);
            if let Some(id) = cache.cluster_id(ident.vendor) {
                result.cluster = Some(id);
            }
            result.leaves.push(cache);
        });
        // With no leaf at all, Linux takes the package; that is unknown here.
        result.llc = last_level(&result.leaves, apic, legacy_node);
        result
    }
}

/// The last data or unified cache among a CPU's `leaves`: Linux
/// `init_intel_cacheinfo` (the L3, else the L2), `cacheinfo_amd_init_llc_id`
/// (before Zen the node `legacy_node`, on early Zen the core complex, else the
/// sharers that the leaf reports) and `cacheinfo_hygon_init_llc_id`. Every CPU
/// reads its own leaves, so CPUs of one machine may end at different levels
/// and sizes.
fn last_level(leaves: &[CpuCache], apic: u32, legacy_node: Option<u32>) -> Option<LastLevelCache> {
    let last = leaves
        .iter()
        .filter(|c| c.geometry.kind != CacheKind::Instruction)
        .max_by_key(|c| c.geometry.level)?;
    let level = u64::from(last.geometry.level) << 56;
    let id = match legacy_node {
        // No shift is this large, so a node is never taken for APIC ID bits.
        Some(node) if last.geometry.level == 3 => level | (0xff << 48) | u64::from(node),
        _ => {
            let shift = last.sharing_width.next_power_of_two().trailing_zeros();
            level | (u64::from(shift) << 48) | u64::from(apic >> shift)
        }
    };
    Some(LastLevelCache {
        id,
        bytes: u64::from(last.geometry.size_bytes),
    })
}

/// This CPU's last data/unified cache. BSP/AP startup calls here on each CPU,
/// publishing the geometry and identities together.
pub fn current_llc() -> Option<LastLevelCache> {
    without_interrupts(|| {
        CPU_CACHES
            .get(current_cpu())?
            .get_or_init(CpuCaches::discover)
            .llc
    })
}

/// Opaque identity of this CPU's last data/unified cache ([`current_llc`]).
pub fn current_llc_id() -> Option<u64> {
    current_llc().map(|llc| llc.id)
}

/// Opaque identity of the physical core the executing CPU is a thread of.
/// Two CPUs are SMT siblings exactly when their identities are equal. `None`
/// when the CPU does not describe its SMT level; a caller then treats it as
/// the only thread of its core. Published with [`current_llc_id`]'s snapshot,
/// on the owning CPU.
pub fn current_core_id() -> Option<u32> {
    without_interrupts(|| {
        CPU_CACHES
            .get(current_cpu())?
            .get_or_init(CpuCaches::discover)
            .core
    })
}

/// [`current_core_id`] of `cpu` from its boot-time snapshot, without
/// executing remote CPUID. `None` until that CPU has published it.
pub fn cpu_core_id(cpu: usize) -> Option<u32> {
    CPU_CACHES.get(cpu)?.get()?.core
}

/// Read a single CPU's boot-time cache snapshot without executing remote CPUID.
pub fn cpu_caches(cpu: usize) -> &'static [CpuCache] {
    CPU_CACHES
        .get(cpu)
        .and_then(OnceLock::get)
        .map_or(&[], |caches| caches.leaves.as_slice())
}

/// Linux x86 topology cluster ID when L2 discovery supplied one.
pub fn cpu_cluster_id(cpu: usize) -> Option<u32> {
    CPU_CACHES.get(cpu)?.get()?.cluster
}

/// AMD/Hygon node ID for CPUs reporting multiple nodes per package.
pub fn cpu_amd_die_node(cpu: usize) -> Option<u32> {
    CPU_CACHES.get(cpu)?.get()?.amd_die_node
}

fn smoke_cpu_cache_domains() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    // A 32 MiB, 16-way cache with 64-byte lines, up to twelve APIC IDs.
    let Some(l3) = decode(3 | (3 << 5) | (11 << 14), 63 | (15 << 22), 32767) else {
        return TestResult::Fail("missing deterministic cache");
    };
    if l3.size_bytes != 32 * 1024 * 1024 || l3.sets != 32768 || l3.apic_ids_sharing != 12 {
        return TestResult::Fail("cache geometry overflow or field decode");
    }
    let cpu = |apic, ccx| CpuCache::new(l3, apic, Vendor::Amd, ccx, None);
    if cpu(32, false).id != 2
        || !cpu(32, false).shares_with(&cpu(43, false))
        || cpu(32, false).shares_with(&cpu(52, false))
    {
        return TestResult::Fail("cache ID or sharing across sparse APIC IDs");
    }
    if cpu(32, true).id != cpu(40, true).id || cpu(32, true).shares_with(&cpu(40, true)) {
        return TestResult::Fail("early Zen CCX sharing conflated with cache ID");
    }
    let data = CacheLevel {
        level: 1,
        kind: CacheKind::Data,
        apic_ids_sharing: 3,
        ..l3
    };
    let instruction = CacheLevel {
        kind: CacheKind::Instruction,
        ..data
    };
    let cache = |leaf, apic| CpuCache::new(leaf, apic, Vendor::Amd, false, None);
    let l2 = CacheLevel { level: 2, ..data };
    let intel = CpuCache::new(l2, 37, Vendor::Intel, false, None);
    if intel.id != 9
        || intel.cluster_id(Vendor::Intel) != Some(36)
        || intel.cluster_id(Vendor::Amd).is_some()
        || amd_die_node(0x07).is_some()
        || amd_die_node(0x107) != Some(7)
    {
        return TestResult::Fail("invalid L2 cluster or AMD multi-node die identity");
    }
    if cache(data, 0).shares_with(&cache(data, 3))
        || !cache(data, 3).shares_with(&cache(data, 5))
        || cache(data, 3).shares_with(&cache(instruction, 3))
        || cache(data, 3).shares_with(&cpu(3, false))
    {
        return TestResult::Fail("distinct cache types, levels or AMD sharing intervals conflated");
    }
    if decode(1, u32::MAX, u32::MAX).is_some() || decode(1, u32::MAX, 1).is_some() {
        return TestResult::Fail("malformed cache geometry accepted");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("arch/cache_topology", smoke_cpu_cache_domains);

/// Leaves of `level` and `sharing` APIC IDs with 64-byte lines and 16 ways.
fn model_leaf(level: u32, mib_x16: u32, sharing: u32) -> Option<CacheLevel> {
    let sets = mib_x16 * (1024 * 1024 / 16) / (64 * 16);
    decode(
        3 | (level << 5) | ((sharing - 1) << 14),
        63 | (15 << 22),
        sets - 1,
    )
}

/// The last-level cache is that of the CPU whose leaves are read, in identity
/// and size, on machines whose CPUs differ.
fn smoke_last_level_cache_differs_between_cpus() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    const MIB: u64 = 1024 * 1024;
    // Sizes in sixteenths of a MiB.
    let (Some(small), Some(big), Some(shared), Some(cluster)) = (
        model_leaf(3, 32 * 16, 16),
        model_leaf(3, 96 * 16, 16),
        model_leaf(3, 24 * 16, 64),
        model_leaf(2, 2 * 16, 8),
    ) else {
        return TestResult::Fail("a model leaf did not decode");
    };
    let llc = |leaves: &[CacheLevel], apic: u32, vendor: Vendor| {
        let leaves: Vec<CpuCache> = leaves
            .iter()
            .map(|&leaf| CpuCache::new(leaf, apic, vendor, false, None))
            .collect();
        last_level(&leaves, apic, None)
    };
    // Two dies of eight cores, the first with stacked L3.
    let die0 = llc(&[big], 3, Vendor::Amd);
    let die1 = llc(&[small], 19, Vendor::Amd);
    let (Some(first), Some(second)) = (die0, die1) else {
        return TestResult::Fail("no last-level cache");
    };
    if (first.bytes, second.bytes) != (96 * MIB, 32 * MIB)
        || first.id == second.id
        || llc(&[big], 15, Vendor::Amd) != die0
    {
        return TestResult::Fail("the two dies were not told apart by identity and size");
    }
    // A performance core and an efficiency core share the L3; the low-power
    // cores end at their own L2.
    let performance = llc(&[cluster, shared], 0, Vendor::Intel);
    let efficiency = llc(&[cluster, shared], 40, Vendor::Intel);
    let low_power = llc(&[cluster], 64, Vendor::Intel);
    if performance != efficiency
        || performance.map(|llc| llc.bytes) != Some(24 * MIB)
        || low_power.map(|llc| llc.bytes) != Some(2 * MIB)
        || low_power.map(|llc| llc.id) == performance.map(|llc| llc.id)
        || low_power != llc(&[cluster], 71, Vendor::Intel)
    {
        return TestResult::Fail("a core without L3 did not end at its L2");
    }
    // Before Zen the L3 belongs to the node, whatever the APIC IDs.
    let legacy = |apic: u32, node: u32| {
        let leaf = CpuCache::new(small, apic, Vendor::Amd, false, Some(node));
        last_level(&[leaf], apic, Some(node)).map(|llc| llc.id)
    };
    if legacy(1, 0) != legacy(17, 0) || legacy(1, 0) == legacy(2, 1) {
        return TestResult::Fail("a pre-Zen L3 is not its node's");
    }
    if last_level(&[], 0, None).is_some() {
        return TestResult::Fail("a CPU without cache leaves has a last-level cache");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "arch/cache_topology",
    smoke_last_level_cache_differs_between_cpus
);

/// What the running CPU published is its own deterministic cache leaves.
fn smoke_current_llc_matches_own_leaves() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let (same, any) = without_interrupts(|| {
        let mut largest: Option<CacheLevel> = None;
        if leaf_supported() {
            levels(|level| {
                if level.kind != CacheKind::Instruction
                    && largest.is_none_or(|best| level.level >= best.level)
                {
                    largest = Some(level);
                }
            });
        }
        let bytes = largest.map(|level| u64::from(level.size_bytes));
        (current_llc().map(|llc| llc.bytes) == bytes, bytes.is_some())
    });
    if !same {
        return TestResult::Fail("the published cache size is not this CPU's");
    }
    if !any {
        return TestResult::Skip("the CPU reports no deterministic cache leaves");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("arch/cache_topology", smoke_current_llc_matches_own_leaves);
