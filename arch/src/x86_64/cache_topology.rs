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

#[derive(Default)]
struct CpuCaches {
    leaves: Vec<CpuCache>,
    llc: Option<u64>,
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
        // Preserve the scheduler's opaque identity and supported vendor/family set.
        if ident.vendor == Vendor::Intel || (ident.vendor == Vendor::Amd && ident.family >= 0x17) {
            if let Some(last) = result
                .leaves
                .iter()
                .filter(|c| c.geometry.kind != CacheKind::Instruction)
                .max_by_key(|c| c.geometry.level)
            {
                let shift = last.sharing_width.next_power_of_two().trailing_zeros();
                result.llc = Some(
                    (u64::from(last.geometry.level) << 56)
                        | (u64::from(shift) << 48)
                        | u64::from(apic >> shift),
                );
            }
        }
        result
    }
}

/// Opaque identity of this CPU's last data/unified cache. BSP/AP startup
/// calls here on each CPU, publishing the geometry and identities together.
pub fn current_llc_id() -> Option<u64> {
    without_interrupts(|| {
        CPU_CACHES
            .get(current_cpu())?
            .get_or_init(CpuCaches::discover)
            .llc
    })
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
