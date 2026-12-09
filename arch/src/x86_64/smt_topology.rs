// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - arch/x86/kernel/cpu/topology_ext.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.1-rc5/arch/x86/kernel/cpu/topology_ext.c
//   Original authors: Thomas Gleixner
// - arch/x86/kernel/cpu/topology_amd.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.1-rc5/arch/x86/kernel/cpu/topology_amd.c
//   Original authors: Thomas Gleixner
// Related Linux source (v7.1-rc5): arch/x86/kernel/smpboot.c (match_smt),
// arch/x86/kernel/cpu/topology_common.c (parse_legacy).
// Modified for NARF, 2026-12-09. The decoding of the SMT level of the
// extended topology leaves, with the fix-up for a zero shift (topo_subleaf,
// parse_topology_leaf), and of leaf 0x8000_001E (parse_8000_001e) is adapted
// from those files; reducing it to one core identity per CPU is NARF's own.
// The choice of the extended topology leaf itself (0x1F, then 0x8000_0026,
// then 0x0B, each accepted only when subleaf 0 names a level with logical
// processors: cpu_parse_topology_ext, topo_subleaf) is adapted from the same
// files and lives here so the whole extended-topology decode is in this one
// GPL-2.0-only file. So does the legacy fallback for a CPU with no usable
// extended leaf (leaf 1's logical-processor count against leaf 4's core
// count: parse_legacy).

//! x86_64 physical-core identity: which CPUs are SMT siblings.
//!
//! A CPU's core identity is its APIC ID with the SMT bits shifted out. The
//! package, die and core fields all lie above the SMT bits, so two CPUs are
//! threads of one core exactly when their identities are equal (Linux
//! `match_smt`: same package, die and core). [`super::cache_topology`]
//! publishes the identity with each CPU's boot-time snapshot.

#![cfg(target_arch = "x86_64")]

use crate::x86_64::cpuid::cpuid;
use crate::x86_64::ident::{self, Vendor};

/// Width of the SMT domain in APIC-ID bits, from subleaf 0 of an extended
/// topology leaf (0x1F, 0x8000_0026 or 0x0B): the shift when the subleaf
/// describes the SMT level, with the fix-up for firmware that reports shift 0
/// there for more than one thread (Linux `topo_subleaf`,
/// `parse_topology_leaf`).
pub(super) fn smt_shift_ext(eax: u32, ebx: u32, ecx: u32) -> u32 {
    if (ecx >> 8) & 0xff != 1 {
        return 0;
    }
    let shift = eax & 0x1f;
    let threads = ebx & 0xffff;
    if shift == 0 && threads > 1 {
        return threads.next_power_of_two().trailing_zeros();
    }
    shift
}

/// The same width from AMD leaf 0x8000_001E EBX, whose bits 15:8 are the
/// threads per core, zero-based (Linux `parse_8000_001e`).
pub(super) fn smt_shift_amd(ebx: u32) -> u32 {
    (((ebx >> 8) & 0xff) + 1)
        .next_power_of_two()
        .trailing_zeros()
}

/// The extended topology leaf that describes this CPU (Linux
/// `cpu_parse_topology_ext`): 0x1F first, then 0x8000_0026, then 0x0B, each
/// accepted only when its subleaf 0 names a level with logical processors
/// (Linux `topo_subleaf`: a nonzero processor count and a nonzero level
/// type). `None` when no extended topology leaf is usable.
pub(super) fn extended_topo_leaf() -> Option<u32> {
    let max = cpuid_max();
    if max >= 0x1F {
        // SAFETY: leaf 0x1F valid.
        let (_, ebx, ecx, _) = unsafe { cpuid(0x1F, 0) };
        if ebx & 0xffff != 0 && ecx & 0xff00 != 0 {
            return Some(0x1F);
        }
    }
    // SAFETY: the maximum extended leaf can be queried on x86_64.
    if unsafe { cpuid(0x8000_0000, 0) }.0 >= 0x8000_0026 {
        // SAFETY: the extended topology leaf is present.
        let (_, ebx, ecx, _) = unsafe { cpuid(0x8000_0026, 0) };
        if ebx & 0xffff != 0 && ecx & 0xff00 != 0 {
            return Some(0x8000_0026);
        }
    }
    if max >= 0x0B {
        // SAFETY: leaf 0xB valid.
        let (_, ebx, ecx, _) = unsafe { cpuid(0x0B, 0) };
        if ebx & 0xffff != 0 && ecx & 0xff00 != 0 {
            return Some(0x0B);
        }
    }
    None
}

fn cpuid_max() -> u32 {
    // SAFETY: leaf 0 always defined.
    unsafe { cpuid(0, 0).0 }
}

/// The SMT width from an extended topology leaf, scanning every subleaf the
/// way Linux `parse_topology_leaf` does: the SMT level is the subleaf whose
/// type is 1, wherever it sits — not necessarily subleaf 0. Stops at the
/// first subleaf with no processors or an invalid type, the same condition
/// that ends Linux's scan (`topo_subleaf`). 0 when no subleaf describes the
/// SMT level: Linux leaves the SMT domain unpopulated then, so each thread
/// is its own core. Bounded: the highest level type is 7, so 16 subleaves
/// can never be reached on a conforming leaf; the bound only stops a broken
/// leaf from spinning the boot CPU.
fn smt_shift_scan_with(read: impl Fn(u32) -> (u32, u32, u32)) -> u32 {
    let mut subleaf = 0u32;
    loop {
        let (eax, ebx, ecx) = read(subleaf);
        if ebx & 0xffff == 0 || (ecx >> 8) & 0xff == 0 {
            return 0;
        }
        if (ecx >> 8) & 0xff == 1 {
            return smt_shift_ext(eax, ebx, ecx);
        }
        subleaf += 1;
        if subleaf == 16 {
            return 0;
        }
    }
}

fn smt_shift_scan(leaf: u32) -> u32 {
    smt_shift_scan_with(|subleaf| {
        // SAFETY: the topology selector validated the leaf; the subleaf
        // index is bounded by the validity check in the scan.
        let (eax, ebx, ecx, _) = unsafe { cpuid(leaf, subleaf) };
        (eax, ebx, ecx)
    })
}

/// The SMT width from Linux `parse_legacy` (topology_common.c): leaf 1 EBX
/// counts the logical processors in the package, leaf 4 EAX counts its
/// cores, and the SMT width is the difference of their orders
/// (`get_count_order`). `nproc` is leaf 1 EBX[23:16], `cores` is leaf 4
/// EAX[31:26] + 1 (1 when leaf 4 is absent or names no cache). A bogus count
/// that puts the package shift below the core shift yields 0, as Linux's
/// `WARN_ON_ONCE` path does by leaving the shift unset.
fn smt_shift_legacy(nproc: u32, cores: u32) -> u32 {
    let nproc_shift = nproc.max(1).next_power_of_two().trailing_zeros();
    let core_shift = cores.max(1).next_power_of_two().trailing_zeros();
    nproc_shift.saturating_sub(core_shift)
}

/// The core identity from the legacy leaves, for an Intel/Centaur/Zhaoxin
/// CPU with no usable extended topology leaf (Linux `parse_legacy`, reached
/// from `parse_topology` when `cpu_parse_topology_ext` fails). Leaf 1 always
/// answers on x86_64, so this always returns an identity.
fn legacy_core_id() -> Option<u32> {
    // SAFETY: leaf 1 always defined.
    let (_, ebx, _, _) = unsafe { cpuid(1, 0) };
    let nproc = (ebx >> 16) & 0xff;
    let apic = ebx >> 24;
    let cores = if cpuid_max() >= 4 {
        // SAFETY: the maximum basic leaf just read is at least 4.
        let (eax, _, _, _) = unsafe { cpuid(4, 0) };
        if eax & 0x1f == 0 {
            1
        } else {
            ((eax >> 26) & 0x3f) + 1
        }
    } else {
        1
    };
    Some(apic >> smt_shift_legacy(nproc, cores))
}

/// Identity of the physical core the executing CPU is a thread of.
///
/// `None` when no usable identity source exists: no extended topology leaf,
/// and on AMD/Hygon no leaf 0x8000_001E (family below 17h, or
/// TopologyExtensions clear), and no legacy leaf 1/4 fallback (Via and
/// unknown vendors). When a source exists but describes no SMT level — an
/// extended leaf whose subleaves never name type 1, or a legacy count with
/// one thread per core — the identity is the full APIC ID, so each thread is
/// its own core; Linux leaves the SMT domain unpopulated in that case, so the
/// grouping agrees.
pub(super) fn core_id(ident: &ident::CpuId) -> Option<u32> {
    if let Some(leaf) = extended_topo_leaf() {
        // SAFETY: the topology selector validated the leaf and subleaf zero.
        let (_, _, _, apic) = unsafe { cpuid(leaf, 0) };
        return Some(apic >> smt_shift_scan(leaf));
    }
    if matches!(ident.vendor, Vendor::Amd | Vendor::Hygon) {
        if ident.family < 0x17 {
            return None;
        }
        // SAFETY: the maximum extended leaf query is unconditional.
        let (max, _, _, _) = unsafe { cpuid(0x8000_0000, 0) };
        if max < 0x8000_001e {
            return None;
        }
        // SAFETY: leaf 0x8000_0001 exists below the maximum just read.
        let (_, _, ecx, _) = unsafe { cpuid(0x8000_0001, 0) };
        // TopologyExtensions.
        if ecx & (1 << 22) == 0 {
            return None;
        }
        // SAFETY: TopologyExtensions is set and the leaf is within the maximum.
        let (apic, ebx, _, _) = unsafe { cpuid(0x8000_001e, 0) };
        return Some(apic >> smt_shift_amd(ebx));
    }
    if matches!(
        ident.vendor,
        Vendor::Intel | Vendor::Centaur | Vendor::Zhaoxin
    ) {
        return legacy_core_id();
    }
    None
}

fn smoke_cpu_core_identity() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    use narf_lib::percpu::current_cpu;

    use super::cache_topology::{cpu_core_id, current_core_id};
    // Subleaf 0 of an extended topology leaf: level type 1 (SMT) in
    // ECX[15:8], the shift in EAX[4:0], the threads at the level in EBX.
    let smt = 1 << 8;
    if smt_shift_ext(1, 2, smt) != 1 || smt_shift_ext(0, 1, smt) != 0 {
        return TestResult::Fail("SMT shift of a two-thread or one-thread core");
    }
    // Firmware that reports shift 0 for two threads at the SMT level.
    if smt_shift_ext(0, 2, smt) != 1 || smt_shift_ext(0, 3, smt) != 2 {
        return TestResult::Fail("SMT shift fix-up for a zero shift");
    }
    // A first subleaf that is not the SMT level describes no SMT domain.
    if smt_shift_ext(4, 16, 2 << 8) != 0 {
        return TestResult::Fail("core-level subleaf read as the SMT level");
    }
    // The SMT level is found wherever it sits, not only at subleaf 0: Linux
    // `parse_topology_leaf` scans every subleaf. Here subleaf 0 names the
    // core level and subleaf 1 the SMT level.
    let scanned = smt_shift_scan_with(|subleaf| match subleaf {
        0 => (4, 16, 2 << 8),
        1 => (1, 2, 1 << 8),
        _ => (0, 0, 0),
    });
    if scanned != 1 {
        return TestResult::Fail("SMT level past subleaf 0 was not found");
    }
    // No subleaf names the SMT level: no SMT domain, shift 0.
    let none = smt_shift_scan_with(|subleaf| match subleaf {
        0 => (4, 16, 2 << 8),
        _ => (0, 0, 0),
    });
    if none != 0 {
        return TestResult::Fail("a leaf with no SMT level reported an SMT shift");
    }
    // Leaf 1's logical-processor count against leaf 4's core count (Linux
    // `parse_legacy`): 8 threads over 4 cores is one SMT bit, 2 over 1 is
    // one, 1 over 1 is none, and a bogus count below the core shift is none.
    if smt_shift_legacy(8, 4) != 1
        || smt_shift_legacy(2, 1) != 1
        || smt_shift_legacy(1, 1) != 0
        || smt_shift_legacy(2, 4) != 0
    {
        return TestResult::Fail("SMT shift from the legacy leaf 1 / leaf 4 counts");
    }
    // Leaf 8000_001E EBX[15:8]: threads per core, zero-based.
    if smt_shift_amd(1 << 8) != 1 || smt_shift_amd(0) != 0 || smt_shift_amd(0xff05) != 8 {
        return TestResult::Fail("SMT shift from the AMD threads-per-core field");
    }
    // The published identity is the executing CPU's, and stable.
    let published = current_core_id();
    if cpu_core_id(current_cpu()) != published {
        return TestResult::Fail("core identity differs from its published snapshot");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("arch/smt_topology", smoke_cpu_core_identity);
