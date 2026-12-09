// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - arch/x86/kernel/cpu/topology_ext.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.1-rc5/arch/x86/kernel/cpu/topology_ext.c
//   Original authors: Thomas Gleixner
// - arch/x86/kernel/cpu/topology_amd.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.1-rc5/arch/x86/kernel/cpu/topology_amd.c
//   Original authors: Thomas Gleixner
// Related Linux source (v7.1-rc5): arch/x86/kernel/smpboot.c (match_smt).
// Modified for NARF, 2026-12-09. The decoding of the SMT level of the
// extended topology leaves, with the fix-up for a zero shift (topo_subleaf,
// parse_topology_leaf), and of leaf 0x8000_001E (parse_8000_001e) is adapted
// from those files; reducing it to one core identity per CPU is NARF's own.
// The choice of the extended topology leaf itself (0x1F, then 0x8000_0026,
// then 0x0B, each accepted only when subleaf 0 names a level with logical
// processors: cpu_parse_topology_ext, topo_subleaf) is adapted from the same
// files and lives here so the whole extended-topology decode is in this one
// GPL-2.0-only file.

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

/// Identity of the physical core the executing CPU is a thread of. `None`
/// when the CPU reports neither an extended topology leaf nor, on AMD family
/// 17h and later and Hygon, leaf 0x8000_001E.
pub(super) fn core_id(ident: &ident::CpuId) -> Option<u32> {
    if let Some(leaf) = extended_topo_leaf() {
        // SAFETY: the topology selector validated the leaf and subleaf zero.
        let (eax, ebx, ecx, apic) = unsafe { cpuid(leaf, 0) };
        return Some(apic >> smt_shift_ext(eax, ebx, ecx));
    }
    if !matches!(ident.vendor, Vendor::Amd | Vendor::Hygon) || ident.family < 0x17 {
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
    Some(apic >> smt_shift_amd(ebx))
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
