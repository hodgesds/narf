// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 1995-2005 Russell King
// Copyright (C) 2001 Deep Blue Solutions Ltd.
// Copyright (C) 2012 ARM Ltd.
// Copyright (C) 2014-2015 ARM Ltd.
// Linux sources for portions of this file:
// - arch/arm64/kernel/cpufeature.c, arch/arm64/kernel/cpu_errata.c,
//   arch/arm64/mm/mmu.c and arch/arm64/mm/proc.S (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4/arch/arm64/kernel/cpufeature.c
//   Original authors: Russell King, Catalin Marinas
// Modified for NARF. Attribution updated 2026-12-29.

//! CnP, "Common not Private" (FEAT_TTCNP): CPUs that load the same tables with this bit
//! may share what they have cached of them, as the threads of one core do.
//!
//! Spec: `memory/specification/asid-pcid-isolation.md` §2.4.
//!
//! The architecture asks that all CPUs whose `TTBRn_EL1` has the bit find the same
//! tables there for the same ASID. So it is set for
//!
//! - the kernel's tables in `TTBR1_EL1`, since there is one root for all CPUs, and
//! - the root of an address space, whose ASID is its own ([`super::context`]),
//!
//! and not under ASID 0, nor for a domain's root, whose ASID may get another root while
//! a CPU still runs on the old one. A CPU without the bit shares nothing, and may run
//! beside others that do.

use core::sync::atomic::{compiler_fence, fence, AtomicBool, AtomicU64, AtomicU8, Ordering};

use narf_arch::aarch64::cpu_facts::{midr_model, MIDR_CPU_MODEL_MASK};
use narf_arch::aarch64::{cache, ident, sysreg};
use narf_lib::sync::without_interrupts;

use crate::aarch64::paging::{PageTable, PageTableEntry, PtFlags};
use crate::kaslr::image_virt_to_phys;
use crate::PhysAddr;

/// `cnp_erratum_cpus`: NVIDIA Carmel, and HiSilicon HIP09 (erratum 162100125).
const ERRATUM_CPUS: [u32; 2] = [midr_model(0x4E, 0x004), midr_model(0x48, 0xD02)];

/// `has_useable_cnp` for one CPU, by its `ID_AA64MMFR2_EL1` and `MIDR_EL1`.
fn has_useable_cnp(mmfr2: u64, midr: u32) -> bool {
    mmfr2 & 0xF != 0 && !ERRATUM_CPUS.contains(&(midr & MIDR_CPU_MODEL_MASK))
}

/// Not all CPUs that are started at boot are online.
const UNDECIDED: u8 = 0;
const DECIDING: u8 = 1;
const UNUSED: u8 = 2;
const USED: u8 = 3;

/// A feature that is used if all CPUs have it (Linux `ARM64_CPUCAP_SYSTEM_FEATURE`).
struct SystemFeature {
    /// Some CPU came without it.
    lacking: AtomicBool,
    state: AtomicU8,
}

impl SystemFeature {
    const fn new() -> Self {
        Self {
            lacking: AtomicBool::new(false),
            state: AtomicU8::new(UNDECIDED),
        }
    }

    /// A CPU is about to come online. The error says that it must not, since the others
    /// use what it does not have (`verify_local_cpu_caps`).
    fn record(&self, has: bool) -> Result<(), &'static str> {
        if has {
            return Ok(());
        }
        // Either `settle` finds this, or its result is found here.
        self.lacking.store(true, Ordering::SeqCst);
        loop {
            match self.state.load(Ordering::SeqCst) {
                DECIDING => core::hint::spin_loop(),
                USED => return Err("no CnP, which the other CPUs use"),
                _ => return Ok(()),
            }
        }
    }

    /// Decide, once, whether it is used. Not if it is not `wanted`.
    fn settle(&self, wanted: bool) -> bool {
        self.state.store(DECIDING, Ordering::SeqCst);
        let used = wanted && !self.lacking.load(Ordering::SeqCst);
        let state = if used { USED } else { UNUSED };
        self.state.store(state, Ordering::SeqCst);
        used
    }

    #[inline]
    fn is_used(&self) -> bool {
        self.state.load(Ordering::Acquire) == USED
    }
}

static CNP: SystemFeature = SystemFeature::new();

/// `system_supports_cnp`: whether roots are loaded with the bit. It does not change any
/// more once it is true.
#[inline]
pub(crate) fn system_supports_cnp() -> bool {
    CNP.is_used()
}

/// `reserved_pg_dir`: maps nothing, ever.
static RESERVED_PG_DIR: PageTable = PageTable {
    entries: [PageTableEntry::EMPTY; 512],
};

#[repr(C, align(4096))]
struct IdmapTable([AtomicU64; 512]);

/// `idmap_pg_dir`, one table of each level: the page of [`narf_cpu_replace_ttbr1`] at
/// its physical address, for the time that a CPU has no kernel half.
static IDMAP_PG_DIR: [IdmapTable; 4] =
    [const { IdmapTable([const { AtomicU64::new(0) }; 512]) }; 4];

/// The physical address of a static of the kernel.
fn image_phys<T>(item: &'static T) -> PhysAddr {
    PhysAddr::new(image_virt_to_phys(core::ptr::from_ref(item) as u64))
}

/// `TTBR0_EL1` for a CPU that must not walk any tables: no ASID, no CnP.
#[inline]
pub(crate) fn reserved_ttbr() -> u64 {
    image_phys(&RESERVED_PG_DIR).raw()
}

// `idmap_cpu_replace_ttbr1`. x0 = the new TTBR1_EL1, x1 = the reserved root. Runs at its
// physical address under `IDMAP_PG_DIR` and needs neither stack nor data. The alignment
// keeps it in one page.
core::arch::global_asm!(
    ".pushsection .text.narf_cpu_replace_ttbr1,\"ax\"",
    ".balign 64",
    ".global narf_cpu_replace_ttbr1",
    "narf_cpu_replace_ttbr1:",
    "msr ttbr1_el1, x1",
    "isb",
    "tlbi vmalle1",
    "dsb nsh",
    "isb",
    "msr ttbr1_el1, x0",
    "isb",
    "ret",
    ".popsection",
);

unsafe extern "C" {
    fn narf_cpu_replace_ttbr1(ttbr1: u64, reserved: u64);
}

/// Where the CPU runs [`narf_cpu_replace_ttbr1`].
fn replace_ttbr1_phys() -> u64 {
    image_virt_to_phys(narf_cpu_replace_ttbr1 as usize as u64)
}

/// `create_idmap`. No CPU has loaded it yet.
fn create_idmap() {
    let code = replace_ttbr1_phys();
    let table = PtFlags::VALID | PtFlags::TYPE_TABLE;
    let leaf = PtFlags::VALID
        | PtFlags::TYPE_PAGE
        | PtFlags::ATTR_NORMAL
        | PtFlags::AP_RO_EL1
        | PtFlags::SH_INNER
        | PtFlags::AF
        | PtFlags::NOT_GLOBAL
        | PtFlags::UXN;
    let mut shift = 39;
    for (level, tables) in IDMAP_PG_DIR.iter().enumerate() {
        let entry = match IDMAP_PG_DIR.get(level + 1) {
            Some(next) => PageTableEntry::new(image_phys(next), table),
            None => PageTableEntry::new(PhysAddr::new(code), leaf),
        };
        let index = (code >> shift) as usize & 0x1FF;
        tables.0[index].store(entry.raw(), Ordering::Relaxed);
        shift -= 9;
    }
    cache::dsb_ishst();
}

/// `__cpu_replace_ttbr1`: this CPU loads the kernel's root again, with CnP or without. It
/// has no translations of the kernel half in between, so no private one from before is left
/// beside a common one.
///
/// # Safety
/// EL1, after [`create_idmap`]. `ttbr1` differs from this CPU's `TTBR1_EL1` in CnP alone.
pub(crate) unsafe fn replace_ttbr1(ttbr1: u64) {
    let code = replace_ttbr1_phys();
    // SAFETY: the function above, at the address that `IDMAP_PG_DIR` maps it at.
    let replace =
        unsafe { core::mem::transmute::<usize, unsafe extern "C" fn(u64, u64)>(code as usize) };
    let reserved = reserved_ttbr();
    let idmap = image_phys(&IDMAP_PG_DIR[0]).raw();
    without_interrupts(|| {
        let daif: u64;
        // SAFETY: the caller's root, and two of this module. What this CPU had in
        // TTBR0_EL1 is live, and its ASID stays reserved for it. The reserved root and
        // the flush separate the identity map from the others (`cpu_install_idmap`,
        // `cpu_uninstall_idmap`). The code and the stack are in the kernel half.
        unsafe {
            let running = sysreg::read_ttbr0_el1();
            sysreg::write_ttbr0_el1(reserved);
            sysreg::tlbi_all_local();
            sysreg::write_ttbr0_el1(idmap);
            // No exception of any kind could be taken without the kernel half
            // (`local_daif_save`).
            compiler_fence(Ordering::SeqCst);
            core::arch::asm!(
                "mrs {daif}, daif",
                "msr daifset, #0xf",
                daif = out(reg) daif,
                options(nostack, preserves_flags),
            );
            replace(ttbr1, reserved);
            core::arch::asm!(
                "msr daif, {daif}",
                daif = in(reg) daif,
                options(nostack),
            );
            compiler_fence(Ordering::SeqCst);
            sysreg::write_ttbr0_el1(reserved);
            sysreg::tlbi_all_local();
            sysreg::write_ttbr0_el1(running);
        }
    });
}

/// `cpu_enable_cnp`: this CPU has CnP for the kernel's root from now on, if it did not have
/// it already. The argument and the result are only there for `smp_call`.
fn cpu_enable_cnp(_: u64) -> u64 {
    without_interrupts(|| {
        // SAFETY: EL1.
        let running = unsafe { sysreg::read_ttbr1_el1() };
        if running & sysreg::TTBR_EL1_CNP == 0 {
            // SAFETY: EL1; `settle` made the identity map before anybody uses CnP.
            // `boot.S` and `smp_entry.S` load one root on all CPUs, and nothing else
            // is ever loaded.
            unsafe { replace_ttbr1(running | sysreg::TTBR_EL1_CNP) };
        }
    });
    0
}

/// Each CPU calls it before it comes online. The error says why it must not: the other
/// CPUs use CnP and this one has none that works. If it has, and they use it, so does
/// this CPU from now on.
pub fn start_cpu() -> Result<(), &'static str> {
    let midr = ident::ident().raw as u32;
    CNP.record(has_useable_cnp(sysreg::id_aa64mmfr2_el1(), midr))?;
    catch_up();
    Ok(())
}

/// Turn CnP on for this CPU if [`settle`] did so and did not reach it. A CPU calls this once
/// it is online, since it may have come too late to be called. So does the interrupt that
/// `settle` calls with: it comes even if this CPU had it masked for so long that the call
/// was withdrawn.
pub fn catch_up() {
    // With the fence in `settle`: either that finds this CPU online, or this finds what it
    // decided.
    fence(Ordering::SeqCst);
    if system_supports_cnp() {
        cpu_enable_cnp(0);
    }
}

/// All CPUs that the system starts with are online: use CnP if each of them has it, and
/// say whether (`setup_system_capabilities`). Not in a kernel that is started after a
/// crash (`is_kdump_kernel`): a CPU of the kernel before may still be running, and share
/// what is cached with one of this kernel's.
pub fn settle(kdump: bool) -> bool {
    // A CPU that comes from here on may need it at once.
    create_idmap();
    if !CNP.settle(!kdump) {
        return false;
    }
    fence(Ordering::SeqCst);
    for cpu in 0..narf_lib::smp::cpu_id_bound() {
        // Linux waits until every CPU has done it (`stop_machine`). One that does not
        // answer keeps the kernel half to itself until `catch_up`, which is allowed.
        let _ = narf_lib::smp_call::call_on_cpu(cpu as u32, cpu_enable_cnp, 0);
    }
    true
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// Which CPUs have it, and what one that has not means before and after the others
    /// are online.
    fn smoke_cnp_is_used_if_all_cpus_have_it() -> TestResult {
        // Neoverse N1 r3p1, NVIDIA Carmel r0p0, HiSilicon HIP09 r1p0.
        let (n1, carmel, hip09) = (0x413F_D0C1, 0x4E0F_0040, 0x481F_D020);
        // The neighbours of the field are IESB, LSM and UAO.
        if !has_useable_cnp(1, n1) || !has_useable_cnp(0x1111, n1) || has_useable_cnp(0x1110, n1) {
            return TestResult::Fail("CnP is the lowest field of ID_AA64MMFR2_EL1");
        }
        if has_useable_cnp(1, carmel) || has_useable_cnp(1, hip09) {
            return TestResult::Fail("CnP is used on a CPU with an erratum");
        }
        let all = SystemFeature::new();
        if all.record(true).is_err() || all.is_used() {
            return TestResult::Fail("CnP is used before all CPUs are known");
        }
        if !all.settle(true) || !all.is_used() || all.record(true).is_err() {
            return TestResult::Fail("CnP is not used though every CPU has it");
        }
        if all.record(false).is_ok() || all.record(false).is_ok() || !all.is_used() {
            return TestResult::Fail("a late CPU without CnP comes online beside others with it");
        }
        let one_without = SystemFeature::new();
        if one_without.record(true).is_err() || one_without.record(false).is_err() {
            return TestResult::Fail("a CPU without CnP must start before it is in use");
        }
        if one_without.settle(true) || one_without.is_used() || one_without.record(false).is_err() {
            return TestResult::Fail("CnP is used though a CPU has none");
        }
        let kdump = SystemFeature::new();
        if kdump.record(true).is_err() || kdump.settle(false) || kdump.is_used() {
            return TestResult::Fail("CnP is used where it is not wanted");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/asid", smoke_cnp_is_used_if_all_cpus_have_it);
}
