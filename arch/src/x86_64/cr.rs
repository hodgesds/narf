// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Control-register access.
//!
//! Every entry point takes the compiler_fence(SeqCst) pair per
//! `arch/` §4: CR4 in particular gates PKS / UIPI / OSFXSR, and fat
//! LTO reordering across the write is specifically a correctness
//! hazard the spec names.

use core::arch::asm;
use core::sync::atomic::{compiler_fence, AtomicU64, Ordering};

use narf_lib::percpu::MAX_CPUS;

/// Cached copy of CR4, maintained by [`write_cr4`]. The trap/syscall entry
/// prologue reads this from MEMORY instead of executing `mov rax, cr4` to test
/// CR4.PKS (bit 24) / CR4.PCIDE (bit 17) and decide whether to enter a FRAME
/// isolation domain. Under KVM/SVM a `mov from CR4` VMEXITs, so reading the
/// register on every syscall + trap cost ~248k VMEXITs/sec under a redis load
/// (the dominant exit reason, ~half of all exit time).
///
/// CR4 is per-CPU and the bits are NOT identical on every CPU at every
/// moment: an AP mirrors CR4.PKS/PCIDE during bring-up (after its IDT is
/// live), and a CPU whose CPUID masks PCID never sets CR4.PCIDE at all.
/// A single global cache therefore lied in both directions — an AP's
/// `write_cr4` without PKS cleared the bit for the BSP's trap prefix
/// (handlers ran un-neutralised), and a trap on a not-yet-mirrored AP
/// read the BSP's bit and RDMSR'd IA32_PKRS with CR4.PKS=0 (#GP in the
/// prefix, recursively). Entry assembly therefore indexes
/// [`NARF_X86_PER_CPU_CR4`] by IA32_TSC_AUX (RDTSCP) whenever RDTSCP is
/// known present (`NARF_X86_NMI_GS_READY`, set by frame's percpu init;
/// TSC_AUX is programmed before any AP loads the IDT), and falls back
/// to this scalar only before that — BSP-only early boot, where the
/// scalar is this CPU's own last write. `#[no_mangle]` because the
/// entry assembly references these by symbol via RIP (a linker-private
/// architecture ABI, like `NARF_X86_FRAME_PML4`).
#[unsafe(no_mangle)]
pub static NARF_X86_CACHED_CR4: AtomicU64 = AtomicU64::new(0);

/// Non-zero once RDTSCP is known to exist, so the NMI entry may execute it
/// to read TSC_AUX. Zero keeps every NMI on the CS rule. Defined here, not
/// in frame, because arch entry assembly references it by symbol and
/// arch-only links (fuzz targets) must resolve it.
#[unsafe(no_mangle)]
pub static NARF_X86_NMI_GS_READY: AtomicU64 = AtomicU64::new(0);

/// Per-CPU CR4 snapshots, maintained by [`write_cr4`] on the executing
/// CPU. Entry assembly indexes this by TSC_AUX; Rust code that needs
/// the exact executing CPU's value uses [`cached_cr4`].
#[unsafe(no_mangle)]
pub static NARF_X86_PER_CPU_CR4: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];

/// Bound for the TSC_AUX index into [`NARF_X86_PER_CPU_CR4`], for the
/// entry assembly's range check.
#[unsafe(no_mangle)]
pub static NARF_X86_PER_CPU_CR4_LEN: u64 = MAX_CPUS as u64;

/// Ranges of the CR4-cache statics above, for `FRAME_TCB` tagging
/// (frame/ `tcb`): trap, syscall and `kernel_switch` entry read
/// them *before* widening/neutralising rights, so a FRAME-closed
/// scope (key 0 denied, TCB read-only) must be able to read them
/// or the first trap in the scope faults in the entry prefix,
/// recursively. Writes (`write_cr4`) run in FRAME/ordinary scope
/// rights, which leave the TCB key read-write.
pub fn tcb_ranges() -> [(&'static str, u64, u64); 3] {
    [
        (
            "cached CR4",
            core::ptr::addr_of!(NARF_X86_CACHED_CR4) as u64,
            core::mem::size_of_val(&NARF_X86_CACHED_CR4) as u64,
        ),
        (
            "per-CPU CR4 cache",
            core::ptr::addr_of!(NARF_X86_PER_CPU_CR4) as u64,
            core::mem::size_of_val(&NARF_X86_PER_CPU_CR4) as u64,
        ),
        (
            "per-CPU CR4 len",
            core::ptr::addr_of!(NARF_X86_PER_CPU_CR4_LEN) as u64,
            core::mem::size_of_val(&NARF_X86_PER_CPU_CR4_LEN) as u64,
        ),
    ]
}

/// Last CR4 value written through [`write_cr4`] on the executing CPU.
///
/// All post-bootstrap CR4 mutations are required to use `write_cr4`, so this
/// avoids a serialising/intercepted `MOV from CR4` without weakening a
/// CPU-local feature gate. During early boot the zero initial value is the
/// conservative answer: no optional CR4-backed operation may execute.
#[inline]
pub fn cached_cr4() -> u64 {
    let cpu = crate::current_cpu_id().raw() as usize;
    cached_cr4_for_cpu(cpu)
}

/// Read the cached CR4 snapshot for an already-resolved CPU.
///
/// Kept crate-private so architecture helpers can share a caller's pinned CPU
/// identity without executing another RDTSCP. Cross-crate callers use the
/// unsafe operation-specific APIs that state the current-CPU requirement.
#[inline]
pub(crate) fn cached_cr4_for_cpu(cpu: usize) -> u64 {
    debug_assert!(cpu < MAX_CPUS, "CPU id out of CR4 cache range");
    NARF_X86_PER_CPU_CR4[if cpu < MAX_CPUS { cpu } else { 0 }].load(Ordering::Acquire)
}

/// CR4 bit: PKS (bit 24). Enables supervisor protection keys
/// (IA32_PKRS-based domain rights).
pub const CR4_PKS: u64 = 1 << 24;
/// CR4 bit: PKE (bit 22). Enables user-mode protection keys.
pub const CR4_PKE: u64 = 1 << 22;
/// CR4 bit: PCIDE (bit 17). Enables Process-Context Identifiers; once set,
/// CR3 carries a 12-bit PCID in bits 0..=11 and bit 63 of a CR3 write
/// can preserve the previous PCID's TLB entries instead of flushing.
pub const CR4_PCIDE: u64 = 1 << 17;
/// CR4 bit: FSGSBASE (bit 16). Enables the RDFSBASE/RDGSBASE and
/// WRFSBASE/WRGSBASE instructions at every privilege level.
pub const CR4_FSGSBASE: u64 = 1 << 16;
/// CR4 bit: OSXSAVE (bit 18). Enables XSAVE and processor extended states.
pub const CR4_OSXSAVE: u64 = 1 << 18;

/// CR0 bit: task switched. While set, an x87/MMX/SSE/AVX instruction raises
/// `#NM`; kernels use that fault to defer restoring a task's FP/SIMD image
/// until the task actually consumes the register file.
pub const CR0_TS: u64 = 1 << 3;
/// CR0 bit: NW, not write-through (bit 29). Kept clear: CD=1 with NW=0 is
/// the SDM's "no-fill" cache mode used while reprogramming PAT or MTRRs.
pub const CR0_NW: u64 = 1 << 29;
/// CR0 bit: CD, cache disable (bit 30).
pub const CR0_CD: u64 = 1 << 30;
/// CR4 bit: PCE (bit 8). `RDPMC` is legal at any CPL while it is set
/// (SDM Vol. 3 §2.5), not only at CPL0.
pub const CR4_PCE: u64 = 1 << 8;
/// CR4 bit: PGE (bit 7). Any write that changes it invalidates every TLB
/// entry, global ones included, for every PCID (SDM Vol 3 §4.10.4.1).
pub const CR4_PGE: u64 = 1 << 7;

/// Write CR0.
///
/// # Safety
/// CPL=0. The caller owns the semantics of every bit it changes; in
/// particular setting CR0.CD must follow the SDM cache-control sequence.
#[inline]
pub unsafe fn write_cr0(value: u64) {
    compiler_fence(Ordering::SeqCst);
    // SAFETY: caller guarantees CPL=0 and a valid CR0 value.
    unsafe {
        asm!("mov cr0, {v}", v = in(reg) value, options(nomem, nostack, preserves_flags));
    }
    compiler_fence(Ordering::SeqCst);
}

/// Read CR0.
///
/// # Safety
/// `MOV from CR0` is legal at CPL=0.
#[inline]
pub unsafe fn read_cr0() -> u64 {
    let value: u64;
    compiler_fence(Ordering::SeqCst);
    // SAFETY: caller guarantees CPL=0.
    unsafe {
        asm!("mov {value}, cr0", value = out(reg) value, options(nomem, nostack, preserves_flags));
    }
    compiler_fence(Ordering::SeqCst);
    value
}

/// Set CR0.TS so the next FP/SIMD instruction raises `#NM`.
///
/// # Safety
/// Must run at CPL=0. The caller must provide a `#NM` handler before returning
/// to code that may execute FP/SIMD instructions.
#[inline]
pub unsafe fn set_task_switched() {
    // SAFETY: forwarded CPL=0 contract.
    let value = unsafe { read_cr0() };
    if value & CR0_TS != 0 {
        return;
    }
    compiler_fence(Ordering::SeqCst);
    // SAFETY: setting the architecturally-defined TS bit preserves every
    // other CR0 bit read immediately above.
    unsafe {
        asm!("mov cr0, {value}", value = in(reg) (value | CR0_TS), options(nomem, nostack, preserves_flags));
    }
    compiler_fence(Ordering::SeqCst);
}

/// Clear CR0.TS before restoring or using the current FP/SIMD register file.
///
/// # Safety
/// `CLTS` is privileged and therefore requires CPL=0.
#[inline]
pub unsafe fn clear_task_switched() {
    compiler_fence(Ordering::SeqCst);
    // SAFETY: caller guarantees CPL=0.
    unsafe {
        asm!("clts", options(nomem, nostack, preserves_flags));
    }
    compiler_fence(Ordering::SeqCst);
}

/// Read CR4.
///
/// # Safety
/// `MOV from CR4` is legal at CPL=0.
#[inline]
pub unsafe fn read_cr4() -> u64 {
    let v: u64;
    compiler_fence(Ordering::SeqCst);
    // SAFETY: MOV from CR4 at CPL=0 is always legal.
    unsafe {
        asm!("mov {out}, cr4", out = out(reg) v, options(nomem, nostack, preserves_flags));
    }
    compiler_fence(Ordering::SeqCst);
    v
}

/// Write CR4.
///
/// # Safety
/// - Only bits documented as writable may be set.
/// - Enabling new features may require other setup first (e.g. CR4.PKS
///   requires CPUID.(07h:0).ECX:31=1, else `#GP`).
#[inline]
pub unsafe fn write_cr4(value: u64) {
    compiler_fence(Ordering::SeqCst);
    // SAFETY: caller verified feature availability.
    unsafe {
        asm!("mov cr4, {v}", v = in(reg) value,
             options(nomem, nostack, preserves_flags));
    }
    // Keep the entry-prologue's cached copy in step with the register so the
    // trap/syscall path can test CR4.PKS/PCIDE from memory (no VMEXIT). Stored
    // AFTER the write so a concurrent entry reads either the old or new value,
    // never a torn one; feature bits change only during boot/AP bringup.
    let cpu = crate::current_cpu_id().raw() as usize;
    debug_assert!(cpu < MAX_CPUS, "CPU id out of CR4 cache range");
    NARF_X86_PER_CPU_CR4[if cpu < MAX_CPUS { cpu } else { 0 }].store(value, Ordering::Release);
    NARF_X86_CACHED_CR4.store(value, Ordering::Release);
    compiler_fence(Ordering::SeqCst);
}

/// Read CR3 (page-table base + PCID, when CR4.PCIDE=1).
///
/// # Safety
/// `MOV from CR3` is legal at CPL=0.
#[inline]
pub unsafe fn read_cr3() -> u64 {
    let v: u64;
    compiler_fence(Ordering::SeqCst);
    // SAFETY: MOV from CR3 at CPL=0 is always legal.
    unsafe {
        asm!("mov {out}, cr3", out = out(reg) v, options(nomem, nostack, preserves_flags));
    }
    compiler_fence(Ordering::SeqCst);
    v
}

/// Write CR3. When CR4.PCIDE=1, the low 12 bits encode a PCID and bit
/// 63 ("noflush") preserves the previous PCID's TLB entries.
///
/// # Safety
/// - The page-table base bits (PA bits, 12..=51) must point at a valid
///   4 KiB-aligned PML4 mapped writable in the current address space.
/// - When CR4.PCIDE=0, bits 0..=11 must encode legacy PWT/PCD and 0;
///   when CR4.PCIDE=1 they encode the PCID.
#[inline]
pub unsafe fn write_cr3(value: u64) {
    compiler_fence(Ordering::SeqCst);
    // SAFETY: caller upholds the contract above.
    unsafe {
        asm!("mov cr3, {v}", v = in(reg) value,
             options(nomem, nostack, preserves_flags));
    }
    compiler_fence(Ordering::SeqCst);
}
