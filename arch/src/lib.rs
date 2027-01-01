// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! narf-arch — hardware abstraction layer.
//!
//! Spec: `arch/specification/spec.md`. Stage 1 lands the primitives needed
//! to reach a serial `write_str` from a bare boot: `halt`, `disable_interrupts`,
//! and I/O-port / MMIO access wrappers. Each wrapper carries the
//! `compiler_fence(SeqCst)` discipline from §4 to defeat fat-LTO reorders.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

extern crate alloc;

pub mod barrier;
pub mod dr7_codec;
pub mod irq_entry_plan;
pub mod irq_stack_model;
pub mod mitigations;
pub mod mmio;
pub mod percpu;
pub mod routing;
pub mod simd_crypto_dispatch;
pub mod simd_memcpy_dispatch;
pub mod speculation;

#[cfg(target_arch = "aarch64")]
pub use aarch64::uaccess::access_user_u64_guarded;
#[cfg(target_arch = "x86_64")]
pub use x86_64::smap::access_user_u64_guarded;

// One instruction with a fixed exception fixup, like Linux's
// arch/{x86,arm64}/include/asm/uaccess.h. Unlike a recoverable copy,
// this load never services a page fault. A zero-extended u32 cannot
// collide with the failure sentinel. The error path rejoins the caller
// through the same return address, including the SMAP close on x86.
#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    ".pushsection .text.narf_user_load32,\"ax\"",
    ".global narf_user_load32",
    "narf_user_load32:",
    "mov eax, dword ptr [rdi]",
    "ret",
    ".global narf_user_load32_fault",
    "narf_user_load32_fault:",
    "mov rax, -1",
    "ret",
    ".popsection",
);
#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".pushsection .text.narf_user_load32,\"ax\"",
    ".balign 4",
    ".global narf_user_load32",
    "narf_user_load32:",
    "ldar w0, [x0]",
    "ret",
    ".global narf_user_load32_fault",
    "narf_user_load32_fault:",
    "mov x0, #-1",
    "ret",
    ".popsection",
);

unsafe extern "C" {
    fn narf_user_load32(address: *const u32) -> u64;
    fn narf_user_load32_fault() -> u64;
}

/// Redirect only a kernel data fault at the no-fault load instruction.
/// Call before demand paging or instrumentation that might take a lock.
#[inline]
pub fn fixup_user_load32(pc: &mut u64) -> bool {
    if *pc != narf_user_load32 as *const () as u64 {
        return false;
    }
    *pc = narf_user_load32_fault as *const () as u64;
    true
}

/// Load one aligned user word with acquire ordering. Return `None` on
/// misalignment or a fault, even if the fault could be serviced.
///
/// # Safety
/// The caller must validate all four bytes as a user address in the
/// current address space. The x86 user-access window must be closed.
#[inline]
pub unsafe fn load_user_u32_nofault(address: *const u32) -> Option<u32> {
    use core::sync::atomic::{compiler_fence, Ordering};
    if address as usize & 3 != 0 {
        return None;
    }
    #[cfg(target_arch = "x86_64")]
    let flags: u64;
    compiler_fence(Ordering::SeqCst);
    // SAFETY: mask interrupts during the SMAP window. The only faulting
    // access has a fixed fixup, so no context switch or migration can occur.
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::asm!("pushfq", "pop {}", "cli", out(reg) flags);
        x86_64::smap::stac();
    }
    // SAFETY: the caller checked the range. Both return paths close SMAP.
    let value = unsafe { narf_user_load32(address) };
    // SAFETY: restore the caller's IRQ state after closing the window.
    #[cfg(target_arch = "x86_64")]
    unsafe {
        x86_64::smap::clac();
        if flags & (1 << 9) != 0 {
            core::arch::asm!("sti", options(nostack));
        }
    }
    compiler_fence(Ordering::SeqCst);
    u32::try_from(value).ok()
}

pub use routing::{
    current_domain_byte, current_routing, enter_domain_scope, exit_domain_scope, module_context,
    narf_arch_current_domain, replace_module_context, replace_routing,
    replace_shared_alloc_windows, set_routing, swap_module_callback, swap_module_init,
    AllocRouting, ModuleContext, NeutralRouting,
};

mod tests;

#[cfg(target_arch = "x86_64")]
pub mod x86_64;
#[cfg(target_arch = "x86_64")]
pub use x86_64 as current;

#[cfg(target_arch = "aarch64")]
pub mod aarch64;
#[cfg(target_arch = "aarch64")]
pub use aarch64 as current;

/// Backend that is *currently enforcing* driver-domain isolation.
///
/// `Pks` and `Mte` are hardware-fast, single-instruction switches. `Pcid`
/// is the AMD-x86_64 / pre-SPR-Intel fallback: per-domain page tables
/// tagged with PCIDs, switched by `MOV CR3` (correct, but ~50–100 cycles
/// per crossing instead of the WRMSR-class cost of PKS). `Sfi` is
/// reserved for a future software-fault-isolation backend; not currently
/// implemented.
///
/// `Unenforced` is the honest answer when the hardware cannot enforce at
/// all: no PKS, and CR4.PCIDE unavailable so `pcid::enter_domain` would
/// return an inert guard. Naming that state is the point — selecting
/// `Pcid` anyway reports an enforcer that enforces nothing, which is worse
/// than reporting none, because it reads as protection in a boot log and
/// in `effective_backend()`.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum DomainBackend {
    Pks,
    Mte,
    Pcid,
    Sfi,
    Unenforced,
}

/// The *static-shape* primitive picked at compile time from the target
/// arch. On x86_64 this is `Pks`, on aarch64 it is `Mte`. Code that
/// names `narf_arch::Domain::save()` etc. is calling through this type.
///
/// On AMD silicon (no PKS), the **active** enforcer is `Pcid`, but the
/// type alias still resolves to `Pks` — `Pks::save/restore/...` are
/// architecturally legal no-ops on AMD because CR4.PKS will not be set
/// and the boot path skips the PKRS-mutating helpers. The single
/// authoritative answer for "what is currently enforcing isolation?"
/// is `effective_backend()`, not the const below.
///
/// This split exists because `arch/` is `no_std` and trait selection
/// has to happen at the type level, but the framekernel needs to log
/// the *runtime* enforcer ("pks" vs "pcid fallback") without taking a
/// dep on `frame/`. The cell below is the runtime answer.
#[cfg(target_arch = "x86_64")]
pub const BACKEND: DomainBackend = DomainBackend::Pks;
#[cfg(target_arch = "aarch64")]
pub const BACKEND: DomainBackend = DomainBackend::Mte;

/// Runtime-selected backend cell. Boot-time code in `frame/` calls
/// `set_effective_backend(Pcid)` after CPUID detection on AMD silicon.
/// Until that call lands, `effective_backend()` returns the compile-time
/// `BACKEND` so existing call sites observe today's behaviour.
///
/// This is a relaxed-ordered `AtomicU8` because backend selection
/// happens once during BSP boot before any AP is up; later reads only
/// need to observe the post-init value, not synchronise with anything.
mod effective {
    use super::DomainBackend;
    use core::sync::atomic::{AtomicU8, Ordering};

    // 0xFF sentinel = "not yet set; fall back to compile-time BACKEND".
    static CELL: AtomicU8 = AtomicU8::new(0xFF);

    const fn encode(b: DomainBackend) -> u8 {
        match b {
            DomainBackend::Pks => 0,
            DomainBackend::Mte => 1,
            DomainBackend::Pcid => 2,
            DomainBackend::Sfi => 3,
            DomainBackend::Unenforced => 4,
        }
    }
    fn decode(v: u8) -> Option<DomainBackend> {
        Some(match v {
            0 => DomainBackend::Pks,
            1 => DomainBackend::Mte,
            2 => DomainBackend::Pcid,
            3 => DomainBackend::Sfi,
            4 => DomainBackend::Unenforced,
            _ => return None,
        })
    }

    pub fn set(b: DomainBackend) {
        CELL.store(encode(b), Ordering::Relaxed)
    }
    pub fn get() -> Option<DomainBackend> {
        decode(CELL.load(Ordering::Relaxed))
    }
}

/// Set the runtime-effective domain enforcer. Called once during BSP
/// boot from `frame/main.rs` after CPUID + arch feature probing.
pub fn set_effective_backend(b: DomainBackend) {
    effective::set(b)
}

/// Read the runtime-effective domain enforcer. If `set_effective_backend`
/// has not yet been called (very-early boot), falls back to the
/// compile-time `BACKEND` so call sites do not observe a sentinel.
pub fn effective_backend() -> DomainBackend {
    effective::get().unwrap_or(BACKEND)
}

/// Per-arch domain-rights primitive.
///
/// x86_64 backs this with PKS (`IA32_PKRS` + PTE PK field). aarch64
/// backs it with MTE (`SCTLR_EL1.TCF` + pointer tag bits). The two
/// differ structurally — PKS does rights with a single MSR write;
/// MTE encodes rights in pointer tags per 16-byte granule — but both
/// expose the same coarse save / restore / rights-mutation surface.
///
/// Stage-2 status:
///   * x86_64 impl: fully live (`arch::x86_64::Pks`).
///   * aarch64 impl: stub (`arch::aarch64::Mte`) — methods
///     `unimplemented!`; the trait shape is carved out so consumers
///     can depend on it today and the real impl lands without API
///     churn when MTE work begins.
pub trait DomainPrimitive {
    const BACKEND: DomainBackend;
    type SavedState: Copy;
    type Rights: Copy + Eq;

    /// All-allow rights. Default initial PKRS / "TCF off" for aarch64.
    const ALLOW_ALL: Self::Rights;
    /// Read-only: writes fault, reads allowed.
    const READ_ONLY: Self::Rights;
    /// All-deny: any access faults.
    const DENY_ALL: Self::Rights;

    /// Snapshot the current domain-rights state.
    ///
    /// # Safety
    /// Backend preconditions (e.g. CR4.PKS=1 for the PKS impl) must hold.
    unsafe fn save() -> Self::SavedState;

    /// The kernel's own rights: no domain scope open. What `kernel_switch`
    /// leaves on the CPU between two tasks, and what a task starts with. State
    /// that belongs to the live address space or to user mode is as it is now.
    ///
    /// # Safety
    /// Same as `save`.
    unsafe fn neutral() -> Self::SavedState;

    /// Restore a previously-saved domain-rights state.
    ///
    /// # Safety
    /// Same as `save`.
    unsafe fn restore(s: Self::SavedState);

    /// Read the rights for a single domain.
    ///
    /// # Safety
    /// Same as `save`. `domain` must be in 0..=15.
    unsafe fn get_rights(domain: u8) -> Self::Rights;

    /// Write rights for one domain without disturbing the other 15.
    ///
    /// # Safety
    /// Same as `save`. `domain` must be in 0..=15.
    unsafe fn set_rights(domain: u8, rights: Self::Rights);

    /// Enter a domain scope — rights allow only the two named
    /// domains. Returns the previous saved state for `exit_domain`.
    /// Backends typically implement this as a single atomic mutation
    /// (PKS: one `WRMSR IA32_PKRS`).
    ///
    /// # Safety
    /// Same as `save`. Both domain numbers must be in 0..=15.
    unsafe fn enter_domain(kernel_domain: u8, driver_domain: u8) -> Self::SavedState;

    /// Symmetric exit from a scope started by `enter_domain`.
    ///
    /// # Safety
    /// Same as `restore`.
    unsafe fn exit_domain(saved: Self::SavedState);

    /// Enter a FRAME-closed scope (#4165 slice 4): allow `domain`
    /// read-write and the TCB key read-only (so the CPU can read
    /// the IDT/GDT/TSS to deliver a trap), deny FRAME. Returns
    /// `None` when this backend cannot express closure — PCID
    /// clones share FRAME slots by construction, and MTE has no
    /// per-key rights register (FRAME is untagged, so closure
    /// there is TCB tagging + TCF, not a rights flip). Only PKS
    /// implements it today. `None` is a refusal, never a silent
    /// FRAME-open scope.
    ///
    /// # Safety
    /// Same as `save`, plus the caller must not touch FRAME-keyed
    /// memory (including its stack) until the matching
    /// `exit_domain`, must keep interrupts masked until
    /// domain-keyed trap stacks are swapped into the TSS, and must
    /// gate on `narf_lib::boundary::FrameCloseGate` first.
    unsafe fn enter_domain_only(_domain: u8) -> Option<Self::SavedState> {
        None
    }

    /// Enter the IRQ-handler scope for `domain`: FRAME, the TCB
    /// key and `domain` reachable, every other domain denied.
    /// Returns `None` when this backend cannot express it (PCID:
    /// trap entry already lands on the FRAME clone and a handler
    /// clone switch would strip the interrupted user half; MTE:
    /// no rights register). `None` means the handler runs with
    /// the trap-entry rights, which the caller must not describe
    /// as handler scoping.
    ///
    /// # Safety
    /// Same as `save`. The caller runs on a FRAME/TCB-keyed stack
    /// (the hardirq stack) and restores with `exit_domain` before
    /// returning to the trap-entry rights.
    unsafe fn enter_irq_scope(_domain: u8) -> Option<Self::SavedState> {
        None
    }
}

/// The active architecture's `DomainPrimitive` implementation. Type
/// alias so consumers write `arch::Domain::save()` regardless of arch.
#[cfg(target_arch = "x86_64")]
pub type Domain = current::Pks;
#[cfg(target_arch = "aarch64")]
pub type Domain = current::Mte;

/// Spin-halt the current CPU forever. Used on panic and end-of-boot.
#[inline(always)]
pub fn halt_forever() -> ! {
    current::halt_forever()
}

/// 128-bit atomic compare-and-swap.
///
/// # Safety
/// `ptr` must be 16-byte aligned.
#[inline(always)]
pub unsafe fn cas128(ptr: *mut u128, old: u128, new: u128) -> Result<u128, u128> {
    // SAFETY: the operation upholds its documented invariant (see surrounding context).
    unsafe { current::cas128(ptr, old, new) }
}

/// Atomically replace a 4-byte instruction word. Used by `tracing/` for
/// runtime probe arming. Per-arch `asm.rs` implements the required
/// self-modifying-code synchronisation.
///
/// # Safety
/// `addr` must be 4-byte aligned and refer to memory that is both
/// writable and executable (typically a kernel-writable alias of the
/// probe site). On SMP NARF the caller must also arrange for every
/// other CPU to serialise before it next fetches the patched word —
/// Stage 3 is single-CPU, so the local flush is enough.
#[inline(always)]
pub unsafe fn patch_word(addr: *mut u32, new: u32) {
    // SAFETY: delegated to the per-arch helper; contract above.
    unsafe {
        current::patch_word(addr, new);
    }
}

/// ID of the CPU currently executing this code. Stage-2 single-CPU
/// returns `0`; Stage-3 AP bring-up replaces the body with a real
/// read (TPIDR_EL1 on aarch64, MSR GS-based on x86_64).
#[inline]
pub fn current_cpu_id() -> narf_lib::id::CpuId {
    narf_lib::id::CpuId::new(narf_arch_cpu_id() as u16)
}

/// Hook that `narf_lib::percpu` calls to avoid a dep cycle.
/// Reads the current logical CPU id via the per-arch `cpu`
/// module (RDTSCP/IA32_TSC_AUX on x86_64; MPIDR_EL1 lookup on
/// aarch64). Single-CPU today: returns 0 because the BSP's
/// per-CPU storage hasn't been populated with a non-zero id;
/// AP bring-up will start writing real ids.
#[unsafe(no_mangle)]
pub extern "Rust" fn narf_arch_cpu_id() -> usize {
    current::cpu::current_cpu() as usize
}

/// Halt until the next interrupt. On x86_64 falls back to `spin_loop`
/// when IRQs are masked (HLT would otherwise deadlock). On aarch64 uses
/// WFI, which wakes on IRQ regardless of mask state.
#[inline(always)]
pub fn halt_until_irq() {
    current::asm::halt_until_irq()
}

/// Whether IRQs are currently enabled on this CPU. Diagnostic only —
/// don't gate logic on the result; that races with concurrent IRQ
/// state changes.
#[inline(always)]
pub fn interrupts_enabled() -> bool {
    current::asm::interrupts_enabled()
}

/// Atomic enable-IRQs / halt / disable-IRQs primitive. Use from a
/// `cli; while !cond { idle_halt_then_disable() } sti` loop to
/// avoid the check-halt race in `halt_until_irq`. Mirrors Linux's
/// `default_idle` (sti;hlt;cli on x86) and the equivalent
/// DAIFClr;wfi;DAIFSet on aarch64.
///
/// # Safety
/// Caller must have IRQs DISABLED on entry; this returns with IRQs
/// DISABLED.
#[inline(always)]
pub unsafe fn idle_halt_then_disable() {
    // SAFETY: forwarded — caller upholds the IRQs-disabled
    // precondition.
    // SAFETY: Valid memory or trusted environment
    unsafe {
        current::asm::idle_halt_then_disable();
    }
}

/// End the kernel run with an exit code. Under QEMU this triggers a clean
/// VM exit; on real hardware / other VMMs it falls back to `halt_forever`.
/// `code == 0` is "normal success"; non-zero is "failure" — verification
/// harnesses map these to `cargo narf test test` pass/fail.
///
/// # Safety
/// Per-arch backend may touch a platform-specific exit device; see
/// `arch::current::exit_qemu` for the x86_64 implementation and the
/// aarch64 semihosting path.
pub unsafe fn exit_kernel(code: u32) -> ! {
    // SAFETY: backend owns the platform contract.
    unsafe { current::exit_qemu(code) }
}

/// Tell a hypervisor's exit device to end the virtual machine with `code`,
/// as [`exit_kernel`] does, and return where there is no such device.
///
/// # Safety
/// As [`exit_kernel`]: under a hypervisor with the device, the machine ends.
pub unsafe fn signal_exit(code: u32) {
    // SAFETY: forwarded caller contract.
    unsafe { current::signal_exit(code) }
}

/// Whether this is a QEMU guest (x86_64 CPUID signature; no aarch64
/// equivalent is claimed). QEMU-only fallbacks — the debug-exit
/// device, the guessed S5 encoding — are gated on this.
pub fn qemu_like() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        current::qemu_like()
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        false
    }
}

/// Disable interrupts on the current CPU. Stage 1 only — proper save/restore
/// typestate comes with `frame/`'s IRQ context token.
///
/// # Safety
/// Must be called at CPL=0 (kernel context). Masking interrupts must not be
/// allowed to deadlock the caller: it is responsible for re-enabling them and
/// for not blocking on an interrupt-driven event while they are masked.
#[inline(always)]
pub unsafe fn disable_interrupts() {
    // SAFETY: arch backend upholds the compiler_fence discipline from §4.
    unsafe { current::disable_interrupts() }
}

/// Enable interrupts on the current CPU.
///
/// # Safety
/// Must be called at CPL=0 with a valid IDT installed, and only from a context
/// where it is safe for interrupts to fire (no IRQ-unsafe lock held). At
/// Stage 1 the single-domain model makes the capability check vacuous.
#[inline(always)]
pub unsafe fn enable_interrupts() {
    // SAFETY: caller must hold the equivalent capability (Stage 3); Stage 1
    // has a single domain so the check is vacuous.
    // SAFETY: Valid memory or trusted environment
    unsafe { current::enable_interrupts() }
}
