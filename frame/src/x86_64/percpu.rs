// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Per-CPU kernel storage + swapgs setup.
//!
//! The `syscall` instruction and user→kernel interrupts all arrive
//! with GS unchanged from user state — the kernel needs its own
//! per-CPU data pointer on each trap to find things like
//! "what's the current task's kernel stack?". x86_64 handles this
//! with `IA32_KERNEL_GS_BASE`: on trap entry the kernel issues
//! `swapgs`, which exchanges the current `GS.base` with the
//! contents of `IA32_KERNEL_GS_BASE`. After `swapgs`:
//! - `GS.base` points at this `PerCpu` struct
//! - `IA32_KERNEL_GS_BASE` holds whatever the user had in GS
//!
//! Before `iretq` / `sysret`-to-user the kernel issues another
//! `swapgs` to restore the user's GS.
//!
//! Stage-4 structural: one `PerCpu` struct, BSP-only. SMP bring-up
//! will allocate a separate `PerCpu` per AP and set each AP's
//! `IA32_KERNEL_GS_BASE` to its own instance.

use core::sync::atomic::{AtomicU64, Ordering};

use narf_arch::x86_64::msr;

/// Per-CPU kernel-side storage. Field 0 *must* be `kernel_rsp_save`
/// because the SYSCALL entry stub (landing later) reads it at `gs:0`
/// to find the kernel stack. Layout is load-bearing.
#[repr(C)]
#[derive(Debug)]
pub struct PerCpu {
    /// Scratch slot the trap entry uses to save the user RSP while
    /// it switches to the kernel stack from `gs:kernel_stack_top`.
    pub user_rsp_save: AtomicU64,
    /// Top of the kernel stack for the currently-running task.
    /// Mirror of `TSS.rsp0` for the SYSCALL entry (which bypasses
    /// the TSS-triggered stack swap and has to look it up itself).
    pub kernel_stack_top: AtomicU64,
    /// Identity: which CPU this instance describes. BSP = 0.
    pub cpu_id: u32,
    /// Pad so `irq_stack_top` lands at offset 24 (`gs:[24]`).
    _pad0: u32,
    /// Top (minus 8, Linux convention) of this CPU's dedicated hardirq
    /// stack. The IRQ-dispatch body (`on_irq` + EOI — incl. the timer-
    /// wheel drain) is switched onto this stack so it never runs on the
    /// interrupted task's own kernel stack (Linux `call_on_irqstack`).
    /// Read in asm at `gs:[24]`.
    pub irq_stack_top: AtomicU64,
    /// Nesting guard: non-zero while the CPU is already running on its
    /// hardirq stack, so a (future) nested IRQ runs on the current stack
    /// instead of re-switching and clobbering the saved-RSP slot. Read /
    /// written in asm at `gs:[32]`. Single-CPU producer/consumer (IF=0 in
    /// the dispatch window), same discipline as `kernel_stack_top`.
    pub hardirq_inuse: AtomicU64,
    /// Padding to 64-byte cache-line alignment.
    _pad: [u32; 6],
}

// Layout is load-bearing: the SYSCALL stub reads `gs:[8]` and the IRQ-stack
// shim reads `gs:[24]`/`gs:[32]`. Lock these offsets at compile time.
const _: () = assert!(core::mem::offset_of!(PerCpu, kernel_stack_top) == 8);
const _: () = assert!(core::mem::offset_of!(PerCpu, irq_stack_top) == 24);
const _: () = assert!(core::mem::offset_of!(PerCpu, hardirq_inuse) == 32);
const _: () = assert!(core::mem::size_of::<PerCpu>() == 64);

impl PerCpu {
    pub const fn new(cpu_id: u32) -> Self {
        Self {
            user_rsp_save: AtomicU64::new(0),
            kernel_stack_top: AtomicU64::new(0),
            cpu_id,
            _pad0: 0,
            irq_stack_top: AtomicU64::new(0),
            hardirq_inuse: AtomicU64::new(0),
            _pad: [0; 6],
        }
    }
}

/// BSP instance, used for tests + Stage-4 single-CPU work. SMP
/// bring-up replaces this with a per-AP table.
static BSP_PERCPU: PerCpu = PerCpu::new(0);

/// MSR numbers we program at init.
const IA32_GS_BASE: u32 = 0xC0000101;
const IA32_KERNEL_GS_BASE: u32 = 0xC0000102;

/// Initialise per-CPU state for the BSP.
///
/// After this:
/// - `GS.base` = &BSP_PERCPU (kernel uses this directly — no
///   `swapgs` required from kernel-mode code paths).
/// - `IA32_KERNEL_GS_BASE` = 0 (set to the user's desired GS.base
///   when a user task is scheduled; until real user mode runs, 0
///   is the structural sentinel).
/// - `BSP_PERCPU.kernel_stack_top` mirrors `TSS.rsp0` so the
///   Stage-4 SYSCALL stub (landing later) can read the kernel
///   stack pointer from `gs:8`.
///
/// # Safety
/// Must run once on the BSP after `gdt::init` has installed
/// `TSS.rsp0`.
pub unsafe fn init_bsp() {
    let addr = core::ptr::addr_of!(BSP_PERCPU) as u64;

    // Mirror TSS.rsp0 into `PerCpu.kernel_stack_top`.
    BSP_PERCPU
        .kernel_stack_top
        .store(super::gdt::kernel_rsp0(), Ordering::Release);

    // Publish this CPU's hardirq stack top (minus 8, Linux convention) so the
    // IRQ-dispatch shim can switch onto it via `gs:[24]`.
    BSP_PERCPU
        .irq_stack_top
        .store(super::gdt::bsp_irq_stack_top() - 8, Ordering::Release);

    // SAFETY: writing GS_BASE and KERNEL_GS_BASE at CPL=0 is a
    // documented operation. `msr::wrmsr` carries the
    // `compiler_fence(SeqCst)` pair from arch/ §4.
    // SAFETY: Valid memory or trusted environment
    unsafe {
        msr::wrmsr(IA32_GS_BASE, addr);
        msr::wrmsr(IA32_KERNEL_GS_BASE, 0);
    }
}

/// Initialise per-CPU state for an application processor (AP).
///
/// Allocates this AP's own `PerCpu` (leaked — lives for the lifetime
/// of the system) and programs:
/// - `IA32_GS_BASE` = &PerCpu (kernel-mode GS; the user-entry
///   `swapgs` stashes it into `IA32_KERNEL_GS_BASE` so the trap path
///   recovers it after a user→kernel `swapgs`).
/// - `PerCpu.kernel_stack_top` = `kernel_stack_top` (the SYSCALL
///   entry stub reads this at `gs:8`; must match this AP's
///   `TSS.rsp0`).
/// - `IA32_KERNEL_GS_BASE` = 0 (set to the user's desired GS.base
///   when a user task is scheduled on this CPU).
///
/// # Safety
/// Must run once per AP, in kernel mode, after `gdt::init_ap` has
/// installed this AP's TSS *and reloaded `gs`* (which zeroes GS.base —
/// this call restores it). `kernel_stack_top` must be the top of this
/// AP's `rsp0` stack as returned by `gdt::init_ap`.
pub unsafe fn init_ap(cpu_id: u32, kernel_stack_top: u64, irq_stack_top: u64) {
    let pc: &'static PerCpu = alloc::boxed::Box::leak(alloc::boxed::Box::new(PerCpu::new(cpu_id)));
    pc.kernel_stack_top
        .store(kernel_stack_top, Ordering::Release);
    // This AP's own hardirq stack top (minus 8) — read at `gs:[24]`.
    pc.irq_stack_top.store(irq_stack_top - 8, Ordering::Release);
    let addr = pc as *const PerCpu as u64;

    // SAFETY: writing GS_BASE / KERNEL_GS_BASE at CPL=0 is always
    // legal; `addr` points at this AP's own leaked PerCpu.
    unsafe {
        msr::wrmsr(IA32_GS_BASE, addr);
        msr::wrmsr(IA32_KERNEL_GS_BASE, 0);
    }
}

/// Current per-CPU address (reads `IA32_GS_BASE`).
///
/// Diagnostic: kernel code paths that genuinely need per-CPU state
/// will eventually go through a `current_cpu()` helper that uses
/// `gs:offset` loads directly; this reader is for tests.
pub fn current_gs_base() -> u64 {
    // SAFETY: reads IA32_GS_BASE — always legal at CPL=0.
    unsafe { msr::rdmsr(IA32_GS_BASE) }
}

/// Reader for `IA32_KERNEL_GS_BASE`. Test/diagnostic only.
pub fn current_kernel_gs_base() -> u64 {
    // SAFETY: reads IA32_KERNEL_GS_BASE — always legal at CPL=0.
    unsafe { msr::rdmsr(IA32_KERNEL_GS_BASE) }
}

/// Update `IA32_KERNEL_GS_BASE` to the value a future user task
/// will see in GS.base on its first iretq. The scheduler calls
/// this as part of spawning a user task (Stage-4+).
///
/// # Safety
/// Only valid from CPL=0 in a non-preemptible section.
pub unsafe fn set_kernel_gs_base(user_gs: u64) {
    // SAFETY: documented MSR write.
    unsafe {
        msr::wrmsr(IA32_KERNEL_GS_BASE, user_gs);
    }
}

/// Address of the BSP's PerCpu struct — exposed for tests that
/// want to confirm `GS.base` matches after `init_bsp`.
pub fn bsp_percpu_addr() -> u64 {
    core::ptr::addr_of!(BSP_PERCPU) as u64
}

/// Retarget this CPU's SYSCALL kernel-stack top — the `gs:[8]` value that
/// `syscall_entry_x86_64` loads into RSP on a `syscall` from user mode
/// (`PerCpu.kernel_stack_top`, offset 8). The scheduler points this at the
/// currently-running user task's OWN kernel stack so a syscall from that task
/// lands on the task's stack (paired with `gdt::set_kernel_rsp0` for the
/// interrupt/trap path). Per-CPU: write only from the running CPU at CPL=0
/// with the kernel GS active (a single `mov gs:[8]`, matching the read side).
///
/// # Safety
/// CPL=0 with kernel GS.base loaded (the swapgs'd state every scheduler path
/// runs in). The store is to this CPU's own `PerCpu`; no cross-CPU reader.
#[inline]
pub unsafe fn set_kernel_stack_top(top: u64) {
    // SAFETY: caller asserts kernel GS; gs:[8] is `kernel_stack_top`. A plain
    // store is consistent with the plain `mov rsp, gs:[8]` read in syscall.rs
    // (single-CPU producer/consumer — no atomic needed).
    unsafe {
        core::arch::asm!("mov gs:[8], {t}", t = in(reg) top, options(nostack, preserves_flags));
    }
}

/// Move this CPU's hardirq stack onto a guarded `KernelStack` (Linux maps IRQ
/// stacks with guard pages too: `map_irq_stack` under `CONFIG_VMAP_STACK`), so
/// an overflowing IRQ body faults on the guard and is reported by #DF instead
/// of writing into whatever sits below the boot-time static / per-AP block
/// stack. That boot-time stack stays the fallback until this runs (the
/// kernel-stack slot is reserved only after the per-CPU block is up).
///
/// Call from task/boot context on the CPU itself (never from its IRQ body):
/// the single `gs:[24]` store is atomic with respect to this CPU's IRQs, and
/// an IRQ already in flight is not on the stack being replaced.
pub fn guard_irq_stack() {
    const GUARDED_IRQ_STACK_BYTES: usize = 16 * 1024;
    match narf_memory::kstack::KernelStack::alloc(GUARDED_IRQ_STACK_BYTES) {
        Ok(stack) => {
            let top = stack.top() - 8; // Linux top-8 convention, as `init_*`
            core::mem::forget(stack); // per-CPU, lives as long as the CPU
                                      // SAFETY: CPL0 with kernel GS (boot / AP bring-up); gs:[24] is
                                      // `irq_stack_top`, read only by this CPU's IRQ shim.
            unsafe {
                core::arch::asm!("mov gs:[24], {t}", t = in(reg) top, options(nostack, preserves_flags));
            }
        }
        Err(e) => {
            use core::fmt::Write;
            let _ = writeln!(
                narf_console::Writer,
                "  kstack: hardirq stack stays unguarded on this CPU: {e:?}"
            );
        }
    }
}

/// This CPU's current SYSCALL kernel-stack top (`gs:[8]`). Diagnostic / for
/// restoring the per-CPU baseline on switch-out.
#[inline]
pub fn kernel_stack_top() -> u64 {
    let top: u64;
    // SAFETY: reads gs:[8] at CPL=0 with kernel GS — always defined.
    unsafe {
        core::arch::asm!("mov {t}, gs:[8]", t = out(reg) top, options(nostack, preserves_flags, readonly));
    }
    top
}
