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

use narf_arch::x86_64::cr::NARF_X86_NMI_GS_READY;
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
    /// Protection key of the stack `kernel_stack_top` names, or
    /// `u64::MAX` for an ordinary FRAME/TCB stack. Read in asm at
    /// `gs:[40]` by SYSCALL entry: its neutral FRAME+TCB rights
    /// must also allow the current stack's domain, or the first
    /// call push onto a domain-keyed task stack faults. Kept in
    /// sync by `set_kernel_stack_top`, the only retarget path.
    pub kernel_stack_domain: AtomicU64,
    /// Padding to 64-byte cache-line alignment.
    _pad: [u32; 4],
}

// Layout is load-bearing: the SYSCALL stub reads `gs:[8]` and the IRQ-stack
// shim reads `gs:[24]`/`gs:[32]`. Lock these offsets at compile time.
const _: () = assert!(core::mem::offset_of!(PerCpu, kernel_stack_top) == 8);
const _: () = assert!(core::mem::offset_of!(PerCpu, irq_stack_top) == 24);
const _: () = assert!(core::mem::offset_of!(PerCpu, hardirq_inuse) == 32);
const _: () = assert!(core::mem::offset_of!(PerCpu, kernel_stack_domain) == 40);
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
            kernel_stack_domain: AtomicU64::new(u64::MAX),
            _pad: [0; 4],
        }
    }
}

/// BSP instance, used for tests + Stage-4 single-CPU work. SMP
/// bring-up replaces this with a per-AP table.
static BSP_PERCPU: PerCpu = PerCpu::new(0);

/// MSR numbers we program at init.
const IA32_GS_BASE: u32 = 0xC0000101;
const IA32_KERNEL_GS_BASE: u32 = 0xC0000102;

/// Each CPU's kernel GS base, indexed by its logical id (IA32_TSC_AUX), for
/// `paranoid_trap` in `trap_entry.S`, the entry of the NMI, the #MC and a #DB
/// taken at CPL0 (Linux's FSGSBASE `paranoid_entry` reads `__per_cpu_offset`
/// the same way). "NMI" in the names below stands for all three.
///
/// An ordinary trap decides `swapgs` from the interrupted CS, which is wrong
/// for these in the windows where the CPU is at CPL0 with the user's GS
/// base live: the first instruction of `syscall_entry_x86_64`, and the
/// `swapgs; sysretq` / `swapgs; iretq` exit tails. The handler would then
/// read per-CPU state through a base the user chose (with FSGSBASE enabled,
/// any canonical value). `paranoid_trap` instead saves `IA32_GS_BASE`, loads
/// this CPU's entry from here and restores the saved base on exit, which is
/// right wherever the exception landed.
///
/// An entry is published after its CPU's TSC_AUX and GS base are both set;
/// a zero entry makes `paranoid_trap` fall back to the CS rule.
#[unsafe(no_mangle)]
static NARF_X86_NMI_KERNEL_GS: [AtomicU64; narf_lib::percpu::MAX_CPUS] =
    [const { AtomicU64::new(0) }; narf_lib::percpu::MAX_CPUS];

/// Bound for the TSC_AUX index into [`NARF_X86_NMI_KERNEL_GS`].
#[unsafe(no_mangle)]
static NARF_X86_NMI_KERNEL_GS_LEN: u64 = narf_lib::percpu::MAX_CPUS as u64;

/// Publish `cpu`'s kernel GS base for the NMI entry.
fn publish_nmi_kernel_gs(cpu: u32, addr: u64) {
    if let Some(slot) = NARF_X86_NMI_KERNEL_GS.get(cpu as usize) {
        slot.store(addr, Ordering::Release);
    }
}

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
    publish_nmi_kernel_gs(0, addr);
    if narf_arch::x86_64::cpu::rdtscp_supported() {
        // The BSP is CPU 0 and `current_cpu` reads that from TSC_AUX, which
        // nothing else writes on the BSP; firmware need not leave it zero.
        // SAFETY: RDTSCP support implies IA32_TSC_AUX; this is the BSP.
        unsafe { narf_arch::x86_64::cpu::set_current_cpu(0) };
        NARF_X86_NMI_GS_READY.store(1, Ordering::Release);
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
///
/// Returns the `(va, len)` of the dedicated page holding this AP's
/// GS block, for `FRAME_TCB` tagging by the caller once the APIC
/// is live (`tcb::tag_ap_block`), or `(0, 0)` when the dedicated
/// page could not be allocated and the block fell back to a heap
/// allocation sharing a slab page — the caller must then clear
/// the FRAME-close live verification, because an untagged GS
/// block is read/written by trap entry after widening but its
/// page cannot be keyed without keying its neighbours.
pub unsafe fn init_ap(cpu_id: u32, kernel_stack_top: u64, irq_stack_top: u64) -> (u64, u64) {
    // Dedicated page for the GS block: a 64-byte heap allocation
    // shares its slab page with neighbours, so the page could
    // never be tagged FRAME_TCB. A page-sized, page-aligned
    // allocation owns its page outright; it is leaked, never
    // freed, so the tag can never be reused under another key.
    let layout = core::alloc::Layout::from_size_align(4096, 4096).expect("page layout");
    // A CPU that was off has its page already.
    let own = NARF_X86_NMI_KERNEL_GS
        .get(cpu_id as usize)
        .map(|slot| slot.load(Ordering::Acquire))
        .filter(|addr| *addr != 0 && addr.is_multiple_of(4096));
    let page = match own {
        Some(addr) => addr as *mut u8,
        // SAFETY: layout is non-zero; null is handled by the fallback.
        None => unsafe { alloc::alloc::alloc_zeroed(layout) },
    };
    let (pc, tag_range): (&'static PerCpu, (u64, u64)) = if page.is_null() {
        (
            alloc::boxed::Box::leak(alloc::boxed::Box::new(PerCpu::new(cpu_id))),
            (0, 0),
        )
    } else {
        // SAFETY: a page that this CPU has for itself and good, and does not
        // use yet; PerCpu is 64 bytes at its base.
        let pc = unsafe {
            core::ptr::write(page.cast::<PerCpu>(), PerCpu::new(cpu_id));
            &*page.cast::<PerCpu>()
        };
        (pc, (page as u64, 4096))
    };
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
    // AP bring-up wrote TSC_AUX = `cpu_id` before this call (smp.rs).
    publish_nmi_kernel_gs(cpu_id, addr);
    tag_range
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
    // Publish the stack's protection key beside its top, so SYSCALL
    // entry can include it in its neutral rights (gs:[40]). `top`
    // is one past the stack end, so name the last word inside it.
    // A baseline/TCB/boot stack resolves to FRAME_TCB or `None`,
    // both already inside neutral FRAME+TCB rights.
    let domain = if top == 0 {
        u64::MAX
    } else {
        narf_memory::kstack::stack_domain(top - 8).map_or(u64::MAX, |d| u64::from(d.raw()))
    };
    // SAFETY: caller asserts kernel GS; gs:[8] is `kernel_stack_top`
    // and gs:[40] its domain. Plain stores are consistent with the
    // plain asm reads in syscall.rs (single-CPU producer/consumer —
    // no atomic needed). Domain first: an entry racing this
    // retarget on the same CPU cannot happen (IRQs/syscalls from
    // user mode only run once this CPU returns there), and either
    // order leaves a consistent pair by then.
    unsafe {
        core::arch::asm!("mov gs:[40], {d}", d = in(reg) domain, options(nostack, preserves_flags));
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
    let irq = narf_memory::kstack::CpuStack::Irq;
    match super::tcb::own_trap_stack(irq, 0, GUARDED_IRQ_STACK_BYTES) {
        Ok((_, stack_top)) => {
            // Linux top-8 convention, as `init_*`.
            let top = stack_top - 8;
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

/// Give this CPU the stack that it receives frames on
/// (`narf_memory::softirq_stack`), keyed like the interrupt stack: a driver's
/// scope can be in force when a frame comes. Without one the frames stay on the
/// stack of whoever hands them over. Call as [`guard_irq_stack`].
pub fn install_softirq_stack() {
    use narf_memory::softirq_stack::{install, SOFTIRQ_STACK_BYTES};
    match super::tcb::alloc_trap_stack(SOFTIRQ_STACK_BYTES) {
        Ok(stack) => install(stack),
        Err(e) => {
            use core::fmt::Write;
            let _ = writeln!(
                narf_console::Writer,
                "  kstack: no softirq stack for this CPU: {e:?}"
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

// ── NMI entry GS ─────────────────────────────────────────────────────

use narf_kernel_test::{kernel_test_in, TestResult};

/// `IA32_GS_BASE` as the test NMI handler saw it; 0 until it ran.
static NMI_GS_SEEN: AtomicU64 = AtomicU64::new(0);
/// Set only for the test's own NMI, so other NMIs leave the record alone.
static NMI_GS_ARMED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

fn record_nmi_gs(_cookie: u64) -> narf_interrupts::IrqStatus {
    if !NMI_GS_ARMED.load(Ordering::Acquire) {
        return narf_interrupts::IrqStatus::None;
    }
    // SAFETY: reads IA32_GS_BASE — always legal at CPL=0.
    NMI_GS_SEEN.store(unsafe { msr::rdmsr(IA32_GS_BASE) }, Ordering::Release);
    narf_interrupts::IrqStatus::Handled
}

/// An NMI landing at CPL0 while a user GS base is live (the first
/// instruction of `syscall_entry_x86_64`, or between an exit `swapgs` and
/// `sysretq`) runs its handler on this CPU's kernel GS base, and returns
/// with the interrupted base back in place. The CS rule this replaces ran
/// the handler on the user's base (the first check); the second guards the
/// restore that the new exit path performs.
fn smoke_x86_64_nmi_entry_loads_kernel_gs() -> TestResult {
    if NARF_X86_NMI_GS_READY.load(Ordering::Acquire) == 0 {
        return TestResult::Skip("no RDTSCP");
    }
    let Some(handler) = narf_interrupts::add_nmi_handler(record_nmi_gs, 0) else {
        return TestResult::Skip("NMI handler chain full");
    };
    // A canonical user address, as `arch_prctl(ARCH_SET_GS)` could set.
    const USER_GS: u64 = 0x0000_7f00_dead_0000;
    const SPIN_CYCLES: u64 = 4_000_000_000;
    let (kernel, seen, after) = narf_lib::sync::without_interrupts(|| {
        // SAFETY: reads IA32_GS_BASE — always legal at CPL=0.
        let kernel = unsafe { msr::rdmsr(IA32_GS_BASE) };
        // SAFETY: the LAPIC is up before kernel tests run.
        let apic = unsafe { narf_interrupts::x86_64::apic::apic_id() };
        NMI_GS_SEEN.store(0, Ordering::Relaxed);
        NMI_GS_ARMED.store(true, Ordering::Release);
        // From here until the restore nothing may use GS: only statics,
        // MSRs, the TSC and the APIC are touched, with IRQs masked.
        // SAFETY: USER_GS is canonical; the kernel base is put back below.
        unsafe { msr::wrmsr(IA32_GS_BASE, USER_GS) };
        // SAFETY: an NMI to this CPU's own APIC.
        unsafe { narf_interrupts::x86_64::apic::send_nmi_ipi(apic) };
        // SAFETY: RDTSC is always available at CPL=0.
        let start = unsafe { core::arch::x86_64::_rdtsc() };
        while NMI_GS_SEEN.load(Ordering::Acquire) == 0
            // SAFETY: as above.
            && unsafe { core::arch::x86_64::_rdtsc() }.wrapping_sub(start) < SPIN_CYCLES
        {
            core::hint::spin_loop();
        }
        // SAFETY: reads IA32_GS_BASE — always legal at CPL=0.
        let after = unsafe { msr::rdmsr(IA32_GS_BASE) };
        // SAFETY: restores the kernel base read above.
        unsafe { msr::wrmsr(IA32_GS_BASE, kernel) };
        NMI_GS_ARMED.store(false, Ordering::Release);
        (kernel, NMI_GS_SEEN.load(Ordering::Acquire), after)
    });
    narf_interrupts::remove_nmi_handler(handler);
    if seen == 0 {
        return TestResult::Fail("the self-NMI was not delivered");
    }
    if seen != kernel {
        return TestResult::Fail("the NMI handler ran on the interrupted (user) GS base");
    }
    if after != USER_GS {
        return TestResult::Fail("the NMI exit did not restore the interrupted GS base");
    }
    TestResult::Pass
}
kernel_test_in!("frame/x86_64", smoke_x86_64_nmi_entry_loads_kernel_gs);

/// Ranges read pre-widening by trap entry / GS block, for TCB tagging.
pub fn tcb_ranges() -> [(&'static str, u64, u64); 4] {
    [
        (
            "BSP GS block",
            core::ptr::addr_of!(BSP_PERCPU) as u64,
            core::mem::size_of::<PerCpu>() as u64,
        ),
        (
            "NMI kernel GS",
            core::ptr::addr_of!(NARF_X86_NMI_KERNEL_GS) as u64,
            core::mem::size_of_val(&NARF_X86_NMI_KERNEL_GS) as u64,
        ),
        (
            "NMI GS len",
            core::ptr::addr_of!(NARF_X86_NMI_KERNEL_GS_LEN) as u64,
            8,
        ),
        (
            "NMI GS ready",
            core::ptr::addr_of!(NARF_X86_NMI_GS_READY) as u64,
            8,
        ),
    ]
}
