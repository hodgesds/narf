// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! x86_64 SMP bring-up via INIT-SIPI-SIPI.
//!
//! `start_aps()` mirrors the aarch64 PSCI flow but for x86_64:
//!   1. Copy the AP trampoline blob to physical 0x8000 (the SIPI
//!      vector page) and patch its parameter block with CR3, the
//!      BSP-built GDT, the per-AP stack table, and the Rust entry
//!      pointer.
//!   2. For each AP (logical id 1..cpu_count, APIC ID from the
//!      MADT-derived map): allocate a stack, slot it into
//!      AP_STACKS[logical] with the APIC ID in AP_APIC_IDS[logical],
//!      send INIT, sleep ≥10 ms, send SIPI,
//!      sleep ≥200 µs, send a second SIPI (Intel SDM §10.4.4.1
//!      universal-startup pattern).
//!   3. Spin until each AP marks itself online via
//!      `narf_lib::smp::mark_online`.
//!
//! AP entry path: `_ap_trampoline_start` (real mode) → patched-CR3
//! load → long mode → the AP looks its APIC ID up in `AP_APIC_IDS` →
//! `_ap_start_rust(logical_id)`. The trampoline
//! lives in `.text.ap_trampoline` and is copied to phys 0x8000 at
//! runtime — the BSP's identity mapping covers the first 1 GiB so
//! both source and destination are reachable.

use core::arch::asm;
use core::sync::atomic::{compiler_fence, Ordering};

use core::fmt::Write;
use narf_console::Writer;

use narf_memory::alloc_pages_on;
use narf_scheduler::cpu_lifecycle::{set_physical_hooks, HotPlugError, PhysicalHooks};

/// Where the AP trampoline lives at runtime. SIPI vector = 0x08
/// → linear address 0x8000.
const TRAMPOLINE_PHYS: u64 = 0x0000_8000;

/// The low identity map is NX apart from the kernel image's text and one
/// window carved out for exactly this blob. If the two constants ever drift
/// apart the APs fetch from an NX page after `mov cr0` and die with no console
/// and no IDT, so tie them together at compile time.
const _: () = assert!(TRAMPOLINE_PHYS == narf_memory::mmu::AP_TRAMPOLINE_EXEC_BASE);

/// SIPI vector-page byte (vector_page << 12 = TRAMPOLINE_PHYS).
const SIPI_VECTOR_PAGE: u8 = (TRAMPOLINE_PHYS >> 12) as u8;

/// Per-AP stack-top table, indexed by logical CPU id. Each entry is the
/// virtual address of the top of the AP's kernel stack; 0 = none, and the
/// trampoline halts an AP that finds 0.
#[unsafe(no_mangle)]
static mut AP_STACKS: [u64; narf_lib::percpu::MAX_CPUS] = [0u64; narf_lib::percpu::MAX_CPUS];

/// The APIC ID of each AP the trampoline may start, by logical id
/// (`u32::MAX`: none). The trampoline runs before the AP knows its
/// logical id: it reads its full APIC ID and takes the index of the entry
/// that matches (Linux `cpuid_to_apicid[]`). Indexing a table by APIC ID
/// instead would need a slot per ID up to the highest, which sparse
/// topologies put far past the CPU count.
#[unsafe(no_mangle)]
static mut AP_APIC_IDS: [u32; narf_lib::percpu::MAX_CPUS] = [u32::MAX; narf_lib::percpu::MAX_CPUS];

/// AP kernel stack order. An AP runs the full executor (`run_until_empty`
/// → dispatch → trap/IPI handling, and under the `user-task-smp` feature
/// also AS activate → setjmp → `enter_user_mode` → the deep longjmp-return
/// path), which overflows a 4 KiB stack and corrupts adjacent state — so
/// it needs a larger, contiguous stack (order-4 = 16 frames = 64 KiB).
/// This is unconditional: any AP that runs the executor and takes
/// concurrent traps/IPIs needs the depth, independent of whether user
/// tasks are scheduled on it.
const AP_STACK_ORDER: u8 = 4;
const AP_STACK_PAGES: usize = 1 << AP_STACK_ORDER;

extern "C" {
    static _ap_trampoline_start: u8;
    static _ap_trampoline_end: u8;
    /// Patched parameters inside the trampoline (linker symbols
    /// pointing into `.text.ap_trampoline`).
    static mut ap_param_cr3: u64;
    static mut ap_param_stacks: u64;
    static mut ap_param_apic_ids: u64;
    static mut ap_param_ncpus: u32;
    static mut ap_param_rust_entry: u64;
}

/// Copy the trampoline blob to phys 0x8000 and patch its parameter
/// block. Idempotent — repeated calls overwrite the same memory.
///
/// # Safety
/// - BSP, post-paging.
/// - The first 1 GiB is identity-mapped (BSP's boot.S sets this up).
///
/// The CR3 the trampoline hands the APs, recorded at the first install.
static AP_CR3: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

unsafe fn install_trampoline() {
    // Source: kernel high-half virt of the trampoline.
    let src = core::ptr::addr_of!(_ap_trampoline_start);
    let end = core::ptr::addr_of!(_ap_trampoline_end);
    // SAFETY: both symbols are within the same .text section so
    // pointer subtraction is sound.
    // SAFETY: Valid memory or trusted environment
    let len = unsafe { end.offset_from(src) } as usize;

    // The low identity map is NX apart from two windows, one of which is
    // exactly `[AP_TRAMPOLINE_EXEC_BASE, +AP_TRAMPOLINE_EXEC_LEN)`
    // (`memory/src/x86_64/mmu.rs`). A blob that outgrew that window would
    // land its tail on an NX page and the AP would take an unrecoverable
    // instruction-fetch fault somewhere between `mov cr0` and the far jump —
    // on a CPU with no console and no IDT. Fail here instead, where there is
    // still a serial port.
    assert!(
        (len as u64) <= narf_memory::mmu::AP_TRAMPOLINE_EXEC_LEN,
        "AP trampoline blob outgrew the executable identity window"
    );

    // Dest: phys 0x8000, through the direct map. The low identity map
    // holds only the trampoline's executable window, and a hibernation
    // image's page table (a domain clone) need not map it writable, so
    // writes go through the direct map, which every kernel table maps.
    let dst = narf_memory::PhysAddr::new(TRAMPOLINE_PHYS).kernel_mut_ptr::<u8>();

    // SAFETY: src/dst are well-formed and non-overlapping (src is
    // in the kernel high half, dst is at low phys 0x8000).
    // SAFETY: Valid memory or trusted environment
    unsafe {
        core::ptr::copy_nonoverlapping(src, dst, len);
    }

    // Patch the param block in the *runtime* trampoline at
    // TRAMPOLINE_PHYS. We compute (kernel symbol offset within
    // .text.ap_trampoline) once per param and apply the same offset
    // to the runtime copy.
    let trampoline_kernel_base = src as u64;
    let phys_addr = |kern_sym: u64| -> u64 {
        narf_memory::PhysAddr::new(TRAMPOLINE_PHYS + (kern_sym - trampoline_kernel_base))
            .kernel_mut_ptr::<u8>() as u64
    };

    // SAFETY: writes target identity-mapped phys 0x8000+; the BSP's
    // 1 GiB identity mapping covers the trampoline page as RW.
    // SAFETY: Valid memory or trusted environment
    unsafe {
        // CR3: the PML4 the APs first booted with, read on the first
        // install. It maps the trampoline window executable. A later
        // restart (after hibernation) may run under a domain clone that
        // does not, so it reuses that one.
        let mut cr3 = AP_CR3.load(Ordering::Acquire);
        if cr3 == 0 {
            asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack, preserves_flags));
            AP_CR3.store(cr3, Ordering::Release);
        }
        let p_cr3 = phys_addr(core::ptr::addr_of!(ap_param_cr3) as u64);
        (p_cr3 as *mut u64).write_unaligned(cr3);
        // The trampoline carries its own GDT (including a 64-bit code
        // descriptor at 0x08), so nothing here has to hand the AP the
        // kernel GDT's physical address any more.

        // AP_STACKS array virt addr.
        let p_stk = phys_addr(core::ptr::addr_of!(ap_param_stacks) as u64);
        (p_stk as *mut u64).write_unaligned(core::ptr::addr_of!(AP_STACKS) as u64);

        // AP_APIC_IDS array virt addr and length.
        let p_ids = phys_addr(core::ptr::addr_of!(ap_param_apic_ids) as u64);
        (p_ids as *mut u64).write_unaligned(core::ptr::addr_of!(AP_APIC_IDS) as u64);
        let p_n = phys_addr(core::ptr::addr_of!(ap_param_ncpus) as u64);
        (p_n as *mut u32).write_unaligned(narf_lib::percpu::MAX_CPUS as u32);

        // Rust entry pointer.
        let p_rs = phys_addr(core::ptr::addr_of!(ap_param_rust_entry) as u64);
        (p_rs as *mut u64).write_unaligned(_ap_start_rust as usize as u64);
    }

    compiler_fence(Ordering::SeqCst);
}

/// AP entry from the trampoline. Runs in 64-bit long mode with the
/// kernel's CR3, GDT, and stack already loaded; IDT not yet loaded.
/// `logical` was placed in RDI by the trampoline: the index of this AP's
/// APIC ID in [`AP_APIC_IDS`], where `start_aps` recorded the CPU's
/// logical id from the MADT-derived map.
#[unsafe(no_mangle)]
pub extern "C" fn _ap_start_rust(logical: u64) -> ! {
    let id = logical as u32;

    // 1. Set IA32_TSC_AUX so current_cpu() returns the logical id.
    // SAFETY: per-CPU one-shot during bring-up.
    unsafe {
        narf_arch::x86_64::cpu::set_current_cpu(id);
    }

    // 1.05 Mirror the BSP's domain-enforcer CR4 bits BEFORE the IDT
    //     goes live on this AP. The trap prefix tests this CPU's
    //     cached CR4.PKS/PCIDE to decide whether to neutralise rights:
    //     with the IDT loaded but CR4.PKS not yet mirrored, an errata
    //     #GP probe (step 1b) or an NMI would take the prefix's
    //     IA32_PKRS path on a CPU where the MSR does not exist yet —
    //     #GP inside the prefix, recursively. Arming here also means
    //     every later write_cr4 on this AP read-modify-writes from a
    //     value that already carries the bits, so the per-CPU cache
    //     never reports a running CPU as un-enforced. The trampoline
    //     stack is direct-map FRAME memory, which neutral rights
    //     allow. PCIDE first (its CR3 cleanup must precede any
    //     PCID-tagged root); a CPU that declines PCIDE simply never
    //     sets the bit and its prefix skips the CR3 neutralisation.
    // SAFETY: CPL=0, IRQs masked, TSC_AUX just programmed above so
    // write_cr4 records this CPU's cache slot; CPUID gating for PKS
    // already happened on the BSP (backend selection), and
    // enable_pcide CPUID-gates itself. CR3 low bits are the
    // trampoline's clean PML4 phys.
    unsafe {
        narf_arch::x86_64::pcid::enable_pcide();
        if narf_arch::effective_backend() == narf_arch::DomainBackend::Pks {
            let cr4 = narf_arch::x86_64::cr::read_cr4();
            narf_arch::x86_64::cr::write_cr4(cr4 | narf_arch::x86_64::cr::CR4_PKS);
            narf_arch::x86_64::msr::wrmsr(
                narf_arch::x86_64::msr::IA32_PKRS,
                narf_arch::x86_64::pks::pkrs_for_neutral_frame(),
            );
        }
    }

    // 1.1 CR0.WP is per-CPU state: an AP that skipped this would keep
    //     ignoring read-only kernel mappings, so a BPF prog pack sealed by the
    //     BSP would still be writable from here. Set it before anything else
    //     on this AP runs. The BSP's twin is in `bare_main` right after the
    //     MMU handoff.
    // SAFETY: CPL=0, during this AP's own bring-up.
    unsafe {
        narf_memory::text_poke::enable_write_protect();
    }

    // 1.5 Load the BSP-built IDT *before* any per-silicon errata. The errata
    //     apply path writes AMD DE_CFG chicken bits via `wrmsr_or_gp`, a
    //     recoverable write that arms a per-CPU #GP probe (keyed by
    //     `current_cpu()` — hence after `set_current_cpu` above) and relies on
    //     the #GP vectoring to the trap handler to recover. Under KVM the
    //     DE_CFG write #GPs; without a live IDT that fault is uncatchable and
    //     the AP triple-faults — and QEMU's `-no-reboot` then freezes the
    //     entire VM (BSP included), wedging SMP bring-up. The BSP avoids this
    //     by running `init_traps` long before errata; mirror that order here.
    // SAFETY: BSP populated IDT during init_traps; per-CPU IDTR load is
    // required even when entries are shared.
    unsafe {
        super::idt::load_idtr_ap();
    }

    // 1.6 PAT is per logical processor. Program the layout the boot CPU
    //     chose (Linux `cache_ap_init` -> `pat_cpu_init`) before this AP can
    //     touch any mapping: the page tables are shared, so an AP left on the
    //     reset layout would decode PWT=1 as WT where its peers decode WC,
    //     aliasing one page under two memory types. After the IDT load so
    //     the recoverable WRMSR can take its #GP. Linux panics when the boot
    //     CPU enabled PAT and an AP cannot take it; NARF keeps that AP
    //     offline instead, as it does for a speculation-control failure.
    // SAFETY: CPL=0, IRQs masked, this AP has run no scheduler work yet.
    if unsafe { narf_arch::x86_64::pat::cpu_init() }.is_err() {
        narf_arch::halt_forever();
    }

    // 1a. Record this AP's hybrid CPU type. Order matters: must
    //     come after set_current_cpu (so the slot index is right
    //     even if a future revision changes how the slot is
    //     keyed) and before any code that might want to consult
    //     CPU_TYPES[id]. CPUID leaf 0x1A is per-LP, so each AP
    //     reads its own value — the BSP's reading wouldn't apply.
    //     On non-hybrid silicon (AMD, pre-Alder-Lake Intel) the
    //     leaf is undefined and reads zero, which decodes to
    //     CpuType::Unknown.
    // SAFETY: CPUID at CPL=0 is always legal.
    unsafe {
        let raw = narf_arch::x86_64::cpuid::read_hybrid_cpu_type();
        narf_lib::percpu::set_cpu_type(id, narf_lib::percpu::CpuType::from_raw(raw));
    }

    // 1b. Apply per-silicon errata on this AP. Same table as the
    //     BSP — chicken bits like AMD DE_CFG[9] / [14] are
    //     per-core MSRs, not core-cluster-shared, so each AP
    //     needs the write itself. SAFETY: CPL=0; per-entry SAFETY
    //     notes apply.
    // SAFETY: Valid memory or trusted environment
    unsafe {
        let _ = narf_arch::x86_64::errata::apply_for_current_cpu();
    }

    // 1c. KVM steal-time registration for this vCPU: enables the
    //     preempted-vCPU TLB-flush elision (`kvm_pv::try_flush_preempted`)
    //     to see THIS CPU's preempted byte. Signature/feature-gated no-op
    //     elsewhere; the frame allocator is live well before APs start.
    narf_memory::kvm_pv::register_steal_time_current_cpu();
    // 1d. KVM kvmclock registration for this vCPU (#3549): the
    //     per-CPU pvclock area, feature-gated no-op off KVM.
    narf_memory::kvm_pv::register_kvmclock_current_cpu();

    // Speculation controls are per-CPU state. Apply the protected policy
    // here before this AP can run scheduler work.
    // SAFETY: CPL0, IRQs masked, and this AP is not yet online.
    let speculation_state = unsafe {
        narf_arch::speculation::configure_current_cpu(narf_arch::speculation::Policy::Protected)
    };
    if speculation_state == narf_arch::speculation::State::Failed {
        narf_arch::halt_forever();
    }

    // 2a. Per-CPU user-mode entry setup (only when user-task SMP is
    //     built — otherwise APs run kernel tasks only and need none of
    //     it, and skipping it avoids the per-AP GDT/TSS heap blocks
    //     that add boot-time buddy pressure). Each AP gets its OWN
    //     GDT+TSS so a user→kernel trap (page fault, timer preemption,
    //     IST fault) lands on this CPU's kernel stack — the BSP's
    //     shared TSS.rsp0 would corrupt under two CPUs trapping
    //     concurrently. Then a per-AP PerCpu (so the SYSCALL stub's
    //     `gs:8` kernel-stack lookup resolves per-CPU) and the SYSCALL
    //     MSRs (LSTAR/STAR/FMASK/EFER.SCE — programmed per-CPU).
    //     Without this an AP cannot run user tasks: a `syscall` would
    //     #UD or jump to a stale LSTAR, and a fault would triple-fault
    //     on a null TR. Order mirrors the BSP `init_traps`: gdt →
    //     percpu → syscall (gdt::init_ap reloads `gs`, zeroing
    //     GS.base, so percpu::init_ap must follow to restore the
    //     per-CPU pointer). IRQs are still masked here (enabled at
    //     step 4b), so the LGDT/LTR window can't be interrupted before
    //     TR is valid.
    // SAFETY: kernel mode, IRQs masked, global allocator up (heap was
    // promoted to slab before start_aps); runs once each time an AP starts.
    //
    // UNCONDITIONAL: per-CPU GDT/TSS/rsp0 + the IST stacks, the GS.base
    // PerCpu pointer, EFER.NXE, and the CR4/SSE/XSAVE parity bits are all
    // hardware per-CPU state required for an AP to take traps/IRQs/IPIs
    // correctly and concurrently with other CPUs — NOT a function of whether
    // user tasks are scheduled here. Sharing the BSP's TSS/IST is always a
    // latent corruption bug (two CPUs' trap frames collide on one stack), and
    // skipping OSXSAVE crashes the AP on its first `xsetbv`. The user-task
    // feature only gates *runtime* migration + the syscall IRQ window.
    // Deferred TCB tagging range from init_ap; tagged below after APIC
    // init, so it must outlive the setup block.
    let ap_block;
    let ap_gs_block;
    // SAFETY: kernel mode with IRQs still masked, the global allocator
    // is up, and this runs before the AP goes online, once for each start,
    // so the per-CPU GDT/TSS, percpu, syscall, and CR4/EFER setup below
    // races nothing on this CPU.
    unsafe {
        let (rsp0_top, irq_top, block, block_len) = super::gdt::init_ap();
        ap_block = (block, block_len);
        ap_gs_block = super::percpu::init_ap(id, rsp0_top, irq_top);
        super::percpu::guard_irq_stack();
        super::percpu::install_softirq_stack();
        super::gdt::guard_ist_stacks();
        super::gdt::guard_rsp0_stack();
        super::syscall::enable();
        // EFER.NXE — the BSP sets this in bare_main before userspace;
        // each AP must set it too. Without it, every user data/stack PTE
        // with NO_EXEC=1 (bit 63) is a reserved-bit set in the eyes of
        // this CPU, so the first access to such a page when a migrated
        // user task runs here faults with a reserved-bit #PF (error-code
        // bit 3, cr2 = the page) — observed as a livelock/SIGSEGV on
        // dynamically-linked binaries whose stack pages are NX. EFER is
        // per-logical-processor, so the BSP's write does not cover APs.
        narf_arch::x86_64::msr::enable_nxe();

        // CR4 parity with the BSP (bare_main): these are per-CPU bits the
        // BSP's writes don't cover, and a migrated user task hits every one:
        //   - OSFXSR (bit 9): without it the first user SSE2 op — musl's
        //     TLS-init `movq %xmm0` — #UDs (SIGILL before main).
        //   - SMAP (bit 21): the STAC/CLAC bracketing copy_from_user/_to_user
        //     #UD when CR4.SMAP=0, so a syscall faults reading the user
        //     buffer (e.g. write(2) produces no output).
        //   - SMEP (bit 20): kernel-side hardening parity.
        // Gating mirrors the BSP — only flip a bit the CPU advertises.
        if narf_arch::x86_64::smep::supported() {
            narf_arch::x86_64::smep::enable();
        }
        if narf_arch::x86_64::smap::supported() {
            narf_arch::x86_64::smap::enable();
        }
        narf_arch::x86_64::sse::enable();
        // Per-CPU parity with the BSP: a migrated task may execute WRFSBASE
        // directly and the scheduler uses RDFSBASE/WRFSBASE for its TLS state.
        narf_arch::x86_64::user_mode::enable_fsgsbase();
        // CR4.OSXSAVE (bit 18) MUST be set before `xsave::enable_default`
        // issues `xsetbv`, exactly as the BSP does in bare_main. CR4 is
        // per-logical-processor, so the BSP's write doesn't cover APs. The
        // AP path previously called enable_default() without it, so the
        // `xsetbv` #GP'd on every AP — and there's no IDT-recoverable
        // fixup armed for it — so every AP crashed right after the
        // trampoline. THAT is the "KVM AP bring-up hangs" symptom.
        let mut cr4 = narf_arch::x86_64::cr::read_cr4();
        cr4 |= narf_arch::x86_64::cr::CR4_OSXSAVE;
        narf_arch::x86_64::cr::write_cr4(cr4);
        // TODO: MTE and other domains.
        narf_arch::x86_64::xsave::enable_default();
        // CR4 is per-logical-processor. Keep PKU parity with the BSP before
        // this AP can receive a migrated user task that executes RDPKRU or
        // WRPKRU; PKS/PKRS remains separately configured below.
        if narf_arch::x86_64::pku::supported() {
            narf_arch::x86_64::pku::enable_current_cpu();
        }
    }

    // 3. Per-CPU LAPIC bring-up: enable x2APIC + spurious vector +
    //    mask the timer LVT until the scheduler asks for it.
    // SAFETY: x2APIC is BSP-confirmed via CPUID; this AP just turns
    // it on for itself.
    // SAFETY: Valid memory or trusted environment
    unsafe {
        narf_interrupts::x86_64::apic::init_ap();
    }

    // 3a. Arm the per-CPU LAPIC timer in periodic mode. Without
    //     this, halt_until_irq parks the AP forever — no timer
    //     ticks, no IPIs, never wakes — so its run_until_empty
    //     never gets a chance to drain its queue or steal work.
    //     Mirror the BSP arm in LapicClockEvent::arm_periodic
    //     (prefer TSC-deadline, fall back to fixed-count
    //     periodic) so the trap handler routes ticks identically
    //     per CPU.
    // SAFETY: init_ap above already enabled x2APIC + spurious;
    // LAPIC timer programming is per-CPU MSR/MMIO.
    // SAFETY: Valid memory or trusted environment
    unsafe {
        let feats = narf_arch::x86_64::Features::probe();
        if feats.tsc_deadline {
            // 100 Hz default — match BSP's arm_periodic(100, vec).
            let period_cycles = narf_time::wall::ns_to_cycles(10_000_000);
            narf_interrupts::x86_64::apic::start_timer_tsc_deadline(
                narf_interrupts::VECTOR_TIMER,
                period_cycles,
            );
        } else {
            narf_interrupts::x86_64::apic::start_timer(narf_interrupts::VECTOR_TIMER, 10_000);
        }
    }

    // 3b. Domain-enforcer CR4 bits (PCIDE, and PKS + neutral PKRS
    //     on the PKS backend) were mirrored at step 1.05, before the
    //     IDT went live on this AP; nothing to do here.

    // Now x2APIC is live on this AP, so the tagging shootdown can
    // write the ICR MSR. Still before mark_online.
    super::tcb::tag_ap_block(ap_block.0, ap_block.1);
    // The AP GS block's dedicated page tags the same way; a
    // (0, 0) range (heap fallback) clears live verification.
    super::tcb::tag_ap_block(ap_gs_block.0, ap_gs_block.1);

    // Publish this AP's CPUID cache topology before other CPUs can observe
    // it online. Later scheduler startup reuses the immutable snapshot.
    let _ = narf_arch::x86_64::cache_topology::current_llc_id();
    narf_scheduler::cache_allocation::cpu_state_lost();

    // 4. Mark online — the BSP's start_aps() spins on this.
    // SAFETY: per-CPU bookkeeping.
    unsafe {
        narf_lib::smp::mark_online(id);
    }

    // 4b. Unmask IRQs so cross-CPU IPIs (TLB shootdown, RESCHED, …)
    //     can land on this AP. Without this, the AP halts in
    //     halt_until_irq's spin-loop fallback and never sees IPIs.
    // SAFETY: IDT is loaded, x2APIC is up, traps are wired.
    unsafe {
        narf_arch::enable_interrupts();
    }

    // 5. Enter the per-CPU scheduler run loop. `run_forever` drains
    //    this CPU's ready queue, attempts to steal from siblings,
    //    and halts on IRQ when nothing is runnable. Returns never.
    // On a guarded stack: the trampoline's direct-mapped block has no guard.
    super::super::kstack_overflow::run_executor_on_guarded_stack();
}

/// Bring up every AP advertised by `narf_lib::smp::cpu_count()`.
/// Returns the number of APs that successfully marked themselves
/// online within the per-AP timeout.
///
/// # Safety
/// - `narf_memory::init_from_map` must have run.
/// - The BSP's CR3 / GDT / IDT are valid + reachable identity-mapped.
/// - LAPIC is up (x2APIC mode, BSP-side init_bsp ran).
pub unsafe fn start_aps() -> u32 {
    let total = narf_lib::smp::cpu_count();
    if total <= 1 {
        return 0;
    }

    // IPI senders dispatch on `X2APIC_ACTIVE`: x2APIC ICR (MSR
    // 0x830) when live, xAPIC MMIO ICR (LAPIC base + 0x300/0x310)
    // otherwise. So SMP works on real HW with x2APIC and under
    // QEMU TCG (which emulates xAPIC MMIO but not x2APIC ICR).
    if !narf_interrupts::x86_64::apic::X2APIC_ACTIVE.load(core::sync::atomic::Ordering::Acquire) {
        let _ = writeln!(Writer, "  smp(x86): using xAPIC MMIO IPI fallback");
    }

    // SAFETY: BSP, post-paging.
    unsafe {
        install_trampoline();
    }

    let _ = writeln!(
        Writer,
        "  smp(x86): trampoline installed at {:#x}",
        TRAMPOLINE_PHYS
    );

    // Allocate stacks for every AP up front so a partial failure
    // (frame allocator exhausted mid-batch) doesn't leave half the
    // APs ready and half not. Skipped slots stay 0 in AP_STACKS;
    // the trampoline halts the AP if its stack-top entry is 0.
    // The viable APs are the slots this loop fills (`viable_aps`): a
    // second MAX_CPUS-sized list on the stack would be 8 KiB at 1024 CPUs.
    // Logical CPU ids are dense (`0..total`, the boot CPU 0); the INIT /
    // SIPI destination and the AP_APIC_IDS entry are the CPU's APIC ID from
    // the MADT-derived map — equal to the logical id only on a gap-free
    // topology (QEMU's default, a dense desktop part), not on one whose
    // firmware leaves APIC-ID holes. Before this map existed the loop sent
    // INIT/SIPI to APIC IDs `1..total`: on `-smp 6,sockets=2,cores=3`
    // (APIC IDs 0,1,2,4,5,6) it addressed the absent APIC 3 and never
    // started APIC 6. Without an MADT (count from SRAT/CPUID) the ids are
    // assumed to be the identity, as before.
    let limit = total.min(narf_lib::percpu::MAX_CPUS as u32);
    // The running CPU is not necessarily MADT CPU 0: firmware boot
    // makes it so, kexec does not — purgatory enters the new kernel
    // on whichever CPU Linux shut down last (#4008 slice 3). The
    // logical-id remap is already applied when the MADT is parsed
    // (`narf_acpi::logical_apic_order`): logical CPU 0 *is* the
    // running BSP and every other enabled CPU, MADT CPU 0 included,
    // takes a dense logical id from 1, so it joins as an AP here.
    // The exclusion below is therefore only the self-INIT guard:
    // sending INIT to ourselves resets the boot. It also covers the
    // no-MADT identity fallback, where the map cannot prove which
    // slot is us.
    let running_apic = narf_arch::x86_64::smp::current_apic_id();
    if narf_acpi::apic_id_of_cpu(0) != Some(running_apic) {
        let _ = writeln!(
            Writer,
            "  smp(x86): logical CPU 0 APIC {:?} is not the running BSP APIC {}; \
             no remapped MADT map, excluding the BSP from AP bringup by APIC id",
            narf_acpi::apic_id_of_cpu(0),
            running_apic
        );
    }
    let mut viable_len: usize = 0;
    for logical in 1..limit {
        let apic = narf_acpi::apic_id_of_cpu(logical as usize).unwrap_or(logical);
        // Two CPUs answering to one APIC ID would both find the first's
        // entry in the trampoline and share its stack: start only one.
        // `u32::MAX` is the broadcast ID and the table's empty marker.
        if apic == u32::MAX || apic == running_apic || viable_aps(logical).any(|(_, a)| a == apic) {
            let _ = writeln!(
                Writer,
                "  smp(x86): CPU {} (APIC {}): APIC ID already in use, not started",
                logical, apic
            );
            continue;
        }
        // One CONTIGUOUS order-4 block (64 KiB) per AP — the AP runs the
        // deep executor dispatch + trap/IPI handling and needs a single
        // usable stack range (a per-page loop only used the first frame's
        // top, assuming a contiguity it never guaranteed).
        let stack_top: u64 = match alloc_pages_on(0, AP_STACK_ORDER) {
            // Direct-map VA, not the raw physical address. The AP loads this
            // straight into rsp, and it must stay valid once the AP is
            // scheduling tasks on user address spaces -- those no longer
            // carry the low identity map. The trampoline sets rsp in long
            // mode with the kernel PML4 already in CR3, so the direct map is
            // live by then.
            Ok(f) => {
                f.start_address().kernel_mut_ptr::<u8>() as u64 + (AP_STACK_PAGES as u64 * 4096)
            }
            Err(_) => {
                let _ = writeln!(Writer, "  smp(x86): AP {}: stack alloc failed", logical);
                continue;
            }
        };
        // SAFETY: AP_STACKS and AP_APIC_IDS are in .data; the only writer
        // is the BSP during this start_aps call, before the AP runs (the
        // INIT IPI below is a serializing MSR write).
        unsafe {
            (*core::ptr::addr_of_mut!(AP_STACKS))[logical as usize] = stack_top;
            (*core::ptr::addr_of_mut!(AP_APIC_IDS))[logical as usize] = apic;
        }
        viable_len += 1;
    }
    compiler_fence(Ordering::SeqCst);

    // Parallelise the INIT-SIPI-SIPI handshake across APs: a serial
    // per-AP loop pays `(10ms + 200us)` for *every* AP (≈ 630ms wall
    // time at 64 cores) — the SDM §10.4.4.1 timing constraints are
    // *minimum* delays between phases against any single AP, so
    // batching across APs is fine. With this shape the entire phase
    // takes ~10.2ms regardless of AP count.
    // The destinations are APIC IDs, not logical ids.

    for (_, apic) in viable_aps(limit) {
        // SAFETY: x2APIC was enabled by init_bsp, so the INIT-IPI MSR
        // write in send_init_ipi targets a valid x2APIC; `apic` is a
        // viable MADT-listed APIC id selected above.
        // SAFETY: Valid memory or trusted environment
        unsafe {
            narf_interrupts::x86_64::apic::send_init_ipi(apic);
        }
    }
    delay_us(10_000); // 10 ms per Intel SDM §10.4.4.1, single shared wait

    for (_, apic) in viable_aps(limit) {
        // SAFETY: x2APIC enabled by init_bsp; send_startup_ipi writes the
        // SIPI MSR to a valid x2APIC. `apic` is a viable APIC id and
        // SIPI_VECTOR_PAGE is the page-aligned trampoline vector at 0x8000.
        // SAFETY: Valid memory or trusted environment
        unsafe {
            narf_interrupts::x86_64::apic::send_startup_ipi(apic, SIPI_VECTOR_PAGE);
        }
    }
    delay_us(200); // ≥200 µs between SIPIs, single shared wait

    for (_, apic) in viable_aps(limit) {
        // SAFETY: x2APIC enabled by init_bsp; this is the second (retry)
        // SIPI to the same valid APIC id with the same page-aligned
        // trampoline vector, per the Intel-recommended INIT-SIPI-SIPI.
        // SAFETY: Valid memory or trusted environment
        unsafe {
            narf_interrupts::x86_64::apic::send_startup_ipi(apic, SIPI_VECTOR_PAGE);
        }
    }

    let _ = writeln!(
        Writer,
        "  smp(x86): INIT-SIPI-SIPI broadcast to {} AP(s)",
        viable_len
    );

    // Single shared online-spin watchdog instead of per-AP. The wait ends
    // as soon as every AP has checked in (real APs take well under 10 ms
    // each), so the budget only matters when one never does. It is
    // Linux's 10 s (`do_wait_cpu_cpumask`): a fixed 500 ms gave up on 194
    // of 1023 APs that were merely late, on a 1024-vCPU guest with far
    // fewer host CPUs. responsive_spin_until ticks sleep_pumps so
    // cursor/FB/serial stay alive.
    let _ = narf_scheduler::responsive_spin_until(
        || {
            viable_aps(limit)
                .filter(|&(id, _)| narf_lib::smp::is_online(id))
                .count()
                == viable_len
        },
        narf_time::Deadline::after_ms(AP_ONLINE_TIMEOUT_MS),
    );
    let started = viable_aps(limit)
        .filter(|&(id, _)| narf_lib::smp::is_online(id))
        .count() as u32;
    if started != viable_len as u32 {
        for (id, apic) in viable_aps(limit) {
            if !narf_lib::smp::is_online(id) {
                let _ = writeln!(
                    Writer,
                    "  smp(x86): AP {} (APIC {}) never reported online",
                    id, apic
                );
            }
        }
    }
    // Hibernation and CPU hotplug stop APs and start them again through these.
    set_physical_hooks(PhysicalHooks {
        disable: |_| Ok(()),
        die: None,
        stop: stop_ap,
        restart: restart_ap,
        dying: ap_dying,
        starting: ap_starting,
        // Linux asks this on arm64 alone.
        stuck: || false,
    });
    started
}

/// How long [`start_aps`] waits for the APs it started to report online
/// (Linux `do_wait_cpu_cpumask`'s 10 s).
const AP_ONLINE_TIMEOUT_MS: u64 = 10_000;

/// The APs below logical id `limit` that [`start_aps`] gave a stack and an
/// APIC ID, as `(logical, apic)`.
fn viable_aps(limit: u32) -> impl Iterator<Item = (u32, u32)> {
    (1..limit).filter_map(|logical| {
        // SAFETY: the tables are written only by `start_aps` on the BSP,
        // which is also the only reader here; `limit <= MAX_CPUS`.
        let (stack, apic) = unsafe {
            (
                (*core::ptr::addr_of!(AP_STACKS))[logical as usize],
                (*core::ptr::addr_of!(AP_APIC_IDS))[logical as usize],
            )
        };
        (stack != 0 && apic != u32::MAX).then_some((logical, apic))
    })
}

/// INIT an AP: it stops wherever it is and waits for a SIPI, the state
/// firmware left it in. Linux takes the same route for the non-boot CPUs
/// around a hibernation restore.
///
/// # Safety
/// `logical` is an AP that is offline and between two polls, holding no lock
/// and running no task.
unsafe fn stop_ap(logical: u32) {
    let apic = narf_acpi::apic_id_of_cpu(logical as usize).unwrap_or(logical);
    // SAFETY: a valid APIC id; INIT resets only that core.
    unsafe { narf_interrupts::x86_64::apic::send_init_ipi(apic) };
    delay_us(10_000);
}

/// `fixup_irqs`: the device interrupts of an AP that goes offline move to other
/// CPUs. It takes those that are on their way (`mdelay(1)`).
fn ap_dying(logical: u32) {
    let _ = narf_interrupts::affinity::irq_migrate_all_off_cpu(logical as usize);
    delay_us(1_000);
}

/// `irq_affinity_online_cpu`: managed interrupts of an AP that is back start
/// again.
fn ap_starting(logical: u32) {
    let _ = narf_interrupts::affinity::irq_affinity_online_cpu(logical as usize);
}

/// Start a stopped AP again with INIT-SIPI-SIPI and wait up to 1 s for it to
/// report online. The trampoline is installed again first: after a
/// hibernation restore, low memory may hold the boot kernel's copy, which
/// names that kernel's page table and entry.
///
/// # Safety
/// `logical` was stopped by [`stop_ap`], in this kernel or in the one an
/// image was taken from; its `AP_STACKS` slot still holds its stack.
unsafe fn restart_ap(logical: u32) -> Result<(), HotPlugError> {
    let apic = narf_acpi::apic_id_of_cpu(logical as usize).unwrap_or(logical);
    // SAFETY: the caller's contract; the trampoline page is reserved for it.
    unsafe { install_trampoline() };
    // The window was dropped after boot (`drop_ap_trampoline_window`): put
    // it back in the PML4 the trampoline hands the AP, for this bring-up.
    let pml4 = narf_memory::PhysAddr::new(AP_CR3.load(Ordering::Acquire) & !0xFFF);
    // SAFETY: the APs' PML4, recorded by the boot install; dropped again
    // below once the AP is past the trampoline.
    let remapped = unsafe { narf_memory::mmu::map_ap_trampoline_window(pml4) };
    compiler_fence(Ordering::SeqCst);
    // SAFETY: a valid APIC id; the Intel SDM INIT-SIPI-SIPI sequence.
    unsafe {
        narf_interrupts::x86_64::apic::send_init_ipi(apic);
        delay_us(10_000);
        narf_interrupts::x86_64::apic::send_startup_ipi(apic, SIPI_VECTOR_PAGE);
        delay_us(200);
        narf_interrupts::x86_64::apic::send_startup_ipi(apic, SIPI_VECTOR_PAGE);
    }
    let _ = narf_scheduler::responsive_spin_until(
        || narf_lib::smp::is_online(logical),
        narf_time::Deadline::after_ms(1000),
    );
    let online = narf_lib::smp::is_online(logical);
    // An AP marks itself online from high-half code, past the trampoline.
    // One that never came up is left with the window mapped rather than
    // risk unmapping it under a CPU still in real mode.
    if remapped && online {
        // SAFETY: no CPU is in the trampoline.
        unsafe { narf_memory::mmu::unmap_ap_trampoline_window(pml4) };
    }
    match online {
        true => Ok(()),
        false => Err(HotPlugError::DidNotStart),
    }
}

/// Crude TSC-based microsecond delay. Enough for the SIPI timing
/// constraints; the calibrated time source replaces this when
/// `narf-time` lands SMP-aware calibration.
fn delay_us(us: u64) {
    // Assume a ≥1 GHz TSC (QEMU's invariant TSC defaults to host
    // freq, which is comfortably above 1 GHz on any modern host;
    // the 10 ms / 200 µs timing only requires a *minimum* delay so
    // overshooting is harmless).
    let cycles = us * 1_000;
    let start = read_tsc();
    while read_tsc().wrapping_sub(start) < cycles {
        core::hint::spin_loop();
    }
}

#[inline]
fn read_tsc() -> u64 {
    let lo: u32;
    let hi: u32;
    // SAFETY: RDTSC is always legal at CPL=0.
    unsafe {
        asm!(
            "rdtsc",
            out("eax") lo,
            out("edx") hi,
            options(nomem, nostack, preserves_flags),
        );
    }
    ((hi as u64) << 32) | (lo as u64)
}
