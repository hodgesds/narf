// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! aarch64 trap-handler Rust dispatch.
//!
//! The EL1 vector table (`vec.S`) saves 31 GPRs on the current stack,
//! then calls one of these with `x0 = &TrapFrame`. IRQ path dispatches
//! to registered handlers + EOIs the GIC; everything else prints the
//! trap state and ends in the panic sequence.

use core::fmt::Write;
use core::sync::atomic::{AtomicPtr, Ordering};

use narf_arch::aarch64::sysreg;
use narf_console::{TrapWriter, Writer};

/// The architecture-owned layout saved by `vec.S`'s `SAVE_ALL_GPRS` macro.
pub use narf_arch::aarch64::trap_frame::TrapFrame;

/// Called from `__narf_vec_irq` in `vec.S`, after the prologue has saved
/// the interrupted context; runs in `DomainId::FRAME`. Acknowledges the
/// IRQ at the GIC, dispatches to the registered handler by INTID, then
/// EOIs to release the priority. Ack / EOI go through
/// `narf_interrupts::aarch64::{ack_irq, eoi_for}`, which use the backend
/// `gic::probe` selected once at boot: `ICC_IAR1_EL1` / `ICC_EOIR1_EL1`
/// (GICv3) or memory-mapped `GICC_IAR` / `GICC_EOIR` (GICv2; a TTBR1
/// Device mapping, untagged, so reachable from FRAME in every task).
#[unsafe(no_mangle)]
pub extern "C" fn rust_aarch64_irq(frame: &mut TrapFrame) {
    if frame.spsr & 0xF == 0 {
        // SAFETY: IRQ entry masked interrupts; hard-IRQ accounting of this
        // entry begins inside `dispatch_irq`, after this transition.
        unsafe { narf_scheduler::cputime::user_exit_irqs_off() };
    }
    dispatch_irq(frame);
    if frame.spsr & 0xF == 0 {
        // SAFETY: dispatch has dropped IRQ guards/locks on the task stack;
        // the vector restore keeps IRQs masked until eret restores user state.
        unsafe { narf_scheduler::stackful::finish_user_return() };
        // SAFETY: finish_user_return returns with IRQs masked and the vector
        // restore keeps them masked until eret.
        unsafe { narf_scheduler::cputime::user_enter_irqs_off() };
    }
}

/// CPU-time boundary: a synchronous exception from EL0 (`__narf_vec_sync_el0`)
/// ends the user span (Linux `vtime_user_exit`), before its dispatcher runs.
#[unsafe(no_mangle)]
extern "C" fn narf_cputime_user_exit() {
    // SAFETY: exception entry masks IRQs; nothing has run since the vector.
    unsafe { narf_scheduler::cputime::user_exit_irqs_off() }
}

/// CPU-time boundary after `rust_aarch64_sync_dispatch` returned to
/// `__narf_vec_sync_el0`: an `eret` to EL0 starts a user span.
#[unsafe(no_mangle)]
extern "C" fn narf_cputime_sync_el0_return(frame: &TrapFrame) {
    if frame.spsr & 0xF != 0 {
        return;
    }
    // SAFETY: masking IRQs has no memory effect; eret restores the user
    // PSTATE from SPSR_EL1, so nothing after this needs them enabled.
    unsafe { core::arch::asm!("msr daifset, #2", options(nomem, nostack, preserves_flags)) };
    // SAFETY: IRQs are masked until the eret below this call's return.
    unsafe { narf_scheduler::cputime::user_enter_irqs_off() }
}

/// `perf_sw_event` with the registers of `frame` and the address `addr`: run
/// `note`, which notes a software event, so that a sample of it has both.
fn note_fault_event(frame: &TrapFrame, addr: u64, note: impl FnOnce()) {
    if !narf_lib::perf::enabled() {
        return note();
    }
    let state = interrupted_state(frame);
    narf_interrupts::with_interrupted_state(frame.elr, Some(&state), || {
        narf_lib::perf::with_event_address(addr, note);
    });
}

/// Run `serve`, which resolves the page fault of `frame` at `addr` and may sleep,
/// so that the software events that count the fault have both.
fn serve_fault<R>(frame: &TrapFrame, addr: u64, serve: impl FnOnce() -> R) -> R {
    if !narf_lib::perf::enabled() {
        return serve();
    }
    let state = interrupted_state(frame);
    narf_userspace::perf_event::with_fault(&state, addr, serve)
}

/// `do_breakpoint`, `do_watchpoint` and `try_step_suspended_breakpoints` for the
/// exception `ec` that the running task took in user mode: perf events count
/// their breakpoints, and the task goes on past them by a step without any. A
/// breakpoint of its tracer's is for the tracer to get past. Returns whether that
/// was all, with no signal for the exception itself.
fn serve_debug_exception(frame: &mut TrapFrame, ec: u64, esr: u64, far: u64) -> bool {
    use narf_arch::aarch64::debug;
    use narf_scheduler::stackful::with_current_user_debug;
    /// `DBG_SPSR_SS`.
    const SPSR_SS: u64 = 1 << 21;
    /// `ESR_ELx_WNR`.
    const WNR: u64 = 1 << 6;
    let watch = ec == EC_WATCHPT_LOW;
    let hits = match ec {
        EC_SOFTSTP_LOW => {
            return with_current_user_debug(debug::TaskDebug::stepped_over).unwrap_or(false);
        }
        EC_BREAKPT_LOW => debug::breakpoints_at(frame.elr),
        EC_WATCHPT_LOW => debug::watchpoints_at(far, esr & WNR != 0),
        _ => return false,
    };
    if hits.perf != 0 {
        narf_userspace::perf_event::on_user_breakpoints(hits.perf, &interrupted_state(frame));
    }
    // Also past one that is nobody's.
    if hits.perf != 0 || !hits.task {
        let _ = with_current_user_debug(|task| task.step_over(watch));
        frame.spsr |= SPSR_SS;
    }
    !hits.task
}

/// Count a page fault of the running task that was healed without I/O.
fn account_minor_fault() {
    narf_lib::kstat::account_fault(narf_userspace::handlers::current_task_id(), false);
}

fn interrupted_state(frame: &TrapFrame) -> narf_interrupts::InterruptedUserState {
    let user = frame.spsr & 0xF == 0;
    // The kernel's own SP is not in the frame: it was where the frame ends.
    let sp = if user {
        frame.sp_el0
    } else {
        core::ptr::from_ref(frame) as u64 + core::mem::size_of::<TrapFrame>() as u64
    };
    let regs = [
        frame.x0, frame.x1, frame.x2, frame.x3, frame.x4, frame.x5, frame.x6, frame.x7, frame.x8,
        frame.x9, frame.x10, frame.x11, frame.x12, frame.x13, frame.x14, frame.x15, frame.x16,
        frame.x17, frame.x18, frame.x19, frame.x20, frame.x21, frame.x22, frame.x23, frame.x24,
        frame.x25, frame.x26, frame.x27, frame.x28, frame.x29, frame.x30, sp, frame.elr,
        frame.spsr,
    ];
    narf_interrupts::InterruptedUserState {
        user,
        abi: 1, // PERF_SAMPLE_REGS_ABI_64
        ip: frame.elr,
        sp,
        regs,
    }
}

/// Flags [`aarch64_irq_dispatch_body`] returns to the outer dispatch,
/// which runs on the interrupted stack (see [`dispatch_irq`]).
const IRQ_BODY_TICK: u64 = 1 << 0;
const IRQ_BODY_SPURIOUS: u64 = 1 << 1;

unsafe extern "C" {
    /// Asm shim (`vec.S`): runs `aarch64_irq_dispatch_body(frame)` on
    /// this CPU's dedicated per-CPU IRQ stack (Linux
    /// `call_on_irq_stack`, x86_64 `run_irq_dispatch_on_stack`
    /// parity), unless already nested on it — then it runs on the
    /// current stack with the nesting accounted — or the stack is
    /// not installed yet (early boot), in which case it runs on the
    /// interrupted stack exactly as before this stack existed.
    /// Returns the body's `IRQ_BODY_*` flags.
    fn run_aarch64_irq_dispatch_on_stack(frame: *mut TrapFrame) -> u64;
}

/// Outer IRQ dispatch, on the interrupted stack. Only the handler
/// body (ack + handler chain + EOI) moves to the per-CPU IRQ stack;
/// the tail below — watchdog, signal delivery, preemption, freezer
/// — stays here so a `kernel_switch` continuation is never stranded
/// on the shared IRQ stack (Linux reschedules on the thread stack;
/// same split as x86_64). The 816-byte trap frame `vec.S` saved
/// before this call is the bounded remainder the interrupted stack
/// still pays, as with Linux `kernel_entry`.
fn dispatch_irq(frame: &mut TrapFrame) {
    let hardirq_account =
        narf_scheduler::interrupt_account_enter(narf_scheduler::InterruptKind::HardIrq);
    // SAFETY: `frame` is the live vector frame; the shim preserves it
    // across the stack switch and the body reads it through the
    // pointer, so it stays valid on the interrupted stack. IRQs are
    // masked by exception entry and the body never unmasks them, so
    // the switch cannot be re-entered mid-sequence; a nested IRQ
    // taken from a handler that unmasked would find SP already
    // inside the IRQ stack and be accounted, not re-switched.
    let flags = unsafe { run_aarch64_irq_dispatch_on_stack(frame as *mut TrapFrame) };
    // End accounting before the reschedule tail: try_preempt may switch to
    // the executor and not resume this trap continuation for an arbitrary
    // interval, which must not be billed as hard-IRQ residency.
    drop(hardirq_account);
    if flags & IRQ_BODY_SPURIOUS != 0 {
        // Spurious: no EOI was sent and there is no tick/signal/
        // preempt tail to run.
        return;
    }
    let tick = flags & IRQ_BODY_TICK != 0;
    if tick {
        // A tick from user mode is an RCU quiescent state: the handlers have
        // returned and nothing below has run yet (x86_64 parity).
        if (frame.spsr & 0xF) == 0 {
            narf_scheduler::rcu_user_tick();
        }
        // The kernel's own work, not the interrupted domain's.
        let _routing = narf_arch::NeutralRouting::enter();
        narf_userspace::perf_event::on_timer_tick();
        narf_userspace::handlers::realtime_watchdog_tick();
        // In EL1 too: nothing else samples the CPU-clock itimers.
        narf_userspace::handlers::timer_tick_raise_due_signals();
        if (frame.spsr & 0xF) == 0 {
            narf_userspace::handlers::numa_balance_tick();
        }
    }
    // An EL0 CPU-bound RT thread must receive its watchdog signal even without
    // making another syscall. EOI and interrupt accounting completed above.
    if frame.spsr & 0xF == 0 {
        let mut ctx = Aarch64TrapContext::from_svc(frame);
        if let Some(hook) = narf_userspace::handlers::signal_delivery_hook() {
            hook(&mut ctx, narf_userspace::handlers::SYSCALL_NUM_NONE);
        }
    }
    if tick || narf_scheduler::stackful::realtime_irq_pending() {
        // SAFETY: this is the live vector frame, and EOI/accounting completed
        // above before a switch can strand the trap continuation.
        unsafe {
            narf_scheduler::stackful::try_preempt_aarch64_irq(frame, tick);
        }
    }
    // The freezer's exit-to-user freeze point, from the state the
    // preemption above switches from: after EOI, accounting and the RCU IRQ
    // section. A no-op outside a freeze.
    if tick && frame.spsr & 0xF == 0 {
        narf_userspace::handlers::freeze_on_user_tick();
    }
}

/// `handle_percpu_devid_irq`: run `handler`, the one of the per-CPU interrupt
/// `intid`, between the events that name it. `on_irq` makes them for the rest.
#[inline(always)]
fn traced_percpu_irq(intid: u32, name: &str, handler: impl FnOnce()) {
    narf_lib::tracepoint::irq_handler_entry(intid, name);
    handler();
    narf_lib::tracepoint::irq_handler_exit(intid, true);
}

/// The IRQ handler body, run on this CPU's per-CPU IRQ stack by
/// [`run_aarch64_irq_dispatch_on_stack`] (or on the interrupted
/// stack before that stack is installed / when nested on it).
/// Contains the GIC ack, the whole handler chain and EOI, so a deep
/// handler chain spends IRQ-stack budget, not the interrupted
/// task's. Nothing here may schedule, signal-deliver or switch
/// tasks: that tail lives in [`dispatch_irq`] on the interrupted
/// stack. Returns `IRQ_BODY_*` flags for that tail.
#[unsafe(no_mangle)]
extern "C" fn aarch64_irq_dispatch_body(frame: *mut TrapFrame) -> u64 {
    // SAFETY: `frame` is the live trap frame on the interrupted
    // stack (shim contract); the outer dispatch waits for this call.
    let frame = unsafe { &mut *frame };
    // The handlers allocate as the kernel or as the domain that each declared,
    // not as whatever they interrupted. Back in force before the reschedule
    // tail in `dispatch_irq`, which switches away with the task's own.
    let _routing = narf_arch::NeutralRouting::enter();
    // An interrupt on an idle CPU rejoins the RCU census before any handler
    // runs (Linux `rcu_irq_enter`); the guard drops at the end of the
    // body, before the outer dispatch's preemption switch can carry
    // this frame to another CPU.
    let _rcu_irq = narf_rcu::IrqEntry::enter();
    // SAFETY: we are in the IRQ handler by the vector-table contract, and
    // IRQs are only unmasked after `gic::init_bsp` / `gic::init_ap`.
    let iar = unsafe { narf_interrupts::aarch64::ack_irq() };
    let intid = narf_interrupts::aarch64::iar_intid(iar);

    match intid {
        n if n < 16 => {
            // Software-Generated Interrupt (cross-CPU IPI).
            traced_percpu_irq(n, "IPI", || {
                narf_interrupts::aarch64::sgi::on_sgi(n as u8);
            });
        }
        n if n == narf_interrupts::aarch64::timer_ppi() => {
            let state = interrupted_state(frame);
            narf_interrupts::with_interrupted_state(frame.elr, Some(&state), || {
                traced_percpu_irq(n, "arch_timer", || {
                    narf_interrupts::aarch64::timer::on_timer_tick();
                });
            });
            // Re-arm the timer for another round. Same value as the
            // initial programming — the Stage-2 period is controlled
            // by whoever called `start_timer` originally; for the
            // default demo we use TIMER_TVAL_DEFAULT.
            // SAFETY: we are inside the timer IRQ handler.
            unsafe {
                narf_interrupts::aarch64::timer::rearm_timer(TIMER_TVAL_DEFAULT);
            }
        }
        narf_interrupts::aarch64::SPURIOUS_INTID => {
            // Spurious: the CPU interface returned the spurious INTID;
            // don't EOI, just return.
            return IRQ_BODY_SPURIOUS;
        }
        _ => {
            // Driver-registered IRQ. The dispatch table is keyed on a
            // logical 8-bit vector; for SPIs in 32..=287 and LPIs >=
            // 8192 the low byte is enough to disambiguate inside any
            // one driver (Stage-3 contract). Mark trap context so
            // on_irq can defer wakes (see x86_64 trap.rs for why).
            narf_lib::context::enter_trap_handler();
            let user_state = interrupted_state(frame);
            narf_interrupts::on_irq_with_user_state(
                (intid & 0xFF) as u8,
                frame.elr,
                Some(&user_state),
            );
            narf_lib::context::exit_trap_handler();
        }
    }

    // SAFETY: write the same IAR value we read to EOI.
    unsafe {
        narf_interrupts::aarch64::eoi_for(iar);
    }
    if intid == narf_interrupts::aarch64::timer_ppi() {
        IRQ_BODY_TICK
    } else {
        0
    }
}

/// Default generic-timer countdown in CNTPCT ticks. At QEMU virt's
/// typical 62.5 MHz CNTFRQ this is ~80 ms per IRQ.
pub const TIMER_TVAL_DEFAULT: u64 = 5_000_000;

#[unsafe(no_mangle)]
pub extern "C" fn rust_aarch64_sync(frame: &TrapFrame) -> ! {
    // SAFETY: MRS ESR_EL1 / FAR_EL1 / ELR_EL1 are always legal.
    let (esr, far, elr) = unsafe {
        (
            sysreg::read_esr_el1(),
            sysreg::read_far_el1(),
            sysreg::read_elr_el1(),
        )
    };
    narf_console::begin_fatal_report();
    let _ = writeln!(TrapWriter, "\n*** AARCH64 SYNCHRONOUS EXCEPTION ***");
    let _ = writeln!(TrapWriter, "  ESR_EL1: {:#018x}", esr);
    let _ = writeln!(TrapWriter, "  FAR_EL1: {:#018x}", far);
    let _ = writeln!(TrapWriter, "  ELR_EL1: {:#018x}", elr);
    dump_frame(frame);
    // `die("Oops", ..)`.
    let interrupt = if narf_lib::context::in_irq() {
        " in interrupt"
    } else {
        ""
    };
    narf_console::fatal_exception(
        format_args!("Oops: Fatal exception{interrupt}"),
        FATAL_EXIT_CODE,
    )
}

/// What a hypervisor's exit device is told after a fatal exception.
const FATAL_EXIT_CODE: u32 = 42;

/// Synchronous-exception dispatcher entered via `__narf_vec_sync_spx`
/// or `__narf_vec_sync_el0`.
///
/// Reads `ESR_EL1.EC` and routes:
/// - `EC = 0b010101` (SVC from AArch64): marshal x0..x5 + x8 into a
///   `SyscallArgs`, call `kernel_syscall_entry`, store the return
///   value + status in `frame.x0` / `frame.x1` so RESTORE_ALL_GPRS
///   and `eret` deliver them back to user space. Returns normally. The call
///   runs with IRQs on (`open_syscall_irqs`).
/// - `EC = 0b100100` (Data Abort from lower EL): if the ISS reports
///   a permission fault on a write access from EL0, route into the
///   COW recovery path (cow_split_on_write + remap_page). Mirrors
///   the x86_64 #PF handler. Returns normally on successful split;
///   falls through to fatal otherwise.
/// - Anything else: fatal — delegates to `rust_aarch64_sync` which
///   prints diagnostics and panics.
const EC_SVC_AARCH64: u64 = 0b01_0101;
const EC_DATA_ABORT_LOWER_EL: u64 = 0b10_0100;
/// Data Abort taken from the *current* EL — i.e. a kernel fault. Until the
/// BPF extable landed, this EC had no handler at all: it fell straight
/// through to `rust_aarch64_sync` and the end of the kernel. There is no
/// `arch/src/aarch64/probe.rs` either, so this is aarch64's first kernel
/// fault-recovery surface, not a re-wiring of an existing one.
const EC_DATA_ABORT_CURRENT_EL: u64 = 0b10_0101;
/// Instruction Abort taken from a lower EL — an EL0 *fetch* from a page
/// with no translation. Unlike x86_64, where one `#PF` covers reads,
/// writes and fetches and the handler never inspects the access type,
/// aarch64 raises a different exception class for a fetch, and it had no
/// handler here: it fell through to `rust_aarch64_sync` and killed the
/// task. Nothing produced an unbacked *executable* user page before, so
/// the gap was latent; demand-paged program text is exactly such a page,
/// and every aarch64 process would die on its first instruction without
/// this arm. Linux routes the same class to the same place —
/// `ESR_ELx_EC_IABT_LOW` → `el0_ia()` → `do_page_fault()` with
/// `vm_flags = VM_EXEC`.
const EC_INSTRUCTION_ABORT_LOWER_EL: u64 = 0b10_0000;

/// `ESR_ELx_EC_UNKNOWN`: an undefined/unallocated instruction.
const EC_UNKNOWN: u64 = 0b00_0000;
/// `ESR_ELx_EC_SYS64`: a trapped `MRS`, `MSR` or system instruction.
const EC_SYS64: u64 = 0b01_1000;
/// `ESR_ELx_EC_BTI`: branch-target-identification failure.
const EC_BTI: u64 = 0b00_1101;
/// `ESR_ELx_EC_ILL`: illegal execution state.
const EC_ILLEGAL_STATE: u64 = 0b00_1110;
/// `ESR_ELx_EC_PC_ALIGN`: misaligned PC.
const EC_PC_ALIGN: u64 = 0b10_0010;
/// `ESR_ELx_EC_SP_ALIGN`: misaligned SP.
const EC_SP_ALIGN: u64 = 0b10_0110;
/// `ESR_ELx_EC_FP_EXC64`: a trapped floating-point exception.
const EC_FP_EXC64: u64 = 0b10_1100;
/// `ESR_ELx_EC_BRK64`: an AArch64 `BRK` instruction.
const EC_BRK64: u64 = 0b11_1100;
/// `ESR_ELx_EC_BREAKPT_LOW`: a hardware breakpoint, from EL0.
const EC_BREAKPT_LOW: u64 = 0b11_0000;
/// `ESR_ELx_EC_SOFTSTP_LOW`: a software step, from EL0.
const EC_SOFTSTP_LOW: u64 = 0b11_0010;
/// `ESR_ELx_EC_WATCHPT_LOW`: a watchpoint, from EL0.
const EC_WATCHPT_LOW: u64 = 0b11_0100;
/// DFSC/IFSC "alignment fault".
const FSC_ALIGNMENT: u64 = 0b10_0001;

/// The user signal an EL0 synchronous exception raises, expressed as the
/// generic sync-fault hook's vector (x86 numbering, which
/// `narf_userspace::default_sync_signal_delivery` maps to signal and
/// `si_code`) and the faulting address it reports. `None` is for the classes
/// that are no fault of EL0: a system call, and an abort taken from EL1.
///
/// Linux arm64 (`el0t_64_sync_handler`, `arch/arm64/kernel/entry-common.c`):
/// - DABT/IABT_LOW → `do_mem_abort`: SIGSEGV (MAPERR/ACCERR by VMA), or
///   SIGBUS/BUS_ADRALN for an alignment fault (`fault.c` fault_info) →
///   vector 14 / 17, address FAR.
/// - PC_ALIGN / SP_ALIGN → `do_sp_pc_abort`: SIGBUS/BUS_ADRALN → vector 17,
///   address FAR / SP.
/// - UNKNOWN → `do_el0_undef`, BTI → `do_el0_bti`, ILL → `el0_inv` →
///   `bad_el0_sync`: SIGILL/ILL_ILLOPC at the PC → vector 6.
/// - FP_EXC64 → `do_fpsimd_exc`: SIGFPE at the PC → vector 16.
/// - SYS64 (a register or instruction EL0 has no access to) →
///   `do_el0_sys`, and SVE, SME, FPAC and every class without an entry of
///   its own → `do_el0_undef` or `bad_el0_sync`: SIGILL at the PC → vector 6.
/// - BRK64 → `do_el0_brk64`: SIGTRAP/TRAP_BRKPT at the PC → vector 3.
/// - SOFTSTP_LOW → `single_step_handler`: SIGTRAP/TRAP_TRACE at the PC →
///   vector 1.
/// - BREAKPT_LOW / WATCHPT_LOW → `breakpoint_handler` / `do_watchpoint` and
///   ptrace's `ptrace_hbptriggered`: SIGTRAP/TRAP_HWBKPT at the PC / FAR →
///   `narf_userspace::SYNC_HW_BREAKPOINT`. These are for a task's own
///   breakpoints, watchpoints and stepping, all EL0-only;
///   [`serve_debug_exception`] has taken what is perf's.
const fn el0_signal_route(ec: u64, esr: u64, far: u64, pc: u64, sp: u64) -> Option<(u64, u64)> {
    match ec {
        EC_DATA_ABORT_LOWER_EL | EC_INSTRUCTION_ABORT_LOWER_EL => {
            if esr & 0x3F == FSC_ALIGNMENT {
                Some((17, far))
            } else {
                Some((14, far))
            }
        }
        EC_PC_ALIGN => Some((17, far)),
        EC_SP_ALIGN => Some((17, sp)),
        EC_UNKNOWN | EC_BTI | EC_ILLEGAL_STATE => Some((6, pc)),
        EC_BRK64 => Some((3, pc)),
        EC_SOFTSTP_LOW => Some((1, pc)),
        EC_BREAKPT_LOW => Some((narf_userspace::SYNC_HW_BREAKPOINT, pc)),
        EC_WATCHPT_LOW => Some((narf_userspace::SYNC_HW_BREAKPOINT, far)),
        EC_FP_EXC64 => Some((16, pc)),
        EC_SVC_AARCH64 | EC_DATA_ABORT_CURRENT_EL => None,
        _ => Some((6, pc)),
    }
}

/// What [`try_heal_user_abort`] made of an abort.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum HealOutcome {
    /// Recovered; re-execute the instruction.
    Healed,
    /// Not recovered: no mapping, a protection violation, or an alignment
    /// fault — the SIGSEGV/SIGBUS(ADRALN) surface.
    Unhealed,
    /// The address is mapped but its backing file refused the page
    /// (`VM_FAULT_SIGBUS`): SIGBUS/BUS_ADRERR.
    Bus,
    /// There was no memory, and the task was signalled: deliver what signals there
    /// are, and re-execute the instruction. Only for an abort from EL0.
    Refused,
}

/// Whether an abort taken from EL0 with this exception class is one
/// [`try_heal_user_abort`] can service: a data abort (a read or a write) or an
/// instruction abort (a fetch). Both carry a faulting address in `FAR_EL1` and
/// the same fault-status encoding; only a data abort also carries WnR.
///
/// Split out from the dispatcher because the dispatcher reads `ESR_EL1` and
/// `FAR_EL1` and so cannot be called from a test, while this can.
const fn el0_abort_is_healable(ec: u64) -> bool {
    ec == EC_DATA_ABORT_LOWER_EL || ec == EC_INSTRUCTION_ABORT_LOWER_EL
}

/// Whether an abort's ISS fault-status field reports "no translation at this
/// level" — DFSC for a data abort, IFSC for an instruction abort, same
/// encoding in bits [5:0] (Arm ARM DDI0487 D5.4), top four bits `0b0001` with
/// the level in the low two. This is the demand-paging case; `0b0011` is a
/// permission fault, which a fetch must not treat as one.
const fn abort_is_translation_fault(fsc: u64) -> bool {
    /// Top four bits of a translation fault's status code; the low two carry
    /// the level at which the walk found no entry.
    const FSC_TRANSLATION_FAULT_TOP: u64 = 0b00_0100;
    (fsc & 0b11_1100) == FSC_TRANSLATION_FAULT_TOP
}

/// Whether an abort's fault status says that the page is there, but nobody has used it since
/// its access flag was cleared (top four bits `0b0010`; Linux `fault_info`, "access flag
/// fault"). A CPU with `TCR_EL1.HA` sets the flag itself and never says so.
const fn abort_is_access_flag_fault(fsc: u64) -> bool {
    const FSC_ACCESS_FLAG_FAULT_TOP: u64 = 0b00_1000;
    (fsc & 0b11_1100) == FSC_ACCESS_FLAG_FAULT_TOP
}

/// Whether an abort was a store (`is_write_abort`): WnR, which an instruction that maintains
/// a cache reports too, though it writes nothing. CM (bit 8) tells that one.
const fn abort_is_write(iss: u64) -> bool {
    const ISS_WNR: u64 = 1 << 6;
    const ISS_CM: u64 = 1 << 8;
    iss & (ISS_WNR | ISS_CM) == ISS_WNR
}

/// `untagged_addr`: a user address without its top byte, in which a program may keep a tag
/// (`TCR_EL1.TBI0`). A kernel address stays as it is.
const fn untagged_addr(far: u64) -> u64 {
    far & (((far << 8) as i64) >> 8) as u64
}

#[unsafe(no_mangle)]
pub extern "C" fn rust_aarch64_sync_dispatch(frame: &mut TrapFrame) {
    dispatch_sync(frame);
    if frame.spsr & 0xF == 0 {
        // SAFETY: dispatch has dropped IRQ guards/locks on the task stack;
        // the vector restore keeps IRQs masked until eret restores user state.
        unsafe { narf_scheduler::stackful::finish_user_return() };
    }
}

/// Run a system call with IRQs on, as x86_64 does and as Linux `el0_svc` does
/// (`local_daif_restore(DAIF_PROCCTX)`): it may take long, and other CPUs wait for
/// this one to answer their interrupts. Returns whether it did.
///
/// Only for a task on its own kernel stack. In the older model, where a user task
/// leaves by a long jump out of the exception, the system call stays masked.
#[cfg(feature = "user-task-smp")]
fn open_syscall_irqs(frame: &TrapFrame) -> bool {
    let open = frame.spsr & 0xF == 0 && narf_scheduler::stackful::user_own_stack_enabled();
    if open {
        // SAFETY: the exception state is saved in the frame, on the task's own
        // kernel stack, and EL0 ran with IRQs on.
        unsafe { narf_arch::enable_interrupts() };
    }
    open
}

#[cfg(not(feature = "user-task-smp"))]
fn open_syscall_irqs(_frame: &TrapFrame) -> bool {
    false
}

/// `ctr_read_handler`: `MRS Xt, CTR_EL0` from EL0, which traps where the CPUs have
/// different caches (`narf_arch::aarch64::cpufeature`). The program gets what
/// holds on all of them. Returns whether `esr` is such a read.
fn emulate_ctr_read(frame: &mut TrapFrame, esr: u64) -> bool {
    /// `ESR_ELx_SYS64_ISS_SYS_OP_MASK`: everything but Rt.
    const SYS_OP_MASK: u64 = 0x3f_ffff & !(0x1f << 5);
    /// `ESR_ELx_SYS64_ISS_SYS_CTR_READ`: op0 3, op1 3, CRn 0, CRm 0, op2 1, read.
    const CTR_READ: u64 = (3 << 20) | (1 << 17) | (3 << 14) | 1;
    /// `DBG_SPSR_SS`.
    const SPSR_SS: u64 = 1 << 21;
    /// `PSR_BTYPE_MASK`.
    const SPSR_BTYPE: u64 = 0b11 << 10;
    if esr & SYS_OP_MASK != CTR_READ {
        return false;
    }
    let value = narf_arch::aarch64::cpufeature::ctr_el0();
    // Rt 31 is the zero register.
    set_trap_frame_gpr(frame, ((esr >> 5) & 0x1f) as u8, value);
    // `arm64_skip_faulting_instruction`: a tracer that steps the program stops
    // after this instruction, not after the next.
    frame.elr += 4;
    frame.spsr &= !(SPSR_SS | SPSR_BTYPE);
    true
}

fn dispatch_sync(frame: &mut TrapFrame) {
    // SAFETY: ESR_EL1 read at EL1 is always defined.
    let esr = unsafe { sysreg::read_esr_el1() };
    let ec = (esr >> 26) & 0x3F;

    // EL1 data abort on a kernel-stack guard with SP still inside the stack
    // (a store below SP, e.g. a faulting pre-indexed push): KSTACK_CHECK only
    // fires once SP itself has left the stack, so classify it here.
    if ec == 0x25 && frame.spsr & 0xF != 0 {
        // SAFETY: FAR_EL1 read at EL1 is always defined.
        let far = unsafe { sysreg::read_far_el1() };
        if let Some(hit) = narf_memory::kstack::guard_hit(far) {
            let sp = (frame as *const TrapFrame as u64) + 816;
            if let Some((pc, sp)) = super::super::kstack_overflow::report(
                "data abort",
                hit,
                far,
                frame.elr,
                sp,
                frame.x29,
            ) {
                extern "C" {
                    fn __narf_overflow_resume();
                }
                frame.elr = __narf_overflow_resume as usize as u64;
                frame.spsr = 0x3c5;
                frame.x29 = pc;
                frame.x30 = sp;
            }
            return;
        }
    }

    if ec == EC_SVC_AARCH64 {
        // Convention: x8 = syscall number, x0..x5 = args. Return
        // value placed in x0 (value) + x1 (status) so callers can
        // read both without a follow-up instruction.
        let num = frame.x8 as u32;
        let entry_pc = frame.elr;
        let irqs_on = open_syscall_irqs(frame);
        let mut ctx = Aarch64TrapContext::from_svc(frame);
        narf_userspace::kernel_syscall_entry(num, &mut ctx);
        // Signal-delivery hook: mirrors the x86_64 int-0x80 path.
        // `returning_to_user` guards against redirect-to-kernel
        // handlers (exit, longjmp) that rewrite SPSR to EL1h.
        // `num` is forwarded for SA_RESTART's restartable-syscall
        // table check — `svc #0` is 4 bytes on AArch64, so the
        // arch rewinds ELR by 4 instead of 2.
        // A parked read already rewound SVC. Match the x86 syscall-return
        // path: non-SA_RESTART handlers must complete that frame with EINTR,
        // while a completed syscall must never be rewound by signal delivery.
        let parked = narf_userspace::user_task::current_user_task().is_some_and(|u| {
            // SAFETY: current task owns this live context; atomic access only.
            unsafe {
                (*u).syscall_parked_restarting
                    .swap(false, core::sync::atomic::Ordering::AcqRel)
            }
        });
        if parked && ctx.rip() == entry_pc.wrapping_sub(4) {
            narf_userspace::handlers::default_signal_delivery_restart_pending(&mut ctx, num);
        } else if let Some(hook) = narf_userspace::signal_delivery_hook() {
            hook(&mut ctx, narf_userspace::handlers::SYSCALL_NUM_NONE);
        }
        // Linux's exit-to-user reschedule check: timer preemption is gated to
        // EL0 for user tasks, so a syscall-dense thread must still yield once
        // its slice is spent. This helper is a no-op outside own-stack mode.
        // sched_yield already either ceded to the executor or conservatively
        // established that there was no work to cede to. Avoid immediately
        // repeating its reschedule probe and clock read for the new/no-op slice.
        if narf_userspace::syscall_number(num) != narf_userspace::Syscall::Yield.raw() {
            // SAFETY: the live SVC frame is returning to EL0 and handler dispatch
            // has completed; own-stack park uses the same kernel_switch boundary.
            unsafe { narf_scheduler::stackful::maybe_resched_syscall_exit() };
        }
        if irqs_on {
            // SAFETY: masking IRQs has no memory effect. The way back to EL0,
            // or to where a handler redirected the frame, runs masked, and the
            // `eret` restores the mask of the frame.
            unsafe { narf_arch::disable_interrupts() };
        }
        return;
    }

    // SPSR_EL1.M[3:0] == 0b0000 (EL0t): the exception was taken from user mode.
    let from_el0 = frame.spsr & 0xF == 0;
    if from_el0 && ec == EC_SYS64 && emulate_ctr_read(frame, esr) {
        return;
    }
    let mut el0_far = 0u64;
    let mut el0_bus = false;
    if el0_abort_is_healable(ec) {
        // Count the fault for the faulting task: the per-CPU total moves
        // here (every EL0 data/instruction abort — the aarch64 shape of
        // x86's #PF-entry bump), and any task-bound page-faults event
        // tracking the task is attributed through the hook. MIN/MAJ are
        // counted at the resolution site, once the fault is known healed.
        // SAFETY: FAR_EL1 read at EL1 is always defined.
        let far = unsafe { sysreg::read_far_el1() };
        note_fault_event(frame, far, || {
            narf_lib::perf::note_sw_event(
                narf_userspace::handlers::current_task_id(),
                narf_lib::perf::SW_PAGE_FAULTS,
            );
        });
        // Demand paging / stack grow / COW split for the EL0 fault. On
        // success we `eret` back to the faulting user instruction — or, for an
        // instruction abort, to the instruction that could not be fetched.
        match try_heal_user_abort(frame, esr, far, true) {
            HealOutcome::Healed => return,
            HealOutcome::Refused => {
                let mut ctx = Aarch64TrapContext::from_svc(frame);
                if let Some(hook) = narf_userspace::handlers::signal_delivery_hook() {
                    hook(&mut ctx, narf_userspace::handlers::SYSCALL_NUM_NONE);
                }
                return;
            }
            outcome => {
                // A fatal signal can wake a task parked in demand-fault
                // reclaim. Consume it before routing the allocation failure as
                // a new synchronous SIGSEGV/SIGBUS; standard SIGKILL is
                // coalesced, so the reclaim wake is the task's one guaranteed
                // chance to leave the wait.
                if narf_userspace::handlers::current_task_fatal_signal_pending() {
                    let mut ctx = Aarch64TrapContext::from_svc(frame);
                    if let Some(hook) = narf_userspace::handlers::signal_delivery_hook() {
                        hook(&mut ctx, narf_userspace::handlers::SYSCALL_NUM_NONE);
                    }
                }
                el0_bus = outcome == HealOutcome::Bus;
            }
        }
        el0_far = far;
    } else if ec == EC_PC_ALIGN || ec == EC_WATCHPT_LOW {
        // SAFETY: FAR_EL1 read at EL1 is always defined; for a PC alignment
        // fault it holds the misaligned PC (`el0_pc`), for a watchpoint the
        // address the access was to.
        el0_far = unsafe { sysreg::read_far_el1() };
    }

    if from_el0 && serve_debug_exception(frame, ec, esr, el0_far) {
        // perf_sigtrap
        let mut ctx = Aarch64TrapContext::from_svc(frame);
        if let Some(hook) = narf_userspace::handlers::signal_delivery_hook() {
            hook(&mut ctx, narf_userspace::handlers::SYSCALL_NUM_NONE);
        }
        return;
    }

    // A user exception nothing healed raises the user's signal through the
    // same hook x86 uses (Linux `el0t_64_sync_handler`), instead of taking the
    // fatal path: handlers run, and with none installed the default action
    // terminates (or dumps) just this task.
    if from_el0 {
        if let Some((vector, addr)) = el0_signal_route(ec, esr, el0_far, frame.elr, frame.sp_el0) {
            // An alignment fault (signal 17: data-abort FSC_ALIGNMENT, PC
            // or SP misalignment) is a real fault for the task whether or
            // not a signal handler is installed: count it before delivery.
            if vector == 17 {
                note_fault_event(frame, addr, || {
                    narf_lib::perf::note_sw_event(
                        narf_userspace::handlers::current_task_id(),
                        narf_lib::perf::SW_ALIGNMENT_FAULTS,
                    );
                });
            }
            if let Some(hook) = narf_userspace::sync_signal_hook() {
                let info = narf_userspace::SyncFaultInfo {
                    addr,
                    bus: vector == 14 && el0_bus,
                    pkey: None,
                };
                let mut ctx = Aarch64TrapContext::from_svc(frame);
                if hook(&mut ctx, vector, info) {
                    return;
                }
            }
        }
    }

    if ec == EC_DATA_ABORT_CURRENT_EL {
        // `frame.elr` is the address of the faulting instruction — `vec.S`
        // saved it from ELR_EL1, and `RESTORE_ALL_GPRS` reloads ELR_EL1 from
        // this same slot on the way out, so rewriting the field is what
        // redirects the `eret`.

        // SAFETY: FAR_EL1 read at EL1 is always defined.
        let far = unsafe { sysreg::read_far_el1() };

        // A current-EL abort on a user-half address is a user page fault
        // taken from kernel mode (a guarded user copy touching a
        // not-yet-backed page): count it like the EL0 case. A kernel-half
        // abort is a kernel bug, not a task's fault.
        if in_user_half(far) {
            note_fault_event(frame, far, || {
                narf_lib::perf::note_sw_event(
                    narf_userspace::handlers::current_task_id(),
                    narf_lib::perf::SW_PAGE_FAULTS,
                );
            });
        }

        // HEAL FIRST. A guarded kernel↔user copy (`uaccess::copy_user_guarded`)
        // runs at EL1, so a fault while it touches a *legitimate but not-yet-
        // backed* user page (fresh mmap, stack-guard, COW-shared) surfaces
        // here as a current-EL abort. It must be demand-paged / stack-grown /
        // COW-split and resumed exactly like the EL0 case — never stolen by
        // the copy fixup below. Gated to the user half so a genuine kernel-
        // pointer bug can't be COW/demand-heal-attempted. This mirrors the
        // x86_64 #PF handler servicing a CPL=0 fault on a user vaddr.
        //
        // A guarded copy's recovery is lifted off this CPU for the heal: a
        // file-backed page can park the task on its read, any page on reclaim,
        // and the task can resume on another CPU (see `uaccess::suspend_guarded_copy`).
        let suspended = narf_arch::aarch64::uaccess::suspend_guarded_copy();
        // A Bus outcome is not healed: the guarded copy's fixup below turns
        // it into -EFAULT, as Linux's copy_*_user does over a SIGBUS page.
        let healed =
            in_user_half(far) && try_heal_user_abort(frame, esr, far, false) == HealOutcome::Healed;
        if let Some(s) = suspended {
            narf_arch::aarch64::uaccess::resume_guarded_copy(s);
        }
        if healed {
            return;
        }

        // BPF extable — a JIT-compiled probe load may fault by design; the
        // recovery is Linux's `ex_handler_bpf` (`bpf_jit_comp.c:1479`): zero
        // the destination register, resume at the fixup address. Runs after
        // the healing arm above so a demand-paged buffer isn't silently
        // zeroed.
        if let Some(rec) = narf_memory::bpf_extable::try_recover(frame.elr) {
            // A resume PC that is not instruction-aligned would eret
            // straight into a PC-alignment fault (ESR EC=0x22,
            // FAR=ELR odd — the wild-PC shape seen in CI); refuse it
            // and take the fatal path with the original frame instead.
            if rec.resume_pc & 0b11 == 0 {
                // One label per program, no per-fault-site stub.
                if !rec.zero_reg.is_none() {
                    set_trap_frame_gpr(frame, rec.zero_reg.0, 0);
                }
                frame.elr = rec.resume_pc;
                return;
            }
            let _ = writeln!(
                TrapWriter,
                "aarch64: refusing misaligned BPF resume PC {:#x} from ELR {:#x}",
                rec.resume_pc, frame.elr
            );
        }

        // Domain-enforcement fault containment (#4011 S2, aarch64 parity
        // with the x86_64 hook): a module inside its domain scope that
        // touched another domain's tagged memory takes a synchronous MTE
        // tag-check fault; resume at the entry trampoline, which
        // quarantines the module, instead of panicking the kernel.
        // Placement mirrors x86_64: after every legitimate recovery
        // surface (demand paging, COW, BPF extable) and before
        // `probe::consume`, whose single-shot latch a contained fault
        // must not consume. The classifier (tag-check DFSC only; FRAME
        // refused) and the armed-entry match (owner task, open domain, PC
        // inside the armed range) are the gate — builtins and
        // non-enforcement faults fall through unchanged to the panic
        // surface. The frame has no SP slot (`RESTORE_ALL_GPRS`
        // ends on the interrupted stack), so the recovery SP rides in
        // the `x9` slot and the recovery label adopts it as SP; the
        // vector-saved SCTLR/GCR restore puts TCF back to the mode the
        // module faulted in before the `eret`.
        if let Some((resume_pc, recovery_sp)) = narf_arch::aarch64::domain_fault::recover(
            narf_scheduler::current_task_id().raw(),
            narf_arch::current_domain_byte(),
            frame.elr,
            esr,
            far,
        ) {
            frame.elr = resume_pc;
            frame.x9 = recovery_sp;
            return;
        }

        // Recoverable-probe fixup (`uaccess::copy_user_guarded`). LAST, after
        // every legitimate healing surface: `consume` is a single-shot armed
        // latch, so an unhealable fault the copy is guarding against (a
        // validated-but-unmapped user pointer, or a racing munmap) redirects
        // ELR to the copy's recovery label and returns -EFAULT to the caller
        // instead of taking the fatal path. `consume` returns 0 when no probe
        // is armed, so ordinary kernel bugs still fall through to the printer.
        let recovery = narf_arch::aarch64::probe::consume(esr);
        if recovery != 0 && recovery & 0b11 == 0 {
            frame.elr = recovery;
            return;
        }
        if recovery != 0 {
            let _ = writeln!(
                TrapWriter,
                "aarch64: refusing misaligned probe recovery PC {recovery:#x} from ELR {:#x}",
                frame.elr
            );
        }
        // No entry / no armed probe — fatal, by design. A missing BPF entry is
        // a JIT bug, and resuming anyway would turn it into a corrupt register.
    }

    // The exit call at the end of a panic or of the kernel tests, with no
    // hypervisor to take it: step over it (`signal_exit` then returns).
    if ec == EC_UNKNOWN && !from_el0 && frame.elr & 0b11 == 0 {
        // SAFETY: the CPU has just fetched and refused this very instruction,
        // so its address is mapped, aligned and readable at EL1. The
        // alignment check keeps a wild ELR from faulting this read.
        let insn = unsafe { (frame.elr as *const u32).read_volatile() };
        if insn == narf_arch::aarch64::SEMIHOSTING_HLT {
            frame.elr += 4;
            return;
        }
    }

    // Non-recoverable synchronous exception — fatal.
    rust_aarch64_sync(frame);
}

/// Whether `a` is a canonical user-half (lower) address on aarch64.
///
/// User translations use `TTBR0_EL1` (top bits clear); the kernel half
/// uses `TTBR1_EL1` (top bits set). The 48-bit user ceiling matches
/// `validate_user_range`'s `in_user_half` in the userspace crate.
#[inline]
fn in_user_half(a: u64) -> bool {
    a < 0x0000_8000_0000_0000
}

/// Attempt to heal an abort whose faulting address is `far`, using the active
/// user address space: demand-page a fresh translation-fault page, grow the
/// stack down to it, note the first use of a page, or COW-split a write permission fault.
/// Returns `true` iff the fault was fully recovered and the faulting
/// instruction can be re-executed via `eret`.
///
/// Shared by the EL0 (lower-EL) data and instruction abort paths and the EL1
/// (current-EL) guarded user-copy path, so all apply the identical heal-first
/// policy. Instruction and data aborts share the fault-status encoding in ISS
/// bits [5:0] (IFSC and DFSC), which is what the translation-fault test below
/// reads. WnR (bit 6) exists only for a data abort and reads as zero for an
/// instruction abort, so a fetch is classified as a non-write and can never
/// take the COW arm — matching Linux, which sets `vm_flags = VM_EXEC` without
/// `FAULT_FLAG_WRITE` for `ESR_ELx_EC_IABT_LOW`.
///
/// `from_el0`: the abort was taken from user mode. `frame`: what it interrupted,
/// for the software events of a fault.
fn try_heal_user_abort(frame: &TrapFrame, esr: u64, far: u64, from_el0: bool) -> HealOutcome {
    // ISS field for a Data Abort (Arm ARM DDI0487 D5.4):
    //   bit  6  (WnR)  : 0 = read, 1 = write, or cache maintenance (bit 8, CM)
    //   bits [5:0] DFSC: fault status code. Top 4 bits 0b0011 indicate a
    //                    permission fault (level in the low 2 bits); 0b0001
    //                    indicates a translation fault (no PTE at that level),
    //                    0b0010 an access flag fault.
    let iss = esr & 0x01FF_FFFF;
    const DFSC_MASK: u64 = 0x3F;
    const DFSC_PERMISSION_FAULT_TOP: u64 = 0b00_1100;
    let is_write = abort_is_write(iss);
    let dfsc = iss & DFSC_MASK;
    let is_perm_fault = (dfsc & 0b11_1100) == DFSC_PERMISSION_FAULT_TOP;
    let is_translation_fault = abort_is_translation_fault(dfsc);
    let is_access_flag_fault = abort_is_access_flag_fault(dfsc);
    // The mappings know addresses without a tag (`do_page_fault`).
    let far = untagged_addr(far);

    // The kernel took the abort, on a user page that a copy touched. What the
    // address space needs to serve it (page tables, regions, a file's pages) is
    // not the memory of the domain that copied. The service can sleep: the
    // routing goes with the task.
    let _routing = (!from_el0).then(narf_arch::NeutralRouting::enter);

    // Stack auto-extension + demand paging on translation fault (no PTE
    // installed). mmap's deferred-back path surfaces here; if the next mapping
    // above the vaddr is a stack, it grows down to it.
    let mut bus = false;
    if is_translation_fault {
        if narf_userspace::handlers::handle_numa_hint_fault(far) {
            // A NUMA hinting fault heals without I/O: a minor fault.
            note_fault_event(frame, far, account_minor_fault);
            return HealOutcome::Healed;
        }
        if let Some(as_arc) = narf_userspace::active_user_as() {
            let v = narf_memory::VirtAddr::new(far);
            let r = serve_fault(frame, far, || {
                crate::bare::reclaim_wait::demand_page(&as_arc, v, from_el0, is_write)
            });
            if r.is_ok() {
                return HealOutcome::Healed;
            }
            if from_el0 && crate::bare::reclaim_wait::refused_for_now(r) {
                return HealOutcome::Refused;
            }
            // The file refused a mapped page: SIGBUS, never a stack grow.
            bus = r == Err(narf_memory::AddressSpaceError::Bus);
            // A guard marker is a final SIGSEGV, never a stack grow.
            let guard_fault = r == Err(narf_memory::AddressSpaceError::GuardPage);
            if !bus && !guard_fault {
                // SAFETY: same identity-map argument.
                let grown = unsafe {
                    as_arc.try_grow_stack_with_limits(
                        v,
                        narf_userspace::handlers::current_stack_growth_limits,
                    )
                };
                // The stack grew but there is no memory for the page. The
                // retried access faults on it as on any other and waits.
                if matches!(
                    grown,
                    Err(narf_memory::AddressSpaceError::ReclaimPressure(_))
                ) {
                    return HealOutcome::Healed;
                }
                if grown.is_ok() {
                    // Stack growth heals without I/O: a minor fault.
                    note_fault_event(frame, far, account_minor_fault);
                    return HealOutcome::Healed;
                }
            }
        }
    }
    // The leaf is there. An access that is not allowed faults again, with the access flag set,
    // and is told apart then.
    if is_access_flag_fault || (is_write && is_perm_fault) {
        if let Some(as_arc) = narf_userspace::active_user_as() {
            let v = narf_memory::VirtAddr::new(far);
            if as_arc.serve_present_leaf(v, is_write) || is_access_flag_fault {
                // Served without I/O: a minor fault.
                note_fault_event(frame, far, account_minor_fault);
                return HealOutcome::Healed;
            }
        }
    }
    if is_write && is_perm_fault {
        if let Some(as_arc) = narf_userspace::active_user_as() {
            let v = narf_memory::VirtAddr::new(far);
            let split = crate::bare::reclaim_wait::split_shared_page(&as_arc, v, from_el0);
            if from_el0 && crate::bare::reclaim_wait::refused_for_now(split) {
                return HealOutcome::Refused;
            }
            // The file refused the store (`page_mkwrite`).
            bus |= split == Err(narf_memory::AddressSpaceError::Bus);
            if split.is_ok() {
                // SAFETY: same identity-map argument; the region was just
                // touched by the split.
                let remapped = unsafe { as_arc.remap_page(v) };
                // Reclaim can take the page between this fault and the remap. Its
                // leaf is then a swap entry: the retried access faults again and
                // pages it back in. A page of a shared file can leave the mapping,
                // or the mapping can go, which the retried access finds out.
                if matches!(
                    remapped,
                    Err(narf_memory::AddressSpaceError::InSwap
                        | narf_memory::AddressSpaceError::Unmapped)
                ) {
                    return HealOutcome::Healed;
                }
                if remapped.is_ok() {
                    // A COW split heals without I/O: a minor fault.
                    note_fault_event(frame, far, account_minor_fault);
                    if from_el0 {
                        drop(as_arc);
                        crate::bare::reclaim_wait::throttle_over_high();
                    }
                    return HealOutcome::Healed;
                }
            }
        }
    }
    if bus {
        HealOutcome::Bus
    } else {
        HealOutcome::Unhealed
    }
}

/// Set one saved general-purpose register in a live trap frame.
///
/// `reg` is the aarch64 architectural register number, `0..=30` for
/// `x0..x30` — the encoding the JIT already emitted for the faulting
/// instruction's destination, so the BPF extable stores it verbatim.
///
/// `x31` is not a register here (it is XZR or SP depending on the
/// instruction), so it is silently ignored rather than mapped anywhere.
fn set_trap_frame_gpr(frame: &mut TrapFrame, reg: u8, value: u64) {
    match reg {
        0 => frame.x0 = value,
        1 => frame.x1 = value,
        2 => frame.x2 = value,
        3 => frame.x3 = value,
        4 => frame.x4 = value,
        5 => frame.x5 = value,
        6 => frame.x6 = value,
        7 => frame.x7 = value,
        8 => frame.x8 = value,
        9 => frame.x9 = value,
        10 => frame.x10 = value,
        11 => frame.x11 = value,
        12 => frame.x12 = value,
        13 => frame.x13 = value,
        14 => frame.x14 = value,
        15 => frame.x15 = value,
        16 => frame.x16 = value,
        17 => frame.x17 = value,
        18 => frame.x18 = value,
        19 => frame.x19 = value,
        20 => frame.x20 = value,
        21 => frame.x21 = value,
        22 => frame.x22 = value,
        23 => frame.x23 = value,
        24 => frame.x24 = value,
        25 => frame.x25 = value,
        26 => frame.x26 = value,
        27 => frame.x27 = value,
        28 => frame.x28 = value,
        29 => frame.x29 = value,
        30 => frame.x30 = value,
        _ => {}
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn rust_aarch64_sync_sp0(frame: &TrapFrame) -> ! {
    // SAFETY: ESR_EL1 always legal.
    let esr = unsafe { sysreg::read_esr_el1() };
    narf_console::begin_fatal_report();
    let _ = writeln!(TrapWriter, "\n*** AARCH64 SYNC (SP0) ***  ESR={:#x}", esr);
    dump_frame(frame);
    // `__panic_unhandled`.
    narf_console::fatal_exception(format_args!("Unhandled exception"), FATAL_EXIT_CODE)
}

#[unsafe(no_mangle)]
pub extern "C" fn rust_aarch64_serror(frame: &TrapFrame) -> ! {
    // SAFETY: ESR_EL1 always legal.
    let esr = unsafe { sysreg::read_esr_el1() };
    narf_console::begin_fatal_report();
    let _ = writeln!(TrapWriter, "\n*** AARCH64 SError ***  ESR={:#x}", esr);
    dump_frame(frame);
    // `arm64_serror_panic`.
    narf_console::fatal_exception(
        format_args!("Asynchronous SError Interrupt"),
        FATAL_EXIT_CODE,
    )
}

// `vec.S`'s KSTACK_CHECK hard-codes the slot and the tested bit.
const _: () = assert!(narf_memory::kstack::KSTACK_L0_SLOT == 279);
const _: () = assert!(narf_memory::kstack::KSTACK_SHIFT == 17);

/// Overflow-stack size per CPU. Linux's arm64 `OVERFLOW_STACK_SIZE` is 4 KiB;
/// NARF's report also walks and prints a backtrace, so it gets 16 KiB.
const OVERFLOW_STACK_BYTES: usize = 16 * 1024;

/// IRQ-stack size per CPU: Linux arm64 `IRQ_STACK_SIZE` parity with
/// the x86_64 hardirq stack, from the arch model so the sizing
/// decision lives in one place.
const IRQ_STACK_BYTES: usize = narf_arch::irq_stack_model::IRQ_STACK_BYTES;

/// Deepest IRQ nesting the accounting treats as nesting rather than
/// a bug (arch model). The handler still runs past it — an IRQ
/// cannot be dropped — but the entry is counted as an overflow.
const IRQ_MAX_NESTING: u64 = narf_arch::irq_stack_model::MAX_NESTING as u64;

/// This CPU's entry stacks, pointed to by `TPIDR_EL1` (unused
/// otherwise: NARF finds the CPU id via MPIDR). `vec.S` reads this
/// before it may store anything on the overflow path, and the IRQ
/// dispatch shim reads it to switch stacks, so the field offsets
/// are part of the asm contract — asserted below, do not reorder.
/// Linux keeps a per-CPU offset in `TPIDR_EL1` for the same reason;
/// here it is a direct pointer to the one per-CPU block entry code
/// needs.
#[repr(C)]
struct PerCpuStacks {
    /// Top of the guarded overflow stack, or 0 if it could not be
    /// allocated (the overflow path then hangs rather than
    /// reporting on a stack it does not have).
    overflow_top: u64,
    /// Base of the guarded IRQ stack, or 0 if not installed.
    irq_base: u64,
    /// Top of the guarded IRQ stack, or 0 if not installed. The
    /// shim switches SP here, saving the interrupted SP and LR in
    /// the top 16-byte slot.
    irq_top: u64,
    /// Current IRQ dispatch nesting depth on the IRQ stack.
    irq_depth: u64,
    /// Deepest nesting seen.
    irq_max_depth: u64,
    /// IRQ dispatches run on the IRQ stack, nested included.
    irq_entries: u64,
    /// Entries past [`IRQ_MAX_NESTING`].
    irq_overflows: u64,
}

const _: () = assert!(core::mem::offset_of!(PerCpuStacks, overflow_top) == 0);
const _: () = assert!(core::mem::offset_of!(PerCpuStacks, irq_base) == 8);
const _: () = assert!(core::mem::offset_of!(PerCpuStacks, irq_top) == 16);
const _: () = assert!(core::mem::offset_of!(PerCpuStacks, irq_depth) == 24);
const _: () = assert!(core::mem::offset_of!(PerCpuStacks, irq_max_depth) == 32);
const _: () = assert!(core::mem::offset_of!(PerCpuStacks, irq_entries) == 40);
const _: () = assert!(core::mem::offset_of!(PerCpuStacks, irq_overflows) == 48);
const _: () = assert!(IRQ_MAX_NESTING == 8);

/// Each CPU's block, which outlasts the time that the CPU is off.
static PERCPU_STACKS: [AtomicPtr<PerCpuStacks>; narf_lib::percpu::MAX_CPUS] =
    [const { AtomicPtr::new(core::ptr::null_mut()) }; narf_lib::percpu::MAX_CPUS];

/// This CPU's [`PerCpuStacks`], or `None` before
/// [`init_percpu_stacks`] published it (`TPIDR_EL1` is zeroed by
/// `init_traps` / the AP vector install, so the null check is
/// sound from the first vector entry).
fn percpu_stacks() -> Option<&'static PerCpuStacks> {
    let ptr: u64;
    // SAFETY: TPIDR_EL1 is an EL1 software register; reading it has
    // no architectural side effect.
    unsafe {
        core::arch::asm!("mrs {p}, tpidr_el1", p = out(reg) ptr, options(nomem, nostack));
    }
    if ptr == 0 {
        None
    } else {
        // SAFETY: a non-zero TPIDR_EL1 is only ever written by
        // `init_percpu_stacks` with a leaked `PerCpuStacks` that
        // lives for the life of the CPU.
        Some(unsafe { &*(ptr as *const PerCpuStacks) })
    }
}

/// Snapshot of this CPU's IRQ-stack accounting and high-water mark.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IrqStackReport {
    /// Current nesting depth.
    pub depth: u64,
    /// Deepest nesting seen.
    pub max_depth: u64,
    /// IRQ dispatches run on the IRQ stack.
    pub entries: u64,
    /// Entries past the nesting cap.
    pub overflows: u64,
    /// Deepest bytes ever used, from the paint scan.
    pub high_water_bytes: usize,
    /// Total IRQ-stack size.
    pub total_bytes: usize,
    /// The bottom canary is intact (false suspects an overflow
    /// reached the base; the guard page below is the hard stop).
    pub canary_intact: bool,
}

/// Report this CPU's IRQ stack, or `None` if it is not installed.
/// The high-water mark is a paint scan (`stack_highwater`): the
/// stack was painted at install and the lowest overwritten word is
/// the deepest use. A snapshot — an IRQ landing mid-scan on this
/// CPU can only deepen the true mark, never corrupt the scan
/// (aligned word reads).
pub fn irq_stack_report() -> Option<IrqStackReport> {
    let stacks = percpu_stacks()?;
    if stacks.irq_base == 0 || stacks.irq_top <= stacks.irq_base {
        return None;
    }
    let words = ((stacks.irq_top - stacks.irq_base) / 8) as usize;
    // SAFETY: [irq_base, irq_top) is this CPU's guarded IRQ stack,
    // mapped for the life of the CPU; the scan only reads it.
    let image = unsafe { core::slice::from_raw_parts(stacks.irq_base as *const u64, words) };
    let scan = narf_memory::stack_highwater::scan(image);
    // SAFETY: the accounting fields are written only by the asm
    // shim on this CPU with IRQs masked at entry; volatile reads
    // keep the snapshot honest against that writer.
    let (depth, max_depth, entries, overflows) = unsafe {
        (
            core::ptr::addr_of!(stacks.irq_depth).read_volatile(),
            core::ptr::addr_of!(stacks.irq_max_depth).read_volatile(),
            core::ptr::addr_of!(stacks.irq_entries).read_volatile(),
            core::ptr::addr_of!(stacks.irq_overflows).read_volatile(),
        )
    };
    Some(IrqStackReport {
        depth,
        max_depth,
        entries,
        overflows,
        high_water_bytes: scan.used_bytes,
        total_bytes: scan.total_bytes,
        canary_intact: scan.canary_intact,
    })
}

/// Give this CPU its overflow and IRQ stacks and publish them in
/// `TPIDR_EL1`, which `vec.S` reads before it may store anything,
/// and the stack that it receives frames on
/// (`narf_memory::softirq_stack`).
/// All are guarded `KernelStack`s and live for the life of the
/// CPU. Must run on each CPU before it runs anything on a guarded
/// stack and before IRQs are unmasked on it; until it runs,
/// `TPIDR_EL1` is zero and IRQ dispatch stays on the interrupted
/// stack. A stack that cannot be allocated is left uninstalled
/// (logged) rather than failing bring-up: IRQ dispatch then keeps
/// the old on-task-stack behaviour, and the overflow path hangs
/// instead of reporting — both strictly no worse than not having
/// the stack. Call once whenever a CPU starts: one that was off gets
/// the stacks back that it had.
pub fn init_percpu_stacks() {
    let slot = &PERCPU_STACKS[narf_lib::percpu::current_cpu()];
    let mut stacks = slot.load(Ordering::Relaxed);
    if stacks.is_null() {
        stacks = new_percpu_stacks();
        slot.store(stacks, Ordering::Relaxed);
    }
    // Publish last: before this write TPIDR_EL1 is zero and every
    // entry path takes its no-stack fallback.
    // SAFETY: TPIDR_EL1 is an EL1 software register no other NARF
    // code writes; `stacks` is leaked for the life of the CPU.
    unsafe {
        core::arch::asm!(
            "msr tpidr_el1, {p}",
            p = in(reg) stacks as u64,
            options(nomem, nostack)
        );
    }
}

/// The stacks of a CPU that starts for the first time, never freed.
fn new_percpu_stacks() -> *mut PerCpuStacks {
    let stacks: &'static mut PerCpuStacks =
        alloc::boxed::Box::leak(alloc::boxed::Box::new(PerCpuStacks {
            overflow_top: 0,
            irq_base: 0,
            irq_top: 0,
            irq_depth: 0,
            irq_max_depth: 0,
            irq_entries: 0,
            irq_overflows: 0,
        }));
    match narf_memory::kstack::KernelStack::alloc(OVERFLOW_STACK_BYTES) {
        Ok(stack) => {
            stacks.overflow_top = stack.top() & !0xF;
            narf_memory::kstack::set_cpu_stack(
                narf_memory::kstack::CpuStack::Exception,
                0,
                stack.base(),
                stacks.overflow_top,
            );
            core::mem::forget(stack); // per-CPU, never freed
        }
        Err(e) => {
            let _ = writeln!(Writer, "  kstack: no overflow stack for this CPU: {e:?}");
        }
    }
    match narf_memory::kstack::KernelStack::alloc(IRQ_STACK_BYTES) {
        Ok(stack) => {
            let base = stack.base();
            let top = stack.top() & !0xF;
            // Paint for the high-water scan: canary at the base
            // word, paint above it. The stack is not in use yet —
            // the shim cannot switch to it until TPIDR_EL1 is
            // published.
            // SAFETY: [base, top) is the fresh guarded stack just
            // allocated for this CPU and nothing else references it.
            unsafe {
                let words = ((top - base) / 8) as usize;
                let image = core::slice::from_raw_parts_mut(base as *mut u64, words);
                if let Some((canary, rest)) = image.split_first_mut() {
                    *canary = narf_memory::stack_highwater::CANARY;
                    rest.fill(narf_memory::stack_highwater::PAINT);
                }
            }
            stacks.irq_base = base;
            stacks.irq_top = top;
            narf_memory::kstack::set_cpu_stack(narf_memory::kstack::CpuStack::Irq, 0, base, top);
            core::mem::forget(stack); // per-CPU, never freed
        }
        Err(e) => {
            let _ = writeln!(
                Writer,
                "  kstack: no IRQ stack for this CPU, IRQ dispatch stays on the task stack: {e:?}"
            );
        }
    }
    use narf_memory::softirq_stack::{install, SOFTIRQ_STACK_BYTES};
    match narf_memory::kstack::KernelStack::alloc(SOFTIRQ_STACK_BYTES) {
        Ok(stack) => install(stack),
        Err(e) => {
            let _ = writeln!(Writer, "  kstack: no softirq stack for this CPU: {e:?}");
        }
    }
    // Publish last: before this write TPIDR_EL1 is zero and every
    // entry path takes its no-stack fallback.
    // SAFETY: TPIDR_EL1 is an EL1 software register no other NARF
    // code writes; `stacks` is leaked for the life of the CPU.
    unsafe {
        core::arch::asm!(
            "msr tpidr_el1, {p}",
            p = in(reg) stacks as *mut PerCpuStacks as u64,
            options(nomem, nostack)
        );
    }
    stacks
}

/// `vec.S` `__narf_kstack_overflow`: an exception was taken with SP below the
/// base of a guarded kernel stack. Runs on this CPU's overflow stack; `old_sp`
/// is the overflowed SP. Reports (task, bounds, guard address, backtrace) and
/// panics, unless a kernel test armed this exact overflow, in which case the
/// frame is redirected to retire the task and this returns.
#[unsafe(no_mangle)]
pub extern "C" fn rust_aarch64_bad_stack(frame: &mut TrapFrame, old_sp: u64) {
    // SAFETY: FAR_EL1 / ESR_EL1 reads are always legal at EL1.
    let (far, esr) = unsafe { (sysreg::read_far_el1(), sysreg::read_esr_el1()) };
    let push = old_sp.wrapping_sub(816);
    let hit = narf_memory::kstack::guard_hit(far)
        .map(|h| (far, h))
        .or_else(|| narf_memory::kstack::guard_hit(push).map(|h| (push, h)));
    let Some((fault, hit)) = hit else {
        panic!(
            "kernel stack overflow (bad stack): sp {old_sp:#x} is outside every kernel stack \
             (far {far:#x} esr {esr:#x} elr {:#x})",
            frame.elr
        );
    };
    if let Some((pc, sp)) =
        super::super::kstack_overflow::report("bad stack", hit, fault, frame.elr, old_sp, frame.x29)
    {
        extern "C" {
            fn __narf_overflow_resume();
        }
        frame.elr = __narf_overflow_resume as usize as u64;
        // EL1h with D, A, I, F masked: the resume runs to a context switch.
        frame.spsr = 0x3c5;
        frame.x29 = pc;
        frame.x30 = sp;
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn rust_aarch64_unimpl(frame: &TrapFrame) -> ! {
    narf_console::begin_fatal_report();
    let _ = writeln!(TrapWriter, "\n*** AARCH64 vector: unimplemented slot ***");
    dump_frame(frame);
    // `__panic_unhandled`.
    narf_console::fatal_exception(format_args!("Unhandled exception"), FATAL_EXIT_CODE)
}

// ── TrapContext impl for the SVC path ──────────────────────────────

use narf_userspace::{
    signal_frame, SigDeliveryParams, SyscallArgs, SyscallReturn, TrapContext, SA_ONSTACK,
    SA_RESTART, SA_SIGINFO,
};

/// aarch64 `TrapContext` wrapper around a live SVC-trap frame.
struct Aarch64TrapContext<'a> {
    frame: &'a mut TrapFrame,
    args: SyscallArgs,
}

impl<'a> Aarch64TrapContext<'a> {
    fn from_svc(frame: &'a mut TrapFrame) -> Self {
        let args = SyscallArgs {
            arg0: frame.x0,
            arg1: frame.x1,
            arg2: frame.x2,
            arg3: frame.x3,
            arg4: frame.x4,
            arg5: frame.x5,
        };
        Self { frame, args }
    }
    fn restore_user_state(&mut self, state: &narf_arch::aarch64::user_mode::UserState) {
        self.frame.x0 = state.x[0];
        self.frame.x1 = state.x[1];
        self.frame.x2 = state.x[2];
        self.frame.x3 = state.x[3];
        self.frame.x4 = state.x[4];
        self.frame.x5 = state.x[5];
        self.frame.x6 = state.x[6];
        self.frame.x7 = state.x[7];
        self.frame.x8 = state.x[8];
        self.frame.x9 = state.x[9];
        self.frame.x10 = state.x[10];
        self.frame.x11 = state.x[11];
        self.frame.x12 = state.x[12];
        self.frame.x13 = state.x[13];
        self.frame.x14 = state.x[14];
        self.frame.x15 = state.x[15];
        self.frame.x16 = state.x[16];
        self.frame.x17 = state.x[17];
        self.frame.x18 = state.x[18];
        self.frame.x19 = state.x[19];
        self.frame.x20 = state.x[20];
        self.frame.x21 = state.x[21];
        self.frame.x22 = state.x[22];
        self.frame.x23 = state.x[23];
        self.frame.x24 = state.x[24];
        self.frame.x25 = state.x[25];
        self.frame.x26 = state.x[26];
        self.frame.x27 = state.x[27];
        self.frame.x28 = state.x[28];
        self.frame.x29 = state.x[29];
        self.frame.x30 = state.x[30];
        self.frame.elr = state.pc;
        self.frame.spsr = state.spsr;
        self.frame.sp_el0 = state.sp;
    }
}

impl<'a> TrapContext for Aarch64TrapContext<'a> {
    fn args(&self) -> &SyscallArgs {
        &self.args
    }

    fn set_return(&mut self, ret: SyscallReturn) {
        self.frame.x0 = ret.value;
        self.frame.x1 = ret.status as u64;
    }

    fn user_rsp(&self) -> u64 {
        self.frame.sp_el0
    }

    fn rip(&self) -> u64 {
        self.frame.elr
    }

    fn set_rip(&mut self, rip: u64) {
        self.frame.elr = rip;
    }

    fn redirect_to_kernel(&mut self, rip: u64, rsp: u64) -> bool {
        // Rewrite ELR_EL1 to the kernel landing; SPSR_EL1's mode
        // field picks EL1h (SP_ELx selected). Push the requested
        // kernel stack into x30 so the landing can `mov sp, x30`
        // if it wants a custom stack (a naked trampoline can also
        // load a full jmpbuf rsp separately).
        self.frame.elr = rip;
        // SPSR_EL1: M[4:0] = 0b00101 (EL1h), DAIF cleared.
        self.frame.spsr = 0x0000_0000_0000_0005;
        self.frame.x30 = rsp;
        true
    }

    /// Snapshot the user-mode CPU state for fork(2)'s
    /// trap-frame inheritance path. Same shape contract as the
    /// x86_64 implementation: caller passes a writable region of
    /// at least `size_of::<UserState>()` bytes, this routine
    /// writes the saved x0..=x30 GPRs, the post-trap PC (ELR),
    /// the user-mode SP (SP_EL0 — still holding the user value
    /// because the EL1 trap path swapped to SP_EL1), and SPSR.
    ///
    /// `valid` is set to 1 so resume paths can distinguish a
    /// captured state from a zeroed placeholder.
    unsafe fn save_user_state(&self, out: *mut u8) -> bool {
        use narf_userspace::user_task::UserState;
        // SAFETY: caller declared `out` is writable for at least
        // `size_of::<UserState>()` bytes — the trait's contract.
        // SAFETY: Valid memory or trusted environment
        let s = unsafe { &mut *(out as *mut UserState) };
        let f = &self.frame;
        // x0..=x30 (31 registers).
        s.x[0] = f.x0;
        s.x[1] = f.x1;
        s.x[2] = f.x2;
        s.x[3] = f.x3;
        s.x[4] = f.x4;
        s.x[5] = f.x5;
        s.x[6] = f.x6;
        s.x[7] = f.x7;
        s.x[8] = f.x8;
        s.x[9] = f.x9;
        s.x[10] = f.x10;
        s.x[11] = f.x11;
        s.x[12] = f.x12;
        s.x[13] = f.x13;
        s.x[14] = f.x14;
        s.x[15] = f.x15;
        s.x[16] = f.x16;
        s.x[17] = f.x17;
        s.x[18] = f.x18;
        s.x[19] = f.x19;
        s.x[20] = f.x20;
        s.x[21] = f.x21;
        s.x[22] = f.x22;
        s.x[23] = f.x23;
        s.x[24] = f.x24;
        s.x[25] = f.x25;
        s.x[26] = f.x26;
        s.x[27] = f.x27;
        s.x[28] = f.x28;
        s.x[29] = f.x29;
        s.x[30] = f.x30;
        // PC: ELR_EL1 was advanced past the trapping `svc #0`
        // instruction by the architecturally-correct trap path,
        // so resuming here lands at the next user instruction.
        s.pc = f.elr;
        // SPSR_EL1 carries the user-mode PSTATE (NZCV / DAIF /
        // mode bits) the resume path will restore.
        s.spsr = f.spsr;
        // SP_EL0 is CPU-local: a blocking syscall may have run other tasks.
        // The vector entry saved this task's value alongside its GPRs.
        s.sp = f.sp_el0;
        s.valid = 1;
        true
    }

    unsafe fn load_user_state(&mut self, src: *const u8) -> bool {
        // The PSTATE bits a user frame may carry (Linux `valid_native_regs`
        // past `SPSR_EL1_AARCH64_RES0_BITS`): NZCV, TCO, DIT, SS, SSBS and
        // BTYPE. EL0t, AArch64 and D, A, I, F clear are kept whatever the
        // state says.
        const USER_PSTATE: u64 = 0xF320_1C00;
        // A user frame only: a kernel one is not a thread's to change.
        if (self.frame.spsr & 0xF) != 0 {
            return false;
        }
        // SAFETY: the caller guarantees `src` is a whole, initialised
        // `UserState` (the trait's contract).
        let mut state = unsafe { *(src as *const narf_arch::aarch64::user_mode::UserState) };
        state.spsr &= USER_PSTATE;
        self.restore_user_state(&state);
        self.args = SyscallArgs {
            arg0: state.x[0],
            arg1: state.x[1],
            arg2: state.x[2],
            arg3: state.x[3],
            arg4: state.x[4],
            arg5: state.x[5],
        };
        true
    }

    fn user_fp_state(&self, out: &mut narf_userspace::syscall::UserFpBytes) -> bool {
        // A user frame only: a kernel one holds no thread's FP/SIMD state.
        if (self.frame.spsr & 0xF) != 0 {
            return false;
        }
        // SAFETY: `user_fp` is an initialised 528-byte `UserFpState`, which
        // the vector entry saved and the return restores; `out` is as long.
        unsafe {
            core::ptr::copy_nonoverlapping(
                self.frame.user_fp.as_ptr(),
                out.as_mut_ptr(),
                out.len(),
            );
        }
        true
    }

    fn set_user_fp_state(&mut self, src: &narf_userspace::syscall::UserFpBytes) -> bool {
        if (self.frame.spsr & 0xF) != 0 {
            return false;
        }
        // SAFETY: as above; every bit pattern of the Q registers, FPCR and
        // FPSR is one the return may load (their RES0 bits are ignored).
        unsafe {
            core::ptr::copy_nonoverlapping(
                src.as_ptr(),
                self.frame.user_fp.as_mut_ptr(),
                src.len(),
            );
        }
        true
    }

    fn returning_to_user(&self) -> bool {
        // SPSR_EL1 M[3:0] encodes the exception level + stack-pointer
        // selection on eret. EL0t (AArch64 EL0 with SP_EL0) = 0b0000.
        // Any other value means the frame is heading into a kernel mode
        // (EL1t = 0b0100, EL1h = 0b0101, etc.) — a redirect_to_kernel
        // call sets SPSR to 0x0000_0000_0000_0005 (EL1h), so this
        // guard correctly short-circuits signal delivery for those.
        (self.frame.spsr & 0xF) == 0
    }

    fn perform_sigreturn(&mut self, frame: u64, is_rt: bool) -> bool {
        if !is_rt {
            return false;
        }
        let Some((state, fp)) = super::signal::restore(frame) else {
            return false;
        };
        self.restore_user_state(&state);
        self.frame.user_fp = fp;
        true
    }

    fn deliver_signal(&mut self, params: &SigDeliveryParams) -> bool {
        if params.restorer != 0 {
            let mut state = narf_arch::aarch64::user_mode::UserState::default();
            // SAFETY: correctly aligned, writable UserState of the required size.
            unsafe {
                self.save_user_state(core::ptr::addr_of_mut!(state).cast());
            }
            if !super::signal::deliver(&mut state, &self.args, params, &self.frame.user_fp) {
                return false;
            }
            self.restore_user_state(&state);
            return true;
        }
        // AArch64 signal delivery. Mirrors the x86_64 path; the frame
        // layouts are architecture-specific but the three SA_* flags
        // are honoured identically.
        //
        //   * SA_RESTART: AArch64 SVC instruction is 4 bytes (W32
        //     encoding), so the SAVED PC (ELR restored by sigreturn)
        //     is rewound by 4, not 2.  Ref: Arm ARM DDI0487 C6.2.298
        //     (SVC encoding). Matches Linux's
        //     arch/arm64/kernel/signal.c where `sigreturn_common`
        //     uses `user_pt_regs.pc` and the rewind is simply
        //     `regs->pc - 4` in `do_signal` when SA_RESTART is set.
        //
        //   * SA_ONSTACK: altstack top = sp + size; grows downward.
        //     User SP is the frame's `sp_el0`. No red-zone
        //     on AArch64 (the ABI does not define one for the kernel
        //     SVC entry point); we push the frame directly at
        //     SP_EL0 - frame_size.
        //
        //   * SA_SIGINFO: lays out [fallback_return][siginfo_t 128 B]
        //     [AArch64UContext] and sets the handler's x1 = &siginfo,
        //     x2 = &ucontext (AArch64 C ABI: x0 = arg0, x1 = arg1,
        //     x2 = arg2). Ref: Linux
        //     arch/arm64/kernel/signal.c::setup_rt_frame_user and
        //     arch/arm64/include/uapi/asm/ucontext.h.
        //
        // Stack layout (low → high addresses, SP grows downward):
        //
        //   Classic:
        //     [sp + 0  ]  fallback_return (8 B)
        //     [sp + 8  ]  AArch64SigContext (saved GPRs + PC)
        //
        //   SA_SIGINFO:
        //     [sp + 0  ]  fallback_return (8 B)
        //     [sp + 8  ]  siginfo_t (128 B)
        //     [sp + 136]  AArch64UContext
        //
        // On AArch64 the SP must be 16-byte aligned at function entry
        // (AAPCS64 §6.2.2). We round the frame base down to 16 bytes.
        let fallback_return = self.frame.elr;
        let want_siginfo = (params.flags & SA_SIGINFO) != 0;

        let frame_size = if want_siginfo {
            8 + 128 + (core::mem::size_of::<AArch64UContext>() as u64)
        } else {
            8 + (core::mem::size_of::<AArch64SigContext>() as u64)
        };

        // Not the register itself: a system call that waited can have run
        // other tasks (see `save_user_state`).
        let user_sp = self.frame.sp_el0;

        let stack_top = if (params.flags & SA_ONSTACK) != 0 && params.altstack_sp != 0 {
            params.altstack_sp.wrapping_add(params.altstack_size)
        } else {
            user_sp
        };
        // AAPCS64 §6.2.2: SP must be 16-byte aligned at function
        // entry. Round frame base down to 16; the `| 0x8` trick used
        // on x86_64 (for the SysV `call` slot) does not apply here —
        // on AArch64 there is no implicit call instruction that shifts
        // the stack by 8 before the prologue.
        let raw_sp = stack_top.wrapping_sub(frame_size);
        let new_sp = raw_sp & !0xFu64;

        // SA_RESTART: rewind saved PC by 4 (SVC W32 instruction size).
        let saved_pc = if (params.flags & SA_RESTART) != 0 && params.restartable_syscall {
            self.frame.elr.wrapping_sub(4)
        } else {
            self.frame.elr
        };

        if want_siginfo {
            let siginfo_vaddr = new_sp.wrapping_add(8);
            let uctx_vaddr = siginfo_vaddr.wrapping_add(128);

            let uctx = AArch64UContext {
                uc_flags: 0,
                uc_link: 0,
                uc_stack_sp: params.altstack_sp,
                uc_stack_flags: if (params.flags & SA_ONSTACK) != 0 && params.altstack_sp != 0 {
                    1 /* SS_ONSTACK */
                } else {
                    0
                },
                _pad: 0,
                uc_stack_size: params.altstack_size,
                uc_mcontext: AArch64MContext {
                    fault_address: params.si_addr,
                    x: [
                        self.frame.x0,
                        self.frame.x1,
                        self.frame.x2,
                        self.frame.x3,
                        self.frame.x4,
                        self.frame.x5,
                        self.frame.x6,
                        self.frame.x7,
                        self.frame.x8,
                        self.frame.x9,
                        self.frame.x10,
                        self.frame.x11,
                        self.frame.x12,
                        self.frame.x13,
                        self.frame.x14,
                        self.frame.x15,
                        self.frame.x16,
                        self.frame.x17,
                        self.frame.x18,
                        self.frame.x19,
                        self.frame.x20,
                        self.frame.x21,
                        self.frame.x22,
                        self.frame.x23,
                        self.frame.x24,
                        self.frame.x25,
                        self.frame.x26,
                        self.frame.x27,
                        self.frame.x28,
                        self.frame.x29,
                        self.frame.x30,
                        user_sp,
                    ],
                    pc: saved_pc,
                    pstate: self.frame.spsr,
                    fpctx: 0,
                    reserved: [0; 8],
                },
                uc_sigmask: narf_userspace::signal_mask_for_delivery(),
            };

            // SAFETY: the exception handler runs on behalf of the EL0 task, in
            // its address space; `new_sp` may be any address.
            let written = unsafe {
                signal_frame::write(new_sp, &fallback_return)
                    && signal_frame::write_bytes(siginfo_vaddr, &params.siginfo_bytes())
                    && signal_frame::write(uctx_vaddr, &uctx)
            };
            if !written {
                return false;
            }

            // Update user SP via MSR so eret enters the handler at
            // the new SP_EL0. x0 = signum (arg0), x1 = &siginfo
            // (arg1), x2 = &ucontext (arg2). ELR = handler entry.
            // SAFETY: msr SP_EL0 at EL1 is unconditionally valid.
            unsafe {
                core::arch::asm!(
                    "msr SP_EL0, {v}",
                    v = in(reg) new_sp,
                    options(nostack, preserves_flags),
                );
            }
            self.frame.sp_el0 = new_sp;
            self.frame.x0 = params.signum as u64;
            self.frame.x1 = siginfo_vaddr;
            self.frame.x2 = uctx_vaddr;
            self.frame.elr = params.handler;
            true
        } else {
            // Classic 1-arg path: [fallback_return][AArch64SigContext].
            let ctx_vaddr = new_sp.wrapping_add(8);
            let ctx = AArch64SigContext {
                x: [
                    self.frame.x0,
                    self.frame.x1,
                    self.frame.x2,
                    self.frame.x3,
                    self.frame.x4,
                    self.frame.x5,
                    self.frame.x6,
                    self.frame.x7,
                    self.frame.x8,
                    self.frame.x9,
                    self.frame.x10,
                    self.frame.x11,
                    self.frame.x12,
                    self.frame.x13,
                    self.frame.x14,
                    self.frame.x15,
                    self.frame.x16,
                    self.frame.x17,
                    self.frame.x18,
                    self.frame.x19,
                    self.frame.x20,
                    self.frame.x21,
                    self.frame.x22,
                    self.frame.x23,
                    self.frame.x24,
                    self.frame.x25,
                    self.frame.x26,
                    self.frame.x27,
                    self.frame.x28,
                    self.frame.x29,
                    self.frame.x30,
                    user_sp,
                ],
                pc: saved_pc,
                spsr: self.frame.spsr,
                signum: params.signum as u64,
                _pad: [0; 3],
            };

            // SAFETY: see SA_SIGINFO branch.
            let written = unsafe {
                signal_frame::write(new_sp, &fallback_return)
                    && signal_frame::write(ctx_vaddr, &ctx)
            };
            if !written {
                return false;
            }
            // SAFETY: msr SP_EL0 at EL1 is unconditionally valid.
            unsafe {
                core::arch::asm!(
                    "msr SP_EL0, {v}",
                    v = in(reg) new_sp,
                    options(nostack, preserves_flags),
                );
            }
            // x0 = signum; x1 = &sigcontext (trampoline reads it for
            // sigreturn via sys_sigreturn on handler return).
            self.frame.sp_el0 = new_sp;
            self.frame.x0 = params.signum as u64;
            self.frame.x1 = ctx_vaddr;
            self.frame.elr = params.handler;
            true
        }
    }
}

// ── AArch64 signal frame types ─────────────────────────────────────
//
// Mirror of the x86_64 SigContext / McContext / UContext types but
// for AArch64. Layout follows Linux's
//   arch/arm64/include/uapi/asm/ucontext.h  (ucontext_t)
//   arch/arm64/include/uapi/asm/sigcontext.h (sigcontext)
// so a future libc shim / debugger unwinder can walk the same fields.

/// Saved GPR + PC state for the classic (non-SA_SIGINFO) sigframe.
/// x[31] holds SP_EL0, not LR — LR is already in x[30].
#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct AArch64SigContext {
    /// x0..x30 + SP_EL0 (index 31). Layout exactly as Linux
    /// `arch/arm64/include/uapi/asm/sigcontext.h::sigcontext::regs`.
    pub x: [u64; 32],
    /// ELR_EL1 at trap time (post-SVC advancement, or SA_RESTART-
    /// rewound). Maps to Linux `sigcontext::pc`.
    pub pc: u64,
    /// SPSR_EL1 at trap time. Maps to Linux `sigcontext::pstate`.
    pub spsr: u64,
    /// Signal number. Not part of the Linux struct but stored here so
    /// `sys_sigreturn` can log it without an extra parameter.
    pub signum: u64,
    pub _pad: [u64; 3],
}

/// Machine context embedded in `AArch64UContext`. Matches
/// `arch/arm64/include/uapi/asm/sigcontext.h::sigcontext` (the Linux
/// mcontext_t for AArch64 is identical to sigcontext).
#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct AArch64MContext {
    /// Faulting address (FAR_EL1) for fault-type signals; 0 for
    /// async signals. Maps to Linux `sigcontext::fault_address`.
    pub fault_address: u64,
    /// x0..x30 + SP_EL0 (index 31). See AArch64SigContext::x.
    pub x: [u64; 32],
    /// Saved PC (ELR). Maps to Linux `sigcontext::pc`.
    pub pc: u64,
    /// Saved PSTATE (SPSR_EL1). Maps to Linux `sigcontext::pstate`.
    pub pstate: u64,
    /// Reserved for future FP/SIMD context pointer. 0 = none.
    pub fpctx: u64,
    pub reserved: [u64; 8],
}

/// AArch64 `ucontext_t`. Layout per
/// `arch/arm64/include/uapi/asm/ucontext.h`:
///   uc_flags, uc_link, uc_stack (sigaltstack), uc_mcontext,
///   uc_sigmask.
#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct AArch64UContext {
    pub uc_flags: u64,
    pub uc_link: u64,
    pub uc_stack_sp: u64,
    pub uc_stack_flags: i32,
    // 4-byte hole so uc_stack_size aligns to 8 bytes (matches
    // Linux `stack_t` layout on 64-bit). A field, so that it is written as
    // zeros.
    pub _pad: u32,
    pub uc_stack_size: u64,
    pub uc_mcontext: AArch64MContext,
    pub uc_sigmask: u64,
}

// ── Kernel-test smokes for the aarch64 TrapContext save path ──────

use narf_kernel_test::{kernel_test_in, TestResult};

fn smoke_aarch64_trap_save_user_state_round_trip() -> TestResult {
    // Build a synthetic TrapFrame with deterministic GPRs / ELR /
    // SPSR, wrap it in Aarch64TrapContext, snapshot via
    // save_user_state, and verify every field landed in the
    // expected slot. SP_EL0 is hardware-readable from kernel
    // mode; we set it before the call so the saved `s.sp`
    // matches.
    use core::mem::MaybeUninit;
    use narf_userspace::user_task::UserState;

    // Dummy frame — every register slot gets a unique sentinel
    // so a swapped pair would be obvious in the assertion.
    let mut frame = TrapFrame {
        domain_sctlr: 0,
        domain_gcr: 0,
        x30: 0x3030_3030_3030_3030,
        sp_el0: SP_SENTINEL,
        elr: 0xE1E1_E1E1_E1E1_E1E1u64,
        spsr: 0x0000_0000_8000_0000, // arbitrary PSTATE
        x0: 0x0000_0000_0000_0000,
        x1: 0x0101_0101_0101_0101,
        x2: 0x0202_0202_0202_0202,
        x3: 0x0303_0303_0303_0303,
        x4: 0x0404_0404_0404_0404,
        x5: 0x0505_0505_0505_0505,
        x6: 0x0606_0606_0606_0606,
        x7: 0x0707_0707_0707_0707,
        x8: 0x0808_0808_0808_0808,
        x9: 0x0909_0909_0909_0909,
        x10: 0x0A0A_0A0A_0A0A_0A0A,
        x11: 0x0B0B_0B0B_0B0B_0B0B,
        x12: 0x0C0C_0C0C_0C0C_0C0C,
        x13: 0x0D0D_0D0D_0D0D_0D0D,
        x14: 0x0E0E_0E0E_0E0E_0E0E,
        x15: 0x0F0F_0F0F_0F0F_0F0F,
        x16: 0x1010_1010_1010_1010,
        x17: 0x1111_1111_1111_1111,
        x18: 0x1212_1212_1212_1212,
        x19: 0x1313_1313_1313_1313,
        x20: 0x1414_1414_1414_1414,
        x21: 0x1515_1515_1515_1515,
        x22: 0x1616_1616_1616_1616,
        x23: 0x1717_1717_1717_1717,
        x24: 0x1818_1818_1818_1818,
        x25: 0x1919_1919_1919_1919,
        x26: 0x1A1A_1A1A_1A1A_1A1A,
        x27: 0x1B1B_1B1B_1B1B_1B1B,
        x28: 0x1C1C_1C1C_1C1C_1C1C,
        x29: 0x1D1D_1D1D_1D1D_1D1D,
        user_fp: narf_arch::aarch64::user_mode::UserFpState::zeroed(),
    };

    // Pre-load SP_EL0 with a sentinel and remember the prior
    // value so the test is non-disruptive across re-runs.
    const SP_SENTINEL: u64 = 0x7F00_0000_0000_BEEF;
    let prior_sp_el0: u64;
    // SAFETY: SP_EL0 read/write at EL1 is unconditional and has
    // no side effects when EL0 is not currently executing.
    // SAFETY: Valid memory or trusted environment
    unsafe {
        core::arch::asm!(
            "mrs {p}, SP_EL0",
            "msr SP_EL0, {n}",
            p = out(reg) prior_sp_el0,
            n = in(reg) SP_SENTINEL,
            options(nostack, preserves_flags),
        );
    }

    let ctx = Aarch64TrapContext::from_svc(&mut frame);
    let mut buf = MaybeUninit::<UserState>::zeroed();
    // SAFETY: destination is a freshly-zeroed `UserState`-sized
    // stack slot — the trait's contract.
    // SAFETY: Valid memory or trusted environment
    let ok = unsafe { ctx.save_user_state(buf.as_mut_ptr() as *mut u8) };

    // Restore the prior SP_EL0 immediately so any later test
    // that depends on it observes the boot-state value.
    // SAFETY: `msr SP_EL0` at EL1 is unconditional and side-effect-free
    // while EL0 is not executing; `prior_sp_el0` is the value read above.
    // SAFETY: Valid memory or trusted environment
    unsafe {
        core::arch::asm!(
            "msr SP_EL0, {p}",
            p = in(reg) prior_sp_el0,
            options(nostack, preserves_flags),
        );
    }

    if !ok {
        return TestResult::Fail("save_user_state returned false");
    }
    // SAFETY: save_user_state returned true → it wrote a valid
    // UserState into the buffer.
    // SAFETY: Valid memory or trusted environment
    let s = unsafe { buf.assume_init() };

    if s.x[0] != 0x0000_0000_0000_0000 {
        return TestResult::Fail("x0 mismatch");
    }
    if s.x[1] != 0x0101_0101_0101_0101 {
        return TestResult::Fail("x1 mismatch");
    }
    if s.x[15] != 0x0F0F_0F0F_0F0F_0F0F {
        return TestResult::Fail("x15 mismatch");
    }
    if s.x[28] != 0x1C1C_1C1C_1C1C_1C1C {
        return TestResult::Fail("x28 mismatch");
    }
    if s.x[29] != 0x1D1D_1D1D_1D1D_1D1D {
        return TestResult::Fail("x29 mismatch");
    }
    if s.x[30] != 0x3030_3030_3030_3030 {
        return TestResult::Fail("x30 mismatch");
    }
    if s.pc != 0xE1E1_E1E1_E1E1_E1E1u64 {
        return TestResult::Fail("pc != ELR");
    }
    if s.spsr != 0x0000_0000_8000_0000 {
        return TestResult::Fail("spsr mismatch");
    }
    if s.sp != SP_SENTINEL {
        return TestResult::Fail("sp != SP_EL0");
    }
    if s.valid != 1 {
        return TestResult::Fail("valid != 1");
    }
    TestResult::Pass
}
kernel_test_in!("aarch64", smoke_aarch64_trap_save_user_state_round_trip);

fn smoke_aarch64_irq_stack_report() -> TestResult {
    // The boot CPU's IRQ stack is installed before kernel tests run
    // and the timer has been dispatching on it: the report must
    // name the full 16 KiB stack, a sane nesting account, an
    // intact canary, and a high-water mark inside the stack that
    // at least covers the saved-SP/LR slot.
    let Some(report) = irq_stack_report() else {
        return TestResult::Fail("irq stack not installed on boot CPU");
    };
    if report.total_bytes != IRQ_STACK_BYTES {
        return TestResult::Fail("irq stack size wrong");
    }
    if !report.canary_intact {
        return TestResult::Fail("irq stack canary smashed");
    }
    if report.entries == 0 || report.max_depth == 0 {
        return TestResult::Fail("no irq dispatch accounted on irq stack");
    }
    if report.depth > report.max_depth || report.max_depth > IRQ_MAX_NESTING {
        return TestResult::Fail("irq nesting account insane");
    }
    if report.high_water_bytes < 16 || report.high_water_bytes > report.total_bytes {
        return TestResult::Fail("irq stack high-water insane");
    }
    TestResult::Pass
}
kernel_test_in!("aarch64", smoke_aarch64_irq_stack_report);

// ── SA_* delivery smokes (aarch64 parity) ─────────────────────────
//
// Mirrors the x86_64 SA_* smoke set. Each test builds a synthetic
// TrapFrame, sets SP_EL0 to the top of a kernel-resident scratch
// buffer, calls deliver_signal, and reads the frame + scratch buffer
// back to verify the outputs. SP_EL0 is saved/restored around each
// test so the test harness state is not corrupted.

/// 4 KiB scratch buffer aligned to 16 bytes — enough for any sigframe.
#[repr(C, align(16))]
struct Aarch64SmokeStack {
    bytes: [u8; 4096],
}

impl Aarch64SmokeStack {
    const fn new() -> Self {
        Self { bytes: [0; 4096] }
    }
    fn top(&self) -> u64 {
        self.bytes.as_ptr() as u64 + self.bytes.len() as u64
    }
    fn base(&self) -> u64 {
        self.bytes.as_ptr() as u64
    }
    fn len(&self) -> u64 {
        self.bytes.len() as u64
    }
}

fn smoke_aarch64_trap_frame(elr: u64) -> TrapFrame {
    TrapFrame {
        domain_sctlr: 0,
        domain_gcr: 0,
        x30: 0x3030_3030_3030_3030,
        sp_el0: 0,
        elr,
        spsr: 0x0000_0000_0000_0000, // M[3:0] = 0 → EL0t
        x0: 0x0001,
        x1: 0x0002,
        x2: 0x0003,
        x3: 0x0004,
        x4: 0x0005,
        x5: 0x0006,
        x6: 0x0007,
        x7: 0x0008,
        x8: 0x0009,
        x9: 0x000A,
        x10: 0x000B,
        x11: 0x000C,
        x12: 0x000D,
        x13: 0x000E,
        x14: 0x000F,
        x15: 0x0010,
        x16: 0x0011,
        x17: 0x0012,
        x18: 0x0013,
        x19: 0x0014,
        x20: 0x0015,
        x21: 0x0016,
        x22: 0x0017,
        x23: 0x0018,
        x24: 0x0019,
        x25: 0x001A,
        x26: 0x001B,
        x27: 0x001C,
        x28: 0x001D,
        x29: 0x001E,
        user_fp: narf_arch::aarch64::user_mode::UserFpState::zeroed(),
    }
}

/// SA_RESTART: saved ELR (the PC sigreturn restores) must be rewound
/// by 4 bytes (AArch64 SVC is a W32 instruction) when the flag is set
/// and the outer trap is a restartable syscall.
fn smoke_aarch64_sa_restart_rewinds_elr() -> TestResult {
    let _on_kernel_stack = narf_userspace::signal_frame::allow_kernel_stack();
    let stack = Aarch64SmokeStack::new();
    const POST_TRAP_ELR: u64 = 0xABCD_0000_1234_5678;
    let mut frame = smoke_aarch64_trap_frame(POST_TRAP_ELR);
    frame.sp_el0 = stack.top();

    let params = SigDeliveryParams {
        handler: 0xDEAD_BEEF,
        restorer: 0,
        signum: 10,
        flags: SA_RESTART,
        altstack_sp: 0,
        altstack_size: 0,
        restartable_syscall: true,
        prerewound_syscall: false,
        si_raw: None,
        si_code: 0,
        si_addr: 0,
        si_value: 0,
        si_pid: 0,
        si_uid: 0,
    };

    // Set SP_EL0 to the scratch buffer top so deliver_signal has a
    // valid (kernel-mapped) stack to write into. Save and restore
    // the prior value around the test.
    let prior_sp: u64;
    // SAFETY: `mrs`/`msr SP_EL0` at EL1 read/write the EL0 stack pointer
    // unconditionally with no side effects while EL0 is not executing;
    // `stack.top()` is a kernel-mapped scratch-buffer address.
    // SAFETY: Valid memory or trusted environment
    unsafe {
        core::arch::asm!(
            "mrs {p}, SP_EL0",
            "msr SP_EL0, {n}",
            p = out(reg) prior_sp,
            n = in(reg) stack.top(),
            options(nostack, preserves_flags),
        );
    }

    let mut ctx = Aarch64TrapContext::from_svc(&mut frame);
    let ok = ctx.deliver_signal(&params);

    // SAFETY: `msr SP_EL0` at EL1 restores the EL0 stack pointer
    // unconditionally; `prior_sp` is the value read above.
    // SAFETY: Valid memory or trusted environment
    unsafe {
        core::arch::asm!(
            "msr SP_EL0, {p}",
            p = in(reg) prior_sp,
            options(nostack, preserves_flags),
        );
    }

    if !ok {
        return TestResult::Fail("deliver_signal returned false");
    }

    // Read back the SigContext from the new SP + 8.
    // SP after delivery is stored as the SP_EL0 the arch wrote;
    // we already restored SP_EL0, but we can recover new_sp as
    // frame.elr is now the handler — and the sigctx was written at
    // old new_sp + 8. Easier: compute new_sp from the classic frame
    // size arithmetic (top - frame_size) & !15.
    let frame_size = 8 + core::mem::size_of::<AArch64SigContext>() as u64;
    let new_sp = (stack.top().wrapping_sub(frame_size)) & !0xFu64;
    let sc_vaddr = new_sp + 8;
    // SAFETY: we just wrote an AArch64SigContext there.
    let sc = unsafe { core::ptr::read_volatile(sc_vaddr as *const AArch64SigContext) };

    if sc.pc != POST_TRAP_ELR.wrapping_sub(4) {
        return TestResult::Fail("SA_RESTART did not rewind saved ELR by 4");
    }
    if frame.x0 != 10 {
        return TestResult::Fail("x0 not set to signum");
    }
    if frame.elr != 0xDEAD_BEEF {
        return TestResult::Fail("ELR not set to handler entry");
    }
    TestResult::Pass
}
kernel_test_in!("aarch64", smoke_aarch64_sa_restart_rewinds_elr);

/// SA_ONSTACK with a valid altstack: frame must be placed within the
/// altstack region, not on the user SP.
fn smoke_aarch64_sa_onstack_uses_altstack() -> TestResult {
    let _on_kernel_stack = narf_userspace::signal_frame::allow_kernel_stack();
    let user_stack = Aarch64SmokeStack::new();
    let altstack = Aarch64SmokeStack::new();
    let mut frame = smoke_aarch64_trap_frame(0xDEAD_F00D);
    frame.sp_el0 = user_stack.top();

    let params = SigDeliveryParams {
        handler: 0xBABE_FACE,
        restorer: 0,
        signum: 12,
        flags: SA_ONSTACK,
        altstack_sp: altstack.base(),
        altstack_size: altstack.len(),
        restartable_syscall: false,
        prerewound_syscall: false,
        si_raw: None,
        si_code: 0,
        si_addr: 0,
        si_value: 0,
        si_pid: 0,
        si_uid: 0,
    };

    let prior_sp: u64;
    // SAFETY: `mrs`/`msr SP_EL0` at EL1 read/write the EL0 stack pointer
    // unconditionally with no side effects while EL0 is not executing;
    // `user_stack.top()` is a kernel-mapped scratch-buffer address.
    // SAFETY: Valid memory or trusted environment
    unsafe {
        core::arch::asm!(
            "mrs {p}, SP_EL0",
            "msr SP_EL0, {n}",
            p = out(reg) prior_sp,
            n = in(reg) user_stack.top(),
            options(nostack, preserves_flags),
        );
    }
    let mut ctx = Aarch64TrapContext::from_svc(&mut frame);

    // Read SP_EL0 back after delivery to see where the frame landed.
    let ok = ctx.deliver_signal(&params);
    let delivered_sp: u64;
    // SAFETY: `mrs SP_EL0` captures the EL0 SP that deliver_signal wrote
    // and `msr SP_EL0` restores the prior value; both are unconditional
    // EL1 accesses with no side effects while EL0 is not executing.
    // SAFETY: Valid memory or trusted environment
    unsafe {
        core::arch::asm!(
            "mrs {v}, SP_EL0",
            "msr SP_EL0, {p}",
            v = out(reg) delivered_sp,
            p = in(reg) prior_sp,
            options(nostack, preserves_flags),
        );
    }

    if !ok {
        return TestResult::Fail("deliver_signal returned false");
    }

    let alt_lo = altstack.base();
    let alt_hi = altstack.base() + altstack.len();
    if delivered_sp < alt_lo || delivered_sp >= alt_hi {
        return TestResult::Fail("SA_ONSTACK frame not within altstack");
    }
    let usr_lo = user_stack.base();
    let usr_hi = user_stack.base() + user_stack.len();
    if delivered_sp >= usr_lo && delivered_sp < usr_hi {
        return TestResult::Fail("SA_ONSTACK frame leaked onto user stack");
    }
    TestResult::Pass
}
kernel_test_in!("aarch64", smoke_aarch64_sa_onstack_uses_altstack);

/// `setup_rt_frame` asks `access_ok` about the frame: it does not go to memory
/// that is not the program's, whatever SP_EL0 or the alternate stack says.
fn smoke_aarch64_signal_frame_stays_in_user_memory() -> TestResult {
    const FILL: u8 = 0xA5;
    const PC: u64 = 0x0040_1000;
    let mut stack = Aarch64SmokeStack::new();
    stack.bytes.fill(FILL);
    // Both layouts without a restorer, and an alternate stack.
    for flags in [0, SA_SIGINFO, SA_ONSTACK] {
        let params = SigDeliveryParams {
            handler: 0x0040_2000,
            restorer: 0,
            signum: 10,
            flags,
            altstack_sp: stack.base(),
            altstack_size: stack.len(),
            restartable_syscall: false,
            prerewound_syscall: false,
            si_raw: None,
            si_code: 0,
            si_addr: 0,
            si_value: 0,
            si_pid: 0,
            si_uid: 0,
        };
        let mut frame = smoke_aarch64_trap_frame(PC);
        frame.sp_el0 = stack.top();
        let prior_sp: u64;
        // SAFETY: SP_EL0 may be read and written at EL1 while EL0 is not
        // executing.
        unsafe {
            core::arch::asm!(
                "mrs {p}, SP_EL0",
                "msr SP_EL0, {n}",
                p = out(reg) prior_sp,
                n = in(reg) stack.top(),
                options(nostack, preserves_flags),
            );
        }
        let delivered = Aarch64TrapContext::from_svc(&mut frame).deliver_signal(&params);
        let left_sp: u64;
        // SAFETY: as above.
        unsafe {
            core::arch::asm!(
                "mrs {v}, SP_EL0",
                "msr SP_EL0, {p}",
                v = out(reg) left_sp,
                p = in(reg) prior_sp,
                options(nostack, preserves_flags),
            );
        }
        if delivered || frame.elr != PC || left_sp != stack.top() {
            return TestResult::Fail("a signal frame was built outside user memory");
        }
        // SAFETY: in the buffer. Volatile, as nothing else says that it can
        // have changed.
        let intact = (0..stack.len())
            .all(|at| unsafe { ((stack.base() + at) as *const u8).read_volatile() } == FILL);
        if !intact {
            return TestResult::Fail("a refused signal frame was written outside user memory");
        }
    }
    TestResult::Pass
}
kernel_test_in!("aarch64", smoke_aarch64_signal_frame_stays_in_user_memory);

/// Every EL0 synchronous exception class routes to the signal Linux raises
/// (`el0t_64_sync_handler`). aarch64 used to send every unhealed EL0 fault to
/// the fatal path, so no SIGSEGV/SIGBUS/SIGILL/SIGTRAP handler ever ran —
/// crash reporters, JIT fault handlers and debuggers all depend on them.
fn smoke_aarch64_el0_exceptions_route_to_linux_signals() -> TestResult {
    const FAR: u64 = 0x0000_7fff_dead_b000;
    const PC: u64 = 0x0000_4000_0000_1234;
    const SP: u64 = 0x0000_7fff_ffff_e003;
    const FSC_TRANSLATION_L3: u64 = 0b00_0111;
    const FSC_PERMISSION_L3: u64 = 0b00_1111;
    /// (exception class, ISS fault-status bits, expected route, what).
    type Case = (u64, u64, Option<(u64, u64)>, &'static str);
    let cases: [Case; 19] = [
        (
            EC_DATA_ABORT_LOWER_EL,
            FSC_TRANSLATION_L3,
            Some((14, FAR)),
            "data abort, translation",
        ),
        (
            EC_DATA_ABORT_LOWER_EL,
            FSC_PERMISSION_L3,
            Some((14, FAR)),
            "data abort, permission",
        ),
        (
            EC_DATA_ABORT_LOWER_EL,
            FSC_ALIGNMENT,
            Some((17, FAR)),
            "data abort, alignment",
        ),
        (
            EC_INSTRUCTION_ABORT_LOWER_EL,
            FSC_TRANSLATION_L3,
            Some((14, FAR)),
            "instruction abort",
        ),
        (EC_PC_ALIGN, 0, Some((17, FAR)), "PC alignment"),
        (EC_SP_ALIGN, 0, Some((17, SP)), "SP alignment"),
        (EC_UNKNOWN, 0, Some((6, PC)), "undefined instruction"),
        (EC_BTI, 0, Some((6, PC)), "BTI"),
        (
            EC_ILLEGAL_STATE,
            0,
            Some((6, PC)),
            "illegal execution state",
        ),
        (EC_FP_EXC64, 0, Some((16, PC)), "floating-point exception"),
        (0x18, 0, Some((6, PC)), "trapped system register access"),
        (0x19, 0, Some((6, PC)), "SVE without access"),
        (0x1D, 0, Some((6, PC)), "SME without access"),
        (0x3F, 0, Some((6, PC)), "unallocated class"),
        (EC_BRK64, 0, Some((3, PC)), "BRK"),
        (EC_SOFTSTP_LOW, 0, Some((1, PC)), "software step"),
        (
            EC_BREAKPT_LOW,
            0,
            Some((narf_userspace::SYNC_HW_BREAKPOINT, PC)),
            "breakpoint",
        ),
        (
            EC_WATCHPT_LOW,
            0,
            Some((narf_userspace::SYNC_HW_BREAKPOINT, FAR)),
            "watchpoint",
        ),
        (EC_SVC_AARCH64, 0, None, "SVC (a syscall, not a fault)"),
    ];
    for (ec, iss, want, _what) in cases {
        if el0_signal_route(ec, iss, FAR, PC, SP) != want {
            return TestResult::Fail("an EL0 exception class routes to the wrong signal");
        }
    }
    // An EL1 abort never takes the user-signal route.
    if el0_signal_route(EC_DATA_ABORT_CURRENT_EL, FSC_TRANSLATION_L3, FAR, PC, SP).is_some() {
        return TestResult::Fail("an EL1 data abort was routed to a user signal");
    }
    TestResult::Pass
}
kernel_test_in!(
    "aarch64",
    smoke_aarch64_el0_exceptions_route_to_linux_signals
);

/// The trapped read of `CTR_EL0` of a machine with unlike CPUs.
fn smoke_aarch64_ctr_read_is_emulated() -> TestResult {
    const CTR_INTO_X7: u64 = (EC_SYS64 << 26) | (1 << 25) | 0x32_c001 | (7 << 5);
    let mut frame = smoke_aarch64_trap_frame(0x1000);
    frame.spsr = 1 << 21;
    frame.x7 = 0;
    if !emulate_ctr_read(&mut frame, CTR_INTO_X7) {
        return TestResult::Fail("a read of CTR_EL0 was not recognised");
    }
    if frame.x7 != narf_arch::aarch64::cpufeature::ctr_el0() || frame.elr != 0x1004 {
        return TestResult::Fail("the register must hold the common CTR_EL0");
    }
    if frame.spsr != 0 {
        return TestResult::Fail("a step must end behind the emulated instruction");
    }
    // DCZID_EL0 (op2 7) and a write are somebody else's.
    for other in [CTR_INTO_X7 | (7 << 17), CTR_INTO_X7 & !1] {
        if emulate_ctr_read(&mut frame, other) {
            return TestResult::Fail("only reads of CTR_EL0 are emulated");
        }
    }
    TestResult::Pass
}
kernel_test_in!("aarch64", smoke_aarch64_ctr_read_is_emulated);

/// The CPU gives EL0 what Linux gives it: the instructions that `CTR_EL0`,
/// cache maintenance and the vDSO's clock need, and not the interrupt masks,
/// the timers or the PMU.
fn smoke_aarch64_el0_controls_are_linux_defaults() -> TestResult {
    // SAFETY: kernel tests run at EL1.
    if unsafe { narf_arch::aarch64::el0_access::is_current_cpu_initialised() } {
        TestResult::Pass
    } else {
        TestResult::Fail("EL0's access to registers and cache instructions is not as set up")
    }
}
kernel_test_in!("aarch64", smoke_aarch64_el0_controls_are_linux_defaults);

/// SA_SIGINFO: handler receives x0 = signum, x1 = &siginfo,
/// x2 = &ucontext; siginfo prefix bytes + mcontext.pc match the
/// params we passed in.
fn smoke_aarch64_sa_siginfo_sets_three_args() -> TestResult {
    let _on_kernel_stack = narf_userspace::signal_frame::allow_kernel_stack();
    let stack = Aarch64SmokeStack::new();
    const POST_TRAP_ELR: u64 = 0xFEED_FACE_C0DE_BABE;
    let mut frame = smoke_aarch64_trap_frame(POST_TRAP_ELR);
    frame.sp_el0 = stack.top();

    let params = SigDeliveryParams {
        handler: 0xCAFE_F00D,
        restorer: 0,
        signum: 11, // SIGSEGV
        flags: SA_SIGINFO,
        altstack_sp: 0,
        altstack_size: 0,
        restartable_syscall: false,
        prerewound_syscall: false,
        si_raw: None,
        si_code: 1, // SEGV_MAPERR
        si_addr: 0xDEAD_AAAA,
        si_value: 0,
        si_pid: 0,
        si_uid: 0,
    };

    let prior_sp: u64;
    // SAFETY: `mrs`/`msr SP_EL0` at EL1 read/write the EL0 stack pointer
    // unconditionally with no side effects while EL0 is not executing;
    // `stack.top()` is a kernel-mapped scratch-buffer address.
    // SAFETY: Valid memory or trusted environment
    unsafe {
        core::arch::asm!(
            "mrs {p}, SP_EL0",
            "msr SP_EL0, {n}",
            p = out(reg) prior_sp,
            n = in(reg) stack.top(),
            options(nostack, preserves_flags),
        );
    }
    let mut ctx = Aarch64TrapContext::from_svc(&mut frame);
    let ok = ctx.deliver_signal(&params);
    // Capture delivered SP_EL0 before restoring.
    let delivered_sp: u64;
    // SAFETY: `mrs SP_EL0` captures the EL0 SP that deliver_signal wrote
    // and `msr SP_EL0` restores the prior value; both are unconditional
    // EL1 accesses with no side effects while EL0 is not executing.
    // SAFETY: Valid memory or trusted environment
    unsafe {
        core::arch::asm!(
            "mrs {v}, SP_EL0",
            "msr SP_EL0, {p}",
            v = out(reg) delivered_sp,
            p = in(reg) prior_sp,
            options(nostack, preserves_flags),
        );
    }

    if !ok {
        return TestResult::Fail("deliver_signal returned false");
    }

    // x0 = signum, x1 = &siginfo, x2 = &ucontext.
    if frame.x0 != 11 {
        return TestResult::Fail("x0 != signum");
    }
    let siginfo_vaddr = delivered_sp + 8;
    if frame.x1 != siginfo_vaddr {
        return TestResult::Fail("x1 != &siginfo");
    }
    let uctx_vaddr = siginfo_vaddr + 128;
    if frame.x2 != uctx_vaddr {
        return TestResult::Fail("x2 != &ucontext");
    }
    if frame.elr != 0xCAFE_F00D {
        return TestResult::Fail("ELR != handler");
    }

    // Read siginfo prefix.
    // SAFETY: deliver_signal wrote 128 B of siginfo there.
    unsafe {
        let signo = (siginfo_vaddr as *const i32).read_unaligned();
        let code = ((siginfo_vaddr + 8) as *const i32).read_unaligned();
        let addr = ((siginfo_vaddr + 16) as *const u64).read_unaligned();
        if signo != 11 {
            return TestResult::Fail("siginfo.si_signo mismatch");
        }
        if code != 1 {
            return TestResult::Fail("siginfo.si_code mismatch");
        }
        if addr != 0xDEAD_AAAA {
            return TestResult::Fail("siginfo.si_addr mismatch");
        }
    }

    // mcontext.pc must be the unmodified post-trap ELR (no SA_RESTART).
    let mctx_pc_offset = core::mem::offset_of!(AArch64UContext, uc_mcontext)
        + core::mem::offset_of!(AArch64MContext, pc);
    // SAFETY: deliver_signal wrote an AArch64UContext at uctx_vaddr.
    let saved_pc = unsafe { ((uctx_vaddr + mctx_pc_offset as u64) as *const u64).read_unaligned() };
    if saved_pc != POST_TRAP_ELR {
        return TestResult::Fail("mcontext.pc != saved post-trap ELR");
    }
    TestResult::Pass
}
kernel_test_in!("aarch64", smoke_aarch64_sa_siginfo_sets_three_args);

fn dump_frame(f: &TrapFrame) {
    // Fatal-path only (every caller is `-> !`): the KASLR offset the boot log
    // no longer carries, so the slid registers below can be symbolised.
    let _ = writeln!(
        TrapWriter,
        "  {}",
        narf_memory::kaslr::KernelOffset::current()
    );
    let _ = writeln!(TrapWriter, "  x0:  {:#018x}   x1:  {:#018x}", f.x0, f.x1);
    let _ = writeln!(TrapWriter, "  x2:  {:#018x}   x3:  {:#018x}", f.x2, f.x3);
    let _ = writeln!(TrapWriter, "  x30: {:#018x}", f.x30);
}

/// An EL0 *fetch* from a page with no translation must reach the same healer
/// as a load or a store.
///
/// aarch64 raises a different exception class for a fetch than for a data
/// access, and this dispatcher handled only the data-abort classes: an
/// instruction abort fell through to `rust_aarch64_sync` and killed the task.
/// Nothing produced an unbacked *executable* user page before demand-paged
/// program text, so the gap was latent — and it is invisible to a test that
/// resolves a page by calling `demand_alloc_page` directly, because that never
/// goes through the trap dispatcher at all. With demand-paged text every
/// aarch64 process dies on its first instruction without the instruction-abort
/// arm, so the classification is pinned here.
fn smoke_aarch64_instruction_abort_is_demand_healable() -> TestResult {
    // EC 0b100000 — Instruction Abort from a lower EL. This is the one the
    // dispatcher used to drop.
    if !el0_abort_is_healable(0b10_0000) {
        return TestResult::Fail("EL0 instruction abort is not routed to the healer");
    }
    // EC 0b100100 — Data Abort from a lower EL, the case that always worked.
    if !el0_abort_is_healable(0b10_0100) {
        return TestResult::Fail("EL0 data abort stopped being routed to the healer");
    }
    // A current-EL abort is a kernel fault: it has its own arm (BPF extable,
    // guarded-copy fixup) and must not be swept into the EL0 path.
    if el0_abort_is_healable(0b10_0101) || el0_abort_is_healable(0b10_0001) {
        return TestResult::Fail("a current-EL abort must not take the EL0 heal path");
    }
    // An `svc` is not an abort.
    if el0_abort_is_healable(EC_SVC_AARCH64) {
        return TestResult::Fail("SVC must not take the abort heal path");
    }

    // IFSC and DFSC share bits [5:0]. Translation fault at levels 0..3 is the
    // demand-paging case; a permission fault is not, and a fetch must not be
    // COW-split.
    for level in 0..4u64 {
        if !abort_is_translation_fault(0b00_0100 | level) {
            return TestResult::Fail("a translation fault was not classified as demand-pageable");
        }
        if abort_is_translation_fault(0b00_1100 | level) {
            return TestResult::Fail("a permission fault was classified as demand-pageable");
        }
    }
    // Access flag fault (0b0010xx) and address size fault (0b0000xx) are
    // neither: they must not be mistaken for a missing translation.
    if abort_is_translation_fault(0b00_1000) || abort_is_translation_fault(0b00_0000) {
        return TestResult::Fail("a non-translation fault status was misclassified");
    }
    // An access flag fault finds the page there, at any level, and is none of the others.
    let told = |class: u64| (0..4u64).all(|level| abort_is_access_flag_fault((class << 2) | level));
    if !told(0b0010) || told(0b0000) || told(0b0001) || told(0b0011) {
        return TestResult::Fail("an access flag fault is not told from the others");
    }
    TestResult::Pass
}
kernel_test_in!(
    "aarch64",
    smoke_aarch64_instruction_abort_is_demand_healable
);

/// The page of a fault is looked up without the tag that a program keeps in the top byte of
/// its pointers, and cleaning a cache line (`DC CVAU`) is no store.
fn smoke_aarch64_abort_address_and_direction() -> TestResult {
    const USER: u64 = 0x0000_7fff_1234_5678;
    const KERNEL: u64 = 0xffff_8000_1234_5678;
    if untagged_addr((0xab << 56) | USER) != USER || untagged_addr(USER) != USER {
        return TestResult::Fail("the tag of a user address is left in it");
    }
    if untagged_addr(KERNEL) != KERNEL {
        return TestResult::Fail("a kernel address was changed");
    }
    // WnR alone, neither, and both with CM.
    if !abort_is_write(1 << 6) || abort_is_write(0) || abort_is_write((1 << 6) | (1 << 8)) {
        return TestResult::Fail("a store is not told from a load or from cache maintenance");
    }
    TestResult::Pass
}
kernel_test_in!("aarch64", smoke_aarch64_abort_address_and_direction);
