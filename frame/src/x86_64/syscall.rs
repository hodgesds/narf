// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Fast SYSCALL/SYSRET entry path.
//!
//! The 64-bit system-call gate (Linux `entry_SYSCALL_64`), dispatching
//! through `narf_userspace::kernel_syscall_entry_plain_with_state`. The
//! `int 0x80` gate in `trap.rs` is the i386 ABI (`compat32::dispatch`);
//! `syscall` from compatibility mode lands on the CSTAR stub below.
//!
//! Unlike `int 0x80`, the `syscall` instruction:
//!   * Takes the entry RIP from `IA32_LSTAR` (no IDT lookup).
//!   * Loads CS/SS from `IA32_STAR[47:32]` (kernel side) /
//!     `IA32_STAR[63:48]` + offsets (user side, on `sysret`).
//!   * Saves the user `rip` into `rcx` and the user `rflags` into
//!     `r11`, then masks `rflags` with `IA32_FMASK`.
//!
//! Stack switch on entry: GS still holds the user-mode value, so
//! the asm stub `swapgs` first to pick up the per-CPU pointer at
//! `gs:0`, saves `user_rsp` into the per-CPU scratch slot, then
//! loads the kernel stack top from the same per-CPU page. On exit
//! the inverse: restore user `rsp` from per-CPU, `swapgs`, then
//! `sysretq` lands back at the user RIP saved in `rcx` with the
//! user RFLAGS in `r11`.
//!
//! Layout dependency: `PerCpu` field 0 is `user_rsp_save`, field 1
//! is `kernel_stack_top` (each `u64`). The asm reads both at
//! `gs:0` / `gs:8`. See `frame/src/x86_64/percpu.rs`.
//!
//! Reference: AMD APM Vol 2 §6.1.1 (SYSCALL) / §6.1.2 (SYSRET);
//! Intel SDM Vol 2A "SYSCALL — Fast System Call".

use core::arch::naked_asm;

use narf_arch::x86_64::msr;

// IA32 MSR numbers for SYSCALL/SYSRET (SDM Vol 4 Ch 2.16, AMD APM Vol 2 §3.2).
const IA32_EFER: u32 = 0xC000_0080;
const IA32_STAR: u32 = 0xC000_0081;
const IA32_LSTAR: u32 = 0xC000_0082;
const IA32_CSTAR: u32 = 0xC000_0083;
const IA32_FMASK: u32 = 0xC000_0084;

/// EFER.SCE — System Call Enable. Required to enable the
/// `syscall` / `sysret` instructions in 64-bit mode.
const EFER_SCE: u64 = 1;

/// Bits to mask out of RFLAGS on SYSCALL entry: every flag user mode can set,
/// so that none of its flags is live in the kernel (Linux `syscall_init`'s
/// MSR_SYSCALL_MASK). An interrupt gate does this by itself for IF, TF, NT
/// and RF.
///
/// IF: the kernel runs with IRQs off until it chooses to re-enable. DF:
/// string instructions run forward. TF: a single-stepped `syscall` raises no
/// debug exception inside the entry. NT: `iretq` with it set is a #GP in long
/// mode, and it would stay set across a task switch. AC: SMAP is enforced.
/// The user's own flags are in R11 and come back from there.
const SFMASK_BITS: u64 = {
    const CF: u64 = 1 << 0;
    const PF: u64 = 1 << 2;
    const AF: u64 = 1 << 4;
    const ZF: u64 = 1 << 6;
    const SF: u64 = 1 << 7;
    const TF: u64 = 1 << 8;
    const IF: u64 = 1 << 9;
    const DF: u64 = 1 << 10;
    const OF: u64 = 1 << 11;
    const IOPL: u64 = 3 << 12;
    const NT: u64 = 1 << 14;
    const RF: u64 = 1 << 16;
    const AC: u64 = 1 << 18;
    const ID: u64 = 1 << 21;
    CF | PF | AF | ZF | SF | TF | IF | DF | OF | IOPL | NT | RF | AC | ID
};

/// Naked assembly SYSCALL entry. Hardware loads RIP from
/// `IA32_LSTAR` here when a user task executes `syscall`. On
/// entry:
///   - `rax` = syscall number
///   - `rdi`/`rsi`/`rdx`/`r10`/`r8`/`r9` = args 0..5 (note: r10
///     is used in place of rcx because hardware clobbers rcx
///     with the saved user RIP)
///   - `rcx` = user RIP (clobbered by `syscall`)
///   - `r11` = user RFLAGS (clobbered by `syscall`)
///   - `rsp` = user stack
///   - GS.base = user GS base (we swapgs to load kernel)
///
/// On return:
///   - `rax` = SyscallReturn.status
///   - `rdx` = SyscallReturn.value
///   - `rcx` = user RIP (consumed by `sysretq`)
///   - `r11` = user RFLAGS (consumed by `sysretq`)
///
/// # Safety
// `sti`/`cli` bracketing the syscall body is gated on user-task SMP:
// only a MIGRATED user task needs IRQs on mid-syscall so a peer CPU can
// service its broadcast TLB-shootdown IPI while the sender spins on the
// ack. With the feature OFF, syscalls keep the historical
// IRQs-off-during-syscall behaviour — which the default builds rely on
// (notably the kernel-test build has no LAPIC timer, so an errant IF=1
// reaching `halt_until_irq` wedges; see `user_task.rs`'s pre-iretq
// `cli`). The macros expand to a no-op (empty) asm line when off, so
// the feature-off code path is byte-identical to before.
#[cfg(feature = "user-task-smp")]
macro_rules! syscall_irq_on {
    () => {
        "sti"
    };
}
#[cfg(not(feature = "user-task-smp"))]
macro_rules! syscall_irq_on {
    () => {
        ""
    };
}
#[cfg(feature = "user-task-smp")]
macro_rules! syscall_irq_off {
    () => {
        "cli"
    };
}
#[cfg(not(feature = "user-task-smp"))]
macro_rules! syscall_irq_off {
    () => {
        ""
    };
}

/// Raw `syscall` instruction landing pad installed in `IA32_LSTAR`.
///
/// # Safety
/// Never call this from Rust. It assumes it was entered by the
/// `syscall` instruction from CPL=3 with the kernel `GS` base in
/// `IA32_KERNEL_GS_BASE`, executes `swapgs`, and switches to the
/// per-CPU kernel stack. Invoking it in any other context corrupts
/// `GS`/`rsp` and the user-state snapshot.
#[unsafe(naked)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn syscall_entry_x86_64() {
    naked_asm!(
        // Switch to kernel GS so gs:0 / gs:8 hit the per-CPU
        // page.
        "swapgs",
        // Save user RSP and load kernel RSP. Per-CPU layout from
        // `percpu.rs`: `user_rsp_save` at gs:0, `kernel_stack_top`
        // at gs:8.
        "mov gs:[0], rsp",
        "mov rsp, gs:[8]",

        // Reserve an architecture-private domain snapshot above UserState.
        // The user register file is preserved below before any scratch
        // register is reused. Offsets from the final UserState pointer are
        // +152 state, +160 kind (0 inactive, 1 PKRS, 2 CR3/PCID).
        // Eight extra bytes above the snapshot keep the 152-byte UserState
        // 16-byte aligned before every Rust call (24 + 152 = 176).
        "sub rsp, 24",
        "mov qword ptr [rsp], 0",
        "mov qword ptr [rsp + 8], 0",
        // The parked-frame decoder uses the last word below stack_top to
        // distinguish SYSCALL from a trap frame ending in a user SS.
        "mov qword ptr [rsp + 16], 0",

        // Build a full `UserState` snapshot on the kernel stack.
        // Layout (low addr → high addr) from
        // `narf_arch::x86_64::user_mode::UserState`:
        //   0: r15  8: r14   16: r13  24: r12  32: r11  40: r10
        //  48: r9  56: r8    64: rbp  72: rdi  80: rsi  88: rdx
        //  96: rcx 104: rbx 112: rax 120: rip 128: rflags 136: rsp
        // 144: valid (total 152 bytes).
        // Push runs high→low, so we push in REVERSE field order:
        // valid first, then rsp/rflags/rip/rax/rbx/rcx/.../r15.
        //
        // The user `RCX` and `R11` slots are stored as 0 because
        // the `syscall` instruction clobbered the user's original
        // values with the saved RIP / RFLAGS before we got here
        // (Linux's syscall ABI mandates exactly that, so musl-
        // built code knows not to expect those preserved).
        //
        // The user's RAX held the syscall number on entry; we
        // stash it in the rax slot so the dispatcher can read it
        // from the state, and the handler's `set_return` writes
        // the SyscallReturn back into the same slot.
        "push 1",                              // valid
        "push qword ptr gs:[0]",               // rsp (user)
        "push r11",                            // rflags (user)
        "push rcx",                            // rip (user)
        "push rax",                            // rax (= syscall num)
        "push rbx",                            // rbx
        "push 0",                              // rcx (lost)
        "push rdx",                            // rdx (= arg2)
        "push rsi",                            // rsi (= arg1)
        "push rdi",                            // rdi (= arg0)
        "push rbp",                            // rbp
        "push r8",                             // r8  (= arg4)
        "push r9",                             // r9  (= arg5)
        "push r10",                            // r10 (= arg3)
        "push 0",                              // r11 (lost)
        "push r12",                            // r12
        "push r13",                            // r13
        "push r14",                            // r14
        "push r15",                            // r15

        // A chain of kernel frames ends here, not in the user's RBP (Linux
        // PUSH_AND_CLEAR_REGS). The exits reload RBP from UserState.
        "xor ebp, ebp",

        // User GPRs are now safe in UserState. Capture the live task-domain
        // state and enter neutral FRAME before the first Rust instruction.
        // Read CR4 from its cached copy (write_cr4 maintains it): the live
        // `mov rax, cr4` VMEXITs under KVM/SVM on every syscall, and this only
        // needs the PKS(24)/PCIDE(17) bits. Per-CPU cache indexed by
        // TSC_AUX, as in trap_entry.S: the bits are not identical on
        // every CPU during AP bring-up (or ever, for a PCID-masked
        // CPU), and a global cache would RDMSR IA32_PKRS on a CPU
        // without CR4.PKS or skip neutralisation on one with it.
        // RAX/RCX/RDX are already saved in UserState above.
        "cmp qword ptr [rip + NARF_X86_NMI_GS_READY], 0",
        "je 71f",
        "rdtscp",
        "cmp rcx, qword ptr [rip + NARF_X86_PER_CPU_CR4_LEN]",
        "jae 71f",
        "lea rax, [rip + NARF_X86_PER_CPU_CR4]",
        "mov rax, qword ptr [rax + rcx * 8]",
        "jmp 72f",
        "71:",
        "mov rax, qword ptr [rip + NARF_X86_CACHED_CR4]",
        "72:",
        "bt rax, 24",
        "jc 7f",
        "bt rax, 17",
        "jnc 9f",
        "mov rax, qword ptr [rip + NARF_X86_FRAME_PML4]",
        "test rax, rax",
        "jz 9f",
        "mov rcx, cr3",
        // Domain PCIDs are 1..=16 (domain + 1). A larger tag means CR3 holds
        // the calling task's user root, the only root carrying its user half.
        // A syscall ALWAYS arrives that way, so swapping to the FRAME PML4
        // here strips the very mappings the handler is about to read
        // (argument buffers, TLS), and the resulting #PF re-enters the trap
        // prefix and strips them again — an unbreakable loop. The PKS sibling
        // neutralises by relaxing IA32_PKRS, not by changing the address
        // space; match it. Kind stays 0, so the exit path restores nothing.
        "mov rdx, rcx",
        "and rdx, 0xFFF",
        "cmp rdx, 16",
        "ja 9f",
        "mov [rsp + 152], rcx",
        "mov qword ptr [rsp + 160], 2",
        "or rax, 1",
        "bts rax, 63",
        "mov cr3, rax",
        "jmp 9f",
        "7:",
        "mov ecx, 0x6e1",
        "rdmsr",
        "mov [rsp + 152], rax",
        "mov qword ptr [rsp + 160], 1",
        // Neutral FRAME+TCB, plus the current kernel stack's own
        // domain (gs:[40], published by set_kernel_stack_top;
        // u64::MAX for a FRAME/TCB stack). Without the stack key
        // the dispatch call below pushes onto a domain-keyed task
        // stack (USERSPACE_K for PID 1) under rights that deny it.
        // No other domain is admitted: this is trap/IRQ scope for
        // exactly the stack the handler runs on.
        "mov eax, 0x3ffffffc",
        "mov rcx, gs:[40]",
        "cmp rcx, 15",
        "ja 6f",
        "mov edx, 3",
        "add rcx, rcx",
        "shl rdx, cl",
        "not rdx",
        "and rax, rdx",
        "6:",
        "xor edx, edx",
        "mov ecx, 0x6e1",
        "wrmsr",
        "9:",

        // CPU time: the user span ends here (IF=0 from IA32_FMASK).
        "call {cputime_user_exit}",

        // Re-enable interrupts for the body of the syscall. SYSCALL
        // entry cleared IF via IA32_FMASK (SFMASK_BITS); now that the
        // full UserState snapshot is safe on the kernel stack and we're
        // on the per-CPU kernel stack with kernel GS, IRQs can fire
        // again. This is REQUIRED for user-task SMP: a migrated task's
        // mprotect/munmap does a broadcast TLB shootdown that spins
        // waiting for every peer CPU to ACK the IPI — and a peer also
        // in a syscall can only service that IPI if ITS interrupts are
        // on. The AS-mutation shootdown paths hold no lock during the
        // spin (the region lock is dropped first), and the timer-tick
        // handler is CPL-gated (no preempt / signal-frame build while
        // CPL=0), so running the syscall body with IRQs on is safe.
        // `cli` is re-asserted before the return swapgs below.
        syscall_irq_on!(),

        // SysV calling convention for
        // `dispatch_syscall(num, &state)`:
        // arg0 (num) → rdi, arg1 (&state) → rsi.
        // Read syscall num from the rax slot at offset 112.
        "mov edi, dword ptr [rsp + 112]",      // syscall number (low 32 of rax slot)
        "mov rsi, rsp",                        // &UserState

        // Pre-call rsp = kernel_stack_top - 176 is 16-byte aligned.
        // The return-address push gives the callee RSP % 16 == 8,
        // as required by SysV; aligned SIMD locals depend on this.
        "call {dispatch}",

        // After dispatch the SysV 16-byte struct return
        // `SyscallReturn { value: u64, status: NarfStatus }` lands as:
        //   rax = SyscallReturn.value   (first eightbyte, offset 0)
        //   rdx = SyscallReturn.status  (second eightbyte, offset 8)
        // The user state on the stack is intact unless the
        // handler wrote back into it via `set_return` /
        // `save_user_state`. The handler's `set_return` modifies
        // the rax slot at [rsp + 112].
        //
        // Linux's syscall ABI returns a single signed value in
        // rax: positive on success, negative-errno on failure.
        // rdx, rdi, rsi, r10, r8, r9 must all be PRESERVED (they
        // get reloaded from the saved UserState slots below). musl
        // emits patterns like `mov %fs:0, %rdx; syscall; movq $0,
        // 0x98(%rdx)` around `__init_tp`'s `set_tid_address` call,
        // expecting rdx to survive the syscall — the reload below
        // restores it.
        //
        // Fold: if status != OK, set rax = -EINVAL (-22) so
        // userspace sees a negative-errno error per Linux
        // semantics. Otherwise rax already holds value.
        "test edx, edx",                       // status (rdx) == 0 (OK)?
        "jz 2f",                               // status == OK: keep rax = value
        "mov rax, -22",                        // status != OK: rax = -EINVAL
        "2:",
        // Preserve the folded result before the domain restore reuses RAX/RDX.
        "mov [rsp + 112], rax",

        // CPU time: the kernel span ends here. Mask first: the body may have
        // run with IF=1 (`syscall_irq_on`), and the transition must not be
        // interrupted. IF stays clear until `sysretq` restores user RFLAGS.
        "cli",
        "call {cputime_user_enter}",

        // Restore the entry rights before resuming the task. FRAME remains
        // accessible in every admitted domain, so the UserState loads below
        // remain valid after this point.
        "mov rcx, [rsp + 160]",
        "cmp rcx, 1",
        "je 7f",
        "cmp rcx, 2",
        "je 8f",
        "jmp 9f",
        "7:",
        "mov rax, [rsp + 152]",
        "xor edx, edx",
        "mov ecx, 0x6e1",
        "wrmsr",
        "jmp 9f",
        "8:",
        "mov rax, [rsp + 152]",
        "bts rax, 63",
        "mov cr3, rax",
        "9:",

        // Restore the six user-side arg registers from the
        // UserState slots. SysV says the C dispatcher freely
        // clobbers these as caller-saved, so they need to be
        // reloaded; Linux's syscall ABI mandates we preserve them
        // across the syscall.
        "mov rdi, [rsp + 72]",   // rdi
        "mov rsi, [rsp + 80]",   // rsi
        "mov rdx, [rsp + 88]",   // rdx
        "mov r10, [rsp + 40]",   // r10
        "mov r8,  [rsp + 56]",   // r8
        "mov r9,  [rsp + 48]",   // r9

        // Restore the callee-saved user registers from the UserState slots too.
        // For an ordinary syscall this is a no-op: the SysV C dispatcher already
        // PRESERVES rbx/rbp/r12-r15, so the live values equal the snapshot. But a
        // handler that PARKS does so via `kernel_switch` (own-stack model), whose
        // switch-back restores the KERNEL's callee-saved registers at the yield
        // point — NOT the user's. Without reloading them here, a re-executed /
        // resumed syscall returns to userspace with garbage rbp/rbx/r12-r15: the
        // caller's frame pointer is clobbered (observed as chroot_run's
        // `##UFAULT## rbp=0x0`, and as a parked accept()/read() resuming with a
        // corrupt frame so the server never echoes — net-smoke flake). Linux's
        // syscall ABI mandates these are preserved across a syscall; reloading
        // from the entry snapshot guarantees it for the park/resume path.
        "mov rbx, [rsp + 104]",  // rbx
        "mov rbp, [rsp + 64]",   // rbp
        "mov r12, [rsp + 24]",   // r12
        "mov r13, [rsp + 16]",   // r13
        "mov r14, [rsp + 8]",    // r14
        "mov r15, [rsp + 0]",    // r15
        "mov rax, [rsp + 112]",  // syscall result

        // Reload user RIP, RFLAGS from saved slots for sysretq.
        "mov rcx, [rsp + 120]",                // user RIP
        "mov r11, [rsp + 128]",                // user RFLAGS

        // Restore user RSP from the UserState `rsp` slot rather than
        // the entry-time per-CPU scratch. For an ordinary syscall the
        // slot still holds the original user RSP (pushed from gs:[0]
        // at entry), so this is a no-op change. But a handler that
        // parks/resumes or delivers a signal rewrites the snapshot's
        // RSP slot to move the user stack (e.g. onto a signal frame);
        // honouring the slot here makes those rewrites take effect on
        // `sysretq`. Must read [rsp+136] BEFORE dropping the scratch.
        // Clear IF BEFORE restoring the user RSP — order matters. With IF
        // left on (re-enabled at entry), the window between loading the
        // user RSP and `sysretq` runs at CPL=0 on the USER stack; an IRQ
        // landing there does NOT switch stacks (no CPL change, no IST), so
        // a CPL=0 handler runs on the user stack and (with the wrong GS,
        // since swapgs hasn't run) faults — fault-on-bad-stack → #DF. This
        // window is sub-instruction but a high IRQ rate (NAPI RX poll at
        // ~560k/s during heavy redis load) hits it deterministically.
        // Masking first means the user RSP is only ever live with IRQs off;
        // also covers the original swapgs→sysretq concern (a CPL=0 IRQ with
        // user GS reading gs:[N] against user state). sysretq restores the
        // user's RFLAGS (IF=1) atomically.
        syscall_irq_off!(),
        "mov rsp, [rsp + 136]",                // user RSP (from state)
        "swapgs",
        "sysretq",
        dispatch = sym dispatch_syscall,
        cputime_user_exit = sym narf_cputime_user_exit,
        cputime_user_enter = sym narf_cputime_user_enter,
    )
}

/// CPU-time boundary: the CPU entered the kernel from user mode (Linux
/// `vtime_user_exit`). Called by the SYSCALL entry above and by
/// `common_trap` (`trap_entry.S`) for a trap taken at CPL3, after the domain
/// prefix and before the dispatcher, so before any hard-IRQ accounting of
/// the same entry.
#[unsafe(no_mangle)]
extern "C" fn narf_cputime_user_exit() {
    // SAFETY: both callers run with IF=0 (IA32_FMASK / interrupt gate) on
    // the kernel stack, ahead of the entry's own interrupt accounting.
    unsafe { narf_scheduler::cputime::user_exit_irqs_off() }
}

/// CPU-time boundary: the CPU is about to return to user mode (Linux
/// `vtime_user_enter`). Called by the SYSRET tail above and by `common_trap`
/// when the frame it will `iretq` through has a user CS.
#[unsafe(no_mangle)]
extern "C" fn narf_cputime_user_enter() {
    // SAFETY: both callers have IF=0 and keep it clear until SYSRET/IRET
    // restores the user RFLAGS.
    unsafe { narf_scheduler::cputime::user_enter_irqs_off() }
}

/// C-ABI dispatcher invoked from the naked asm. The state
/// pointer references a full `UserState` snapshot the asm built
/// directly on the kernel stack: the SyscallArgs view is just
/// the first six GPR slots (rdi/rsi/rdx/r10/r8/r9 at offsets
/// 72/80/88/40/56/48 of `UserState`, NOT a contiguous prefix —
/// see the comment in `narf_userspace::SyscallArgs` for the
/// reshape). Handlers that need to save full user state for
/// resume (e.g. `sys_futex`'s park path) borrow the same
/// pointer through `ArgsOnlyCtx::with_state`.
extern "C" fn dispatch_syscall(
    num: u32,
    state: &mut narf_arch::x86_64::user_mode::UserState,
) -> narf_userspace::SyscallReturn {
    let args = narf_userspace::SyscallArgs {
        arg0: state.rdi,
        arg1: state.rsi,
        arg2: state.rdx,
        arg3: state.r10,
        arg4: state.r8,
        arg5: state.r9,
    };
    // Capture the post-syscall return RIP before the handler runs. A blocking
    // handler that parks for re-execution rewinds this by 2 (the `syscall`
    // instruction width) so the task re-issues the syscall on resume.
    let entry_rip = state.rip;
    let mut ret = narf_userspace::kernel_syscall_entry_plain_with_state(
        num,
        &args,
        state as *mut _ as *mut u8,
    );

    // RESTART semantics (Linux ERESTART). If the handler rewound RIP to
    // re-execute the syscall (own-stack park: console-read / nanosleep / futex /
    // accept / epoll_wait …), the user's `rax` MUST be restored to the syscall
    // NUMBER so the re-issued `syscall` dispatches correctly — and the status
    // MUST be Ok so the return asm doesn't fold `rax` to -EINVAL(-22).
    //
    // The longjmp model never needed this: it longjmp'd out of the handler,
    // bypassing the syscall-return asm, and restored the saved `rax` (= number)
    // via `enter_user_mode_resume`. The own-stack park instead returns NORMALLY
    // through `dispatch_syscall` + the return asm, so a park that left a non-Ok
    // status folded `rax` to -22; the re-issued `syscall` then used -22 as its
    // number → spurious EINVAL (observed as redis's `epoll_wait: Invalid
    // argument` panic under own-stack).
    if state.rip == entry_rip.wrapping_sub(2) {
        ret = narf_userspace::SyscallReturn::ok(num as u64);
    }

    // `sysretq` to a RIP that is not canonical raises #GP at CPL 0, on the
    // user stack it has already loaded. Linux takes IRET for such a RIP
    // ("SYSRET has trouble with uncanonical addresses", `do_syscall_64`):
    // the `iretq` fails on the kernel stack, where `iret_fault_trap` makes
    // the exception the task's own, a SIGSEGV at that RIP. RCX and R11 are
    // what `sysretq` would have left, and RAX what the exit asm folds.
    if state.valid != 2 && !is_canonical(state.rip) {
        state.rcx = state.rip;
        state.r11 = state.rflags;
        state.rax = ret.user_rax();
        state.valid = 2;
    }

    // SAFETY: the dispatcher has completed on the current task's stack, with
    // no locks held. Both SYSRET and the sigreturn IRET tail retain masked IRQs.
    unsafe { narf_scheduler::stackful::finish_user_return() };
    // SAFETY: as above, before and after what perf has to do for the task,
    // which takes interrupts.
    while unsafe { narf_userspace::perf_event::finish_user_return() } {
        // SAFETY: as above.
        unsafe { narf_scheduler::stackful::finish_user_return() };
    }

    // rt_sigreturn resumes an *interrupted* user context whose rcx/r11 are
    // live registers of the interrupted code — but `sysretq` architecturally
    // consumes rcx (return RIP) and r11 (RFLAGS), so the sysret tail can
    // never restore them (observed as stress-ng matrixprod's loop-bound rcx
    // replaced by the interrupted RIP → infinite loop → SIGSEGV). The
    // sigreturn handler marks the snapshot (valid=2) to request a
    // full-register IRETQ exit instead — Linux forces IRET on this exact
    // path (arch/x86/entry: "SYSRET requires RCX/R11 clobber").
    if state.valid == 2 {
        state.valid = 1;
        // SAFETY: `state` is the live kernel-stack UserState snapshot for
        // this syscall (built by `syscall_entry_x86_64`); the exit masks
        // IRQs, restores the full user register file from it and iretq's
        // to CPL=3. It never returns; the abandoned kernel-stack frames
        // are reclaimed when the next trap re-enters at the stack top.
        unsafe { sigreturn_iret_exit_x86_64(state) }
    }
    ret
}

/// Full-register return-to-user for `rt_sigreturn` on the `syscall` path.
///
/// Restores ALL GPRs (including rcx/r11, which `sysretq` cannot) from the
/// kernel-stack `UserState` snapshot and enters CPL=3 via `iretq`. The
/// 5-word iretq frame is built just below the snapshot on the same kernel
/// stack. Also the exit for a RIP that is not canonical, which
/// `iret_fault_trap` answers for the task.
///
/// # Safety
/// `state` must be the live kernel-stack snapshot of the current syscall,
/// entered from `syscall_entry_x86_64` with kernel GS active. Never returns.
#[unsafe(naked)]
unsafe extern "C" fn sigreturn_iret_exit_x86_64(
    state: *mut narf_arch::x86_64::user_mode::UserState,
) -> ! {
    naked_asm!(
        "cli",
        // `state + 152/160` is the private syscall-entry domain snapshot.
        // Restore it here because this non-returning path bypasses the normal
        // syscall tail. All admitted domains retain FRAME stack access.
        "mov rcx, [rdi + 160]",
        "cmp rcx, 1",
        "je 7f",
        "cmp rcx, 2",
        "je 8f",
        "jmp 9f",
        "7:",
        "mov rax, [rdi + 152]",
        "xor edx, edx",
        "mov ecx, 0x6e1",
        "wrmsr",
        "jmp 9f",
        "8:",
        "mov rax, [rdi + 152]",
        "bts rax, 63",
        "mov cr3, rax",
        "9:",
        // Build the iretq frame below the UserState snapshot (rdi). This
        // region is dead caller-frame stack; this function never returns.
        "mov rax, [rdi + 136]", // user RSP
        "mov rcx, [rdi + 128]", // user RFLAGS
        "mov rdx, [rdi + 120]", // user RIP
        "lea rsp, [rdi - 40]",
        "mov qword ptr [rsp + 32], 0x2B", // SS = UDATA_SEL (DPL=3)
        "mov [rsp + 24], rax",
        "mov [rsp + 16], rcx",
        "mov qword ptr [rsp + 8], 0x33", // CS = UCODE_SEL (DPL=3)
        "mov [rsp + 0], rdx",
        // Full user GPR file from the snapshot; rdi last (it's the base).
        "mov r15, [rdi + 0]",
        "mov r14, [rdi + 8]",
        "mov r13, [rdi + 16]",
        "mov r12, [rdi + 24]",
        "mov r11, [rdi + 32]",
        "mov r10, [rdi + 40]",
        "mov r9,  [rdi + 48]",
        "mov r8,  [rdi + 56]",
        "mov rbp, [rdi + 64]",
        "mov rsi, [rdi + 80]",
        "mov rdx, [rdi + 88]",
        "mov rcx, [rdi + 96]",
        "mov rbx, [rdi + 104]",
        "mov rax, [rdi + 112]",
        "mov rdi, [rdi + 72]",
        "swapgs",
        "jmp {iret}",
        iret = sym narf_arch::x86_64::user_mode::narf_iretq_to_user,
    )
}

/// `IA32_CSTAR` landing pad: `syscall` executed in compatibility mode (CS =
/// `__USER32_CS`). Only AMD CPUs enter here; Intel raises #UD for SYSCALL
/// outside 64-bit mode. NARF has no compat SYSCALL entry yet (i386 code
/// uses `int 0x80`), so this is Linux's `ignore_sysret`: return -ENOSYS in
/// eax straight to the caller with `sysretl`. It touches neither the stack
/// (RSP is still the user's) nor GS (no `swapgs`), runs with IF, TF, DF and
/// AC cleared by `IA32_FMASK`, and `sysretl` reloads CS from `IA32_STAR`
/// (0x23) and EIP/EFLAGS from ECX/R11.
///
/// Encoded as raw bytes: `mov eax, -38` (B8 DA FF FF FF) then SYSRET with a
/// 32-bit operand size (0F 07, no REX.W), the return-to-compatibility-mode
/// form.
///
/// # Safety
/// Never call this from Rust; it is entered only by the CPU through
/// `IA32_CSTAR`.
#[unsafe(naked)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn syscall32_ignore_x86_64() {
    naked_asm!(
        ".byte 0xb8, 0xda, 0xff, 0xff, 0xff", // mov eax, -38 (-ENOSYS)
        ".byte 0x0f, 0x07",                   // sysretl
    )
}

/// Whether `rip` is canonical: bits [63:47] are a sign-extension of bit 47,
/// the only form `sysretq` can return to without a #GP at CPL 0.
#[inline]
const fn is_canonical(rip: u64) -> bool {
    ((rip as i64) << 16 >> 16) as u64 == rip
}

/// Program the SYSCALL MSRs and enable EFER.SCE. After this
/// returns, user-mode tasks executing `syscall` land in
/// `syscall_entry_x86_64`.
///
/// Idempotent: re-running rewrites the MSRs with the same values.
///
/// # Safety
/// Caller asserts:
///   - GDT is configured with KCODE at 0x08, KDATA at 0x10,
///     UCODE32 at 0x23 (= STAR[63:48]), UDATA at 0x2B and UCODE at
///     0x33 (`gdt::init` / `gdt::init_ap`).
///   - `init_bsp` (percpu) has set `IA32_GS_BASE` and
///     `IA32_KERNEL_GS_BASE` so swapgs lands at a valid PerCpu.
///   - This is called exactly once per CPU, after IDT and TSS
///     are live.
pub unsafe fn enable() {
    // STAR layout (Intel SDM Vol 4 §2.16.4):
    //   [31:0]  reserved
    //   [47:32] SYSCALL kernel CS (and SS = CS+8)
    //   [63:48] SYSRET user CS (CS_user = STAR[63:48]+16,
    //                            SS_user = STAR[63:48]+8)
    //
    // We want SYSCALL to land at KCODE=0x08, SS=KDATA=0x10
    // (already CS+8 ✓), and SYSRET to land at UCODE=0x33,
    // SS=UDATA=0x2B.
    //
    // SYSRET derives the user selectors as CS = STAR[63:48]+16 and
    // SS = STAR[63:48]+8. On Intel, SYSRET then ORs RPL=3 into BOTH
    // selectors, so STAR[63:48]=0x20 would give CS=0x33, SS=0x2B.
    // But on AMD (Zen4, e.g. under KVM `-cpu host`) SYSRET forces
    // RPL=3 into CS but NOT into SS — it leaves SS = STAR[63:48]+8
    // verbatim. With STAR[63:48]=0x20 that yields SS=0x28 (RPL=0),
    // so the task runs at CPL3 with a CPL0-RPL stack selector; the
    // next fault/IRQ then saves SS=0x28 and its return `iretq` #GPs
    // (SS.RPL != CS.RPL). TCG emulates the Intel OR-RPL behaviour,
    // which is why this only bit under KVM-on-AMD.
    //
    // Fix exactly as Linux does: set STAR[63:48] to a selector that
    // already carries RPL=3 (Linux uses __USER32_CS = 0x23). Then
    // CS = 0x23+16 = 0x33 and SS = 0x23+8 = 0x2B with the RPL bits
    // present in the base value — correct whether or not the CPU
    // re-ORs RPL=3. The +8/+16 only shift the GDT index (SS→idx5,
    // CS→idx6). The 32-bit form (`sysretl`, used only by the CSTAR stub)
    // returns to CS = STAR[63:48] itself: __USER32_CS, GDT index 4.
    let kernel_cs: u64 = super::gdt::KCODE_SEL as u64;
    let user_cs_base: u64 = narf_arch::x86_64::segments::USER32_CS as u64;
    let star = (user_cs_base << 48) | (kernel_cs << 32);

    let lstar = syscall_entry_x86_64 as usize as u64;
    // A compat-mode `syscall` (AMD) must never reach CSTAR = 0 now that the
    // GDT carries a 32-bit user code segment: point it at the -ENOSYS stub.
    let cstar = syscall32_ignore_x86_64 as usize as u64;

    // SAFETY: WRMSR at CPL=0 against architecturally-defined
    // SYSCALL MSRs. Reads + writes EFER preserving other bits
    // so we don't disable NX or LME.
    // SAFETY: Valid memory or trusted environment
    unsafe {
        msr::wrmsr(IA32_STAR, star);
        msr::wrmsr(IA32_LSTAR, lstar);
        msr::wrmsr(IA32_CSTAR, cstar);
        msr::wrmsr(IA32_FMASK, SFMASK_BITS);

        let efer = msr::rdmsr(IA32_EFER);
        if efer & EFER_SCE == 0 {
            msr::wrmsr(IA32_EFER, efer | EFER_SCE);
        }
    }
}

use narf_kernel_test::{kernel_test_in, TestResult};

/// The RIPs `sysretq` can return to, up to the edges of both halves, and
/// those that need the `iretq` exit.
fn smoke_x86_64_sysret_takes_only_canonical_rips() -> TestResult {
    for rip in [
        0u64,
        0x4000_0000,
        0x0000_7fff_ffff_ffff,
        0xffff_8000_0000_0000,
        0xffff_ffff_ffff_ffff,
    ] {
        if !is_canonical(rip) {
            return TestResult::Fail("a canonical RIP was kept off the SYSRET exit");
        }
    }
    for rip in [
        0x0000_8000_0000_0000u64,
        0x1234_5678_9abc_def0,
        0x7fff_ffff_ffff_ffff,
        0xffff_7fff_ffff_ffff,
    ] {
        if is_canonical(rip) {
            return TestResult::Fail("a non-canonical RIP was left to SYSRET");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "frame/x86_64",
    smoke_x86_64_sysret_takes_only_canonical_rips
);

/// No flag user mode can set survives into a system call: `IA32_FMASK` is
/// Linux's MSR_SYSCALL_MASK.
fn smoke_x86_64_syscall_entry_masks_every_user_flag() -> TestResult {
    // SAFETY: RDMSR of an architectural MSR at CPL0.
    let mask = unsafe { msr::rdmsr(IA32_FMASK) };
    if mask != 0x0025_7FD5 {
        return TestResult::Fail("IA32_FMASK is not Linux's MSR_SYSCALL_MASK");
    }
    TestResult::Pass
}
kernel_test_in!(
    "frame/x86_64",
    smoke_x86_64_syscall_entry_masks_every_user_flag
);

/// `IA32_CSTAR` is where an AMD CPU sends `syscall` executed in
/// compatibility mode (Intel raises #UD there). With a 32-bit user code
/// segment in the GDT any task can reach compatibility mode, so CSTAR must
/// name a landing pad, never 0 (a CPL-0 jump to RIP 0 on the user stack).
/// Linux without a compat SYSCALL entry uses `ignore_sysret`: return
/// -ENOSYS in eax with `sysretl`, touching neither the stack nor GS.
fn smoke_ia32_cstar_returns_enosys_to_compat_caller() -> TestResult {
    const IA32_CSTAR: u32 = 0xC000_0083;
    // `mov eax, -38` (ENOSYS); `sysretl` (0F 07 without REX.W).
    const IGNORE_SYSRET: [u8; 7] = [0xB8, 0xDA, 0xFF, 0xFF, 0xFF, 0x0F, 0x07];
    // SAFETY: RDMSR of an architectural MSR at CPL0.
    let cstar = unsafe { msr::rdmsr(IA32_CSTAR) };
    if cstar == 0 {
        return TestResult::Fail("IA32_CSTAR is 0: a compat-mode SYSCALL jumps to RIP 0 at CPL0");
    }
    let code = cstar as *const u8;
    let mut bytes = [0u8; 7];
    for (i, byte) in bytes.iter_mut().enumerate() {
        // SAFETY: CSTAR names kernel text, mapped readable; the landing pad
        // is at least these seven bytes long.
        *byte = unsafe { core::ptr::read_volatile(code.add(i)) };
    }
    if bytes != IGNORE_SYSRET {
        return TestResult::Fail("IA32_CSTAR does not land on the -ENOSYS sysretl stub");
    }
    TestResult::Pass
}
kernel_test_in!(
    "frame/ia32-gdt",
    smoke_ia32_cstar_returns_enosys_to_compat_caller
);
