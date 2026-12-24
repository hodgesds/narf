/* SPDX-License-Identifier: GPL-2.0-or-later */
/* SPDX-FileCopyrightText: NARF contributors */
/* Linux kernel credits: see LICENSES.md. */

/*
 * EL1 exception vector table for aarch64.
 *
 * AArch64 requires a single 2 KiB-aligned table of 16 entries, each
 * 128 bytes (32 instructions). The table covers 4 exception classes
 * × 4 sources:
 *
 *   Source                 Sync     IRQ      FIQ      SError
 *   ──────────────────────────────────────────────────────────────
 *   Current EL, SP_EL0      0        1        2        3        (offsets 0x000, 0x080, 0x100, 0x180)
 *   Current EL, SP_ELx      4        5        6        7        (offsets 0x200, 0x280, 0x300, 0x380)
 *   Lower EL, AArch64       8        9       10       11        (offsets 0x400, 0x480, 0x500, 0x580)
 *   Lower EL, AArch32      12       13       14       15        (offsets 0x600, 0x680, 0x700, 0x780)
 *
 * Stage-2 uses entry 5 (IRQ from current EL, using SP_ELx) — that's
 * the one QEMU delivers when an IRQ arrives while the kernel is
 * executing on its own stack. Everything else either stubs to a
 * sync-fault handler that panics or is unreachable in our single-EL
 * configuration.
 */

/* ──────────────────────────────────────────────────────────────
 * Kernel-stack overflow check (Linux arm64 `kernel_ventry`'s VMAP_STACK
 * test, `arch/arm64/kernel/entry.S`).
 *
 * Guarded kernel stacks live in L0 slot KSTACK_L0_SLOT (`memory/kstack.rs`):
 * each stack sits at the bottom of a (2 << KSTACK_SHIFT)-aligned slot, so
 * bit KSTACK_SHIFT of any SP inside a stack is 0, and of an SP that ran off
 * the stack's base (into the upper half of the slot below) is 1. Linux tests
 * the same bit on every stack because all of its stacks are THREAD_ALIGNed;
 * NARF's boot/AP stacks are not, so the bit is tested only for an SP inside
 * the kernel-stack slot.
 *
 * Tested on the SP the frame push will use (SP - TRAP_FRAME_BYTES), like
 * Linux. Needs one scratch register before anything may be stored: x0 is
 * parked in TPIDRRO_EL0, which NARF never hands to EL0 (always zero there;
 * Linux uses it as entry scratch the same way) and is zeroed again here.
 * Clobbers NZCV only, which SPSR_EL1 already holds.
 * ────────────────────────────────────────────────────────────── */
.equ KSTACK_L0_SLOT,   279
.equ KSTACK_SHIFT,     17
.equ TRAP_FRAME_BYTES, 816

.macro KSTACK_CHECK
    msr     tpidrro_el0, x0
    mov     x0, sp
    sub     x0, x0, #TRAP_FRAME_BYTES
    ubfx    x0, x0, #39, #9
    cmp     x0, #KSTACK_L0_SLOT
    b.ne    8f
    mov     x0, sp
    sub     x0, x0, #TRAP_FRAME_BYTES
    tbnz    x0, #KSTACK_SHIFT, __narf_kstack_overflow
8:
    mrs     x0, tpidrro_el0
    msr     tpidrro_el0, xzr
.endm

.section .text
.align 11                  /* 2 KiB alignment */
.global __narf_vector_table
.type   __narf_vector_table, @function
__narf_vector_table:

    /* ─── Current EL, SP_EL0 (offsets 0x000 .. 0x180) ────── */
    .align 7                /* 128-byte slot */
    b       __narf_vec_sync_sp0        /* 0x000 — synchronous */
    .align 7
    b       __narf_vec_irq             /* 0x080 — IRQ (rare at EL1/SP0 but route) */
    .align 7
    b       __narf_vec_unimpl          /* 0x100 — FIQ */
    .align 7
    b       __narf_vec_serror          /* 0x180 — SError */

    /* ─── Current EL, SP_ELx (0x200 .. 0x380) ─── main case
     * Every entry taken on SP_EL1 first checks that SP has not run off the
     * bottom of a guarded kernel stack (KSTACK_CHECK below): the hardware
     * does not switch stacks, so an overflow fault would otherwise re-fault
     * on its own frame push, walking down through the guard. */
    .align 7
    KSTACK_CHECK
    b       __narf_vec_sync_spx        /* 0x200 — synchronous */
    .align 7
    KSTACK_CHECK
    b       __narf_vec_irq             /* 0x280 — IRQ ← the one */
    .align 7
    b       __narf_vec_unimpl          /* 0x300 — FIQ */
    .align 7
    KSTACK_CHECK
    b       __narf_vec_serror          /* 0x380 — SError */

    /* ─── Lower EL, AArch64 (0x400 .. 0x580) ─── EL0 → EL1 ─── */
    .align 7
    b       __narf_vec_sync_el0   /* sync from EL0 (SVC, page faults) */
    .align 7
    b       __narf_vec_irq        /* IRQ from EL0 — same handler */
    .align 7
    b       __narf_vec_unimpl     /* FIQ from EL0 */
    .align 7
    b       __narf_vec_serror     /* SError from EL0 */

    /* ─── Lower EL, AArch32 (0x600 .. 0x780) ─── unreachable */
    .align 7
    b       __narf_vec_unimpl
    .align 7
    b       __narf_vec_unimpl
    .align 7
    b       __narf_vec_unimpl
    .align 7
    b       __narf_vec_unimpl

.size __narf_vector_table, . - __narf_vector_table

/* The handler's frame record links to the trap frame at SP, marked by bit 0,
 * so that a walk of the frame pointers goes on at the interrupted
 * instruction, with the registers of the frame (Linux arm64 puts a
 * `frame_record_meta` there). RESTORE_ALL_GPRS puts the interrupted x29
 * back. */
.macro LINK_TRAP_FRAME
    add     x29, sp, #1
.endm

/* ──────────────────────────────────────────────────────────────
 * Save all 31 GPRs on the current stack. Returns with x0 = frame
 * pointer (= current SP). Assumes entry from the vector table, so
 * nothing has been pushed yet.
 *
 * Register save order (16 stp pairs, stack grows down 16 bytes each):
 *   sp-16:  x30, xzr
 *   sp-32:  x28, x29
 *   sp-48:  x26, x27
 *   ...
 *   sp-256: x0, x1      ← last push, so frame[0] = x0 at offset 0
 *
 * With SP-relative offsets from the final SP (what Rust sees):
 *   [sp +   0] = x0
 *   [sp +   8] = x1
 *   ...
 *   [sp + 232] = x29
 *   [sp + 240] = x30
 *   [sp + 248] = saved zero-slot (unused)
 * ────────────────────────────────────────────────────────────── */
.macro SAVE_ALL_GPRS
    /* Reserve the FP tail before pushing GPRs: Rust sees an 816-byte frame. */
    sub     sp, sp, #528
    stp     x28, x29, [sp, #-16]!
    stp     x26, x27, [sp, #-16]!
    stp     x24, x25, [sp, #-16]!
    stp     x22, x23, [sp, #-16]!
    stp     x20, x21, [sp, #-16]!
    stp     x18, x19, [sp, #-16]!
    stp     x16, x17, [sp, #-16]!
    stp     x14, x15, [sp, #-16]!
    stp     x12, x13, [sp, #-16]!
    stp     x10, x11, [sp, #-16]!
    stp     x8,  x9,  [sp, #-16]!
    stp     x6,  x7,  [sp, #-16]!
    stp     x4,  x5,  [sp, #-16]!
    stp     x2,  x3,  [sp, #-16]!
    stp     x0,  x1,  [sp, #-16]!
    /* x30 (LR), user SP and ELR/SPSR before the domain prefix. Layout:
     *   [sp +  0] = x30
     *   [sp +  8] = SP_EL0
     *   [sp + 16] = ELR_EL1 (return PC)
     *   [sp + 24] = SPSR_EL1 (return PSTATE incl. target EL)
     * ELR/SPSR are at fixed offsets so Rust handlers can rewrite
     * them via `TrapContext::redirect_to_kernel`. */
    mrs     x0,  elr_el1
    mrs     x1,  spsr_el1
    stp     x0,  x1,  [sp, #-16]!
    mrs     x0, sp_el0
    stp     x30, x0, [sp, #-16]!

    /* Domain prefix: save live SCTLR/GCR and suspend tag checks before any
     * Rust runs. ID_AA64PFR1_EL1.MTE >= 2 is required for GCR_EL1. ATA stays
     * enabled so restoring GCR remains architecturally valid. */
    mrs     x0, id_aa64pfr1_el1
    ubfx    x0, x0, #8, #4
    cmp     x0, #2
    b.lo    991f
    mrs     x0, sctlr_el1
    mrs     x1, s3_0_c1_c0_6
    stp     x0, x1, [sp, #-16]!
    mov     x1, #0xf
    lsl     x1, x1, #38                /* TCF0[39:38] + TCF[41:40] */
    bic     x0, x0, x1
    msr     sctlr_el1, x0
    isb
    b       992f
991:
    stp     xzr, xzr, [sp, #-16]!
992:
    /* Kernel Rust may use SIMD. Capture before its first instruction. */
    stp     q0, q1, [sp, #288]
    stp     q2, q3, [sp, #320]
    stp     q4, q5, [sp, #352]
    stp     q6, q7, [sp, #384]
    stp     q8, q9, [sp, #416]
    stp     q10, q11, [sp, #448]
    stp     q12, q13, [sp, #480]
    stp     q14, q15, [sp, #512]
    stp     q16, q17, [sp, #544]
    stp     q18, q19, [sp, #576]
    stp     q20, q21, [sp, #608]
    stp     q22, q23, [sp, #640]
    stp     q24, q25, [sp, #672]
    stp     q26, q27, [sp, #704]
    stp     q28, q29, [sp, #736]
    stp     q30, q31, [sp, #768]
    mrs     x0, fpcr
    mrs     x1, fpsr
    str     x0, [sp, #800]
    str     x1, [sp, #808]
.endm

.macro RESTORE_ALL_GPRS
    /* No Rust runs after restoring the interrupted FP/SIMD image. */
    ldr     x0, [sp, #800]
    ldr     x1, [sp, #808]
    msr     fpcr, x0
    msr     fpsr, x1
    ldp     q0, q1, [sp, #288]
    ldp     q2, q3, [sp, #320]
    ldp     q4, q5, [sp, #352]
    ldp     q6, q7, [sp, #384]
    ldp     q8, q9, [sp, #416]
    ldp     q10, q11, [sp, #448]
    ldp     q12, q13, [sp, #480]
    ldp     q14, q15, [sp, #512]
    ldp     q16, q17, [sp, #544]
    ldp     q18, q19, [sp, #576]
    ldp     q20, q21, [sp, #608]
    ldp     q22, q23, [sp, #640]
    ldp     q24, q25, [sp, #672]
    ldp     q26, q27, [sp, #704]
    ldp     q28, q29, [sp, #736]
    ldp     q30, q31, [sp, #768]
    /* Restore domain state before the interrupted continuation. The remaining
     * stack accesses are FRAME accesses, which every admitted domain retains. */
    mrs     x0, id_aa64pfr1_el1
    ubfx    x0, x0, #8, #4
    cmp     x0, #2
    b.lo    993f
    ldp     x0, x1, [sp]
    msr     s3_0_c1_c0_6, x1
    msr     sctlr_el1, x0
    isb
993:
    add     sp, sp, #16
    ldp     x30, x0, [sp], #16
    msr     sp_el0, x0
    ldp     x0,  x1,  [sp], #16
    msr     elr_el1,  x0
    msr     spsr_el1, x1
    ldp     x0,  x1,  [sp], #16
    ldp     x2,  x3,  [sp], #16
    ldp     x4,  x5,  [sp], #16
    ldp     x6,  x7,  [sp], #16
    ldp     x8,  x9,  [sp], #16
    ldp     x10, x11, [sp], #16
    ldp     x12, x13, [sp], #16
    ldp     x14, x15, [sp], #16
    ldp     x16, x17, [sp], #16
    ldp     x18, x19, [sp], #16
    ldp     x20, x21, [sp], #16
    ldp     x22, x23, [sp], #16
    ldp     x24, x25, [sp], #16
    ldp     x26, x27, [sp], #16
    ldp     x28, x29, [sp], #16
    add     sp, sp, #528
.endm

.align 4
.type __narf_vec_irq, @function
__narf_vec_irq:
    SAVE_ALL_GPRS
    LINK_TRAP_FRAME
    mov     x0, sp
    bl      rust_aarch64_irq
    RESTORE_ALL_GPRS
    eret
.size __narf_vec_irq, . - __narf_vec_irq

/* ──────────────────────────────────────────────────────────────
 * run_aarch64_irq_dispatch_on_stack(frame in x0) -> flags in x0
 *
 * Run `aarch64_irq_dispatch_body(frame)` on this CPU's dedicated
 * per-CPU IRQ stack (Linux arm64 `call_on_irq_stack`, x86_64
 * `run_irq_dispatch_on_stack` parity), so the handler chain never
 * spends the interrupted task's stack budget. The trap frame stays
 * on the interrupted stack and is read through the pointer; the
 * preempt/signal tail stays there too (see `dispatch_irq`).
 *
 * PerCpuStacks (TPIDR_EL1, offsets asserted in trap.rs):
 *   +8 irq_base, +16 irq_top, +24 depth, +32 max_depth,
 *   +40 entries, +48 overflows (entries past the nesting cap, 8).
 *
 * Cases:
 *   - No block / no IRQ stack (early boot): tail-call the body on
 *     the interrupted stack, exactly the pre-IRQ-stack behaviour.
 *   - SP already inside [irq_base, irq_top): nested IRQ. Run the
 *     body on the current stack — re-switching would clobber the
 *     saved-SP slot — with depth/max/entries accounted.
 *   - Otherwise: save interrupted SP + LR in the IRQ stack's top
 *     16-byte slot, switch SP, call the body, restore both.
 * Sync exceptions never come through here: they stay on the
 * interrupted stack where the fault state lives.
 * Clobbers x9-x15 (caller-saved); x0 (frame/flags) is the body's.
 * ────────────────────────────────────────────────────────────── */
/* Account one IRQ-stack entry. In: x9 = PerCpuStacks*.
 * Clobbers x12-x13; preserves x0, x9-x11 and x30 (inlined, no
 * call, because LR is not saved yet at either use site). */
.macro IRQ_ACCOUNT_ENTER
    ldr     x12, [x9, #24]         /* depth */
    add     x12, x12, #1
    str     x12, [x9, #24]
    ldr     x13, [x9, #32]         /* max_depth */
    cmp     x12, x13
    b.ls    4f
    str     x12, [x9, #32]
4:  ldr     x13, [x9, #40]         /* entries */
    add     x13, x13, #1
    str     x13, [x9, #40]
    cmp     x12, #8                /* IRQ_MAX_NESTING (trap.rs) */
    b.ls    5f
    ldr     x13, [x9, #48]         /* overflows */
    add     x13, x13, #1
    str     x13, [x9, #48]
5:
.endm

.align 4
.global run_aarch64_irq_dispatch_on_stack
.type run_aarch64_irq_dispatch_on_stack, @function
run_aarch64_irq_dispatch_on_stack:
    mrs     x9, tpidr_el1          /* PerCpuStacks* */
    cbz     x9, 3f                 /* not published yet: direct */
    ldr     x10, [x9, #16]         /* irq_top */
    cbz     x10, 3f                /* no IRQ stack: direct */
    ldr     x11, [x9, #8]          /* irq_base */
    mov     x12, sp
    cmp     x12, x11
    b.lo    1f                     /* SP below base: switch */
    cmp     x12, x10
    b.lo    2f                     /* base <= SP < top: nested */
1:  /* Switch to the IRQ stack. */
    IRQ_ACCOUNT_ENTER
    mov     x12, sp                /* interrupted SP */
    mov     sp, x10                /* irq_top */
    stp     x12, x30, [sp, #-16]!  /* save interrupted SP + LR */
    bl      aarch64_irq_dispatch_body
    ldp     x12, x30, [sp], #16
    mov     sp, x12                /* back to the interrupted stack */
    mrs     x9, tpidr_el1
    ldr     x12, [x9, #24]
    sub     x12, x12, #1
    str     x12, [x9, #24]         /* depth-- */
    ret
2:  /* Nested on the IRQ stack: account, run here, unaccount. */
    IRQ_ACCOUNT_ENTER
    stp     x29, x30, [sp, #-16]!
    bl      aarch64_irq_dispatch_body
    ldp     x29, x30, [sp], #16
    mrs     x9, tpidr_el1
    ldr     x12, [x9, #24]
    sub     x12, x12, #1
    str     x12, [x9, #24]         /* depth-- */
    ret
3:  b       aarch64_irq_dispatch_body  /* tail-call, LR intact */
.size run_aarch64_irq_dispatch_on_stack, . - run_aarch64_irq_dispatch_on_stack

.align 4
.type __narf_vec_sync_spx, @function
__narf_vec_sync_spx:
    SAVE_ALL_GPRS
    LINK_TRAP_FRAME
    mov     x0, sp
    bl      rust_aarch64_sync_dispatch
    /* For SVC-class sync exceptions the dispatcher writes the
     * return value into the saved x0 slot and returns here;
     * RESTORE_ALL_GPRS + eret resumes user state. Fatal sync
     * exceptions (page-fault etc) call exit_kernel from Rust and
     * never return. */
    RESTORE_ALL_GPRS
    eret
.size __narf_vec_sync_spx, . - __narf_vec_sync_spx

.align 4
.type __narf_vec_sync_sp0, @function
__narf_vec_sync_sp0:
    SAVE_ALL_GPRS
    mov     x0, sp
    bl      rust_aarch64_sync_sp0
1:  wfe
    b       1b
.size __narf_vec_sync_sp0, . - __narf_vec_sync_sp0

/* Sync from EL0 (lower EL) — same body as `__narf_vec_sync_spx`
 * since `rust_aarch64_sync_dispatch` reads ESR_EL1 and routes by
 * EC, and the SAVE/RESTORE macros are EL-agnostic. The macro
 * stashes ELR/SPSR so the dispatcher can rewrite them via
 * `redirect_to_kernel`; eret loads them back on return. */
.align 4
.type __narf_vec_sync_el0, @function
__narf_vec_sync_el0:
    SAVE_ALL_GPRS
    LINK_TRAP_FRAME
    /* CPU time: the user span ends (IRQs masked by exception entry). */
    bl      narf_cputime_user_exit
    mov     x0, sp
    bl      rust_aarch64_sync_dispatch
    /* CPU time: a return to EL0 starts a user span (masks IRQs itself). */
    mov     x0, sp
    bl      narf_cputime_sync_el0_return
    RESTORE_ALL_GPRS
    eret
.size __narf_vec_sync_el0, . - __narf_vec_sync_el0

.align 4
.type __narf_vec_serror, @function
__narf_vec_serror:
    SAVE_ALL_GPRS
    mov     x0, sp
    bl      rust_aarch64_serror
1:  wfe
    b       1b
.size __narf_vec_serror, . - __narf_vec_serror

/* Kernel-stack overflow (from KSTACK_CHECK): x0 = scratch, the interrupted
 * x0 is in TPIDRRO_EL0, SP is the overflowed stack pointer. Switch to this
 * CPU's overflow stack (top at [TPIDR_EL1], the PerCpuStacks block set by
 * `init_percpu_stacks`), keep the old SP on it, rebuild the full frame
 * there and report. Linux: `__bad_stack` → `handle_bad_stack`. Before the
 * block is published TPIDR_EL1 is zero (init_traps / AP install zero it)
 * and there is no stack to report on: hang rather than store through a
 * garbage SP. */
.align 4
.type __narf_kstack_overflow, @function
__narf_kstack_overflow:
    mrs     x0, tpidr_el1          /* x0 = PerCpuStacks* */
    cbz     x0, 1f
    ldr     x0, [x0]               /* x0 = overflow stack top */
    cbz     x0, 1f
    b       2f
1:  wfe
    b       1b
2:
    add     sp, sp, x0             /* sp' = sp + top            */
    sub     x0, sp, x0             /* x0  = sp (overflowed)     */
    sub     sp, sp, x0             /* sp  = top                 */
    str     x0, [sp, #-16]!        /* [sp] = overflowed SP      */
    mrs     x0, tpidrro_el0
    msr     tpidrro_el0, xzr
    SAVE_ALL_GPRS
    mov     x0, sp
    ldr     x1, [sp, #TRAP_FRAME_BYTES]
    bl      rust_aarch64_bad_stack
    /* Only an overflow a kernel test armed returns here: the frame now
     * names `__narf_overflow_resume` with x29 = pc and x30 = sp. */
    RESTORE_ALL_GPRS
    add     sp, sp, #16
    eret
.size __narf_kstack_overflow, . - __narf_kstack_overflow

/* Resume a retired task's continuation on a fresh SP: x30 = sp, x29 = pc. */
.align 4
.global __narf_overflow_resume
.type __narf_overflow_resume, @function
__narf_overflow_resume:
    mov     sp, x30
    mov     x16, x29               /* x16: BTI `c`-compatible branch */
    mov     x30, xzr
    br      x16
.size __narf_overflow_resume, . - __narf_overflow_resume

.align 4
.type __narf_vec_unimpl, @function
__narf_vec_unimpl:
    SAVE_ALL_GPRS
    mov     x0, sp
    bl      rust_aarch64_unimpl
1:  wfe
    b       1b
.size __narf_vec_unimpl, . - __narf_vec_unimpl
