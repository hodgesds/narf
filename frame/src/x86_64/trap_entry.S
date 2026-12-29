/* SPDX-License-Identifier: GPL-2.0-or-later */
/* SPDX-FileCopyrightText: NARF contributors */
/* Linux kernel credits: see LICENSES.md. */

/*
 * Per-vector trap stubs and common Rust dispatch.
 *
 * One stub per CPU exception vector (0..=31). Each stub:
 *   - For vectors that do NOT push an error code (CPU won't), push 0 first.
 *   - Push the vector number.
 *   - Jump to `common_trap` (NMI, #MC and #DB to entries of their own, and
 *     #NP, #SS and #GP through `iret_fault_trap`).
 *
 * `common_trap`:
 *   - Sanitise the live RFLAGS for the kernel context (`cld` so
 *     string ops run forward, `clac` so SMAP stays enforced —
 *     the interrupted RFLAGS is saved in the CPU-pushed frame and
 *     `iretq` restores it).
 *   - Push all general-purpose registers in TrapFrame order.
 *   - Load RDI with the trap-frame pointer (RSP).
 *   - Call `rust_trap_handler` (does not return in Stage 1).
 *
 * Vector-to-error-code table (from Intel SDM Vol 3, §6.5):
 *   error-pushing: 8, 10, 11, 12, 13, 14, 17, 21, 29, 30.
 *   All others: no error code; we push a zero placeholder.
 */

.section .text
.code64

/* Generate a no-error-code stub: push 0, push vec, jmp common. */
.macro TRAP_STUB_NOERR, vec
    .global int_\vec
    .type   int_\vec, @function
int_\vec:
    push 0
    push \vec
    jmp common_trap
    .size   int_\vec, . - int_\vec
.endm

/* The stub of #DB, NMI and #MC, which can arrive at CPL0 with the user's GS
 * base live: `entry` is debug_trap or paranoid_trap, not common_trap. They
 * push no error code; the 0 pushed for it is the slot paranoid_trap saves the
 * interrupted GS base in. */
.macro TRAP_STUB_IST, vec, entry
    .global int_\vec
    .type   int_\vec, @function
int_\vec:
    push 0
    push \vec
    jmp \entry
    .size   int_\vec, . - int_\vec
.endm

/* Generate a with-error-code stub: CPU already pushed the error, so we
 * only push the vector. */
.macro TRAP_STUB_ERR, vec
    .global int_\vec
    .type   int_\vec, @function
int_\vec:
    push \vec
    jmp common_trap
    .size   int_\vec, . - int_\vec
.endm

/* The stub of #NP, #SS and #GP, which a return to user mode can raise at its
 * `iretq`: the CPU pushed the error, and iret_fault_trap sorts those out. */
.macro TRAP_STUB_IRET, vec
    .global int_\vec
    .type   int_\vec, @function
int_\vec:
    push \vec
    jmp iret_fault_trap
    .size   int_\vec, . - int_\vec
.endm

/* Restore the general-purpose registers in reverse push order. */
.macro POP_GPRS
    pop r15
    pop r14
    pop r13
    pop r12
    pop r11
    pop r10
    pop r9
    pop r8
    pop rbp
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rbx
    pop rax
.endm

TRAP_STUB_NOERR 0
TRAP_STUB_IST 1, debug_trap
TRAP_STUB_IST 2, paranoid_trap
TRAP_STUB_NOERR 3
TRAP_STUB_NOERR 4
TRAP_STUB_NOERR 5
TRAP_STUB_NOERR 6
TRAP_STUB_NOERR 7
TRAP_STUB_ERR   8
TRAP_STUB_NOERR 9
TRAP_STUB_ERR   10
TRAP_STUB_IRET  11
TRAP_STUB_IRET  12
TRAP_STUB_IRET  13
TRAP_STUB_ERR   14
TRAP_STUB_NOERR 15
TRAP_STUB_NOERR 16
TRAP_STUB_ERR   17
TRAP_STUB_IST 18, paranoid_trap
TRAP_STUB_NOERR 19
TRAP_STUB_NOERR 20
TRAP_STUB_ERR   21
TRAP_STUB_NOERR 22
TRAP_STUB_NOERR 23
TRAP_STUB_NOERR 24
TRAP_STUB_NOERR 25
TRAP_STUB_NOERR 26
TRAP_STUB_NOERR 27
TRAP_STUB_NOERR 28
TRAP_STUB_ERR   29
TRAP_STUB_ERR   30
TRAP_STUB_NOERR 31

/* External IRQ vectors — no CPU-pushed error code. */
TRAP_STUB_NOERR 32
TRAP_STUB_NOERR 33
TRAP_STUB_NOERR 34
TRAP_STUB_NOERR 35
TRAP_STUB_NOERR 36
TRAP_STUB_NOERR 37
TRAP_STUB_NOERR 38
TRAP_STUB_NOERR 39
TRAP_STUB_NOERR 40
TRAP_STUB_NOERR 41
TRAP_STUB_NOERR 42
TRAP_STUB_NOERR 43
TRAP_STUB_NOERR 44
TRAP_STUB_NOERR 45
TRAP_STUB_NOERR 46
TRAP_STUB_NOERR 47

/* External IRQ vectors 48..=254 (skipping 128, which is the user-
 * mode syscall gate and gets its own DPL=3 stub below). The
 * MSI/MSI-X allocator (`narf_interrupts::vector::alloc`) hands out
 * vectors in this range; without an IDT entry any MSI delivery
 * would #GP at the IDT lookup. The .rept loops emit one
 * TRAP_STUB_NOERR per vector. */
.altmacro
.set vec_n, 48
.rept (128 - 48)
    TRAP_STUB_NOERR %vec_n
    .set vec_n, vec_n + 1
.endr
TRAP_STUB_NOERR 128
.set vec_n, 129
.rept (255 - 129)
    TRAP_STUB_NOERR %vec_n
    .set vec_n, vec_n + 1
.endr
.noaltmacro
TRAP_STUB_NOERR 255

.global common_trap
.type   common_trap, @function
common_trap:
    /* At entry: [rsp] is the vector and [rsp + 8] the error code (the
     * stub pushes the error code, or 0, first and the vector last),
     * followed upward by [rip, cs, rflags, rsp, ss] that the CPU pushed.
     *
     * If the trap came from user mode (CS.RPL != 0) we need to
     * swapgs into the kernel's per-CPU area so any kernel code
     * that reads `gs:offset` finds kernel data, not user-controlled
     * state. The CPU-pushed CS is at rsp + 24 (after error + vec +
     * rip). RPL lives in the low 2 bits of the selector.
     *
     * The NMI, #MC and a #DB taken at CPL0 do not use that rule: they
     * come in through paranoid_trap and join at .Lgs_entry_done.
     */
    test qword ptr [rsp + 24], 0x3
    jz .Lgs_entry_done
    swapgs
.Lgs_entry_done:
    /* Interrupt/trap entry preserves the live DF bit. Userspace may be
     * interrupted between STD and CLD, but Rust and the SysV kernel ABI
     * require forward string operations. The user's original RFLAGS is
     * already in the CPU-pushed frame below and IRETQ restores it, so this
     * sanitizes only the kernel execution context.
     */
    cld

    /* Clear EFLAGS.AC (SMAP): an IRQ or trap landing inside a STAC/CLAC
     * user-access window — or from user code that set AC via POPF —
     * must not run the handler with supervisor access to user pages
     * enabled; any stray user deref in handler code would succeed
     * silently instead of faulting. Same reasoning as DF above: the
     * interrupted RFLAGS lives in the CPU-pushed frame and IRETQ
     * restores it, so the interrupted window resumes intact —
     * copy_user_guarded re-arms its own window, and its recovery
     * label sits before its clac, so the heal path itself then runs
     * with AC clear, which is strictly safer. The SYSCALL path
     * already masks AC via IA32_FMASK; the IDT path has no
     * equivalent, hence this clac. (#1303)
     */
    clac

    /* Push general-purpose registers in the order the Rust TrapFrame
     * struct expects them — last-pushed first in the struct, because
     * `push` grows the stack downward.
     */
    push rax
    push rbx
    push rcx
    push rdx
    push rsi
    push rdi
    push rbp
    push r8
    push r9
    push r10
    push r11
    push r12
    push r13
    push r14
    push r15

    /* Reserve the architecture-owned domain prefix. No Rust may execute
     * until the live task rights have been captured and FRAME is active.
     * kind: 0 = inactive, 1 = PKRS, 2 = CR3/PCID. */
    sub rsp, 16
    mov qword ptr [rsp], 0
    mov qword ptr [rsp + 8], 0

    /* Read CR4 from its cached copy (write_cr4 maintains it): a live
     * `mov rax, cr4` VMEXITs under KVM/SVM on every trap, and this only needs
     * the PKS(24)/PCIDE(17) bits. The cache is PER-CPU: an AP mirrors
     * PKS/PCIDE during bring-up after its IDT is live, and a CPU whose
     * CPUID masks PCID never sets it, so a global cache would either
     * RDMSR IA32_PKRS with CR4.PKS=0 (#GP in this prefix, recursively)
     * or skip neutralisation on a CPU that has PKS. Index by TSC_AUX
     * (RDTSCP) once frame has published that RDTSCP exists and TSC_AUX
     * is programmed (before any AP loads this IDT); before that this
     * is BSP-only early boot and the scalar cache is this CPU's own.
     * RAX/RCX/RDX are already pushed above. */
    cmp qword ptr [rip + NARF_X86_NMI_GS_READY], 0
    je .Lcr4_cache_scalar
    rdtscp                             /* ecx = TSC_AUX; zero-extends */
    cmp rcx, qword ptr [rip + NARF_X86_PER_CPU_CR4_LEN]
    jae .Lcr4_cache_scalar
    lea rax, [rip + NARF_X86_PER_CPU_CR4]
    mov rax, qword ptr [rax + rcx * 8]
    jmp .Lcr4_cache_done
.Lcr4_cache_scalar:
    mov rax, qword ptr [rip + NARF_X86_CACHED_CR4]
.Lcr4_cache_done:
    bt rax, 24                         /* CR4.PKS */
    jc .Ldomain_enter_pks
    bt rax, 17                         /* CR4.PCIDE */
    jnc .Ldomain_enter_done
    mov rax, qword ptr [rip + NARF_X86_FRAME_PML4]
    test rax, rax                      /* PCID enforcer not initialised yet */
    jz .Ldomain_enter_done
    mov rcx, cr3
    /* Keep a live user address space installed. Domain PCIDs are 1..=16
     * (domain + 1); a process tag above that range means CR3 currently holds
     * the user root of the task that trapped, and that root is the ONLY one
     * carrying its user half. Swapping to the FRAME PML4 would strip those
     * mappings, so the handler's first user access (syscall argument copy,
     * TLS, signal frame) #PFs — and the #PF re-enters this same prefix and
     * strips them again, an unbreakable fault loop that hangs the CPU at
     * 100%. The PKS sibling below neutralises by widening IA32_PKRS to
     * FRAME+TCB plus the interrupted keys, never by changing the
     * address space; match that here and
     * leave the root alone. Kind stays 0, so the exit path restores nothing. */
    mov rdx, rcx
    and rdx, 0xFFF
    cmp rdx, 16
    ja .Ldomain_enter_done
    mov qword ptr [rsp], rcx
    mov qword ptr [rsp + 8], 2
    or rax, 1                          /* FRAME uses PCID 1 */
    bts rax, 63                        /* preserve tagged translations */
    mov cr3, rax
    jmp .Ldomain_enter_done

.Ldomain_enter_pks:
    mov ecx, 0x6e1                     /* IA32_PKRS */
    rdmsr
    mov qword ptr [rsp], rax
    mov qword ptr [rsp + 8], 1
    /* Scoped trap rights, not the old all-allow relax
     * (pks::pkrs_for_trap_entry, which tests pin to this formula):
     * FRAME (key 0) and the TCB key (15) read-write, plus every key
     * the interrupted context could already access; keys it was
     * denied stay denied. AD bits are the even bits of PKRS, so a
     * denied key contributes AD|WD below and an allowed key
     * contributes nothing. An IRQ/fault landing in a domain scope
     * therefore runs its frame-side prologue scoped to that domain
     * instead of all-allow; one landing in FRAME context (saved
     * PKRS 0) is unchanged. IRQ handlers narrow further to their
     * declared domain in dispatch (enter_irq_scope). */
    and eax, 0x55555555                 /* AD bits of the saved rights */
    mov edx, eax
    shl edx, 1
    or eax, edx                        /* denied keys: AD|WD */
    and eax, 0x3FFFFFFC                /* FRAME + TCB keys read-write */
    xor edx, edx
    wrmsr
.Ldomain_enter_done:

    /* The frame record of what this calls links to the trap frame, marked by
     * bit 0, so that a walk of the frame pointers goes on at the
     * interrupted instruction, with the registers of the frame (Linux
     * ENCODE_FRAME_POINTER). Before the first call: until here RBP may be the
     * user's. POP_GPRS puts the interrupted one back. */
    lea rbp, [rsp + 1]

    /* CPU time: a trap taken at CPL3 ends the user span. The frame's CS
     * sits above the domain prefix (16), the GPRs (120) and vector+error
     * (16) and the RIP (8): rsp + 160. IF=0 (interrupt gate). */
    test qword ptr [rsp + 160], 0x3
    jz 3f
    call narf_cputime_user_exit
3:

    /* RDI = pointer to the trap frame (the current RSP). */
    mov rdi, rsp

    /* Call the Rust dispatcher. It may either:
     *   - return normally → we pop regs and iretq, resuming at the
     *     (possibly rewritten) RIP in the trap frame. This is how the
     *     recoverable-probe path works: the handler modifies frame.rip
     *     to a recovery address and returns.
     *   - call exit_kernel internally → never returns here.
     */
    call rust_trap_handler

    /* CPU time: returning through a user CS (possibly rewritten by the
     * handler) starts a user span. IF must be clear for the transition and
     * already is for every path that reaches iretq; `cli` makes it explicit
     * (iretq restores the user RFLAGS). */
    test qword ptr [rsp + 160], 0x3
    jz 4f
    cli
    call narf_cputime_user_enter
4:

    /* Restore the exact state captured on entry. Nested traps naturally save
     * and restore the neutral state established by their outer trap. */
    mov rcx, qword ptr [rsp + 8]
    cmp rcx, 1
    je .Ldomain_exit_pks
    cmp rcx, 2
    je .Ldomain_exit_pcid
    jmp .Ldomain_exit_done
.Ldomain_exit_pks:
    mov rax, qword ptr [rsp]
    xor edx, edx
    mov ecx, 0x6e1                     /* IA32_PKRS */
    wrmsr
    jmp .Ldomain_exit_done
.Ldomain_exit_pcid:
    mov rax, qword ptr [rsp]
    bts rax, 63
    mov cr3, rax
.Ldomain_exit_done:
    add rsp, 16

    /* A GS base that paranoid_trap saved (error-code slot, rsp + 128) goes
     * back as it was, whatever the frame's CS. The vector (rsp + 120) tells
     * it from another exception's error code. */
    mov rax, qword ptr [rsp + 128]
    test rax, rax
    jz .Lgs_exit_by_cs
    mov rcx, qword ptr [rsp + 120]
    cmp rcx, 1
    je .Lgs_exit_paranoid
    cmp rcx, 2
    je .Lgs_exit_paranoid
    cmp rcx, 18
    je .Lgs_exit_paranoid

.Lgs_exit_by_cs:
    POP_GPRS

    /* Discard the vector + error_code we pushed. */
    add rsp, 16

    /* If we're about to iretq to user mode, swapgs to restore the
     * user's GS.base — the inverse of the entry-side swapgs.
     * Rust handlers can rewrite frame.cs, so we re-check against
     * the CPU-pushed CS at rsp + 8 (after rip, since rip is at
     * rsp + 0 post add-rsp-16).
     */
    test qword ptr [rsp + 8], 0x3
    jz 2f
    swapgs
    /* The one `iretq` to user mode, whose fault is the user's. */
    jmp narf_iretq_to_user
2:

    /* Return from interrupt. Reads the CPU-pushed [rip, cs, rflags,
     * rsp, ss] from the top of the stack — the same 40 bytes the
     * processor pushed on entry, possibly with RIP rewritten by the
     * Rust handler.
     */
    iretq

.Lgs_exit_paranoid:
    btc rax, 63                        /* undo paranoid_trap's mark */
    mov rdx, rax
    shr rdx, 32
    mov ecx, 0xC0000101                /* IA32_GS_BASE */
    wrmsr
    POP_GPRS
    add rsp, 16
    test qword ptr [rsp + 8], 0x3
    jnz narf_iretq_to_user             /* the base put back is the user's */
    iretq
.size common_trap, . - common_trap

/* Entry of #NP, #SS and #GP.
 *
 * `narf_iretq_to_user` (arch/src/x86_64/user_mode.rs), where every return to
 * user mode ends that is not a SYSRET, raises one of these when the frame it
 * is at cannot be loaded: a RIP that is not canonical, a stack segment whose
 * TLS slot is gone. The exception comes from CPL0 with the user's GS base and
 * registers already live, but it is the user's: nothing of the kernel is left
 * to go back to. So it is made what it would be had the user taken it as its
 * first instruction (Linux `error_bad_iret` and `fixup_bad_iret`): back to the
 * kernel's GS, and the frame the `iretq` was at becomes the interrupted
 * context, on top of the task's kernel stack (gs:[8]), where the CPU would
 * have pushed it. The rest is an ordinary exception from CPL3, which sends
 * the signal of its vector and may sleep.
 *
 * Any other #NP, #SS or #GP goes on as it came. The test costs these three
 * vectors alone.
 *
 * The copy may overlap its source, which is never above it on the same stack:
 * the words go from the highest to the lowest. The exception's own frame is
 * below both. */
.type   iret_fault_trap, @function
iret_fault_trap:
    test qword ptr [rsp + 24], 0x3     /* CS */
    jnz common_trap
    push rax
    lea rax, [rip + narf_iretq_to_user]
    cmp rax, qword ptr [rsp + 24]      /* rip */
    je .Lbad_iret
    pop rax
    jmp common_trap

.Lbad_iret:
    swapgs
    lfence                             /* no speculation past the branch on the
                                        * user's GS base (FENCE_SWAPGS) */
    push rcx
    mov rax, rsp
    /* From rax: saved rcx, saved rax, vector, error code, rip, cs, rflags,
     * rsp, ss. That rsp is where the `iretq` found its frame. */
    mov rcx, qword ptr [rax + 56]
    mov rsp, gs:[8]
    and rsp, -16
    push qword ptr [rcx + 32]          /* ss */
    push qword ptr [rcx + 24]          /* rsp */
    push qword ptr [rcx + 16]          /* rflags */
    push qword ptr [rcx + 8]           /* cs */
    push qword ptr [rcx]               /* rip */
    push qword ptr [rax + 24]          /* error code */
    push qword ptr [rax + 16]          /* vector */
    mov rcx, qword ptr [rax]
    mov rax, qword ptr [rax + 8]
    jmp .Lgs_entry_done
.size iret_fault_trap, . - iret_fault_trap

/* Entry of the NMI, the #MC and, through debug_trap, of a #DB taken at CPL0
 * (Linux `paranoid_entry` with FSGSBASE). Each can land at CPL0 while the
 * user's GS base is live: on the first instruction of syscall_entry_x86_64
 * or of a gate user mode can call, and between the exit swapgs and sysretq /
 * iretq. The CS rule would then run the handler on a GS base the user chose.
 * Instead: read this CPU's id from IA32_TSC_AUX (RDTSCP; the kernel alone
 * writes it), save IA32_GS_BASE in the error-code slot (these vectors push
 * none; the stub's 0 is unused), and load the kernel base for that id from
 * NARF_X86_NMI_KERNEL_GS. IA32_KERNEL_GS_BASE is left as it was. The exit
 * writes the saved base back and skips swapgs.
 *
 * The base is saved with bit 63 inverted. A canonical address has bits 63 and
 * 62 equal, so the slot is never 0 once a base (0 included) is in it.
 *
 * Until RDTSCP is known to exist, or while this CPU's table entry is not
 * yet published (early AP bring-up), the slot stays 0 and the CS rule
 * applies, on entry and on exit.
 *
 * At entry: [rsp] vector, [rsp + 8] error-code slot, [rsp + 24] CS (the
 * stub pushes the 0 first and the vector last). */
.type   paranoid_trap, @function
paranoid_trap:
    push rax
    push rcx
    push rdx
    /* The vector and error-code slots are now at rsp + 24 / rsp + 32. */
    cmp qword ptr [rip + NARF_X86_NMI_GS_READY], 0
    je .Lparanoid_by_cs
    rdtscp                             /* ecx = TSC_AUX; zero-extends */
    cmp rcx, qword ptr [rip + NARF_X86_NMI_KERNEL_GS_LEN]
    jae .Lparanoid_by_cs
    lea rax, [rip + NARF_X86_NMI_KERNEL_GS]
    mov rax, qword ptr [rax + rcx * 8]
    test rax, rax
    jz .Lparanoid_by_cs
    push rax                           /* kernel GS base */
    mov ecx, 0xC0000101                /* IA32_GS_BASE */
    rdmsr                              /* interrupted base, edx:eax */
    shl rdx, 32
    or rax, rdx
    btc rax, 63                        /* never 0: see above */
    mov qword ptr [rsp + 40], rax      /* error-code slot */
    pop rax
    mov rdx, rax
    shr rdx, 32
    wrmsr                              /* ecx is still IA32_GS_BASE */
    pop rdx
    pop rcx
    pop rax
    jmp .Lgs_entry_done

.Lparanoid_by_cs:
    pop rdx
    pop rcx
    pop rax
    test qword ptr [rsp + 24], 0x3     /* CS, as on the ordinary path */
    jz .Lgs_entry_done
    swapgs
    jmp .Lgs_entry_done
.size paranoid_trap, . - paranoid_trap

/* #DB entry, on this CPU's #DB IST stack.
 *
 * A #DB may be taken at CPL0 on the first instruction of a kernel entry,
 * before that entry has loaded the kernel's GS base and, for SYSCALL, its
 * stack. So neither is assumed: the CPU switches to the IST stack, and
 * paranoid_trap finds the GS base. Such a #DB stays on the IST stack: its
 * handler (`debug_kernel` in trap.rs) never sleeps, and keeps DR7 clear while
 * it runs so that no #DB nests on the stack.
 *
 * A #DB from CPL3 raises a signal and may stop for a tracer, so its handler
 * sleeps, and the CPU's one IST stack must be free by then. Move the frame to
 * where the CPU would have pushed it without an IST: the top of the task's
 * kernel stack (gs:[8], the same value as TSS.rsp0), aligned down to 16. From
 * there it is an ordinary trap (Linux `sync_regs`). Interrupts are masked and
 * TF is clear, and an NMI or #MC has a stack of its own, so nothing reuses
 * the IST stack under the copy. */
.type   debug_trap, @function
debug_trap:
    test qword ptr [rsp + 24], 0x3     /* CS */
    jz paranoid_trap
    swapgs
    push rax
    mov rax, rsp
    /* From rax: saved rax, vector, error code, rip, cs, rflags, rsp, ss. */
    mov rsp, gs:[8]
    and rsp, -16
    push qword ptr [rax + 56]          /* ss */
    push qword ptr [rax + 48]          /* rsp */
    push qword ptr [rax + 40]          /* rflags */
    push qword ptr [rax + 32]          /* cs */
    push qword ptr [rax + 24]          /* rip */
    push qword ptr [rax + 16]          /* error code (0) */
    push qword ptr [rax + 8]           /* vector */
    mov rax, qword ptr [rax]
    jmp .Lgs_entry_done
.size debug_trap, . - debug_trap

/*
 * run_irq_dispatch_on_stack(TrapFrame *frame in rdi)
 *
 * Run `irq_dispatch_body(frame)` on this CPU's dedicated per-CPU hardirq
 * stack (Linux `call_on_irqstack`), so the IRQ-dispatch body (on_irq + EOI,
 * incl. the timer-wheel drain) never consumes the interrupted task's own
 * kernel stack. A faithful port of Linux's `call_on_stack`:
 *   - save the caller's RSP into the irq stack's top-8 slot,
 *   - switch RSP to the irq stack,
 *   - call the body (frame stays in RDI across the swap),
 *   - pop the saved RSP back, restoring the caller's stack.
 *
 * Nesting guard (gs:[32], hardirq_inuse): if already on the irq stack, run
 * directly on the current stack instead of re-switching (which would clobber
 * the saved-RSP slot). NARF IRQ gates enter IF=0 and the body never `sti`s,
 * so genuine nesting does not occur here; the guard is defensive.
 *
 * Preconditions: kernel GS is live (common_trap swapgs'd on user entry),
 * IF=0. gs:[24] = irq_stack_top (already top-8), gs:[32] = hardirq_inuse.
 * Clobbers rax, r11 (caller-saved scratch).
 */
.global run_irq_dispatch_on_stack
.type   run_irq_dispatch_on_stack, @function
run_irq_dispatch_on_stack:
    mov rax, gs:[32]                 /* hardirq_inuse */
    test rax, rax
    jnz 1f                           /* already on irq stack: run directly */

    mov rax, 1
    mov gs:[32], rax                 /* inuse = 1 (store via reg — gs:[] takes no imm) */
    mov r11, gs:[24]                 /* r11 = irq_stack_top (top - 8) */
    mov [r11], rsp                   /* save caller rsp into the top-8 slot */
    mov rsp, r11                     /* switch to the hardirq stack */
    call irq_dispatch_body           /* rdi (frame) preserved across the swap */
    pop rsp                          /* restore caller rsp from [old top-8] */
    xor eax, eax
    mov gs:[32], rax                 /* inuse = 0 */
    ret

1:
    jmp irq_dispatch_body            /* tail-call on the current stack; rdi intact */
.size run_irq_dispatch_on_stack, . - run_irq_dispatch_on_stack
