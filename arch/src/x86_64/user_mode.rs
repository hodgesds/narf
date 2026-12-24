// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! User-mode entry/resume primitives.
//!
//! Exposed here (rather than in `narf-frame`) so any crate
//! downstream of `narf-arch` can build a polling future around a
//! task that lives at CPL=3 between polls. `narf-frame` still
//! owns the trap-side glue and the GDT/IDT setup; this module
//! holds only the wire-stable state shape, the naked-asm
//! `iretq` resume / first-entry, and the kernel-side
//! `setjmp`/`longjmp` pair the polling routine uses to bounce
//! out of user mode on a trap.
//!
//! Pairs with `narf_userspace::TrapContext::save_user_state`,
//! which the trap handler calls to populate a `UserState` slot
//! before either re-entering user mode or signalling the future.

#![allow(unused)]

use core::arch::{asm, naked_asm};
use core::sync::atomic::{compiler_fence, Ordering};

/// Whether this CPU advertises the FSGSBASE instruction family.
#[inline]
pub fn fsgsbase_supported() -> bool {
    // SAFETY: CPUID leaf 7 returns zero for unsupported feature bits.
    let (_, ebx, _, _) = unsafe { crate::x86_64::cpuid::cpuid(7, 0) };
    ebx & 1 != 0
}

/// Enable the FSGSBASE instructions on the current CPU when advertised.
///
/// # Safety
/// Must run at CPL0 during per-CPU bring-up, before untrusted code can run on
/// this CPU. All later CR4 writes must preserve the enabled bit.
#[inline]
pub unsafe fn enable_fsgsbase() {
    if !fsgsbase_supported() {
        return;
    }
    // SAFETY: this function's contract requires CPL0 during per-CPU bring-up.
    let current = unsafe { crate::x86_64::cr::read_cr4() };
    if current & crate::x86_64::cr::CR4_FSGSBASE == 0 {
        // SAFETY: CPUID.7.0:EBX.FSGSBASE was checked above; setting only its
        // architected CR4 enable bit is valid at CPL0.
        unsafe {
            crate::x86_64::cr::write_cr4(current | crate::x86_64::cr::CR4_FSGSBASE);
        }
    }
}

/// Read the live user FS base. Uses the non-privileged instruction when the
/// current CPU enabled it and falls back to the architectural MSR otherwise.
///
/// # Safety
/// Must execute at CPL0 so the fallback RDMSR is permitted.
#[inline]
pub unsafe fn user_fs_base() -> u64 {
    let cpu = crate::current_cpu_id().raw() as usize;
    // SAFETY: the CPU id was read from the executing CPU immediately above.
    unsafe { user_fs_base_for_cpu(cpu) }
}

/// Read the live user FS base using an already-resolved executing CPU id.
///
/// This is the pinned hot-path form of [`user_fs_base`]. It preserves the
/// per-CPU CR4 feature gate without repeating current-CPU discovery.
///
/// # Safety
///
/// Must execute at CPL0, and `cpu` must identify the CPU currently executing
/// this call. A stale or remote id could select `RDFSBASE` on a CPU whose
/// CR4.FSGSBASE bit is not enabled.
#[inline]
pub unsafe fn user_fs_base_for_cpu(cpu: usize) -> u64 {
    debug_assert_eq!(
        cpu,
        crate::current_cpu_id().raw() as usize,
        "FS-base CPU id does not name the executing CPU"
    );
    if crate::x86_64::cr::cached_cr4_for_cpu(cpu) & crate::x86_64::cr::CR4_FSGSBASE != 0 {
        let value: u64;
        compiler_fence(Ordering::SeqCst);
        // SAFETY: CR4.FSGSBASE is set on this CPU.
        unsafe {
            asm!(
                "rdfsbase {value}",
                value = out(reg) value,
                options(nomem, nostack, preserves_flags),
            );
        }
        compiler_fence(Ordering::SeqCst);
        value
    } else {
        // SAFETY: caller established CPL0; IA32_FS_BASE is architectural in
        // long mode.
        unsafe { crate::x86_64::msr::rdmsr(IA32_FS_BASE) }
    }
}

/// MSR index `IA32_FS_BASE` (Intel SDM Vol. 4 §2.6, "MSRs Common to
/// the IA-32 Family"). On x86_64 Linux and the SysV-AMD64 TLS model,
/// the FS segment base is the thread pointer — `mov rax, fs:[0]`
/// fetches `*(fs_base + 0)` which the ABI defines as the TCB self-
/// pointer. NARF uses `WRFSBASE` after per-CPU bring-up enables
/// `CR4.FSGSBASE`, with the architectural MSR as the compatibility fallback.
pub const IA32_FS_BASE: u32 = 0xC000_0100;

/// Program `IA32_FS_BASE` so the next user-mode entry observes
/// `fs:[N]` reading from `fs_base + N`. The kernel calls this just
/// before `enter_user_mode` / `enter_user_mode_resume` whenever the
/// outgoing task carries a TLS block (relibc Path B / `narf-libc`'s
/// `__libc_start_main` reads `*(fs:0)` for its TCB).
///
/// This is a thin `wrmsr` wrapper kept separate from
/// `enter_user_mode` so we don't have to break the existing naked-
/// asm signature (every call site would otherwise need to update);
/// the polling future + testbin runner call this immediately after
/// activating the AS and before the iretq trampoline.
///
/// # Safety
/// Writing `IA32_FS_BASE` is always legal at CPL=0 on long-mode
/// x86_64 (no CPUID gate — it's part of the architectural baseline).
/// The supplied `fs_base` must be a canonical user vaddr if the
/// next user-mode access through `fs:` is to land on a mapped page;
/// nothing here validates that.
#[inline]
pub unsafe fn set_user_fs_base(fs_base: u64) {
    if crate::x86_64::cr::cached_cr4() & crate::x86_64::cr::CR4_FSGSBASE != 0 {
        compiler_fence(Ordering::SeqCst);
        // SAFETY: CR4.FSGSBASE is set on this CPU; the caller owns the
        // canonical-address requirement documented by this function.
        unsafe {
            asm!(
                "wrfsbase {value}",
                value = in(reg) fs_base,
                options(nomem, nostack, preserves_flags),
            );
        }
        compiler_fence(Ordering::SeqCst);
        return;
    }
    let low = fs_base as u32;
    let high = (fs_base >> 32) as u32;
    compiler_fence(Ordering::SeqCst);
    // SAFETY: IA32_FS_BASE is unconditional on x86_64-long-mode; the
    // caller owns the canonical-vaddr precondition.
    // SAFETY: Valid memory or trusted environment
    unsafe {
        asm!(
            "wrmsr",
            in("ecx") IA32_FS_BASE,
            in("eax") low,
            in("edx") high,
            options(nomem, nostack, preserves_flags),
        );
    }
    compiler_fence(Ordering::SeqCst);
}

/// MSR index `IA32_KERNEL_GS_BASE` (Intel SDM Vol. 4 §2.6). On
/// long-mode x86_64 this is the GS.base value that becomes the live
/// `IA32_GS_BASE` after a `swapgs` instruction. The kernel keeps
/// the per-CPU pointer in `IA32_GS_BASE` while in CPL=0; on
/// transition to CPL=3 (`enter_user_mode`'s `swapgs`) the two
/// MSR slots swap, so `IA32_KERNEL_GS_BASE` must hold the value
/// the user task expects to observe through `gs:[N]`.
pub const IA32_KERNEL_GS_BASE: u32 = 0xC000_0102;

/// Program `IA32_KERNEL_GS_BASE` so the next user-mode entry's
/// post-`swapgs` `gs:[N]` reads from `gs_base + N`. This is the
/// Win32 / Win-on-NARF pre-entry hook — `compat/win` calls this
/// with `WinProcess.teb_va` so a PE binary's
/// `mov rax, gs:[0x30]` (TEB self-pointer) and `gs:[0x60]` (PEB
/// pointer) resolve correctly.
///
/// # Safety
/// Writing `IA32_KERNEL_GS_BASE` is always legal at CPL=0 on
/// long-mode x86_64. The supplied `gs_base` must be a canonical
/// user vaddr if the next user-mode access through `gs:` is to
/// land on a mapped page; nothing here validates that.
#[inline]
pub unsafe fn set_user_gs_base(gs_base: u64) {
    let low = gs_base as u32;
    let high = (gs_base >> 32) as u32;
    compiler_fence(Ordering::SeqCst);
    // SAFETY: IA32_KERNEL_GS_BASE is unconditional on long-mode
    // x86_64; caller owns the canonical-vaddr precondition.
    // SAFETY: Valid memory or trusted environment
    unsafe {
        asm!(
            "wrmsr",
            in("ecx") IA32_KERNEL_GS_BASE,
            in("eax") low,
            in("edx") high,
            options(nomem, nostack, preserves_flags),
        );
    }
    compiler_fence(Ordering::SeqCst);
}

/// The current task's user GS base, read at CPL=0 while the kernel's GS is
/// live: after the entry-side `swapgs` the user value sits in
/// `IA32_KERNEL_GS_BASE`. This is what a switch-out must save — userspace may
/// have changed it with `WRGSBASE` (CR4.FSGSBASE is on) without a syscall.
///
/// # Safety
/// CPL=0 with the kernel's GS.base live (any trap/syscall/scheduler path).
#[inline]
pub unsafe fn user_gs_base() -> u64 {
    // SAFETY: IA32_KERNEL_GS_BASE is architectural in long mode and readable
    // at CPL=0; the caller guarantees the kernel GS is the live one.
    unsafe { crate::x86_64::msr::rdmsr(IA32_KERNEL_GS_BASE) }
}

/// Snapshot of a user-mode task's CPU state at trap time. Field
/// order is load-bearing — `enter_user_mode_resume`'s naked asm
/// reads by byte offset.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct UserState {
    // GPRs in trap-frame order (matches narf_frame::x86_64::trap::TrapFrame).
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    pub rbp: u64,
    pub rdi: u64,
    pub rsi: u64,
    pub rdx: u64,
    pub rcx: u64,
    pub rbx: u64,
    pub rax: u64,
    /// User-mode RIP at the instruction the trap returns to.
    pub rip: u64,
    /// User-mode RFLAGS at trap entry.
    pub rflags: u64,
    /// User-mode RSP.
    pub rsp: u64,
    /// `1` once the trap path has populated this snapshot, `0`
    /// otherwise. Useful for "first-run vs resume" branches.
    pub valid: u64,
}

/// User-code segment selector (DPL=3, `__USER_CS`). The GDT layout lives in
/// `crate::x86_64::segments`; `narf-frame` builds the tables from it.
const UCODE_SEL: u64 = crate::x86_64::segments::USER_CS as u64;
/// User-data segment selector (DPL=3, `__USER_DS`).
const UDATA_SEL: u64 = crate::x86_64::segments::USER_DS as u64;
/// 32-bit user-code selector (DPL=3, `__USER32_CS`): compatibility mode.
const UCODE32_SEL: u64 = crate::x86_64::segments::USER32_CS as u64;

/// RFLAGS value to hand user mode: IF=1 (interrupts enabled), the
/// always-set reserved bit at position 1. Everything else zero —
/// user code shouldn't inherit kernel debug / alignment flags.
pub const USER_RFLAGS: u64 = 0x0000_0202;

/// Callee-saved register snapshot for the `setjmp`/`longjmp` pair
/// the polling-future / verification harnesses use to resume
/// cleanly after a user-mode round-trip. Field order is
/// load-bearing — the naked asm reads by byte offset.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct JmpBuf {
    pub rbx: u64, // offset 0
    pub rbp: u64, // offset 8
    pub r12: u64, // offset 16
    pub r13: u64, // offset 24
    pub r14: u64, // offset 32
    pub r15: u64, // offset 40
    pub rsp: u64, // offset 48
    pub rip: u64, // offset 56
}

/// Save callee-saved registers + caller's RSP + caller's return
/// RIP into `*buf`. Returns `0` on the initial call. A subsequent
/// `longjmp(buf, val)` resumes at the saved RIP, returning `val`
/// (forced non-zero so callers can distinguish) — effectively a
/// second "return" from this call site.
///
/// # Safety
/// `buf` must point at a valid, properly-aligned `JmpBuf`.
#[unsafe(naked)]
pub unsafe extern "C" fn setjmp(buf: *mut JmpBuf) -> u64 {
    naked_asm!(
        // SysV ABI: first ptr arg in rdi.
        "mov [rdi +  0], rbx",
        "mov [rdi +  8], rbp",
        "mov [rdi + 16], r12",
        "mov [rdi + 24], r13",
        "mov [rdi + 32], r14",
        "mov [rdi + 40], r15",
        // Caller's RSP is one qword above the CALL-pushed return
        // address — i.e. `rsp + 8` here inside this naked fn.
        "lea rax, [rsp + 8]",
        "mov [rdi + 48], rax",
        // Caller's return RIP is at the top of the stack.
        "mov rax, [rsp]",
        "mov [rdi + 56], rax",
        "xor rax, rax",
        "ret",
    );
}

/// Resume at `buf`'s saved state, returning `val` from the
/// corresponding `setjmp`. `val = 0` is rewritten to `1` so the
/// caller can always distinguish initial-call from longjmp paths.
///
/// # Safety
/// `buf` must have been populated by a prior `setjmp`, and the
/// saved RSP must still reference a live kernel stack.
#[unsafe(naked)]
pub unsafe extern "C" fn longjmp(buf: *const JmpBuf, val: u64) -> ! {
    naked_asm!(
        // SysV: buf in rdi, val in rsi.
        "mov rbx, [rdi +  0]",
        "mov rbp, [rdi +  8]",
        "mov r12, [rdi + 16]",
        "mov r13, [rdi + 24]",
        "mov r14, [rdi + 32]",
        "mov r15, [rdi + 40]",
        "mov rsp, [rdi + 48]",
        "mov rax, rsi",
        "test rax, rax",
        "jnz 1f",
        "inc rax",
        "1:",
        "jmp qword ptr [rdi + 56]",
    );
}

/// The `iretq` that every return to user mode through an interrupt frame ends
/// on: the exits of `trap_entry.S` and `syscall.rs` in `narf-frame`, and the
/// entries below. RSP is at the frame (rip, cs, rflags, rsp, ss) and the
/// user's GS base is already the live one.
///
/// It is one instruction at one address because it may fault, at CPL 0: the
/// user chooses parts of that frame, and a RIP that is not canonical or a
/// stack segment that is gone raises #GP, #SS or #NP here. `iret_fault_trap`
/// knows the exception by this address and makes it the user's own (Linux
/// `native_irq_return_iret` and `fixup_bad_iret`).
///
/// # Safety
/// Never call this from Rust; it is only jumped to, with the CPU in the state
/// above and interrupts masked.
#[unsafe(naked)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn narf_iretq_to_user() -> ! {
    naked_asm!("iretq")
}

/// First-entry transfer into user mode. Builds a synthetic iretq
/// frame `(ss, rsp, rflags, cs, rip)` and `iretq`s. Does not
/// return — the only path back is a trap.
///
/// # Safety
/// - The active page table must map `rip` executable + user-mode
///   accessible, and `rsp` writable + user-mode accessible.
/// - `TSS.rsp0` must hold a valid kernel-stack top so the inevitable
///   trap back into the kernel has somewhere to land.
/// - The caller must have set up any per-CPU state
///   (`IA32_KERNEL_GS_BASE` etc.) the user context expects; the
///   `swapgs` here moves the kernel's GS.base into KERNEL_GS_BASE
///   so the entry-side swapgs in the trap path can swing it back.
/// - Interrupts should be disabled across the iretq — this function
///   does not disable them; the caller owns that invariant.
#[unsafe(naked)]
pub unsafe extern "C" fn enter_user_mode(rip: u64, rsp: u64) -> ! {
    naked_asm!(
        // SysV: rip in rdi, rsp in rsi.
        "swapgs",
        "push {udata}",                   // ss
        "push rsi",                       // rsp
        "push {rflags}",                  // rflags (IF=1)
        "push {ucode}",                   // cs
        "push rdi",                       // rip
        // Scrub every GPR before dropping to CPL=3. Linux zeroes the
        // whole register file at ELF entry (ELF_PLAT_INIT), and the
        // SysV/glibc startup contract makes this LOAD-BEARING: glibc's
        // `_start` treats a non-zero entry %rdx as the "rtld_fini"
        // function pointer and registers it with __cxa_atexit — a stale
        // kernel value here becomes a wild jump into kernel VA space
        // when exit(3) runs the handler list (#PF rip==cr2 at a
        // kernel-layout address). Also stops leaking kernel pointers
        // (stack tops, Box addresses) to user code in general.
        "xor eax, eax",
        "xor ebx, ebx",
        "xor ecx, ecx",
        "xor edx, edx",
        "xor esi, esi",
        "xor edi, edi",
        "xor ebp, ebp",
        "xor r8d, r8d",
        "xor r9d, r9d",
        "xor r10d, r10d",
        "xor r11d, r11d",
        "xor r12d, r12d",
        "xor r13d, r13d",
        "xor r14d, r14d",
        "xor r15d, r15d",
        "jmp {iret}",
        udata  = const UDATA_SEL,
        ucode  = const UCODE_SEL,
        rflags = const USER_RFLAGS,
        iret = sym narf_iretq_to_user,
    );
}

/// Variant of `enter_user_mode` that delivers `arg` to the user
/// entry point in RDI. Used by `clone(2)` so a thread's start
/// routine reads its argument the way a normal SysV-AMD64 function
/// receives its first integer parameter (`extern "C" fn(arg)` —
/// arg in RDI).
///
/// # Safety
/// Same as `enter_user_mode`; `arg` is a plain u64 the user code
/// interprets per its own contract.
#[unsafe(naked)]
pub unsafe extern "C" fn enter_user_mode_with_arg(rip: u64, rsp: u64, arg: u64) -> ! {
    naked_asm!(
        // SysV: rip in rdi, rsp in rsi, arg in rdx.
        "swapgs",
        "push {udata}",                   // ss
        "push rsi",                       // rsp
        "push {rflags}",                  // rflags (IF=1)
        "push {ucode}",                   // cs
        "push rdi",                       // rip
        // Move arg from rdx into rdi so the user sees it as the
        // first SysV integer arg. rdx is caller-saved per SysV
        // and we're about to iretq, so clobbering it is fine.
        "mov rdi, rdx",
        // Scrub the remaining GPRs (see `enter_user_mode`): only RDI
        // (the delivered arg) is part of the entry contract; everything
        // else must be zero so no kernel value leaks to CPL=3 and
        // glibc's `_start` doesn't mistake a stale %rdx for rtld_fini.
        "xor eax, eax",
        "xor ebx, ebx",
        "xor ecx, ecx",
        "xor edx, edx",
        "xor esi, esi",
        "xor ebp, ebp",
        "xor r8d, r8d",
        "xor r9d, r9d",
        "xor r10d, r10d",
        "xor r11d, r11d",
        "xor r12d, r12d",
        "xor r13d, r13d",
        "xor r14d, r14d",
        "xor r15d, r15d",
        "jmp {iret}",
        udata  = const UDATA_SEL,
        ucode  = const UCODE_SEL,
        rflags = const USER_RFLAGS,
        iret = sym narf_iretq_to_user,
    );
}

/// Resume user mode at the state captured in `*state`. Restores
/// every GPR + RIP + RFLAGS + RSP via the iretq frame; never
/// returns.
///
/// # Safety
/// - The active page table must map `state.rip` executable + user
///   and `state.rsp` writable + user.
/// - `TSS.rsp0` must hold a valid kernel-stack top so the next
///   user→kernel trap has somewhere to land.
/// - The caller must have set `IA32_KERNEL_GS_BASE` to the per-CPU
///   pointer the trap path expects after the entry-side swapgs.
/// - The state in `*state` must have come from a prior trap from
///   user mode (the page tables / TSS / GS still match).
#[unsafe(naked)]
pub unsafe extern "C" fn enter_user_mode_resume(state: *const UserState) -> ! {
    naked_asm!(
        // SysV: state ptr in rdi.
        // Push iretq frame (ss, rsp, rflags, cs, rip — reverse).
        "mov rax, {udata}",
        "push rax",                       // ss
        "push qword ptr [rdi + 8*17]",    // user rsp
        "push qword ptr [rdi + 8*16]",    // rflags
        "mov rax, {ucode}",
        "push rax",                       // cs
        "push qword ptr [rdi + 8*15]",    // rip
        // Restore GPRs (rdi loaded last so it can serve as base).
        "mov r15, [rdi + 8*0]",
        "mov r14, [rdi + 8*1]",
        "mov r13, [rdi + 8*2]",
        "mov r12, [rdi + 8*3]",
        "mov r11, [rdi + 8*4]",
        "mov r10, [rdi + 8*5]",
        "mov r9,  [rdi + 8*6]",
        "mov r8,  [rdi + 8*7]",
        "mov rbp, [rdi + 8*8]",
        "mov rsi, [rdi + 8*10]",
        "mov rdx, [rdi + 8*11]",
        "mov rcx, [rdi + 8*12]",
        "mov rbx, [rdi + 8*13]",
        "mov rax, [rdi + 8*14]",
        "mov rdi, [rdi + 8*9]",
        "swapgs",
        "jmp {iret}",
        udata = const UDATA_SEL,
        ucode = const UCODE_SEL,
        iret = sym narf_iretq_to_user,
    );
}

/// Like [`enter_user_mode`] but FIRST resets RSP to `stack_top` (the task's
/// own kernel-stack top), abandoning the caller's frames. Used by the
/// per-task-own-stack execution model: after the `iretq` the kernel stack is
/// EMPTY while the user runs, so a subsequent trap (with `TSS.rsp0 =
/// stack_top`) lands on an empty stack and preemption is a clean `kernel_switch`
/// — no longjmp, no synthetic resume frame.
///
/// SysV: `rip`=rdi, `user_rsp`=rsi, `stack_top`=rdx.
///
/// # Safety
/// Same as [`enter_user_mode`], plus: `stack_top` is the 16-byte-aligned top of
/// this task's live kernel stack, and the caller's frames below it are dead
/// (this never returns, so abandoning them is sound).
#[unsafe(naked)]
pub unsafe extern "C" fn enter_user_mode_at_top(rip: u64, user_rsp: u64, stack_top: u64) -> ! {
    naked_asm!(
        // Reset to the empty top of this task's kernel stack first.
        "cli",
        "mov rsp, rdx",
        "swapgs",
        "push {udata}",                   // ss
        "push rsi",                       // user rsp
        "push {rflags}",                  // rflags (IF=1)
        "push {ucode}",                   // cs
        "push rdi",                       // rip
        // Scrub every GPR before the iretq (see `enter_user_mode`).
        // This variant is the worst leak of the family: RDX literally
        // holds this task's page-aligned KERNEL STACK TOP here, which
        // glibc's `_start` would register as rtld_fini and call at
        // exit(3) — the observed glibc static-PIE exit #PF.
        "xor eax, eax",
        "xor ebx, ebx",
        "xor ecx, ecx",
        "xor edx, edx",
        "xor esi, esi",
        "xor edi, edi",
        "xor ebp, ebp",
        "xor r8d, r8d",
        "xor r9d, r9d",
        "xor r10d, r10d",
        "xor r11d, r11d",
        "xor r12d, r12d",
        "xor r13d, r13d",
        "xor r14d, r14d",
        "xor r15d, r15d",
        "jmp {iret}",
        udata  = const UDATA_SEL,
        ucode  = const UCODE_SEL,
        rflags = const USER_RFLAGS,
        iret = sym narf_iretq_to_user,
    );
}

/// Like [`enter_user_mode_with_arg`] but FIRST resets RSP to `stack_top` (the
/// task's own kernel-stack top). The per-task-own-stack first-entry for a
/// `clone(2)`/pthread start that delivers `arg` in RDI.
///
/// SysV: `rip`=rdi, `user_rsp`=rsi, `arg`=rdx, `stack_top`=rcx.
///
/// # Safety
/// Same as [`enter_user_mode_at_top`]; `arg` is the SysV first integer arg.
#[unsafe(naked)]
pub unsafe extern "C" fn enter_user_mode_with_arg_at_top(
    rip: u64,
    user_rsp: u64,
    arg: u64,
    stack_top: u64,
) -> ! {
    naked_asm!(
        "cli",
        "mov rsp, rcx",                   // reset to the empty stack top
        "swapgs",
        "push {udata}",                   // ss
        "push rsi",                       // user rsp
        "push {rflags}",                  // rflags (IF=1)
        "push {ucode}",                   // cs
        "push rdi",                       // rip
        "mov rdi, rdx",                   // arg → first SysV integer arg (RDI)
        // Scrub the remaining GPRs (see `enter_user_mode_at_top`): RCX
        // holds the kernel stack top and RDX the (already-delivered)
        // arg; nothing but RDI may reach CPL=3.
        "xor eax, eax",
        "xor ebx, ebx",
        "xor ecx, ecx",
        "xor edx, edx",
        "xor esi, esi",
        "xor ebp, ebp",
        "xor r8d, r8d",
        "xor r9d, r9d",
        "xor r10d, r10d",
        "xor r11d, r11d",
        "xor r12d, r12d",
        "xor r13d, r13d",
        "xor r14d, r14d",
        "xor r15d, r15d",
        "jmp {iret}",
        udata  = const UDATA_SEL,
        ucode  = const UCODE_SEL,
        rflags = const USER_RFLAGS,
        iret = sym narf_iretq_to_user,
    );
}

/// Like [`enter_user_mode_resume`] but FIRST resets RSP to `stack_top`
/// (the task's own kernel-stack top), abandoning the caller's frames — the
/// per-task-own-stack analog used to resume a saved [`UserState`] (e.g. a
/// `fork(2)` child's first run) with the kernel stack left empty.
///
/// SysV: `state`=rdi, `stack_top`=rsi.
///
/// # Safety
/// Same as [`enter_user_mode_resume`], plus `stack_top` is the top of this
/// task's live kernel stack.
#[unsafe(naked)]
pub unsafe extern "C" fn enter_user_mode_resume_at_top(
    state: *const UserState,
    stack_top: u64,
) -> ! {
    naked_asm!(
        // Reset to the empty top of this task's kernel stack first (rsi).
        "cli",
        "mov rsp, rsi",
        // Push iretq frame from *state (rdi).
        "mov rax, {udata}",
        "push rax",                       // ss
        "push qword ptr [rdi + 8*17]",    // user rsp
        "push qword ptr [rdi + 8*16]",    // rflags
        "mov rax, {ucode}",
        "push rax",                       // cs
        "push qword ptr [rdi + 8*15]",    // rip
        // Restore GPRs (rdi loaded last so it can serve as base; rsi is
        // overwritten here, after we no longer need stack_top).
        "mov r15, [rdi + 8*0]",
        "mov r14, [rdi + 8*1]",
        "mov r13, [rdi + 8*2]",
        "mov r12, [rdi + 8*3]",
        "mov r11, [rdi + 8*4]",
        "mov r10, [rdi + 8*5]",
        "mov r9,  [rdi + 8*6]",
        "mov r8,  [rdi + 8*7]",
        "mov rbp, [rdi + 8*8]",
        "mov rsi, [rdi + 8*10]",
        "mov rdx, [rdi + 8*11]",
        "mov rcx, [rdi + 8*12]",
        "mov rbx, [rdi + 8*13]",
        "mov rax, [rdi + 8*14]",
        "mov rdi, [rdi + 8*9]",
        "swapgs",
        "jmp {iret}",
        udata = const UDATA_SEL,
        ucode = const UCODE_SEL,
        iret = sym narf_iretq_to_user,
    );
}

// ── Compatibility-mode (IA-32) entry ────────────────────────────────
//
// The same transfers with CS = `__USER32_CS` (0x23), so the task runs its
// code as i386 (Linux `start_thread_ia32` / a compat task's `iret`). The
// first-entry forms also load the data segments `start_thread_common` gives
// a fresh image — DS = ES = `__USER_DS`, FS = GS = 0 — with zero hidden
// bases on every vendor: FS and GS are loaded with `__USER_DS` (base 0)
// before the null selector, since AMD keeps the old base on a null load
// (Linux `X86_BUG_NULL_SEG`). GS is loaded after the exit `swapgs`, while
// the user's GS base is the live one; a null or `__USER_DS` load cannot
// fault. SS = `__USER_DS` comes from the iretq frame. The resume forms load
// no data segment: a resumed task's selectors are its own, restored by the
// scheduler's switch-in (`stackful::set_current_user_segments` for a
// fork/clone child's first run).

/// [`enter_user_mode_at_top`] for an IA-32 image: reset RSP to the task's
/// own kernel-stack top, load the fresh-image data segments and `iretq` to
/// `eip`/`esp` in compatibility mode with every GPR zeroed.
///
/// SysV: `eip`=rdi, `esp`=rsi, `stack_top`=rdx.
///
/// # Safety
/// As [`enter_user_mode_at_top`]; in addition `eip` and `esp` are below
/// 4 GiB (inside the flat 32-bit segments). The image starts with FS and
/// GS bases of 0 whatever the caller wrote.
#[unsafe(naked)]
pub unsafe extern "C" fn enter_user_mode_compat_at_top(eip: u64, esp: u64, stack_top: u64) -> ! {
    naked_asm!(
        "cli",
        "mov rsp, rdx",
        "mov ax, {udata}",
        "mov ds, ax",
        "mov es, ax",
        "mov fs, ax",
        "xor ecx, ecx",
        "mov fs, cx",
        "swapgs",
        "mov gs, ax",
        "mov gs, cx",
        "push {udata}",                   // ss
        "push rsi",                       // user esp
        "push {rflags}",                  // rflags (IF=1)
        "push {ucode32}",                 // cs = __USER32_CS
        "push rdi",                       // eip
        "xor eax, eax",
        "xor ebx, ebx",
        "xor ecx, ecx",
        "xor edx, edx",
        "xor esi, esi",
        "xor edi, edi",
        "xor ebp, ebp",
        "xor r8d, r8d",
        "xor r9d, r9d",
        "xor r10d, r10d",
        "xor r11d, r11d",
        "xor r12d, r12d",
        "xor r13d, r13d",
        "xor r14d, r14d",
        "xor r15d, r15d",
        "jmp {iret}",
        udata   = const UDATA_SEL,
        ucode32 = const UCODE32_SEL,
        rflags  = const USER_RFLAGS,
        iret = sym narf_iretq_to_user,
    );
}

/// [`enter_user_mode`] for an IA-32 image (the longjmp model's first
/// entry): load the fresh-image data segments and `iretq` to `eip`/`esp`
/// in compatibility mode with every GPR zeroed.
///
/// SysV: `eip`=rdi, `esp`=rsi.
///
/// # Safety
/// As [`enter_user_mode_compat_at_top`], without the stack reset.
#[unsafe(naked)]
pub unsafe extern "C" fn enter_user_mode_compat(eip: u64, esp: u64) -> ! {
    naked_asm!(
        "mov ax, {udata}",
        "mov ds, ax",
        "mov es, ax",
        "mov fs, ax",
        "xor ecx, ecx",
        "mov fs, cx",
        "swapgs",
        "mov gs, ax",
        "mov gs, cx",
        "push {udata}",                   // ss
        "push rsi",                       // user esp
        "push {rflags}",                  // rflags (IF=1)
        "push {ucode32}",                 // cs = __USER32_CS
        "push rdi",                       // eip
        "xor eax, eax",
        "xor ebx, ebx",
        "xor ecx, ecx",
        "xor edx, edx",
        "xor esi, esi",
        "xor edi, edi",
        "xor ebp, ebp",
        "xor r8d, r8d",
        "xor r9d, r9d",
        "xor r10d, r10d",
        "xor r11d, r11d",
        "xor r12d, r12d",
        "xor r13d, r13d",
        "xor r14d, r14d",
        "xor r15d, r15d",
        "jmp {iret}",
        udata   = const UDATA_SEL,
        ucode32 = const UCODE32_SEL,
        rflags  = const USER_RFLAGS,
        iret = sym narf_iretq_to_user,
    );
}

/// [`enter_user_mode_resume_at_top`] for a task that runs in compatibility
/// mode (a fork/clone child of an IA-32 task): resume `*state` with CS =
/// `__USER32_CS` on the empty top of the task's kernel stack.
///
/// SysV: `state`=rdi, `stack_top`=rsi.
///
/// # Safety
/// As [`enter_user_mode_resume_at_top`]; the task's data segments are
/// already loaded.
#[unsafe(naked)]
pub unsafe extern "C" fn enter_user_mode_compat_resume_at_top(
    state: *const UserState,
    stack_top: u64,
) -> ! {
    naked_asm!(
        "cli",
        "mov rsp, rsi",
        "mov rax, {udata}",
        "push rax",                       // ss
        "push qword ptr [rdi + 8*17]",    // user rsp
        "push qword ptr [rdi + 8*16]",    // rflags
        "mov rax, {ucode32}",
        "push rax",                       // cs = __USER32_CS
        "push qword ptr [rdi + 8*15]",    // rip
        "mov r15, [rdi + 8*0]",
        "mov r14, [rdi + 8*1]",
        "mov r13, [rdi + 8*2]",
        "mov r12, [rdi + 8*3]",
        "mov r11, [rdi + 8*4]",
        "mov r10, [rdi + 8*5]",
        "mov r9,  [rdi + 8*6]",
        "mov r8,  [rdi + 8*7]",
        "mov rbp, [rdi + 8*8]",
        "mov rsi, [rdi + 8*10]",
        "mov rdx, [rdi + 8*11]",
        "mov rcx, [rdi + 8*12]",
        "mov rbx, [rdi + 8*13]",
        "mov rax, [rdi + 8*14]",
        "mov rdi, [rdi + 8*9]",
        "swapgs",
        "jmp {iret}",
        udata   = const UDATA_SEL,
        ucode32 = const UCODE32_SEL,
        iret = sym narf_iretq_to_user,
    );
}

/// [`enter_user_mode_resume`] for a task that runs in compatibility mode
/// (the longjmp model): resume `*state` with CS = `__USER32_CS`.
///
/// SysV: `state`=rdi.
///
/// # Safety
/// As [`enter_user_mode_resume`]; the task's data segments are already
/// loaded.
#[unsafe(naked)]
pub unsafe extern "C" fn enter_user_mode_compat_resume(state: *const UserState) -> ! {
    naked_asm!(
        "mov rax, {udata}",
        "push rax",                       // ss
        "push qword ptr [rdi + 8*17]",    // user rsp
        "push qword ptr [rdi + 8*16]",    // rflags
        "mov rax, {ucode32}",
        "push rax",                       // cs = __USER32_CS
        "push qword ptr [rdi + 8*15]",    // rip
        "mov r15, [rdi + 8*0]",
        "mov r14, [rdi + 8*1]",
        "mov r13, [rdi + 8*2]",
        "mov r12, [rdi + 8*3]",
        "mov r11, [rdi + 8*4]",
        "mov r10, [rdi + 8*5]",
        "mov r9,  [rdi + 8*6]",
        "mov r8,  [rdi + 8*7]",
        "mov rbp, [rdi + 8*8]",
        "mov rsi, [rdi + 8*10]",
        "mov rdx, [rdi + 8*11]",
        "mov rcx, [rdi + 8*12]",
        "mov rbx, [rdi + 8*13]",
        "mov rax, [rdi + 8*14]",
        "mov rdi, [rdi + 8*9]",
        "swapgs",
        "jmp {iret}",
        udata   = const UDATA_SEL,
        ucode32 = const UCODE32_SEL,
        iret = sym narf_iretq_to_user,
    );
}
