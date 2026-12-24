// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What an x86_64 user task does to its own registers stays its own affair
//! (`verification/x86-trap`): a context no `iretq` can load, flags the kernel
//! must not run with, and exceptions few programs raise. Each ends in Linux's
//! signal or has no effect, run as real user code in the `ia32_user` harness.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_scheduler::stackful::current_stack_range;
use narf_userspace::{
    default_sync_signal_delivery, install_sync_signal_hook, SyncFaultInfo, TrapContext,
};

use crate::ia32_user::{
    build, run_with, Asm, Program, CODE_VADDR, DATA_VADDR, INPUT, JNE, SA_RESTORER,
};

const SIGILL: u32 = 4;
const SIGBUS: u32 = 7;
const SIGFPE: u32 = 8;
const SIGUSR1: u32 = 10;
const SIGSEGV: u32 = 11;
const SA_SIGINFO: u64 = 4;
/// An address that is not canonical.
const NOWHERE: u64 = 0x0000_8000_0000_0000;
/// Offsets in the `ucontext` a handler gets in rdx: the saved r12, rip and
/// flags.
const UC_R12: u8 = 72;
const UC_RIP: u32 = 168;
const UC_FLAGS: u32 = 176;

/// Data-page offsets of what the programs report.
const OUT: u8 = 0x00;
const OUT2: u8 = 0x08;
const PID: u8 = 0x10;
const WAITED: u8 = 0x14;
const STATUS: u8 = 0x18;

/// The vector of the last exception from user mode, and its RIP.
static VECTOR: AtomicU64 = AtomicU64::new(0);
static RIP: AtomicU64 = AtomicU64::new(0);
/// An exception was handled away from the task's own kernel stack.
static OFF_TASK_STACK: AtomicBool = AtomicBool::new(false);

/// The exception hook for a run: note the exception, and deliver as usual.
fn observe(ctx: &mut dyn TrapContext, vector: u64, info: SyncFaultInfo) -> bool {
    // Any local's address is on the stack this runs on.
    let here = core::ptr::from_ref(&info) as usize;
    let on_task_stack =
        current_stack_range().is_some_and(|(base, top)| (base..top).contains(&here));
    if !on_task_stack {
        OFF_TASK_STACK.store(true, Ordering::Relaxed);
    }
    VECTOR.store(vector, Ordering::Relaxed);
    RIP.store(ctx.rip(), Ordering::Relaxed);
    default_sync_signal_delivery(ctx, vector, info)
}

/// Run one program under [`observe`].
fn run_observed(program: Program) -> Result<Program, &'static str> {
    VECTOR.store(0, Ordering::Relaxed);
    RIP.store(0, Ordering::Relaxed);
    OFF_TASK_STACK.store(false, Ordering::Relaxed);
    let mut programs = [program];
    let ran = run_with(&mut programs, false, || install_sync_signal_hook(observe));
    install_sync_signal_hook(default_sync_signal_delivery);
    ran?;
    if OFF_TASK_STACK.load(Ordering::Relaxed) {
        return Err("a user exception was handled off the task's kernel stack");
    }
    let [program] = programs;
    Ok(program)
}

fn verdict(result: Result<(), &'static str>) -> TestResult {
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}

/// `struct kernel_sigaction`. `restorer` is a code offset.
fn sigaction(handler: u64, flags: u64, restorer: usize) -> [u8; 32] {
    let mut act = [0u8; 32];
    act[0..8].copy_from_slice(&handler.to_le_bytes());
    act[8..16].copy_from_slice(&(SA_RESTORER | flags).to_le_bytes());
    act[16..24].copy_from_slice(&(CODE_VADDR + restorer as u64).to_le_bytes());
    act
}

/// `rt_sigaction(sig, DATA + act_at, NULL, 8)`. rbp holds DATA here and below.
fn install(a: &mut Asm, sig: u32, act_at: usize) {
    a.op_imm(&[0xB8], 13)
        .op_imm(&[0xBF], sig)
        .op_imm(&[0x48, 0x8D, 0xB5], act_at as u32) //  lea rsi, [rbp+act_at]
        .op(&[0x31, 0xD2]) //                           oact = NULL
        .op_imm(&[0x41, 0xBA], 8) //                    mov r10d, 8
        .op(&[0x0F, 0x05]);
}

/// `kill(getpid(), sig)`.
fn raise(a: &mut Asm, sig: u32) {
    a.op_imm(&[0xB8], 39)
        .op(&[0x0F, 0x05, 0x89, 0xC7]) //               getpid; edi = eax
        .op_imm(&[0xBE], sig)
        .op_imm(&[0xB8], 62)
        .op(&[0x0F, 0x05]);
}

/// `exit(0)`, then a trap if it returned.
fn exit(a: &mut Asm) {
    a.op_imm(&[0xB8], 60)
        .op(&[0x31, 0xFF, 0x0F, 0x05, 0x0F, 0x0B]);
}

/// The signal return trampoline; its code offset.
fn restorer(a: &mut Asm) -> usize {
    let at = a.here();
    a.op_imm(&[0xB8], 15).op(&[0x0F, 0x05, 0x0F, 0x0B]);
    at
}

/// Start a program: rbp = DATA.
fn start() -> Asm {
    let mut a = Asm(Vec::new());
    a.op_imm(&[0xBD], DATA_VADDR as u32);
    a
}

/// A program that forks a child to execute `body` (which must not be long: the
/// jump over it is short) and reaps it, leaving the wait status at STATUS.
fn child_of(body: impl FnOnce(&mut Asm)) -> Asm {
    let mut a = start();
    a.op_imm(&[0xB8], 57).op(&[0x0F, 0x05, 0x85, 0xC0]); //              fork; test eax, eax
    let parent = a.branch_fwd(JNE);
    body(&mut a);
    exit(&mut a);
    a.land(parent);
    a.op(&[0x89, 0x45, PID, 0x89, 0xC7]) //             [rbp+PID] = edi = eax
        .op(&[0x48, 0x8D, 0x75, STATUS]) //             lea rsi, [rbp+STATUS]
        .op(&[0x31, 0xD2]) //                           options = 0
        .op(&[0x4D, 0x31, 0xD2]) //                     rusage = NULL
        .op_imm(&[0xB8], 61)
        .op(&[0x0F, 0x05, 0x89, 0x45, WAITED]); //      wait4
    exit(&mut a);
    a
}

/// The signal that killed the child of a [`child_of`] program, or 0.
fn child_signal(a: &Asm, inputs: &[(usize, &[u8])]) -> Result<u32, &'static str> {
    let p = run_observed(build(&a.0, false, inputs)?)?;
    let pid = p.u32_at(PID.into());
    if pid as i32 <= 0 || p.u32_at(WAITED.into()) != pid {
        return Err("the program did not fork and reap its child");
    }
    Ok(p.u32_at(STATUS.into()) & 0x7f)
}

/// A signal handler at an address that is not canonical is a SIGSEGV when the
/// signal comes, at that address and with the registers the program had
/// (Linux `fixup_bad_iret`), which a handler can take.
fn smoke_x86_64_handler_nowhere_is_sigsegv() -> TestResult {
    const R12: u64 = 0x1122_3344_5566_7788;
    const ILL: usize = INPUT + 0x20;
    let mut a = start();
    install(&mut a, SIGSEGV, INPUT);
    install(&mut a, SIGILL, ILL);
    a.op(&[0x49, 0xBC])
        .op(&R12.to_le_bytes()) //                      movabs r12, R12
        .op(&[0x0F, 0x0B]); //                          ud2
    let handler = a.here() as u64;
    a.op_imm(&[0xBD], DATA_VADDR as u32)
        .op_imm(&[0x48, 0x8B, 0x82], UC_RIP) //         rax = the saved rip
        .op(&[0x48, 0x89, 0x45, OUT])
        .op(&[0x48, 0x8B, 0x42, UC_R12]) //             rax = the saved r12
        .op(&[0x48, 0x89, 0x45, OUT2]);
    exit(&mut a);
    let segv = sigaction(CODE_VADDR + handler, SA_SIGINFO, 0);
    // No restorer: the smallest frame, which leaves the stack page room for
    // the SIGSEGV's.
    let mut ill = [0u8; 32];
    ill[0..8].copy_from_slice(&NOWHERE.to_le_bytes());
    verdict((|| {
        let inputs = [(INPUT, segv.as_slice()), (ILL, ill.as_slice())];
        let p = run_observed(build(&a.0, false, &inputs)?)?;
        if p.u64_at(OUT.into()) != NOWHERE {
            return Err("a handler at a non-canonical address did not raise SIGSEGV there");
        }
        if p.u64_at(OUT2.into()) != R12 {
            return Err("the SIGSEGV did not show the program's registers");
        }
        Ok(())
    })())
}
kernel_test_in!(
    "verification/x86-trap",
    smoke_x86_64_handler_nowhere_is_sigsegv
);

/// A signal frame that returns to such an address, and a program that starts
/// at one, are a SIGSEGV too.
fn smoke_x86_64_return_and_entry_nowhere_are_sigsegv() -> TestResult {
    let mut a = child_of(|a| {
        install(a, SIGUSR1, INPUT);
        raise(a, SIGUSR1);
    });
    let handler = a.here() as u64;
    a.op(&[0x48, 0xB8])
        .op(&NOWHERE.to_le_bytes()) //                  movabs rax, NOWHERE
        .op_imm(&[0x48, 0x89, 0x82], UC_RIP) //         the saved rip = rax
        .op(&[0xC3]);
    let back = restorer(&mut a);
    let act = sigaction(CODE_VADDR + handler, SA_SIGINFO, back);
    verdict((|| {
        if child_signal(&a, &[(INPUT, act.as_slice())])? != SIGSEGV {
            return Err("a signal return to a non-canonical address was not SIGSEGV");
        }
        if RIP.load(Ordering::Relaxed) != NOWHERE {
            return Err("the SIGSEGV was not at the address returned to");
        }
        let mut program = build(&[0x0F, 0x0B], false, &[])?;
        program.set_entry(NOWHERE);
        run_observed(program)?;
        if VECTOR.load(Ordering::Relaxed) != 13 || RIP.load(Ordering::Relaxed) != NOWHERE {
            return Err("a program with a non-canonical entry point did not fault there");
        }
        Ok(())
    })())
}
kernel_test_in!(
    "verification/x86-trap",
    smoke_x86_64_return_and_entry_nowhere_are_sigsegv
);

/// A program with RFLAGS.NT set makes system calls and takes signals like any
/// other, and a signal frame cannot turn interrupts off in user mode: IF is
/// set after the return whatever the frame said (Linux `FIX_EFLAGS`).
fn smoke_x86_64_user_flags_stay_out_of_the_kernel() -> TestResult {
    const IF: u64 = 1 << 9;
    const NT: u32 = 1 << 14;
    let mut a = start();
    install(&mut a, SIGUSR1, INPUT);
    a.op(&[0x9C]) //                                    pushfq
        .op_imm(&[0x48, 0x81, 0x0C, 0x24], NT) //       or qword [rsp], NT
        .op(&[0x9D]); //                                popfq
    raise(&mut a, SIGUSR1);
    a.op(&[0x9C, 0x58, 0x48, 0x89, 0x45, OUT]); //      pushfq; pop rax
    exit(&mut a);
    let handler = a.here() as u64;
    a.op_imm(&[0x48, 0x8B, 0x82], UC_FLAGS) //          rax = the saved flags
        .op_imm(&[0x48, 0x25], !(IF as u32)) //         and rax, ~IF
        .op_imm(&[0x48, 0x89, 0x82], UC_FLAGS)
        .op(&[0x48, 0xB8])
        .op(&DATA_VADDR.to_le_bytes()) //               movabs rax, DATA
        .op_imm(&[0xC7, 0x40, OUT2], 1) //              [rax+OUT2] = 1
        .op(&[0xC3]);
    let back = restorer(&mut a);
    let act = sigaction(CODE_VADDR + handler, SA_SIGINFO, back);
    verdict((|| {
        let p = run_observed(build(&a.0, false, &[(INPUT, act.as_slice())])?)?;
        if p.u32_at(OUT2.into()) != 1 {
            return Err("the SIGUSR1 handler did not run");
        }
        let flags = p.u64_at(OUT.into());
        if flags == 0 {
            return Err("the program did not go on after its signal return");
        }
        if flags & IF == 0 {
            return Err("a signal frame turned interrupts off in user mode");
        }
        if VECTOR.load(Ordering::Relaxed) != 0 {
            return Err("the program took an exception");
        }
        Ok(())
    })())
}
kernel_test_in!(
    "verification/x86-trap",
    smoke_x86_64_user_flags_stay_out_of_the_kernel
);

/// An access through a stack pointer that is not canonical is #SS, a SIGBUS
/// (an emulated CPU may raise #GP, a SIGSEGV), and an unmasked x87 exception
/// is #MF, a SIGFPE. Either ends the program and nothing else.
fn smoke_x86_64_stack_and_x87_faults_are_signals() -> TestResult {
    let stack = child_of(|a| {
        a.op(&[0x48, 0xBC])
            .op(&NOWHERE.to_le_bytes()) //              movabs rsp, NOWHERE
            .op(&[0x48, 0x81, 0xC4]) //                 add rsp, 0x1000
            .op(&0x1000u32.to_le_bytes())
            .op(&[0x50]); //                            push rax
    });
    let x87 = child_of(|a| {
        a.op(&[0x48, 0x83, 0xEC, 0x08]) //              sub rsp, 8
            .op(&[0xDB, 0xE3]) //                       fninit
            .op(&[0x66, 0xC7, 0x04, 0x24, 0x7B, 0x03]) // word [rsp] = 0x37b
            .op(&[0xD9, 0x2C, 0x24]) //                 fldcw: unmask ZM
            .op(&[0xD9, 0xE8, 0xD9, 0xEE, 0xDE, 0xF9]) // 1.0 / 0.0
            .op(&[0x9B]); //                            fwait
    });
    verdict((|| {
        if !matches!(child_signal(&stack, &[])?, SIGBUS | SIGSEGV) {
            return Err("a non-canonical stack pointer did not end in SIGBUS");
        }
        if child_signal(&x87, &[])? != SIGFPE {
            return Err("an unmasked x87 exception did not end in SIGFPE");
        }
        Ok(())
    })())
}
kernel_test_in!(
    "verification/x86-trap",
    smoke_x86_64_stack_and_x87_faults_are_signals
);

/// `clone(CLONE_SETTLS)` takes a TLS base below TASK_SIZE_MAX and refuses any
/// other with -EPERM (Linux `do_arch_prctl_64`), making no child.
fn smoke_x86_64_clone_settls_refuses_a_kernel_base() -> TestResult {
    const CLONE_SETTLS: u32 = 0x0008_0000;
    const SIGCHLD: u32 = 17;
    let mut a = start();
    for (tls, out) in [((1u64 << 47) - 4096, OUT), (NOWHERE, OUT2)] {
        a.op_imm(&[0xB8], 56)
            .op_imm(&[0xBF], CLONE_SETTLS | SIGCHLD)
            .op(&[0x31, 0xF6, 0x31, 0xD2, 0x4D, 0x31, 0xD2]) // rsi = rdx = r10 = 0
            .op(&[0x49, 0xB8])
            .op(&tls.to_le_bytes()) //                  movabs r8, tls
            .op(&[0x0F, 0x05, 0x48, 0x89, 0x45, out]);
    }
    exit(&mut a);
    verdict((|| {
        let p = run_observed(build(&a.0, false, &[])?)?;
        const EPERM: u64 = (-1i64) as u64;
        if p.u64_at(OUT.into()) != EPERM || p.u64_at(OUT2.into()) != EPERM {
            return Err("CLONE_SETTLS with a base outside user space was not -EPERM");
        }
        Ok(())
    })())
}
kernel_test_in!(
    "verification/x86-trap",
    smoke_x86_64_clone_settls_refuses_a_kernel_base
);
