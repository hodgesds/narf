// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Debug exceptions of an x86_64 user task (`verification/x86-debug`): a
//! single step over a system call, a watchpoint the task hits and one the
//! kernel hits for it, run as real user code in the `ia32_user` harness.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use alloc::vec::Vec;

use narf_arch::x86_64::debugreg::{read_reset_dr6, DR_STEP};
use narf_arch::x86_64::user_mode::UserState;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_scheduler::stackful::{current_stack_range, with_current_user_debug};
use narf_userspace::{
    default_sync_signal_delivery, install_sync_signal_hook, SyncFaultInfo, TrapContext,
};

use crate::ia32_user::{build, run_with, Asm, CODE_VADDR, DATA_VADDR, INPUT, SA_RESTORER};

const SIGTRAP: u32 = 5;
const SA_SIGINFO: u64 = 4;
/// `TRAP_HWBKPT`.
const TRAP_HWBKPT: u32 = 4;
/// RFLAGS.TF.
const TF: u64 = 1 << 8;

/// Data-page layout: the `rt_sigaction` and `pipe2` returns, the count of
/// SIGTRAPs, `si_code` and `si_addr` of the first, and the watched word.
const SIGACTION: usize = 0x00;
const PIPE2: usize = 0x08;
const SIGNALS: usize = 0x20;
const SI_CODE: usize = 0x30;
const SI_ADDR: usize = 0x38;
const WATCHED: usize = 0x80;
/// Breakpoint 0, enabled globally: a write (R/W 01) to 8 bytes (LEN 10).
const DR7: u64 = 2 | (0b1001 << 16) | 0x200;

/// The RIP of the first #DB, if it was a step.
static STEP_RIP: AtomicU64 = AtomicU64::new(0);
/// The virtual DR6 that the kernel's own hit left, read at the `int3`.
static KERNEL_HIT: AtomicU64 = AtomicU64::new(0);
/// An exception was handled away from the task's own kernel stack.
static OFF_TASK_STACK: AtomicBool = AtomicBool::new(false);

/// The exception hook for the run: the step is taken here, and arms the
/// watchpoint; everything else is delivered as usual.
fn observe(ctx: &mut dyn TrapContext, vector: u64, info: SyncFaultInfo) -> bool {
    // Any local's address is on the stack this runs on.
    let here = core::ptr::from_ref(&info) as usize;
    let on_task_stack =
        current_stack_range().is_some_and(|(base, top)| (base..top).contains(&here));
    if !on_task_stack {
        OFF_TASK_STACK.store(true, Ordering::Relaxed);
    }
    if vector == 1 && STEP_RIP.load(Ordering::Relaxed) == 0 {
        // SAFETY: CPL0, in the #DB handler.
        let dr6 = unsafe { read_reset_dr6() };
        let rip = if dr6 & DR_STEP != 0 { info.addr } else { 1 };
        STEP_RIP.store(rip, Ordering::Relaxed);
        let mut state = UserState::default();
        // SAFETY: `state` is a whole UserState, which both calls read or
        // write; the frame is the running task's own.
        unsafe {
            ctx.save_user_state(core::ptr::from_mut(&mut state).cast());
            state.rflags &= !TF;
            ctx.load_user_state(core::ptr::from_ref(&state).cast());
        }
        let _ = with_current_user_debug(|d| {
            d.set_breakpoints([DATA_VADDR + WATCHED as u64, 0, 0, 0], DR7);
        });
        return true;
    }
    if vector == 3 {
        let hit = with_current_user_debug(|d| {
            d.set_breakpoints([0; 4], 0);
            d.virtual_dr6()
        });
        KERNEL_HIT.store(hit.unwrap_or(0), Ordering::Relaxed);
    }
    let handled = default_sync_signal_delivery(ctx, vector, info);
    if vector == 1 {
        // Its own hit is delivered; what is recorded next is the kernel's.
        let _ = with_current_user_debug(|d| d.set_virtual_dr6(0));
    }
    handled
}

/// The program, the offsets of the instructions after the stepped `syscall`
/// and after the store to the watched word, and the
/// `struct kernel_sigaction` to plant at INPUT. rbp holds DATA throughout.
fn program() -> (Vec<u8>, u64, u64, [u8; 32]) {
    let data = DATA_VADDR as u32;
    let mut a = Asm(Vec::new());
    a.op_imm(&[0xBD], data) //                          mov ebp, DATA
        .op_imm(&[0xB8], 13) //                         rt_sigaction
        .op_imm(&[0xBF], SIGTRAP)
        .op_imm(&[0x48, 0x8D, 0xB5], INPUT as u32) //   lea rsi, [rbp+INPUT]
        .op(&[0x31, 0xD2]) //                           oact = NULL
        .op_imm(&[0x41, 0xBA], 8) //                    mov r10d, 8
        .op(&[0x0F, 0x05, 0x89, 0x45, SIGACTION as u8]) // syscall; [rbp] = eax
        .op_imm(&[0xB8], 39) //                         getpid
        .op(&[0x9C]) //                                 pushfq
        .op_imm(&[0x48, 0x81, 0x0C, 0x24], TF as u32) // or qword [rsp], TF
        .op(&[0x9D, 0x0F, 0x05]); //                    popfq; syscall
    let stepped = a.here() as u64;
    a.op_imm(&[0x89, 0x85], WATCHED as u32); //         [rbp+WATCHED] = eax
    let stored = a.here() as u64;
    a.op_imm(&[0xB8], 293) //                           pipe2
        .op_imm(&[0x48, 0x8D, 0xBD], WATCHED as u32) // lea rdi, [rbp+WATCHED]
        .op(&[0x31, 0xF6, 0x0F, 0x05, 0x89, 0x45, PIPE2 as u8]) // flags 0
        .op(&[0xCC]) //                                 int3
        .op_imm(&[0xB8], 60)
        .op(&[0x31, 0xFF, 0x0F, 0x05, 0x0F, 0x0B]); //  exit(0)
    let handler = a.here() as u64;
    a.op_imm(&[0xBD], data) //                          mov ebp, DATA
        .op(&[0x8B, 0x4D, SIGNALS as u8]) //            ecx = count
        .op(&[0x83, 0x45, SIGNALS as u8, 0x01]) //      count += 1
        .op(&[0xC1, 0xE1, 0x04]) //                     shl ecx, 4
        .op(&[0x8B, 0x46, 0x08]) //                     eax = si_code
        .op(&[0x89, 0x44, 0x0D, SI_CODE as u8]) //      [rbp+rcx+SI_CODE]
        .op(&[0x48, 0x8B, 0x46, 0x10]) //               rax = si_addr
        .op(&[0x48, 0x89, 0x44, 0x0D, SI_ADDR as u8]) // [rbp+rcx+SI_ADDR]
        .op(&[0xC3]); //                                ret
    let restorer = a.here() as u64;
    a.op_imm(&[0xB8], 15).op(&[0x0F, 0x05, 0x0F, 0x0B]); // rt_sigreturn
    let mut act = [0u8; 32];
    act[0..8].copy_from_slice(&(CODE_VADDR + handler).to_le_bytes());
    act[8..16].copy_from_slice(&(SA_RESTORER | SA_SIGINFO).to_le_bytes());
    act[16..24].copy_from_slice(&(CODE_VADDR + restorer).to_le_bytes());
    (a.0, stepped, stored, act)
}

/// A task that sets TF steps over its next system call and traps on the
/// instruction after it; a store to a watched word raises SIGTRAP with
/// TRAP_HWBKPT and the address after the store; a system call that writes the
/// watched word completes, raises nothing and is recorded in the task's
/// virtual DR6. Each exception from user mode is handled on the task's own
/// kernel stack, where a handler may sleep, not on the CPU's #DB stack.
fn smoke_x86_64_user_step_and_watchpoint_reach_the_task() -> TestResult {
    let (code, stepped, stored, act) = program();
    let mut programs = match build(&code, false, &[(INPUT, act.as_slice())]) {
        Ok(p) => [p],
        Err(why) => return TestResult::Fail(why),
    };
    STEP_RIP.store(0, Ordering::Relaxed);
    KERNEL_HIT.store(0, Ordering::Relaxed);
    OFF_TASK_STACK.store(false, Ordering::Relaxed);
    let ran = run_with(&mut programs, false, || install_sync_signal_hook(observe));
    install_sync_signal_hook(default_sync_signal_delivery);
    if let Err(why) = ran {
        return TestResult::Fail(why);
    }
    let p = &programs[0];
    if p.u32_at(SIGACTION) != 0 {
        return TestResult::Fail("rt_sigaction(SIGTRAP) failed");
    }
    if STEP_RIP.load(Ordering::Relaxed) != CODE_VADDR + stepped {
        return TestResult::Fail("a step over a system call did not trap after it");
    }
    if p.u32_at(SI_CODE) != TRAP_HWBKPT || p.u64_at(SI_ADDR) != CODE_VADDR + stored {
        return TestResult::Fail("a user watchpoint hit did not raise SIGTRAP/TRAP_HWBKPT");
    }
    if p.u32_at(PIPE2) != 0 {
        return TestResult::Fail("a system call that wrote the watched word failed");
    }
    if KERNEL_HIT.load(Ordering::Relaxed) != 1 {
        return TestResult::Fail("the kernel's hit is not in the task's virtual DR6");
    }
    // The watchpoint's and the int3's.
    if p.u32_at(SIGNALS) != 2 {
        return TestResult::Fail("the task did not get exactly its two SIGTRAPs");
    }
    if OFF_TASK_STACK.load(Ordering::Relaxed) {
        return TestResult::Fail("a user exception was handled off the task's kernel stack");
    }
    TestResult::Pass
}
kernel_test_in!(
    "verification/x86-debug",
    smoke_x86_64_user_step_and_watchpoint_reach_the_task
);
