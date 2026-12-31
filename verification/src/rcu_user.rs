// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! RCU grace periods against a task that stays in user mode
//! (`verification/rcu_user`).
//!
//! Linux's scheduling-clock interrupt reports a quiescent state for a CPU it
//! finds in user mode (`rcu_sched_clock_irq`, `kernel/rcu/tree.c`). A program
//! computing alone on its CPU makes no system call and is never switched out,
//! so the tick is the only thing that can report for it. These tests run the
//! real timer interrupt over real user code, and over kernel code, which the
//! same tick must not report.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;
use narf_memory::PhysAddr;
use narf_scheduler::{TaskCputime, TaskId};

use crate::cputime_user::{run_process_with, FastTimer};
use crate::freezer_user::{build_process, count, word, DATA_VADDR};

/// Turns the program makes if nothing stops it: many ticks' worth.
const TURNS: u32 = 50_000_000;
const NOT_HANDED_OFF: u64 = u64::MAX;

/// Count `[DATA + 8]` up to [`TURNS`] or until `[DATA]` is non-zero, then exit.
#[cfg(target_arch = "x86_64")]
fn bounded_counting_loop() -> Vec<u8> {
    const _: () = assert!(DATA_VADDR == 0x0042_0000);
    let n = TURNS.to_le_bytes();
    let exit = narf_userspace::Syscall::ExitTask.raw().to_le_bytes();
    alloc::vec![
        0xB9, n[0], n[1], n[2], n[3], // mov ecx, TURNS
        0x48, 0xFF, 0x04, 0x25, 0x08, 0x00, 0x42, 0x00, // 1: inc qword [DATA + 8]
        0x83, 0x3C, 0x25, 0x00, 0x00, 0x42, 0x00, 0x00, // cmp dword [DATA], 0
        0x75, 0x04, // jne 2f
        0xFF, 0xC9, // dec ecx
        0x75, 0xEA, // jnz 1b
        0x48, 0xC7, 0xC0, exit[0], exit[1], exit[2], exit[3], // 2: mov rax, exit
        0x0F, 0x05, // syscall
        0xEB, 0xFE, // jmp $
    ]
}

/// Count `[DATA + 8]` up to [`TURNS`] or until `[DATA]` is non-zero, then exit.
#[cfg(target_arch = "aarch64")]
fn bounded_counting_loop() -> Vec<u8> {
    use crate::cputime_user::a64;
    let mut code = Vec::new();
    a64::load_u64(&mut code, 1, DATA_VADDR);
    a64::load_u64(&mut code, 0, u64::from(TURNS));
    code.push(0xF940_0422); // 1: ldr x2, [x1, #8]
    code.push(0x9100_0442); // add x2, x2, #1
    code.push(0xF900_0422); // str x2, [x1, #8]
    code.push(0xF940_0023); // ldr x3, [x1]
    code.push(0xB500_0063); // cbnz x3, 2f
    code.push(a64::subs_one(0));
    code.push(a64::b_ne(-6)); // b.ne 1b
    crate::cputime_user::emit_exit(&mut code); // 2:
    a64::bytes(&code)
}

/// The program's data page and task, for [`note_hand_off`].
static DATA: AtomicU64 = AtomicU64::new(0);
static TASK: AtomicU64 = AtomicU64::new(0);
/// The CPU it is pinned to.
static CPU: AtomicUsize = AtomicUsize::new(0);
/// Its CPU time, which has user time from its first stay in user mode on.
static CPUTIME: IrqSafeSpinLock<Option<narf_lib::tcb_arena::TcbArc<TaskCputime>>> =
    IrqSafeSpinLock::new(None);
/// The program's count when RCU handed the retired object to its worker.
static HANDED_OFF_AT: AtomicU64 = AtomicU64::new(NOT_HANDED_OFF);
/// Whether the program had been in user mode by then.
static HAD_RUN: AtomicBool = AtomicBool::new(false);

/// Reclaim hook of the program's CPU, one per CPU: note how far the program had
/// got, and stop it.
fn note_hand_off(worker: usize) {
    if worker != CPU.load(Ordering::Acquire) {
        // What another CPU had retired.
        return;
    }
    let task = TASK.load(Ordering::Acquire);
    let in_program = narf_scheduler::current_task_id().raw() == task;
    if !in_program && !narf_userspace::task::task_has_exited(task) {
        // The executor, before the program's first turn or between two of its
        // stays: this grace period is not the tick's. Another object needs the
        // next one. The queue is emptied so that it calls this again, in the
        // place where a CPU without a worker does it.
        narf_rcu::run_offloaded_reclaim_for(worker);
        narf_rcu::retire_box(Box::new(0u64));
        return;
    }
    // Outside the program's own task its data page may be gone already.
    let data = PhysAddr::new(DATA.load(Ordering::Acquire));
    let at = if in_program {
        count(data)
    } else {
        u64::from(TURNS)
    };
    let user_time = || {
        let cputime = CPUTIME.lock();
        cputime.as_ref().map_or(0, |task| task.sample().utime_ns)
    };
    let had_run = in_program && (at != 0 || user_time() != 0);
    if HANDED_OFF_AT
        .compare_exchange(NOT_HANDED_OFF, at, Ordering::AcqRel, Ordering::Relaxed)
        .is_ok()
    {
        HAD_RUN.store(had_run, Ordering::Release);
    }
    if in_program {
        // SAFETY: the stop flag of the running program's data frame; the
        // program only reads it.
        unsafe { core::ptr::write_volatile(word(data, 0), 1) };
    }
}

/// An object retired before the program starts must be reclaimable while the
/// program is still in its loop. Without a report from the tick, this CPU
/// next reports when the program exits, with all [`TURNS`] made.
///
/// How many turns it has made by then says nothing. A tick that is due when
/// the kernel returns to user mode comes before the program's next
/// instruction, and on a slow machine two of them, which are enough for a grace
/// period, come before its first. Each found the CPU in user mode, and that is
/// all `rcu_sched_clock_irq` asks. So what shows that the kernel did not report
/// on the way there is that the program has user time.
fn smoke_rcu_grace_period_completes_under_a_user_loop() -> TestResult {
    HANDED_OFF_AT.store(NOT_HANDED_OFF, Ordering::Release);
    HAD_RUN.store(false, Ordering::Release);
    let build = || {
        let (process, data) = build_process(&bounded_counting_loop())?;
        DATA.store(data.as_u64(), Ordering::Release);
        Ok(process)
    };
    let run = run_process_with(build, true, None, |task| {
        TASK.store(task, Ordering::Release);
        CPU.store(narf_lib::percpu::current_cpu(), Ordering::Release);
        *CPUTIME.lock() = narf_scheduler::user_task_cputime(TaskId(task));
        // Nothing older may trip the hook, and nothing of another CPU: each has
        // a queue of its own.
        narf_rcu::sync();
        narf_rcu::set_reclaim_offload(narf_lib::percpu::MAX_CPUS, note_hand_off);
        narf_rcu::report_quiescent();
        narf_rcu::retire_box(Box::new(0u64));
    });
    let handed_off_at = HANDED_OFF_AT.load(Ordering::Acquire);
    narf_rcu::clear_reclaim_offload();
    narf_rcu::sync();
    let cputime = CPUTIME.lock().take();
    drop(cputime);
    if let Err(why) = run {
        return TestResult::Fail(why);
    }
    {
        use core::fmt::Write as _;
        let _ = writeln!(
            narf_console::Writer,
            "rcu_user[user-loop]: handed off at turn {handed_off_at} of {TURNS}"
        );
    }
    if handed_off_at == NOT_HANDED_OFF {
        return TestResult::Fail("the retired object was never handed to the worker");
    }
    if handed_off_at >= u64::from(TURNS) {
        return TestResult::Fail("no grace period completed while the program was in user mode");
    }
    if !HAD_RUN.load(Ordering::Acquire) {
        return TestResult::Fail("the object was handed off before the program was in user mode");
    }
    TestResult::Pass
}
kernel_test_in!(
    "verification/rcu_user",
    smoke_rcu_grace_period_completes_under_a_user_loop
);

/// The same tick over kernel code reports nothing: the interrupted frame may
/// hold RCU references that no guard counts.
fn smoke_rcu_tick_over_kernel_code_is_not_quiescent() -> TestResult {
    let cpu = narf_lib::percpu::current_cpu();
    let counting = narf_lib::perf::enabled();
    narf_lib::perf::set_enabled(true);
    #[cfg(target_arch = "x86_64")]
    let ticks = || narf_lib::perf::snapshot_cpu(cpu).kernel_ticks;
    #[cfg(target_arch = "aarch64")]
    let ticks = || narf_interrupts::aarch64::timer::timer_ticks_for(cpu as u32);
    narf_rcu::report_quiescent();
    narf_rcu::retire_box(Box::new(0u64));
    narf_rcu::advance_epoch_if_pending();
    let before = narf_rcu::__test_last_quiescent(cpu);
    let first = ticks();
    {
        let _timer = FastTimer::start();
        let deadline = narf_time::monotonic_ns() + 1_000_000_000;
        while ticks() < first + 8 && narf_time::monotonic_ns() < deadline {
            core::hint::spin_loop();
        }
    }
    let ticked = ticks() - first;
    let after = narf_rcu::__test_last_quiescent(cpu);
    narf_lib::perf::set_enabled(counting);
    narf_rcu::sync();
    if ticked < 8 {
        return TestResult::Fail("the timer did not interrupt the kernel loop");
    }
    if after != before {
        return TestResult::Fail("a tick over kernel code reported a quiescent state");
    }
    TestResult::Pass
}
kernel_test_in!(
    "verification/rcu_user",
    smoke_rcu_tick_over_kernel_code_is_not_quiescent
);
