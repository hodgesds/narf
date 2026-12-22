// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The #DB entry (`debug_trap` in `trap_entry.S`) and its kernel-mode handler
//! (`debug_kernel` in `trap.rs`), driven by real #DBs taken at CPL0. One taken
//! at CPL3 is `verification/x86-debug`.

use core::sync::atomic::{AtomicU64, Ordering};

use narf_arch::x86_64::debugreg::{self, TaskDebug};
use narf_arch::x86_64::msr;
use narf_arch::x86_64::trap_frame::TrapFrame;
use narf_kernel_test::{kernel_test_in, TestResult};

use super::gdt::{ist_top_of, IST_DB};

const IA32_GS_BASE: u32 = 0xC000_0101;

/// One more than the CPU whose kernel-mode #DBs are recorded; 0 for none.
static OBSERVED_CPU: AtomicU64 = AtomicU64::new(0);
/// How many it took, and what the handler of the last one ran on: the GS
/// base, one past the end of its trap frame, and DR7.
static COUNT: AtomicU64 = AtomicU64::new(0);
static SEEN_GS: AtomicU64 = AtomicU64::new(0);
static SEEN_FRAME_END: AtomicU64 = AtomicU64::new(0);
static SEEN_DR7: AtomicU64 = AtomicU64::new(0);

/// DR7 without bit 10, which always reads as 1.
fn live_dr7() -> u64 {
    debugreg::__test_read_dr(7) & !0x400
}

/// Called by `debug_kernel` for every kernel-mode #DB.
pub(super) fn observe(frame: &TrapFrame) {
    let cpu = narf_lib::percpu::current_cpu() as u64;
    if OBSERVED_CPU.load(Ordering::Acquire) != cpu + 1 {
        return;
    }
    // SAFETY: reads IA32_GS_BASE, always legal at CPL0.
    SEEN_GS.store(unsafe { msr::rdmsr(IA32_GS_BASE) }, Ordering::Relaxed);
    let end = core::ptr::from_ref(frame) as u64 + core::mem::size_of::<TrapFrame>() as u64;
    SEEN_FRAME_END.store(end, Ordering::Relaxed);
    SEEN_DR7.store(live_dr7(), Ordering::Relaxed);
    COUNT.fetch_add(1, Ordering::Release);
}

/// Record this CPU's kernel-mode #DBs from here on. Interrupts are masked
/// until [`observed`].
fn start_observing(cpu: usize) {
    COUNT.store(0, Ordering::Relaxed);
    OBSERVED_CPU.store(cpu as u64 + 1, Ordering::Release);
}

/// Stop recording; how many #DBs were taken.
fn observed() -> u64 {
    OBSERVED_CPU.store(0, Ordering::Release);
    COUNT.load(Ordering::Acquire)
}

/// A #DB taken at CPL0 is handled on this CPU's #DB IST stack and on the
/// kernel's GS base whatever base was live, and returns to the interrupted
/// instruction with that base back in place. A base of 0 is what a task that
/// never set one has.
fn smoke_x86_64_kernel_db_uses_its_ist_stack_and_kernel_gs() -> TestResult {
    if !narf_arch::x86_64::cpu::rdtscp_supported() {
        return TestResult::Skip("no RDTSCP");
    }
    for live in [0u64, 0x0000_7f00_dead_0000] {
        let (cpu, count, kernel, after) = narf_lib::sync::without_interrupts(|| {
            let cpu = narf_lib::percpu::current_cpu();
            // SAFETY: reads IA32_GS_BASE, always legal at CPL0.
            let kernel = unsafe { msr::rdmsr(IA32_GS_BASE) };
            start_observing(cpu);
            // From here until the restore nothing may use GS.
            // SAFETY: `live` is canonical, the kernel's base is put back, and
            // `int 1` enters the #DB gate, whose handler returns with every
            // register as it was.
            let after = unsafe {
                msr::wrmsr(IA32_GS_BASE, live);
                core::arch::asm!("int 1");
                let after = msr::rdmsr(IA32_GS_BASE);
                msr::wrmsr(IA32_GS_BASE, kernel);
                after
            };
            (cpu, observed(), kernel, after)
        });
        if count != 1 {
            return TestResult::Fail("a kernel-mode #DB was not handled exactly once");
        }
        if SEEN_GS.load(Ordering::Relaxed) != kernel {
            return TestResult::Fail("the #DB handler did not run on the kernel's GS base");
        }
        if after != live {
            return TestResult::Fail("the #DB exit did not restore the interrupted GS base");
        }
        if ist_top_of(cpu, IST_DB) != Some(SEEN_FRAME_END.load(Ordering::Relaxed)) {
            return TestResult::Fail("a kernel-mode #DB was not taken on the #DB IST stack");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "frame/x86_64",
    smoke_x86_64_kernel_db_uses_its_ist_stack_and_kernel_gs
);

/// A data breakpoint the kernel hits traps after the access: the handler runs
/// with DR7 clear, records the breakpoint in the current task's virtual DR6,
/// and the kernel carries on with the breakpoint armed again.
fn smoke_x86_64_kernel_db_records_a_breakpoint_and_resumes() -> TestResult {
    use narf_scheduler::stackful::with_current_user_debug;

    static WATCHED: AtomicU64 = AtomicU64::new(0);
    // Breakpoint 0, enabled globally: a write (R/W 01) to 8 bytes (LEN 10).
    const DR7: u64 = 2 | (0b1001 << 16) | 0x200;

    WATCHED.store(0, Ordering::Relaxed);
    let task = TaskDebug::new();
    task.set_breakpoints([WATCHED.as_ptr() as u64, 0, 0, 0], DR7);
    let (count, armed_after, recorded) = narf_lib::sync::without_interrupts(|| {
        let before = with_current_user_debug(|d| {
            let before = d.virtual_dr6();
            d.set_virtual_dr6(0);
            before
        });
        let cpu = narf_lib::percpu::current_cpu();
        start_observing(cpu);
        // SAFETY: CPL0 on this CPU with interrupts masked; the breakpoint is
        // on this test's own static, and is taken off below. The store is to
        // that static.
        let armed_after = unsafe {
            task.switch_in(cpu);
            core::arch::asm!(
                "mov qword ptr [{p}], {v}",
                p = in(reg) WATCHED.as_ptr(),
                v = in(reg) 1u64,
                options(nostack, preserves_flags),
            );
            let armed_after = live_dr7();
            debugreg::switch_out(cpu);
            armed_after
        };
        let count = observed();
        let recorded = with_current_user_debug(|d| {
            let recorded = d.virtual_dr6();
            d.set_virtual_dr6(before.unwrap_or(0));
            recorded
        });
        (count, armed_after, recorded)
    });
    if count != 1 {
        return TestResult::Fail("a kernel data breakpoint did not trap exactly once");
    }
    if WATCHED.load(Ordering::Relaxed) != 1 {
        return TestResult::Fail("the store that hit the breakpoint was lost");
    }
    if SEEN_DR7.load(Ordering::Relaxed) != 0 {
        return TestResult::Fail("the kernel's #DB handler ran with breakpoints armed");
    }
    if armed_after != DR7 {
        return TestResult::Fail("the #DB exit did not arm the breakpoint again");
    }
    // None without a current task, which then has nothing to record.
    if recorded.is_some_and(|dr6| dr6 != 1) {
        return TestResult::Fail("the hit is not in the task's virtual DR6");
    }
    TestResult::Pass
}
kernel_test_in!(
    "frame/x86_64",
    smoke_x86_64_kernel_db_records_a_breakpoint_and_resumes
);
