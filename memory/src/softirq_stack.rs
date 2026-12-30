// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The stack that a CPU receives packets on, whatever it was doing when they
//! came: Linux's `do_softirq_own_stack` (`arch/x86/include/asm/irq_stack.h`,
//! `arch/arm64/kernel/irq.c`).
//!
//! A frame that a software device hands back to the stack is received within
//! the call that sent it, which can be deep in a task's stack already: a
//! driver that comes up, a bridge that loses a port, a tunnel in a tunnel. The
//! way of a frame up through the protocols, and the answer that they send, is
//! as deep again. On a stack of its own neither has to leave room for the
//! other.
//!
//! Linux uses the CPU's hard-interrupt stack for this. NARF's is 16 KiB, which
//! is enough for interrupt handlers alone, so this is a further stack of
//! [`SOFTIRQ_STACK_BYTES`], guarded like all of [`crate::kstack`]. An interrupt
//! that comes meanwhile changes to its own stack as usual.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use narf_lib::percpu::{current_cpu, MAX_CPUS};

use crate::kstack::{set_cpu_stack, CpuStack, KernelStack, KSTACK_MAX_BYTES};

/// Size of each CPU's stack for [`run`], the largest there is: the way of one
/// frame through the stack takes up to 61 KB of it by the frame sizes of a
/// kernel test build, before what goes through a function pointer.
pub const SOFTIRQ_STACK_BYTES: usize = KSTACK_MAX_BYTES;

/// One CPU's stack.
struct CpuSoftirqStack {
    /// One past its highest byte, 0 until [`install`].
    top: AtomicU64,
    /// Somebody runs on it (`hardirq_stack_inuse`).
    in_use: AtomicBool,
}

static STACKS: [CpuSoftirqStack; MAX_CPUS] = [const {
    CpuSoftirqStack {
        top: AtomicU64::new(0),
        in_use: AtomicBool::new(false),
    }
}; MAX_CPUS];

/// The running CPU's stack as `(bottom, top)`, `None` until it has one.
pub fn bounds() -> Option<(usize, usize)> {
    let top = STACKS.get(current_cpu())?.top.load(Ordering::Acquire) as usize;
    (top != 0).then(|| (top - SOFTIRQ_STACK_BYTES, top))
}

/// Whether the caller runs on the running CPU's stack for received frames.
pub fn on_it() -> bool {
    let marker = 0u8;
    let here = core::hint::black_box(core::ptr::from_ref(&marker)) as usize;
    bounds().is_some_and(|(bottom, top)| (bottom..top).contains(&here))
}

/// Give the running CPU `stack`, for good. A CPU that has one already keeps it.
pub fn install(stack: KernelStack) {
    let Some(own) = STACKS.get(current_cpu()) else {
        return;
    };
    if stack.len() != SOFTIRQ_STACK_BYTES || bounds().is_some() {
        return;
    }
    let (base, top) = (stack.base(), stack.top());
    core::mem::forget(stack);
    set_cpu_stack(CpuStack::Softirq, 0, base, top);
    own.top.store(top, Ordering::Release);
}

/// Whether somebody runs on the running CPU's stack: the caller, or what the
/// caller interrupted.
pub fn in_use() -> bool {
    STACKS
        .get(current_cpu())
        .is_some_and(|own| own.in_use.load(Ordering::Acquire))
}

/// Call `f` on the running CPU's own stack for it, and return when it does.
///
/// On the caller's stack instead when that CPU has none yet, or when it is
/// [`in_use`].
///
/// # Safety
/// The caller stays on this CPU until `f` returns, with interrupts masked or
/// preemption off, and `f` neither sleeps nor lets another task run.
pub unsafe fn run<F: FnOnce()>(f: F) {
    let mut slot = Some(f);
    let arg = core::ptr::from_mut(&mut slot).cast();
    let entry: extern "C" fn(*mut ()) = softirq_entry::<F>;
    let own = STACKS.get(current_cpu()).filter(|own| {
        own.top.load(Ordering::Acquire) != 0 && !own.in_use.swap(true, Ordering::Acquire)
    });
    let Some(own) = own else {
        // Through a pointer as well: the check of the stack frames follows the
        // direct calls, and counts what is on this stack apart.
        core::hint::black_box(entry)(arg);
        return;
    };
    // SAFETY: the top is the page-aligned top of a stack that is mapped for
    // good, and `in_use` says that nobody else is on it. `entry` takes a
    // pointer to an `Option<F>`, which outlives the call.
    unsafe { call_on_stack(arg, entry, own.top.load(Ordering::Acquire)) };
    own.in_use.store(false, Ordering::Release);
}

/// The first function on the stack. The check of the stack frames knows it by
/// its name (`OWN_STACKS` in `build/cargo-narf/src/dev/frame_budget.rs`), and
/// holds the longest call path from here against [`SOFTIRQ_STACK_BYTES`].
extern "C" fn softirq_entry<F: FnOnce()>(slot: *mut ()) {
    // SAFETY: `run` passes its live `Option<F>` and waits.
    let slot = unsafe { &mut *slot.cast::<Option<F>>() };
    if let Some(f) = slot.take() {
        f();
    }
}

/// Call `f(arg)` with the stack pointer at `top`, and come back to the
/// caller's stack (Linux `call_on_stack`). The frame record on the caller's
/// stack leads a walk of the frames from the one stack to the other.
///
/// # Safety
/// `top` is the 16-byte aligned top of a mapped stack that nothing else uses
/// until this returns, and `arg` is what `f` takes.
#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
unsafe extern "C" fn call_on_stack(arg: *mut (), f: extern "C" fn(*mut ()), top: u64) {
    core::arch::naked_asm!(
        "push rbp",
        "mov rbp, rsp",
        "mov rsp, rdx",
        "call rsi",
        "mov rsp, rbp",
        "pop rbp",
        "ret",
    );
}

/// As for x86_64 (Linux `call_on_irq_stack`).
///
/// # Safety
/// As for x86_64.
#[cfg(target_arch = "aarch64")]
#[unsafe(naked)]
unsafe extern "C" fn call_on_stack(arg: *mut (), f: extern "C" fn(*mut ()), top: u64) {
    core::arch::naked_asm!(
        "stp x29, x30, [sp, #-16]!",
        "mov x29, sp",
        "mov sp, x2",
        "blr x1",
        "mov sp, x29",
        "ldp x29, x30, [sp], #16",
        "ret",
    );
}

// ── Tests ───────────────────────────────────────────────────────────

use narf_kernel_test::{kernel_test_in, TestResult};

/// `f` runs on the CPU's own stack, once, a call within it stays there, and the
/// caller is back on its own afterwards, with the stack free for the next.
fn smoke_softirq_stack_runs_and_returns() -> TestResult {
    narf_lib::sync::without_interrupts(|| {
        if bounds().is_none() {
            return TestResult::Fail("this CPU has no stack of its own to receive on");
        }
        if on_it() {
            return TestResult::Fail("a test began on the stack");
        }
        for round in 0..2u64 {
            let (mut outer, mut inner, mut sum) = (false, false, 0);
            // SAFETY: interrupts are masked, and the closure only computes.
            unsafe {
                run(|| {
                    outer = on_it();
                    // SAFETY: as the call around it.
                    run(|| inner = on_it());
                    sum += round + 1;
                });
            }
            if !outer {
                return TestResult::Fail("the call was not on the CPU's own stack");
            }
            if !inner {
                return TestResult::Fail("a call within left the stack");
            }
            if sum != round + 1 {
                return TestResult::Fail("the closure did not run just once");
            }
            if on_it() || in_use() {
                return TestResult::Fail("the caller did not come back to its stack");
            }
        }
        TestResult::Pass
    })
}
kernel_test_in!("memory/softirq_stack", smoke_softirq_stack_runs_and_returns);
