// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2012 ARM Ltd.
// Linux sources for portions of this file:
// - arch/arm64/include/asm/stacktrace/common.h (GPL-2.0-only)
// - arch/arm64/kernel/stacktrace.c (GPL-2.0-only)
// - arch/x86/kernel/unwind_frame.c (GPL-2.0-only)
//   Derived work from Linux v7.3
// Modified for NARF, 2026-12-24. The rule for moving between stacks
// (unwind_find_stack, unwind_consume_stack) and the step from an exception's
// frame to what it interrupted (decode_frame_pointer) are adapted from those
// files. One walk for both architectures is NARF's own.

//! The call chain of kernel code that an interrupt or an NMI landed on.
//!
//! The kernel is built with frame pointers, so each function's frame begins
//! with a record: the caller's frame pointer and the return address. An
//! exception entry points the handler's record at the trap frame, with bit 0
//! set to tell it from a record, so the walk goes on at the interrupted
//! instruction.
//!
//! The walk takes no lock, does not allocate and cannot fault. It reads only
//! this CPU's own stacks and its current task's, it moves only upwards in a
//! stack, and it does not come back to a stack it has left. So it ends whatever
//! the frame pointer holds, which in a function's first instructions, or in
//! assembly, may be anything.

use narf_memory::kstack::CPU_STACKS;

#[cfg(target_arch = "aarch64")]
use narf_arch::aarch64::trap_frame::TrapFrame;
#[cfg(target_arch = "x86_64")]
use narf_arch::x86_64::trap_frame::TrapFrame;

/// Bit 0 of a frame pointer: it points at a trap frame, not a frame record.
const TRAP_FRAME: u64 = 1;
/// A frame record: the caller's frame pointer, then the return address.
const RECORD_BYTES: u64 = 16;

/// Whether `address` can be a return address in the kernel (Linux
/// `__kernel_text_address`): in the image, a module or a compiled BPF program.
fn is_kernel_text(address: u64) -> bool {
    use narf_memory::{bpf_text, module_text};
    let (start, end) = crate::stackful::kernel_text_range();
    (start..end).contains(&address)
        || address.wrapping_sub(module_text::module_va_base()) < module_text::MODULE_VA_USABLE
        || address.wrapping_sub(bpf_text::bpf_text_base()) < bpf_text::BPF_TEXT_USABLE
}

/// Copy the kernel's code from `address` on into `buffer`, up to the end of the
/// image's text, and return how much of it there is: 0 for an address that is
/// not in there, whatever it is. Modules and compiled BPF programs count as not
/// there, since they can be unmapped meanwhile. NMI-safe.
pub fn read_kernel_text(address: u64, buffer: &mut [u8]) -> usize {
    let (start, end) = crate::stackful::kernel_text_range();
    if !(start..end).contains(&address) {
        return 0;
    }
    let len = buffer.len().min((end - address) as usize);
    // SAFETY: the image's text is mapped readable for as long as the kernel
    // runs, and these bytes lie in it. Code patching may change them meanwhile;
    // they are only copied.
    unsafe {
        core::ptr::copy_nonoverlapping(address as *const u8, buffer.as_mut_ptr(), len);
    }
    len
}

/// The parts of the stacks that the walk may still read.
struct Stacks {
    /// `[low, high)`, `high` 0 for none.
    bounds: [(u64, u64); CPU_STACKS + 1],
    current: usize,
}

impl Stacks {
    /// The stacks the running CPU can be on.
    fn of_this_cpu() -> Self {
        let mut bounds = [(0, 0); CPU_STACKS + 1];
        bounds[..CPU_STACKS].copy_from_slice(&narf_memory::kstack::cpu_stacks());
        if let Some((base, top)) = crate::stackful::current_stack_range() {
            bounds[CPU_STACKS] = (base as u64, top as u64);
        }
        Self {
            bounds,
            current: usize::MAX,
        }
    }

    /// Take the `len` bytes at `at`: `false` unless they lie in one stack,
    /// above everything taken from it before. Nothing more is read from the
    /// stack that the walk was in if that is another one.
    fn take(&mut self, at: u64, len: u64) -> bool {
        let Some(end) = at.checked_add(len) else {
            return false;
        };
        let Some(found) = self
            .bounds
            .iter()
            .position(|&(low, high)| at >= low && end <= high)
        else {
            return false;
        };
        if found != self.current {
            if let Some(left) = self.bounds.get_mut(self.current) {
                *left = (0, 0);
            }
            self.current = found;
        }
        self.bounds[found].0 = end;
        true
    }
}

/// The word at `at`.
///
/// # Safety
/// `at` is 8-byte aligned and lies in a stack that [`Stacks::take`] gave out.
unsafe fn word(at: u64) -> u64 {
    // SAFETY: the caller's contract. The interrupted code owns the stack and
    // does not run meanwhile.
    unsafe { core::ptr::read_volatile(at as *const u64) }
}

/// The frame pointer and instruction pointer of the trap frame at `at`, or
/// `None` when it came from user mode.
///
/// # Safety
/// `at` is 8-byte aligned and [`Stacks::take`] gave out a whole trap frame
/// there.
unsafe fn trapped_kernel(at: u64) -> Option<(u64, u64)> {
    use core::mem::offset_of;
    #[cfg(target_arch = "x86_64")]
    let (mode, fp, ip) = (
        offset_of!(TrapFrame, cs),
        offset_of!(TrapFrame, rbp),
        offset_of!(TrapFrame, rip),
    );
    #[cfg(target_arch = "aarch64")]
    let (mode, fp, ip) = (
        offset_of!(TrapFrame, spsr),
        offset_of!(TrapFrame, x29),
        offset_of!(TrapFrame, elr),
    );
    // SAFETY: the caller's contract; the fields are 8-byte aligned.
    let (mode, fp, ip) = unsafe {
        (
            word(at + mode as u64),
            word(at + fp as u64),
            word(at + ip as u64),
        )
    };
    #[cfg(target_arch = "x86_64")]
    let user = mode & 3 == 3;
    #[cfg(target_arch = "aarch64")]
    let user = mode & 0xF == 0;
    (!user).then_some((fp, ip))
}

/// Pass `visit` the call chain of the kernel code interrupted at `ip` with the
/// frame pointer `fp`, innermost first and `ip` itself before all (Linux
/// `perf_callchain_kernel`), until it returns `false`.
///
/// For an interrupt or NMI handler, about what it interrupted on this CPU.
pub fn walk_kernel(ip: u64, fp: u64, mut visit: impl FnMut(u64) -> bool) {
    if !visit(ip) {
        return;
    }
    let mut stacks = Stacks::of_this_cpu();
    let mut fp = fp;
    loop {
        let at = fp & !TRAP_FRAME;
        let trapped = fp & TRAP_FRAME != 0;
        let len = if trapped {
            core::mem::size_of::<TrapFrame>() as u64
        } else {
            RECORD_BYTES
        };
        if at & 7 != 0 || !stacks.take(at, len) {
            return;
        }
        let (next, address) = if trapped {
            // SAFETY: aligned, and `take` gave out the whole frame.
            match unsafe { trapped_kernel(at) } {
                Some(interrupted) => interrupted,
                None => return,
            }
        } else {
            // SAFETY: aligned, and `take` gave out both words.
            unsafe { (word(at), word(at + 8)) }
        };
        if !is_kernel_text(address) || !visit(address) {
            return;
        }
        fp = next;
    }
}

/// Pass `visit` the return addresses of the caller and of who called it, innermost first
/// (Linux `dump_stack`), until it returns `false`.
#[inline(never)]
pub fn walk_callers(mut visit: impl FnMut(u64) -> bool) {
    // The walk begins with an address of its own, which says nothing here.
    walk_kernel(0, frame_pointer(), |address| address == 0 || visit(address));
    // Keep the call above from being a tail call, which leaves no frame.
    core::hint::black_box(&mut visit);
}

/// The frame pointer of the calling function.
#[inline(always)]
fn frame_pointer() -> u64 {
    let fp: u64;
    // SAFETY: a register read.
    unsafe {
        #[cfg(target_arch = "x86_64")]
        core::arch::asm!("mov {}, rbp", out(reg) fp, options(nomem, nostack, preserves_flags));
        #[cfg(target_arch = "aarch64")]
        core::arch::asm!("mov {}, x29", out(reg) fp, options(nomem, nostack, preserves_flags));
    }
    fp
}

// ── Tests ───────────────────────────────────────────────────────────

use narf_kernel_test::{kernel_test_in, TestResult};

/// The chain that a walk gives, the first eight entries of it.
fn chain(ip: u64, fp: u64) -> ([u64; 8], usize) {
    let mut out = [0; 8];
    let mut len = 0;
    walk_kernel(ip, fp, |address| {
        out[len] = address;
        len += 1;
        len < out.len()
    });
    (out, len)
}

#[inline(never)]
fn chain_from_here() -> ([u64; 8], usize) {
    let found = chain(1, frame_pointer());
    // Keep the call above from being a tail call, which leaves no frame.
    core::hint::black_box(&found);
    found
}

/// The kernel has frame pointers, and a walk finds this function's callers.
fn smoke_unwind_finds_the_callers() -> TestResult {
    let (found, len) = chain_from_here();
    if len < 3 || found[0] != 1 {
        return TestResult::Fail("no callers: is the kernel built with frame pointers?");
    }
    let here = smoke_unwind_finds_the_callers as usize as u64;
    if found[1].wrapping_sub(here) > 4096 {
        return TestResult::Fail("the first caller is not the function that called");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler/unwind", smoke_unwind_finds_the_callers);

/// Records and trap frames are followed upwards in this stack alone, and only
/// to kernel text.
fn smoke_unwind_follows_records_and_trap_frames() -> TestResult {
    #[repr(C)]
    struct Fixture {
        inner: [u64; 2],
        trap: [u64; core::mem::size_of::<TrapFrame>() / 8],
        outer: [u64; 2],
    }
    let text = smoke_unwind_follows_records_and_trap_frames as usize as u64;
    let mut fixture = Fixture {
        inner: [0; 2],
        trap: [0; core::mem::size_of::<TrapFrame>() / 8],
        outer: [0, text + 3],
    };
    let at = |words: &[u64]| words.as_ptr() as u64;
    let outer = at(&fixture.outer);
    let trap = at(&fixture.trap);
    let inner = at(&fixture.inner);
    #[cfg(target_arch = "x86_64")]
    let (mode, fp, ip, kernel, user) = (
        core::mem::offset_of!(TrapFrame, cs) / 8,
        core::mem::offset_of!(TrapFrame, rbp) / 8,
        core::mem::offset_of!(TrapFrame, rip) / 8,
        0x08,
        0x33,
    );
    #[cfg(target_arch = "aarch64")]
    let (mode, fp, ip, kernel, user) = (
        core::mem::offset_of!(TrapFrame, spsr) / 8,
        core::mem::offset_of!(TrapFrame, x29) / 8,
        core::mem::offset_of!(TrapFrame, elr) / 8,
        0x5,
        0x0,
    );
    fixture.inner = [trap | TRAP_FRAME, text + 1];
    fixture.trap[mode] = kernel;
    fixture.trap[fp] = outer;
    fixture.trap[ip] = text + 2;
    // The walk reads the fixture by address.
    core::hint::black_box(&mut fixture);
    let (found, len) = chain(9, inner);
    if len != 4 || found[..4] != [9, text + 1, text + 2, text + 3] {
        return TestResult::Fail("a trap frame did not link to what it interrupted");
    }
    fixture.trap[mode] = user;
    core::hint::black_box(&mut fixture);
    if chain(9, inner).1 != 2 {
        return TestResult::Fail("the walk went on into user mode");
    }
    // Back to itself, down the stack, off the stacks, not to text.
    for (next, address, want) in [
        (inner, text + 1, 2),
        (inner - 64, text + 1, 2),
        (0x1000, text + 1, 2),
        (u64::MAX - 7, text + 1, 2),
        (outer, 0x1234, 1),
    ] {
        fixture.inner = [next, address];
        core::hint::black_box(&mut fixture);
        if chain(9, inner).1 != want {
            return TestResult::Fail("the walk followed a bad record");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/unwind",
    smoke_unwind_follows_records_and_trap_frames
);
