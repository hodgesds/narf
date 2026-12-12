// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! User software step, hardware breakpoints and watchpoints (AArch64
//! self-hosted debug).
//!
//! A task's ptrace breakpoints, watchpoints and single stepping are its own:
//! Linux installs its breakpoints when it runs (`hw_breakpoint_control`, from
//! the perf context switch), with `MDSCR_EL1.MDE`, and sets `MDSCR_EL1.SS`
//! on the way back to EL0 for a stepping task (`enable_step_tsk`).
//! [`TaskDebug::switch_in`] and [`switch_out`] are that for the scheduler:
//! a CPU has them only while it runs the task, so no other task steps or
//! hits them. Every slot is EL0-only (`PMC`/`PAC` 0b10) and `MDSCR_EL1.KDE`
//! stays clear, so no debug exception is taken at EL1. The OS Lock, set by a
//! cold reset, is cleared before arming (`clear_os_lock`). Every system
//! register access is bracketed by `compiler_fence(SeqCst)`.

use core::arch::asm;
use core::sync::atomic::{compiler_fence, AtomicBool, AtomicU32, AtomicU64, Ordering};

use narf_lib::percpu::MAX_CPUS;

/// `ARM_MAX_BRP` / `ARM_MAX_WRP`.
pub const MAX_SLOTS: usize = 16;
const MDSCR_SS: u64 = 1 << 0;
const MDSCR_MDE: u64 = 1 << 15;
/// `DBGBCR<n>_EL1` bits a breakpoint uses: E, PMC, BAS.
const BCR_MASK: u32 = 0x1e7;
/// `DBGWCR<n>_EL1` bits a watchpoint uses: E, PAC, LSC, BAS.
const WCR_MASK: u32 = 0x1fff;

/// The breakpoint (low half) and watchpoint (high half) slots each CPU has
/// armed for the user task it runs.
static ARMED: [AtomicU32; MAX_CPUS] = [const { AtomicU32::new(0) }; MAX_CPUS];
/// Whether each CPU has `MDSCR_EL1.SS` or `MDE` set for its user task.
static MDSCR_ON: [AtomicBool; MAX_CPUS] = [const { AtomicBool::new(false) }; MAX_CPUS];

/// `ID_AA64DFR0_EL1`: the breakpoint and watchpoint slots of this CPU, at
/// most [`MAX_SLOTS`] each, and its debug architecture (`DebugVer`), as
/// `get_num_brps`, `get_num_wrps` and `debug_monitors_arch` read them.
pub fn slots() -> (usize, usize, u8) {
    let dfr0: u64;
    compiler_fence(Ordering::SeqCst);
    // SAFETY: ID_AA64DFR0_EL1 is readable at EL1 without side effects.
    unsafe {
        asm!("mrs {v}, id_aa64dfr0_el1", v = out(reg) dfr0,
            options(nomem, nostack, preserves_flags));
    }
    compiler_fence(Ordering::SeqCst);
    let brps = (((dfr0 >> 12) & 0xf) as usize + 1).min(MAX_SLOTS);
    let wrps = (((dfr0 >> 20) & 0xf) as usize + 1).min(MAX_SLOTS);
    (brps, wrps, (dfr0 & 0xf) as u8)
}

/// A task's user debug state: whether it steps (`TIF_SINGLESTEP`) and the
/// breakpoint and watchpoint registers its ptrace ones arm, in hardware slot
/// order (`DBGBVR`/`DBGBCR`, `DBGWVR`/`DBGWCR` values; a zero control is a
/// free slot). Its owner changes it from the task's own context and calls
/// [`TaskDebug::switch_in`] to make it live.
#[derive(Debug, Default)]
pub struct TaskDebug {
    step: AtomicBool,
    bvr: [AtomicU64; MAX_SLOTS],
    bcr: [AtomicU32; MAX_SLOTS],
    wvr: [AtomicU64; MAX_SLOTS],
    wcr: [AtomicU32; MAX_SLOTS],
    /// Which of them are enabled: breakpoints low, watchpoints high.
    armed: AtomicU32,
}

impl TaskDebug {
    pub const fn new() -> Self {
        Self {
            step: AtomicBool::new(false),
            bvr: [const { AtomicU64::new(0) }; MAX_SLOTS],
            bcr: [const { AtomicU32::new(0) }; MAX_SLOTS],
            wvr: [const { AtomicU64::new(0) }; MAX_SLOTS],
            wcr: [const { AtomicU32::new(0) }; MAX_SLOTS],
            armed: AtomicU32::new(0),
        }
    }

    /// `TIF_SINGLESTEP`: `MDSCR_EL1.SS` while the task runs.
    pub fn set_step(&self, on: bool) {
        self.step.store(on, Ordering::Relaxed);
    }

    pub fn step(&self) -> bool {
        self.step.load(Ordering::Relaxed)
    }

    /// Make `bps` and `wps` (value, control) the task's breakpoint and
    /// watchpoint registers, from slot 0 up; the rest are free.
    pub fn set_slots(&self, bps: &[(u64, u32)], wps: &[(u64, u32)]) {
        let mut armed = 0u32;
        for (n, (v, c)) in self.bvr.iter().zip(&self.bcr).enumerate() {
            let (value, ctrl) = bps.get(n).copied().unwrap_or((0, 0));
            v.store(value, Ordering::Relaxed);
            c.store(ctrl & BCR_MASK, Ordering::Relaxed);
            if ctrl & 1 != 0 {
                armed |= 1 << n;
            }
        }
        for (n, (v, c)) in self.wvr.iter().zip(&self.wcr).enumerate() {
            let (value, ctrl) = wps.get(n).copied().unwrap_or((0, 0));
            v.store(value, Ordering::Relaxed);
            c.store(ctrl & WCR_MASK, Ordering::Relaxed);
            if ctrl & 1 != 0 {
                armed |= 1 << (16 + n);
            }
        }
        self.armed.store(armed, Ordering::Relaxed);
    }

    /// Make the task's step and slots the ones of CPU `cpu`, which is about
    /// to run it, or runs it. One check of four words when neither has any.
    ///
    /// # Safety
    /// EL1, on CPU `cpu`, which the caller does not leave meanwhile.
    pub unsafe fn switch_in(&self, cpu: usize) {
        let armed = self.armed.load(Ordering::Relaxed);
        let step = self.step();
        if armed == 0
            && !step
            && ARMED[cpu].load(Ordering::Relaxed) == 0
            && !MDSCR_ON[cpu].load(Ordering::Relaxed)
        {
            return;
        }
        // SAFETY: the caller's contract; masked, so no interrupt handler
        // sees the per-CPU words and the registers apart.
        narf_lib::sync::without_interrupts(|| unsafe { self.load(cpu, armed, step) });
    }

    /// # Safety
    /// As [`TaskDebug::switch_in`], with interrupts masked.
    unsafe fn load(&self, cpu: usize, armed: u32, step: bool) {
        // Only the slots this CPU has: one a smaller CPU lacks is UNDEFINED
        // to write, and the task's breakpoint there does not fire on it.
        let (brps, wrps, _) = slots();
        let stale = ARMED[cpu].load(Ordering::Relaxed);
        let mut live = 0u32;
        // SAFETY: EL1 (the caller's contract); every slot written is below
        // this CPU's count.
        unsafe {
            if armed != 0 || step {
                clear_os_lock();
            }
            for n in 0..MAX_SLOTS {
                let (b, w) = (1u32 << n, 1u32 << (16 + n));
                if n < brps && (armed | stale) & b != 0 {
                    let on = armed & b != 0;
                    let ctrl = if on {
                        self.bcr[n].load(Ordering::Relaxed)
                    } else {
                        0
                    };
                    write_slot(false, n, self.bvr[n].load(Ordering::Relaxed), ctrl);
                    live |= if on { b } else { 0 };
                }
                if n < wrps && (armed | stale) & w != 0 {
                    let on = armed & w != 0;
                    let ctrl = if on {
                        self.wcr[n].load(Ordering::Relaxed)
                    } else {
                        0
                    };
                    write_slot(true, n, self.wvr[n].load(Ordering::Relaxed), ctrl);
                    live |= if on { w } else { 0 };
                }
            }
            ARMED[cpu].store(live, Ordering::Relaxed);
            set_mdscr(live != 0, step);
        }
        MDSCR_ON[cpu].store(live != 0 || step, Ordering::Relaxed);
    }
}

/// Take the step and slots of the user task CPU `cpu` stops running off it.
/// One check of two words when it has none.
///
/// # Safety
/// EL1, on CPU `cpu`, which the caller does not leave meanwhile.
pub unsafe fn switch_out(cpu: usize) {
    let armed = ARMED[cpu].load(Ordering::Relaxed);
    if armed == 0 && !MDSCR_ON[cpu].load(Ordering::Relaxed) {
        return;
    }
    // SAFETY: the caller's contract, with interrupts masked.
    narf_lib::sync::without_interrupts(|| unsafe {
        set_mdscr(false, false);
        for n in 0..MAX_SLOTS {
            if armed & (1 << n) != 0 {
                write_slot(false, n, 0, 0);
            }
            if armed & (1 << (16 + n)) != 0 {
                write_slot(true, n, 0, 0);
            }
        }
        ARMED[cpu].store(0, Ordering::Relaxed);
        MDSCR_ON[cpu].store(false, Ordering::Relaxed);
    });
}

/// `MDSCR_EL1.MDE` (breakpoints and watchpoints) and `SS` (software step),
/// the other bits kept.
///
/// # Safety
/// EL1.
unsafe fn set_mdscr(mde: bool, ss: bool) {
    let mut mdscr: u64;
    compiler_fence(Ordering::SeqCst);
    // SAFETY: MDSCR_EL1 is accessible at EL1 (the caller's contract); KDE
    // stays as it is (clear), so nothing traps at EL1.
    unsafe {
        asm!("mrs {v}, mdscr_el1", v = out(reg) mdscr, options(nomem, nostack, preserves_flags));
        mdscr &= !(MDSCR_MDE | MDSCR_SS);
        if mde {
            mdscr |= MDSCR_MDE;
        }
        if ss {
            mdscr |= MDSCR_SS;
        }
        asm!("msr mdscr_el1, {v}", "isb", v = in(reg) mdscr, options(nomem, nostack, preserves_flags));
    }
    compiler_fence(Ordering::SeqCst);
}

/// `clear_os_lock`: a cold reset locks the OS Lock, which holds off every
/// debug exception but BRK.
///
/// # Safety
/// EL1.
unsafe fn clear_os_lock() {
    compiler_fence(Ordering::SeqCst);
    // SAFETY: OSDLR_EL1 and OSLAR_EL1 are writable at EL1.
    unsafe {
        asm!(
            "msr osdlr_el1, xzr",
            "msr oslar_el1, xzr",
            "isb",
            options(nomem, nostack, preserves_flags)
        );
    }
    compiler_fence(Ordering::SeqCst);
}

macro_rules! slot_regs {
    ($watch:expr, $n:expr, $value:expr, $ctrl:expr; $($i:literal),*) => {
        match ($watch, $n) {
            $(
                (false, $i) => asm!(
                    concat!("msr dbgbvr", $i, "_el1, {v}"),
                    concat!("msr dbgbcr", $i, "_el1, {c:x}"),
                    v = in(reg) $value, c = in(reg) $ctrl as u64,
                    options(nomem, nostack, preserves_flags)),
                (true, $i) => asm!(
                    concat!("msr dbgwvr", $i, "_el1, {v}"),
                    concat!("msr dbgwcr", $i, "_el1, {c:x}"),
                    v = in(reg) $value, c = in(reg) $ctrl as u64,
                    options(nomem, nostack, preserves_flags)),
            )*
            _ => {}
        }
    };
}

/// Write breakpoint (`watch` false) or watchpoint slot `n`: value, then
/// control. The caller runs an `isb` (in [`set_mdscr`]) before EL0 runs.
///
/// # Safety
/// EL1, and slot `n` exists on this CPU (below [`slots`]).
unsafe fn write_slot(watch: bool, n: usize, value: u64, ctrl: u32) {
    compiler_fence(Ordering::SeqCst);
    // SAFETY: the caller's contract.
    unsafe {
        slot_regs!(watch, n, value, ctrl; 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15);
    }
    compiler_fence(Ordering::SeqCst);
}

/// `MDSCR_EL1` and breakpoint slot 0, for tests.
#[doc(hidden)]
pub fn __test_read() -> (u64, u64, u64) {
    let (mdscr, bvr, bcr): (u64, u64, u64);
    compiler_fence(Ordering::SeqCst);
    // SAFETY: readable at EL1, where kernel tests run; slot 0 always exists.
    unsafe {
        asm!("mrs {m}, mdscr_el1", "mrs {v}, dbgbvr0_el1", "mrs {c}, dbgbcr0_el1",
            m = out(reg) mdscr, v = out(reg) bvr, c = out(reg) bcr,
            options(nomem, nostack, preserves_flags));
    }
    compiler_fence(Ordering::SeqCst);
    (mdscr, bvr, bcr)
}
