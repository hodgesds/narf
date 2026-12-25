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
//! hits them. The perf core's breakpoints have the slots that the task leaves
//! free ([`set_perf_breakpoints`]). Every slot is EL0-only (`PMC`/`PAC` 0b10)
//! and `MDSCR_EL1.KDE` stays clear, so no debug exception is taken at EL1. The
//! OS Lock, set by a cold reset, is cleared before arming (`clear_os_lock`).
//! Every system register access is bracketed by `compiler_fence(SeqCst)`.
//!
//! A breakpoint and a watchpoint stop an instruction before it is done. The
//! kernel gets a task past one of the perf core's ([`TaskDebug::step_over`]) by
//! taking off all of that kind while the task makes a single step
//! (`do_breakpoint`, `do_watchpoint`, `try_step_suspended_breakpoints` in Linux
//! `arch/arm64/kernel/hw_breakpoint.c`).

use core::arch::asm;
use core::sync::atomic::{
    compiler_fence, AtomicBool, AtomicPtr, AtomicU32, AtomicU64, AtomicU8, Ordering,
};

use narf_lib::percpu::MAX_CPUS;

/// `ARM_MAX_BRP` / `ARM_MAX_WRP`.
pub const MAX_SLOTS: usize = 16;
const MDSCR_SS: u64 = 1 << 0;
const MDSCR_MDE: u64 = 1 << 15;
/// `DBGBCR<n>_EL1` bits a breakpoint uses: E, PMC, BAS.
const BCR_MASK: u32 = 0x1e7;
/// `DBGWCR<n>_EL1` bits a watchpoint uses: E, PAC, LSC, BAS.
const WCR_MASK: u32 = 0x1fff;

/// The slots of both kinds. In what follows a CPU's breakpoint slots are the
/// first [`MAX_SLOTS`] of them and its watchpoint slots the others.
const ALL_SLOTS: usize = 2 * MAX_SLOTS;

/// The slots each CPU has armed, for the user task that it runs or for perf. A
/// CPU that has not loaded its slots yet may have any on (`hw_breakpoint_reset`).
static ARMED: [AtomicU32; MAX_CPUS] = [const { AtomicU32::new(u32::MAX) }; MAX_CPUS];

/// A breakpoint or watchpoint of the perf core (`arch_hw_breakpoint`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PerfBreakpoint {
    /// `DBGBVR<n>_EL1` or `DBGWVR<n>_EL1`.
    pub addr: u64,
    /// `ctrl.type`: 0 for a breakpoint, else the accesses that a watchpoint is
    /// for, 1 for loads and 2 for stores.
    pub control: u8,
    /// `ctrl.len`, moved to the first byte: the byte address select.
    pub mask: u64,
}

impl PerfBreakpoint {
    fn is_watchpoint(self) -> bool {
        self.control & 3 != 0
    }

    /// `encode_ctrl_reg`, enabled and for EL0.
    fn encode(self) -> u32 {
        ((self.mask as u32 & 0xff) << 5) | (u32::from(self.control & 3) << 3) | (2 << 1) | 1
    }

    /// The first byte that is watched: `attr.bp_addr`.
    pub fn first_byte(self) -> u64 {
        if self.mask == 0 {
            return self.addr;
        }
        self.addr + u64::from(self.mask.trailing_zeros())
    }
}

/// What a CPU has of the user task that it runs.
#[derive(Debug)]
struct Running {
    /// Which of [`Wanted::task_ctrl`] are enabled.
    armed: AtomicU32,
    /// `MDSCR_EL1.SS`.
    step: AtomicBool,
    /// [`TaskDebug::over`].
    over: AtomicU8,
}

/// Only the CPU itself changes its entry, with interrupts masked.
static RUNNING: [Running; MAX_CPUS] = [const {
    Running {
        armed: AtomicU32::new(0),
        step: AtomicBool::new(false),
        over: AtomicU8::new(0),
    }
}; MAX_CPUS];

/// What the slots of a CPU are to have, and which of them have what. All-zero
/// bytes are an empty one.
#[derive(Debug)]
struct Wanted {
    /// The registers of the user task that the CPU runs, by slot.
    task_value: [AtomicU64; ALL_SLOTS],
    task_ctrl: [AtomicU32; ALL_SLOTS],
    /// The perf core's: its breakpoints from the first on, its watchpoints from
    /// [`MAX_SLOTS`] on, and `perf_len` of each. `perf_number` is the place of
    /// each in the list that perf gave, and 1 more.
    perf_value: [AtomicU64; ALL_SLOTS],
    perf_ctrl: [AtomicU32; ALL_SLOTS],
    perf_number: [AtomicU8; ALL_SLOTS],
    perf_len: [AtomicU8; 2],
    /// Which of perf's each slot has: its place in the three above, and 1 more.
    /// 0 is for one of the task's.
    held: [AtomicU8; ALL_SLOTS],
}

impl Wanted {
    /// Whether perf has nothing for the slots.
    fn no_perf(&self) -> bool {
        (self.perf_len.iter()).all(|len| len.load(Ordering::Relaxed) == 0)
    }

    /// The value and the control of the breakpoint that slot `n` has, and its
    /// number in the perf core's list and 1 more, or 0 for one of the task's.
    fn in_slot(&self, n: usize) -> (u64, u32, u8) {
        let held = usize::from(self.held[n].load(Ordering::Relaxed));
        let (value, ctrl, number) = match held.checked_sub(1) {
            Some(at) => (
                &self.perf_value[at],
                &self.perf_ctrl[at],
                self.perf_number[at].load(Ordering::Relaxed),
            ),
            None => (&self.task_value[n], &self.task_ctrl[n], 0),
        };
        let (value, ctrl) = (value.load(Ordering::Relaxed), ctrl.load(Ordering::Relaxed));
        (value, ctrl, number)
    }
}

/// What [`prepare`] has made for each CPU. Only the CPU itself changes what its
/// entry points to, with interrupts masked.
static WANTED: [AtomicPtr<Wanted>; MAX_CPUS] =
    [const { AtomicPtr::new(core::ptr::null_mut()) }; MAX_CPUS];

/// Allocate what every CPU that can run needs to have breakpoints in its slots,
/// which then stays. Call it before the first [`TaskDebug::set_slots`] or
/// [`set_perf_breakpoints`], where memory can be allocated. `false` when there
/// is none.
pub fn prepare() -> bool {
    let layout = core::alloc::Layout::new::<Wanted>();
    WANTED
        .iter()
        .take(narf_lib::smp::cpu_id_bound())
        .all(|slot| {
            if !slot.load(Ordering::Acquire).is_null() {
                return true;
            }
            // SAFETY: `Wanted` does not have the size 0.
            let memory = unsafe { alloc::alloc::alloc_zeroed(layout) }.cast::<Wanted>();
            if memory.is_null() {
                return false;
            }
            let published = slot.compare_exchange(
                core::ptr::null_mut(),
                memory,
                Ordering::AcqRel,
                Ordering::Acquire,
            );
            if published.is_err() {
                // SAFETY: allocated above with `layout`, never published.
                unsafe { alloc::alloc::dealloc(memory.cast(), layout) };
            }
            true
        })
}

/// The entry of `cpu` in [`WANTED`], if it has one yet.
fn wanted(cpu: usize) -> Option<&'static Wanted> {
    let wanted = WANTED[cpu].load(Ordering::Acquire);
    // SAFETY: an entry that is not null is a zeroed allocation, which is a valid
    // `Wanted`, published by `prepare` and never freed.
    unsafe { wanted.as_ref() }
}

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
    /// `bps_disabled` ([`OVER_BREAKPOINT`]) and `wps_disabled`
    /// ([`OVER_WATCHPOINT`]): the kinds that are off, also those of perf, until
    /// the task has made one step.
    over: AtomicU8,
}

const OVER_BREAKPOINT: u8 = 1;
const OVER_WATCHPOINT: u8 = 2;

impl TaskDebug {
    pub const fn new() -> Self {
        Self {
            step: AtomicBool::new(false),
            bvr: [const { AtomicU64::new(0) }; MAX_SLOTS],
            bcr: [const { AtomicU32::new(0) }; MAX_SLOTS],
            wvr: [const { AtomicU64::new(0) }; MAX_SLOTS],
            wcr: [const { AtomicU32::new(0) }; MAX_SLOTS],
            armed: AtomicU32::new(0),
            over: AtomicU8::new(0),
        }
    }

    /// `TIF_SINGLESTEP`: `MDSCR_EL1.SS` while the task runs.
    pub fn set_step(&self, on: bool) {
        self.step.store(on, Ordering::Relaxed);
    }

    pub fn step(&self) -> bool {
        self.step.load(Ordering::Relaxed)
    }

    /// The task is to get past a breakpoint, or with `watch` a watchpoint, that
    /// it hit: it makes a step with none of that kind. The caller sets
    /// `SPSR_EL1.SS` in the frame that the task returns through.
    pub fn step_over(&self, watch: bool) {
        let kind = if watch {
            OVER_WATCHPOINT
        } else {
            OVER_BREAKPOINT
        };
        self.over.fetch_or(kind, Ordering::Relaxed);
    }

    /// `try_step_suspended_breakpoints`: the task made a step. Whether that was
    /// for [`Self::step_over`] alone, and not one that its tracer asked for.
    pub fn stepped_over(&self) -> bool {
        self.over.swap(0, Ordering::Relaxed) != 0 && !self.step()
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
                armed |= 1 << (MAX_SLOTS + n);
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
        let over = self.over.load(Ordering::Relaxed);
        let step = self.step() || over != 0;
        let running = &RUNNING[cpu];
        if armed == 0
            && !step
            && running.armed.load(Ordering::Relaxed) == 0
            && !running.step.load(Ordering::Relaxed)
        {
            return;
        }
        // Masked, so no interrupt handler sees the per-CPU words and the
        // registers apart.
        narf_lib::sync::without_interrupts(|| {
            if let Some(wanted) = wanted(cpu) {
                let own = self.bvr.iter().chain(&self.wvr);
                for (to, from) in wanted.task_value.iter().zip(own) {
                    to.store(from.load(Ordering::Relaxed), Ordering::Relaxed);
                }
                let own = self.bcr.iter().chain(&self.wcr);
                for (to, from) in wanted.task_ctrl.iter().zip(own) {
                    to.store(from.load(Ordering::Relaxed), Ordering::Relaxed);
                }
            }
            running.armed.store(armed, Ordering::Relaxed);
            running.step.store(step, Ordering::Relaxed);
            running.over.store(over, Ordering::Relaxed);
            // SAFETY: the caller's contract, with interrupts masked.
            unsafe { reload(cpu) };
        });
    }
}

/// Take the step and slots of the user task CPU `cpu` stops running off it.
/// One check of two words when it has none.
///
/// # Safety
/// EL1, on CPU `cpu`, which the caller does not leave meanwhile.
pub unsafe fn switch_out(cpu: usize) {
    let running = &RUNNING[cpu];
    if running.armed.load(Ordering::Relaxed) == 0 && !running.step.load(Ordering::Relaxed) {
        return;
    }
    narf_lib::sync::without_interrupts(|| {
        running.armed.store(0, Ordering::Relaxed);
        running.step.store(false, Ordering::Relaxed);
        running.over.store(0, Ordering::Relaxed);
        // SAFETY: the caller's contract, with interrupts masked.
        unsafe { reload(cpu) };
    });
}

/// Make `perf` the perf core's breakpoints and watchpoints on CPU `cpu`, all on
/// user addresses, once [`prepare`] has been called. One that finds no slot is
/// left out.
///
/// # Safety
/// EL1, on CPU `cpu`, with interrupts masked.
pub unsafe fn set_perf_breakpoints(cpu: usize, perf: &[PerfBreakpoint]) {
    let Some(wanted) = wanted(cpu) else {
        return;
    };
    if perf.is_empty() && wanted.no_perf() {
        return;
    }
    let mut len = [0usize; 2];
    for (number, bp) in (1u8..).zip(perf) {
        let kind = usize::from(bp.is_watchpoint());
        if len[kind] == MAX_SLOTS {
            continue;
        }
        let at = kind * MAX_SLOTS + len[kind];
        wanted.perf_value[at].store(bp.addr, Ordering::Relaxed);
        wanted.perf_ctrl[at].store(bp.encode(), Ordering::Relaxed);
        wanted.perf_number[at].store(number, Ordering::Relaxed);
        len[kind] += 1;
    }
    for (to, len) in wanted.perf_len.iter().zip(len) {
        to.store(len as u8, Ordering::Relaxed);
    }
    // SAFETY: the caller's contract.
    unsafe { reload(cpu) };
}

/// Load the slots of CPU `cpu` again (`hw_breakpoint_reset`), which a reset may
/// have left with anything.
///
/// # Safety
/// EL1, on CPU `cpu`, with interrupts masked.
pub unsafe fn restore(cpu: usize) {
    // Each slot may be on.
    ARMED[cpu].store(u32::MAX, Ordering::Relaxed);
    // SAFETY: the caller's contract.
    unsafe { reload(cpu) };
}

/// Where the `perf` breakpoints of one kind go, by slot, on a CPU with `count`
/// slots of it, of which the task has `task`: each slot's place among them.
fn place(task: u32, perf: usize, count: usize) -> [Option<usize>; MAX_SLOTS] {
    let mut placed = [None; MAX_SLOTS];
    let mut rest = 0..perf;
    for (n, slot) in placed.iter_mut().enumerate().take(count) {
        if task & (1 << n) == 0 {
            *slot = rest.next();
        }
    }
    placed
}

/// Load the slots of CPU `cpu` with what [`WANTED`] has for it
/// (`arch_install_hw_breakpoint`): the task's where it has them, and perf's in
/// those that are left.
///
/// # Safety
/// EL1, on CPU `cpu`, with interrupts masked.
unsafe fn reload(cpu: usize) {
    let running = &RUNNING[cpu];
    // Without an entry no slot is to have anything.
    let wanted = wanted(cpu);
    // Only the slots this CPU has: one a smaller CPU lacks is UNDEFINED
    // to write, and the task's breakpoint there does not fire on it.
    let (brps, wrps, _) = slots();
    let task_armed = wanted.map_or(0, |_| running.armed.load(Ordering::Relaxed));
    let over = running.over.load(Ordering::Relaxed);
    let step = running.step.load(Ordering::Relaxed);
    if step || task_armed != 0 || wanted.is_some_and(|wanted| !wanted.no_perf()) {
        // SAFETY: EL1 (the caller's contract).
        unsafe { clear_os_lock() };
    }
    let stale = ARMED[cpu].load(Ordering::Relaxed);
    let mut live = 0u32;
    for (kind, (count, off)) in [(brps, OVER_BREAKPOINT), (wrps, OVER_WATCHPOINT)]
        .into_iter()
        .enumerate()
    {
        let base = kind * MAX_SLOTS;
        let task = task_armed >> base;
        let perf = wanted.map_or(0, |wanted| wanted.perf_len[kind].load(Ordering::Relaxed));
        let perf = usize::from(perf);
        let placed = place(task, perf, count);
        for (slot, place) in placed.into_iter().enumerate().take(count) {
            let n = base + slot;
            let held = place.map_or(0, |place| base + place + 1);
            // toggle_bp_registers
            let on = (held != 0 || task & (1 << slot) != 0) && over & off == 0;
            let own = wanted.map(|wanted| {
                wanted.held[n].store(held as u8, Ordering::Relaxed);
                wanted.in_slot(n)
            });
            let (value, ctrl) = match own.filter(|_| on) {
                Some((value, ctrl, _)) => {
                    live |= 1 << n;
                    (value, ctrl)
                }
                None if stale & (1 << n) != 0 => (0, 0),
                None => continue,
            };
            // SAFETY: EL1 (the caller's contract), and the CPU has the slot.
            unsafe { write_slot(kind == 1, slot, value, ctrl) };
        }
    }
    ARMED[cpu].store(live, Ordering::Relaxed);
    // SAFETY: EL1 (the caller's contract).
    unsafe { set_mdscr(live != 0, step) };
}

/// Whose breakpoints or watchpoints a debug exception is about.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Hits {
    /// The numbers of the perf core's, as [`set_perf_breakpoints`] had them.
    pub perf: u32,
    /// The task has one of its own there.
    pub task: bool,
}

impl Hits {
    /// The breakpoint with this number ([`Wanted::in_slot`]).
    fn add(&mut self, number: u8) {
        match number {
            0 => self.task = true,
            number => self.perf |= 1u32.checked_shl(u32::from(number) - 1).unwrap_or(0),
        }
    }
}

/// `do_breakpoint`: which of this CPU's breakpoints are for the instruction at
/// `pc`, in the exception that one raised.
pub fn breakpoints_at(pc: u64) -> Hits {
    let cpu = narf_lib::percpu::current_cpu();
    let armed = ARMED[cpu].load(Ordering::Relaxed);
    let mut hits = Hits::default();
    let Some(wanted) = wanted(cpu) else {
        return hits;
    };
    for n in (0..MAX_SLOTS).filter(|n| armed & (1 << n) != 0) {
        let (value, ctrl, number) = wanted.in_slot(n);
        if value == pc & !3 && (ctrl >> 5) & (1 << (pc & 3)) != 0 {
            hits.add(number);
        }
    }
    hits
}

/// `get_distance_from_watchpoint`: how far the user address `addr` is from the
/// bytes that the watchpoint `value`, `ctrl` watches.
fn distance(addr: u64, value: u64, ctrl: u32) -> u64 {
    // untagged_addr
    let addr = addr & 0x00ff_ffff_ffff_ffff;
    let bytes = (ctrl >> 5) as u8;
    if bytes == 0 {
        return u64::MAX;
    }
    let first = value + u64::from(bytes.trailing_zeros());
    let last = value + u64::from(7 - bytes.leading_zeros());
    if addr < first {
        first - addr
    } else {
        addr.saturating_sub(last)
    }
}

/// `do_watchpoint`: which of this CPU's watchpoints are for a load, or with
/// `store` a store, at `addr`, in the exception that one raised. The address can
/// be only near what is watched: with none that fits, the closest one is it.
pub fn watchpoints_at(addr: u64, store: bool) -> Hits {
    let cpu = narf_lib::percpu::current_cpu();
    let armed = ARMED[cpu].load(Ordering::Relaxed);
    let access = if store { 2 } else { 1 };
    let mut hits = Hits::default();
    let Some(wanted) = wanted(cpu) else {
        return hits;
    };
    let mut closest: Option<(u64, u8)> = None;
    for n in (MAX_SLOTS..ALL_SLOTS).filter(|n| armed & (1 << n) != 0) {
        let (value, ctrl, number) = wanted.in_slot(n);
        if (ctrl >> 3) & access == 0 {
            continue;
        }
        let away = distance(addr, value, ctrl);
        if away == 0 {
            hits.add(number);
        }
        if closest.is_none_or(|(least, _)| away < least) {
            closest = Some((away, number));
        }
    }
    if let Some((1.., number)) = closest {
        hits.add(number);
    }
    hits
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

#[cfg(any(test, feature = "kernel-test"))]
pub mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// Where perf's breakpoints go beside a task's, how they are encoded, and which
    /// watchpoint an access is near.
    fn smoke_debug_slots_shared_with_perf() -> TestResult {
        // The task has slots 0 and 2 of four.
        let placed = place(0b101, 3, 4);
        if placed[..5] != [None, Some(0), None, Some(1), None] {
            return TestResult::Fail("perf's breakpoints are not in the slots that are left");
        }
        // Stores to the two bytes from 0x1002 on.
        let watch = PerfBreakpoint {
            addr: 0x1000,
            control: 2,
            mask: 0b1100,
        };
        let ctrl = watch.encode();
        if ctrl != (0b1100 << 5) | (0b10 << 3) | (0b10 << 1) | 1 || watch.first_byte() != 0x1002 {
            return TestResult::Fail("a watchpoint is not encoded as the CPU takes it");
        }
        for (addr, away) in [
            (0x1002, 0),
            (0x1003, 0),
            (0x1000, 2),
            (0x1010, 0xd),
            (0x7f00_0000_0000_1003, 0),
        ] {
            if distance(addr, watch.addr, ctrl) != away {
                return TestResult::Fail("an access has the wrong distance from a watchpoint");
            }
        }
        let task = TaskDebug::new();
        task.step_over(false);
        task.step_over(true);
        let first = task.stepped_over();
        let second = task.stepped_over();
        task.set_step(true);
        task.step_over(false);
        if (first, second, task.stepped_over()) != (true, false, false) {
            return TestResult::Fail("a step of the kernel's own is not told from a tracer's");
        }
        TestResult::Pass
    }
    kernel_test_in!("arch/debug", smoke_debug_slots_shared_with_perf);
}
