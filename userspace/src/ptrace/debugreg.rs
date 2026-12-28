// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! x86 debug registers through `struct user`'s `u_debugreg`, as Linux's
//! `ptrace_get_debugreg` / `ptrace_set_debugreg` give them
//! (`arch/x86/kernel/ptrace.c`, `arch/x86/kernel/hw_breakpoint.c`), and the
//! #DB that a thread's breakpoints raise (`exc_debug_user`).
//!
//! A thread's ptrace breakpoints are its own and outlive its tracer, as in
//! Linux, which keeps `thread.ptrace_bps` until exec or exit. Here they are a
//! table by thread; the thread loads the breakpoints they arm into the
//! scheduler's per-task state when it leaves a stop
//! ([`narf_scheduler::stackful::with_current_user_debug`]), which arms them on
//! the CPU that runs it.
//!
//! A thread shares the four registers with the perf events that watch it or its
//! CPU (`perf_breakpoint.rs`): a breakpoint that finds none left is `ENOSPC`, as
//! `reserve_bp_slot` has it.

use super::*;
use narf_arch::x86_64::debugreg::{DR6_RESERVED, DR_STEP, DR_TRAP_BITS};

/// `offsetof(struct user, u_debugreg)`.
pub(super) const USER_DEBUGREG: u64 = 848;

/// `X86_BREAKPOINT_LEN_*` and `X86_BREAKPOINT_*`, as `decode_dr7` makes them.
const LEN_1: u32 = 0x40;
const LEN_2: u32 = 0x44;
const LEN_4: u32 = 0x4c;
const LEN_8: u32 = 0x48;
const EXECUTE: u32 = 0x80;
const WRITE: u32 = 0x81;
const RW: u32 = 0x83;
/// `DR_CONTROL_RESERVED`.
const DR_CONTROL_RESERVED: u64 = 0xFFFF_FFFF_0000_FC00;
/// `DR_GLOBAL_SLOWDOWN`.
const DR_GLOBAL_SLOWDOWN: u64 = 0x200;
/// `TRAP_BRKPT`, `TRAP_TRACE`, `TRAP_HWBKPT`.
const TRAP_BRKPT: i32 = 1;
const TRAP_TRACE: i32 = 2;
const TRAP_HWBKPT: i32 = 4;

/// One of a thread's ptrace breakpoints (`thread.ptrace_bps[n]`, a perf
/// event's `attr` and `hw.info`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct Bp {
    addr: u64,
    len: u32,
    ty: u32,
    disabled: bool,
}

/// A thread's ptrace breakpoints, and the DR7 its tracer last wrote
/// (`thread.ptrace_dr7`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
struct Thread {
    bps: [Option<Bp>; 4],
    ptrace_dr7: u64,
}

/// By thread (task id). Lock order: a leaf.
static THREADS: IrqSafeSpinLock<BTreeMap<u64, Thread>> = IrqSafeSpinLock::new(BTreeMap::new());

/// What a thread's stop holds of its debug state for the tracer: its virtual
/// DR6 (positive polarity) and whether its tracer changed the breakpoints or
/// it, and whether it is to block-step (`TIF_BLOCKSTEP`, PTRACE_SINGLEBLOCK).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct TrapDebug {
    pub(crate) dr6: u64,
    pub(crate) written: bool,
    pub(crate) blockstep: bool,
}

impl TrapDebug {
    /// The running thread's, as it traps.
    pub(super) fn current() -> Self {
        let dr6 = narf_scheduler::stackful::with_current_user_debug(|d| d.virtual_dr6());
        TrapDebug {
            dr6: dr6.unwrap_or(0),
            written: false,
            blockstep: false,
        }
    }

    /// Whether the thread has to take it when it leaves its stop.
    pub(super) fn pending(&self) -> bool {
        self.written || self.blockstep
    }
}

/// `arch_bp_generic_fields`, `arch_build_bp_info`, `hw_breakpoint_arch_parse`
/// and `hw_breakpoint_parse` for a ptrace breakpoint (`exclude_kernel`): a
/// breakpoint of type `ty` on `len` bytes at `addr`, or EINVAL.
fn check(addr: u64, len: u32, ty: u32) -> Result<(), i64> {
    let bytes = match len {
        LEN_1 => 1,
        LEN_2 => 2,
        LEN_4 => 4,
        LEN_8 => 8,
        _ => return Err(EINVAL),
    };
    // An instruction breakpoint is `sizeof(long)` to perf and one byte to
    // the CPU (`X86_BREAKPOINT_LEN_X`).
    let (attr_len, hw_len) = match ty {
        EXECUTE if len == LEN_1 => (8u64, 1u64),
        WRITE | RW => (bytes, bytes),
        _ => return Err(EINVAL),
    };
    addr.checked_add(attr_len - 1).ok_or(EINVAL)?;
    if addr & (hw_len - 1) != 0 {
        return Err(EINVAL);
    }
    if addr >= TASK_SIZE_MAX || addr + hw_len > TASK_SIZE_MAX {
        return Err(EINVAL);
    }
    Ok(())
}

/// `decode_dr7`: breakpoint `n`'s length and type, and whether it is enabled.
fn decode(dr7: u64, n: usize) -> (u32, u32, bool) {
    let info = (dr7 >> (16 + 4 * n)) as u32;
    (
        (info & 0xc) | 0x40,
        (info & 0x3) | 0x80,
        (dr7 >> (2 * n)) & 3 != 0,
    )
}

/// `encode_dr7`.
fn encode(n: usize, len: u32, ty: u32) -> u64 {
    (u64::from((len | ty) & 0xf) << (16 + 4 * n)) | (2 << (2 * n)) | DR_GLOBAL_SLOWDOWN
}

impl Thread {
    /// How many registers it has spoken for. A disabled breakpoint keeps its
    /// own.
    fn count(&self) -> usize {
        self.bps.iter().flatten().count()
    }

    /// `ptrace_get_dr7`: the DR7 of the breakpoints that are enabled, which
    /// is what the CPU runs the thread with.
    fn dr7(&self) -> u64 {
        self.bps
            .iter()
            .enumerate()
            .filter_map(|(n, bp)| {
                bp.filter(|bp| !bp.disabled)
                    .map(|bp| encode(n, bp.len, bp.ty))
            })
            .fold(0, |dr7, bits| dr7 | bits)
    }

    /// DR0..DR3 and DR7 as the CPU runs the thread.
    fn hw(&self) -> ([u64; 4], u64) {
        let mut addr = [0; 4];
        for (a, bp) in addr.iter_mut().zip(self.bps) {
            if let Some(bp) = bp.filter(|bp| !bp.disabled) {
                *a = bp.addr;
            }
        }
        (addr, self.dr7())
    }

    /// `ptrace_set_breakpoint_addr`: a new breakpoint is a disabled one-byte
    /// write breakpoint. The thread can have `room` breakpoints in all.
    fn set_addr(&mut self, n: usize, addr: u64, room: usize) -> Result<(), i64> {
        if self.bps[n].is_none() && self.count() >= room {
            return Err(ENOSPC);
        }
        let bp = self.bps[n].unwrap_or(Bp {
            addr,
            len: LEN_1,
            ty: WRITE,
            disabled: true,
        });
        check(addr, bp.len, bp.ty)?;
        self.bps[n] = Some(Bp { addr, ..bp });
        Ok(())
    }

    /// `ptrace_write_dr7`: each breakpoint gets the length, type and enable
    /// of its bits. A breakpoint a disabled slot has not is not made; one
    /// that does not check out undoes the write, and so does one more than the
    /// `room` breakpoints that the thread can have.
    fn write_dr7(&mut self, data: u64, room: usize) -> Result<(), i64> {
        let data = data & !DR_CONTROL_RESERVED;
        let old = self.dr7();
        let mut pass = |dr7: u64| -> Result<(), i64> {
            for n in 0..4 {
                let (len, ty, enabled) = decode(dr7, n);
                let addr = match self.bps[n] {
                    None if !enabled => continue,
                    None if self.count() >= room => return Err(ENOSPC),
                    None => 0,
                    Some(bp) => bp.addr,
                };
                check(addr, len, ty)?;
                self.bps[n] = Some(Bp {
                    addr,
                    len,
                    ty,
                    disabled: !enabled,
                });
            }
            Ok(())
        };
        let rc = pass(data);
        if rc.is_err() {
            let _ = pass(old);
        }
        rc
    }
}

/// `ptrace_get_debugreg`: DR`n` of thread `tid`, whose stop holds `dr6`.
pub(super) fn peek(tid: u64, n: u64, dr6: u64) -> u64 {
    let thread = THREADS.lock().get(&tid).copied().unwrap_or_default();
    match n {
        0..=3 => thread.bps[n as usize].map_or(0, |bp| bp.addr),
        6 => dr6 ^ DR6_RESERVED,
        7 => thread.ptrace_dr7,
        _ => 0,
    }
}

/// `ptrace_set_debugreg` of DR0..DR3 or DR7 of thread `tid`: EIO for the
/// others (DR6 is the stop's).
pub(super) fn poke(tid: u64, n: u64, val: u64) -> Result<(), i64> {
    crate::perf_event::with_room_for_ptrace_breakpoints(tid, 0, |room| {
        let mut threads = THREADS.lock();
        let mut thread = threads.get(&tid).copied().unwrap_or_default();
        // A DR7 write that fails keeps what its undo leaves, as Linux's does.
        let rc = match n {
            0..=3 => thread.set_addr(n as usize, val, room),
            7 => thread
                .write_dr7(val, room)
                .map(|()| thread.ptrace_dr7 = val),
            _ => return Err(EIO),
        };
        threads.insert(tid, thread);
        rc
    })
}

/// The running thread `tid` leaves a stop with the debug state `debug` holds
/// (`switch_to` of its breakpoints, `TIF_BLOCKSTEP`).
pub(super) fn leave(tid: u64, debug: TrapDebug) {
    let hw = debug
        .written
        .then(|| THREADS.lock().get(&tid).map(Thread::hw).unwrap_or_default());
    let _ = narf_scheduler::stackful::with_current_user_debug(|d| {
        if let Some((addr, dr7)) = hw {
            d.set_breakpoints(addr, dr7);
            d.set_virtual_dr6(debug.dr6);
        }
        d.set_blockstep(debug.blockstep);
    });
}

/// `flush_ptrace_hw_breakpoint`: the running thread `tid` execs, and has no
/// breakpoints after.
pub(crate) fn flush_current(tid: u64) {
    if THREADS.lock().remove(&tid).is_none()
        && narf_scheduler::stackful::with_current_user_debug(|d| {
            d.dr7() == 0 && d.virtual_dr6() == 0
        })
        .unwrap_or(true)
    {
        return;
    }
    let _ = narf_scheduler::stackful::with_current_user_debug(|d| {
        d.set_breakpoints([0; 4], 0);
        d.set_virtual_dr6(0);
    });
}

/// How many breakpoints each thread that has any has.
pub(crate) fn breakpoints() -> BTreeMap<u64, usize> {
    let threads = THREADS.lock();
    (threads.iter())
        .map(|(&tid, thread)| (tid, thread.count()))
        .filter(|&(_, count)| count != 0)
        .collect()
}

/// Thread `tid` is gone.
pub(crate) fn release(tid: u64) {
    THREADS.lock().remove(&tid);
}

/// Why a #DB from user mode trapped, and what to do about it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct UserTrap {
    /// The thread's virtual DR6 after it.
    pub(crate) virtual_dr6: u64,
    /// The `si_code` of the SIGTRAP it raises, if it raises one.
    pub(crate) code: Option<i32>,
    /// An instruction breakpoint fired: the thread resumes with RF set, so
    /// that it does not fire again on the instruction it stopped.
    pub(crate) resume: bool,
}

/// `exc_debug_user` with `hw_breakpoint_handler` and `ptrace_triggered`, for
/// DR6 `dr6` (positive polarity) on a CPU running the thread with `dr7`.
pub(crate) fn user_trap(dr6: u64, dr7: u64) -> UserTrap {
    // No reason given: an `icebp` (INT1).
    let icebp = dr6 == 0;
    let mut dr6 = dr6;
    let mut virtual_dr6 = dr6 & DR_STEP;
    let mut resume = false;
    for n in 0..4 {
        let bit = 1u64 << n;
        let (_, ty, enabled) = decode(dr7, n);
        if dr6 & bit == 0 || !enabled {
            continue;
        }
        // An instruction breakpoint is a fault and a step a trap: with both,
        // the step is reported and the breakpoint fires again after it.
        let exec = ty == EXECUTE;
        if exec && dr6 & DR_STEP != 0 {
            continue;
        }
        dr6 &= !bit;
        virtual_dr6 |= bit;
        resume |= exec;
    }
    let why = dr6 | virtual_dr6;
    let code = (why & (DR_STEP | DR_TRAP_BITS) != 0 || icebp).then_some(if why & DR_STEP != 0 {
        TRAP_TRACE
    } else if why & DR_TRAP_BITS != 0 {
        TRAP_HWBKPT
    } else {
        TRAP_BRKPT
    });
    UserTrap {
        virtual_dr6,
        code,
        resume,
    }
}

/// The #DB the running thread took in user mode, first thing: DR6 read and
/// reset, the perf events' breakpoints among its reasons counted, the thread's
/// virtual DR6 and block stepping updated, RF set for an instruction breakpoint.
/// Returns the `si_code` of the SIGTRAP to raise, or None when there is none.
pub(crate) fn user_trap_now(ctx: &mut dyn TrapContext) -> Option<i32> {
    use narf_arch::x86_64::debugreg;
    // SAFETY: CPL0, in the #DB handler of a user-mode trap, interrupts masked
    // by its gate.
    let dr6 = unsafe { debugreg::read_reset_dr6() };
    // SAFETY: as above.
    unsafe { debugreg::user_trap_cleared_btf() };
    let (perf, bits) = debugreg::perf_hits(dr6);
    let own = dr6 & !bits;
    let trap = if own == 0 && bits != 0 {
        // Nothing but perf events' breakpoints: no signal, and not an icebp.
        UserTrap {
            virtual_dr6: 0,
            code: None,
            resume: false,
        }
    } else {
        user_trap(own, debugreg::task_dr7())
    };
    if perf != 0 || trap.resume {
        const RF: u64 = 1 << 16;
        let mut state = crate::user_task::UserState::default();
        // SAFETY: `state` is a whole UserState, which the call writes from the
        // running thread's own frame.
        unsafe { ctx.save_user_state(&mut state as *mut _ as *mut u8) };
        let step = dr6 & DR_STEP != 0;
        let resume = perf != 0 && crate::perf_event::on_user_breakpoints(perf, step, &state);
        if resume || trap.resume {
            state.rflags |= RF;
            // SAFETY: as above, back into the same frame.
            let _ = unsafe { ctx.load_user_state(&state as *const _ as *const u8) };
        }
    }
    let _ = narf_scheduler::stackful::with_current_user_debug(|d| {
        d.set_virtual_dr6(trap.virtual_dr6);
        d.set_blockstep(false);
    });
    trap.code
}

#[doc(hidden)]
pub(crate) fn __test_reset(tid: u64) {
    release(tid);
}

/// DR0..DR3 and DR7 as the CPU would run thread `tid`.
#[doc(hidden)]
pub(crate) fn __test_hw(tid: u64) -> ([u64; 4], u64) {
    THREADS.lock().get(&tid).map(Thread::hw).unwrap_or_default()
}
