// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! arm64 hardware breakpoints and watchpoints through `NT_ARM_HW_BREAK` and
//! `NT_ARM_HW_WATCH`, as Linux's `hw_break_get` / `hw_break_set` give them
//! (`arch/arm64/kernel/ptrace.c`, `arch/arm64/kernel/hw_breakpoint.c`), and
//! the stepping that PTRACE_SINGLESTEP asks of `MDSCR_EL1.SS`.
//!
//! A thread's ptrace breakpoints are its own and outlive its tracer, until
//! exec or exit, as `thread.debug.hbp_break` / `hbp_watch` do. The thread
//! loads the enabled ones into the scheduler's per-task state when it leaves
//! a stop ([`narf_scheduler::stackful::with_current_user_debug`]), which arms
//! them on the CPU that runs it, each in a free hardware slot as
//! `arch_install_hw_breakpoint` places them.
//!
//! A thread shares the slots with the perf events that watch it or its CPU
//! (`perf_breakpoint.rs`): a breakpoint that finds none left is `ENOSPC`, as
//! `reserve_bp_slot` has it.

use super::*;

pub(crate) const NT_ARM_HW_BREAK: u32 = 0x402;
pub(crate) const NT_ARM_HW_WATCH: u32 = 0x403;
/// `sizeof(struct user_hwdebug_state)`: `dbg_info`, a pad word, then 16
/// (`addr`, `ctrl`, pad) slots.
pub(super) const HWDEBUG_BYTES: usize = 8 + 16 * 16;
/// The slots ptrace has (`ARM_MAX_BRP`, `ARM_MAX_WRP`).
const SLOTS: usize = 16;
/// `HW_BREAKPOINT_R`, `_W`, `_RW`, `_X`.
const R: u32 = 1;
const W: u32 = 2;
const RW: u32 = 3;
const X: u32 = 4;
/// `ARM_BREAKPOINT_EXECUTE`.
const EXECUTE: u8 = 0;
/// `ARM_BREAKPOINT_LEN_4`.
const LEN_4: u8 = 0xf;
/// `AARCH64_BREAKPOINT_EL1` / `_EL0`.
const EL1: u8 = 1;
const EL0: u8 = 2;
/// `TASK_SIZE` of a 48-bit user address space.
const TASK_SIZE: u64 = 1 << 48;

/// A ptrace breakpoint's `perf_event_attr` fields.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct Attr {
    addr: u64,
    len: u64,
    ty: u32,
    disabled: bool,
}

/// `struct arch_hw_breakpoint_ctrl`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
struct Ctrl {
    len: u8,
    ty: u8,
    privilege: u8,
    enabled: bool,
}

impl Ctrl {
    /// `encode_ctrl_reg`.
    fn encode(self) -> u32 {
        (u32::from(self.len) << 5)
            | (u32::from(self.ty) << 3)
            | (u32::from(self.privilege) << 1)
            | u32::from(self.enabled)
    }

    /// `decode_ctrl_reg`.
    fn decode(reg: u32) -> Self {
        Ctrl {
            enabled: reg & 1 != 0,
            privilege: ((reg >> 1) & 3) as u8,
            ty: ((reg >> 3) & 3) as u8,
            len: ((reg >> 5) & 0xff) as u8,
        }
    }
}

/// One ptrace breakpoint: its attributes and the `arch_hw_breakpoint` they
/// parse to.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct Bp {
    attr: Attr,
    address: u64,
    ctrl: Ctrl,
}

/// A thread's ptrace breakpoints and watchpoints, by ptrace index.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
struct Thread {
    bps: [Option<Bp>; SLOTS],
    wps: [Option<Bp>; SLOTS],
}

/// Hardware slot values and controls, from slot 0 up.
pub(crate) type HwSlots = Vec<(u64, u32)>;

/// By thread (task id). Lock order: a leaf.
static THREADS: IrqSafeSpinLock<BTreeMap<u64, Thread>> = IrqSafeSpinLock::new(BTreeMap::new());

/// `get_hbp_len`: the bytes a byte-select covers.
fn hbp_len(len: u8) -> u64 {
    match len {
        0x1 => 1,
        0x3 => 2,
        0x7 => 3,
        0xf => 4,
        0x1f => 5,
        0x3f => 6,
        0x7f => 7,
        0xff => 8,
        _ => 0,
    }
}

/// `hw_breakpoint_parse` of a per-task ptrace breakpoint:
/// `arch_build_bp_info`, `hw_breakpoint_arch_parse`, and the refusal of a
/// kernel address (`exclude_kernel`).
fn parse(attr: Attr) -> Result<(u64, Ctrl), i64> {
    let ty = match attr.ty {
        X => EXECUTE,
        R => 1,
        W => 2,
        RW => 3,
        _ => return Err(EINVAL),
    };
    let mut len: u8 = match attr.len {
        1 => 0x1,
        2 => 0x3,
        3 => 0x7,
        4 => 0xf,
        5 => 0x1f,
        6 => 0x3f,
        7 => 0x7f,
        8 => 0xff,
        _ => return Err(EINVAL),
    };
    // An A64 breakpoint is 4 bytes, whatever it was given as.
    if ty == EXECUTE {
        len = LEN_4;
    }
    // `arch_check_bp_in_kernelspace`.
    let bytes = hbp_len(len);
    let kernel = attr.addr >= TASK_SIZE && attr.addr.wrapping_add(bytes - 1) >= TASK_SIZE;
    let privilege = if kernel { EL1 } else { EL0 };
    let mask = if ty == EXECUTE { 3 } else { 7 };
    let offset = attr.addr & mask;
    // "BAS is an 8-bit field in WCR/BCR".
    let select = u8::try_from(u32::from(len) << offset).map_err(|_| EINVAL)?;
    let ctrl = Ctrl {
        len: select,
        ty,
        privilege,
        enabled: !attr.disabled,
    };
    // No per-task kernel breakpoint.
    if privilege == EL1 {
        return Err(EINVAL);
    }
    Ok((attr.addr & !mask, ctrl))
}

/// [`parse`] for a perf event of a breakpoint: the address in the register, the
/// type and the byte select.
pub(crate) fn parse_perf(ty: u32, addr: u64, len: u64) -> Result<(u64, u8, u8), i64> {
    let (address, ctrl) = parse(Attr {
        addr,
        len,
        ty,
        disabled: false,
    })?;
    Ok((address, ctrl.ty, ctrl.len))
}

impl Thread {
    fn kind(&mut self, watch: bool) -> &mut [Option<Bp>; SLOTS] {
        if watch {
            &mut self.wps
        } else {
            &mut self.bps
        }
    }

    /// `ptrace_hbp_get_initialised_bp`: slot `idx`'s, made a disabled
    /// 4-byte one at 0 if it has none (`ptrace_hbp_create`), which needs a
    /// hardware slot for each of the thread's (`reserve_bp_slot`: ENOSPC), of
    /// which it can have `slots`.
    fn initialised(&mut self, watch: bool, idx: usize, slots: usize) -> Result<Bp, i64> {
        let kind = self.kind(watch);
        if let Some(bp) = kind[idx] {
            return Ok(bp);
        }
        if kind.iter().flatten().count() + 1 > slots {
            return Err(ENOSPC);
        }
        let attr = Attr {
            addr: 0,
            len: 4,
            ty: if watch { RW } else { X },
            disabled: true,
        };
        let (address, ctrl) = parse(attr)?;
        let bp = Bp {
            attr,
            address,
            ctrl,
        };
        kind[idx] = Some(bp);
        Ok(bp)
    }

    /// `modify_user_hw_breakpoint`: slot `idx` takes `attr`, if it parses.
    fn modify(&mut self, watch: bool, idx: usize, attr: Attr) -> Result<(), i64> {
        let (address, ctrl) = parse(attr)?;
        self.kind(watch)[idx] = Some(Bp {
            attr,
            address,
            ctrl,
        });
        Ok(())
    }

    /// `ptrace_hbp_set_addr`.
    fn set_addr(&mut self, watch: bool, idx: usize, addr: u64, slots: usize) -> Result<(), i64> {
        let bp = self.initialised(watch, idx, slots)?;
        self.modify(watch, idx, Attr { addr, ..bp.attr })
    }

    /// `ptrace_hbp_set_ctrl` with `ptrace_hbp_fill_attr_ctrl`: a disabled
    /// control only disables; an enabled one gives the type, which must be
    /// the regset's, the length and the offset of its byte select.
    fn set_ctrl(&mut self, watch: bool, idx: usize, uctrl: u32, slots: usize) -> Result<(), i64> {
        let bp = self.initialised(watch, idx, slots)?;
        let ctrl = Ctrl::decode(uctrl);
        let mut attr = bp.attr;
        attr.disabled = !ctrl.enabled;
        if ctrl.enabled {
            // `arch_bp_generic_fields`.
            let ty = match ctrl.ty {
                0 => X,
                1 => R,
                2 => W,
                _ => RW,
            };
            if ctrl.len == 0 {
                return Err(EINVAL);
            }
            let offset = ctrl.len.trailing_zeros();
            let len = match hbp_len(ctrl.len >> offset) {
                0 => return Err(EINVAL),
                n => n,
            };
            if (watch && (ty & RW) != ty) || (!watch && ty != X) {
                return Err(EINVAL);
            }
            attr.len = len;
            attr.ty = ty;
            attr.addr = attr.addr.wrapping_add(u64::from(offset));
        }
        self.modify(watch, idx, attr)
    }

    /// The enabled ones, as the hardware slots hold them.
    fn hw(&self, watch: bool) -> HwSlots {
        let kind = if watch { &self.wps } else { &self.bps };
        kind.iter()
            .flatten()
            .filter(|bp| bp.ctrl.enabled)
            .map(|bp| (bp.address, bp.ctrl.encode()))
            .collect()
    }
}

/// The hardware slots of `watch`'s kind and the debug architecture.
fn slots(watch: bool) -> (usize, u8) {
    let (brps, wrps, arch) = narf_arch::aarch64::debug::slots();
    (if watch { wrps } else { brps }, arch)
}

/// `hw_break_get` of thread `tid`: `dbg_info` (debug architecture, slots),
/// then each slot's address and control.
pub(crate) fn get(tid: u64, watch: bool) -> Vec<u8> {
    let (slots, arch) = slots(watch);
    let thread = THREADS.lock().get(&tid).copied().unwrap_or_default();
    let kind = if watch { &thread.wps } else { &thread.bps };
    let mut out = Vec::with_capacity(HWDEBUG_BYTES);
    out.extend_from_slice(&((u32::from(arch) << 8) | slots as u32).to_ne_bytes());
    out.extend_from_slice(&[0; 4]);
    for bp in kind {
        let (addr, ctrl) = bp.map_or((0, 0), |bp| (bp.address, bp.ctrl.encode()));
        out.extend_from_slice(&addr.to_ne_bytes());
        out.extend_from_slice(&ctrl.to_ne_bytes());
        out.extend_from_slice(&[0; 4]);
    }
    out
}

/// `hw_break_set` of thread `tid` with the first bytes of a
/// `user_hwdebug_state`: `dbg_info` and its pad are ignored, then each slot
/// takes its address and control in turn; a slot cut inside its address is
/// EINVAL, and the first error stops it, the slots before keeping theirs.
pub(super) fn set(tid: u64, watch: bool, buf: &[u8]) -> Result<(), i64> {
    if !narf_arch::aarch64::debug::prepare() {
        return Err(ENOMEM);
    }
    crate::perf_event::with_room_for_ptrace_breakpoints(tid, usize::from(watch), |room| {
        set_within(tid, watch, buf, room)
    })
}

/// [`set`] for a thread that can have `slots` breakpoints of this kind in all.
fn set_within(tid: u64, watch: bool, buf: &[u8], slots: usize) -> Result<(), i64> {
    let mut threads = THREADS.lock();
    let mut thread = threads.get(&tid).copied().unwrap_or_default();
    let mut rc = Ok(());
    let mut at = 8;
    for idx in 0..SLOTS {
        if at >= buf.len() {
            break;
        }
        if buf.len() - at < 8 {
            rc = Err(EINVAL);
            break;
        }
        let addr = buf
            .get(at..at + 8)
            .and_then(|b| b.try_into().ok())
            .map_or(0, u64::from_ne_bytes);
        at += 8;
        if let Err(e) = thread.set_addr(watch, idx, addr, slots) {
            rc = Err(e);
            break;
        }
        if at >= buf.len() {
            break;
        }
        let ctrl = buf
            .get(at..at + 4)
            .and_then(|b| b.try_into().ok())
            .map_or(0, u32::from_ne_bytes);
        at += 8;
        if let Err(e) = thread.set_ctrl(watch, idx, ctrl, slots) {
            rc = Err(e);
            break;
        }
    }
    threads.insert(tid, thread);
    rc
}

/// The running thread `tid` leaves a stop: the breakpoints, if its tracer
/// changed them, and its stepping (`MDSCR_EL1.SS`).
pub(super) fn leave(tid: u64, written: bool, step: bool) {
    let hw = written.then(|| {
        let thread = THREADS.lock().get(&tid).copied().unwrap_or_default();
        (thread.hw(false), thread.hw(true))
    });
    let _ = narf_scheduler::stackful::with_current_user_debug(|d| {
        if let Some((bps, wps)) = &hw {
            d.set_slots(bps, wps);
        }
        d.set_step(step);
    });
}

/// `flush_ptrace_hw_breakpoint`: the running thread `tid` execs, and has no
/// breakpoints after.
pub(crate) fn flush_current(tid: u64) {
    if THREADS.lock().remove(&tid).is_some() {
        let _ = narf_scheduler::stackful::with_current_user_debug(|d| d.set_slots(&[], &[]));
    }
}

/// How many breakpoints, or with `watch` watchpoints, each thread that has any
/// has. A disabled one keeps its slot.
pub(crate) fn breakpoints(watch: bool) -> BTreeMap<u64, usize> {
    let threads = THREADS.lock();
    (threads.iter())
        .map(|(&tid, thread)| {
            let kind = if watch { &thread.wps } else { &thread.bps };
            (tid, kind.iter().flatten().count())
        })
        .filter(|&(_, count)| count != 0)
        .collect()
}

/// Thread `tid` is gone.
pub(crate) fn release(tid: u64) {
    THREADS.lock().remove(&tid);
}

/// The enabled breakpoints and watchpoints of thread `tid`, as the hardware
/// slots hold them.
#[doc(hidden)]
pub(crate) fn __test_hw(tid: u64) -> (HwSlots, HwSlots) {
    let thread = THREADS.lock().get(&tid).copied().unwrap_or_default();
    (thread.hw(false), thread.hw(true))
}
