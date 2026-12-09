// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Daniel Hodges
// Related Linux source (v7.4-rc6): arch/x86/kernel/cpu/mce/core.c
//   (do_machine_check, mce_no_way_out, __mc_scan_banks, mce_clear_state,
//   mce_gather_info, mce_panic, __print_mce, quirk_sandybridge_ifu,
//   quirk_zen_ifu) and arch/x86/kernel/cpu/mce/genpool.c (the record pool).
//   https://github.com/torvalds/linux/blob/v7.4-rc6/arch/x86/kernel/cpu/mce/core.c

//! The machine-check exception (`#MC`, vector 18): Linux `do_machine_check`
//! for the CPU it lands on. frame/'s vector-18 entry (its own IST stack,
//! interrupts masked) calls [`do_machine_check`] and acts on the
//! [`McAction`] it returns.
//!
//! `#MC` context is NMI-like: the handler takes no lock, allocates nothing
//! and writes no console output. Each graded error goes into a fixed,
//! lock-free record pool (Linux's `mce_gen_pool`); the poll task hands the
//! pool to the decoder chain from task context ([`drain`]), as Linux's
//! `mce_work` does. Only the fatal path prints ([`write_panic`]), and then
//! the caller panics.
//!
//! LINUX-GAP:
//! - No monarch rendezvous (`mce_start` / `mce_end`): every CPU grades only
//!   the banks it sees, and a broadcast `#MC` that needs a panic panics on
//!   the CPU that found it ("Fatal machine check on current CPU", Linux's
//!   rendezvous-timeout path). Banks shared between CPUs can be logged
//!   twice.
//! - An error that needs the interrupted user task killed (`MCE_AR_SEVERITY`
//!   or no `RIPV` in user mode) panics: Linux queues `kill_me_maybe` /
//!   `kill_me_now` as task work and runs it on the task stack, and NARF's
//!   `#MC` runs on its IST stack with no task-work hook. Without
//!   `memory_failure`, Linux itself panics on every Intel action-required
//!   error ([`super::mce_severity`]).
//! - A kernel-mode `#MC` without `RIPV` panics even when no bank holds a
//!   valid error (Linux returns to the unrestartable IP).

use core::cell::UnsafeCell;
use core::fmt::{self, Write};
use core::sync::atomic::{AtomicU64, AtomicU8, Ordering};

use super::mce::{
    MCG_STATUS_EIPV, MCG_STATUS_LMCE, MCG_STATUS_MCIP, MCG_STATUS_RIPV, MSR_MCG_STATUS,
};
use super::mce_core::{
    self as core_mce, McRecord, MCI_STATUS_ADDRV, MCI_STATUS_EN, MCI_STATUS_MISCV, MCI_STATUS_OVER,
    MCI_STATUS_PCC, MCI_STATUS_POISON, MCI_STATUS_S, MCI_STATUS_UC, MCI_STATUS_VAL,
};
use super::mce_severity::{
    mce_severity, SevConfig, MCE_AR_SEVERITY, MCE_KEEP_SEVERITY, MCE_NO_SEVERITY,
    MCE_PANIC_SEVERITY, MCE_UCNA_SEVERITY, MCI_STATUS_AR,
};

/// `MCACOD_INSTR`: instruction fetch.
const MCACOD_INSTR: u64 = 0x0150;
const MCACOD: u64 = 0xefff;

/// The interrupted context, from the trap frame.
#[derive(Copy, Clone, Debug, Default)]
pub struct McRegs {
    pub ip: u64,
    pub cs: u64,
}

/// A machine check the kernel cannot survive (`mce_panic`'s arguments).
#[derive(Copy, Clone, Debug)]
pub struct McPanic {
    /// `panic()`'s message.
    pub msg: &'static str,
    /// The grading's reason (`Machine check: %s`).
    pub exp: Option<&'static str>,
    /// The worst record, printed last.
    pub worst: McRecord,
}

/// What the `#MC` entry does next.
#[derive(Copy, Clone, Debug)]
pub enum McAction {
    /// Contained: return to the interrupted context.
    Return,
    /// This CPU's banks are not set up yet (`unexpected_machine_check`):
    /// return, leaving the banks latched for the setup's boot-log poll.
    Unexpected,
    /// Print [`write_panic`] (lock-free console) and panic with `msg`.
    Panic(McPanic),
}

static EXCEPTIONS: AtomicU64 = AtomicU64::new(0);
static UNEXPECTED: AtomicU64 = AtomicU64::new(0);
static TAINTED: AtomicU64 = AtomicU64::new(0);

/// `#MC` exceptions handled (Linux's `MCE_EXCEPTION` irq stat).
pub fn exceptions() -> u64 {
    EXCEPTIONS.load(Ordering::Relaxed)
}

/// `#MC` taken before the CPU's banks were set up.
pub fn unexpected() -> u64 {
    UNEXPECTED.load(Ordering::Relaxed)
}

/// `#MC`s that found a signalled error (`TAINT_MACHINE_CHECK`).
pub fn tainted() -> u64 {
    TAINTED.load(Ordering::Relaxed)
}

// ── The record pool (`mce_gen_pool`) ───────────────────────────────────

/// Records the pool holds before `#MC`s start dropping them.
pub const LOG_SLOTS: usize = 32;

const FREE: u8 = 0;
const WRITING: u8 = 1;
const READY: u8 = 2;
const READING: u8 = 3;

struct LogSlot {
    state: AtomicU8,
    seq: AtomicU64,
    rec: UnsafeCell<McRecord>,
}

// SAFETY: `rec` is written only by whoever moved `state` FREE → WRITING and
// read only by whoever moved it READY → READING; each claim is one CAS, so
// one CPU at a time owns the record.
unsafe impl Sync for LogSlot {}

static LOG: [LogSlot; LOG_SLOTS] = [const {
    LogSlot {
        state: AtomicU8::new(FREE),
        seq: AtomicU64::new(0),
        rec: UnsafeCell::new(McRecord::ZERO),
    }
}; LOG_SLOTS];
static LOG_SEQ: AtomicU64 = AtomicU64::new(0);
static LOG_LOST: AtomicU64 = AtomicU64::new(0);

/// Records a full pool dropped ("MCE records pool full!").
pub fn lost() -> u64 {
    LOG_LOST.load(Ordering::Relaxed)
}

/// `mce_log` from `#MC` context: claim a free slot, fill it, publish it.
/// Lock-free and wait-free; a full pool drops the record.
fn log(rec: &McRecord) {
    for slot in LOG.iter() {
        if slot
            .state
            .compare_exchange(FREE, WRITING, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            // SAFETY: the CAS above made this CPU the slot's only owner.
            unsafe { *slot.rec.get() = *rec };
            slot.seq
                .store(LOG_SEQ.fetch_add(1, Ordering::Relaxed), Ordering::Relaxed);
            slot.state.store(READY, Ordering::Release);
            return;
        }
    }
    LOG_LOST.fetch_add(1, Ordering::Relaxed);
}

/// Take the oldest published record out of the pool.
fn take_oldest() -> Option<McRecord> {
    loop {
        let mut oldest: Option<(usize, u64)> = None;
        for (i, slot) in LOG.iter().enumerate() {
            if slot.state.load(Ordering::Acquire) == READY {
                let seq = slot.seq.load(Ordering::Relaxed);
                if oldest.is_none_or(|(_, s)| seq < s) {
                    oldest = Some((i, seq));
                }
            }
        }
        let (i, _) = oldest?;
        let slot = &LOG[i];
        if slot
            .state
            .compare_exchange(READY, READING, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            // Another drain took it; look again.
            continue;
        }
        // SAFETY: the CAS above made this CPU the slot's only owner.
        let rec = unsafe { *slot.rec.get() };
        slot.state.store(FREE, Ordering::Release);
        return Some(rec);
    }
}

/// `mce_gen_pool_process`: hand every record `#MC` logged to the decoder
/// chain, oldest first. Task context. Returns how many it handed on.
pub fn drain() -> usize {
    let mut n = 0;
    while let Some(rec) = take_oldest() {
        core_mce::process(&rec);
        n += 1;
    }
    n
}

/// Visit the published records without taking them (the panic report).
fn for_each_logged(mut f: impl FnMut(&McRecord)) {
    for slot in LOG.iter() {
        if slot
            .state
            .compare_exchange(READY, READING, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            // SAFETY: claimed above; handed back unchanged below.
            let rec = unsafe { *slot.rec.get() };
            slot.state.store(READY, Ordering::Release);
            f(&rec);
        }
    }
}

// ── do_machine_check ───────────────────────────────────────────────────

fn sev_config(fake: bool) -> SevConfig {
    SevConfig {
        amd: core_mce::AMD.load(Ordering::Relaxed) && !fake,
        ser: core_mce::SER.load(Ordering::Relaxed),
        succor: core_mce::SUCCOR.load(Ordering::Relaxed),
        overflow_recov: core_mce::OVERFLOW_RECOV.load(Ordering::Relaxed),
        vfm: if fake {
            0
        } else {
            core_mce::VFM.load(Ordering::Relaxed)
        },
    }
}

/// `quirk_sandybridge_ifu` / `quirk_zen_ifu`: an instruction-fetch poison
/// the CPU reports without a usable IP gets the trap frame's.
fn ifu_quirks(bank: usize, base: &mut McRecord, status: u64, regs: &McRegs, fake: bool) {
    if fake {
        return;
    }
    if core_mce::SNB_IFU_QUIRK.load(Ordering::Relaxed)
        && bank == 0
        && base.mcgstatus & (MCG_STATUS_EIPV | MCG_STATUS_RIPV) == 0
        && status
            & (MCI_STATUS_OVER
                | MCI_STATUS_UC
                | MCI_STATUS_EN
                | MCI_STATUS_MISCV
                | MCI_STATUS_ADDRV
                | MCI_STATUS_PCC
                | MCI_STATUS_S
                | MCI_STATUS_AR
                | MCACOD)
            == MCI_STATUS_UC
                | MCI_STATUS_EN
                | MCI_STATUS_MISCV
                | MCI_STATUS_ADDRV
                | MCI_STATUS_S
                | MCI_STATUS_AR
                | MCACOD_INSTR
    {
        base.mcgstatus |= MCG_STATUS_EIPV;
        base.ip = regs.ip;
        base.cs = regs.cs;
    }
    if core_mce::ZEN_IFU_QUIRK.load(Ordering::Relaxed)
        && bank == 1
        && status & MCI_STATUS_POISON != 0
    {
        base.cs = regs.cs;
    }
}

/// Linux `do_machine_check` on this CPU, up to the point where Linux would
/// queue task work (module doc). Reads `MCG_STATUS` and the banks, grades
/// each valid error, logs what it grades into the record pool, clears the
/// banks it took and `MCG_STATUS` when the machine survives, and says what
/// the entry must do. No lock, no allocation, no console output.
pub fn do_machine_check(regs: &McRegs) -> McAction {
    let cpu = narf_lib::percpu::current_cpu();
    let Some(b) = core_mce::BANKS.get(cpu) else {
        UNEXPECTED.fetch_add(1, Ordering::Relaxed);
        return McAction::Unexpected;
    };
    // `!mca_cfg.initialized` → `unexpected_machine_check`.
    if !b.ready.load(Ordering::Acquire) {
        UNEXPECTED.fetch_add(1, Ordering::Relaxed);
        return McAction::Unexpected;
    }
    let fake = core_mce::FAKE_ON.load(Ordering::Acquire);
    let cfg = sev_config(fake);
    EXCEPTIONS.fetch_add(1, Ordering::Relaxed);

    // `mce_gather_info`.
    let mcgstatus = core_mce::rd(MSR_MCG_STATUS).unwrap_or(0);
    let mut base = McRecord {
        cpu: cpu as u32,
        mcgstatus,
        tsc: super::tsc::rdtsc(),
        amd: cfg.amd,
        smca: core_mce::SMCA.load(Ordering::Relaxed) && !fake,
        ..McRecord::ZERO
    };
    if mcgstatus & (MCG_STATUS_RIPV | MCG_STATUS_EIPV) != 0 {
        base.ip = regs.ip;
        base.cs = regs.cs;
    }
    let n = usize::from(b.num.load(Ordering::Relaxed)).min(core_mce::MAX_NR_BANKS);
    let status_of = |i: usize| core_mce::rd(core_mce::bank_reg(i, 1)).unwrap_or(0);

    // `mce_no_way_out`: any valid bank that already means a panic.
    let mut valid = 0u64;
    let mut no_way_out = false;
    let mut msg: Option<&'static str> = None;
    let mut worst_rec = base;
    for i in 0..n {
        let status = status_of(i);
        if status & MCI_STATUS_VAL == 0 {
            continue;
        }
        valid |= 1u64 << i;
        ifu_quirks(i, &mut base, status, regs, fake);
        let mut rec = McRecord {
            bank: i as u8,
            status,
            ..base
        };
        let (sev, m) = mce_severity(&rec, true, &cfg);
        if sev >= MCE_PANIC_SEVERITY {
            core_mce::read_aux(i, &mut rec);
            rec.severity = sev;
            worst_rec = rec;
            msg = m;
            no_way_out = true;
            break;
        }
    }

    // When no restart IP the current task might have to be killed.
    let kill_current_task = base.mcgstatus & MCG_STATUS_RIPV == 0;
    // MCEs are local on AMD; on Intel / Zhaoxin, `MCG_STATUS.LMCES` says.
    let lmce = if core_mce::LMCES_VENDOR.load(Ordering::Relaxed) || fake {
        base.mcgstatus & MCG_STATUS_LMCE != 0
    } else {
        true
    };
    if lmce && no_way_out {
        return panic_action("Fatal local machine check", worst_rec, msg);
    }

    // `__mc_scan_banks`.
    let ser = cfg.ser;
    let mut worst = 0u8;
    let mut toclear = 0u64;
    let mut taint = 0u64;
    for i in 0..n {
        if valid & (1u64 << i) == 0 || b.ctl[i].load(Ordering::Relaxed) == 0 {
            continue;
        }
        let mut rec = McRecord {
            bank: i as u8,
            status: status_of(i),
            ..base
        };
        if rec.status & MCI_STATUS_VAL == 0 {
            continue;
        }
        // Corrected or non-signalled errors are the poller's, unless this
        // panics.
        let signalled = if ser { MCI_STATUS_S } else { MCI_STATUS_UC };
        if rec.status & signalled == 0 && !no_way_out {
            continue;
        }
        taint += 1;
        let (sev, _) = mce_severity(&rec, true, &cfg);
        if (sev == MCE_KEEP_SEVERITY || sev == MCE_UCNA_SEVERITY) && !no_way_out {
            continue;
        }
        toclear |= 1u64 << i;
        if sev == MCE_NO_SEVERITY {
            continue;
        }
        core_mce::read_aux(i, &mut rec);
        rec.severity = sev;
        log(&rec);
        if sev > worst {
            worst = sev;
            worst_rec = rec;
        }
    }
    if taint != 0 {
        TAINTED.fetch_add(1, Ordering::Relaxed);
    }

    // `mce_clear_state`: a panic leaves the banks for the next boot.
    if !no_way_out {
        for i in 0..n {
            if toclear & (1u64 << i) != 0 {
                core_mce::wr(core_mce::bank_reg(i, 1), 0);
            }
        }
    }

    if !lmce {
        // No rendezvous (module doc): Linux's `mce_end` timeout path.
        if !no_way_out {
            no_way_out = worst >= MCE_PANIC_SEVERITY;
        }
        if no_way_out {
            return panic_action("Fatal machine check on current CPU", worst_rec, msg);
        }
    } else if worst >= MCE_PANIC_SEVERITY {
        let (_, m) = mce_severity(&worst_rec, true, &cfg);
        return panic_action("Local fatal machine check!", worst_rec, m);
    }

    if worst == MCE_AR_SEVERITY || kill_current_task {
        if base.cs & 3 == 3 {
            // LINUX-GAP (module doc): Linux queues `kill_me_maybe` /
            // `kill_me_now`; NARF cannot run task work from the IST stack.
            let (_, m) = mce_severity(&worst_rec, true, &cfg);
            return panic_action(
                "Fatal machine check in user mode",
                worst_rec,
                m.or(Some("Uncorrected hardware memory error in user-access")),
            );
        }
        // Kernel mode: NARF has no MCE-safe fixup (`MCE_IN_KERNEL_RECOV`),
        // so an action-required error was a panic above; what is left is a
        // kernel IP the CPU cannot restart.
        return panic_action(
            "Fatal machine check on current CPU",
            worst_rec,
            Some("In kernel and no restart IP"),
        );
    }

    core_mce::wr(MSR_MCG_STATUS, 0);
    McAction::Return
}

fn panic_action(msg: &'static str, worst: McRecord, exp: Option<&'static str>) -> McAction {
    McAction::Panic(McPanic { msg, exp, worst })
}

// ── Reporting (`__print_mce`, `mce_panic`) ─────────────────────────────

/// `__print_mce` without its `PROCESSOR` line (NARF keeps no per-record
/// vendor / socket / APIC / microcode) and without the `{symbol}` of a
/// kernel RIP.
pub fn write_mce(w: &mut dyn Write, rec: &McRecord) -> fmt::Result {
    const HW_ERR: &str = "mce: [Hardware Error]: ";
    writeln!(
        w,
        "{HW_ERR}CPU {}: Machine Check{}: {:x} Bank {}: {:016x}",
        rec.cpu,
        if rec.mcgstatus & MCG_STATUS_MCIP != 0 {
            " Exception"
        } else {
            ""
        },
        rec.mcgstatus,
        rec.bank,
        rec.status
    )?;
    if rec.ip != 0 {
        writeln!(
            w,
            "{HW_ERR}RIP{} {:02x}:<{:016x}> ",
            if rec.mcgstatus & MCG_STATUS_EIPV == 0 {
                " !INEXACT!"
            } else {
                ""
            },
            rec.cs,
            rec.ip
        )?;
    }
    write!(w, "{HW_ERR}TSC {:x} ", rec.tsc)?;
    if rec.addr != 0 {
        write!(w, "ADDR {:x} ", rec.addr)?;
    }
    if rec.misc != 0 {
        write!(w, "MISC {:x} ", rec.misc)?;
    }
    if rec.smca {
        if rec.synd != 0 {
            write!(w, "SYND {:x} ", rec.synd)?;
        }
        if rec.ipid != 0 {
            write!(w, "IPID {:x} ", rec.ipid)?;
        }
    }
    writeln!(w)
}

/// `mce_panic`'s report: the corrected records still in the pool, then the
/// uncorrected ones, the worst last, then the grading's reason. Fatal path
/// only (lock-free writer, after which the caller panics).
pub fn write_panic(w: &mut dyn Write, p: &McPanic) {
    for_each_logged(|rec| {
        if rec.status & MCI_STATUS_UC == 0 {
            let _ = write_mce(w, rec);
        }
    });
    for_each_logged(|rec| {
        if rec.status & MCI_STATUS_UC != 0 && *rec != p.worst {
            let _ = write_mce(w, rec);
        }
    });
    let _ = write_mce(w, &p.worst);
    if let Some(exp) = p.exp {
        let _ = writeln!(w, "mce: [Hardware Error]: Machine check: {exp}");
    }
}

#[path = "mce_exc_tests.rs"]
mod tests;
