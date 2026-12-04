// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! narf-init — staged initcall registry.
//!
//! Mirrors Linux's `*_initcall` ordering without the ELF-section
//! plumbing (linker scripts, per-stage `__initcall_start_N` symbols,
//! and the `do_initcalls` walker). Subsystems and drivers express
//! initialisation order by tagging each call with a `Stage`; the
//! kernel runs every stage in `Stage::ALL` order, calling each
//! registered function exactly once.
//!
//! ## Stages
//!
//! | Stage      | Linux equivalent       | Typical content                                 |
//! |------------|------------------------|-------------------------------------------------|
//! | Early      | `early_initcall`       | runs before the heap; arch-required setup       |
//! | Core       | `core_initcall`        | RCU, scheduler, IRQ dispatch                    |
//! | PostCore   | `postcore_initcall`    | structures depending on Core                    |
//! | Arch       | `arch_initcall`        | per-CPU bring-up, arch-specific MSRs            |
//! | Subsys     | `subsys_initcall`      | per-subsystem one-time setup (registries, hooks)|
//! | Fs         | `fs_initcall`          | filesystem registration                         |
//! | Device     | `device_initcall`      | driver probes (default for ordinary drivers)    |
//! | Late       | `late_initcall`        | post-driver glue, splash, boot summary          |
//!
//! Stages are policy, not enforced — an Early initcall that touches
//! the heap is still a bug. The contract is: when stage N runs,
//! every initcall in stages 0..N has already returned.
//!
//! ## Failure semantics
//!
//! Initcalls return `InitResult`:
//!   * `Ok`           — completed successfully.
//!   * `NotPresent`   — feature/device absent (silent skip;
//!     counted in stage stats but not a failure).
//!   * `Error(&str)`  — non-fatal failure; logged via the optional
//!     log-hook, kernel continues to the next
//!     initcall.
//!
//! Fatal init (paging on, console early-init, frame allocator
//! online) stays outside the registry. The registry is for
//! soft-fail subsystems and drivers that the kernel must be
//! resilient to losing.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

extern crate alloc;

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use narf_lib::sync::IrqSafeSpinLock;

/// Initcall return value.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum InitResult {
    Ok,
    NotPresent,
    Error(&'static str),
}

/// Initcall function pointer + a static name for diagnostics.
pub type InitFn = fn() -> InitResult;

/// Linux-style staging hierarchy. Higher stages run later.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Stage {
    Early = 0,
    Core = 1,
    PostCore = 2,
    Arch = 3,
    Subsys = 4,
    Fs = 5,
    Device = 6,
    Late = 7,
}

impl Stage {
    /// Iteration order. Used by `run_all_through`.
    pub const ALL: [Stage; 8] = [
        Stage::Early,
        Stage::Core,
        Stage::PostCore,
        Stage::Arch,
        Stage::Subsys,
        Stage::Fs,
        Stage::Device,
        Stage::Late,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Stage::Early => "early",
            Stage::Core => "core",
            Stage::PostCore => "postcore",
            Stage::Arch => "arch",
            Stage::Subsys => "subsys",
            Stage::Fs => "fs",
            Stage::Device => "device",
            Stage::Late => "late",
        }
    }
}

/// Map a `Stage` to its `BootPhase` for the status-panel diag.
/// Kept terse — pure 1:1 dispatch.
fn stage_to_phase(s: Stage) -> narf_memory::diag::BootPhase {
    use narf_memory::diag::BootPhase;
    match s {
        Stage::Early => BootPhase::InitEarly,
        Stage::Core => BootPhase::InitCore,
        Stage::PostCore => BootPhase::InitPostCore,
        Stage::Arch => BootPhase::InitArch,
        Stage::Subsys => BootPhase::InitSubsys,
        Stage::Fs => BootPhase::InitFs,
        Stage::Device => BootPhase::InitDevice,
        Stage::Late => BootPhase::InitLate,
    }
}

/// Wall-time budget every initcall gets by default. Picked
/// generously: real-HW probes on the slowest paths (HDA codec
/// link-up, IOMMU table walk) come in around 50–150 ms; this
/// budget catches the firmware-quirk hangs (ACPI AML, EC
/// handshake, GPU FW load) without false-positiving on a slow
/// laptop. A specific initcall that *needs* more can opt in via
/// [`register_with_budget`].
pub const DEFAULT_BUDGET_MS: u32 = 500;

/// One registered initcall.
#[derive(Copy, Clone)]
pub struct Initcall {
    pub stage: Stage,
    pub name: &'static str,
    pub func: InitFn,
    /// Wall-time budget in ms. When exceeded the runtime logs a
    /// warning but does NOT kill the initcall — NARF init runs
    /// synchronously from the BSP, so there's no preemption to
    /// fire (cf. discussion in `scheduler/specification`). The
    /// warning lets bring-up bisect *which* call ate the budget,
    /// which is the real win.
    pub budget_ms: u32,
}

impl core::fmt::Debug for Initcall {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Initcall")
            .field("stage", &self.stage)
            .field("name", &self.name)
            .field("budget_ms", &self.budget_ms)
            .finish_non_exhaustive()
    }
}

/// Per-stage statistics filled in by `run_stage`. Cleared by
/// `__reset_for_test`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct StageStats {
    pub total: u32,
    pub ok: u32,
    pub not_present: u32,
    pub error: u32,
    /// Sum of `cycles_since` deltas across every initcall in the
    /// stage. Stays 0 when the cycle counter isn't available
    /// (fallback time backend).
    pub total_cycles: u64,
    /// Cycles spent in the slowest single initcall of this stage.
    pub max_cycles: u64,
    /// Name of the slowest single initcall, for diagnostics.
    pub max_name: &'static str,
    /// Number of initcalls in this stage that exceeded their wall-
    /// time budget. Non-fatal — the runtime logs and moves on —
    /// but `bare_main` surfaces this in the boot summary so a
    /// regression doesn't go unnoticed.
    pub over_budget: u32,
}

/// Optional hook for emitting "init: stage X / call Y -> Z" lines.
/// Frame installs this after the console is up; before then,
/// failures are silently counted in the stats.
pub type LogHook = fn(&str);
static LOG_HOOK: AtomicUsize = AtomicUsize::new(0);

pub fn set_log_hook(h: LogHook) {
    LOG_HOOK.store(h as usize, Ordering::Release);
}

/// When set, `run_stage` emits a per-initcall trace through the
/// `LogHook`: one "<stage> / <name> ..." line before each call
/// and one "<stage> / <name> -> ok|not-present|error: <msg>"
/// line after. Off by default — verbose tracing is for hang
/// diagnosis only.
static VERBOSE: AtomicBool = AtomicBool::new(false);

pub fn set_verbose_log(on: bool) {
    VERBOSE.store(on, Ordering::Release);
}

/// Called immediately before (`entering = true`) and after each initcall,
/// with its stage and name. Lets the boot measure what each initcall costs
/// (its stack depth) without this crate knowing about stacks.
pub type InitcallHook = fn(stage: Stage, name: &'static str, entering: bool);

static CALL_HOOK: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Install the [`InitcallHook`]; replaces any previous one.
pub fn set_initcall_hook(hook: InitcallHook) {
    CALL_HOOK.store(hook as usize, Ordering::Release);
}

fn call_hook(stage: Stage, name: &'static str, entering: bool) {
    let h = CALL_HOOK.load(Ordering::Acquire);
    if h != 0 {
        // SAFETY: only `set_initcall_hook` stores here, an `InitcallHook`.
        let f: InitcallHook = unsafe { core::mem::transmute(h) };
        f(stage, name, entering);
    }
}

fn log(line: &str) {
    let h = LOG_HOOK.load(Ordering::Acquire);
    if h != 0 {
        // SAFETY: LOG_HOOK is only written via `set_log_hook` which
        // stores `LogHook as usize`.
        // SAFETY: Valid memory or trusted environment
        let f: LogHook = unsafe { core::mem::transmute(h) };
        f(line);
    }
}

/// Process-wide registry: one `Vec<Initcall>` per stage. Each
/// stage's vec is held behind an IrqSafeSpinLock so registration
/// can happen from any context (typically BSP boot).
struct Registry {
    stages: [IrqSafeSpinLock<Vec<Initcall>>; 8],
    stats: IrqSafeSpinLock<[StageStats; 8]>,
}

const EMPTY_STATS: StageStats = StageStats {
    total: 0,
    ok: 0,
    not_present: 0,
    error: 0,
    total_cycles: 0,
    max_cycles: 0,
    max_name: "",
    over_budget: 0,
};

static REGISTRY: Registry = Registry {
    stages: [
        IrqSafeSpinLock::new(Vec::new()),
        IrqSafeSpinLock::new(Vec::new()),
        IrqSafeSpinLock::new(Vec::new()),
        IrqSafeSpinLock::new(Vec::new()),
        IrqSafeSpinLock::new(Vec::new()),
        IrqSafeSpinLock::new(Vec::new()),
        IrqSafeSpinLock::new(Vec::new()),
        IrqSafeSpinLock::new(Vec::new()),
    ],
    stats: IrqSafeSpinLock::new([EMPTY_STATS; 8]),
};

/// Register an initcall under the given stage with the default
/// wall-time budget ([`DEFAULT_BUDGET_MS`], 500 ms). The function
/// will run when `run_stage(stage)` is invoked. Subsequent
/// registrations to the same stage append; order within a stage
/// is the registration order.
///
/// Use [`register_with_budget`] when an initcall is expected to
/// be slow on purpose (firmware blob load, AML evaluation,
/// per-CPU bring-up loop) — the watchdog is a *warning*, not a
/// gate, but tuning the budget to the expected ceiling reduces
/// boot-log noise.
pub fn register(stage: Stage, name: &'static str, func: InitFn) {
    register_with_budget(stage, name, func, DEFAULT_BUDGET_MS);
}

/// Like [`register`] but with an explicit wall-time budget. An
/// initcall exceeding `budget_ms` on a run produces one line
/// through the log hook:
///   `initcall <name> (stage <S>) took Tms — over budget Bms`
/// The runtime then moves on to the next initcall; it does NOT
/// kill the call (NARF init is synchronous from the BSP, so
/// there's no preemption to fire). The warning lets bring-up
/// pinpoint *which* call ate the boot budget without the user
/// having to bisect by hand.
pub fn register_with_budget(stage: Stage, name: &'static str, func: InitFn, budget_ms: u32) {
    let i = stage as usize;
    REGISTRY.stages[i].lock().push(Initcall {
        stage,
        name,
        func,
        budget_ms,
    });
}

/// Convert a `cycles_since` delta into whole milliseconds using
/// the wall-module calibration. Returns 0 when calibration hasn't
/// completed (cycles_per_ns falls through to 1) AND the delta is
/// short — the watchdog would otherwise mis-flag every call as
/// over-budget pre-calibration.
fn cycles_to_ms(cycles: u64) -> u64 {
    // cycles_per_ns is u32 with a floor of 1; one Hz / 1e9.
    // ms = cycles / (cpns * 1_000_000); guard against the
    // degenerate "cpns = 1 because uncalibrated" case by leaving
    // the math as-is — pre-calibration the budget check just
    // doesn't fire usefully, which is the right behaviour.
    narf_time::cycles_to_ns(cycles) / 1_000_000
}

/// Run every initcall registered under `stage`. Each call's result
/// is logged + counted. Returns the stage's stats post-run.
pub fn run_stage(stage: Stage) -> StageStats {
    // Every initcall's Deadline and sleep converts ns through the TSC scale,
    // which is the 1 cycle/ns fallback until calibrated (4.7x short on a
    // 4.7 GHz part): device resets, settle delays and timeouts expired early
    // and drivers failed on real hardware (igc RegisterTimeout, i8042, mt76,
    // the chipset xHCI). Establish the calibrated scale before the first
    // stage runs. Cached after the first call; under KVM without a CPUID/MSR
    // frequency it stays uncalibrated as before, and frame's later
    // HPET-cross-checked calibration still runs.
    let _ = narf_time::calibrate_clocks();
    let i = stage as usize;
    // Status-panel diag: advance the boot-phase marker so a
    // bare-metal operator sees forward progress across stages
    // without needing serial. One atomic store per stage; no
    // allocation, no lock.
    narf_memory::diag::set_phase(stage_to_phase(stage));
    // Take a snapshot — registrations during a stage's run are
    // possible (a Subsys initcall might Stage::Device-register a
    // probe), but they should land in the *target* stage's vec for
    // its later run, not this one's.
    let calls = REGISTRY.stages[i].lock().clone();
    let mut stats = StageStats::default();
    for ic in &calls {
        // Pre-call breadcrumb. Fires only when a verbose log hook
        // is installed (see `set_verbose_log`). Lets bring-up
        // diagnose hangs by surfacing the *last* initcall name
        // before silence — without this, `run_stage` looks
        // monolithic from the outside.
        if VERBOSE.load(Ordering::Acquire) {
            let mut buf = [0u8; 256];
            let mut w = TruncatingWriter::new(&mut buf);
            use core::fmt::Write;
            let _ = write!(&mut w, "init: {} / {} ...", stage.name(), ic.name);
            log(w.as_str());
        }

        stats.total += 1;
        call_hook(stage, ic.name, true);
        let t0 = narf_time::now_cycles();
        let result = (ic.func)();
        let dt = narf_time::now_cycles().saturating_sub(t0);
        call_hook(stage, ic.name, false);
        stats.total_cycles = stats.total_cycles.saturating_add(dt);
        if dt > stats.max_cycles {
            stats.max_cycles = dt;
            stats.max_name = ic.name;
        }
        // Wall-time budget check. Wait-and-log: NARF init runs
        // synchronously from the BSP, so there's no preemption
        // signal to fire on a stuck initcall. Logging the
        // overrun lets bring-up bisect which call ate the budget;
        // the re-enabled `power-monitor` watcher (see
        // `power/src/monitor.rs`) is the canonical regression
        // case this watchdog was wired for.
        let took_ms = cycles_to_ms(dt);
        if took_ms > ic.budget_ms as u64 {
            stats.over_budget = stats.over_budget.saturating_add(1);
            let mut buf = [0u8; 256];
            let mut w = TruncatingWriter::new(&mut buf);
            use core::fmt::Write;
            let _ = write!(
                &mut w,
                "init: {} / {} took {}ms - over budget {}ms",
                stage.name(),
                ic.name,
                took_ms,
                ic.budget_ms,
            );
            log(w.as_str());
        }
        match result {
            InitResult::Ok => {
                stats.ok += 1;
                if VERBOSE.load(Ordering::Acquire) {
                    let mut buf = [0u8; 256];
                    let mut w = TruncatingWriter::new(&mut buf);
                    use core::fmt::Write;
                    let _ = write!(&mut w, "init: {} / {} -> ok", stage.name(), ic.name);
                    log(w.as_str());
                }
            }
            InitResult::NotPresent => {
                stats.not_present += 1;
                if VERBOSE.load(Ordering::Acquire) {
                    let mut buf = [0u8; 256];
                    let mut w = TruncatingWriter::new(&mut buf);
                    use core::fmt::Write;
                    let _ = write!(
                        &mut w,
                        "init: {} / {} -> not-present",
                        stage.name(),
                        ic.name
                    );
                    log(w.as_str());
                }
            }
            InitResult::Error(msg) => {
                stats.error += 1;
                let mut buf = [0u8; 256];
                let mut w = TruncatingWriter::new(&mut buf);
                use core::fmt::Write;
                let _ = write!(
                    &mut w,
                    "init: {} / {} -> error: {}",
                    stage.name(),
                    ic.name,
                    msg
                );
                log(w.as_str());
            }
        }
    }
    REGISTRY.stats.lock()[i] = stats;
    stats
}

/// Convenience: run every stage from `Early` through and including
/// `last_stage`. Returns the accumulated stats per stage.
pub fn run_all_through(last_stage: Stage) -> [StageStats; 8] {
    let mut out = [StageStats::default(); 8];
    for s in Stage::ALL {
        if (s as u8) > (last_stage as u8) {
            break;
        }
        out[s as usize] = run_stage(s);
    }
    out
}

/// Read the most-recent stats for a stage without re-running it.
pub fn stats(stage: Stage) -> StageStats {
    REGISTRY.stats.lock()[stage as usize]
}

/// Number of initcalls currently registered under `stage`. Useful
/// for tests that want to assert the registry is non-empty before
/// firing `run_stage`.
pub fn registered_count(stage: Stage) -> usize {
    REGISTRY.stages[stage as usize].lock().len()
}

/// Names of the initcalls registered under `stage`, in the order
/// they will run.
///
/// Registration order *is* execution order within a stage, so some
/// initcalls depend on being registered after another — a driver
/// whose firmware download needs the firmware registry populated,
/// for instance. Exposing the order lets those constraints be
/// asserted instead of left as a comment at the call site.
pub fn registered_names(stage: Stage) -> Vec<&'static str> {
    REGISTRY.stages[stage as usize]
        .lock()
        .iter()
        .map(|ic| ic.name)
        .collect()
}

/// Test-only reset.
#[doc(hidden)]
pub fn __reset_for_test() {
    for v in REGISTRY.stages.iter() {
        v.lock().clear();
    }
    *REGISTRY.stats.lock() = [EMPTY_STATS; 8];
}

/// Print a formatted boot summary table through the supplied
/// writer (typically `console::Writer`). One row per stage; the
/// caller can compute its own time-conversion (the stats hold
/// raw cycles).
pub fn print_summary(w: &mut dyn core::fmt::Write) -> core::fmt::Result {
    // The Write trait is in scope via the `dyn` parameter type;
    // method calls like writeln! resolve through that.
    writeln!(w, "  init summary:")?;
    writeln!(
        w,
        "    stage       calls  ok  skip  err  ovbg  total_cyc      slowest"
    )?;
    for stage in Stage::ALL {
        let s = stats(stage);
        if s.total == 0 {
            continue;
        }
        writeln!(
            w,
            "    {:8}    {:5}  {:>2}  {:>4}  {:>3}  {:>4}  {:>11}  {} ({} cyc)",
            stage.name(),
            s.total,
            s.ok,
            s.not_present,
            s.error,
            s.over_budget,
            s.total_cycles,
            if s.max_name.is_empty() {
                "-"
            } else {
                s.max_name
            },
            s.max_cycles,
        )?;
    }
    Ok(())
}

// ── tiny formatter helper to avoid an alloc::format!() in the hot path ──

struct TruncatingWriter<'a> {
    buf: &'a mut [u8],
    len: usize,
}

impl<'a> TruncatingWriter<'a> {
    fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, len: 0 }
    }
    fn as_str(&self) -> &str {
        // SAFETY: we only ever push valid UTF-8 via fmt::Write, and
        // truncate at byte boundaries that are also char boundaries
        // for the chars we write (ASCII subset of stage names + the
        // formatted name string).
        // SAFETY: Valid memory or trusted environment
        unsafe { core::str::from_utf8_unchecked(&self.buf[..self.len]) }
    }
}

impl<'a> core::fmt::Write for TruncatingWriter<'a> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let avail = self.buf.len().saturating_sub(self.len);
        let n = avail.min(s.len());
        self.buf[self.len..self.len + n].copy_from_slice(&s.as_bytes()[..n]);
        self.len += n;
        Ok(())
    }
}

// Per-crate smoke tests register against `narf-kernel-test` and
// land in the same `narf.tests` ELF section as the rest of the
// suite.
mod tests;
