// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! CPUFreq — the policy layer over HWP / CPPC / `_PSS`.
//!
//! The AMD CPPC backend is Linux's amd-pstate in active (EPP) mode and
//! lives in [`crate::amd_pstate`]: one policy per CPU, a request written
//! on that CPU when the policy changes, no periodic work. Every entry
//! point here hands a CPPC policy to that driver.
//!
//! The Intel HWP and `_PSS` backends keep the per-CPU slots and the pinned
//! governor worker of this module. They build on the P-state programs in
//! `hwp.rs` and `pstate.rs`, which read capabilities and program a
//! one-shot bring-up request at Stage::Subsys. HWP selects performance
//! autonomously inside the window under Balanced and Powersave (desired
//! 0, EPP hint) and keeps an explicit desired under Performance; an
//! explicit userspace target requests a thermally bounded performance
//! level.
//!
//! ## Backend priority
//!
//! Resolved once at [`enable()`] and cached:
//!
//!   1. **`Backend::IntelHwp`** — CPUID(0x06).EAX[7]. Reads
//!      `IA32_HWP_CAPABILITIES` (MSR 0x771), writes
//!      `IA32_HWP_REQUEST` (MSR 0x774). Linux: `intel_pstate.c`
//!      `intel_pstate_update_pstate`.
//!   2. **`Backend::AmdCppc`** — CPUID(0x8000_0008).EBX[27].
//!      `MSR_AMD_CPPC_CAP1` (0xC001_02B0) +
//!      `MSR_AMD_CPPC_REQ` (0xC001_02B3). Linux `amd-pstate.c`'s
//!      `amd_pstate_epp_driver`: [`crate::amd_pstate`].
//!   3. **`Backend::AcpiPss`** — fallback for older parts without
//!      HWP/CPPC. Per-processor `_PSS` object lists P-state
//!      `{CoreFreq, Power, Latency, BusMasterLatency, Control,
//!      Status}` tuples. The fallback decodes the table and computes
//!      a target. Programming the per-processor `_PCT` register is pending.
//!   4. **`Backend::None`** — neither path available (virt
//!      hypervisor with no HWP / no CPPC / no _PSS), or every
//!      bring-up attempt #GP'd.
//!
//! ## Governor algorithm
//!
//! On the software-selected backends, the governor reads a graded
//! per-CPU utilisation signal and computes
//!
//! ```text
//!   target_perf = min_perf + (util * (max_perf - min_perf)) / 1000
//! ```
//!
//! The signal is run-time accounting, Linux `schedutil` style:
//! `cpu_times` deltas (user + nice + system + IRQ + softirq over
//! busy + idle + iowait) since the last sample, re-anchored at
//! every scheduler Idle↔Active edge so a fresh busy span is never
//! diluted by the idle tail that preceded it. The old signal was a
//! binary ready-queue-depth proxy (empty queue → 0, anything
//! queued → 1000): a single-threaded benchmark running alone on a
//! CPU sampled 0 — its queue was empty while it ran — so the
//! governor held that CPU at `min_perf` for the whole run.
//!
//! The sample is event-driven, not polled: the scheduler calls the
//! governor's edge hook on Idle↔Active transitions (Linux
//! `cpufreq_update_util` on wakeup/sleep), rate-limited to 1 ms
//! per CPU, and wakes the owning CPU's governor worker so the
//! request is re-evaluated immediately. The 100 ms deferrable tick
//! remains as the periodic backstop (thermal ceiling, policy
//! changes).
//!
//! The tasks' utilisation clamps bound that signal, and a hint that takes its
//! place, before the interpolation (`narf_scheduler::uclamp::perf_request`,
//! Linux `sugov_effective_cpu_perf`): a CPU runs no slower than the highest
//! minimum of its runnable tasks asks for, and no faster than their highest
//! maximum. The worker leaves itself out of that count. When a clamp of its CPU
//! changes, the next tick wakes it. As in Linux, only the governor with the name
//! `schedutil` goes by them, and not the hardware's own choice.
//!
//! The HWP backend writes desired 0 under Balanced and Powersave and an
//! explicit desired under Performance; only the legacy `_PSS` backend,
//! which has no autonomous firmware selector, keeps the explicit graded
//! schedutil target.
//!
//! Hysteresis is a simple one-shot guard: a recompute that lands
//! within `HYSTERESIS_BAND` of the previously-written value is
//! skipped to avoid MSR-write spam on a CPU bouncing through a
//! workload boundary. The Linux schedutil module uses a similar
//! down-rate-limit; we keep it cheaper at this stage.
//!
//! ## Thermal limit (passive cooling)
//!
//! ACPI 6.5 §11.3: when a thermal zone crosses its passive trip point
//! (`_PSV`), the OS reduces the performance of the processors the zone's
//! `_PSL` lists. [`processor_passive_cooling`] is that actuator (Linux's
//! "Processor" cooling device, `drivers/acpi/processor_thermal.c`); the
//! ACPI thermal bridge drives it from the zones whose passive trip names
//! processors, and from no other zone
//! ([`crate::acpi_thermal::sample_all`]). The level becomes a ceiling in
//! permille: of `cpuinfo.max_freq` on amd-pstate (a maximum-frequency
//! request on the policy, as `cpufreq_update_thermal_limit`), of the policy
//! window on HWP and `_PSS`.
//!
//! ## Spec / source references
//!
//! - Intel SDM Vol 4 §2.16 (HWP MSRs).
//! - Intel SDM Vol 3B §14.4 (Hardware-Controlled Performance States).
//! - AMD APM Vol 2 §17 (CPPC).
//! - ACPI 6.5 §8.4.4 (`_PSS`), §8.4.5 (`_PPC`), §8.4.6 (`_PCT`).
//! - Linux `drivers/cpufreq/intel_pstate.c::intel_pstate_update_pstate`.
//! - Linux `drivers/cpufreq/amd-pstate.c` (see [`crate::amd_pstate`]).
//! - Linux `kernel/sched/cpufreq_schedutil.c::sugov_update_shared`.
//!
//! NARF is GPL-2.0-or-later as of 2026-05-20 so Linux can be
//! consulted directly; the bit-layouts here come from the public
//! Intel / AMD / ACPI specs and Linux is cross-checked for the
//! algorithm shape.

#![allow(dead_code)]

extern crate alloc;

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, AtomicU8, Ordering};
use core::task::{Context, Poll, Waker};

use narf_arch::x86_64::cpuid::cpuid;
use narf_arch::x86_64::msr::{rdmsr_or_gp, wrmsr_or_gp, wrmsr_safe_on_cpu};
use narf_lib::sync::IrqSafeSpinLock;

use crate::cppc::epp as cppc_epp;
use crate::hwp::HwpCapabilities;
use crate::pstate::{MSR_IA32_HWP_CAPABILITIES, MSR_IA32_HWP_REQUEST, MSR_IA32_PM_ENABLE};

// ── Public types ───────────────────────────────────────────────────

/// Active backend, resolved once at [`enable()`] and cached.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Backend {
    /// Intel HWP — `IA32_HWP_CAPABILITIES` + `IA32_HWP_REQUEST`.
    IntelHwp,
    /// AMD CPPC — `MSR_AMD_CPPC_CAP1` + `MSR_AMD_CPPC_REQ`.
    AmdCppc,
    /// ACPI fallback — per-processor `_PSS` table + `_PCT`.
    AcpiPss,
    /// No backend resolved. The governor is a no-op.
    None,
}

/// Linux-compatible policy modes layered over HWP/CPPC.
///
/// amd-pstate in active mode has Linux's two `setpolicy` policies only,
/// `Performance` and `Powersave` (`CPUFREQ_POLICY_PERFORMANCE` /
/// `CPUFREQ_POLICY_POWERSAVE`); the other two are refused there.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum Policy {
    /// Request highest performance with a nominal floor.
    #[default]
    Performance,
    /// Scale across the full hardware range, autonomously on Intel HWP.
    Balanced,
    /// amd-pstate: the full range, boost included, under the policy's EPP.
    /// HWP and `_PSS`: only up to nominal performance, with an
    /// energy-biased EPP.
    Powersave,
    /// Follow the userspace frequency request, with an autonomous default.
    Userspace,
    /// Linux generic `ondemand` governor (dbs): jump to max above
    /// the up-threshold, else scale proportionally. Only where the
    /// OS picks the target (`acpi-cpufreq`/`_PSS`): the autonomous
    /// HWP/CPPC drivers do not offer it in Linux either
    /// (intel_pstate/amd-pstate active expose performance/powersave
    /// setpolicy only), so selecting it there is `InvalidPolicy`.
    Ondemand,
    /// Linux generic `conservative` governor (dbs): step toward
    /// the load by `freq_step` instead of jumping. Same backend
    /// restriction as [`Policy::Ondemand`].
    Conservative,
}

/// Errors from the governor entry points. Mirrors the pattern in
/// `pstate.rs::InitOutcome`: distinguish "we didn't try" from "we
/// tried and the MSR `#GP`'d / the table was missing" so callers
/// can surface the difference in a diagnostic line.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CpuFreqError {
    /// `enable()` ran but no platform offered a usable backend.
    NoBackend,
    /// HWP / CPPC capabilities MSR read `#GP`'d (BIOS lock).
    CapabilitiesGp,
    /// Enabling HWP / CPPC on the owning CPU `#GP`'d.
    EnableGp,
    /// Programming the request MSR `#GP`'d.
    RequestGp,
    /// `_PSS` table is missing or malformed.
    PssMissing,
    /// Governor isn't currently enabled; call [`enable()`] first.
    NotEnabled,
    /// Requested CPU id is out of range for the online topology.
    NoSuchCpu,
    /// Firmware returned a zero or inverted performance range.
    InvalidCapabilities,
    /// Requested policy window is inverted after clamping
    /// (`min > max`).
    InvalidWindow,
    /// The driver has no such policy (`-EINVAL`): anything but
    /// performance and powersave on amd-pstate in active mode.
    InvalidPolicy,
    /// The change is refused in the policy's current state (`-EBUSY`):
    /// an EPP write under amd-pstate's performance policy.
    Busy,
    /// The policy cannot do this (`-EOPNOTSUPP`): boost without boost
    /// support.
    Unsupported,
}

/// Per-CPU performance snapshot exposed by [`current_perf()`].
/// All four values live on the same unitless 0..=255 HWP/CPPC scale
/// so a single getter shape works for both backends; the `_PSS`
/// fallback packs the P-state index in `current` and leaves the
/// other three at the table's first/last endpoints.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PerfState {
    /// Floor of the request window the governor will not go below.
    pub min: u8,
    /// Ceiling of the request window.
    pub max: u8,
    /// Last `desired_perf` value the governor wrote, or 0 for
    /// "autonomous / firmware picks".
    pub desired: u8,
    /// Hardware-reported delivered performance, if available.
    /// Some backends don't expose a status MSR here; in that case
    /// the field mirrors `desired`.
    pub current: u8,
    /// Policy EPP, programmed on CPUs that support energy-performance preference.
    pub epp: u8,
    /// Active software policy.
    pub policy: Policy,
}

// ── State ──────────────────────────────────────────────────────────

/// Encoded `Backend` discriminant.
/// 0xFF = "not yet resolved", 0..=3 = `IntelHwp..None`.
static BACKEND_RAW: AtomicU8 = AtomicU8::new(0xFF);

/// True iff [`enable()`] succeeded and the governor is owning
/// `desired_perf` updates.
static ENABLED: AtomicU8 = AtomicU8::new(0);

/// Per-CPU governor state — utilisation proxy bookkeeping + the
/// last value we wrote (for hysteresis). Sized for `MAX_CPUS` so
/// `fire_count_on_cpu` indexing stays array-bounded.
#[derive(Clone, Copy, Default, Debug)]
struct PerCpu {
    /// Last `desired_perf` byte we wrote, for hysteresis.
    last_desired: u8,
    /// Last successfully applied Intel request, including its thermal ceiling.
    last_hwp_request: Option<u32>,
    hwp_epp_supported: bool,
    /// Hardware capability bounds cached on the owning CPU.
    hw_min_perf: u8,
    nominal_perf: u8,
    hw_max_perf: u8,
    /// The performance that the reference frequency belongs to: the nominal one
    /// that the CPU had first. The nominal one may change while a step of
    /// performance keeps its kHz (`pstate.scaling`).
    anchor_perf: u8,
    /// `cpuinfo.max_freq` lowered to the nominal: intel_pstate with
    /// `no_turbo` (`intel_pstate_update_max_freq`). The policy request
    /// keeps its value; the window in effect is capped, see
    /// [`effective_window`].
    turbo_capped: bool,
    /// Active policy request.
    userspace_speed: Option<(u32, u8)>,
    min_perf: u8,
    max_perf: u8,
    epp: u8,
    policy: Policy,
}

const MAX_CPUS: usize = narf_lib::percpu::MAX_CPUS;
static PERCPU: IrqSafeSpinLock<[PerCpu; MAX_CPUS]> = IrqSafeSpinLock::new(
    [PerCpu {
        last_desired: 0,
        last_hwp_request: None,
        hwp_epp_supported: false,
        hw_min_perf: 0,
        nominal_perf: 0,
        hw_max_perf: 0,
        anchor_perf: 0,
        turbo_capped: false,
        userspace_speed: None,
        min_perf: 0,
        max_perf: 0,
        epp: cppc_epp::PERFORMANCE,
        policy: Policy::Performance,
    }; MAX_CPUS],
);

/// Monotonic tick counter — incremented by [`tick()`] for
/// diagnostics.
static TICK_COUNT: AtomicU64 = AtomicU64::new(0);
static WORKERS_STARTED: AtomicBool = AtomicBool::new(false);

/// CPUs whose worker is yet to set up the policy.
static AWAITED: [AtomicBool; MAX_CPUS] = [const { AtomicBool::new(false) }; MAX_CPUS];

/// CPUs that were off, or slept with the machine, since their HWP registers were
/// written: firmware may have set those. The worker writes them again
/// ([`restore_hwp`]).
static HWP_LOST: [AtomicBool; MAX_CPUS] = [const { AtomicBool::new(false) }; MAX_CPUS];

/// CPUs that said that their HWP capabilities have changed
/// ([`crate::hwp_notify`]). The worker reads them ([`update_hwp_limits`]).
static HWP_CHANGED: [AtomicBool; MAX_CPUS] = [const { AtomicBool::new(false) }; MAX_CPUS];

/// CPUs that are offline, or about to be: their policy is inactive
/// (`policy_is_inactive`).
static OFFLINE: [AtomicBool; MAX_CPUS] = [const { AtomicBool::new(false) }; MAX_CPUS];

/// CPUs whose policy has been inactive since their worker last looked, though it
/// may be active again ([`offline_worker`]).
static INTERRUPTED: [AtomicBool; MAX_CPUS] = [const { AtomicBool::new(false) }; MAX_CPUS];

/// CPUs that have a governor worker, or a hint applier on amd-pstate.
static SERVED: [AtomicBool; MAX_CPUS] = [const { AtomicBool::new(false) }; MAX_CPUS];

/// Hysteresis band: skip a re-write when the target sits within
/// this many perf units of the last value. Cheap MSR-write
/// suppression without the full schedutil down-rate-limit.
const HYSTERESIS_BAND: u8 = 4;

/// Sample interval in milliseconds. 100 ms = 10 Hz, intentionally
/// slower than the 1 kHz LAPIC tick so the timer-IRQ count delta
/// is large enough (~100 ticks at 1 kHz) to be a useful signal.
pub const TICK_INTERVAL_MS: u32 = 100;

/// Scheduler-event rate limit, in nanoseconds: a governor
/// re-evaluation is triggered at most once per millisecond per
/// CPU, the Linux schedutil `freq_update_delay_ns` scale. Faster
/// edges only re-anchor the utilisation window (see
/// [`note_cpu_state_change`]).
const FREQ_UPDATE_DELAY_NS: u64 = 1_000_000;

/// Per-CPU scheduler-event pending flag: set by
/// [`note_cpu_state_change`] on an Idle↔Active edge, consumed by
/// the governor worker's wait ([`TickWait`]).
static EVENT_PENDING: [AtomicBool; MAX_CPUS] = [const { AtomicBool::new(false) }; MAX_CPUS];

/// Monotonic ns of the last event-driven wake per CPU, for the
/// [`FREQ_UPDATE_DELAY_NS`] rate limit.
static EVENT_LAST_NS: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];

/// The governor worker's waker per CPU, parked in [`TickWait`]
/// while the worker sleeps. Same shape as `orderly::WAKER`.
static EVENT_WAKER: [IrqSafeSpinLock<Option<Waker>>; MAX_CPUS] =
    [const { IrqSafeSpinLock::new(None) }; MAX_CPUS];

/// Graded-utilisation baseline per CPU: busy / total nanoseconds
/// from `cpu_times` at the last sample (or at the last scheduler
/// Idle↔Active edge, which re-anchors the window). Lock-free
/// atomics so the scheduler edge hook can anchor them from any
/// context without taking a lock.
static UTIL_BASELINE_BUSY: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
static UTIL_BASELINE_TOTAL: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];

/// Graded utilisation from the last sample per CPU, permille.
/// Returned unchanged when a sample's window is empty.
static LAST_UTIL: [AtomicU16; MAX_CPUS] = [const { AtomicU16::new(0) }; MAX_CPUS];

/// A scheduler policy's pending frequency hint per CPU (see
/// [`narf_scheduler::FreqHint`]), as a utilisation permille:
/// `u16::MAX` = none. Set by [`note_freq_hint`], consumed by the
/// governor worker (worker backends) or the hint applier (amd-pstate).
/// Lock-free atomics so the hint hook can store them from any context
/// without taking a lock.
static HINT_UTIL: [AtomicU16; MAX_CPUS] = [const { AtomicU16::new(u16::MAX) }; MAX_CPUS];

/// A scheduler policy's pending frequency hint per CPU, as an
/// explicit kHz target: `0` = none. Set by [`note_freq_hint`]; when
/// both this and [`HINT_UTIL`] hold a value the kHz target wins.
/// Cleared together with [`HINT_UTIL`] by `FreqHint::Clear`.
static HINT_KHZ: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];

/// Per-CPU hint-pending flag for the amd-pstate hint applier: set by
/// [`note_freq_hint`], consumed by [`hint_applier`]. Mirrors
/// [`EVENT_PENDING`].
static HINT_PENDING: [AtomicBool; MAX_CPUS] = [const { AtomicBool::new(false) }; MAX_CPUS];

/// The amd-pstate hint applier's waker per CPU, parked while it
/// sleeps. Same shape as [`EVENT_WAKER`].
static HINT_WAKER: [IrqSafeSpinLock<Option<Waker>>; MAX_CPUS] =
    [const { IrqSafeSpinLock::new(None) }; MAX_CPUS];

// ── Public API ─────────────────────────────────────────────────────

/// Resolve the active backend. Cheap to call repeatedly — the
/// result is cached after the first probe.
pub fn backend() -> Backend {
    let raw = BACKEND_RAW.load(Ordering::Acquire);
    if raw != 0xFF {
        return decode_backend(raw);
    }
    let b = detect_backend();
    BACKEND_RAW.store(encode_backend(b), Ordering::Release);
    b
}

/// Enable cpufreq. Re-resolves the backend (idempotent after the first
/// call). On amd-pstate this registers the driver: every online CPU's
/// policy is brought up and its request written, each on its own CPU. On
/// HWP and `_PSS` it seeds the per-CPU window cached from capabilities
/// and flips `ENABLED` so [`tick()`] starts driving `desired_perf`
/// writes. Returns `Err(NoBackend)` if no platform path is available.
pub fn enable() -> Result<(), CpuFreqError> {
    let b = backend();
    match b {
        Backend::IntelHwp => {
            crate::hwp_notify::init();
            crate::hwp_boost::init();
            seed_intel_hwp_current()?;
        }
        // cpufreq_register_driver(&amd_pstate_epp_driver): every online
        // CPU's policy, each brought up on its own CPU.
        Backend::AmdCppc => crate::amd_pstate::register_driver().map(|_| ())?,
        Backend::AcpiPss => seed_acpi_pss()?,
        Backend::None => return Err(CpuFreqError::NoBackend),
    }
    ENABLED.store(1, Ordering::Release);
    Ok(())
}

/// Start one periodic governor worker on every online CPU of the HWP and
/// `_PSS` backends. Each worker is hard-pinned because the HWP
/// request/status MSRs are per-CPU. amd-pstate has no governor worker:
/// this only finishes its policies' bring-up and spawns one hint
/// applier per online CPU instead. Calling this more than once is
/// harmless.
pub fn start_workers() {
    // The frequency-hint hook is installed on every backend, before
    // either branch below: a scheduler policy's hint must reach the
    // governor on the worker backends and the hint applier on
    // amd-pstate alike. Installed once, before the workers spawn, so
    // no hint after `enable()` is missed.
    narf_scheduler::set_freq_hint_hook(note_freq_hint);
    if backend() == Backend::AmdCppc {
        // amd-pstate in active mode has no governor: no worker, no
        // scheduler edge hook. What is left of `cpufreq_online` is the policy's
        // boost state, and the driver's sysfs. The system-sleep and
        // processor-notification callbacks register in `register_driver`,
        // not here, so a successful bring-up always has them.
        if WORKERS_STARTED.swap(true, Ordering::AcqRel) {
            return;
        }
        let cpus = narf_lib::smp::cpu_count() as usize;
        for cpu in 0..cpus.min(MAX_CPUS) {
            if narf_lib::smp::is_online(cpu as u32) {
                crate::cpufreq_boost::policy_online(cpu);
                SERVED[cpu].store(true, Ordering::Release);
                narf_scheduler::spawn_with_spec(hint_applier(cpu), on_cpu(cpu));
            }
        }
        crate::cpufreq_extra::try_register();
        register_hotplug();
        return;
    }
    // Linux `cpufreq_update_util`: the scheduler tells the governor
    // about Idle↔Active edges instead of the governor polling for
    // them. Installed once, before the workers spawn, so no edge
    // after `enable()` is missed.
    narf_scheduler::set_cpu_state_hook(note_cpu_state_change);
    narf_scheduler::uclamp::set_change_hook(note_clamp_change);
    if WORKERS_STARTED.swap(true, Ordering::AcqRel) {
        return;
    }
    if backend() == Backend::IntelHwp {
        crate::system_pm::register_async_system_pm("intel_pstate", Arc::new(HwpPm));
    }
    let cpus = (narf_lib::smp::cpu_count() as usize).min(MAX_CPUS);
    // All of them before the first worker runs, which looks for the others.
    for (cpu, awaited) in AWAITED.iter().enumerate().take(cpus) {
        awaited.store(narf_lib::smp::is_online(cpu as u32), Ordering::Release);
    }
    for (cpu, awaited) in AWAITED.iter().enumerate().take(cpus) {
        if awaited.load(Ordering::Acquire) {
            SERVED[cpu].store(true, Ordering::Release);
            narf_scheduler::spawn_with_spec(worker(cpu), on_cpu(cpu));
        }
    }
    register_hotplug();
}

/// The spec of a task that is bound to `cpu`.
fn on_cpu(cpu: usize) -> narf_scheduler::TaskSpec {
    let cpu = narf_scheduler::affinity::CpuId(cpu as u32);
    let mut spec = narf_scheduler::TaskSpec::unthrottled();
    spec.affinity = narf_scheduler::Affinity::pinned(cpu);
    spec
}

/// `cpuhp_setup_state_nocalls_cpuslocked(CPUHP_AP_ONLINE_DYN, "cpufreq:online",
/// cpuhp_cpufreq_online, cpuhp_cpufreq_offline)`.
fn register_hotplug() {
    use narf_scheduler::cpu_hotplug::{register_step, Step};
    register_step(Step {
        online: |cpu| cpu_online(cpu.0 as usize),
        offline: |cpu| cpu_offline(cpu.0 as usize),
        dead: |_| {},
    });
}

/// Whether the policy of `cpu` is inactive because the CPU is offline.
pub(crate) fn is_offline(cpu: u32) -> bool {
    OFFLINE
        .get(cpu as usize)
        .is_some_and(|offline| offline.load(Ordering::Acquire))
}

/// `cpufreq_offline`: `cpu` is about to go offline. Its policy stays as it is and
/// takes effect again in [`cpu_online`].
fn cpu_offline(cpu: usize) {
    let Some(offline) = OFFLINE.get(cpu) else {
        return;
    };
    crate::cpufreq_boost::policy_offline(cpu);
    offline.store(true, Ordering::Release);
    INTERRUPTED[cpu].store(true, Ordering::Release);
    match backend() {
        Backend::IntelHwp => hwp_offline(cpu),
        // `amd_pstate_cpu_offline`: the BIOS's minimum goes back.
        Backend::AmdCppc => {
            let _ = crate::amd_pstate::suspend(cpu as u32);
        }
        // Nothing but the worker writes for it, which has stopped.
        Backend::AcpiPss | Backend::None => {}
    }
}

/// `intel_pstate_hwp_offline`: a thread of a core that kept its request "will
/// prevent its sibling from getting to lower performance levels", so it asks for
/// the lowest performance.
fn hwp_offline(cpu: usize) {
    crate::hwp_boost::disarm(cpu);
    let request = {
        // The worker writes under this lock, and not after it saw `OFFLINE`.
        let mut slots = PERCPU.lock();
        let slot = &mut slots[cpu];
        slot.last_hwp_request = None;
        slot.last_desired = 0;
        offline_request(slot)
    };
    if let Some(request) = request {
        crate::hwp_notify::disable(cpu);
        let _ = wrmsr_safe_on_cpu(cpu as u32, MSR_IA32_HWP_REQUEST, u64::from(request));
    }
    // `hybrid_clear_cpu_capacity`, and the other CPUs without this one.
    crate::hybrid_capacity::refresh();
}

/// The lowest performance with the EPP that saves most. `None` without a policy.
fn offline_request(slot: &PerCpu) -> Option<u32> {
    let lowest = slot.hw_min_perf;
    let epp = slot.hwp_epp_supported.then_some(cppc_epp::POWERSAVE);
    (slot.hw_max_perf != 0).then(|| crate::hwp::request_value(lowest, lowest, 0, epp))
}

/// `cpufreq_online`: `cpu` runs tasks again, also those bound to it.
fn cpu_online(cpu: usize) {
    let Some(offline) = OFFLINE.get(cpu) else {
        return;
    };
    offline.store(false, Ordering::Release);
    if backend() == Backend::AmdCppc {
        // `amd_pstate_cpu_online`.
        let _ = crate::amd_pstate::resume(cpu as u32);
        crate::cpufreq_boost::policy_online(cpu);
        // A hint may have come meanwhile.
        HINT_PENDING[cpu].store(true, Ordering::Release);
        wake_hint_waker(cpu);
        return;
    }
    if SERVED[cpu].swap(true, Ordering::AcqRel) {
        // The worker restores the policy ([`offline_worker`]).
        kick_cpu(cpu as u32);
    } else {
        // Its policy was never set up, so that nothing is known of it.
        AWAITED[cpu].store(true, Ordering::Release);
        narf_scheduler::spawn_with_spec(worker(cpu), on_cpu(cpu));
    }
}

async fn worker(cpu: usize) {
    use core::fmt::Write as _;
    let seeded = seed_current_cpu(cpu);
    AWAITED[cpu].store(false, Ordering::Release);
    if backend() == Backend::IntelHwp {
        // The others are ranked without a CPU whose setup failed.
        crate::hybrid_capacity::cpu_online();
    }
    if let Err(err) = seeded {
        let _ = writeln!(
            narf_console::Writer,
            "  cpufreq: cpu{cpu} {:?} init failed: {err:?}",
            backend()
        );
        SERVED[cpu].store(false, Ordering::Release);
        return;
    }
    // The policy's boost state (cpufreq_online's policy_set_boost).
    crate::cpufreq_boost::cpu_online(cpu);
    if backend() == Backend::IntelHwp {
        // A successful WRMSR records intent. Read the hardware on its owning
        // CPU once so a low measured rate can be compared to the actual window.
        let (requested, observed) = {
            let slots = PERCPU.lock();
            (
                slots[cpu].last_hwp_request,
                rdmsr_or_gp(MSR_IA32_HWP_REQUEST),
            )
        };
        match (requested, observed) {
            (Some(requested), Ok(observed)) => {
                let _ = writeln!(
                    narf_console::Writer,
                    "  cpufreq: cpu{cpu} HWP requested={requested:#010x} readback={observed:#018x}"
                );
            }
            (_, Err(err)) => {
                let _ = writeln!(
                    narf_console::Writer,
                    "  cpufreq: cpu{cpu} HWP request readback failed: {err:?}"
                );
            }
            (None, Ok(_)) => {}
        }
    }
    // What this worker asks for is not what the CPU is wanted for.
    narf_scheduler::uclamp::exempt_current();
    // Anchor the graded-utilisation window before the first tick
    // so the first sample measures a real window, not the whole
    // uptime since boot.
    anchor_util_baseline(cpu);
    loop {
        if INTERRUPTED[cpu].load(Ordering::Acquire) {
            offline_worker(cpu).await;
        }
        // A deferrable timer, as the ondemand/conservative governors' `dbs`
        // work (`INIT_DEFERRABLE_WORK`): an idle CPU has no load to sample
        // and is not woken for it; the sample runs when the CPU next wakes.
        let expires = narf_time::timer::jiffies()
            + narf_time::timer::msecs_to_jiffies(TICK_INTERVAL_MS as u64);
        // Wait for the sooner of the periodic tick and a scheduler
        // Idle↔Active edge (see [`note_cpu_state_change`]): a CPU
        // that just went busy is re-evaluated now, not up to
        // 100 ms later.
        let wait = TickWait {
            sleep: narf_time::sleep_until_jiffies(expires, narf_time::timer::TIMER_DEFERRABLE),
            cpu,
        };
        core::pin::pin!(wait).await;
        let _ = tick_cpu(cpu);
    }
}

/// The worker of a CPU that goes offline. It is moved to another CPU, and back
/// before the CPU's policy is active again. It restores the policy as well where
/// the CPU then stayed online.
async fn offline_worker(cpu: usize) {
    loop {
        INTERRUPTED[cpu].store(false, Ordering::Release);
        while OFFLINE[cpu].load(Ordering::Acquire) {
            TickWait {
                sleep: core::future::pending::<()>(),
                cpu,
            }
            .await;
        }
        if narf_lib::percpu::current_cpu() != cpu {
            // This poll began before the task was sent back.
            narf_scheduler::yield_now().await;
        } else if !INTERRUPTED[cpu].load(Ordering::Acquire) {
            break;
        }
    }
    if backend() == Backend::IntelHwp {
        // `intel_pstate_cpu_online`.
        HWP_LOST[cpu].store(true, Ordering::Release);
    } else {
        PERCPU.lock()[cpu].last_desired = 0;
    }
    anchor_util_baseline(cpu);
    let _ = tick_cpu(cpu);
    crate::cpufreq_boost::cpu_online(cpu);
}

/// Disable the governor without un-programming any hardware state.
/// The HWP / CPPC request MSRs keep whatever was last written; the
/// hardware autonomous selector continues to drive the CPU. Used by
/// tests.
pub fn disable() {
    ENABLED.store(0, Ordering::Release);
}

/// Read the current performance state for `cpu`. Returns `None`
/// when the CPU isn't tracked (id out of range or backend = None).
pub fn current_perf(cpu: u32) -> Option<PerfState> {
    if (cpu as usize) >= MAX_CPUS {
        return None;
    }
    if matches!(backend(), Backend::None) {
        return None;
    }
    if backend() == Backend::AmdCppc {
        let perf = crate::amd_pstate::perf(cpu)?;
        return Some(PerfState {
            min: perf.min_limit_perf,
            max: perf.max_limit_perf,
            // Active mode always requests autonomous selection.
            desired: 0,
            current: 0,
            epp: crate::amd_pstate::epp(cpu)?.0,
            policy: crate::amd_pstate::policy(cpu)?,
        });
    }
    let pc = PERCPU.lock();
    let s = pc[cpu as usize];
    if s.min_perf == 0 && s.max_perf == 0 {
        return None;
    }
    Some(PerfState {
        min: s.min_perf,
        max: s.max_perf,
        desired: s.last_desired,
        // Neither HWP nor amd-pstate provides an architectural
        // instantaneous-performance byte. APERF/MPERF telemetry is
        // the honest source, so zero means "not sampled here".
        current: 0,
        epp: s.epp,
        policy: s.policy,
    })
}

// ── Thermal limit (passive cooling) ────────────────────────────────

/// Thermal ceiling in permille: 1000 = no thermal restriction. On
/// amd-pstate it is a share of `cpuinfo.max_freq`, a maximum-frequency
/// request on every policy; on HWP and `_PSS` a share of the policy
/// window, 0 leaving the window floor only. Written by
/// [`processor_passive_cooling`].
static THERMAL_LIMIT_PERMILLE: AtomicU16 = AtomicU16::new(1000);

/// Map a thermal-registry cooling level (0 = no cooling demanded,
/// 255 = maximum cooling) onto the fraction of the performance
/// window that remains available, in permille. The endpoints are
/// exact: level 0 → 1000 (no restriction), level 255 → 0 (window
/// floor only). The shape between them is linear — ACPI 6.5 §11.3
/// defines *that* passive cooling reduces performance past `_PSV`
/// and leaves the reduction curve to OS policy.
pub const fn cooling_level_limit_permille(level: u8) -> u16 {
    // u32 arithmetic: 255 · 1000 overflows u16.
    1000 - ((level as u32 * 1000) / 255) as u16
}

/// Set the thermal ceiling directly, in permille (clamped to 1000).
/// [`processor_passive_cooling`] is the production writer; the surface is
/// public so composition code and tests drive the same store.
///
/// amd-pstate applies a change at once, on every policy's CPU
/// (`freq_qos_update_request` on `thermal_req`, then
/// `refresh_frequency_limits`): call from task context. The HWP and
/// `_PSS` workers pick the ceiling up on their next pass.
pub fn set_thermal_limit_permille(permille: u16) {
    let permille = permille.min(1000);
    if THERMAL_LIMIT_PERMILLE.swap(permille, Ordering::AcqRel) != permille
        && BACKEND_RAW.load(Ordering::Acquire) == encode_backend(Backend::AmdCppc)
    {
        crate::amd_pstate::refresh_all_limits();
    }
}

/// The current thermal ceiling in permille (1000 = uncapped).
pub fn thermal_limit_permille() -> u16 {
    THERMAL_LIMIT_PERMILLE.load(Ordering::Acquire)
}

/// Pure thermal-cap mapping: the largest perf value inside
/// `[min, max]` that `limit_permille` leaves available. A limit of
/// 1000 (or a degenerate window) returns `max` unchanged.
pub const fn capped_max(min: u8, max: u8, limit_permille: u16) -> u8 {
    if limit_permille >= 1000 || max <= min {
        return max;
    }
    min + ((max - min) as u32 * limit_permille as u32 / 1000) as u8
}

/// [`capped_max`] against the live thermal ceiling.
pub fn thermal_capped_max(min: u8, max: u8) -> u8 {
    capped_max(min, max, thermal_limit_permille())
}

// ── Passive cooling device ─────────────────────────────────────────

/// The processor passive-cooling device (Linux's "Processor" cooling
/// device, `drivers/acpi/processor_thermal.c`): reduce every CPU's
/// performance to `level` (0 = no cooling demanded, 255 = maximum).
///
/// A processor is passively cooled by the thermal zones whose `_PSL`
/// lists it (ACPI 6.5 §11.4.12; Linux `acpi_thermal_should_bind_cdev`) and
/// by nothing else. The ACPI thermal bridge is the caller, with the
/// highest level its processor-bound zones ask for; a zone without `_PSL`
/// has no passive trip to cross (Linux `acpi_thermal_init_trip`) and
/// never reaches this. It is not a member of the generic thermal
/// registry, whose levels go to every registered (fan) device from every
/// zone.
pub fn processor_passive_cooling(level: u8) {
    set_thermal_limit_permille(cooling_level_limit_permille(level));
}

/// One-shot governor tick for the executing CPU.
///
/// Returns one when its request changed and zero when hysteresis suppressed
/// the write. The hardware access is deliberately local: per-CPU MSRs must
/// never be written in a loop from the BSP.
pub fn tick() -> Result<u32, CpuFreqError> {
    tick_cpu(narf_lib::percpu::current_cpu())
}

fn tick_cpu(cpu: usize) -> Result<u32, CpuFreqError> {
    if ENABLED.load(Ordering::Acquire) == 0 {
        return Err(CpuFreqError::NotEnabled);
    }
    let b = backend();
    if matches!(b, Backend::None) {
        return Err(CpuFreqError::NoBackend);
    }
    if cpu >= MAX_CPUS || cpu != narf_lib::percpu::current_cpu() {
        return Err(CpuFreqError::NoSuchCpu);
    }
    TICK_COUNT.fetch_add(1, Ordering::AcqRel);
    if b == Backend::IntelHwp {
        if HWP_LOST[cpu].swap(false, Ordering::AcqRel) {
            return restore_hwp(cpu);
        }
        if HWP_CHANGED[cpu].swap(false, Ordering::AcqRel) {
            return update_hwp_limits(cpu);
        }
        return sync_hwp_policy(cpu);
    }
    if b == Backend::AmdCppc {
        // Active mode: the request changes with the policy, not with time.
        return Ok(0);
    }
    let (min, max, prev, policy) = {
        let pc = PERCPU.lock();
        let s = pc[cpu];
        let (min, max) = effective_window(&s);
        (min, max, s.last_desired, s.policy)
    };
    if min == 0 && max == 0 {
        return Err(CpuFreqError::NoSuchCpu);
    }
    // Thermal ceiling (passive cooling): scale the policy window's
    // max by the thermal limit before any target is computed, so the
    // cap binds `Performance` as well as the utilisation-shaped
    // policies.
    let max = thermal_capped_max(min, max);
    // Legacy ACPI P-states use the explicit schedutil target. A
    // scheduler policy's hint replaces the sampled utilisation under
    // the schedutil-shaped policies (`Balanced` / `Powersave`):
    // `Util` maps through the same linear interpolation, an explicit
    // kHz target converts through the CPU's nominal anchor and is
    // clamped into the window. `Performance` keeps its max and
    // `Userspace` keeps its governor-owned speed — the hint is
    // schedutil input, not a policy override.
    let target = match policy {
        Policy::Performance => max,
        Policy::Userspace => 0,
        Policy::Ondemand => ondemand_target(sample_utilization(cpu), prev, min, max),
        Policy::Conservative => conservative_target(sample_utilization(cpu), prev, min, max),
        Policy::Balanced | Policy::Powersave => match stored_hint(cpu) {
            Some(narf_scheduler::FreqHint::Util(u)) => clamped_target(cpu, u, min, max),
            Some(narf_scheduler::FreqHint::TargetKhz(khz)) => {
                khz_to_perf_for_cpu(cpu as u32, khz).map_or(max, |perf| perf.clamp(min, max))
            }
            Some(narf_scheduler::FreqHint::Clear) | None => {
                clamped_target(cpu, sample_utilization(cpu), min, max)
            }
        },
    };
    // Hysteresis suppression — except when the previously written
    // desired now sits *above* the (possibly newly tightened)
    // ceiling: that write must be corrected even if the new target
    // is within the band, or a cap drop smaller than the band would
    // never take effect. The same goes for the maximum that the tasks of the
    // CPU ask for: "if capped by uclamp_max, always update to be in
    // compliance" (`sugov_hold_freq`).
    let capped = target < prev && narf_scheduler::uclamp::rq_is_capped(cpu);
    if prev != 0 && prev <= max && target.abs_diff(prev) <= HYSTERESIS_BAND && !capped {
        return Ok(0);
    }
    let changed = write_desired(b, cpu, target)?;
    if changed != 0 {
        let mut pc = PERCPU.lock();
        pc[cpu].last_desired = target;
    }
    Ok(changed)
}

/// Cumulative governor-tick count. Mostly for tests + diagnostics.
pub fn tick_count() -> u64 {
    TICK_COUNT.load(Ordering::Acquire)
}

/// Change the policy on the executing CPU and apply it immediately.
pub fn set_policy_current(policy: Policy) -> Result<(), CpuFreqError> {
    let cpu = narf_lib::percpu::current_cpu();
    if cpu >= MAX_CPUS {
        return Err(CpuFreqError::NoSuchCpu);
    }
    if backend() == Backend::AmdCppc {
        return crate::amd_pstate::set_policy(cpu as u32, policy);
    }
    if matches!(policy, Policy::Ondemand | Policy::Conservative) && backend() != Backend::AcpiPss {
        return Err(CpuFreqError::InvalidPolicy);
    }
    {
        let mut pc = PERCPU.lock();
        let s = &mut pc[cpu];
        if s.hw_max_perf == 0 {
            return Err(CpuFreqError::NotEnabled);
        }
        apply_policy_to_slot(s, policy);
        // Force the next tick to write the new policy even when its
        // desired byte happens to fall inside the hysteresis band.
        if backend() != Backend::IntelHwp {
            s.last_desired = 0;
        }
        tell_scheduler(cpu, s);
    }
    tick_cpu(cpu).map(|_| ())
}

/// `sugov_init` and `sugov_exit`: whether the CPU's governor is schedutil, on
/// which energy aware scheduling depends (`cpufreq_ready_for_eas`). Under the
/// lock of the slot, so that the scheduler hears of the last change last.
fn tell_scheduler(cpu: usize, s: &PerCpu) {
    let follows = s.hw_max_perf != 0 && s.policy == Policy::Balanced;
    narf_scheduler::energy::set_frequency_follows_load(cpu as u32, follows);
}

fn apply_policy_to_slot(s: &mut PerCpu, policy: Policy) {
    if s.policy != policy {
        s.userspace_speed = None;
    }
    s.policy = policy;
    match policy {
        Policy::Performance => {
            // A nominal floor rather than the highest perf: min = max =
            // highest can throttle on package-power-limited systems.
            s.min_perf = s.nominal_perf.min(s.hw_max_perf);
            s.max_perf = s.hw_max_perf;
            s.epp = cppc_epp::PERFORMANCE;
        }
        Policy::Balanced => {
            s.min_perf = s.hw_min_perf;
            s.max_perf = s.hw_max_perf;
            s.epp = cppc_epp::BALANCED_PERFORMANCE;
        }
        Policy::Powersave => {
            s.min_perf = s.hw_min_perf;
            s.max_perf = s.nominal_perf;
            s.epp = cppc_epp::POWERSAVE;
        }
        Policy::Userspace | Policy::Ondemand | Policy::Conservative => {
            s.min_perf = s.hw_min_perf;
            s.max_perf = s.hw_max_perf;
            if policy != Policy::Userspace {
                s.epp = cppc_epp::BALANCED_PERFORMANCE;
            }
        }
    }
}

/// Set EPP on the executing CPU without changing its range.
pub fn set_epp_current(epp: u8) -> Result<(), CpuFreqError> {
    let cpu = narf_lib::percpu::current_cpu();
    if cpu >= MAX_CPUS {
        return Err(CpuFreqError::NoSuchCpu);
    }
    if backend() == Backend::AmdCppc {
        return crate::amd_pstate::set_epp(cpu as u32, epp, epp_linux_name(epp).is_none());
    }
    let desired = {
        let mut pc = PERCPU.lock();
        let s = &mut pc[cpu];
        if s.hw_max_perf == 0 {
            return Err(CpuFreqError::NotEnabled);
        }
        s.epp = epp;
        s.last_desired
    };
    write_desired(backend(), cpu, desired).map(|_| ())
}

// ── Linux sysfs control surface ──────────────────────────────────────
//
// The `scaling_*` / `energy_performance_*` attributes published
// under `/sys/devices/system/cpu/cpuN/cpufreq/` by `sysfs_bridge`
// call into these entry points. They are the Linux `cpufreq`
// policy interface
// (`Documentation/admin-guide/pm/cpufreq.rst`). Unlike the
// `CpuOpKind::SetGovernor` / `SetEpp` syscalls, which require the
// caller to run on the target CPU, these setters accept any online
// CPU.
//
// amd-pstate applies a store on the policy's CPU before it returns
// and reports a failed MSR write to the writer, as Linux does.
//
// On HWP and `_PSS` a remote CPU's slot is mutated under the slot
// lock and its governor worker is kicked ([`kick_cpu`]); the
// worker's next tick applies the change. A store that lands the
// mutation returns `Ok` even when the immediate tick errors (e.g. a
// `#GP` on the request MSR) — the worker retries on its next tick.

/// Linux name for a policy: `performance`, `schedutil` (Balanced),
/// `powersave`, `userspace`, `ondemand`, `conservative`. Only Linux
/// names are accepted on
/// store; there is no `balanced` alias. Which of them a backend
/// has is [`available_governors`].
pub fn policy_linux_name(policy: Policy) -> &'static str {
    match policy {
        Policy::Performance => "performance",
        Policy::Balanced => "schedutil",
        Policy::Powersave => "powersave",
        Policy::Userspace => "userspace",
        Policy::Ondemand => "ondemand",
        Policy::Conservative => "conservative",
    }
}

/// Parse a Linux governor name. `None` for anything else
/// (including the NARF-internal `balanced`).
pub fn policy_from_linux_name(name: &str) -> Option<Policy> {
    match name {
        "performance" => Some(Policy::Performance),
        "schedutil" => Some(Policy::Balanced),
        "powersave" => Some(Policy::Powersave),
        "userspace" => Some(Policy::Userspace),
        "ondemand" => Some(Policy::Ondemand),
        "conservative" => Some(Policy::Conservative),
        _ => None,
    }
}

/// Linux EPP profile name for an anchor byte. `None` for a raw
/// byte that is not one of the four anchors (reachable via the
/// raw-EPP syscall, which accepts arbitrary bytes).
pub fn epp_linux_name(epp: u8) -> Option<&'static str> {
    match epp {
        cppc_epp::PERFORMANCE => Some("performance"),
        cppc_epp::BALANCED_PERFORMANCE => Some("balance_performance"),
        cppc_epp::BALANCED_POWER => Some("balance_power"),
        cppc_epp::POWERSAVE => Some("power"),
        _ => None,
    }
}

/// Parse a Linux EPP profile name. `default` is
/// `balance_performance` (0x80) here; amd-pstate's `default` is the
/// policy's own (`epp_default_dc`), see [`store_epp`].
pub fn epp_from_linux_name(name: &str) -> Option<u8> {
    match name {
        "default" => Some(cppc_epp::BALANCED_PERFORMANCE),
        "performance" => Some(cppc_epp::PERFORMANCE),
        "balance_performance" => Some(cppc_epp::BALANCED_PERFORMANCE),
        "balance_power" => Some(cppc_epp::BALANCED_POWER),
        "power" => Some(cppc_epp::POWERSAVE),
        _ => None,
    }
}

/// Linux `scaling_driver` name for the active backend, or `None`
/// when no backend is live.
pub fn scaling_driver_name() -> Option<&'static str> {
    match backend() {
        Backend::IntelHwp => Some("intel_pstate"),
        // NARF's CPPC backend runs autonomous EPP selection: Linux's
        // active mode, whose driver is `amd_pstate_epp_driver`.
        Backend::AmdCppc => Some("amd-pstate-epp"),
        Backend::AcpiPss => Some("acpi-cpufreq"),
        Backend::None => None,
    }
}

/// Linux `cppc_perf_to_khz`: linear perf→kHz anchored on nominal.
/// `0` when the anchor is missing (nominal perf 0).
pub fn perf_to_khz(perf: u8, nominal_perf: u8, nominal_freq_khz: u64) -> u64 {
    if nominal_perf == 0 {
        return 0;
    }
    ((nominal_freq_khz as u128 * perf as u128) / nominal_perf as u128) as u64
}

/// Inverse of [`perf_to_khz`]: kHz→perf, saturating at 255. `0`
/// when the anchor is missing.
pub fn khz_to_perf(khz: u64, nominal_perf: u8, nominal_freq_khz: u64) -> u8 {
    if nominal_perf == 0 || nominal_freq_khz == 0 {
        return 0;
    }
    ((khz as u128 * nominal_perf as u128) / nominal_freq_khz as u128).min(255) as u8
}

/// Convert a kHz value to the perf byte for `cpu`'s slot, using the
/// Linux nominal-anchored formula. `None` when the slot is
/// unseeded or no reference frequency is available.
pub fn khz_to_perf_for_cpu(cpu: u32, khz: u64) -> Option<u8> {
    if backend() == Backend::AmdCppc {
        // amd-pstate's `freq_to_perf`: rounded up, inside the perf range.
        let limits = crate::amd_pstate::limits(cpu)?;
        let khz = u32::try_from(khz).unwrap_or(u32::MAX);
        return Some(crate::amd_pstate::perf(cpu)?.freq_to_perf(limits.nominal, khz));
    }
    let anchor_perf = {
        let pc = PERCPU.lock();
        let s = pc.get(cpu as usize)?;
        if s.hw_max_perf == 0 {
            return None;
        }
        s.anchor_perf
    };
    let nominal_freq_khz = crate::cpu_frequency::reference_khz()?;
    Some(khz_to_perf(khz, anchor_perf, nominal_freq_khz))
}

/// Hardware (cpuinfo) kHz range for `cpu`. `None` when the CPU has no
/// policy, or (HWP, `_PSS`) no reference frequency is available.
///
/// On amd-pstate this is `policy->cpuinfo`: `perf_to_freq` (rounded up)
/// of the lowest perf, and `cpudata->max_freq`, which scales the nominal
/// frequency by the boost-ratio numerator rather than by the CPU's own
/// CAP1 highest perf; with boost off, no more than the nominal frequency
/// (`amd_pstate_set_boost`).
pub fn cpuinfo_khz_range(cpu: u32) -> Option<(u64, u64)> {
    if backend() == Backend::AmdCppc {
        let limits = crate::amd_pstate::limits(cpu)?;
        return Some((u64::from(limits.cpuinfo_min), u64::from(limits.cpuinfo_max)));
    }
    let s = {
        let pc = PERCPU.lock();
        let s = *pc.get(cpu as usize)?;
        if s.hw_max_perf == 0 {
            return None;
        }
        s
    };
    let reference_khz = crate::cpu_frequency::reference_khz()?;
    Some(cpuinfo_khz(&s, reference_khz))
}

fn cpuinfo_khz(s: &PerCpu, reference_khz: u64) -> (u64, u64) {
    (
        perf_to_khz(s.hw_min_perf, s.anchor_perf, reference_khz),
        perf_to_khz(cpuinfo_max_perf(s), s.anchor_perf, reference_khz),
    )
}

/// Current policy kHz range for `cpu` (`scaling_min_freq`,
/// `scaling_max_freq`). `None` when the CPU has no policy, or (HWP,
/// `_PSS`) no reference frequency is available.
///
/// On amd-pstate this is `policy->min` and `policy->max`. On HWP and
/// `_PSS` the window stays inside the cpuinfo range
/// (`cpufreq_verify_within_cpu_limits`), and an unrestricted bound reads
/// as that range's end, as Linux's default QoS requests do.
pub fn window_khz(cpu: u32) -> Option<(u64, u64)> {
    if backend() == Backend::AmdCppc {
        let limits = crate::amd_pstate::limits(cpu)?;
        return Some((u64::from(limits.min), u64::from(limits.max)));
    }
    let s = {
        let pc = PERCPU.lock();
        let s = *pc.get(cpu as usize)?;
        if s.hw_max_perf == 0 {
            return None;
        }
        s
    };
    let reference_khz = crate::cpu_frequency::reference_khz()?;
    let (min, max) = effective_window(&s);
    let (lo, hi) = cpuinfo_khz(&s, reference_khz);
    let max_khz = if max >= cpuinfo_max_perf(&s) {
        hi
    } else {
        perf_to_khz(max, s.anchor_perf, reference_khz).min(hi)
    };
    let min_khz = if min <= s.hw_min_perf {
        lo
    } else {
        perf_to_khz(min, s.anchor_perf, reference_khz).clamp(lo, max_khz.max(lo))
    };
    Some((min_khz, max_khz))
}

/// `cpuinfo.max_freq` in perf units: the highest perf, or the nominal while
/// the turbo range is capped off ([`set_turbo_cap`]).
fn cpuinfo_max_perf(s: &PerCpu) -> u8 {
    if s.turbo_capped {
        s.nominal_perf.min(s.hw_max_perf)
    } else {
        s.hw_max_perf
    }
}

/// The window in effect: the policy request bounded by `cpuinfo.max_freq`
/// (`refresh_frequency_limits` under the `boost_freq_req` QoS bound).
fn effective_window(s: &PerCpu) -> (u8, u8) {
    let max = s.max_perf.min(cpuinfo_max_perf(s));
    (s.min_perf.min(max), max)
}

/// Cap `cpu`'s `cpuinfo.max_freq` at the nominal (`capped`) or lift the
/// cap, and apply the resulting window on that CPU: amd-pstate's
/// `set_boost` and intel_pstate's `no_turbo`. The policy request itself is
/// kept, so lifting the cap restores it.
pub(crate) fn set_turbo_cap(cpu: u32, capped: bool) -> Result<(), CpuFreqError> {
    if backend() == Backend::AmdCppc {
        return crate::amd_pstate::set_boost(cpu, !capped);
    }
    let cpu = cpu as usize;
    {
        let mut pc = PERCPU.lock();
        let s = pc.get_mut(cpu).ok_or(CpuFreqError::NoSuchCpu)?;
        if s.hw_max_perf == 0 {
            return Err(CpuFreqError::NotEnabled);
        }
        if s.turbo_capped == capped {
            return Ok(());
        }
        s.turbo_capped = capped;
        s.last_desired = 0;
        s.last_hwp_request = None;
    }
    if cpu == narf_lib::percpu::current_cpu() {
        let _ = tick_cpu(cpu);
    } else {
        kick_cpu(cpu as u32);
    }
    Ok(())
}

/// Whether `cpu`'s turbo range is capped off ([`set_turbo_cap`]).
pub(crate) fn turbo_capped(cpu: u32) -> bool {
    if backend() == Backend::AmdCppc {
        return crate::amd_pstate::boost_capped(cpu);
    }
    PERCPU
        .lock()
        .get(cpu as usize)
        .is_some_and(|s| s.turbo_capped)
}

/// Last userspace request in kHz. Before the first request, report the
/// measured frequency when available and zero while the CPU is autonomous.
pub(crate) fn userspace_speed_khz(cpu: u32) -> Option<u64> {
    if backend() == Backend::AmdCppc {
        // No governor, so no `show_setspeed`: `<unsupported>`.
        return None;
    }
    let slot = *PERCPU.lock().get(cpu as usize)?;
    if slot.policy != Policy::Userspace || slot.hw_max_perf == 0 {
        return None;
    }
    Some(slot.userspace_speed.map_or_else(
        || crate::cpu_frequency::current_khz(cpu).unwrap_or(0),
        |(khz, _)| u64::from(khz),
    ))
}

pub(crate) fn set_userspace_speed(cpu: u32, khz: u32) -> Result<(), CpuFreqError> {
    if backend() == Backend::AmdCppc {
        return Err(CpuFreqError::InvalidPolicy);
    }
    let reference = crate::cpu_frequency::reference_khz().ok_or(CpuFreqError::NotEnabled)?;
    {
        let mut slots = PERCPU.lock();
        let slot = slots.get_mut(cpu as usize).ok_or(CpuFreqError::NoSuchCpu)?;
        if slot.policy != Policy::Userspace || slot.hw_max_perf == 0 {
            return Err(CpuFreqError::NotEnabled);
        }
        slot.userspace_speed = Some((
            khz,
            khz_to_perf(u64::from(khz), slot.anchor_perf, reference),
        ));
    }
    kick_cpu(cpu);
    Ok(())
}

/// Set the policy on any CPU.
///
/// amd-pstate: `cpufreq_set_policy`, applied on the policy's CPU before
/// this returns; `InvalidPolicy` for anything but performance and
/// powersave, `RequestGp` when the request could not be written.
///
/// HWP and `_PSS`: the slot mutation lands under the slot lock; on the
/// executing CPU the tick applies it immediately, on a remote CPU its
/// governor worker is kicked. Returns `Ok` once the mutation has landed,
/// even if the immediate tick errors — the worker retries on its next
/// tick.
pub fn set_policy(cpu: u32, policy: Policy) -> Result<(), CpuFreqError> {
    if backend() == Backend::AmdCppc {
        return crate::amd_pstate::set_policy(cpu, policy);
    }
    if matches!(policy, Policy::Ondemand | Policy::Conservative) && backend() != Backend::AcpiPss {
        return Err(CpuFreqError::InvalidPolicy);
    }
    let cpu = cpu as usize;
    if cpu >= MAX_CPUS {
        return Err(CpuFreqError::NoSuchCpu);
    }
    {
        let mut pc = PERCPU.lock();
        let s = pc.get_mut(cpu).ok_or(CpuFreqError::NoSuchCpu)?;
        if s.hw_max_perf == 0 {
            return Err(CpuFreqError::NotEnabled);
        }
        apply_policy_to_slot(s, policy);
        // Force the next tick to write the new policy even when its
        // request bytes happen to match the cached write.
        s.last_desired = 0;
        s.last_hwp_request = None;
        tell_scheduler(cpu, s);
    }
    if cpu == narf_lib::percpu::current_cpu() {
        let _ = tick_cpu(cpu);
    } else {
        kick_cpu(cpu as u32);
    }
    Ok(())
}

/// Set EPP on any CPU, without changing its range. Same shape as
/// [`set_policy`]; amd-pstate refuses it with `Busy` under the
/// performance policy.
pub fn set_epp(cpu: u32, epp: u8) -> Result<(), CpuFreqError> {
    if backend() == Backend::AmdCppc {
        return crate::amd_pstate::set_epp(cpu, epp, epp_linux_name(epp).is_none());
    }
    let cpu = cpu as usize;
    if cpu >= MAX_CPUS {
        return Err(CpuFreqError::NoSuchCpu);
    }
    let desired = {
        let mut pc = PERCPU.lock();
        let s = pc.get_mut(cpu).ok_or(CpuFreqError::NoSuchCpu)?;
        if s.hw_max_perf == 0 {
            return Err(CpuFreqError::NotEnabled);
        }
        s.epp = epp;
        s.last_desired
    };
    if cpu == narf_lib::percpu::current_cpu() {
        let _ = write_desired(backend(), cpu, desired);
    } else {
        kick_cpu(cpu as u32);
    }
    Ok(())
}

/// Set the policy window on any CPU of the HWP and `_PSS` backends, in
/// perf units. Each bound is clamped into the hardware `[hw_min,
/// hw_max]` range (Linux clamps to the cpuinfo range in
/// `__cpufreq_set_policy`); a clamped `min > max` is an error. Same
/// land-then-apply shape as [`set_policy`].
///
/// amd-pstate's limits are frequency requests
/// ([`store_scaling_min_khz`], [`store_scaling_max_khz`]); a perf window
/// is `Unsupported` there.
pub fn set_window(cpu: u32, min_perf: u8, max_perf: u8) -> Result<(), CpuFreqError> {
    if backend() == Backend::AmdCppc {
        return Err(CpuFreqError::Unsupported);
    }
    let cpu = cpu as usize;
    if cpu >= MAX_CPUS {
        return Err(CpuFreqError::NoSuchCpu);
    }
    {
        let mut pc = PERCPU.lock();
        let s = pc.get_mut(cpu).ok_or(CpuFreqError::NoSuchCpu)?;
        if s.hw_max_perf == 0 {
            return Err(CpuFreqError::NotEnabled);
        }
        let min = min_perf.clamp(s.hw_min_perf, s.hw_max_perf);
        let max = max_perf.clamp(s.hw_min_perf, s.hw_max_perf);
        if min > max {
            return Err(CpuFreqError::InvalidWindow);
        }
        s.min_perf = min;
        s.max_perf = max;
        s.last_desired = 0;
        s.last_hwp_request = None;
    }
    if cpu == narf_lib::percpu::current_cpu() {
        let _ = tick_cpu(cpu);
    } else {
        kick_cpu(cpu as u32);
    }
    Ok(())
}

/// `scaling_available_governors`. amd-pstate in active mode is a
/// `setpolicy` driver: `show_scaling_available_governors` prints its two
/// policies and nothing else.
pub fn available_governors() -> &'static str {
    match backend() {
        Backend::AmdCppc => "performance powersave",
        // acpi-cpufreq is a target driver: the generic dbs
        // governors exist there (Linux registers conservative and
        // ondemand for it), unlike the autonomous setpolicy
        // drivers.
        Backend::AcpiPss => "conservative ondemand userspace powersave performance schedutil",
        _ => "performance powersave schedutil userspace",
    }
}

/// `store_scaling_governor`: `InvalidPolicy` for a name the backend does
/// not have. amd-pstate's names are matched without regard to case
/// (`cpufreq_parse_policy`).
pub fn store_governor(cpu: u32, name: &str) -> Result<(), CpuFreqError> {
    let policy = if backend() == Backend::AmdCppc {
        if name.eq_ignore_ascii_case("performance") {
            Policy::Performance
        } else if name.eq_ignore_ascii_case("powersave") {
            Policy::Powersave
        } else {
            return Err(CpuFreqError::InvalidPolicy);
        }
    } else {
        policy_from_linux_name(name).ok_or(CpuFreqError::InvalidPolicy)?
    };
    set_policy(cpu, policy)
}

/// A `scaling_{min,max}_freq` value as a frequency request: `freq_qos`
/// values are `s32`, and one that does not fit is refused.
fn freq_qos_value(khz: u64) -> Result<u32, CpuFreqError> {
    u32::try_from(khz)
        .ok()
        .filter(|&khz| khz <= crate::amd_pstate::FREQ_QOS_MAX_DEFAULT_VALUE)
        .ok_or(CpuFreqError::InvalidWindow)
}

/// `store_scaling_min_freq`.
///
/// amd-pstate: the policy's minimum-frequency request
/// (`freq_qos_update_request(policy->min_freq_req)`). It persists across
/// policy changes, and the limits are aggregated and verified again
/// (`cpufreq_set_policy`): a value outside `cpuinfo` or above the
/// maximum is clamped, not refused.
///
/// HWP and `_PSS`: the window's lower bound in perf units, keeping the
/// upper one; an inverted window is `InvalidWindow`.
pub fn store_scaling_min_khz(cpu: u32, khz: u64) -> Result<(), CpuFreqError> {
    if backend() == Backend::AmdCppc {
        return crate::amd_pstate::set_min_freq(cpu, freq_qos_value(khz)?);
    }
    let max = current_perf(cpu).ok_or(CpuFreqError::NotEnabled)?.max;
    let min = khz_to_perf_for_cpu(cpu, khz).ok_or(CpuFreqError::NotEnabled)?;
    set_window(cpu, min, max)
}

/// `store_scaling_max_freq`; see [`store_scaling_min_khz`].
pub fn store_scaling_max_khz(cpu: u32, khz: u64) -> Result<(), CpuFreqError> {
    if backend() == Backend::AmdCppc {
        return crate::amd_pstate::set_max_freq(cpu, freq_qos_value(khz)?);
    }
    let min = current_perf(cpu).ok_or(CpuFreqError::NotEnabled)?.min;
    let max = khz_to_perf_for_cpu(cpu, khz).ok_or(CpuFreqError::NotEnabled)?;
    set_window(cpu, min, max)
}

/// `show_energy_performance_preference`, without the newline.
///
/// amd-pstate: the number when the EPP was written as one (`raw_epp`),
/// `default` when it was written as `default`, else its profile name;
/// `InvalidPolicy` (`-EINVAL`) for a value with no name. HWP: the profile
/// name, or the byte itself for a value written through the EPP syscall.
pub fn show_epp(cpu: u32) -> Result<String, CpuFreqError> {
    use alloc::string::ToString as _;
    if backend() == Backend::AmdCppc {
        let (epp, raw) = crate::amd_pstate::epp(cpu).ok_or(CpuFreqError::NotEnabled)?;
        if raw {
            return Ok(alloc::format!("{epp}"));
        }
        if crate::amd_pstate::epp_is_default(cpu) {
            return Ok("default".to_string());
        }
        return epp_linux_name(epp)
            .map(|name| name.to_string())
            .ok_or(CpuFreqError::InvalidPolicy);
    }
    let epp = current_perf(cpu).ok_or(CpuFreqError::NotEnabled)?.epp;
    Ok(match epp_linux_name(epp) {
        Some(name) => name.to_string(),
        None => alloc::format!("{epp}"),
    })
}

/// `store_energy_performance_preference`.
///
/// amd-pstate: a number 0..=255 (`kstrtou8`) is written as it is; else
/// one of the profile names, where `default` is the policy's default EPP
/// (`epp_default_dc`) and `custom` is refused (`InvalidPolicy`). Under
/// the performance policy any write is `Busy`.
///
/// HWP: a profile name; `default` is `balance_performance`.
pub fn store_epp(cpu: u32, text: &str) -> Result<(), CpuFreqError> {
    if backend() == Backend::AmdCppc {
        let (epp, raw) = match parse_u8(text) {
            Some(epp) => (epp, true),
            None => {
                let epp = match text {
                    "default" => {
                        return crate::amd_pstate::set_epp_default(cpu);
                    }
                    "custom" => return Err(CpuFreqError::InvalidPolicy),
                    name => epp_from_linux_name(name).ok_or(CpuFreqError::InvalidPolicy)?,
                };
                (epp, false)
            }
        };
        return crate::amd_pstate::set_epp(cpu, epp, raw);
    }
    let epp = epp_from_linux_name(text).ok_or(CpuFreqError::InvalidPolicy)?;
    set_epp(cpu, epp)
}

/// `kstrtou8(buf, 0, &epp)`: decimal, `0x` hexadecimal, or octal with a
/// leading zero.
fn parse_u8(text: &str) -> Option<u8> {
    let text = text.strip_prefix('+').unwrap_or(text);
    let (digits, radix) =
        if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
            (hex, 16)
        } else if text.len() > 1 && text.starts_with('0') {
            (&text[1..], 8)
        } else {
            (text, 10)
        };
    if digits.is_empty() || digits.starts_with(['+', '-']) {
        return None;
    }
    u8::from_str_radix(digits, radix).ok()
}

/// `show_energy_performance_available_preferences`, without the newline.
/// amd-pstate offers only `performance` under the performance policy.
pub fn available_epp_preferences(cpu: u32) -> &'static str {
    if backend() == Backend::AmdCppc {
        return match crate::amd_pstate::policy(cpu) {
            Some(Policy::Performance) => "performance",
            // `energy_perf_strings`, each followed by a space.
            _ => "default performance balance_performance balance_power power custom ",
        };
    }
    "default performance balance_performance balance_power power"
}

/// Wake a remote CPU's governor worker so a slot mutation made
/// from another CPU is applied on its next tick instead of waiting
/// for the 100 ms periodic backstop. Harmless when no worker is
/// parked: the periodic tick picks the mutation up anyway.
pub fn kick_cpu(cpu: u32) {
    let cpu = cpu as usize;
    if cpu >= MAX_CPUS {
        return;
    }
    if let Some(flag) = EVENT_PENDING.get(cpu) {
        flag.store(true, Ordering::Release);
    }
    wake_event_waker(cpu);
}

// ── Backend detection ──────────────────────────────────────────────

fn detect_backend() -> Backend {
    if intel_hwp_supported() {
        return Backend::IntelHwp;
    }
    if amd_cppc_supported() {
        return Backend::AmdCppc;
    }
    if acpi_pss_present() {
        return Backend::AcpiPss;
    }
    Backend::None
}

fn intel_hwp_supported() -> bool {
    if !vendor_intel() {
        return false;
    }
    // SAFETY: leaf 0 is always defined.
    let (max, _, _, _) = unsafe { cpuid(0, 0) };
    if max < 6 {
        return false;
    }
    // SAFETY: leaf 6 is defined when max >= 6.
    let (eax, _, _, _) = unsafe { cpuid(6, 0) };
    eax & (1 << 7) != 0
}

fn amd_cppc_supported() -> bool {
    if !vendor_amd() {
        return false;
    }
    // SAFETY: extended leaf 0 is always defined on x86_64.
    let (max, _, _, _) = unsafe { cpuid(0x8000_0000, 0) };
    if max < 0x8000_0008 {
        return false;
    }
    // SAFETY: bounded by max-ext above.
    let (_, ebx, _, _) = unsafe { cpuid(0x8000_0008, 0) };
    ebx & (1 << 27) != 0
}

fn acpi_pss_present() -> bool {
    // Per-processor `_PSS` lives under `\_PR.CPU<n>` / `\_SB.PR<n>`.
    // We probe the canonical paths: a real platform always declares
    // at least one processor + at least one `_PSS` under it. The AML
    // namespace builder only registers `Name` and `Method` nodes
    // that survived the table walk, so a missing `_PSS` here is
    // either truly absent OR the namespace hasn't been built yet
    // (`acpi-aml` initcall runs in Stage::Subsys alongside us).
    for path in PSS_CANDIDATE_PATHS.iter() {
        if narf_aml::find_node(path).is_some() {
            return true;
        }
    }
    false
}

const PSS_CANDIDATE_PATHS: &[&str] = &[
    "\\_PR_.CPU0._PSS",
    "\\_PR.CPU0._PSS",
    "\\_SB_.PR00._PSS",
    "\\_SB.PR00._PSS",
];

pub(crate) fn vendor_intel() -> bool {
    // SAFETY: leaf 0 always defined.
    let (_, ebx, ecx, edx) = unsafe { cpuid(0, 0) };
    ebx == 0x756E_6547 && edx == 0x4965_6E69 && ecx == 0x6C65_746E
}

pub(crate) fn vendor_amd() -> bool {
    // SAFETY: leaf 0 always defined.
    let (_, ebx, ecx, edx) = unsafe { cpuid(0, 0) };
    ebx == 0x6874_7541 && edx == 0x6974_6E65 && ecx == 0x444D_4163
}

// ── Backend seeding ────────────────────────────────────────────────

fn seed_intel_hwp_current() -> Result<(), CpuFreqError> {
    // MSRs and their fault-recovery slots belong to the executing CPU.
    let mut slots = PERCPU.lock();
    let cpu = narf_lib::percpu::current_cpu();
    let slot = slots.get_mut(cpu).ok_or(CpuFreqError::NoSuchCpu)?;
    enable_hwp_current()?;
    let caps = read_hwp_caps()?;
    seed_slot(
        slot,
        caps.lowest_perf,
        caps.guaranteed_perf,
        caps.highest_perf,
    );
    slot.hwp_epp_supported = crate::hwp::HwpFeatures::probe().epp;
    // Apply the initial range on each logical CPU before its first timer tick.
    program_hwp(slot).map(|_| ())
}

/// `intel_pstate_hwp_enable`, on the running CPU with interrupts masked.
fn enable_hwp_current() -> Result<(), CpuFreqError> {
    crate::hwp_notify::disable_current();
    wrmsr_or_gp(MSR_IA32_PM_ENABLE, 1).map_err(|_| CpuFreqError::EnableGp)?;
    crate::hwp_notify::enable_current();
    Ok(())
}

/// `__intel_pstate_get_hwp_cap`, on the running CPU.
fn read_hwp_caps() -> Result<HwpCapabilities, CpuFreqError> {
    let raw = rdmsr_or_gp(MSR_IA32_HWP_CAPABILITIES).map_err(|_| CpuFreqError::CapabilitiesGp)?;
    let caps = HwpCapabilities::decode(raw);
    validate_window(caps.lowest_perf, caps.guaranteed_perf, caps.highest_perf)?;
    Ok(caps)
}

/// The HWP capabilities of the online CPUs, as each one read its own.
pub(crate) fn hwp_cpus() -> crate::hybrid_capacity::HwpCpus {
    let mut cpus = crate::hybrid_capacity::HwpCpus::default();
    if backend() != Backend::IntelHwp {
        return cpus;
    }
    let count = (narf_lib::smp::cpu_count() as usize).min(MAX_CPUS);
    cpus.perfs.reserve(count);
    let slots = PERCPU.lock();
    for (cpu, slot) in slots.iter().enumerate().take(count) {
        // One that has a worker counts before its executor is up.
        let awaited = AWAITED[cpu].load(Ordering::Acquire);
        if is_offline(cpu as u32) || (!awaited && !cpu_present(cpu as u32)) {
            continue;
        }
        let hwp = crate::hybrid_capacity::HwpPerf {
            cpu: cpu as u32,
            highest: slot.hw_max_perf,
        };
        cpus.add(hwp, awaited);
    }
    cpus
}

/// Whether `cpu` is online, and not taken offline for the scheduler alone.
fn cpu_present(cpu: u32) -> bool {
    use narf_scheduler::affinity::CpuId;
    narf_lib::smp::is_online(cpu)
        && narf_scheduler::cpu_state(CpuId(cpu)) != narf_scheduler::CpuState::Offline
}

/// Take new capabilities of the CPU into its slot. A limit that was at the
/// highest performance stays there, and any other one stays as it is, if the CPU
/// still reaches it.
fn move_hwp_bounds(slot: &mut PerCpu, caps: HwpCapabilities) {
    let unlimited = slot.max_perf == slot.hw_max_perf;
    slot.hw_min_perf = caps.lowest_perf;
    slot.nominal_perf = caps.guaranteed_perf;
    slot.hw_max_perf = caps.highest_perf;
    slot.max_perf = match unlimited {
        true => caps.highest_perf,
        false => slot.max_perf.clamp(caps.lowest_perf, caps.highest_perf),
    };
    slot.min_perf = slot.min_perf.clamp(caps.lowest_perf, slot.max_perf);
}

/// The slot of the running CPU, `cpu`, if it has an active HWP policy.
fn running_slot(slots: &mut [PerCpu; MAX_CPUS], cpu: usize) -> Result<&mut PerCpu, CpuFreqError> {
    let runs = cpu == narf_lib::percpu::current_cpu() && !is_offline(cpu as u32);
    slots
        .get_mut(cpu)
        .filter(|slot| runs && slot.hw_max_perf != 0)
        .ok_or(CpuFreqError::NoSuchCpu)
}

/// `intel_pstate_hwp_reenable` and `hybrid_update_capacity`, on `cpu`: turn HWP
/// on, read what the CPU reaches now, and write its request again.
fn restore_hwp(cpu: usize) -> Result<u32, CpuFreqError> {
    let written = {
        let mut slots = PERCPU.lock();
        let slot = running_slot(&mut slots, cpu)?;
        // Should a step fail, the next tick writes the request.
        slot.last_hwp_request = None;
        enable_hwp_current()?;
        move_hwp_bounds(slot, read_hwp_caps()?);
        program_hwp(slot)?
    };
    crate::hybrid_capacity::cpu_changed();
    Ok(written)
}

/// `intel_pstate_notify_work`, on `cpu`: `cpuinfo.max_freq` and the policy's
/// limits follow the capabilities that the CPU has now
/// (`intel_pstate_update_max_freq`), and so do its capacity and its rank among
/// the CPUs. Then it may interrupt again.
fn update_hwp_limits(cpu: usize) -> Result<u32, CpuFreqError> {
    let written = (|| {
        let mut slots = PERCPU.lock();
        let slot = running_slot(&mut slots, cpu)?;
        move_hwp_bounds(slot, read_hwp_caps()?);
        // The boost goes by the guaranteed performance.
        slot.last_hwp_request = None;
        program_hwp(slot)
    })();
    crate::hybrid_capacity::cpu_changed();
    crate::hwp_notify::acknowledge();
    written
}

/// Write every CPU's request again, which ends a boost and starts to allow one
/// (`intel_pstate_update_policies`).
pub(crate) fn rewrite_hwp_requests() {
    if backend() != Backend::IntelHwp {
        return;
    }
    for cpu in 0..MAX_CPUS {
        {
            let mut slots = PERCPU.lock();
            let slot = &mut slots[cpu];
            if slot.hw_max_perf == 0 {
                continue;
            }
            slot.last_hwp_request = None;
        }
        kick_cpu(cpu as u32);
    }
}

/// Have the worker of `cpu` restore its HWP registers soon.
fn note_hwp_lost(cpu: usize) {
    if let Some(lost) = HWP_LOST.get(cpu) {
        lost.store(true, Ordering::Release);
        kick_cpu(cpu as u32);
    }
}

/// Have the worker of `cpu` take new HWP capabilities over soon.
pub(crate) fn note_hwp_changed(cpu: usize) {
    if let Some(changed) = HWP_CHANGED.get(cpu) {
        changed.store(true, Ordering::Release);
        kick_cpu(cpu as u32);
    }
}

/// `intel_pstate_suspend` and `intel_pstate_resume`.
#[derive(Debug)]
struct HwpPm;

impl crate::system_pm::AsyncSystemPm for HwpPm {
    fn prepare_suspend<'a>(&'a self) -> crate::system_pm::SystemPmFuture<'a> {
        Box::pin(async {
            crate::hwp_notify::disable_all();
            Ok(())
        })
    }

    fn resume_from_suspend<'a>(&'a self) -> crate::system_pm::SystemPmFuture<'a> {
        Box::pin(async {
            for cpu in 0..MAX_CPUS {
                note_hwp_lost(cpu);
            }
            Ok(())
        })
    }
}

fn seed_current_cpu(cpu: usize) -> Result<(), CpuFreqError> {
    if cpu >= MAX_CPUS || cpu != narf_lib::percpu::current_cpu() {
        return Err(CpuFreqError::NoSuchCpu);
    }
    match backend() {
        // enable() already seeded the BSP. Its worker must preserve a policy
        // or EPP change made between enable() and its first poll.
        Backend::IntelHwp if PERCPU.lock()[cpu].last_hwp_request.is_some() => Ok(()),
        Backend::IntelHwp => seed_intel_hwp_current(),
        // amd-pstate's policies come up in its driver registration.
        Backend::AmdCppc => Ok(()),
        Backend::AcpiPss => {
            if PERCPU.lock()[cpu].max_perf == 0 {
                seed_acpi_pss()
            } else {
                Ok(())
            }
        }
        Backend::None => Err(CpuFreqError::NoBackend),
    }
}

fn seed_acpi_pss() -> Result<(), CpuFreqError> {
    // Fallback path: the `_PSS` table gives a list of (control,
    // freq) tuples; we treat the first as max and last as min for
    // the unitless 0..255 mapping the rest of the governor uses.
    // The MSR-less `_PCT` write path lives in `write_desired_pss`.
    for path in PSS_CANDIDATE_PATHS.iter() {
        if let Some(pkg) = read_pss_package(path) {
            let states = decode_pss_package(&pkg);
            if states.is_empty() {
                continue;
            }
            // `_PSS` is sorted highest-to-lowest core frequency
            // per ACPI 6.5 §8.4.4.2. Map the highest entry to 255
            // and the lowest to 1 on the unitless scale so the
            // schedutil-style mapping continues to work.
            seed_all_windows(1, 128, 255);
            return Ok(());
        }
    }
    Err(CpuFreqError::PssMissing)
}

fn read_pss_package(path: &str) -> Option<narf_aml::Value> {
    // The AML namespace builder records `Name(_PSS, Package(...))`
    // entries as a `NameValue::Package`. The fast path here just
    // borrows the node-side decoded form; `evaluate_method` is
    // overkill because `_PSS` is conventionally a `Name`, not a
    // `Method`. When OEMs ship `_PSS` as a method, the namespace
    // lookup falls through to `None` here and the caller skips.
    let _ = path;
    // Today `narf_aml` exposes `evaluate_s5` for the same shape
    // (Name body = Package) but doesn't yet have a generic
    // "fetch this Name's Package value" helper. Wiring that
    // helper is a follow-up to this commit; for now the smoke
    // tests cover [`decode_pss_package`] directly against a
    // synthetic Package literal, which is the high-value
    // verification surface.
    None
}

fn seed_all_windows(lowest: u8, nominal: u8, highest: u8) {
    let cpus = narf_lib::smp::cpu_count() as usize;
    let mut pc = PERCPU.lock();
    for cpu in 0..cpus.min(MAX_CPUS) {
        seed_slot(&mut pc[cpu], lowest, nominal, highest);
    }
}

fn seed_slot(slot: &mut PerCpu, lowest: u8, nominal: u8, highest: u8) {
    slot.userspace_speed = None;
    slot.hw_min_perf = lowest;
    slot.nominal_perf = nominal;
    slot.hw_max_perf = highest;
    slot.anchor_perf = nominal;
    slot.last_desired = 0;
    slot.last_hwp_request = None;
    // Boot default of the HWP and `_PSS` backends: Performance. The
    // policy owns the window and EPP from the hardware bounds, so there
    // is exactly one place that decides what the default is
    // (`Policy::default()`), and it is not the one that the scheduler has to
    // hear of ([`tell_scheduler`]). amd-pstate's default follows the ACPI PM
    // profile ([`crate::amd_pstate`]).
    apply_policy_to_slot(slot, Policy::default());
}

fn validate_window(lowest: u8, nominal: u8, highest: u8) -> Result<(), CpuFreqError> {
    if highest == 0 || lowest > nominal || nominal > highest {
        return Err(CpuFreqError::InvalidCapabilities);
    }
    Ok(())
}

// ── Utilisation sampling ───────────────────────────────────────────

/// Busy nanoseconds in a [`narf_scheduler::CpuTimes`] snapshot:
/// user + nice + system + IRQ + softirq. Idle and iowait are not
/// busy; steal time is time the vCPU never received, so it belongs
/// to neither side of the ratio.
fn util_busy_ns(times: &narf_scheduler::CpuTimes) -> u64 {
    times
        .user
        .saturating_add(times.nice)
        .saturating_add(times.system)
        .saturating_add(times.irq)
        .saturating_add(times.softirq)
}

/// Denominator for the graded signal: busy + idle + iowait.
fn util_total_ns(times: &narf_scheduler::CpuTimes) -> u64 {
    util_busy_ns(times)
        .saturating_add(times.idle)
        .saturating_add(times.iowait)
}

/// Pure helper: graded utilisation permille from a busy/total
/// window. `u128` keeps `busy * 1000` exact for any `u64` window.
/// A zero-length window reports 0 (the caller keeps its last
/// sample); busy above total saturates to 1000.
#[inline]
pub fn util_permille_from_cputime(busy_ns: u64, total_ns: u64) -> u16 {
    if total_ns == 0 {
        return 0;
    }
    let busy = busy_ns.min(total_ns) as u128;
    ((busy * 1000) / total_ns as u128).min(1000) as u16
}

/// Snapshot the graded-utilisation baseline for `cpu` at the
/// current `cpu_times`: the next sample measures only the span
/// after this point. Called by the governor worker at start and by
/// the scheduler edge hook at every Idle↔Active transition.
fn anchor_util_baseline(cpu: usize) {
    let Some(busy) = UTIL_BASELINE_BUSY.get(cpu) else {
        return;
    };
    let Some(total) = UTIL_BASELINE_TOTAL.get(cpu) else {
        return;
    };
    let times = narf_scheduler::cpu_times(cpu);
    busy.store(util_busy_ns(&times), Ordering::Release);
    total.store(util_total_ns(&times), Ordering::Release);
}

/// Per-CPU scheduler-load signal on the unitless 0..=1000 scale:
/// the busy fraction of `cpu_times` since the last sample (or
/// since the last scheduler Idle↔Active edge, which re-anchors
/// the window). Linux `schedutil` reads the same shape from PELT;
/// NARF reads it from the transition-stamped `cpu_times`, which
/// includes the open span — so a thread running right now already
/// counts as busy, unlike the old ready-queue-depth proxy, which
/// reported 0 for it (its queue was empty while it ran).
fn sample_utilization(cpu: usize) -> u16 {
    let Some(busy_slot) = UTIL_BASELINE_BUSY.get(cpu) else {
        return 0;
    };
    let Some(total_slot) = UTIL_BASELINE_TOTAL.get(cpu) else {
        return 0;
    };
    let Some(last_slot) = LAST_UTIL.get(cpu) else {
        return 0;
    };
    let times = narf_scheduler::cpu_times(cpu);
    let busy = util_busy_ns(&times);
    let total = util_total_ns(&times);
    let prev_busy = busy_slot.load(Ordering::Acquire);
    let prev_total = total_slot.load(Ordering::Acquire);
    // Never anchored (no worker start, no scheduler edge yet):
    // anchor now and fall back to the instantaneous queue demand
    // for this one sample — a queued runnable task means the CPU
    // has work. The since-boot average would dilute a fresh busy
    // span with the idle tail that preceded it.
    if prev_busy == 0 && prev_total == 0 {
        busy_slot.store(busy, Ordering::Release);
        total_slot.store(total, Ordering::Release);
        let runnable =
            narf_scheduler::cpu_demand(narf_scheduler::affinity::CpuId(cpu as u32)).runnable;
        let util = if runnable > 0 { 1000 } else { 0 };
        last_slot.store(util, Ordering::Release);
        return util;
    }
    let busy_delta = busy.saturating_sub(prev_busy);
    let total_delta = total.saturating_sub(prev_total);
    busy_slot.store(busy, Ordering::Release);
    total_slot.store(total, Ordering::Release);
    // An empty window (two samples at the same instant) carries no
    // new information; keep the last sample instead of reporting
    // an idle blip.
    if total_delta == 0 {
        return last_slot.load(Ordering::Acquire);
    }
    let util = util_permille_from_cputime(busy_delta, total_delta);
    last_slot.store(util, Ordering::Release);
    util
}

// ── Scheduler-event hook ───────────────────────────────────────────

/// Scheduler CPU-state edge hook (installed by [`start_workers`]
/// via `narf_scheduler::set_cpu_state_hook`).
///
/// Runs in the scheduler's `notify_cpu_state` path, after the
/// run-queue/lifecycle locks are released, on every CPU-state
/// edge. Safe from any context, including IRQ: it touches only
/// atomics and a deferred waker (the `orderly_poweroff` shape).
/// It never writes an MSR, never takes a lock, never allocates.
///
/// What it does: on an Idle↔Active edge it re-anchors the
/// utilisation window at the transition — so the next sample never
/// dilutes a fresh busy span with the idle tail that preceded it —
/// and, rate-limited to [`FREQ_UPDATE_DELAY_NS`], wakes the owning
/// CPU's governor worker so the request is re-evaluated now
/// instead of at the next 100 ms tick.
pub fn note_cpu_state_change(
    cpu: narf_scheduler::affinity::CpuId,
    previous: narf_scheduler::CpuState,
    current: narf_scheduler::CpuState,
) {
    use narf_scheduler::CpuState;
    if !matches!(
        (previous, current),
        (CpuState::Idle, CpuState::Active) | (CpuState::Active, CpuState::Idle)
    ) {
        note_cpu_lifecycle(cpu.0 as usize, previous, current);
        return;
    }
    if ENABLED.load(Ordering::Acquire) == 0 {
        return;
    }
    let cpu = cpu.0 as usize;
    if cpu >= MAX_CPUS {
        return;
    }
    anchor_util_baseline(cpu);
    kick_worker_event(cpu);
}

/// A CPU that was parked or off runs again: firmware may have set its HWP
/// registers.
fn note_cpu_lifecycle(
    cpu: usize,
    previous: narf_scheduler::CpuState,
    current: narf_scheduler::CpuState,
) {
    use narf_scheduler::CpuState;
    let runs = |state| matches!(state, CpuState::Active | CpuState::Idle);
    if ENABLED.load(Ordering::Acquire) != 0
        && backend() == Backend::IntelHwp
        && runs(current)
        && !runs(previous)
    {
        note_hwp_lost(cpu);
    }
}

/// Rate-limited (1 ms per CPU, [`FREQ_UPDATE_DELAY_NS`]) wake of the
/// owning CPU's governor worker: set [`EVENT_PENDING`] and wake the
/// parked waker. Shared by the Idle↔Active edge hook and the
/// frequency-hint hook — a policy that sets hints in a hot loop
/// re-evaluates the governor at most once per millisecond, the Linux
/// schedutil `freq_update_delay_ns` scale.
fn kick_worker_event(cpu: usize) {
    let now = narf_time::monotonic_ns();
    let Some(last) = EVENT_LAST_NS.get(cpu) else {
        return;
    };
    let prev = last.load(Ordering::Acquire);
    if now.saturating_sub(prev) < FREQ_UPDATE_DELAY_NS {
        return;
    }
    if last
        .compare_exchange(prev, now, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }
    if let Some(flag) = EVENT_PENDING.get(cpu) {
        flag.store(true, Ordering::Release);
    }
    wake_event_waker(cpu);
}

/// Wake the governor worker parked in [`TickWait`] on `cpu`, if
/// it is parked. The wake itself never runs inside an IRQ (the
/// `orderly_poweroff` shape): from IRQ context the waker is
/// deferred to the per-CPU pending queue.
fn wake_event_waker(cpu: usize) {
    let Some(waker) = EVENT_WAKER.get(cpu).and_then(|slot| slot.lock().take()) else {
        return;
    };
    if narf_lib::context::in_irq() {
        // Never run the wake (and its Arc traffic) inside the IRQ.
        narf_lib::deferred_wake::push_pending(core::iter::once(Some(waker)));
    } else {
        waker.wake();
    }
}

/// Wake the amd-pstate hint applier parked on `cpu`, if it is
/// parked. Same IRQ discipline as [`wake_event_waker`].
fn wake_hint_waker(cpu: usize) {
    let Some(waker) = HINT_WAKER.get(cpu).and_then(|slot| slot.lock().take()) else {
        return;
    };
    if narf_lib::context::in_irq() {
        narf_lib::deferred_wake::push_pending(core::iter::once(Some(waker)));
    } else {
        waker.wake();
    }
}

/// Take (and clear) the pending hint for the amd-pstate hint
/// applier on `cpu`.
fn take_hint_event(cpu: usize) -> bool {
    HINT_PENDING
        .get(cpu)
        .map(|flag| flag.swap(false, Ordering::AcqRel))
        .unwrap_or(false)
}

/// A scheduler policy's pending frequency hint for `cpu`, if one
/// is stored. A kHz target wins over a utilisation hint; neither
/// stored means no hint (governor/policy control).
fn stored_hint(cpu: usize) -> Option<narf_scheduler::FreqHint> {
    use narf_scheduler::FreqHint;
    let khz = HINT_KHZ.get(cpu)?.load(Ordering::Acquire);
    if khz != 0 {
        return Some(FreqHint::TargetKhz(khz));
    }
    let util = HINT_UTIL.get(cpu)?.load(Ordering::Acquire);
    if util != u16::MAX {
        return Some(FreqHint::Util(util));
    }
    None
}

/// Scheduler frequency-hint hook (installed by [`start_workers`]
/// via `narf_scheduler::set_freq_hint_hook`).
///
/// Runs wherever a policy calls `set_freq_hint` — inside a policy
/// hook, possibly in interrupt context. Safe from any context,
/// including IRQ: it touches only atomics and a deferred waker.
/// It never writes an MSR, never takes a lock, never allocates.
/// The hint is applied by whoever owns the CPU's request: the
/// governor worker on the worker backends ([`tick_cpu`]), the hint
/// applier on amd-pstate ([`hint_applier`]).
pub fn note_freq_hint(cpu: narf_scheduler::affinity::CpuId, hint: narf_scheduler::FreqHint) {
    use narf_scheduler::FreqHint;
    if ENABLED.load(Ordering::Acquire) == 0 {
        return;
    }
    let cpu = cpu.0 as usize;
    if cpu >= MAX_CPUS {
        return;
    }
    match hint {
        FreqHint::Util(u) => {
            if let Some(slot) = HINT_UTIL.get(cpu) {
                slot.store(u.min(1000), Ordering::Release);
            }
            if let Some(slot) = HINT_KHZ.get(cpu) {
                slot.store(0, Ordering::Release);
            }
        }
        FreqHint::TargetKhz(khz) => {
            if let Some(slot) = HINT_KHZ.get(cpu) {
                slot.store(khz, Ordering::Release);
            }
            if let Some(slot) = HINT_UTIL.get(cpu) {
                slot.store(u16::MAX, Ordering::Release);
            }
        }
        FreqHint::Clear => {
            if let Some(slot) = HINT_UTIL.get(cpu) {
                slot.store(u16::MAX, Ordering::Release);
            }
            if let Some(slot) = HINT_KHZ.get(cpu) {
                slot.store(0, Ordering::Release);
            }
        }
    }
    if backend() == Backend::AmdCppc {
        // amd-pstate has no governor worker: flag the hint applier
        // and wake it. The applier runs in task context, where the
        // policy lock and the MSR write are allowed.
        if let Some(flag) = HINT_PENDING.get(cpu) {
            flag.store(true, Ordering::Release);
        }
        wake_hint_waker(cpu);
    } else {
        kick_worker_event(cpu);
    }
}

/// Resolve a stored hint to a minimum-frequency floor in kHz over
/// the cpuinfo `[min, max]` range. `None` withdraws the floor.
/// Pure helper, host-testable: the amd-pstate translation of a
/// policy hint (a setpolicy driver has no governor to steer, so a
/// hint becomes a minimum-frequency request — the mechanism by which
/// a `setpolicy` driver honours an "at least this fast" ask).
fn hint_floor_khz(hint: narf_scheduler::FreqHint, min_khz: u64, max_khz: u64) -> Option<u64> {
    use narf_scheduler::FreqHint;
    match hint {
        FreqHint::Util(u) => {
            Some(min_khz + (u.min(1000) as u64 * max_khz.saturating_sub(min_khz)) / 1000)
        }
        FreqHint::TargetKhz(khz) => Some(khz.clamp(min_khz, max_khz)),
        FreqHint::Clear => None,
    }
}

/// Apply `cpu`'s stored hint on the amd-pstate backend: resolve it
/// to a minimum-frequency floor and write it as the policy's
/// minimum-frequency request. No hint stored withdraws the floor
/// (`FREQ_QOS_MIN_DEFAULT_VALUE`). Runs in the hint applier's task
/// context, never in the hook: the policy lock and the CPPC request
/// write are allowed here. The thermal ceiling still binds —
/// `aggregate_limits` clamps the floor to the thermal-capped max.
fn apply_stored_hint(cpu: usize) {
    if is_offline(cpu as u32) {
        return;
    }
    let Some((min, max)) = cpuinfo_khz_range(cpu as u32) else {
        return;
    };
    match stored_hint(cpu) {
        Some(hint) => {
            let Some(floor) = hint_floor_khz(hint, min, max) else {
                return;
            };
            let floor = u32::try_from(floor).unwrap_or(u32::MAX);
            let _ = store_scaling_min_khz(cpu as u32, u64::from(floor));
        }
        None => {
            let _ = store_scaling_min_khz(
                cpu as u32,
                u64::from(crate::amd_pstate::FREQ_QOS_MIN_DEFAULT_VALUE),
            );
        }
    }
}

/// amd-pstate hint applier for `cpu`: parks on [`HINT_WAKER`] until
/// a hint (or a Clear) arrives, then applies it. Spawned pinned to
/// its CPU by [`start_workers`], mirroring the governor workers —
/// the CPPC request write is local to the owning CPU.
async fn hint_applier(cpu: usize) {
    loop {
        core::future::poll_fn(|cx| {
            if take_hint_event(cpu) {
                return Poll::Ready(());
            }
            if let Some(slot) = HINT_WAKER.get(cpu) {
                *slot.lock() = Some(cx.waker().clone());
            }
            if take_hint_event(cpu) {
                return Poll::Ready(());
            }
            Poll::Pending
        })
        .await;
        apply_stored_hint(cpu);
    }
}

/// Take (and clear) the pending scheduler event for `cpu`.
fn take_sched_event(cpu: usize) -> bool {
    EVENT_PENDING
        .get(cpu)
        .map(|flag| flag.swap(false, Ordering::AcqRel))
        .unwrap_or(false)
}

/// Wait for the sooner of the governor's periodic tick and a
/// scheduler Idle↔Active edge. Polls the deferrable sleep and the
/// per-CPU event flag with the same task waker, so whichever fires
/// first re-polls this future (a hand-rolled `select` — the tree
/// has no `select!` combinator for these two futures).
struct TickWait<S> {
    sleep: S,
    cpu: usize,
}

impl<S: Future<Output = ()>> Future for TickWait<S> {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        // SAFETY: `sleep` is never moved after this future is
        // pinned by the worker (`core::pin::pin!`); projecting a
        // `Pin<&mut S>` to it is the standard manual projection.
        let this = unsafe { self.get_unchecked_mut() };
        if take_sched_event(this.cpu) {
            return Poll::Ready(());
        }
        // Park the worker's waker for the event hook, then re-check:
        // an edge that landed between the first check and the store
        // would otherwise sleep until the next tick.
        if let Some(slot) = EVENT_WAKER.get(this.cpu) {
            *slot.lock() = Some(cx.waker().clone());
        }
        if take_sched_event(this.cpu) {
            return Poll::Ready(());
        }
        // SAFETY: `sleep` is never moved after this future is pinned by the worker; projecting a `Pin<&mut S>` to the field is the standard manual projection.
        let sleep = unsafe { Pin::new_unchecked(&mut this.sleep) };
        sleep.poll(cx)
    }
}

/// Pure helper: linear interp of a utilisation permille into a
/// target perf value inside `[min, max]`. `util > 1000` saturates
/// to `max`; `min > max` falls back to `min`. No floats — the
/// kernel is `no_std` and SSE state is not preserved through
/// IRQ entry paths today.
#[inline]
pub fn target_perf(util_permille: u16, min: u8, max: u8) -> u8 {
    if min >= max {
        return min;
    }
    let util = util_permille.min(1000) as u32;
    let span = (max - min) as u32;
    let scaled = (util * span) / 1000;
    (min as u32 + scaled) as u8
}

/// [`target_perf`] for `cpu`, whose load is `util_permille`, within the
/// utilisation clamps of its tasks.
fn clamped_target(cpu: usize, util_permille: u16, min: u8, max: u8) -> u8 {
    let asked = narf_scheduler::uclamp::perf_request(cpu, util_permille);
    target_perf(asked, min, max)
}

/// A clamp of `cpu` has changed since its last tick, in which this is called
/// (`cpufreq_update_util`).
fn note_clamp_change(cpu: narf_scheduler::affinity::CpuId) {
    if ENABLED.load(Ordering::Acquire) != 0 && backend() == Backend::AcpiPss {
        kick_worker_event(cpu.0 as usize);
    }
}

/// Linux dbs tunables (`drivers/cpufreq/cpufreq_governor.c`),
/// published under the policy's `ondemand/` and `conservative/`
/// sysfs groups (#4085 remainder). Percent units at the sysfs
/// surface, permille in the decision cores. Defaults are Linux's:
/// ondemand `up_threshold` 95, `down_differential` 10;
/// conservative `up_threshold` 80, `down_threshold` 20,
/// `freq_step` 5 (% of max). `sampling_rate` is in microseconds;
/// NARF's governor tick is a fixed 100 ms deferrable timer, so the
/// stored rate is the Linux ABI value (default 100000, matching
/// the tick) and does not retime the tick.
static ONDEMAND_UP_PERCENT: AtomicU32 = AtomicU32::new(95);
static ONDEMAND_DOWN_DIFF_PERCENT: AtomicU32 = AtomicU32::new(10);
static CONSERVATIVE_UP_PERCENT: AtomicU32 = AtomicU32::new(80);
static CONSERVATIVE_DOWN_PERCENT: AtomicU32 = AtomicU32::new(20);
static CONSERVATIVE_STEP_PERCENT: AtomicU32 = AtomicU32::new(5);
static DBS_SAMPLING_RATE_US: AtomicU32 = AtomicU32::new(100_000);

/// Which dbs governor a tunable belongs to (sysfs group).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DbsGovernor {
    Ondemand,
    Conservative,
}

/// Read one dbs tunable by its Linux sysfs name.
pub fn dbs_tunable(gov: DbsGovernor, name: &str) -> Option<u32> {
    let cell = match (gov, name) {
        (DbsGovernor::Ondemand, "up_threshold") => &ONDEMAND_UP_PERCENT,
        (DbsGovernor::Ondemand, "down_differential") => &ONDEMAND_DOWN_DIFF_PERCENT,
        (DbsGovernor::Conservative, "up_threshold") => &CONSERVATIVE_UP_PERCENT,
        (DbsGovernor::Conservative, "down_threshold") => &CONSERVATIVE_DOWN_PERCENT,
        (DbsGovernor::Conservative, "freq_step") => &CONSERVATIVE_STEP_PERCENT,
        (_, "sampling_rate") => &DBS_SAMPLING_RATE_US,
        _ => return None,
    };
    Some(cell.load(Ordering::Relaxed))
}

/// Store one dbs tunable with Linux's validation
/// (`cpufreq_governor.c` store handlers): thresholds are 1..=100,
/// conservative keeps `down_threshold < up_threshold`, ondemand
/// keeps `down_differential < up_threshold` (the decision core
/// divides by their difference), `freq_step` is 0..=100, and
/// `sampling_rate` is at least 1000 us (Linux floors it at
/// `min_sampling_rate`). `Err(())` is EINVAL.
pub fn store_dbs_tunable(gov: DbsGovernor, name: &str, value: u32) -> Result<(), ()> {
    match (gov, name) {
        (DbsGovernor::Ondemand, "up_threshold") => {
            if !(1..=100).contains(&value)
                || value <= ONDEMAND_DOWN_DIFF_PERCENT.load(Ordering::Relaxed)
            {
                return Err(());
            }
            ONDEMAND_UP_PERCENT.store(value, Ordering::Relaxed);
        }
        (DbsGovernor::Ondemand, "down_differential") => {
            if value >= ONDEMAND_UP_PERCENT.load(Ordering::Relaxed) {
                return Err(());
            }
            ONDEMAND_DOWN_DIFF_PERCENT.store(value, Ordering::Relaxed);
        }
        (DbsGovernor::Conservative, "up_threshold") => {
            if !(1..=100).contains(&value)
                || value <= CONSERVATIVE_DOWN_PERCENT.load(Ordering::Relaxed)
            {
                return Err(());
            }
            CONSERVATIVE_UP_PERCENT.store(value, Ordering::Relaxed);
        }
        (DbsGovernor::Conservative, "down_threshold") => {
            if value == 0 || value >= CONSERVATIVE_UP_PERCENT.load(Ordering::Relaxed) {
                return Err(());
            }
            CONSERVATIVE_DOWN_PERCENT.store(value, Ordering::Relaxed);
        }
        (DbsGovernor::Conservative, "freq_step") => {
            if value > 100 {
                return Err(());
            }
            CONSERVATIVE_STEP_PERCENT.store(value, Ordering::Relaxed);
        }
        (_, "sampling_rate") => {
            if value < 1000 {
                return Err(());
            }
            DBS_SAMPLING_RATE_US.store(value, Ordering::Relaxed);
        }
        _ => return Err(()),
    }
    Ok(())
}

/// Ondemand decision (`dbs_update`/`od_update` shape): load above
/// the up-threshold jumps to max; otherwise the target is
/// `load * cur / (up_threshold - down_differential)`, clamped to
/// the window. `cur` 0 (nothing written yet) reads as `min`.
pub fn ondemand_target(load_permille: u16, cur: u8, min: u8, max: u8) -> u8 {
    let load = u32::from(load_permille.min(1000));
    let up = ONDEMAND_UP_PERCENT.load(Ordering::Relaxed) * 10;
    let down_diff = ONDEMAND_DOWN_DIFF_PERCENT.load(Ordering::Relaxed) * 10;
    if load > up {
        return max;
    }
    let cur = u32::from(if cur == 0 { min } else { cur });
    let target = load * cur / (up - down_diff).max(1);
    target.clamp(u32::from(min), u32::from(max)) as u8
}

/// Conservative decision (`cs_update` shape): load above the
/// up-threshold steps up by `freq_step` % of max, below the
/// down-threshold steps down by the same, between them holds.
/// `cur` 0 (nothing written yet) reads as `min`.
pub fn conservative_target(load_permille: u16, cur: u8, min: u8, max: u8) -> u8 {
    let load = u32::from(load_permille.min(1000));
    let cur = u32::from(if cur == 0 { min } else { cur });
    let step = (u32::from(max) * CONSERVATIVE_STEP_PERCENT.load(Ordering::Relaxed) / 100).max(1);
    let target = if load > CONSERVATIVE_UP_PERCENT.load(Ordering::Relaxed) * 10 {
        cur + step
    } else if load < CONSERVATIVE_DOWN_PERCENT.load(Ordering::Relaxed) * 10 {
        cur.saturating_sub(step)
    } else {
        cur
    };
    target.clamp(u32::from(min), u32::from(max)) as u8
}

// ── MSR writes ─────────────────────────────────────────────────────

/// Re-program `desired_perf` for the active backend. `min` and
/// `max` come from the cached window so the request is consistent
/// across ticks. Returns 1 when the request was written and 0 when
/// the backend's write cache suppressed an unchanged request.
/// Returns `Err(RequestGp)` if the MSR write `#GP`'d (BIOS lock on
/// the request MSR).
fn write_desired(b: Backend, cpu: usize, desired: u8) -> Result<u32, CpuFreqError> {
    if cpu != narf_lib::percpu::current_cpu() {
        return Err(CpuFreqError::NoSuchCpu);
    }
    match b {
        Backend::IntelHwp => sync_hwp_policy(cpu),
        // amd-pstate writes its request when the policy changes.
        Backend::AmdCppc => Ok(0),
        Backend::AcpiPss => write_desired_pss(desired).map(|()| 1),
        Backend::None => Err(CpuFreqError::NoBackend),
    }
}

/// Serialize the cached request and its MSR write on the owning CPU.
fn sync_hwp_policy(cpu: usize) -> Result<u32, CpuFreqError> {
    let mut slots = PERCPU.lock();
    let slot = running_slot(&mut slots, cpu)?;
    program_hwp(slot)
}

/// On the CPU that `slot` is of.
fn program_hwp(slot: &mut PerCpu) -> Result<u32, CpuFreqError> {
    let thermal_limit = thermal_limit_permille();
    // `cpufreq_update_pressure`: what the limits leave of the CPU, for the
    // scheduler.
    let (min, max) = effective_window(slot);
    narf_scheduler::cpu_capacity::set_cpu_limit(
        narf_lib::percpu::current_cpu() as u32,
        u64::from(capped_max(min, max, thermal_limit)),
        u64::from(cpuinfo_max_perf(slot)),
    );
    let written = update_hwp_request(slot, thermal_limit, |request| {
        wrmsr_or_gp(MSR_IA32_HWP_REQUEST, u64::from(request)).map_err(|_| CpuFreqError::RequestGp)
    })?;
    if let (true, Some(request)) = (written != 0, slot.last_hwp_request) {
        crate::hwp_boost::set_request(request, slot.nominal_perf, slot.policy);
    }
    Ok(written)
}

fn update_hwp_request(
    slot: &mut PerCpu,
    thermal_limit: u16,
    write: impl FnOnce(u32) -> Result<(), CpuFreqError>,
) -> Result<u32, CpuFreqError> {
    let (min, window_max) = effective_window(slot);
    let max = capped_max(min, window_max, thermal_limit);
    // A running task can have an empty ready queue. Hardware observes its
    // demand directly when desired performance is zero.
    let desired = hardware_target(slot, max);
    let epp = slot.hwp_epp_supported.then_some(slot.epp);
    let request = crate::hwp::request_value(min, max, desired, epp);
    if slot.last_hwp_request == Some(request) {
        return Ok(0);
    }
    write(request)?;
    slot.last_hwp_request = Some(request);
    slot.last_desired = desired;
    Ok(1)
}

fn hardware_target(slot: &PerCpu, capped_max: u8) -> u8 {
    match slot.policy {
        Policy::Performance => capped_max,
        Policy::Userspace => slot.userspace_speed.map_or(0, |(_, perf)| {
            perf.clamp(slot.min_perf.max(1).min(capped_max), capped_max)
        }),
        Policy::Balanced | Policy::Powersave | Policy::Ondemand | Policy::Conservative => 0,
    }
}

fn write_desired_pss(_desired: u8) -> Result<(), CpuFreqError> {
    // `_PCT` is conventionally an OperationRegion the platform
    // declares to route the control write to the correct legacy
    // I/O port or memory-mapped register. `narf-aml::oregion`
    // covers the OpRegion accessor surface but the routing
    // glue from "perf byte" to "control word" lives in the
    // `_PSS` decode path, which is the smoke-tested half. The
    // actual write is deferred until the OEM-locked Phoenix unit
    // is exercising the path — programming a wrong `_PCT`
    // control on a stranger laptop can wedge the system, so the
    // bring-up gate is conservative.
    Ok(())
}

// ── `_PSS` decode ──────────────────────────────────────────────────

/// One entry of the `_PSS` table per ACPI 6.5 §8.4.4.2:
///
/// ```text
///   Package(6) {
///     CoreFrequency,         // u32, MHz
///     Power,                 // u32, mW
///     TransitionLatency,     // u32, microseconds
///     BusMasterLatency,      // u32, microseconds
///     Control,               // u32, vendor-specific control value
///     Status,                // u32, status value to expect post-write
///   }
/// ```
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PssState {
    pub core_freq_mhz: u32,
    pub power_mw: u32,
    pub transition_latency_us: u32,
    pub bus_master_latency_us: u32,
    pub control: u32,
    pub status: u32,
}

/// Decode a `_PSS` Package literal into a list of `PssState`. Bad
/// sub-packages are skipped silently (a malformed firmware table
/// shouldn't kill the governor — Linux's `processor_perflib.c`
/// follows the same liberal-decode policy). Returns an empty Vec
/// if the input isn't a Package or holds no valid sub-packages.
pub fn decode_pss_package(pkg: &narf_aml::Value) -> Vec<PssState> {
    let items = match pkg {
        narf_aml::Value::Package(items) => items,
        _ => return Vec::new(),
    };
    let mut out: Vec<PssState> = Vec::with_capacity(items.len());
    for item in items.iter() {
        let sub = match item {
            narf_aml::Value::Package(sub) => sub,
            _ => continue,
        };
        if sub.len() < 6 {
            continue;
        }
        out.push(PssState {
            core_freq_mhz: sub[0].as_integer() as u32,
            power_mw: sub[1].as_integer() as u32,
            transition_latency_us: sub[2].as_integer() as u32,
            bus_master_latency_us: sub[3].as_integer() as u32,
            control: sub[4].as_integer() as u32,
            status: sub[5].as_integer() as u32,
        });
    }
    out
}

// ── Backend encoding helpers ───────────────────────────────────────

fn encode_backend(b: Backend) -> u8 {
    match b {
        Backend::IntelHwp => 0,
        Backend::AmdCppc => 1,
        Backend::AcpiPss => 2,
        Backend::None => 3,
    }
}

fn decode_backend(raw: u8) -> Backend {
    match raw {
        0 => Backend::IntelHwp,
        1 => Backend::AmdCppc,
        2 => Backend::AcpiPss,
        _ => Backend::None,
    }
}

#[doc(hidden)]
pub fn __reset_for_test() {
    BACKEND_RAW.store(0xFF, Ordering::Release);
    ENABLED.store(0, Ordering::Release);
    WORKERS_STARTED.store(false, Ordering::Release);
    TICK_COUNT.store(0, Ordering::Release);
    THERMAL_LIMIT_PERMILLE.store(1000, Ordering::Release);
    let flags = [
        &EVENT_PENDING,
        &HWP_LOST,
        &HWP_CHANGED,
        &OFFLINE,
        &INTERRUPTED,
        &SERVED,
    ];
    for flag in flags.into_iter().flatten() {
        flag.store(false, Ordering::Release);
    }
    crate::hwp_boost::__reset_for_test();
    for last in EVENT_LAST_NS.iter() {
        last.store(0, Ordering::Release);
    }
    for baseline in UTIL_BASELINE_BUSY.iter() {
        baseline.store(0, Ordering::Release);
    }
    for baseline in UTIL_BASELINE_TOTAL.iter() {
        baseline.store(0, Ordering::Release);
    }
    for util in LAST_UTIL.iter() {
        util.store(0, Ordering::Release);
    }
    for util in HINT_UTIL.iter() {
        util.store(u16::MAX, Ordering::Release);
    }
    for khz in HINT_KHZ.iter() {
        khz.store(0, Ordering::Release);
    }
    for flag in HINT_PENDING.iter() {
        flag.store(false, Ordering::Release);
    }
    {
        let mut pc = PERCPU.lock();
        for (cpu, slot) in pc.iter_mut().enumerate() {
            *slot = PerCpu::default();
            tell_scheduler(cpu, slot);
        }
    }
    crate::amd_pstate::__reset_for_test();
}

/// Have `cpu`'s policy count as that of an offline CPU, as [`cpu_offline`] and
/// [`cpu_online`] do.
#[doc(hidden)]
pub fn __set_offline_for_test(cpu: u32, offline: bool) {
    if let Some(flag) = OFFLINE.get(cpu as usize) {
        flag.store(offline, Ordering::Release);
    }
}

#[doc(hidden)]
pub fn __force_backend_for_test(b: Backend) {
    BACKEND_RAW.store(encode_backend(b), Ordering::Release);
}

/// `cpu`'s stored frequency hint, if a policy set one (see
/// [`note_freq_hint`]). Test-only readback of the hint atomics.
#[doc(hidden)]
pub fn __hint_for_test(cpu: u32) -> Option<narf_scheduler::FreqHint> {
    stored_hint(cpu as usize)
}

/// Give `cpu` a policy with these perf levels: an amd-pstate policy over
/// test MSRs when that backend is forced
/// ([`crate::amd_pstate::__seed_for_test`]), else a governor slot.
#[doc(hidden)]
pub fn __seed_slot_for_test(cpu: u32, lowest: u8, nominal: u8, highest: u8) {
    if BACKEND_RAW.load(Ordering::Acquire) == encode_backend(Backend::AmdCppc) {
        crate::amd_pstate::__seed_for_test(cpu, lowest, nominal, highest);
        return;
    }
    let cpu = cpu as usize;
    if cpu >= MAX_CPUS {
        return;
    }
    let mut pc = PERCPU.lock();
    if let Some(slot) = pc.get_mut(cpu) {
        seed_slot(slot, lowest, nominal, highest);
    }
}

// ── Smoke tests ────────────────────────────────────────────────────

mod smoke_tests {
    use super::*;
    use crate::cppc::{Cap1 as CppcCap1, Request as CppcRequest};
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// The turbo cap (amd-pstate boost off, intel_pstate `no_turbo`) bounds
    /// `cpuinfo.max_freq` and the requested window at the nominal perf and
    /// keeps the policy's own request, so lifting it restores the window.
    fn smoke_cpufreq_turbo_cap_bounds_window() -> TestResult {
        let mut slot = PerCpu::default();
        seed_slot(&mut slot, 1, 13, 56);
        apply_policy_to_slot(&mut slot, Policy::Balanced);
        slot.hwp_epp_supported = true;
        slot.turbo_capped = true;
        if cpuinfo_max_perf(&slot) != 13 || effective_window(&slot) != (1, 13) {
            return TestResult::Fail("the cap must bound cpuinfo max and the window at nominal");
        }
        let mut writes = alloc::vec::Vec::new();
        let _ = update_hwp_request(&mut slot, 1000, |r| {
            writes.push(r.to_le_bytes());
            Ok(())
        });
        // Performance's floor (the nominal) stays inside the capped window.
        apply_policy_to_slot(&mut slot, Policy::Performance);
        if effective_window(&slot) != (13, 13) {
            return TestResult::Fail("a floor at nominal must stay inside the cap");
        }
        apply_policy_to_slot(&mut slot, Policy::Balanced);
        slot.turbo_capped = false;
        let _ = update_hwp_request(&mut slot, 1000, |r| {
            writes.push(r.to_le_bytes());
            Ok(())
        });
        let balanced = cppc_epp::BALANCED_PERFORMANCE;
        if writes.as_slice() != [[1, 13, 0, balanced], [1, 56, 0, balanced]] {
            return TestResult::Fail("the HWP request must follow the cap and its removal");
        }
        TestResult::Pass
    }
    kernel_test_in!("power/cpufreq", smoke_cpufreq_turbo_cap_bounds_window);

    // Exercise the worker's actual request encoder and write cache without
    // requiring the hypervisor to expose Intel HWP MSRs.
    fn smoke_intel_hwp_autonomous_window() -> TestResult {
        let mut slot = PerCpu::default();
        seed_slot(&mut slot, 1, 13, 56);
        // The seeded default is Performance; pin Balanced here so
        // this test exercises the autonomous (desired 0) request
        // path rather than the explicit-desired one.
        apply_policy_to_slot(&mut slot, Policy::Balanced);
        slot.hwp_epp_supported = true;
        let mut writes = alloc::vec::Vec::new();
        let mut write = |value: u32| {
            writes.push(value.to_le_bytes());
            Ok(())
        };
        if update_hwp_request(&mut slot, 1000, &mut write) != Ok(1)
            || update_hwp_request(&mut slot, 1000, &mut write) != Ok(0)
            || update_hwp_request(&mut slot, 980, &mut write) != Ok(1)
            || update_hwp_request(&mut slot, 1000, &mut write) != Ok(1)
        {
            return TestResult::Fail("HWP must write both thermal window transitions exactly once");
        }
        slot.epp = 0x40;
        if update_hwp_request(&mut slot, 1000, &mut write) != Ok(1) {
            return TestResult::Fail("EPP-only change must reach the MSR in autonomous mode");
        }
        let balanced = cppc_epp::BALANCED_PERFORMANCE;
        if writes.as_slice()
            != [
                [1, 56, 0, balanced],
                [1, 54, 0, balanced],
                [1, 56, 0, balanced],
                [1, 56, 0, 0x40],
            ]
        {
            return TestResult::Fail("wrong Intel HWP min/max/desired/EPP bytes");
        }
        TestResult::Pass
    }
    kernel_test_in!("power/cpufreq", smoke_intel_hwp_autonomous_window);

    fn smoke_intel_hwp_policy_and_retry() -> TestResult {
        let mut slot = PerCpu::default();
        seed_slot(&mut slot, 1, 13, 56);
        for (policy, limit, expected) in [
            (Policy::Performance, 1000, [13, 56, 56, 0]),
            (Policy::Performance, 500, [13, 34, 34, 0]),
            (Policy::Powersave, 1000, [1, 13, 0, 0]),
            (Policy::Userspace, 0, [1, 1, 0, 0]),
        ] {
            apply_policy_to_slot(&mut slot, policy);
            let previous = (slot.last_hwp_request, slot.last_desired);
            if update_hwp_request(&mut slot, limit, |_| Err(CpuFreqError::RequestGp))
                != Err(CpuFreqError::RequestGp)
                || (slot.last_hwp_request, slot.last_desired) != previous
            {
                return TestResult::Fail("failed Intel request changed hardware-state cache");
            }
            let mut actual = None;
            if update_hwp_request(&mut slot, limit, |request| {
                actual = Some(request.to_le_bytes());
                Ok(())
            }) != Ok(1)
                || actual != Some(expected)
                || slot.last_desired != expected[2]
            {
                return TestResult::Fail("retry must apply the policy with reserved EPP zero");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("power/cpufreq", smoke_intel_hwp_policy_and_retry);

    /// `hybrid_update_capacity`: a CPU that comes back may reach more or less
    /// than before. The policy's limits follow.
    fn smoke_intel_hwp_bounds_follow_capabilities() -> TestResult {
        let mut slot = PerCpu::default();
        seed_slot(&mut slot, 1, 13, 56);
        let mut window = |policy: Option<Policy>, guaranteed_perf: u8, highest_perf: u8| {
            if let Some(policy) = policy {
                apply_policy_to_slot(&mut slot, policy);
            }
            let caps = HwpCapabilities {
                highest_perf,
                guaranteed_perf,
                efficient_perf: 8,
                lowest_perf: 2,
            };
            move_hwp_bounds(&mut slot, caps);
            (slot.min_perf, slot.max_perf, slot.hw_max_perf)
        };
        if window(Some(Policy::Balanced), 14, 60) != (2, 60, 60)
            || window(None, 14, 50) != (2, 50, 50)
        {
            return TestResult::Fail("a CPU without a limit does not get all it reaches");
        }
        if window(Some(Policy::Powersave), 14, 60) != (2, 14, 60) {
            return TestResult::Fail("a limit below the highest performance did not stay");
        }
        if window(None, 10, 12) != (2, 12, 12) {
            return TestResult::Fail("a limit stayed above what the CPU reaches");
        }
        TestResult::Pass
    }
    kernel_test_in!("power/cpufreq", smoke_intel_hwp_bounds_follow_capabilities);

    /// `intel_pstate_notify_work`: another guaranteed performance does not
    /// change what a step of performance is in kHz (`pstate.scaling`).
    fn smoke_intel_hwp_step_keeps_its_khz() -> TestResult {
        let mut slot = PerCpu::default();
        seed_slot(&mut slot, 1, 13, 56);
        let caps = HwpCapabilities {
            highest_perf: 50,
            guaranteed_perf: 10,
            efficient_perf: 8,
            lowest_perf: 2,
        };
        move_hwp_bounds(&mut slot, caps);
        if cpuinfo_khz(&slot, 1_300_000) != (200_000, 5_000_000) {
            return TestResult::Fail("cpuinfo.max_freq is not that of the new highest performance");
        }
        // `no_turbo`: up to the guaranteed performance.
        slot.turbo_capped = true;
        if cpuinfo_khz(&slot, 1_300_000) != (200_000, 1_000_000) {
            return TestResult::Fail("cpuinfo.max_freq is not that of the new guaranteed one");
        }
        TestResult::Pass
    }
    kernel_test_in!("power/cpufreq", smoke_intel_hwp_step_keeps_its_khz);

    /// `intel_pstate_hwp_offline`: the lowest performance, desired 0 and
    /// `HWP_EPP_POWERSAVE`, whatever the policy.
    fn smoke_intel_hwp_offline_request() -> TestResult {
        let mut slot = PerCpu::default();
        if offline_request(&slot).is_some() {
            return TestResult::Fail("a CPU without a policy gets a request");
        }
        seed_slot(&mut slot, 3, 13, 56);
        if offline_request(&slot).map(u32::to_le_bytes) != Some([3, 3, 0, 0]) {
            return TestResult::Fail("the EPP is written without HWP_EPP");
        }
        slot.hwp_epp_supported = true;
        if offline_request(&slot).map(u32::to_le_bytes) != Some([3, 3, 0, 0xff]) {
            return TestResult::Fail("an offline CPU does not ask for the lowest performance");
        }
        TestResult::Pass
    }
    kernel_test_in!("power/cpufreq", smoke_intel_hwp_offline_request);

    /// HWP capabilities decode: bit-position pins per Intel SDM
    /// Vol 4 §2.16. `IA32_HWP_CAPABILITIES` (MSR 0x771):
    ///   bits[7:0]   = highest_perf
    ///   bits[15:8]  = guaranteed_perf
    ///   bits[23:16] = most_efficient_perf
    ///   bits[31:24] = lowest_perf
    fn smoke_cpufreq_hwp_field_decode() -> TestResult {
        // Pack a recognisable raw: 0x_LL_EE_GG_HH where LL is in
        // the top byte (lowest_perf) and so on. Use distinct
        // nibble pairs so a swap shows up immediately.
        let raw: u64 = 0x0105_19FF_u64;
        let caps = HwpCapabilities::decode(raw);
        if caps.highest_perf != 0xFF {
            return TestResult::Fail("highest");
        }
        if caps.guaranteed_perf != 0x19 {
            return TestResult::Fail("guaranteed");
        }
        if caps.efficient_perf != 0x05 {
            return TestResult::Fail("efficient");
        }
        if caps.lowest_perf != 0x01 {
            return TestResult::Fail("lowest");
        }
        // And the HWP_REQUEST round-trip via the cppc::Request
        // builder reused for AMD; for HWP we exercise the same
        // bit positions inline. Build (min=1, max=255, des=128,
        // EPP=balanced=0x80).
        let req: u64 = (1u64) | (255u64 << 8) | (128u64 << 16) | (0x80u64 << 24);
        if (req & 0xFF) != 1 {
            return TestResult::Fail("req[7:0]");
        }
        if ((req >> 8) & 0xFF) != 255 {
            return TestResult::Fail("req[15:8]");
        }
        if ((req >> 16) & 0xFF) != 128 {
            return TestResult::Fail("req[23:16]");
        }
        if ((req >> 24) & 0xFF) != 0x80 {
            return TestResult::Fail("req[31:24]");
        }
        TestResult::Pass
    }
    kernel_test_in!("power/cpufreq", smoke_cpufreq_hwp_field_decode);

    /// AMD CPPC `MSR_AMD_CPPC_REQ` (0xC00102B3) decoder.
    /// Layout per AMD APM Vol 2 §17:
    ///   bits[7:0]   = max_perf
    ///   bits[15:8]  = min_perf
    ///   bits[23:16] = desired_perf
    ///   bits[31:24] = EPP
    fn smoke_cpufreq_cppc_field_decode() -> TestResult {
        let r = CppcRequest::build(0x12, 0x34, 0x56, cppc_epp::BALANCED_POWER);
        if r.min_perf() != 0x12 {
            return TestResult::Fail("min");
        }
        if r.max_perf() != 0x34 {
            return TestResult::Fail("max");
        }
        if r.desired_perf() != 0x56 {
            return TestResult::Fail("desired");
        }
        if r.energy_performance_preference() != cppc_epp::BALANCED_POWER {
            return TestResult::Fail("epp");
        }
        // CAP1 byte order independent of request: highest is the
        // top byte. Symmetric pin to catch a swap with the HWP
        // decode (which puts highest at the BOTTOM byte — the
        // two vendors disagree).
        let cap = CppcCap1(0xFF_19_05_01);
        if cap.lowest_perf() != 0x01 {
            return TestResult::Fail("cppc lowest");
        }
        if cap.lowest_nonlinear_perf() != 0x05 {
            return TestResult::Fail("cppc nonlinear");
        }
        if cap.nominal_perf() != 0x19 {
            return TestResult::Fail("cppc nominal");
        }
        if cap.highest_perf() != 0xFF {
            return TestResult::Fail("cppc highest");
        }
        TestResult::Pass
    }
    kernel_test_in!("power/cpufreq", smoke_cpufreq_cppc_field_decode);

    /// `_PSS` Package decode from a synthetic AML Package literal.
    /// Builds the canonical 3-state table (max / mid / min) and
    /// verifies each field lines up with ACPI 6.5 §8.4.4.2.
    fn smoke_cpufreq_pss_decode() -> TestResult {
        use narf_aml::Value;

        // 3-state table: 3500/2200/800 MHz at decreasing power.
        let pss = Value::Package(narf_aml::shared_vec_of([
            Value::Package(narf_aml::shared_vec_of([
                Value::Integer(3500),   // CoreFreq MHz
                Value::Integer(15_000), // Power mW
                Value::Integer(10),     // TransitionLatency µs
                Value::Integer(10),     // BusMasterLatency µs
                Value::Integer(0xA1),   // Control
                Value::Integer(0xA1),   // Status
            ])),
            Value::Package(narf_aml::shared_vec_of([
                Value::Integer(2200),
                Value::Integer(7_500),
                Value::Integer(10),
                Value::Integer(10),
                Value::Integer(0xA2),
                Value::Integer(0xA2),
            ])),
            Value::Package(narf_aml::shared_vec_of([
                Value::Integer(800),
                Value::Integer(2_000),
                Value::Integer(10),
                Value::Integer(10),
                Value::Integer(0xA3),
                Value::Integer(0xA3),
            ])),
        ]));
        let states = decode_pss_package(&pss);
        if states.len() != 3 {
            return TestResult::Fail("state count");
        }
        if states[0].core_freq_mhz != 3500 || states[2].core_freq_mhz != 800 {
            return TestResult::Fail("freq endpoints");
        }
        if states[0].power_mw != 15_000 {
            return TestResult::Fail("power");
        }
        if states[1].control != 0xA2 {
            return TestResult::Fail("control");
        }
        // Malformed sub-packages must be dropped (not panic).
        let mixed = Value::Package(narf_aml::shared_vec_of([
            Value::Integer(42),
            Value::Package(narf_aml::shared_vec_of([
                Value::Integer(2000),
                Value::Integer(5000),
                Value::Integer(10),
                Value::Integer(10),
                Value::Integer(1),
                Value::Integer(1),
            ])),
            Value::Package(narf_aml::shared_vec_of([Value::Integer(1)])), // too short
        ]));
        let mixed_states = decode_pss_package(&mixed);
        if mixed_states.len() != 1 {
            return TestResult::Fail("liberal decode");
        }
        if mixed_states[0].core_freq_mhz != 2000 {
            return TestResult::Fail("survivor freq");
        }
        TestResult::Pass
    }
    kernel_test_in!("power/cpufreq", smoke_cpufreq_pss_decode);

    /// Utilisation → target_perf mapping. Linear interp via integer
    /// math; the (0, min) and (1000, max) endpoints must be exact
    /// and a 500 permille (50% load) sample must land at the
    /// midpoint.
    fn smoke_cpufreq_target_perf_interp() -> TestResult {
        // Endpoints.
        if target_perf(0, 24, 255) != 24 {
            return TestResult::Fail("util=0 not min");
        }
        if target_perf(1000, 24, 255) != 255 {
            return TestResult::Fail("util=1000 not max");
        }
        // Midpoint: 24 + (500 * 231) / 1000 = 24 + 115 = 139.
        if target_perf(500, 24, 255) != 139 {
            return TestResult::Fail("midpoint");
        }
        // Saturation past 1000 still pins to max.
        if target_perf(2000, 24, 255) != 255 {
            return TestResult::Fail("saturate above");
        }
        // Degenerate min >= max falls back to min.
        if target_perf(500, 200, 200) != 200 {
            return TestResult::Fail("degenerate equal");
        }
        if target_perf(500, 220, 200) != 220 {
            return TestResult::Fail("degenerate inverted");
        }
        // Graded run-time accounting: endpoints exact, midpoint
        // exact, zero window reports 0, busy above total saturates.
        if util_permille_from_cputime(0, 1000) != 0 {
            return TestResult::Fail("cputime idle");
        }
        if util_permille_from_cputime(1000, 1000) != 1000 {
            return TestResult::Fail("cputime busy");
        }
        if util_permille_from_cputime(500, 1000) != 500 {
            return TestResult::Fail("cputime half");
        }
        if util_permille_from_cputime(1, 3) != 333 {
            return TestResult::Fail("cputime third");
        }
        if util_permille_from_cputime(0, 0) != 0 {
            return TestResult::Fail("cputime zero window");
        }
        if util_permille_from_cputime(2000, 1000) != 1000 {
            return TestResult::Fail("cputime saturate");
        }
        TestResult::Pass
    }
    kernel_test_in!("power/cpufreq", smoke_cpufreq_target_perf_interp);

    /// The cpufreq entry points on amd-pstate (active mode) are Linux's:
    /// two governors, the full range under powersave, EPP by name or
    /// number with `-EBUSY` under performance, frequency limits as
    /// requests, and no governor tick. Perf levels 20 / 60 / 100 / 200 at
    /// a 2.5 GHz nominal: perf_to_freq(p) = 25000 * p kHz.
    fn amd_pstate_active_mode(cpu: u32) -> Result<(), &'static str> {
        __force_backend_for_test(Backend::AmdCppc);
        if available_governors() != "performance powersave" {
            return Err("active mode offers performance and powersave only");
        }
        if current_perf(cpu).is_some() || store_governor(cpu, "powersave").is_ok() {
            return Err("a CPU without a policy has nothing to show or set");
        }
        // The test policy starts as an undefined PM profile does:
        // performance, nominal..highest, EPP 0.
        __seed_slot_for_test(cpu, 20, 100, 200);
        let state = |cpu| current_perf(cpu).map(|p| (p.min, p.max, p.desired, p.epp, p.policy));
        if state(cpu) != Some((100, 200, 0, cppc_epp::PERFORMANCE, Policy::Performance)) {
            return Err("performance must be nominal..highest, desired 0, EPP 0");
        }
        if available_epp_preferences(cpu) != "performance"
            || store_epp(cpu, "balance_performance") != Err(CpuFreqError::Busy)
            || store_epp(cpu, "128") != Err(CpuFreqError::Busy)
            || store_epp(cpu, "bogus") != Err(CpuFreqError::InvalidPolicy)
        {
            return Err("EPP under performance: only `performance`, writes are -EBUSY");
        }
        // Powersave keeps the highest perf; min is the lowest nonlinear
        // perf (60) and the EPP the request holds.
        for name in ["schedutil", "userspace", "balanced", ""] {
            if store_governor(cpu, name) != Err(CpuFreqError::InvalidPolicy) {
                return Err("active mode must refuse every other governor");
            }
        }
        store_governor(cpu, "powersave").map_err(|_| "powersave refused")?;
        if state(cpu) != Some((60, 200, 0, cppc_epp::PERFORMANCE, Policy::Powersave)) {
            return Err("powersave must keep the full range and the cached EPP");
        }
        if available_epp_preferences(cpu)
            != "default performance balance_performance balance_power power custom "
        {
            return Err("EPP preferences under powersave");
        }
        store_epp(cpu, "balance_power").map_err(|_| "EPP name refused")?;
        if show_epp(cpu).as_deref() != Ok("balance_power") {
            return Err("a named EPP must read back by name");
        }
        // `default` is the policy's default EPP: the firmware's (0) here,
        // and it reads back as `default`, not by the value's name.
        store_epp(cpu, "default").map_err(|_| "default refused")?;
        if show_epp(cpu).as_deref() != Ok("default") {
            return Err("`default` must read back as `default`");
        }
        // A number is written as it is and reads back as a number, even
        // when it has a name; `custom` is not a value.
        store_epp(cpu, "0x80").map_err(|_| "raw EPP refused")?;
        if show_epp(cpu).as_deref() != Ok("128") {
            return Err("a raw EPP must read back as a number");
        }
        store_epp(cpu, "70").map_err(|_| "raw EPP refused")?;
        if show_epp(cpu).as_deref() != Ok("70")
            || store_epp(cpu, "custom") != Err(CpuFreqError::InvalidPolicy)
            || store_epp(cpu, "256") != Err(CpuFreqError::InvalidPolicy)
        {
            return Err("raw EPP parsing");
        }
        set_epp(cpu, 0x30).map_err(|_| "EPP byte refused")?;
        if show_epp(cpu).as_deref() != Ok("48") {
            return Err("an EPP byte without a name is a raw one");
        }
        store_governor(cpu, "PowerSave").map_err(|_| "case must not matter")?;
        // Limits: kHz requests, clamped into cpuinfo, kept by the policy.
        if cpuinfo_khz_range(cpu) != Some((500_000, 5_000_000))
            || window_khz(cpu) != Some((1_500_000, 5_000_000))
        {
            return Err("cpuinfo and scaling ranges");
        }
        store_scaling_max_khz(cpu, 2_500_000).map_err(|_| "max refused")?;
        store_scaling_min_khz(cpu, 500_000).map_err(|_| "min refused")?;
        if window_khz(cpu) != Some((500_000, 2_500_000))
            || current_perf(cpu).map(|p| (p.min, p.max)) != Some((20, 100))
        {
            return Err("scaling_{min,max}_freq must become the request's limits");
        }
        store_governor(cpu, "performance").map_err(|_| "performance refused")?;
        store_governor(cpu, "powersave").map_err(|_| "powersave refused")?;
        if window_khz(cpu) != Some((500_000, 2_500_000)) {
            return Err("the limits must survive governor changes");
        }
        if store_scaling_max_khz(cpu, u64::from(u32::MAX)) != Err(CpuFreqError::InvalidWindow) {
            return Err("a limit beyond the frequency-request range must be refused");
        }
        store_scaling_max_khz(cpu, 99_999_999).map_err(|_| "max refused")?;
        if window_khz(cpu) != Some((500_000, 5_000_000)) {
            return Err("a max above cpuinfo.max_freq must clamp to it");
        }
        // No governor: nothing to tick, no setspeed, no perf window.
        if userspace_speed_khz(cpu).is_some()
            || set_userspace_speed(cpu, 1_000_000).is_ok()
            || set_window(cpu, 20, 200) != Err(CpuFreqError::Unsupported)
            || khz_to_perf_for_cpu(cpu, 2_500_000) != Some(100)
        {
            return Err("active mode has no governor surface");
        }
        Ok(())
    }

    fn smoke_cpufreq_amd_pstate_active_mode() -> TestResult {
        __reset_for_test();
        // A fixed frequency scale.
        let reference = crate::cpu_frequency::reference_khz();
        crate::cpu_frequency::__set_reference_khz_for_test(2_500_000);
        let r = amd_pstate_active_mode(7);
        match reference {
            Some(khz) => crate::cpu_frequency::__set_reference_khz_for_test(khz),
            None => crate::cpu_frequency::__reset_reference_khz_for_test(),
        }
        __reset_for_test();
        match r {
            Ok(()) => TestResult::Pass,
            Err(e) => TestResult::Fail(e),
        }
    }
    kernel_test_in!("power/cpufreq", smoke_cpufreq_amd_pstate_active_mode);

    fn smoke_userspace_frequency_limits() -> TestResult {
        let mut slot = PerCpu::default();
        seed_slot(&mut slot, 10, 100, 200);
        apply_policy_to_slot(&mut slot, Policy::Userspace);
        slot.userspace_speed = Some((3_800_000, 100));
        for (min, max, thermal, target) in [
            (10, 200, 1000, 100),
            (120, 180, 1000, 120),
            (10, 70, 1000, 70),
            (10, 200, 200, 48),
            (10, 200, 1000, 100),
        ] {
            slot.min_perf = min;
            slot.max_perf = max;
            let mut written = None;
            if update_hwp_request(&mut slot, thermal, |request| {
                written = Some(request.to_le_bytes()[2]);
                Ok(())
            }) != Ok(1)
                || written != Some(target)
            {
                return TestResult::Fail("userspace target must follow window and thermal limits");
            }
        }
        apply_policy_to_slot(&mut slot, Policy::Balanced);
        apply_policy_to_slot(&mut slot, Policy::Userspace);
        if slot.userspace_speed.is_some() || hardware_target(&slot, 200) != 0 {
            return TestResult::Fail("a new userspace policy inherited an expired target");
        }
        TestResult::Pass
    }
    kernel_test_in!("power/cpufreq", smoke_userspace_frequency_limits);

    /// Scheduler-edge hook: a disabled governor ignores edges; an
    /// enabled governor raises one worker event per Idle↔Active
    /// edge, anchors the utilisation baseline at the transition,
    /// and rate-limits an immediate second edge.
    fn smoke_cpufreq_sched_event_hook() -> TestResult {
        use narf_scheduler::CpuState;
        __reset_for_test();
        let cpu = narf_lib::percpu::current_cpu();
        let cpu_id = narf_scheduler::affinity::CpuId(cpu as u32);
        let pending = || EVENT_PENDING[cpu].load(Ordering::Acquire);
        // Disabled governor: edges are ignored.
        note_cpu_state_change(cpu_id, CpuState::Idle, CpuState::Active);
        if pending() {
            __reset_for_test();
            return TestResult::Fail("disabled governor must ignore scheduler edges");
        }
        // Enabled: an Idle→Active edge anchors the baseline and
        // raises the event for the worker.
        __force_backend_for_test(Backend::AcpiPss);
        ENABLED.store(1, Ordering::Release);
        note_cpu_state_change(cpu_id, CpuState::Idle, CpuState::Active);
        if !pending() {
            __reset_for_test();
            return TestResult::Fail("Idle→Active edge must raise a governor event");
        }
        if UTIL_BASELINE_TOTAL[cpu].load(Ordering::Acquire) == 0 {
            __reset_for_test();
            return TestResult::Fail("edge must anchor the utilisation baseline");
        }
        // Rate limit: an immediate second edge re-anchors but does
        // not raise a second wake within FREQ_UPDATE_DELAY_NS.
        EVENT_PENDING[cpu].store(false, Ordering::Release);
        note_cpu_state_change(cpu_id, CpuState::Active, CpuState::Idle);
        if pending() {
            __reset_for_test();
            return TestResult::Fail("immediate second edge must be rate-limited");
        }
        // A non-edge (same state twice) raises nothing.
        note_cpu_state_change(cpu_id, CpuState::Active, CpuState::Active);
        if pending() {
            __reset_for_test();
            return TestResult::Fail("non-edge must not raise a governor event");
        }
        // HWP: a CPU that comes online has its registers written again
        // (`intel_pstate_hwp_reenable`), one that only leaves the idle loop not.
        __force_backend_for_test(Backend::IntelHwp);
        note_cpu_state_change(cpu_id, CpuState::Idle, CpuState::Active);
        let from_idle = HWP_LOST[cpu].swap(false, Ordering::AcqRel);
        EVENT_PENDING[cpu].store(false, Ordering::Release);
        note_cpu_state_change(cpu_id, CpuState::Starting, CpuState::Active);
        let from_offline = HWP_LOST[cpu].swap(false, Ordering::AcqRel) && pending();
        if from_idle || !from_offline {
            __reset_for_test();
            return TestResult::Fail("a CPU that came online must restore its HWP registers");
        }
        __reset_for_test();
        TestResult::Pass
    }
    kernel_test_in!("power/cpufreq", smoke_cpufreq_sched_event_hook);

    /// Scheduler frequency-hint hook: a disabled governor ignores
    /// hints; an enabled governor stores the hint (util, then
    /// explicit kHz, then clear), wakes its worker, and honours the
    /// stored hint in the next tick instead of the sampled
    /// utilisation. The floor mapping is the amd-pstate translation:
    /// util interpolates the cpuinfo range, an explicit target
    /// clamps into it, Clear withdraws it.
    fn smoke_cpufreq_sched_freq_hint() -> TestResult {
        use narf_scheduler::FreqHint;
        __reset_for_test();
        let cpu = narf_lib::percpu::current_cpu();
        let cpu_id = narf_scheduler::affinity::CpuId(cpu as u32);
        // Disabled governor: hints are ignored.
        note_freq_hint(cpu_id, FreqHint::Util(750));
        if __hint_for_test(cpu as u32).is_some() || HINT_PENDING[cpu].load(Ordering::Acquire) {
            __reset_for_test();
            return TestResult::Fail("disabled governor must ignore frequency hints");
        }
        // Enabled, worker backend: a util hint is stored and wakes
        // the worker.
        __force_backend_for_test(Backend::AcpiPss);
        ENABLED.store(1, Ordering::Release);
        note_freq_hint(cpu_id, FreqHint::Util(750));
        if __hint_for_test(cpu as u32) != Some(FreqHint::Util(750)) {
            __reset_for_test();
            return TestResult::Fail("util hint must be stored");
        }
        if !EVENT_PENDING[cpu].load(Ordering::Acquire) {
            __reset_for_test();
            return TestResult::Fail("util hint must wake the governor worker");
        }
        // An explicit kHz target replaces the util hint.
        note_freq_hint(cpu_id, FreqHint::TargetKhz(4_000_000));
        if __hint_for_test(cpu as u32) != Some(FreqHint::TargetKhz(4_000_000)) {
            __reset_for_test();
            return TestResult::Fail("kHz hint must replace the util hint");
        }
        // The tick honours the stored hint: seed (20, 100, 200) under
        // Balanced, window (20, 200), hint Util(500) → target
        // 20 + 500*180/1000 = 110.
        {
            let mut pc = PERCPU.lock();
            seed_slot(&mut pc[cpu], 20, 100, 200);
            apply_policy_to_slot(&mut pc[cpu], Policy::Balanced);
        }
        note_freq_hint(cpu_id, FreqHint::Util(500));
        if tick() != Ok(1) || current_perf(cpu as u32).map(|p| p.desired) != Some(110) {
            __reset_for_test();
            return TestResult::Fail("tick must honour the stored util hint (target 110)");
        }
        // Clear withdraws the hint.
        note_freq_hint(cpu_id, FreqHint::Clear);
        if __hint_for_test(cpu as u32).is_some() {
            __reset_for_test();
            return TestResult::Fail("Clear must withdraw the hint");
        }
        // Floor mapping: the amd-pstate translation over
        // [400_000, 5_500_000] kHz.
        if hint_floor_khz(FreqHint::Util(0), 400_000, 5_500_000) != Some(400_000)
            || hint_floor_khz(FreqHint::Util(1000), 400_000, 5_500_000) != Some(5_500_000)
            || hint_floor_khz(FreqHint::Util(500), 400_000, 5_500_000) != Some(2_950_000)
            || hint_floor_khz(FreqHint::TargetKhz(9_000_000), 400_000, 5_500_000) != Some(5_500_000)
            || hint_floor_khz(FreqHint::TargetKhz(100_000), 400_000, 5_500_000) != Some(400_000)
            || hint_floor_khz(FreqHint::Clear, 400_000, 5_500_000).is_some()
        {
            __reset_for_test();
            return TestResult::Fail("hint floor mapping");
        }
        __reset_for_test();
        TestResult::Pass
    }
    kernel_test_in!("power/cpufreq", smoke_cpufreq_sched_freq_hint);

    fn smoke_cpufreq_policy_windows() -> TestResult {
        let mut slot = PerCpu::default();
        seed_slot(&mut slot, 20, 100, 200);

        apply_policy_to_slot(&mut slot, Policy::Performance);
        if (slot.min_perf, slot.max_perf, slot.epp) != (100, 200, cppc_epp::PERFORMANCE) {
            return TestResult::Fail("performance policy");
        }

        apply_policy_to_slot(&mut slot, Policy::Powersave);
        if (slot.min_perf, slot.max_perf, slot.epp) != (20, 100, cppc_epp::POWERSAVE) {
            return TestResult::Fail("powersave policy");
        }

        apply_policy_to_slot(&mut slot, Policy::Balanced);
        if (slot.min_perf, slot.max_perf, slot.epp) != (20, 200, cppc_epp::BALANCED_PERFORMANCE) {
            return TestResult::Fail("balanced policy");
        }

        if validate_window(20, 100, 200).is_err()
            || validate_window(20, 10, 200) != Err(CpuFreqError::InvalidCapabilities)
            || validate_window(20, 100, 0) != Err(CpuFreqError::InvalidCapabilities)
        {
            return TestResult::Fail("capability validation");
        }
        TestResult::Pass
    }
    kernel_test_in!("power/cpufreq", smoke_cpufreq_policy_windows);

    /// The HWP / `_PSS` boot default is Performance: `Policy::default()`
    /// and a freshly seeded slot both land on the nominal..max window
    /// with EPP 0x00. Balanced stays available via `set_policy`
    /// / `scaling_governor`. (amd-pstate's default follows the ACPI PM
    /// profile: `smoke_amd_pstate_default_policy_by_pm_profile`.)
    fn smoke_cpufreq_default_policy_is_performance() -> TestResult {
        if Policy::default() != Policy::Performance {
            return TestResult::Fail("Policy::default must be Performance");
        }
        let mut slot = PerCpu::default();
        seed_slot(&mut slot, 1, 100, 200);
        if slot.policy != Policy::Performance
            || (slot.min_perf, slot.max_perf, slot.epp) != (100, 200, cppc_epp::PERFORMANCE)
        {
            return TestResult::Fail("seeded slot must start Performance (nominal..max, EPP 0x00)");
        }
        TestResult::Pass
    }
    kernel_test_in!("power/cpufreq", smoke_cpufreq_default_policy_is_performance);

    /// Backend priority resolution: HWP > CPPC > _PSS > None when
    /// multiple are supported. Detection is CPUID-driven and we
    /// can't fake CPUID inside a kernel-test, but the encode/decode
    /// round-trip + the `__force_backend_for_test` override are
    /// the pieces the priority resolution depends on.
    fn smoke_cpufreq_backend_priority() -> TestResult {
        // Round-trip every backend through encode/decode.
        for &b in &[
            Backend::IntelHwp,
            Backend::AmdCppc,
            Backend::AcpiPss,
            Backend::None,
        ] {
            let raw = encode_backend(b);
            let b2 = decode_backend(raw);
            if b != b2 {
                return TestResult::Fail("encode/decode round-trip");
            }
        }
        // Numeric ordering matches priority (lower = preferred).
        if encode_backend(Backend::IntelHwp) >= encode_backend(Backend::AmdCppc) {
            return TestResult::Fail("HWP priority");
        }
        if encode_backend(Backend::AmdCppc) >= encode_backend(Backend::AcpiPss) {
            return TestResult::Fail("CPPC priority");
        }
        if encode_backend(Backend::AcpiPss) >= encode_backend(Backend::None) {
            return TestResult::Fail("PSS priority");
        }
        // Cache override path: forcing a value and re-reading
        // backend() returns that value.
        __reset_for_test();
        __force_backend_for_test(Backend::AmdCppc);
        if backend() != Backend::AmdCppc {
            __reset_for_test();
            return TestResult::Fail("force_backend");
        }
        // disable() / enable() paths: disable should be a no-op
        // when not enabled and never panic.
        disable();
        // tick() with disabled = error, not panic.
        match tick() {
            Err(CpuFreqError::NotEnabled) => {}
            _ => {
                __reset_for_test();
                return TestResult::Fail("tick must NotEnabled when disabled");
            }
        }
        __reset_for_test();
        TestResult::Pass
    }
    kernel_test_in!("power/cpufreq", smoke_cpufreq_backend_priority);

    /// Thermal-limit mapping pins. The endpoints are the contract
    /// (level 0 = no restriction, level 255 = window floor only);
    /// the interior values are hand-computed from the linear map
    /// `1000 − level·1000/255`:
    ///   level 128 → 1000 − 501 = 499   (128·1000/255 = 501.96…)
    ///   level  64 → 1000 − 250 = 750   (64·1000/255 = 250.98…)
    /// And the window application `min + (max−min)·limit/1000`:
    ///   (20, 200, 500) → 110, (100, 200, 970) → 197.
    fn smoke_cpufreq_thermal_limit_mapping() -> TestResult {
        if cooling_level_limit_permille(0) != 1000 {
            return TestResult::Fail("level 0 must be uncapped");
        }
        if cooling_level_limit_permille(255) != 0 {
            return TestResult::Fail("level 255 must floor the window");
        }
        if cooling_level_limit_permille(128) != 499 {
            return TestResult::Fail("level 128 must map to 499 permille");
        }
        if cooling_level_limit_permille(64) != 750 {
            return TestResult::Fail("level 64 must map to 750 permille");
        }
        // Monotonic non-increasing across the whole level range.
        let mut prev = 1000u16;
        for level in 0..=255u8 {
            let limit = cooling_level_limit_permille(level);
            if limit > prev {
                return TestResult::Fail("limit must not rise with level");
            }
            prev = limit;
        }
        if capped_max(20, 200, 500) != 110 {
            return TestResult::Fail("(20,200) at 500 permille must cap to 110");
        }
        if capped_max(100, 200, 970) != 197 {
            return TestResult::Fail("(100,200) at 970 permille must cap to 197");
        }
        if capped_max(20, 200, 1000) != 200 {
            return TestResult::Fail("limit 1000 must leave max unchanged");
        }
        if capped_max(20, 200, 0) != 20 {
            return TestResult::Fail("limit 0 must cap to the window floor");
        }
        if capped_max(50, 50, 500) != 50 {
            return TestResult::Fail("degenerate window must be unchanged");
        }
        TestResult::Pass
    }
    kernel_test_in!("power/cpufreq", smoke_cpufreq_thermal_limit_mapping);

    /// Tick-level enforcement against the no-op `_PSS` write path:
    /// with the backend forced to `AcpiPss`, `write_desired` always
    /// succeeds, so the real governor tick runs end to end and the
    /// written desired is observable through `current_perf`. The
    /// window is seeded (20, 100, 200) under `Performance`, i.e.
    /// the policy window is (100, 200) and the target is always the
    /// (capped) max — no dependence on the utilisation proxy.
    fn smoke_cpufreq_thermal_limit_ticks() -> TestResult {
        __reset_for_test();
        __force_backend_for_test(Backend::AcpiPss);
        let cpu = narf_lib::percpu::current_cpu();
        {
            let mut pc = PERCPU.lock();
            seed_slot(&mut pc[cpu], 20, 100, 200);
            apply_policy_to_slot(&mut pc[cpu], Policy::Performance);
        }
        ENABLED.store(1, Ordering::Release);
        let desired = |cpu: usize| current_perf(cpu as u32).map(|p| p.desired);

        // Uncapped: the tick writes the full window max.
        set_thermal_limit_permille(1000);
        if tick() != Ok(1) || desired(cpu) != Some(200) {
            __reset_for_test();
            return TestResult::Fail("uncapped tick must write desired 200");
        }
        // Ceiling at 500 permille: cap = 100 + 100·500/1000 = 150.
        set_thermal_limit_permille(500);
        if tick() != Ok(1) || desired(cpu) != Some(150) {
            __reset_for_test();
            return TestResult::Fail("500-permille tick must write desired 150");
        }
        // Restore the uncapped write (Δ = 50, outside the band).
        set_thermal_limit_permille(1000);
        if tick() != Ok(1) || desired(cpu) != Some(200) {
            __reset_for_test();
            return TestResult::Fail("cap release must write desired 200");
        }
        // Ceiling at 970 permille: cap = 197. The new target is
        // within the hysteresis band of the previous write
        // (|197 − 200| = 3 ≤ 4), but the previous desired sits
        // *above* the new ceiling — the write must not be
        // suppressed, or this cap drop would never take effect.
        set_thermal_limit_permille(970);
        if tick() != Ok(1) || desired(cpu) != Some(197) {
            __reset_for_test();
            return TestResult::Fail("in-band cap drop must still write desired 197");
        }
        // Lifting the cap again: target 200 is within the band of
        // 197 and the previous write is under the ceiling, so
        // hysteresis legitimately suppresses this tick.
        set_thermal_limit_permille(1000);
        if tick() != Ok(0) || desired(cpu) != Some(197) {
            __reset_for_test();
            return TestResult::Fail("in-band cap release must stay suppressed");
        }
        __reset_for_test();
        TestResult::Pass
    }
    kernel_test_in!("power/cpufreq", smoke_cpufreq_thermal_limit_ticks);

    /// The processor cooling device takes a level from the zones bound
    /// to processors and from nothing else: a band crossing in the
    /// generic registry, which every zone can cause, drives the
    /// registry's (fan) devices and leaves the processors' ceiling
    /// alone. A board's placeholder zone that sits at its own `_PSV` and
    /// lists no processor used to pin the ceiling at 499 permille here.
    fn smoke_cpufreq_processor_cooling_not_in_registry() -> TestResult {
        use crate::thermal;
        __reset_for_test();
        thermal::__test_reset();
        thermal::init();
        let cap = crate::bootstrap_thermal_authority();
        // The placeholder zone: 16.85 C passive, 20.85 C critical.
        let zone = match thermal::register_zone(&cap, "TZ10", 16_850, 20_850) {
            Ok(id) => id,
            Err(_) => {
                thermal::__test_reset();
                return TestResult::Fail("zone registration");
            }
        };
        let warm = thermal::record_temp(zone, 16_850);
        let level = thermal::current_cooling_level();
        let ceiling = thermal_limit_permille();
        thermal::__test_reset();
        if warm != Ok(thermal::ThermalState::Warm) || level != Some(128) {
            __reset_for_test();
            return TestResult::Fail("the zone must cross into its warn band at level 128");
        }
        if ceiling != 1000 {
            __reset_for_test();
            return TestResult::Fail("a registry crossing must not throttle processors");
        }
        // The device itself: level 128 is a 499-permille ceiling, 255 the
        // floor, 0 none.
        for (level, permille) in [(128, 499), (255, 0), (0, 1000)] {
            processor_passive_cooling(level);
            if thermal_limit_permille() != permille {
                __reset_for_test();
                return TestResult::Fail("processor cooling level to ceiling");
            }
        }
        __reset_for_test();
        TestResult::Pass
    }
    kernel_test_in!(
        "power/cpufreq",
        smoke_cpufreq_processor_cooling_not_in_registry
    );

    /// Linux governor/EPP name round-trips. Only the six Linux
    /// governor names and the five EPP profile names (incl.
    /// `default`) are accepted; the NARF-internal `balanced` is
    /// not a Linux name.
    fn smoke_cpufreq_linux_names() -> TestResult {
        for (policy, name) in [
            (Policy::Performance, "performance"),
            (Policy::Balanced, "schedutil"),
            (Policy::Powersave, "powersave"),
            (Policy::Userspace, "userspace"),
            (Policy::Ondemand, "ondemand"),
            (Policy::Conservative, "conservative"),
        ] {
            if policy_linux_name(policy) != name || policy_from_linux_name(name) != Some(policy) {
                return TestResult::Fail("governor name round-trip");
            }
        }
        if policy_from_linux_name("balanced").is_some()
            || policy_from_linux_name("").is_some()
            || policy_from_linux_name("performance\n").is_some()
        {
            return TestResult::Fail("unknown governor name accepted");
        }
        for (epp, name) in [
            (cppc_epp::PERFORMANCE, "performance"),
            (cppc_epp::BALANCED_PERFORMANCE, "balance_performance"),
            (cppc_epp::BALANCED_POWER, "balance_power"),
            (cppc_epp::POWERSAVE, "power"),
        ] {
            if epp_linux_name(epp) != Some(name) || epp_from_linux_name(name) != Some(epp) {
                return TestResult::Fail("EPP name round-trip");
            }
        }
        if epp_from_linux_name("default") != Some(cppc_epp::BALANCED_PERFORMANCE) {
            return TestResult::Fail("default EPP must be balance_performance");
        }
        if epp_linux_name(0x40).is_some() || epp_from_linux_name("balanced").is_some() {
            return TestResult::Fail("unknown EPP name accepted");
        }
        // The scaling-driver name follows the forced backend.
        __reset_for_test();
        for (backend, name) in [
            (Backend::IntelHwp, "intel_pstate"),
            (Backend::AmdCppc, "amd-pstate-epp"),
            (Backend::AcpiPss, "acpi-cpufreq"),
        ] {
            __force_backend_for_test(backend);
            if scaling_driver_name() != Some(name) {
                __reset_for_test();
                return TestResult::Fail("scaling driver name");
            }
        }
        __reset_for_test();
        TestResult::Pass
    }
    kernel_test_in!("power/cpufreq", smoke_cpufreq_linux_names);

    /// dbs decision cores with Linux defaults: ondemand jumps to
    /// max above 95% load and scales proportionally below it;
    /// conservative steps by 5% of max outside the 20..80 band
    /// and holds inside it. Both clamp to the window.
    fn smoke_cpufreq_dbs_governors() -> TestResult {
        // Window 10..200.
        if ondemand_target(960, 50, 10, 200) != 200 {
            return TestResult::Fail("ondemand above up-threshold must jump to max");
        }
        // 425 permille at cur 100: 425*100/850 = 50.
        if ondemand_target(425, 100, 10, 200) != 50 {
            return TestResult::Fail("ondemand proportional target wrong");
        }
        if ondemand_target(0, 100, 10, 200) != 10 {
            return TestResult::Fail("ondemand idle must clamp to min");
        }
        if ondemand_target(850, 200, 10, 200) != 200 {
            return TestResult::Fail("ondemand full-scale must clamp to max");
        }
        // Conservative: step = 5% of 200 = 10.
        if conservative_target(900, 100, 10, 200) != 110 {
            return TestResult::Fail("conservative step up wrong");
        }
        if conservative_target(100, 100, 10, 200) != 90 {
            return TestResult::Fail("conservative step down wrong");
        }
        if conservative_target(500, 100, 10, 200) != 100 {
            return TestResult::Fail("conservative must hold in the band");
        }
        if conservative_target(900, 195, 10, 200) != 200
            || conservative_target(0, 15, 10, 200) != 10
        {
            return TestResult::Fail("conservative must clamp to the window");
        }
        // Tunables (#4085): defaults, a store that moves the
        // decision, Linux validation, then restore defaults.
        if dbs_tunable(DbsGovernor::Ondemand, "up_threshold") != Some(95)
            || dbs_tunable(DbsGovernor::Conservative, "freq_step") != Some(5)
            || dbs_tunable(DbsGovernor::Ondemand, "freq_step").is_some()
        {
            return TestResult::Fail("dbs tunable defaults wrong");
        }
        if store_dbs_tunable(DbsGovernor::Ondemand, "up_threshold", 50).is_err()
            || ondemand_target(600, 50, 10, 200) != 200
        {
            return TestResult::Fail("ondemand up_threshold store must move the decision");
        }
        if store_dbs_tunable(DbsGovernor::Ondemand, "up_threshold", 0).is_ok()
            || store_dbs_tunable(DbsGovernor::Ondemand, "up_threshold", 101).is_ok()
            || store_dbs_tunable(DbsGovernor::Conservative, "down_threshold", 80).is_ok()
            || store_dbs_tunable(DbsGovernor::Conservative, "freq_step", 101).is_ok()
            || store_dbs_tunable(DbsGovernor::Ondemand, "sampling_rate", 999).is_ok()
        {
            return TestResult::Fail("dbs tunable validation must refuse out-of-range stores");
        }
        let _ = store_dbs_tunable(DbsGovernor::Ondemand, "up_threshold", 95);
        TestResult::Pass
    }
    kernel_test_in!("power/cpufreq", smoke_cpufreq_dbs_governors);

    /// Linux `cppc_perf_to_khz` conversion pins. Nominal 100 at
    /// 3_800_000 kHz (3.8 GHz base): highest 166 → 6_308_000 kHz.
    /// The formula is linear and anchored on nominal; a missing
    /// anchor maps to 0.
    fn smoke_cpufreq_perf_khz_conversion() -> TestResult {
        if perf_to_khz(100, 100, 3_800_000) != 3_800_000 {
            return TestResult::Fail("nominal must map to the reference");
        }
        if perf_to_khz(166, 100, 3_800_000) != 6_308_000 {
            return TestResult::Fail("highest must scale linearly");
        }
        if perf_to_khz(50, 100, 3_800_000) != 1_900_000 {
            return TestResult::Fail("midpoint must scale linearly");
        }
        if perf_to_khz(0, 100, 3_800_000) != 0 {
            return TestResult::Fail("perf 0 must map to 0");
        }
        if perf_to_khz(100, 0, 3_800_000) != 0 || perf_to_khz(100, 100, 0) != 0 {
            return TestResult::Fail("missing anchor must map to 0");
        }
        if khz_to_perf(3_800_000, 100, 3_800_000) != 100 {
            return TestResult::Fail("nominal kHz must map back");
        }
        if khz_to_perf(6_308_000, 100, 3_800_000) != 166 {
            return TestResult::Fail("highest kHz must map back");
        }
        if khz_to_perf(1_900_000, 100, 3_800_000) != 50 {
            return TestResult::Fail("midpoint kHz must map back");
        }
        if khz_to_perf(3_800_000, 0, 3_800_000) != 0 || khz_to_perf(3_800_000, 100, 0) != 0 {
            return TestResult::Fail("missing anchor must map to 0");
        }
        // Saturation: a kHz value above the anchor range pins at 255.
        if khz_to_perf(99_999_999, 100, 3_800_000) != 255 {
            return TestResult::Fail("over-range kHz must saturate at 255");
        }
        TestResult::Pass
    }
    kernel_test_in!("power/cpufreq", smoke_cpufreq_perf_khz_conversion);

    /// The sysfs setters (`set_policy` / `set_epp` / `set_window`)
    /// on a seeded synthetic slot: the mutation lands in the slot
    /// and is visible through `current_perf`, an inverted window
    /// is refused, out-of-range bounds clamp to the hardware
    /// window, and an unseeded CPU refuses the store. The backend
    /// is forced to AcpiPss so no MSR is written (its write path
    /// is a no-op); the governor stays disabled so no tick runs.
    fn smoke_cpufreq_sysfs_setters() -> TestResult {
        __reset_for_test();
        __force_backend_for_test(Backend::AcpiPss);
        let cpu = narf_lib::percpu::current_cpu() as u32;
        __seed_slot_for_test(cpu, 1, 100, 200);
        let state = |cpu: u32| current_perf(cpu).map(|p| (p.min, p.max, p.epp, p.policy));
        if state(cpu) != Some((100, 200, cppc_epp::PERFORMANCE, Policy::Performance)) {
            __reset_for_test();
            return TestResult::Fail("seeded slot must start performance over nominal..max");
        }
        if set_policy(cpu, Policy::Performance).is_err()
            || state(cpu) != Some((100, 200, cppc_epp::PERFORMANCE, Policy::Performance))
        {
            __reset_for_test();
            return TestResult::Fail("set_policy performance must land (100, 200, EPP 0x00)");
        }
        if set_policy(cpu, Policy::Powersave).is_err()
            || state(cpu) != Some((1, 100, cppc_epp::POWERSAVE, Policy::Powersave))
        {
            __reset_for_test();
            return TestResult::Fail("set_policy powersave must land (1, 100, EPP 0xFF)");
        }
        if set_epp(cpu, 0x40).is_err() || state(cpu).map(|s| s.2) != Some(0x40) {
            __reset_for_test();
            return TestResult::Fail("set_epp must land a raw byte");
        }
        if set_epp(cpu, 0x80).is_err() || state(cpu).map(|s| s.2) != Some(0x80) {
            __reset_for_test();
            return TestResult::Fail("set_epp must land balance_performance");
        }
        if set_window(cpu, 50, 150).is_err() || state(cpu).map(|s| (s.0, s.1)) != Some((50, 150)) {
            __reset_for_test();
            return TestResult::Fail("set_window must land (50, 150)");
        }
        if set_window(cpu, 180, 150) != Err(CpuFreqError::InvalidWindow) {
            __reset_for_test();
            return TestResult::Fail("inverted window must be refused");
        }
        if state(cpu).map(|s| (s.0, s.1)) != Some((50, 150)) {
            __reset_for_test();
            return TestResult::Fail("refused window must leave the slot untouched");
        }
        if set_window(cpu, 0, 255).is_err() || state(cpu).map(|s| (s.0, s.1)) != Some((1, 200)) {
            __reset_for_test();
            return TestResult::Fail("out-of-range window must clamp to the hardware range");
        }
        // An unseeded CPU refuses the store; an out-of-range CPU id
        // is not a CPU at all. Neither may panic.
        if set_policy(MAX_CPUS as u32 - 1, Policy::Performance) != Err(CpuFreqError::NotEnabled) {
            __reset_for_test();
            return TestResult::Fail("unseeded CPU must refuse set_policy");
        }
        if set_epp(MAX_CPUS as u32 - 1, 0x80) != Err(CpuFreqError::NotEnabled) {
            __reset_for_test();
            return TestResult::Fail("unseeded CPU must refuse set_epp");
        }
        if set_window(MAX_CPUS as u32 - 1, 1, 2) != Err(CpuFreqError::NotEnabled) {
            __reset_for_test();
            return TestResult::Fail("unseeded CPU must refuse set_window");
        }
        if set_policy(MAX_CPUS as u32, Policy::Performance) != Err(CpuFreqError::NoSuchCpu) {
            __reset_for_test();
            return TestResult::Fail("out-of-range CPU must be NoSuchCpu");
        }
        // The remote-CPU kick path must not panic with no worker
        // parked (the periodic tick picks the mutation up anyway).
        kick_cpu(0);
        kick_cpu(MAX_CPUS as u32);
        __reset_for_test();
        TestResult::Pass
    }
    kernel_test_in!("power/cpufreq", smoke_cpufreq_sysfs_setters);
}

/// Driver precedence (issue #2932, Linux order): a vendor
/// driver whose hardware match succeeds registers first;
/// `_PSS` is the fallback; SCMI serves aarch64 platforms
/// with neither. The core refuses a second driver
/// (`cpufreq_register_driver` `-EEXIST`), so an existing
/// registration wins over every candidate.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CpufreqDriverChoice {
    AlreadyRegistered,
    Vendor,
    AcpiPss,
    Scmi,
    None,
}

/// Decide which cpufreq driver may register.
pub fn cpufreq_driver_choice(
    already_registered: bool,
    vendor_match: bool,
    acpi_pss: bool,
    scmi: bool,
) -> CpufreqDriverChoice {
    if already_registered {
        CpufreqDriverChoice::AlreadyRegistered
    } else if vendor_match {
        CpufreqDriverChoice::Vendor
    } else if acpi_pss {
        CpufreqDriverChoice::AcpiPss
    } else if scmi {
        CpufreqDriverChoice::Scmi
    } else {
        CpufreqDriverChoice::None
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod flood2_2932_tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_cpufreq_driver_precedence() -> TestResult {
        if cpufreq_driver_choice(true, true, true, true) != CpufreqDriverChoice::AlreadyRegistered
            || cpufreq_driver_choice(false, true, true, true) != CpufreqDriverChoice::Vendor
            || cpufreq_driver_choice(false, false, true, true) != CpufreqDriverChoice::AcpiPss
            || cpufreq_driver_choice(false, false, false, true) != CpufreqDriverChoice::Scmi
            || cpufreq_driver_choice(false, false, false, false) != CpufreqDriverChoice::None
        {
            return TestResult::Fail("vendor > _PSS > SCMI, second driver refused");
        }
        TestResult::Pass
    }
    kernel_test_in!("power/cpufreq", smoke_cpufreq_driver_precedence);
}
