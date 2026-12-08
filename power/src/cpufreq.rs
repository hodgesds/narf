// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! CPUFreq governor — schedutil-style on top of HWP / CPPC / `_PSS`.
//!
//! Builds on the existing P-state programs in `hwp.rs` (Intel) and
//! `cppc.rs` (AMD): those modules read capabilities + program a
//! one-shot bring-up request at Stage::Subsys, leaving the hardware
//! to autonomously pick a P-state inside the supplied window. This
//! module applies policy and thermal bounds on the owning CPU. Intel HWP
//! and AMD CPPC select performance autonomously within that window
//! under Balanced and Powersave (desired 0, EPP hint); CPPC does the
//! same under Performance (desired 0, EPP 0x00), matching Linux
//! amd-pstate EPP mode, while HWP keeps an explicit desired there.
//! An explicit userspace target requests a thermally bounded
//! performance level.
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
//!      `MSR_AMD_CPPC_REQ` (0xC001_02B3). Linux:
//!      `amd_pstate.c` `amd_pstate_update_perf` /
//!      `amd_pstate.c::shmem_set_epp`.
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
//! Under EPP/autonomous policies (Balanced, Powersave, Userspace)
//! the CPPC backend writes `desired_perf = 0`, exactly like
//! Linux amd-pstate in ACTIVE (EPP) mode ("set desired perf as
//! zero to allow EPP firmware control"): the firmware picks inside
//! the `[min, max]` window under the EPP hint. `Performance` does
//! the same on CPPC (desired 0, EPP 0x00), matching Linux
//! amd-pstate EPP mode. Whether autonomous selection restores uniform
//! boosting on the narf.12 per-core split is unverified firmware
//! behavior; it needs a hardware A/B before it is treated as a fix,
//! see `update_cppc_request`. The `Performance` floor is the
//! BIOS-programmed CPPC request min when nonzero, else the nominal
//! (Linux's `bios_min_perf ?: nominal_perf`). The HWP backend keeps an explicit
//! desired for `Performance`, and only the legacy `_PSS` backend —
//! which has no autonomous firmware selector — keeps the explicit
//! graded schedutil target. The HWP path already wrote desired 0
//! for these policies. A CPPC request that recomputes to the same
//! bytes as the last write skips the WRMSR, the amd-pstate request
//! cache.
//!
//! Hysteresis is a simple one-shot guard: a recompute that lands
//! within `HYSTERESIS_BAND` of the previously-written value is
//! skipped to avoid MSR-write spam on a CPU bouncing through a
//! workload boundary. The Linux schedutil module uses a similar
//! down-rate-limit; we keep it cheaper at this stage.
//!
//! ## Thermal limit (passive cooling)
//!
//! ACPI 6.5 §11.3: when a thermal zone crosses its passive trip
//! point (`_PSV`), the OS reduces the *performance* of the device
//! in the zone's passive cooling path — for a processor, its clock
//! rate. The generic thermal registry maps `_PSV` onto the zone's
//! warn band and its governor raises a cooling level on the
//! crossing; this governor exposes the matching actuator as a
//! `thermal::CoolingDevice` ([`CpufreqCoolingDevice`]) whose level
//! becomes a ceiling in permille of each CPU's policy window. The
//! ceiling binds both the tick's target computation and the
//! `min/max` fields programmed into the HWP / CPPC request, so
//! autonomous hardware selection is capped as well.
//!
//! ## Spec / source references
//!
//! - Intel SDM Vol 4 §2.16 (HWP MSRs).
//! - Intel SDM Vol 3B §14.4 (Hardware-Controlled Performance States).
//! - AMD APM Vol 2 §17 (CPPC).
//! - ACPI 6.5 §8.4.4 (`_PSS`), §8.4.5 (`_PPC`), §8.4.6 (`_PCT`).
//! - Linux `drivers/cpufreq/intel_pstate.c::intel_pstate_update_pstate`.
//! - Linux `drivers/cpufreq/amd_pstate.c::amd_pstate_update_perf`.
//! - Linux `kernel/sched/cpufreq_schedutil.c::sugov_update_shared`.
//!
//! NARF is GPL-2.0-or-later as of 2026-05-20 so Linux can be
//! consulted directly; the bit-layouts here come from the public
//! Intel / AMD / ACPI specs and Linux is cross-checked for the
//! algorithm shape.

#![allow(dead_code)]

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, AtomicU8, Ordering};
use core::task::{Context, Poll, Waker};

use narf_arch::x86_64::cpuid::cpuid;
use narf_arch::x86_64::msr::{rdmsr_or_gp, wrmsr_or_gp};
use narf_lib::sync::IrqSafeSpinLock;

use crate::cppc::{
    epp as cppc_epp, Cap1 as CppcCap1, Request as CppcRequest, ENABLE_BIT, MSR_AMD_CPPC_CAP1,
    MSR_AMD_CPPC_ENABLE, MSR_AMD_CPPC_REQ, MSR_AMD_PERF_CTL,
};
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
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum Policy {
    /// Request highest performance with a nominal floor.
    #[default]
    Performance,
    /// Scale across the full hardware range, autonomously on Intel HWP.
    Balanced,
    /// Scale only up to nominal performance with an energy-biased EPP.
    Powersave,
    /// Follow the userspace frequency request, with an autonomous default.
    Userspace,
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
    /// Last CPPC request bytes written (full `MSR_AMD_CPPC_REQ`
    /// value), for the Linux amd-pstate write cache: a tick that
    /// recomputes the same request skips the WRMSR.
    last_cppc_request: Option<u64>,
    /// Last successfully applied Intel request, including its thermal ceiling.
    last_hwp_request: Option<u32>,
    hwp_epp_supported: bool,
    /// Hardware capability bounds cached on the owning CPU.
    hw_min_perf: u8,
    nominal_perf: u8,
    hw_max_perf: u8,
    /// Minimum performance the BIOS programmed into `MSR_AMD_CPPC_REQ`
    /// at boot (Linux `bios_min_perf`, read from the request's min
    /// field by `msr_init_perf`): the Performance floor is this value
    /// when nonzero, else the nominal (see `apply_policy_to_slot`).
    /// Zero means "not programmed" — the seed read has not run, or
    /// the BIOS left the field clear.
    bios_min_perf: u8,
    /// `cpuinfo.max_freq` lowered to the nominal: amd-pstate with boost
    /// off (`amd_pstate_cpu_boost_update`) or intel_pstate with `no_turbo`
    /// (`intel_pstate_update_max_freq`). The policy request keeps its
    /// value; the window in effect is capped (the `boost_freq_req` QoS
    /// bound), see [`effective_window`].
    turbo_capped: bool,
    /// Active policy request.
    userspace_speed: Option<(u32, u8)>,
    min_perf: u8,
    max_perf: u8,
    epp: u8,
    policy: Policy,
}

const MAX_CPUS: usize = 64;
static PERCPU: IrqSafeSpinLock<[PerCpu; MAX_CPUS]> = IrqSafeSpinLock::new(
    [PerCpu {
        last_desired: 0,
        last_cppc_request: None,
        last_hwp_request: None,
        hwp_epp_supported: false,
        hw_min_perf: 0,
        nominal_perf: 0,
        hw_max_perf: 0,
        bios_min_perf: 0,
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

/// Enable the cpufreq governor. Re-resolves the backend (idempotent
/// after the first call), seeds per-CPU window cached from
/// capabilities, and flips `ENABLED` so [`tick()`] starts driving
/// `desired_perf` writes. Returns `Err(NoBackend)` if no platform
/// path is available.
pub fn enable() -> Result<(), CpuFreqError> {
    let b = backend();
    match b {
        Backend::IntelHwp => seed_intel_hwp_current()?,
        Backend::AmdCppc => seed_amd_cppc_current()?,
        Backend::AcpiPss => seed_acpi_pss()?,
        Backend::None => return Err(CpuFreqError::NoBackend),
    }
    ENABLED.store(1, Ordering::Release);
    Ok(())
}

/// Start one periodic governor worker on every online CPU. Each worker
/// is hard-pinned because HWP and CPPC request/status MSRs are per-CPU.
/// Calling this more than once is harmless.
pub fn start_workers() {
    // Linux `cpufreq_update_util`: the scheduler tells the governor
    // about Idle↔Active edges instead of the governor polling for
    // them. Installed once, before the workers spawn, so no edge
    // after `enable()` is missed.
    narf_scheduler::set_cpu_state_hook(note_cpu_state_change);
    if WORKERS_STARTED.swap(true, Ordering::AcqRel) {
        return;
    }
    let cpus = narf_lib::smp::cpu_count() as usize;
    for cpu in 0..cpus.min(MAX_CPUS) {
        if !narf_lib::smp::is_online(cpu as u32) {
            continue;
        }
        let mut spec = narf_scheduler::TaskSpec::unthrottled();
        spec.affinity =
            narf_scheduler::Affinity::pinned(narf_scheduler::affinity::CpuId(cpu as u32));
        narf_scheduler::spawn_with_spec(worker(cpu), spec);
    }
}

async fn worker(cpu: usize) {
    use core::fmt::Write as _;
    if let Err(err) = seed_current_cpu(cpu) {
        let _ = writeln!(
            narf_console::Writer,
            "  cpufreq: cpu{cpu} {:?} init failed: {err:?}",
            backend()
        );
        return;
    }
    // amd_pstate / acpi_cppc sysfs, once every CPU has read its CAP1.
    crate::cpufreq_extra::try_register();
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
    // Anchor the graded-utilisation window before the first tick
    // so the first sample measures a real window, not the whole
    // uptime since boot.
    anchor_util_baseline(cpu);
    loop {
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

/// Disable the governor without un-programming any hardware state.
/// The HWP / CPPC request MSRs keep whatever was last written; the
/// hardware autonomous selector continues to drive the CPU. Used
/// by suspend (the governor goes quiet across S3) and by tests.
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

/// Thermal ceiling in permille of each CPU's policy window:
/// 1000 = the full window (no thermal restriction), 0 = the window
/// floor only. Written by the passive cooling device, read by
/// [`tick_cpu`] and by the HWP / CPPC request programmers.
///
/// The store is a single atomic because the only writer runs inside
/// `thermal::CoolingDevice::set_level`, which the thermal registry
/// invokes while holding its own IRQ-safe registry lock — the write
/// must never block, and per-CPU governor workers must never wait
/// on it either.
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

/// Set the thermal ceiling directly, in permille of the policy
/// window (clamped to 1000). The passive cooling device is the
/// production writer; the surface is public so composition code
/// and tests drive the same store the device writes.
pub fn set_thermal_limit_permille(permille: u16) {
    THERMAL_LIMIT_PERMILLE.store(permille.min(1000), Ordering::Release);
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

/// The passive (Processor) cooling device: the thermal registry's
/// `CoolingDevice` face of this governor. ACPI 6.5 §11.3 passive
/// cooling for a processor zone means reducing the processor's
/// performance; until this device existed the registry's only
/// actuators were fans, so a `_PSV` crossing could move air but
/// never throttle a clock.
///
/// `set_level` runs under the thermal registry's lock on a band
/// crossing, so it does exactly one atomic store — the per-CPU
/// workers and the request programmers pick the new ceiling up on
/// their next pass.
#[derive(Debug)]
pub struct CpufreqCoolingDevice;

impl crate::thermal::CoolingDevice for CpufreqCoolingDevice {
    fn name(&self) -> &'static str {
        "cpufreq"
    }

    fn set_level(&self, level: u8) {
        set_thermal_limit_permille(cooling_level_limit_permille(level));
    }
}

/// Register [`CpufreqCoolingDevice`] with the thermal registry.
/// Called from the `cpufreq-init` initcall after [`enable`] has
/// succeeded — with no live backend there is nothing to throttle,
/// and registering a device whose levels do nothing would be a
/// false publication. The registry itself has existed since
/// Stage::PostCore. A registration failure is the caller's to log:
/// active (fan) cooling is unaffected by it.
pub fn install_passive_cooling() -> Result<(), crate::thermal::ThermalError> {
    let cap = crate::bootstrap_thermal_authority();
    let dev: Arc<dyn crate::thermal::CoolingDevice> = Arc::new(CpufreqCoolingDevice);
    crate::thermal::register_cooling_device(&cap, dev)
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
        return sync_hwp_policy(cpu);
    }
    if b == Backend::AmdCppc {
        return write_cppc_policy(cpu);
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
    // Legacy ACPI P-states use the explicit schedutil target.
    let target = match policy {
        Policy::Performance => max,
        Policy::Userspace => 0,
        Policy::Balanced | Policy::Powersave => target_perf(sample_utilization(cpu), min, max),
    };
    // Hysteresis suppression — except when the previously written
    // desired now sits *above* the (possibly newly tightened)
    // ceiling: that write must be corrected even if the new target
    // is within the band, or a cap drop smaller than the band would
    // never take effect.
    if prev != 0 && prev <= max && target.abs_diff(prev) <= HYSTERESIS_BAND {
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
    }
    tick_cpu(cpu).map(|_| ())
}

fn apply_policy_to_slot(s: &mut PerCpu, policy: Policy) {
    if s.policy != policy {
        s.userspace_speed = None;
    }
    s.policy = policy;
    match policy {
        Policy::Performance => {
            // Linux amd-pstate `amd_pstate_update_min_max_limit`
            // (drivers/cpufreq/amd-pstate.c): the performance-policy
            // floor is `bios_min_perf ?: nominal_perf`, capped at
            // max — nominal rather than highest, because
            // min=max=highest can throttle on package-power-limited
            // systems (commit 0c411b39e4f4c). A zero BIOS min means
            // "not programmed", so nominal is the floor.
            s.min_perf = if s.bios_min_perf != 0 {
                s.bios_min_perf
            } else {
                s.nominal_perf
            }
            .min(s.hw_max_perf);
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
        Policy::Userspace => {
            s.min_perf = s.hw_min_perf;
            s.max_perf = s.hw_max_perf;
        }
    }
}

/// Set EPP on the executing CPU without changing its range.
pub fn set_epp_current(epp: u8) -> Result<(), CpuFreqError> {
    let cpu = narf_lib::percpu::current_cpu();
    if cpu >= MAX_CPUS {
        return Err(CpuFreqError::NoSuchCpu);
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
// (`Documentation/admin-guide/pm/cpufreq.rst`): the governor
// itself is unchanged — only the control surface is new. Unlike
// the `CpuOpKind::SetGovernor` / `SetEpp` syscalls, which require
// the caller to run on the target CPU, these setters accept any
// online CPU: a remote CPU's slot is mutated under the slot lock
// and its governor worker is kicked ([`kick_cpu`]); the worker's
// next tick applies the change. A store that lands the mutation
// returns `Ok` even when the immediate tick errors (e.g. a `#GP`
// on the request MSR) — the worker retries on its next tick, and
// failing the store would leave userspace believing the write
// failed while the slot already holds the new policy.

/// Linux name for a policy: `performance`, `schedutil` (Balanced),
/// `powersave`, `userspace`. Only Linux names are accepted on
/// store; there is no `balanced` alias.
pub fn policy_linux_name(policy: Policy) -> &'static str {
    match policy {
        Policy::Performance => "performance",
        Policy::Balanced => "schedutil",
        Policy::Powersave => "powersave",
        Policy::Userspace => "userspace",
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
/// `balance_performance` (0x80), the boot default on both vendors.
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
    let nominal_perf = {
        let pc = PERCPU.lock();
        let s = pc.get(cpu as usize)?;
        if s.hw_max_perf == 0 {
            return None;
        }
        s.nominal_perf
    };
    let nominal_freq_khz = crate::cpu_frequency::reference_khz()?;
    Some(khz_to_perf(khz, nominal_perf, nominal_freq_khz))
}

/// Hardware (cpuinfo) kHz range for `cpu` from the seeded slot
/// bounds. `None` when the slot is unseeded or no reference
/// frequency is available.
///
/// On amd-pstate this is `amd_pstate_init_freq`'s: `perf_to_freq`
/// (rounded up) of the lowest perf, and `cpudata->max_freq`, which scales
/// the nominal frequency by `amd_get_effective_highest_perf` rather than
/// by the CPU's own CAP1 highest perf
/// ([`crate::cpufreq_extra::amd_max_freq_khz`]); with boost off, no more
/// than the nominal frequency (`amd_pstate_cpu_boost_update`).
pub fn cpuinfo_khz_range(cpu: u32) -> Option<(u64, u64)> {
    let s = {
        let pc = PERCPU.lock();
        let s = *pc.get(cpu as usize)?;
        if s.hw_max_perf == 0 {
            return None;
        }
        s
    };
    let reference_khz = crate::cpu_frequency::reference_khz()?;
    Some(cpuinfo_khz(cpu as usize, &s, reference_khz))
}

fn cpuinfo_khz(cpu: usize, s: &PerCpu, reference_khz: u64) -> (u64, u64) {
    if backend() == Backend::AmdCppc {
        use crate::cpufreq_extra::{amd_max_freq_khz, perf_to_freq};
        let nominal = s.nominal_perf;
        let max = amd_max_freq_khz(cpu, nominal, reference_khz)
            .unwrap_or_else(|| perf_to_freq(s.hw_max_perf, nominal, reference_khz));
        let max = if s.turbo_capped {
            max.min(perf_to_freq(nominal, nominal, reference_khz))
        } else {
            max
        };
        return (perf_to_freq(s.hw_min_perf, nominal, reference_khz), max);
    }
    (
        perf_to_khz(s.hw_min_perf, s.nominal_perf, reference_khz),
        perf_to_khz(cpuinfo_max_perf(s), s.nominal_perf, reference_khz),
    )
}

/// Current policy-window kHz range for `cpu`. `None` when the slot
/// is unseeded or no reference frequency is available.
///
/// The window stays inside the cpuinfo range (`cpufreq_verify_within_cpu_
/// limits`), and an unrestricted bound reads as that range's end, as
/// Linux's default QoS requests do.
pub fn window_khz(cpu: u32) -> Option<(u64, u64)> {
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
    let (lo, hi) = cpuinfo_khz(cpu as usize, &s, reference_khz);
    let max_khz = if max >= cpuinfo_max_perf(&s) {
        hi
    } else {
        perf_to_khz(max, s.nominal_perf, reference_khz).min(hi)
    };
    let min_khz = if min <= s.hw_min_perf {
        lo
    } else {
        perf_to_khz(min, s.nominal_perf, reference_khz).clamp(lo, max_khz.max(lo))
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
        s.last_cppc_request = None;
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
    PERCPU
        .lock()
        .get(cpu as usize)
        .is_some_and(|s| s.turbo_capped)
}

/// Last userspace request in kHz. Before the first request, report the
/// measured frequency when available and zero while the CPU is autonomous.
pub(crate) fn userspace_speed_khz(cpu: u32) -> Option<u64> {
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
    let reference = crate::cpu_frequency::reference_khz().ok_or(CpuFreqError::NotEnabled)?;
    {
        let mut slots = PERCPU.lock();
        let slot = slots.get_mut(cpu as usize).ok_or(CpuFreqError::NoSuchCpu)?;
        if slot.policy != Policy::Userspace || slot.hw_max_perf == 0 {
            return Err(CpuFreqError::NotEnabled);
        }
        slot.userspace_speed = Some((
            khz,
            khz_to_perf(u64::from(khz), slot.nominal_perf, reference),
        ));
    }
    kick_cpu(cpu);
    Ok(())
}

/// Set the policy on any CPU. The slot mutation lands under the
/// slot lock; on the executing CPU the tick applies it
/// immediately, on a remote CPU its governor worker is kicked.
/// Returns `Ok` once the mutation has landed, even if the
/// immediate tick errors — the worker retries on its next tick.
pub fn set_policy(cpu: u32, policy: Policy) -> Result<(), CpuFreqError> {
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
        s.last_cppc_request = None;
        s.last_hwp_request = None;
    }
    if cpu == narf_lib::percpu::current_cpu() {
        let _ = tick_cpu(cpu);
    } else {
        kick_cpu(cpu as u32);
    }
    Ok(())
}

/// Set EPP on any CPU, without changing its range. Same
/// land-then-apply shape as [`set_policy`].
pub fn set_epp(cpu: u32, epp: u8) -> Result<(), CpuFreqError> {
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

/// Set the policy window on any CPU, in perf units. Each bound is
/// clamped into the hardware `[hw_min, hw_max]` range (Linux
/// clamps to the cpuinfo range in `__cpufreq_set_policy`); a
/// clamped `min > max` is an error. Same land-then-apply shape as
/// [`set_policy`].
pub fn set_window(cpu: u32, min_perf: u8, max_perf: u8) -> Result<(), CpuFreqError> {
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
        s.last_cppc_request = None;
        s.last_hwp_request = None;
    }
    if cpu == narf_lib::percpu::current_cpu() {
        let _ = tick_cpu(cpu);
    } else {
        kick_cpu(cpu as u32);
    }
    Ok(())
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

fn vendor_intel() -> bool {
    // SAFETY: leaf 0 always defined.
    let (_, ebx, ecx, edx) = unsafe { cpuid(0, 0) };
    ebx == 0x756E_6547 && edx == 0x4965_6E69 && ecx == 0x6C65_746E
}

fn vendor_amd() -> bool {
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
    wrmsr_or_gp(MSR_IA32_PM_ENABLE, 1).map_err(|_| CpuFreqError::EnableGp)?;
    let raw = rdmsr_or_gp(MSR_IA32_HWP_CAPABILITIES).map_err(|_| CpuFreqError::CapabilitiesGp)?;
    let caps = HwpCapabilities::decode(raw);
    validate_window(caps.lowest_perf, caps.guaranteed_perf, caps.highest_perf)?;
    seed_slot(
        slot,
        caps.lowest_perf,
        caps.guaranteed_perf,
        caps.highest_perf,
        // HWP has no BIOS CPPC request min; a zero BIOS min falls
        // back to the nominal floor.
        0,
    );
    slot.hwp_epp_supported = crate::hwp::HwpFeatures::probe().epp;
    // Apply the initial range on each logical CPU before its first timer tick.
    program_hwp(slot).map(|_| ())
}

fn seed_amd_cppc_current() -> Result<(), CpuFreqError> {
    // Linux `amd_pstate_epp_cpu_init` / `amd_pstate_cpu_init`
    // (drivers/cpufreq/amd-pstate.c) reset `MSR_AMD_PERF_CTL` to 0
    // (P0) before reading capabilities; the reset's return is ignored
    // there, so a fault here must not fail seeding either.
    let _ = wrmsr_or_gp(MSR_AMD_PERF_CTL, 0);
    let raw = rdmsr_or_gp(MSR_AMD_CPPC_CAP1).map_err(|_| CpuFreqError::CapabilitiesGp)?;
    let caps = CppcCap1(raw);
    validate_window(caps.lowest_perf(), caps.nominal_perf(), caps.highest_perf())?;
    crate::cpufreq_extra::note_cap1(raw);
    // Linux caches the BIOS-programmed `MSR_AMD_CPPC_REQ` min field as
    // `bios_min_perf` (`msr_init_perf`); the Performance floor is that
    // value when nonzero, else the nominal. A failed read fails seeding,
    // as it fails `amd_pstate_init_perf` on Linux.
    let bios_min =
        CppcRequest(rdmsr_or_gp(MSR_AMD_CPPC_REQ).map_err(|_| CpuFreqError::CapabilitiesGp)?)
            .min_perf();
    wrmsr_or_gp(MSR_AMD_CPPC_ENABLE, ENABLE_BIT).map_err(|_| CpuFreqError::EnableGp)?;
    seed_current_window(
        caps.lowest_perf(),
        caps.nominal_perf(),
        caps.highest_perf(),
        bios_min,
    );
    Ok(())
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
        Backend::AmdCppc => seed_amd_cppc_current(),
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

fn seed_current_window(lowest: u8, nominal: u8, highest: u8, bios_min: u8) {
    let cpu = narf_lib::percpu::current_cpu();
    if cpu >= MAX_CPUS {
        return;
    }
    let mut pc = PERCPU.lock();
    seed_slot(&mut pc[cpu], lowest, nominal, highest, bios_min);
}

fn seed_all_windows(lowest: u8, nominal: u8, highest: u8) {
    let cpus = narf_lib::smp::cpu_count() as usize;
    let mut pc = PERCPU.lock();
    for cpu in 0..cpus.min(MAX_CPUS) {
        // The `_PSS` fallback has no BIOS CPPC request to read; a zero
        // BIOS min falls back to the nominal floor, as on Linux.
        seed_slot(&mut pc[cpu], lowest, nominal, highest, 0);
    }
}

fn seed_slot(slot: &mut PerCpu, lowest: u8, nominal: u8, highest: u8, bios_min: u8) {
    slot.userspace_speed = None;
    slot.hw_min_perf = lowest;
    slot.nominal_perf = nominal;
    slot.hw_max_perf = highest;
    slot.bios_min_perf = bios_min;
    slot.last_desired = 0;
    slot.last_cppc_request = None;
    slot.last_hwp_request = None;
    // Boot default: Performance. The policy owns the window and
    // EPP from the hardware bounds, so there is exactly one place
    // that decides what the default is (`Policy::default()`).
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
        Backend::AmdCppc => write_cppc_policy(cpu),
        Backend::AcpiPss => write_desired_pss(desired).map(|()| 1),
        Backend::None => Err(CpuFreqError::NoBackend),
    }
}

/// Serialize the cached request and its MSR write on the owning CPU.
fn sync_hwp_policy(cpu: usize) -> Result<u32, CpuFreqError> {
    let mut slots = PERCPU.lock();
    if cpu != narf_lib::percpu::current_cpu() {
        return Err(CpuFreqError::NoSuchCpu);
    }
    let slot = slots.get_mut(cpu).ok_or(CpuFreqError::NoSuchCpu)?;
    if slot.hw_max_perf == 0 {
        return Err(CpuFreqError::NoSuchCpu);
    }
    program_hwp(slot)
}

fn program_hwp(slot: &mut PerCpu) -> Result<u32, CpuFreqError> {
    update_hwp_request(slot, thermal_limit_permille(), |request| {
        wrmsr_or_gp(MSR_IA32_HWP_REQUEST, u64::from(request)).map_err(|_| CpuFreqError::RequestGp)
    })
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

/// Serialize the cached CPPC request and its MSR write on the
/// owning CPU.
fn write_cppc_policy(cpu: usize) -> Result<u32, CpuFreqError> {
    update_cppc_request(cpu, |req| {
        wrmsr_or_gp(MSR_AMD_CPPC_REQ, req).map_err(|_| CpuFreqError::RequestGp)
    })
}

/// Build the CPPC request for `cpu`'s cached window and write it
/// unless it matches the last one written — the Linux amd-pstate
/// request cache, so the steady-state tick (desired 0 under EPP)
/// costs no WRMSR. Returns 1 when the write ran and 0 when the
/// cache suppressed it. The `write` closure is injected so tests
/// can observe the request bytes without a CPPC MSR; production
/// passes the `wrmsr_or_gp` write.
fn update_cppc_request(
    cpu: usize,
    write: impl FnOnce(u64) -> Result<(), CpuFreqError>,
) -> Result<u32, CpuFreqError> {
    let mut pc = PERCPU.lock();
    let slot = pc.get_mut(cpu).ok_or(CpuFreqError::NoSuchCpu)?;
    if slot.hw_max_perf == 0 {
        return Err(CpuFreqError::NoSuchCpu);
    }
    // As with HWP: the CPPC request's max bounds autonomous
    // selection, so the thermal ceiling applies to it as well.
    let (min, window_max) = effective_window(slot);
    let max = thermal_capped_max(min, window_max);
    // Performance on CPPC requests autonomous selection (desired 0),
    // exactly like Linux amd-pstate in ACTIVE (EPP) mode, with EPP
    // 0x00 carried in the request: the firmware picks inside
    // [min, max] under the hint. Linux citations
    // (drivers/cpufreq/amd-pstate.c): ACTIVE mode runs the EPP driver
    // (`amd_pstate_set_driver`: ACTIVE -> `amd_pstate_epp_driver`;
    // default mode 3 = Active, Kconfig `X86_AMD_PSTATE_DEFAULT_MODE`),
    // whose `amd_pstate_epp_update_limit` writes
    // (min_limit_perf, desired 0, max_limit_perf, epp 0) under the
    // PERFORMANCE policy. The desired-0 branch in `amd_pstate_update`
    // is GUIDED-mode-only and does not apply here — ACTIVE mode has no
    // governor tick at all. Whether this restores uniform boosting on
    // the narf.12 per-core split is still unverified firmware behavior,
    // so this needs a hardware A/B (benchmarks + htop + FPS) before it
    // is treated as a fix. HWP keeps the explicit Performance desired
    // via `hardware_target`; Balanced/Powersave already request 0 there.
    let desired = if slot.policy == Policy::Performance {
        0
    } else {
        hardware_target(slot, max)
    };
    let req = CppcRequest::build(min, max, desired, slot.epp).0;
    if slot.last_cppc_request == Some(req) {
        return Ok(0);
    }
    write(req)?;
    slot.last_cppc_request = Some(req);
    slot.last_desired = desired;
    Ok(1)
}

fn hardware_target(slot: &PerCpu, capped_max: u8) -> u8 {
    match slot.policy {
        Policy::Performance => capped_max,
        Policy::Userspace => slot.userspace_speed.map_or(0, |(_, perf)| {
            perf.clamp(slot.min_perf.max(1).min(capped_max), capped_max)
        }),
        Policy::Balanced | Policy::Powersave => 0,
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
    for flag in EVENT_PENDING.iter() {
        flag.store(false, Ordering::Release);
    }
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
    let mut pc = PERCPU.lock();
    for slot in pc.iter_mut() {
        *slot = PerCpu::default();
    }
}

#[doc(hidden)]
pub fn __force_backend_for_test(b: Backend) {
    BACKEND_RAW.store(encode_backend(b), Ordering::Release);
}

#[doc(hidden)]
pub fn __seed_slot_for_test(cpu: u32, lowest: u8, nominal: u8, highest: u8) {
    let cpu = cpu as usize;
    if cpu >= MAX_CPUS {
        return;
    }
    let mut pc = PERCPU.lock();
    if let Some(slot) = pc.get_mut(cpu) {
        seed_slot(slot, lowest, nominal, highest, 0);
    }
}

// ── Smoke tests ────────────────────────────────────────────────────

mod smoke_tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// The turbo cap (amd-pstate boost off, intel_pstate `no_turbo`) bounds
    /// `cpuinfo.max_freq` and the requested window at the nominal perf and
    /// keeps the policy's own request, so lifting it restores the window.
    fn smoke_cpufreq_turbo_cap_bounds_window() -> TestResult {
        let mut slot = PerCpu::default();
        seed_slot(&mut slot, 1, 13, 56, 0);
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
        seed_slot(&mut slot, 1, 13, 56, 0);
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
        seed_slot(&mut slot, 1, 13, 56, 0);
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
        use alloc::vec;
        use narf_aml::Value;

        // 3-state table: 3500/2200/800 MHz at decreasing power.
        let pss = Value::Package(vec![
            Value::Package(vec![
                Value::Integer(3500),   // CoreFreq MHz
                Value::Integer(15_000), // Power mW
                Value::Integer(10),     // TransitionLatency µs
                Value::Integer(10),     // BusMasterLatency µs
                Value::Integer(0xA1),   // Control
                Value::Integer(0xA1),   // Status
            ]),
            Value::Package(vec![
                Value::Integer(2200),
                Value::Integer(7_500),
                Value::Integer(10),
                Value::Integer(10),
                Value::Integer(0xA2),
                Value::Integer(0xA2),
            ]),
            Value::Package(vec![
                Value::Integer(800),
                Value::Integer(2_000),
                Value::Integer(10),
                Value::Integer(10),
                Value::Integer(0xA3),
                Value::Integer(0xA3),
            ]),
        ]);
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
        let mixed = Value::Package(vec![
            Value::Integer(42),
            Value::Package(vec![
                Value::Integer(2000),
                Value::Integer(5000),
                Value::Integer(10),
                Value::Integer(10),
                Value::Integer(1),
                Value::Integer(1),
            ]),
            Value::Package(vec![Value::Integer(1)]), // too short
        ]);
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

    /// Linux amd-pstate ACTIVE (EPP) parity for the CPPC backend:
    /// under Balanced the request carries desired 0 (firmware
    /// decides inside [min, max] under the EPP hint), a recomputed
    /// identical request skips the WRMSR, and the thermal ceiling
    /// still binds max while desired stays 0. Performance on CPPC
    /// also writes desired 0 (autonomous, EPP 0x00); the explicit
    /// capped max survives only on HWP / the legacy `_PSS` path.
    fn smoke_cpufreq_cppc_autonomous_desired() -> TestResult {
        __reset_for_test();
        let cpu = narf_lib::percpu::current_cpu();
        {
            let mut pc = PERCPU.lock();
            seed_slot(&mut pc[cpu], 20, 100, 200, 0);
            apply_policy_to_slot(&mut pc[cpu], Policy::Balanced);
        }
        set_thermal_limit_permille(1000);
        let mut writes = alloc::vec::Vec::new();
        // The record closure borrows `writes`, so it is created fresh
        // for each call and dropped before `writes` is read back: one
        // closure live across the calls would make every `writes.len()`
        // / `writes[i]` read a borrow error (E0502).
        // Balanced: desired 0, full window, balanced EPP.
        {
            let mut write = |req: u64| {
                writes.push(req);
                Ok(())
            };
            if update_cppc_request(cpu, &mut write) != Ok(1) {
                __reset_for_test();
                return TestResult::Fail("balanced CPPC request must write once");
            }
        }
        if writes.len() != 1 {
            __reset_for_test();
            return TestResult::Fail("balanced CPPC request must write once");
        }
        let req = CppcRequest(writes[0]);
        if (
            req.min_perf(),
            req.max_perf(),
            req.desired_perf(),
            req.energy_performance_preference(),
        ) != (20, 200, 0, cppc_epp::BALANCED_PERFORMANCE)
        {
            __reset_for_test();
            return TestResult::Fail(
                "balanced CPPC request must be (20, 200, desired 0, EPP 0x80)",
            );
        }
        // Identical recompute: the request cache suppresses the write.
        {
            let mut write = |req: u64| {
                writes.push(req);
                Ok(())
            };
            if update_cppc_request(cpu, &mut write) != Ok(0) {
                __reset_for_test();
                return TestResult::Fail("identical CPPC request must skip the WRMSR");
            }
        }
        if writes.len() != 1 {
            __reset_for_test();
            return TestResult::Fail("identical CPPC request must skip the WRMSR");
        }
        // Thermal ceiling at 500 permille: max 110, desired still 0.
        set_thermal_limit_permille(500);
        {
            let mut write = |req: u64| {
                writes.push(req);
                Ok(())
            };
            if update_cppc_request(cpu, &mut write) != Ok(1) {
                __reset_for_test();
                return TestResult::Fail("thermal cap change must re-program the CPPC request");
            }
        }
        if writes.len() != 2 {
            __reset_for_test();
            return TestResult::Fail("thermal cap change must re-program the CPPC request");
        }
        let capped = CppcRequest(writes[1]);
        if (capped.min_perf(), capped.max_perf(), capped.desired_perf()) != (20, 110, 0) {
            __reset_for_test();
            return TestResult::Fail("capped CPPC request must be (20, 110, desired 0)");
        }
        // Performance: autonomous desired 0 in the (uncapped) max window, EPP 0x00.
        set_thermal_limit_permille(1000);
        {
            let mut pc = PERCPU.lock();
            apply_policy_to_slot(&mut pc[cpu], Policy::Performance);
        }
        {
            let mut write = |req: u64| {
                writes.push(req);
                Ok(())
            };
            if update_cppc_request(cpu, &mut write) != Ok(1) {
                __reset_for_test();
                return TestResult::Fail("performance CPPC request must write");
            }
        }
        if writes.len() != 3 {
            __reset_for_test();
            return TestResult::Fail("performance CPPC request must write");
        }
        let perf = CppcRequest(writes[2]);
        if (
            perf.min_perf(),
            perf.max_perf(),
            perf.desired_perf(),
            perf.energy_performance_preference(),
        ) != (100, 200, 0, cppc_epp::PERFORMANCE)
        {
            __reset_for_test();
            return TestResult::Fail(
                "performance CPPC request must be (100, 200, desired 0, EPP 0x00)",
            );
        }
        {
            let mut slots = PERCPU.lock();
            let slot = &mut slots[cpu];
            apply_policy_to_slot(slot, Policy::Userspace);
            slot.userspace_speed = Some((4_750_000, 125));
        }
        set_thermal_limit_permille(500);
        let mut user_request = None;
        let result = update_cppc_request(cpu, |value| {
            user_request = Some(CppcRequest(value));
            Ok(())
        });
        if result != Ok(1) || user_request.map(|r| r.desired_perf()) != Some(110) {
            __reset_for_test();
            return TestResult::Fail("userspace CPPC request exceeded the thermal cap");
        }
        set_thermal_limit_permille(1000);
        __reset_for_test();
        TestResult::Pass
    }
    kernel_test_in!("power/cpufreq", smoke_cpufreq_cppc_autonomous_desired);

    fn smoke_userspace_frequency_limits() -> TestResult {
        let mut slot = PerCpu::default();
        seed_slot(&mut slot, 10, 100, 200, 0);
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
        __force_backend_for_test(Backend::AmdCppc);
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
        __reset_for_test();
        TestResult::Pass
    }
    kernel_test_in!("power/cpufreq", smoke_cpufreq_sched_event_hook);

    fn smoke_cpufreq_policy_windows() -> TestResult {
        let mut slot = PerCpu::default();
        seed_slot(&mut slot, 20, 100, 200, 0);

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

    /// Linux amd-pstate (`amd_pstate_update_min_max_limit`): the
    /// Performance floor is `bios_min_perf ?: nominal_perf`, capped
    /// at max. A zero BIOS min means "not programmed", so nominal is
    /// the floor; a programmed BIOS min wins; a BIOS min above max
    /// caps at max. Other policies ignore the BIOS min.
    fn smoke_cpufreq_performance_min_follows_bios_min() -> TestResult {
        let mut slot = PerCpu::default();
        seed_slot(&mut slot, 20, 100, 200, 0);
        apply_policy_to_slot(&mut slot, Policy::Performance);
        if slot.min_perf != 100 {
            return TestResult::Fail("zero BIOS min must fall back to nominal");
        }
        seed_slot(&mut slot, 20, 100, 200, 20);
        apply_policy_to_slot(&mut slot, Policy::Performance);
        if slot.min_perf != 20 {
            return TestResult::Fail("programmed BIOS min must be the floor");
        }
        seed_slot(&mut slot, 20, 100, 200, 250);
        apply_policy_to_slot(&mut slot, Policy::Performance);
        if slot.min_perf != 200 {
            return TestResult::Fail("BIOS min above max must cap at max");
        }
        apply_policy_to_slot(&mut slot, Policy::Balanced);
        if slot.min_perf != 20 {
            return TestResult::Fail("Balanced must keep the hardware floor");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "power/cpufreq",
        smoke_cpufreq_performance_min_follows_bios_min
    );

    /// The boot default is Performance: `Policy::default()` and a
    /// freshly seeded slot both land on the nominal..max window
    /// with EPP 0x00. Balanced stays available via `set_policy`
    /// / `scaling_governor`.
    fn smoke_cpufreq_default_policy_is_performance() -> TestResult {
        if Policy::default() != Policy::Performance {
            return TestResult::Fail("Policy::default must be Performance");
        }
        let mut slot = PerCpu::default();
        seed_slot(&mut slot, 1, 100, 200, 0);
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
            seed_slot(&mut pc[cpu], 20, 100, 200, 0);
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

    /// End-to-end passive cooling through the real registry chain:
    /// zone registration, `record_temp` band crossings, the
    /// installed `StepPolicy` governor and the registered cpufreq
    /// device move the governor's thermal ceiling. The zone's warn
    /// band is where the ACPI bridge maps `_PSV`, so crossing it is
    /// exactly the passive-cooling trigger on real hardware.
    fn smoke_cpufreq_passive_cooling_end_to_end() -> TestResult {
        use crate::thermal;
        __reset_for_test();
        thermal::__test_reset();
        thermal::init();
        let cap = crate::bootstrap_thermal_authority();
        let zone = match thermal::register_zone(&cap, "TZ0", 80_000, 100_000) {
            Ok(id) => id,
            Err(_) => {
                thermal::__test_reset();
                return TestResult::Fail("zone registration");
            }
        };
        if install_passive_cooling().is_err() {
            thermal::__test_reset();
            return TestResult::Fail("passive cooling registration");
        }
        // Below warn: no band crossing, ceiling untouched.
        let _ = thermal::record_temp(zone, 40_000);
        if thermal_limit_permille() != 1000 {
            thermal::__test_reset();
            __reset_for_test();
            return TestResult::Fail("no crossing must leave the ceiling at 1000");
        }
        // Into the warn (_PSV) band: StepPolicy raises level 128,
        // which the device maps to a 499-permille ceiling.
        let _ = thermal::record_temp(zone, 85_000);
        if thermal_limit_permille() != 499 {
            thermal::__test_reset();
            __reset_for_test();
            return TestResult::Fail("warn crossing must cap the ceiling to 499");
        }
        // Into Critical: level 255 floors the window.
        let _ = thermal::record_temp(zone, 105_000);
        if thermal_limit_permille() != 0 {
            thermal::__test_reset();
            __reset_for_test();
            return TestResult::Fail("critical crossing must floor the ceiling");
        }
        // Back to Normal: level 0 releases the ceiling in full.
        let _ = thermal::record_temp(zone, 40_000);
        if thermal_limit_permille() != 1000 {
            thermal::__test_reset();
            __reset_for_test();
            return TestResult::Fail("normal crossing must release the ceiling");
        }
        thermal::__test_reset();
        __reset_for_test();
        TestResult::Pass
    }
    kernel_test_in!("power/cpufreq", smoke_cpufreq_passive_cooling_end_to_end);

    /// Linux governor/EPP name round-trips. Only the four Linux
    /// governor names and the five EPP profile names (incl.
    /// `default`) are accepted; the NARF-internal `balanced` is
    /// not a Linux name.
    fn smoke_cpufreq_linux_names() -> TestResult {
        for (policy, name) in [
            (Policy::Performance, "performance"),
            (Policy::Balanced, "schedutil"),
            (Policy::Powersave, "powersave"),
            (Policy::Userspace, "userspace"),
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
