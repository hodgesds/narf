// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2021 Advanced Micro Devices, Inc. All Rights Reserved.
// Copyright (C) 2022 Advanced Micro Devices, Inc.
// Copyright (C) 2001 Russell King
// Copyright (C) 2002 - 2003 Dominik Brodowski <linux@brodo.de>
// Copyright (C) 2013 Viresh Kumar <viresh.kumar@linaro.org>
// Copyright (C) 2001, 2002 Andy Grover <andrew.grover@intel.com>
// Copyright (C) 2001, 2002 Paul Diefenbaugh <paul.s.diefenbaugh@intel.com>
// Copyright (C) 2004 Dominik Brodowski <linux@brodo.de>
// Copyright (C) 2004 Anil S Keshavamurthy <anil.s.keshavamurthy@intel.com>
// Copyright (C) 2013, Intel Corporation
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - drivers/cpufreq/amd-pstate.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.1-rc5/drivers/cpufreq/amd-pstate.c
//   (as of e4e9b7b38d5d). Original authors: Huang Rui <ray.huang@amd.com>
// - drivers/cpufreq/amd-pstate.h (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.1-rc5/drivers/cpufreq/amd-pstate.h
//   Original authors: Meng Li <li.meng@amd.com>
// - drivers/cpufreq/cpufreq.c, include/linux/cpufreq.h (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.1-rc5/drivers/cpufreq/cpufreq.c
//   (as of cb30bf881c5b). Original authors: Russell King, Dominik Brodowski, Viresh Kumar
// - drivers/acpi/processor_thermal.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.1-rc5/drivers/acpi/processor_thermal.c
//   Original authors: Andy Grover, Paul Diefenbaugh, Dominik Brodowski
// - drivers/acpi/processor_driver.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.1-rc5/drivers/acpi/processor_driver.c
//   Original authors: Andy Grover, Paul Diefenbaugh, Dominik Brodowski,
//   Anil S Keshavamurthy, Rafael J. Wysocki
// Modified for NARF, 2026-12-09.

//! amd-pstate in active (EPP) mode: Linux's `amd_pstate_epp_driver` and the
//! part of the cpufreq core a `setpolicy` driver runs under.
//!
//! One policy per logical CPU ([`CpuData`], Linux's `struct amd_cpudata`
//! with the `struct cpufreq_policy` fields the driver reads). The request
//! in `MSR_AMD_CPPC_REQ` is `(min_limit_perf, desired 0, max_limit_perf,
//! EPP)`: the firmware selects performance inside the limits under the EPP
//! hint. Nothing samples load and nothing runs periodically; the request
//! changes only when the policy does.
//!
//! * **Performance scale.** `perf.highest_perf` is the boost-ratio
//!   numerator ([`crate::cpufreq_extra::effective_highest_perf`], Linux
//!   `amd_get_boost_ratio_numerator`: 166 on a preferred-core desktop
//!   part), the same on every core. `MSR_AMD_CPPC_CAP1`'s highest-perf
//!   field is a per-core *ranking* on such parts and is kept apart
//!   ([`prefcore_ranking`]); it never enters a request.
//! * **Limits** are frequencies, as in the cpufreq core: `policy->min` and
//!   `policy->max` are the aggregate of the `scaling_min_freq` /
//!   `scaling_max_freq` requests, the boost bound (`cpuinfo.max_freq`) and
//!   the processor passive-cooling bound, verified by `amd_pstate_verify`
//!   and turned into perf by `amd_pstate_update_min_max_limit`.
//! * **Writes** happen on the policy's CPU, synchronously, through
//!   `narf_arch::x86_64::msr::wrmsr_safe_on_cpu` (Linux `wrmsrq_on_cpu`),
//!   under that policy's lock (Linux `policy->rwsem`). A failed write is
//!   returned to the caller and leaves the request cache as it was.
//!
//! # Preferred cores and the scheduler
//!
//! [`prefcore_ranking`] and [`hw_prefcore`] are lock-free and may be read
//! from any context. Linux hands the ranking to the scheduler in three
//! places, marked `ITMT:` below: `amd_pstate_init_prefcore`
//! (`sched_set_itmt_core_prio`, per CPU, in [`cpu_init`]),
//! `amd_pstate_register_driver` (`sched_set_itmt_support`, once every CPU
//! is initialised, in [`register_driver`]) and `amd_pstate_update_limits`
//! (a changed ranking, in [`update_limits`], which the ACPI processor
//! highest-perf-changed notification runs). The scheduler API
//! (`narf_scheduler::sched_set_itmt_core_prio(prio: i32, cpu: u32)` and
//! `sched_set_itmt_support()`) is introduced by
//! `claude/sched-idle-core-prefcore`, and this module calls it at the
//! three points. A ranking change needs no separate update call:
//! re-setting the prio is the update, the scheduler reading priorities
//! on demand at the next balance pass.
//!
//! Not here: passive and guided modes and the `amd_pstate/status` switch,
//! the shared-memory (`_CPC` PCC) backend, the platform
//! profile, and `MSR_AMD_CPPC_REQ2` floor performance. Dynamic EPP is
//! here in AC-aware form: a non-server FADT profile defaults to the
//! performance policy on AC (or when no AC adapter can be read, as on
//! a desktop) and to powersave on battery, following AC plug/unplug
//! until the user sets a governor or EPP explicitly.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};

use narf_arch::x86_64::msr::{rdmsr_safe_on_cpu, wrmsr_safe_on_cpu};
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::{TcbString, TcbVec};

use crate::cppc::{
    epp as cppc_epp, Cap1, Request, ENABLE_BIT, MSR_AMD_CPPC_CAP1, MSR_AMD_CPPC_ENABLE,
    MSR_AMD_CPPC_REQ, MSR_AMD_PERF_CTL,
};
use crate::cpufreq::{CpuFreqError, Policy};
use crate::cpufreq_boost::{MSR_K7_HWCR, MSR_K7_HWCR_CPB_DIS};

const MAX_CPUS: usize = narf_lib::percpu::MAX_CPUS;

/// `FREQ_QOS_MIN_DEFAULT_VALUE`.
pub const FREQ_QOS_MIN_DEFAULT_VALUE: u32 = 0;
/// `FREQ_QOS_MAX_DEFAULT_VALUE` (`S32_MAX`).
pub const FREQ_QOS_MAX_DEFAULT_VALUE: u32 = i32::MAX as u32;

/// `AMD_CPPC_MIN_PERF_MASK`.
const MIN_PERF_MASK: u64 = 0xff << 8;
/// The four request fields `msr_update_perf` replaces.
const REQ_FIELDS: u64 = 0xffff_ffff;
/// `AMD_CPPC_EPP_PERF_MASK`.
const EPP_PERF_MASK: u64 = 0xff << 24;

/// `union perf_cached`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Perf {
    /// The boost-ratio numerator, not CAP1's highest-perf field.
    pub highest_perf: u8,
    pub nominal_perf: u8,
    pub lowest_nonlinear_perf: u8,
    pub lowest_perf: u8,
    pub min_limit_perf: u8,
    pub max_limit_perf: u8,
    /// The request's min field as the BIOS left it, when the rest of the
    /// request was zero (`msr_init_perf`); else 0.
    pub bios_min_perf: u8,
}

impl Perf {
    /// `freq_to_perf`: `clamp(DIV_ROUND_UP(freq * nominal_perf,
    /// nominal_freq), lowest_perf, highest_perf)`.
    pub fn freq_to_perf(&self, nominal_freq: u32, freq: u32) -> u8 {
        if nominal_freq == 0 {
            return self.lowest_perf;
        }
        let perf =
            (u64::from(freq) * u64::from(self.nominal_perf)).div_ceil(u64::from(nominal_freq));
        perf.min(u64::from(self.highest_perf))
            .max(u64::from(self.lowest_perf)) as u8
    }

    /// `perf_to_freq`: `DIV_ROUND_UP(nominal_freq * perf, nominal_perf)`.
    pub fn perf_to_freq(&self, nominal_freq: u32, perf: u8) -> u32 {
        if self.nominal_perf == 0 {
            return 0;
        }
        (u64::from(nominal_freq) * u64::from(perf)).div_ceil(u64::from(self.nominal_perf)) as u32
    }
}

/// `struct amd_cpudata`, with the `struct cpufreq_policy` fields the driver
/// and the core's `cpufreq_set_policy` use. Frequencies are in kHz.
#[derive(Clone, Copy, Debug)]
struct CpuData {
    /// The policy exists (`policy->driver_data` is set).
    present: bool,
    perf: Perf,
    cppc_req_cached: u64,
    nominal_freq: u32,
    max_freq: u32,
    lowest_nonlinear_freq: u32,
    min_limit_freq: u32,
    max_limit_freq: u32,
    boost_supported: bool,
    /// `cpudata->policy` (== `policy->policy`).
    policy: Policy,
    suspended: bool,
    epp_default_ac: u8,
    epp_default_dc: u8,
    /// This policy's default follows AC state (non-server FADT
    /// profile); a server/undefined profile is always performance.
    ac_managed: bool,
    /// Last known AC state: `Some(true)` on-line, `Some(false)` on
    /// battery, `None` when no adapter could be read.
    ac_online: Option<bool>,
    /// The user set the governor explicitly (sysfs/syscall): AC
    /// transitions must not override it.
    user_policy: bool,
    /// The user set a non-default EPP explicitly: AC transitions
    /// must not override it.
    user_epp: bool,
    raw_epp: bool,
    /// The EPP was written as `default` (`show_energy_performance_preference`).
    default_epp: bool,
    /// `policy->cpuinfo.{min_freq,max_freq}`.
    cpuinfo_min_freq: u32,
    cpuinfo_max_freq: u32,
    /// `policy->min` / `policy->max`.
    min: u32,
    max: u32,
    /// `policy->min_freq_req` / `policy->max_freq_req`: `scaling_min_freq`
    /// and `scaling_max_freq`.
    min_freq_req: u32,
    max_freq_req: u32,
}

impl CpuData {
    const EMPTY: Self = Self {
        present: false,
        perf: Perf {
            highest_perf: 0,
            nominal_perf: 0,
            lowest_nonlinear_perf: 0,
            lowest_perf: 0,
            min_limit_perf: 0,
            max_limit_perf: 0,
            bios_min_perf: 0,
        },
        cppc_req_cached: 0,
        nominal_freq: 0,
        max_freq: 0,
        lowest_nonlinear_freq: 0,
        min_limit_freq: 0,
        max_limit_freq: 0,
        boost_supported: false,
        policy: Policy::Performance,
        suspended: false,
        epp_default_ac: 0,
        epp_default_dc: 0,
        ac_managed: false,
        ac_online: None,
        user_policy: false,
        user_epp: false,
        raw_epp: false,
        default_epp: false,
        cpuinfo_min_freq: 0,
        cpuinfo_max_freq: 0,
        min: 0,
        max: 0,
        min_freq_req: FREQ_QOS_MIN_DEFAULT_VALUE,
        max_freq_req: FREQ_QOS_MAX_DEFAULT_VALUE,
    };
}

/// One lock per policy (Linux `policy->rwsem`). It is held across the MSR
/// write on the policy's CPU, so two changes to one policy cannot reorder
/// their writes against the request cache; policies never wait on each
/// other.
static CPUDATA: [IrqSafeSpinLock<CpuData>; MAX_CPUS] =
    [const { IrqSafeSpinLock::new(CpuData::EMPTY) }; MAX_CPUS];

/// `cpudata->prefcore_ranking`: CAP1's highest-perf field, 0 until read.
static PREFCORE_RANKING: [AtomicU8; MAX_CPUS] = [const { AtomicU8::new(0) }; MAX_CPUS];
/// `cpudata->hw_prefcore`.
static HW_PREFCORE: [AtomicBool; MAX_CPUS] = [const { AtomicBool::new(false) }; MAX_CPUS];

// ── MSR access on the policy's CPU ─────────────────────────────────

/// An MSR access on another CPU that faulted or could not be run there.
#[derive(Clone, Copy, Debug)]
struct MsrFailed;

/// Test MSRs for one CPU. With [`FAKE_ARMED`] set every access of this
/// module reads and writes these instead of hardware.
#[derive(Clone, Copy, Debug)]
struct FakeMsrs {
    cap1: u64,
    req: u64,
    enable: u64,
    hwcr: u64,
    perf_ctl: u64,
    req_writes: u32,
    fail_req_write: bool,
}

impl FakeMsrs {
    const EMPTY: Self = Self {
        cap1: 0,
        req: 0,
        enable: 0,
        hwcr: 0,
        perf_ctl: u64::MAX,
        req_writes: 0,
        fail_req_write: false,
    };
}

static FAKE_ARMED: AtomicBool = AtomicBool::new(false);
static FAKE: IrqSafeSpinLock<[FakeMsrs; MAX_CPUS]> =
    IrqSafeSpinLock::new([FakeMsrs::EMPTY; MAX_CPUS]);

/// `rdmsrq_safe_on_cpu`.
fn rdmsr_on(cpu: u32, index: u32) -> Result<u64, MsrFailed> {
    if FAKE_ARMED.load(Ordering::Acquire) {
        let fake = FAKE.lock();
        let m = fake.get(cpu as usize).ok_or(MsrFailed)?;
        return match index {
            MSR_AMD_CPPC_CAP1 => Ok(m.cap1),
            MSR_AMD_CPPC_REQ => Ok(m.req),
            MSR_AMD_CPPC_ENABLE => Ok(m.enable),
            MSR_K7_HWCR => Ok(m.hwcr),
            MSR_AMD_PERF_CTL => Ok(m.perf_ctl),
            _ => Err(MsrFailed),
        };
    }
    rdmsr_safe_on_cpu(cpu, index).map_err(|_| MsrFailed)
}

/// `wrmsrq_safe_on_cpu`.
fn wrmsr_on(cpu: u32, index: u32, value: u64) -> Result<(), MsrFailed> {
    if FAKE_ARMED.load(Ordering::Acquire) {
        let mut fake = FAKE.lock();
        let m = fake.get_mut(cpu as usize).ok_or(MsrFailed)?;
        match index {
            MSR_AMD_CPPC_REQ if m.fail_req_write => return Err(MsrFailed),
            MSR_AMD_CPPC_REQ => {
                m.req = value;
                m.req_writes += 1;
            }
            MSR_AMD_CPPC_ENABLE => m.enable = value,
            MSR_AMD_PERF_CTL => m.perf_ctl = value,
            _ => return Err(MsrFailed),
        }
        return Ok(());
    }
    wrmsr_safe_on_cpu(cpu, index, value).map_err(|_| MsrFailed)
}

// ── The request ────────────────────────────────────────────────────

/// `msr_update_perf`: the request with these four fields, written on `cpu`
/// unless it is what the cache holds. The cache follows a successful write
/// only.
fn update_perf(
    cpu: u32,
    d: &mut CpuData,
    min_perf: u8,
    des_perf: u8,
    max_perf: u8,
    epp: u8,
) -> Result<(), CpuFreqError> {
    let prev = d.cppc_req_cached;
    let value = (prev & !REQ_FIELDS) | Request::build(min_perf, max_perf, des_perf, epp).0;
    if value == prev {
        return Ok(());
    }
    wrmsr_on(cpu, MSR_AMD_CPPC_REQ, value).map_err(|_| CpuFreqError::RequestGp)?;
    d.cppc_req_cached = value;
    Ok(())
}

/// `msr_set_epp`.
fn write_epp(cpu: u32, d: &mut CpuData, epp: u8) -> Result<(), CpuFreqError> {
    let prev = d.cppc_req_cached;
    let value = (prev & !EPP_PERF_MASK) | (u64::from(epp) << 24);
    if value == prev {
        return Ok(());
    }
    wrmsr_on(cpu, MSR_AMD_CPPC_REQ, value).map_err(|_| CpuFreqError::RequestGp)?;
    d.cppc_req_cached = value;
    Ok(())
}

/// `amd_pstate_update_min_max_limit`.
fn update_min_max_limit(d: &mut CpuData) {
    let mut perf = d.perf;
    perf.max_limit_perf = perf.freq_to_perf(d.nominal_freq, d.max);
    d.max_limit_freq = d.max;
    if !d.boost_supported {
        // Without boost support the request never exceeds the nominal
        // performance (Linux `amd_pstate_update`, v7.1-rc5 L822-826):
        // `set_boost` only refuses the switch, it does not cap the
        // request.
        perf.max_limit_perf = perf.max_limit_perf.min(perf.nominal_perf);
        d.max_limit_freq = d.max_limit_freq.min(d.nominal_freq);
    }
    if d.policy == Policy::Performance {
        // MinPerf is nominal_perf, not highest_perf (which throttled
        // power-limited platforms, Linux commit 0c411b39e4f4c) and not
        // lowest_nonlinear_perf (too low for latency-sensitive work).
        perf.min_limit_perf = perf.nominal_perf.min(perf.max_limit_perf);
        d.min_limit_freq = d.nominal_freq.min(d.max_limit_freq);
    } else {
        perf.min_limit_perf = perf.freq_to_perf(d.nominal_freq, d.min);
        d.min_limit_freq = d.min;
    }
    d.perf = perf;
}

/// `amd_pstate_epp_update_limit`: under the performance policy the EPP is
/// 0, otherwise the one the request cache holds.
fn epp_update_limit(cpu: u32, d: &mut CpuData, policy_change: bool) -> Result<(), CpuFreqError> {
    if policy_change || d.min != d.min_limit_freq || d.max != d.max_limit_freq {
        update_min_max_limit(d);
    }
    let epp = if d.policy == Policy::Performance {
        // The request's EPP is the policy's, not the one last written: a
        // raw or default EPP must not read back under performance.
        d.raw_epp = false;
        d.default_epp = false;
        cppc_epp::PERFORMANCE
    } else {
        Request(d.cppc_req_cached).energy_performance_preference()
    };
    update_perf(cpu, d, d.perf.min_limit_perf, 0, d.perf.max_limit_perf, epp)
}

/// The processor cooling device's bound on `policy->max`
/// (`processor_thermal.c::cpufreq_update_thermal_limit`: a share of
/// `cpuinfo.max_freq`), or no bound.
fn thermal_max_freq(d: &CpuData) -> u32 {
    let permille = crate::cpufreq::thermal_limit_permille();
    if permille >= 1000 {
        return FREQ_QOS_MAX_DEFAULT_VALUE;
    }
    (u64::from(d.cpuinfo_max_freq) * u64::from(permille) / 1000) as u32
}

/// The `cpufreq_set_policy` aggregation: `policy->min` / `policy->max`
/// from the frequency requests, the cooling bound and `cpuinfo`
/// (`amd_pstate_verify`). The MSR is untouched: a suspended policy
/// aggregates the new limits and [`resume`] writes them.
fn aggregate_limits(d: &mut CpuData) -> Result<(), CpuFreqError> {
    // freq_qos_read_value(FREQ_QOS_MIN / FREQ_QOS_MAX). The boost request
    // (`policy->boost_freq_req`) is `cpuinfo.max_freq`, which the clamp
    // below applies.
    let mut min = d.min_freq_req;
    let mut max = d.max_freq_req.min(thermal_max_freq(d));
    // amd_pstate_verify: without a request, policy->min is the BIOS's
    // minimum or the lowest nonlinear frequency.
    if min == FREQ_QOS_MIN_DEFAULT_VALUE {
        min = if d.perf.bios_min_perf != 0 {
            d.perf.perf_to_freq(d.nominal_freq, d.perf.bios_min_perf)
        } else {
            d.lowest_nonlinear_freq
        };
    }
    // cpufreq_verify_within_cpu_limits.
    max = max.min(d.cpuinfo_max_freq).max(d.cpuinfo_min_freq);
    min = min.min(max).max(d.cpuinfo_min_freq);
    d.min = min;
    d.max = max;
    // amd_pstate_epp_set_policy.
    if d.cpuinfo_max_freq == 0 {
        return Err(CpuFreqError::NotEnabled);
    }
    Ok(())
}

/// `cpufreq_set_policy` for a `setpolicy` driver: aggregate the frequency
/// requests, `amd_pstate_verify`, then `amd_pstate_epp_set_policy`.
fn set_policy_locked(cpu: u32, d: &mut CpuData, policy: Policy) -> Result<(), CpuFreqError> {
    aggregate_limits(d)?;
    d.policy = policy;
    epp_update_limit(cpu, d, true)
}

/// Run `f` on `cpu`'s policy under its lock. `NotEnabled` without one.
fn with_policy<T>(
    cpu: u32,
    f: impl FnOnce(&mut CpuData) -> Result<T, CpuFreqError>,
) -> Result<T, CpuFreqError> {
    let slot = CPUDATA.get(cpu as usize).ok_or(CpuFreqError::NoSuchCpu)?;
    let mut d = slot.lock();
    if !d.present {
        return Err(CpuFreqError::NotEnabled);
    }
    f(&mut d)
}

/// A copy of `cpu`'s policy, if it has one.
fn snapshot(cpu: u32) -> Option<CpuData> {
    let d = *CPUDATA.get(cpu as usize)?.lock();
    d.present.then_some(d)
}

// ── Policy bring-up ────────────────────────────────────────────────

/// What `amd_pstate_epp_cpu_init` takes from outside the MSRs.
#[derive(Clone, Copy, Debug)]
pub(crate) struct InitParams {
    /// `amd_get_boost_ratio_numerator(cpu)`.
    pub numerator: u8,
    /// `cppc_get_perf_caps(cpu).nominal_freq`, in kHz.
    pub nominal_freq: u32,
    /// `cppc_get_perf_caps(cpu).lowest_freq`, in kHz; 0 when `_CPC` has
    /// none, and the lowest perf's frequency stands in.
    pub lowest_freq: u32,
    /// A model table's maximum frequency in kHz, where one applies
    /// ([`crate::cpufreq_extra::amd_max_freq_khz`]).
    pub max_freq: Option<u32>,
    /// Preferred cores were detected (`amd_pstate_prefcore`).
    pub prefcore: bool,
    /// `X86_FEATURE_CPB`.
    pub cpb: bool,
    /// The FADT's preferred PM profile is a server one or undefined.
    pub performance_profile: bool,
    /// AC state at bring-up ([`crate::ac::online_state`]):
    /// `Some(true)` on-line, `Some(false)` on battery, `None` when
    /// no AC adapter could be read (desktop / VM / unreadable `_PSR`).
    pub ac_online: Option<bool>,
}

/// The boot default policy. A server/undefined FADT profile is
/// performance, as in Linux. Every other profile is AC-aware
/// (Daniel, 2026-12-11): performance on AC, powersave only when the
/// machine is positively on battery. Unknown AC state — no
/// `ACPI0003` adapter, as on most desktops, or an unreadable `_PSR` —
/// defaults to performance: the desktop/gaming case this fixes has
/// no adapter to read, and only a positively off-line adapter proves
/// a battery worth saving.
pub(crate) fn default_policy(performance_profile: bool, ac_online: Option<bool>) -> Policy {
    if performance_profile || ac_online != Some(false) {
        Policy::Performance
    } else {
        Policy::Powersave
    }
}

/// `amd_pstate_acpi_pm_profile_server() || ..._undefined()` for the FADT's
/// `preferred_profile`: enterprise, SOHO and performance servers, and an
/// unspecified or out-of-range profile, default to the performance policy.
/// Every other profile (desktop, mobile, workstation, appliance, tablet)
/// is AC-aware (see [`default_policy`]): performance on AC, powersave
/// with EPP `balance_performance` on battery. Stock Linux defaults
/// those profiles to powersave regardless of AC state (its dynamic
/// EPP only moves the EPP inside powersave); the AC-aware governor
/// default is Daniel's direction, 2026-12-11.
pub fn pm_profile_performance(preferred_profile: u8) -> bool {
    const PM_UNSPECIFIED: u8 = 0;
    const PM_ENTERPRISE_SERVER: u8 = 4;
    const PM_SOHO_SERVER: u8 = 5;
    const PM_PERFORMANCE_SERVER: u8 = 7;
    const NR_PM_PROFILES: u8 = 9;
    matches!(
        preferred_profile,
        PM_ENTERPRISE_SERVER | PM_SOHO_SERVER | PM_PERFORMANCE_SERVER | PM_UNSPECIFIED
    ) || preferred_profile >= NR_PM_PROFILES
}

/// `amd_pstate_epp_cpu_init`, then `cpufreq_online`'s
/// `cpufreq_init_policy`: bring up `cpu`'s policy and write its first
/// request. Every MSR access runs on `cpu`. A CPU whose bring-up fails
/// has no policy (Linux frees the cpudata) and no ranking.
fn cpu_init(cpu: u32, p: InitParams) -> Result<(), CpuFreqError> {
    let slot = CPUDATA.get(cpu as usize).ok_or(CpuFreqError::NoSuchCpu)?;
    // The policy's lock, for the whole bring-up.
    let mut live = slot.lock();
    let brought_up = cpu_init_locked(cpu, p);
    match brought_up {
        Ok(d) => *live = d,
        Err(_) => {
            *live = CpuData::EMPTY;
            PREFCORE_RANKING[cpu as usize].store(0, Ordering::Release);
            HW_PREFCORE[cpu as usize].store(false, Ordering::Release);
        }
    }
    brought_up.map(|_| ())
}

fn cpu_init_locked(cpu: u32, p: InitParams) -> Result<CpuData, CpuFreqError> {
    // amd_perf_ctl_reset: the result is not checked.
    let _ = wrmsr_on(cpu, MSR_AMD_PERF_CTL, 0);

    // msr_init_perf.
    let cap1 = Cap1(rdmsr_on(cpu, MSR_AMD_CPPC_CAP1).map_err(|_| CpuFreqError::CapabilitiesGp)?);
    let cppc_req = rdmsr_on(cpu, MSR_AMD_CPPC_REQ).map_err(|_| CpuFreqError::CapabilitiesGp)?;
    let mut d = CpuData::EMPTY;
    d.cppc_req_cached = cppc_req;
    // The min field is the BIOS's setting only when the rest of the
    // request is still zero.
    if cppc_req & !MIN_PERF_MASK == 0 {
        d.perf.bios_min_perf = Request(cppc_req).min_perf();
    }
    d.perf.highest_perf = p.numerator;
    d.perf.max_limit_perf = p.numerator;
    d.perf.min_limit_perf = cap1.lowest_perf();
    d.perf.nominal_perf = cap1.nominal_perf();
    d.perf.lowest_nonlinear_perf = cap1.lowest_nonlinear_perf();
    d.perf.lowest_perf = cap1.lowest_perf();
    PREFCORE_RANKING[cpu as usize].store(cap1.highest_perf(), Ordering::Release);

    // amd_pstate_init_prefcore.
    HW_PREFCORE[cpu as usize].store(p.prefcore, Ordering::Release);
    // ITMT: hand the ranking to the scheduler's ITMT asym packing
    // (Linux `amd_pstate_init_prefcore`).
    if p.prefcore {
        if let Some(ranking) = prefcore_ranking(cpu as usize) {
            narf_scheduler::sched_set_itmt_core_prio(ranking as i32, cpu);
        }
    }

    // amd_pstate_init_freq.
    let perf = d.perf;
    if perf.nominal_perf == 0 || p.nominal_freq == 0 {
        return Err(CpuFreqError::InvalidCapabilities);
    }
    d.nominal_freq = p.nominal_freq;
    d.max_freq = p
        .max_freq
        .unwrap_or_else(|| perf.perf_to_freq(p.nominal_freq, perf.highest_perf));
    d.lowest_nonlinear_freq = perf.perf_to_freq(p.nominal_freq, perf.lowest_nonlinear_perf);
    let min_freq = if p.lowest_freq != 0 {
        p.lowest_freq
    } else {
        perf.perf_to_freq(p.nominal_freq, perf.lowest_perf)
    };
    if min_freq == 0
        || d.max_freq == 0
        || min_freq > d.max_freq
        || d.lowest_nonlinear_freq <= min_freq
        || d.lowest_nonlinear_freq > d.nominal_freq
    {
        return Err(CpuFreqError::InvalidCapabilities);
    }

    // amd_pstate_init_boost_support: an unreadable HWCR fails the policy.
    d.boost_supported = if p.cpb {
        let hwcr = rdmsr_on(cpu, MSR_K7_HWCR).map_err(|_| CpuFreqError::CapabilitiesGp)?;
        hwcr & MSR_K7_HWCR_CPB_DIS == 0
    } else {
        false
    };

    d.cpuinfo_min_freq = perf.perf_to_freq(p.nominal_freq, perf.lowest_perf);
    d.min = d.cpuinfo_min_freq;
    d.cpuinfo_max_freq = d.max_freq;
    d.max = d.max_freq;

    // amd_pstate_cppc_enable.
    wrmsr_on(cpu, MSR_AMD_CPPC_ENABLE, ENABLE_BIT).map_err(|_| CpuFreqError::EnableGp)?;

    d.ac_online = p.ac_online;
    if p.performance_profile {
        d.policy = Policy::Performance;
        // amd_pstate_get_epp: the EPP the firmware left in the request.
        let epp = Request(rdmsr_on(cpu, MSR_AMD_CPPC_REQ).map_err(|_| CpuFreqError::RequestGp)?)
            .energy_performance_preference();
        d.epp_default_ac = epp;
        d.epp_default_dc = epp;
    } else {
        d.ac_managed = true;
        d.policy = default_policy(false, p.ac_online);
        d.epp_default_ac = cppc_epp::PERFORMANCE;
        d.epp_default_dc = cppc_epp::BALANCED_PERFORMANCE;
    }
    // The first request carries the default EPP for the power source
    // the machine booted on; under performance `set_policy_locked`
    // below pins it to 0 regardless.
    let default_epp = if d.ac_managed && p.ac_online != Some(false) {
        d.epp_default_ac
    } else {
        d.epp_default_dc
    };
    write_epp(cpu, &mut d, default_epp)?;

    // cpufreq_online: the policy's own frequency requests start at their
    // defaults, and cpufreq_init_policy applies the driver's policy.
    d.present = true;
    let policy = d.policy;
    set_policy_locked(cpu, &mut d, policy)?;
    Ok(d)
}

fn online_cpus() -> impl Iterator<Item = u32> {
    let count = (narf_lib::smp::cpu_count() as usize).min(MAX_CPUS) as u32;
    (0..count).filter(|&cpu| narf_lib::smp::is_online(cpu))
}

/// `amd_pstate_init` and `cpufreq_register_driver(&amd_pstate_epp_driver)`:
/// bring up a policy on every online CPU. `Ok` with the number of policies
/// when at least one came up (`cpufreq_register_driver` fails with no
/// policy).
///
/// A CPU whose CAP1 read fails is skipped: the numerator comes from the
/// first good CAP1, so one bad CPU does not fail the driver for the rest.
/// The system-sleep and processor-notification callbacks register here,
/// not at worker start, so a successful bring-up always has them.
///
/// Where Linux fails a CPU whose `_CPC` has no nominal frequency, NARF
/// falls back to its measured base frequency
/// ([`crate::cpu_frequency::reference_khz`]).
pub fn register_driver() -> Result<usize, CpuFreqError> {
    // amd_detect_prefcore and amd_get_boost_ratio_numerator read every
    // CPU's CAP1 before any policy exists.
    for cpu in online_cpus() {
        if let Ok(raw) = rdmsr_on(cpu, MSR_AMD_CPPC_CAP1) {
            crate::cpufreq_extra::note_cap1_of(cpu as usize, raw);
        }
    }
    let prefcore = crate::cpufreq_extra::prefcore_detected_known().unwrap_or(false);
    let caps = crate::cpufreq_extra::cpc_perf_caps();
    let reference = crate::cpu_frequency::reference_khz();
    let performance_profile =
        pm_profile_performance(narf_acpi::fadt_pm().map_or(0, |f| f.preferred_pm_profile));
    // AC state for the AC-aware default: `None` (no adapter read, the
    // desktop case) defaults to performance; see `default_policy`.
    let ac_online = crate::ac::online_state();
    let cpb = crate::cpufreq_boost::cpu_has_cpb();

    let mut policies = 0usize;
    let mut failed: Vec<(u32, CpuFreqError)> = Vec::new();
    for cpu in online_cpus() {
        let cpc = caps.iter().find(|(c, _)| *c == cpu as usize).map(|c| c.1);
        let mhz = |v: u64| u32::try_from(v.saturating_mul(1000)).unwrap_or(0);
        let nominal_freq = cpc
            .map(|c| mhz(c.nominal_freq))
            .filter(|&f| f != 0)
            .or_else(|| reference.and_then(|khz| u32::try_from(khz).ok()))
            .unwrap_or(0);
        let Ok(numerator) = crate::cpufreq_extra::effective_highest_perf_known(cpu as usize)
            .map_err(|_| ())
            .and_then(|n| u8::try_from(n).map_err(|_| ()))
        else {
            failed.push((cpu, CpuFreqError::CapabilitiesGp));
            continue;
        };
        let params = InitParams {
            numerator,
            nominal_freq,
            lowest_freq: cpc.map_or(0, |c| mhz(c.lowest_freq)),
            max_freq: crate::cpufreq_extra::amd_table_max_freq_khz(cpu as usize),
            prefcore,
            cpb,
            performance_profile,
            ac_online,
        };
        match cpu_init(cpu, params) {
            Ok(()) => policies += 1,
            Err(e) => failed.push((cpu, e)),
        }
    }
    for (cpu, e) in &failed {
        // pr_warn("Failed to initialize CPU %d: %d\n").
        let _ = writeln!(
            narf_console::Writer,
            "  amd-pstate: Failed to initialize CPU {cpu}: {e:?}"
        );
    }
    if policies == 0 {
        return Err(CpuFreqError::NoBackend);
    }
    // The driver's own bring-up, not the worker start: a successful
    // register without these would leave no S3 or highest-perf-change
    // handling. Both registrations replace an earlier entry of the same
    // name or path, so a second register is harmless.
    register_system_pm();
    register_processor_notify();
    register_ac_notify();
    // ITMT: turn the scheduler's asym packing on once every CPU is
    // initialised (Linux `amd_pstate_register_driver`).
    if prefcore {
        narf_scheduler::sched_set_itmt_support();
    }
    if let Some(d) = online_cpus().find_map(snapshot) {
        let line = alloc::format!(
            "CPU: amd-pstate-epp, {policies} policies, perf {}..{} (nom {}), {}, EPP {:#04x}, prefcore {}",
            d.perf.lowest_perf,
            d.perf.highest_perf,
            d.perf.nominal_perf,
            crate::cpufreq::policy_linux_name(d.policy),
            Request(d.cppc_req_cached).energy_performance_preference(),
            if prefcore { "enabled" } else { "disabled" },
        );
        let _ = writeln!(narf_console::Writer, "  cpufreq: {line}");
        crate::set_cpu_status_line(line);
    }
    Ok(policies)
}

// ── cpufreq core entry points ──────────────────────────────────────

/// `store_scaling_governor` for a `setpolicy` driver: only the
/// performance and powersave policies exist (`cpufreq_parse_policy`).
pub fn set_policy(cpu: u32, policy: Policy) -> Result<(), CpuFreqError> {
    if !matches!(policy, Policy::Performance | Policy::Powersave) {
        return Err(CpuFreqError::InvalidPolicy);
    }
    with_policy(cpu, |d| {
        set_policy_locked(cpu, d, policy)?;
        // An explicit governor choice: AC transitions no longer
        // move this policy's default.
        d.user_policy = true;
        Ok(())
    })
}

/// Apply an AC plug/unplug to every AC-managed policy that the user
/// has not taken over: performance on AC, powersave with the DC
/// default EPP on battery. A policy whose governor or EPP was set
/// explicitly is left alone. On a suspended policy only the recorded
/// policy (and the cached request's EPP) moves; [`resume`] rewrites
/// the request from those.
pub(crate) fn apply_ac_state(ac_online: bool) {
    let target = default_policy(false, Some(ac_online));
    for cpu in 0..MAX_CPUS as u32 {
        let _ = with_policy(cpu, |d| {
            d.ac_online = Some(ac_online);
            if !d.ac_managed || d.user_policy || d.user_epp || d.policy == target {
                return Ok(());
            }
            if d.suspended {
                d.policy = target;
                if target == Policy::Powersave {
                    d.cppc_req_cached =
                        (d.cppc_req_cached & !EPP_PERF_MASK) | (u64::from(d.epp_default_dc) << 24);
                    d.raw_epp = false;
                    d.default_epp = true;
                }
                return Ok(());
            }
            if target == Policy::Powersave {
                // Land the DC default EPP first: `epp_update_limit`
                // keeps the cached request's EPP under powersave.
                let epp = d.epp_default_dc;
                write_epp(cpu, d, epp)?;
                d.raw_epp = false;
                d.default_epp = true;
            }
            set_policy_locked(cpu, d, target)
        });
    }
}

/// Subscribe [`apply_ac_state`] to AC plug/unplug events, once. An
/// `Unknown` event (unreadable `_PSR`) fabricates no direction and
/// changes nothing.
fn register_ac_notify() {
    static SUBSCRIBED: AtomicBool = AtomicBool::new(false);
    if SUBSCRIBED.swap(true, Ordering::AcqRel) {
        return;
    }
    crate::ac::subscribe(|event| match event {
        crate::ac::AcEvent::Plugged => apply_ac_state(true),
        crate::ac::AcEvent::Unplugged => apply_ac_state(false),
        crate::ac::AcEvent::Unknown => {}
    });
}

/// `refresh_frequency_limits`: re-aggregate the frequency requests and
/// apply them, the policy unchanged. On a suspended policy the request
/// stays the suspend one: the limits are aggregated for [`resume`].
pub fn refresh_limits(cpu: u32) -> Result<(), CpuFreqError> {
    with_policy(cpu, |d| {
        aggregate_limits(d)?;
        if d.suspended {
            return Ok(());
        }
        epp_update_limit(cpu, d, true)
    })
}

/// [`refresh_limits`] on every policy: a frequency request shared by all
/// of them (the processor cooling bound) changed.
pub fn refresh_all_limits() {
    for cpu in 0..MAX_CPUS as u32 {
        let _ = refresh_limits(cpu);
    }
}

/// `store_scaling_min_freq`: the policy's minimum-frequency request.
/// [`FREQ_QOS_MIN_DEFAULT_VALUE`] withdraws it.
pub fn set_min_freq(cpu: u32, khz: u32) -> Result<(), CpuFreqError> {
    with_policy(cpu, |d| {
        d.min_freq_req = khz;
        let policy = d.policy;
        set_policy_locked(cpu, d, policy)
    })
}

/// `store_scaling_max_freq`: the policy's maximum-frequency request.
pub fn set_max_freq(cpu: u32, khz: u32) -> Result<(), CpuFreqError> {
    with_policy(cpu, |d| {
        d.max_freq_req = khz;
        let policy = d.policy;
        set_policy_locked(cpu, d, policy)
    })
}

/// `store_energy_performance_preference` past the parsing: `-EBUSY` under
/// the performance policy, whatever the value. `raw` records that the
/// value was written as a number, which is then how it reads back.
pub fn set_epp(cpu: u32, epp: u8, raw: bool) -> Result<(), CpuFreqError> {
    with_policy(cpu, |d| {
        if d.policy == Policy::Performance {
            return Err(CpuFreqError::Busy);
        }
        write_epp(cpu, d, epp)?;
        d.raw_epp = raw;
        d.default_epp = false;
        d.user_epp = true;
        Ok(())
    })
}

/// `store_energy_performance_preference` for `default`: the policy's
/// default EPP, which then reads back as `default`.
pub fn set_epp_default(cpu: u32) -> Result<(), CpuFreqError> {
    with_policy(cpu, |d| {
        if d.policy == Policy::Performance {
            return Err(CpuFreqError::Busy);
        }
        // `default` is the default for the current power source:
        // the AC default on-line, the DC default otherwise.
        let epp = if d.ac_online == Some(true) {
            d.epp_default_ac
        } else {
            d.epp_default_dc
        };
        write_epp(cpu, d, epp)?;
        d.raw_epp = false;
        d.default_epp = true;
        d.user_epp = false;
        Ok(())
    })
}

/// `amd_pstate_set_boost`: `cpuinfo.max_freq` is the maximum frequency
/// with boost on and no more than the nominal frequency with it off, then
/// `refresh_frequency_limits`. No MSR but the request changes.
pub fn set_boost(cpu: u32, on: bool) -> Result<(), CpuFreqError> {
    with_policy(cpu, |d| {
        if !d.boost_supported {
            return Err(CpuFreqError::Unsupported);
        }
        if on {
            d.cpuinfo_max_freq = d.max_freq;
        } else if d.cpuinfo_max_freq > d.nominal_freq {
            d.cpuinfo_max_freq = d.nominal_freq;
        }
        let policy = d.policy;
        set_policy_locked(cpu, d, policy)
    })
}

/// `amd_pstate_suspend` and `amd_pstate_cpu_offline`: the BIOS's minimum goes
/// back into the request and the policy is marked for [`resume`].
pub fn suspend(cpu: u32) -> Result<(), CpuFreqError> {
    with_policy(cpu, |d| {
        let req = Request(d.cppc_req_cached);
        update_perf(
            cpu,
            d,
            d.perf.bios_min_perf,
            req.desired_perf(),
            req.max_perf(),
            req.energy_performance_preference(),
        )?;
        d.suspended = true;
        Ok(())
    })
}

/// `amd_pstate_cpu_online` and `amd_pstate_epp_resume`: enable CPPC on
/// `cpu` again and rewrite the policy's request. This is also what a CPU
/// that was reset and brought back needs.
///
/// The request cache is read back from the MSR first, as `msr_init_perf`
/// does at bring-up: firmware re-initialises the register across a system
/// sleep, and a cache still holding the pre-sleep value could match the
/// request to write and skip it.
pub fn resume(cpu: u32) -> Result<(), CpuFreqError> {
    with_policy(cpu, |d| {
        wrmsr_on(cpu, MSR_AMD_CPPC_ENABLE, ENABLE_BIT).map_err(|_| CpuFreqError::EnableGp)?;
        let epp = if d.policy == Policy::Performance {
            cppc_epp::PERFORMANCE
        } else {
            Request(d.cppc_req_cached).energy_performance_preference()
        };
        d.cppc_req_cached = rdmsr_on(cpu, MSR_AMD_CPPC_REQ).map_err(|_| CpuFreqError::RequestGp)?;
        // amd_pstate_epp_update_limit(policy, false).
        if d.min != d.min_limit_freq || d.max != d.max_limit_freq {
            update_min_max_limit(d);
        }
        update_perf(cpu, d, d.perf.min_limit_perf, 0, d.perf.max_limit_perf, epp)?;
        d.suspended = false;
        Ok(())
    })
}

/// [`suspend`] on every policy. That of an offline CPU is suspended already.
pub fn suspend_all() {
    for cpu in (0..MAX_CPUS as u32).filter(|&cpu| !crate::cpufreq::is_offline(cpu)) {
        let _ = suspend(cpu);
    }
}

/// [`resume`] on every policy.
pub fn resume_all() {
    // One that is offline resumes when it comes back.
    for cpu in (0..MAX_CPUS as u32).filter(|&cpu| !crate::cpufreq::is_offline(cpu)) {
        if let Err(e) = resume(cpu) {
            if e != CpuFreqError::NotEnabled {
                let _ = writeln!(
                    narf_console::Writer,
                    "  amd-pstate: CPU {cpu} resume failed: {e:?}"
                );
            }
        }
    }
}

/// The system-sleep hook: `amd_pstate_suspend` before, the resume path
/// after.
#[derive(Debug)]
struct SystemPm;

impl crate::system_pm::AsyncSystemPm for SystemPm {
    fn prepare_suspend<'a>(&'a self) -> crate::system_pm::SystemPmFuture<'a> {
        alloc::boxed::Box::pin(async {
            suspend_all();
            Ok(())
        })
    }

    fn resume_from_suspend<'a>(&'a self) -> crate::system_pm::SystemPmFuture<'a> {
        alloc::boxed::Box::pin(async {
            resume_all();
            Ok(())
        })
    }
}

/// Register the system-sleep hook (the driver's `suspend` / `resume`).
pub fn register_system_pm() {
    crate::system_pm::register_async_system_pm(
        "amd-pstate",
        narf_lib::tcb_arena::TcbArc::new(SystemPm),
    );
}

/// `amd_pstate_update_limits`: read `cpu`'s CAP1 highest perf again and
/// keep it as the ranking. `Some((previous, current))` when it changed.
/// The performance scale (`perf.highest_perf`) does not move.
pub fn update_limits(cpu: u32) -> Result<Option<(u8, u8)>, CpuFreqError> {
    if !hw_prefcore(cpu as usize) {
        return Ok(None);
    }
    let cur = Cap1(rdmsr_on(cpu, MSR_AMD_CPPC_CAP1).map_err(|_| CpuFreqError::CapabilitiesGp)?)
        .highest_perf();
    let prev = PREFCORE_RANKING[cpu as usize].swap(cur, Ordering::AcqRel);
    if prev == cur {
        return Ok(None);
    }
    // The recorded CAP1 is the detection and numerator input: keep its
    // highest-perf field in step, so the scheduler's ranking source and
    // this one cannot diverge.
    crate::cpufreq_extra::note_highest_perf(cpu as usize, cur);
    // ITMT: a changed ranking is the update — re-set the prio, and the
    // scheduler reads priorities on demand at the next balance pass.
    // There is no `sched_update_asym_prefer_cpu`.
    if cur < u8::MAX {
        narf_scheduler::sched_set_itmt_core_prio(cur as i32, cpu);
    }
    Ok(Some((prev, cur)))
}

// ── ACPI processor notifications ───────────────────────────────────

/// `ACPI_PROCESSOR_NOTIFY_HIGEST_PERF_CHANGED`
/// (`drivers/acpi/processor_driver.c`).
const NOTIFY_HIGHEST_PERF_CHANGED: u64 = 0x85;

/// The ACPI processor objects this driver listens on: (path, CPU).
static NOTIFY_CPUS: IrqSafeSpinLock<TcbVec<(TcbString, u32)>> = IrqSafeSpinLock::new(TcbVec::new());

/// `acpi_processor_notify` for the highest-perf-changed event:
/// `cpufreq_update_limits(pr->id)`, which is this driver's
/// [`update_limits`] on a CPU that has a policy.
fn processor_notify(path: &str, value: u64) {
    if value != NOTIFY_HIGHEST_PERF_CHANGED {
        return;
    }
    let cpu = NOTIFY_CPUS
        .lock()
        .iter()
        .find(|(p, _)| p.as_str() == path)
        .map(|&(_, cpu)| cpu);
    if let Some(cpu) = cpu.filter(|&cpu| snapshot(cpu).is_some()) {
        let _ = update_limits(cpu);
    }
}

/// Listen for `path`'s notifications on behalf of `cpu`.
fn listen_on_processor(path: String, cpu: u32) {
    let mut cpus = NOTIFY_CPUS.lock();
    if cpus.iter().any(|(p, _)| p.as_str() == path.as_str()) {
        return;
    }
    narf_aml::sync::register_notify_handler(&path, processor_notify);
    cpus.push((TcbString::copy_from_str(&path), cpu));
}

/// Install the highest-perf-changed handler on every ACPI processor
/// object (Linux `acpi_processor_start` installs `acpi_processor_notify`).
/// Firmware raises the event when a core's preferred-core ranking moves.
pub fn register_processor_notify() {
    for (path, cpu) in crate::cpufreq_extra::processor_paths() {
        listen_on_processor(path, cpu as u32);
    }
}

// ── Readers ────────────────────────────────────────────────────────

/// `cpu`'s preferred-core ranking (`cpudata->prefcore_ranking`, CAP1's
/// highest-perf field): higher is preferred. `None` until the CPU's policy
/// read it. Lock-free; this is the value for the scheduler's core
/// priorities, and it is not the performance scale (see
/// [`Perf::highest_perf`]).
pub fn prefcore_ranking(cpu: usize) -> Option<u8> {
    let ranking = PREFCORE_RANKING.get(cpu)?.load(Ordering::Acquire);
    (ranking != 0).then_some(ranking)
}

/// `cpudata->hw_prefcore`: the part has preferred cores and `cpu`'s
/// ranking is meaningful. Lock-free.
pub fn hw_prefcore(cpu: usize) -> bool {
    HW_PREFCORE
        .get(cpu)
        .is_some_and(|flag| flag.load(Ordering::Acquire))
}

/// A policy's frequencies, in kHz.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// `policy->min` / `policy->max` (`scaling_min_freq`, `scaling_max_freq`).
    pub min: u32,
    pub max: u32,
    /// `policy->cpuinfo`.
    pub cpuinfo_min: u32,
    pub cpuinfo_max: u32,
    /// `cpudata->{nominal_freq,max_freq,lowest_nonlinear_freq}`.
    pub nominal: u32,
    pub max_freq: u32,
    pub lowest_nonlinear: u32,
}

/// `cpu`'s frequencies.
pub fn limits(cpu: u32) -> Option<Limits> {
    snapshot(cpu).map(|d| Limits {
        min: d.min,
        max: d.max,
        cpuinfo_min: d.cpuinfo_min_freq,
        cpuinfo_max: d.cpuinfo_max_freq,
        nominal: d.nominal_freq,
        max_freq: d.max_freq,
        lowest_nonlinear: d.lowest_nonlinear_freq,
    })
}

/// `cpudata->perf`.
pub fn perf(cpu: u32) -> Option<Perf> {
    snapshot(cpu).map(|d| d.perf)
}

/// `cpudata->policy`.
pub fn policy(cpu: u32) -> Option<Policy> {
    snapshot(cpu).map(|d| d.policy)
}

/// `cpudata->cppc_req_cached`: the request last written on `cpu`.
pub fn cppc_req_cached(cpu: u32) -> Option<u64> {
    snapshot(cpu).map(|d| d.cppc_req_cached)
}

/// The request's EPP and whether it was written as a number
/// (`show_energy_performance_preference`).
pub fn epp(cpu: u32) -> Option<(u8, bool)> {
    snapshot(cpu).map(|d| {
        (
            Request(d.cppc_req_cached).energy_performance_preference(),
            d.raw_epp,
        )
    })
}

/// Whether `cpu`'s EPP was written as `default`
/// (`show_energy_performance_preference`).
pub fn epp_is_default(cpu: u32) -> bool {
    snapshot(cpu).is_some_and(|d| d.default_epp)
}

/// What the preference `default` stands for on the current power
/// source: `cpudata->epp_default_ac` on-line, `epp_default_dc`
/// otherwise.
pub fn epp_default(cpu: u32) -> Option<u8> {
    snapshot(cpu).map(|d| {
        if d.ac_online == Some(true) {
            d.epp_default_ac
        } else {
            d.epp_default_dc
        }
    })
}

/// `cpudata->boost_supported`.
pub fn boost_supported(cpu: u32) -> bool {
    snapshot(cpu).is_some_and(|d| d.boost_supported)
}

/// Whether boost is off on `cpu`'s policy: `cpuinfo.max_freq` is below the
/// maximum frequency.
pub fn boost_capped(cpu: u32) -> bool {
    snapshot(cpu).is_some_and(|d| d.cpuinfo_max_freq < d.max_freq)
}

// ── Test hooks ─────────────────────────────────────────────────────

/// Forget every policy and go back to hardware MSRs.
#[doc(hidden)]
pub fn __reset_for_test() {
    for (cpu, slot) in CPUDATA.iter().enumerate() {
        *slot.lock() = CpuData::EMPTY;
        PREFCORE_RANKING[cpu].store(0, Ordering::Release);
        HW_PREFCORE[cpu].store(false, Ordering::Release);
    }
    *FAKE.lock() = [FakeMsrs::EMPTY; MAX_CPUS];
    FAKE_ARMED.store(false, Ordering::Release);
}

/// [`listen_on_processor`] for a test's processor object.
#[doc(hidden)]
pub fn __listen_on_processor_for_test(path: &str, cpu: u32) {
    listen_on_processor(String::from(path), cpu);
}

/// Stop listening on a test's processor object.
#[doc(hidden)]
pub fn __forget_processor_for_test(path: &str) {
    NOTIFY_CPUS.lock().retain(|(p, _)| p.as_str() != path);
    let _ = narf_aml::sync::unregister_notify_handler(path, processor_notify);
}

/// Arm the test MSRs and give `cpu` these register values.
#[doc(hidden)]
pub fn __set_msrs_for_test(cpu: u32, cap1: u64, req: u64, hwcr: u64) {
    FAKE_ARMED.store(true, Ordering::Release);
    if let Some(m) = FAKE.lock().get_mut(cpu as usize) {
        *m = FakeMsrs {
            cap1,
            req,
            hwcr,
            ..FakeMsrs::EMPTY
        };
    }
}

/// `cpu`'s test MSRs: (request, enable, PERF_CTL, request writes).
#[doc(hidden)]
pub fn __msrs_for_test(cpu: u32) -> Option<(u64, u64, u64, u32)> {
    let fake = FAKE.lock();
    let m = fake.get(cpu as usize)?;
    Some((m.req, m.enable, m.perf_ctl, m.req_writes))
}

/// Make `cpu`'s request writes fail, or work again.
#[doc(hidden)]
pub fn __fail_req_writes_for_test(cpu: u32, fail: bool) {
    if let Some(m) = FAKE.lock().get_mut(cpu as usize) {
        m.fail_req_write = fail;
    }
}

/// Put a register value into `cpu`'s test MSRs without the driver seeing
/// it: firmware across a system sleep, or a changed ranking.
#[doc(hidden)]
pub fn __poke_msr_for_test(cpu: u32, index: u32, value: u64) {
    if let Some(m) = FAKE.lock().get_mut(cpu as usize) {
        match index {
            MSR_AMD_CPPC_CAP1 => m.cap1 = value,
            MSR_AMD_CPPC_REQ => m.req = value,
            MSR_AMD_CPPC_ENABLE => m.enable = value,
            _ => {}
        }
    }
}

/// Bring up a policy on `cpu` over test MSRs holding these CAP1 perf
/// levels (the lowest nonlinear perf halfway between lowest and nominal),
/// a zero request and boost available. `highest` is both the CPU's ranking
/// and the numerator. The policy is the performance one, as an undefined
/// PM profile gives. The nominal frequency is the reference frequency
/// when one is set, else 25 MHz per nominal perf unit.
#[doc(hidden)]
pub fn __seed_for_test(cpu: u32, lowest: u8, nominal: u8, highest: u8) {
    __seed_numerator_for_test(cpu, lowest, nominal, highest, highest);
}

/// [`__seed_for_test`] for a preferred-core part: CAP1's highest perf is
/// `ranking`, the performance scale's top is `numerator`.
#[doc(hidden)]
pub fn __seed_numerator_for_test(cpu: u32, lowest: u8, nominal: u8, ranking: u8, numerator: u8) {
    let nonlinear = lowest + (nominal.saturating_sub(lowest)).div_ceil(2);
    let cap1 = (u64::from(ranking) << 24)
        | (u64::from(nominal) << 16)
        | (u64::from(nonlinear) << 8)
        | u64::from(lowest);
    __set_msrs_for_test(cpu, cap1, 0, 0);
    let nominal_freq = crate::cpu_frequency::reference_khz()
        .and_then(|khz| u32::try_from(khz).ok())
        .unwrap_or(u32::from(nominal) * 25_000);
    let _ = cpu_init(
        cpu,
        InitParams {
            numerator,
            nominal_freq,
            lowest_freq: 0,
            max_freq: crate::cpufreq_extra::amd_table_max_freq_khz(cpu as usize),
            prefcore: ranking != numerator,
            cpb: true,
            performance_profile: true,
            ac_online: None,
        },
    );
}

// Not behind this crate's `kernel-test` feature: the kernel-test build
// does not turn it on. The tests in `cpufreq.rs` are built the same way.
#[path = "amd_pstate_tests.rs"]
mod tests;
