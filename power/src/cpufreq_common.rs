// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What both cpufreq cores share: the per-CPU one of x86's autonomous drivers
//! (`cpufreq`) and the one with policy objects that Linux's other drivers use
//! ([`crate::cpufreq_policy`]). The governors' names, the errors, the time a CPU
//! was busy, a scheduling policy's frequency hints and what passive cooling
//! leaves.

use core::sync::atomic::{AtomicU16, AtomicU64, Ordering};

use narf_lib::percpu::MAX_CPUS;
use narf_scheduler::FreqHint;

/// Linux-compatible policy modes: the governors, or what an autonomous driver
/// has in their place.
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
    /// The hardware or its firmware did not do it (`-EIO`).
    Io,
    /// Another driver is there already (`-EEXIST`).
    Exists,
}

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

// ── The time a CPU was busy ────────────────────────────────────────

/// Busy nanoseconds in a [`narf_scheduler::CpuTimes`] snapshot:
/// user + nice + system + IRQ + softirq. Idle and iowait are not
/// busy; steal time is time the vCPU never received, so it belongs
/// to neither side of the ratio.
pub(crate) fn util_busy_ns(times: &narf_scheduler::CpuTimes) -> u64 {
    times
        .user
        .saturating_add(times.nice)
        .saturating_add(times.system)
        .saturating_add(times.irq)
        .saturating_add(times.softirq)
}

/// Denominator for the graded signal: busy + idle + iowait.
pub(crate) fn util_total_ns(times: &narf_scheduler::CpuTimes) -> u64 {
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

// ── Frequency hints of a scheduling policy ─────────────────────────

/// Per-CPU utilisation hint from a scheduling policy
/// ([`narf_scheduler::FreqHint::Util`], permille), or `u16::MAX`
/// when the policy set none.
static HINT_UTIL: [AtomicU16; MAX_CPUS] = [const { AtomicU16::new(u16::MAX) }; MAX_CPUS];

/// Per-CPU kHz target hint ([`narf_scheduler::FreqHint::TargetKhz`]),
/// or 0 when the policy set none. A kHz target wins over a
/// utilisation hint.
static HINT_KHZ: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];

/// Keep the hint that a scheduling policy gives for `cpu`, in place of the last
/// one. [`FreqHint::Clear`] takes it back. For any context.
pub(crate) fn store_hint(cpu: usize, hint: FreqHint) {
    let (Some(util), Some(khz)) = (HINT_UTIL.get(cpu), HINT_KHZ.get(cpu)) else {
        return;
    };
    let (new_util, new_khz) = match hint {
        FreqHint::Util(u) => (u.min(1000), 0),
        FreqHint::TargetKhz(target) => (u16::MAX, target),
        FreqHint::Clear => (u16::MAX, 0),
    };
    util.store(new_util, Ordering::Release);
    khz.store(new_khz, Ordering::Release);
}

/// A scheduler policy's pending frequency hint for `cpu`, if one
/// is stored. A kHz target wins over a utilisation hint; neither
/// stored means no hint (governor/policy control).
pub(crate) fn stored_hint(cpu: usize) -> Option<FreqHint> {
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
