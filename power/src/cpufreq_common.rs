// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What both cpufreq cores share: the per-CPU one of x86's autonomous drivers
//! (`cpufreq`) and the one with policy objects that Linux's other drivers use
//! ([`crate::cpufreq_policy`]). The governors' names, the errors, a scheduling
//! policy's frequency hints, what passive cooling leaves, and how the files read
//! what is written to them.

use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use core::task::{Poll, Waker};

use narf_filesystem::FsError;
use narf_lib::mutex::{Mutex, MutexGuard};
use narf_lib::percpu::MAX_CPUS;
use narf_lib::sync::IrqSafeSpinLock;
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

/// Lock `mutex`, in a task that may sleep.
pub(crate) fn wait_for<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    match mutex.try_lock() {
        Some(guard) => guard,
        None => narf_filesystem::sync_wait::wait_sync(mutex.lock()),
    }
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

// ── Work for later ─────────────────────────────────────────────────

/// A task that does what cannot be done where the need for it shows, like in the
/// scheduler (an `irq_work` with a kthread or a work item).
pub(crate) struct Worker {
    pending: AtomicBool,
    waker: IrqSafeSpinLock<Option<Waker>>,
}

impl Worker {
    pub(crate) const fn new() -> Self {
        Self {
            pending: AtomicBool::new(false),
            waker: IrqSafeSpinLock::new(None),
        }
    }

    /// There is work (`irq_work_queue`). For any context: the CPU wakes the task as
    /// soon as it may.
    pub(crate) fn kick(&self) {
        self.pending.store(true, Ordering::Release);
        let mut parked = self.waker.lock();
        if let Some(waker) = parked.take() {
            // A full queue gives the waker back, for the next one that comes.
            *parked = narf_lib::deferred_wake::try_push_one(waker).err();
        }
    }

    /// [`Self::kick`] again if the last one found no place for the wake.
    pub(crate) fn kick_again(&self) {
        if self.pending.load(Ordering::Relaxed) {
            self.kick();
        }
    }

    /// Whether there was work.
    pub(crate) fn take(&self) -> bool {
        self.pending.swap(false, Ordering::AcqRel)
    }

    /// Until there is work.
    pub(crate) async fn wait(&self) {
        core::future::poll_fn(|cx| {
            if self.take() {
                return Poll::Ready(());
            }
            let before = self.waker.lock().replace(cx.waker().clone());
            drop(before);
            // Work that came in between has not seen the waker.
            match self.take() {
                true => Poll::Ready(()),
                false => Poll::Pending,
            }
        })
        .await;
    }
}

// ── What is written to a file ──────────────────────────────────────

/// `kstrtobool` (lib/kstrtox.c).
pub(crate) fn kstrtobool(buf: &[u8]) -> Result<bool, FsError> {
    match (buf.first(), buf.get(1)) {
        (Some(b'e' | b'E' | b'y' | b'Y' | b't' | b'T' | b'1'), _) => Ok(true),
        (Some(b'd' | b'D' | b'n' | b'N' | b'f' | b'F' | b'0'), _) => Ok(false),
        (Some(b'o' | b'O'), Some(b'n' | b'N')) => Ok(true),
        (Some(b'o' | b'O'), Some(b'f' | b'F')) => Ok(false),
        _ => Err(FsError::InvalidData),
    }
}

/// `sscanf(buf, "%u", &input) == 1`: white space, then decimal digits
/// (no sign), truncated to 32 bits as the conversion stores them.
pub(crate) fn scan_uint(data: &[u8]) -> Option<u32> {
    let start = data
        .iter()
        .position(|b| !matches!(b, b' ' | b'\t' | b'\n' | b'\x0b' | b'\x0c' | b'\r'))?;
    let rest = &data[start..];
    let n = rest.iter().take_while(|b| b.is_ascii_digit()).count();
    if n == 0 {
        return None;
    }
    let v = rest[..n].iter().fold(0u64, |v, &d| {
        v.wrapping_mul(10).wrapping_add(u64::from(d - b'0'))
    });
    Some(v as u32)
}

/// `kstrtoul` with base 0, and `kstrtouint`: a number and no more than a newline
/// after it. `0x` makes it hexadecimal, a leading 0 octal.
pub(crate) fn kstrtoul(data: &[u8]) -> Result<u64, FsError> {
    let text = core::str::from_utf8(data).map_err(|_| FsError::InvalidData)?;
    let text = text.strip_suffix('\n').unwrap_or(text);
    let text = text.strip_prefix('+').unwrap_or(text);
    let hex = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X"));
    let (digits, base) = match (hex, text.strip_prefix('0')) {
        (Some(digits), _) => (digits, 16),
        (None, Some(digits)) if !digits.is_empty() => (digits, 8),
        _ => (text, 10),
    };
    if digits.starts_with(['+', '-']) {
        return Err(FsError::InvalidData);
    }
    u64::from_str_radix(digits, base).map_err(|_| FsError::InvalidData)
}

/// `kstrtouint` with base 0.
pub(crate) fn kstrtouint(data: &[u8]) -> Result<u32, FsError> {
    u32::try_from(kstrtoul(data)?).map_err(|_| FsError::OutOfRange)
}

/// The errno of a refused cpufreq store: `-EBUSY`, `-EOPNOTSUPP`, `-EIO`
/// for an access to the hardware that failed, else `-EINVAL`.
pub(crate) fn store_error(error: CpuFreqError) -> FsError {
    match error {
        CpuFreqError::Busy => FsError::Busy,
        CpuFreqError::Unsupported => FsError::OperationNotSupported,
        CpuFreqError::RequestGp
        | CpuFreqError::EnableGp
        | CpuFreqError::CapabilitiesGp
        | CpuFreqError::Io => FsError::Io(narf_block::BlockError::IOError),
        _ => FsError::InvalidData,
    }
}
