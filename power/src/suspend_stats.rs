// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Suspend statistics behind `/sys/power/suspend_stats/`: Linux
//! `kernel/power/main.c` (`struct suspend_stats`, `dpm_save_failed_dev`,
//! `dpm_save_failed_step`, `dpm_save_errno`, `pm_report_hw_sleep_time`,
//! `pm_report_max_hw_sleep`).
//!
//! Recorded where Linux records them:
//! - success / fail: every suspend entry ([`crate::suspend::suspend_async`],
//!   [`crate::s2idle::suspend_to_idle_async`] and their synchronous forms),
//!   Linux `pm_suspend` → `dpm_save_errno`;
//! - the failed step and device: the device-PM fan-out
//!   ([`crate::device_pm`]: `dpm_suspend`, `dpm_suspend_late`,
//!   `dpm_suspend_noirq`, `dpm_resume*`) and the asynchronous prepare
//!   bracket ([`crate::system_pm`], `SUSPEND_PREPARE`);
//! - hardware sleep time: the platform driver that reads it (AMD PMC's
//!   S0i3 residency, `amd_pmc_validate_deepest`).
//!
//! The errno a NARF failure records is the closest Linux one, as a
//! negative value like Linux's: see [`suspend_errno`].

use alloc::string::String;

use narf_lib::sync::IrqSafeSpinLock;

use crate::suspend::SuspendError;

/// `enum suspend_stat_step`, without `SUSPEND_WORKING` (0).
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SuspendStep {
    Freeze = 1,
    Prepare = 2,
    Suspend = 3,
    SuspendLate = 4,
    SuspendNoirq = 5,
    ResumeNoirq = 6,
    ResumeEarly = 7,
    Resume = 8,
}

impl SuspendStep {
    /// Every step, `SUSPEND_FREEZE..=SUSPEND_RESUME`.
    pub const ALL: [SuspendStep; 8] = [
        SuspendStep::Freeze,
        SuspendStep::Prepare,
        SuspendStep::Suspend,
        SuspendStep::SuspendLate,
        SuspendStep::SuspendNoirq,
        SuspendStep::ResumeNoirq,
        SuspendStep::ResumeEarly,
        SuspendStep::Resume,
    ];

    /// `suspend_step_names[]`.
    pub fn name(self) -> &'static str {
        match self {
            SuspendStep::Freeze => "freeze",
            SuspendStep::Prepare => "prepare",
            SuspendStep::Suspend => "suspend",
            SuspendStep::SuspendLate => "suspend_late",
            SuspendStep::SuspendNoirq => "suspend_noirq",
            SuspendStep::ResumeNoirq => "resume_noirq",
            SuspendStep::ResumeEarly => "resume_early",
            SuspendStep::Resume => "resume",
        }
    }
}

/// `REC_FAILED_NUM`: how many failed devices / errnos / steps are kept.
const REC_FAILED_NUM: usize = 2;

/// `failed_devs[][40]`: a name keeps at most 39 bytes (`strscpy`).
const FAILED_DEV_LEN: usize = 39;

/// `struct suspend_stats`.
#[derive(Clone, Debug)]
pub struct SuspendStats {
    pub step_failures: [u32; 8],
    pub success: u32,
    pub fail: u32,
    last_failed_dev: usize,
    failed_devs: [String; REC_FAILED_NUM],
    last_failed_errno: usize,
    errno: [i32; REC_FAILED_NUM],
    last_failed_step: usize,
    /// 0 is `SUSPEND_WORKING` (an empty name).
    failed_steps: [u8; REC_FAILED_NUM],
    pub last_hw_sleep: u64,
    pub total_hw_sleep: u64,
    pub max_hw_sleep: u64,
}

impl SuspendStats {
    const fn new() -> Self {
        Self {
            step_failures: [0; 8],
            success: 0,
            fail: 0,
            last_failed_dev: 0,
            failed_devs: [String::new(), String::new()],
            last_failed_errno: 0,
            errno: [0; REC_FAILED_NUM],
            last_failed_step: 0,
            failed_steps: [0; REC_FAILED_NUM],
            last_hw_sleep: 0,
            total_hw_sleep: 0,
            max_hw_sleep: 0,
        }
    }

    fn newest(ring_next: usize) -> usize {
        (ring_next + REC_FAILED_NUM - 1) % REC_FAILED_NUM
    }

    /// `last_failed_dev_show`'s name.
    pub fn last_failed_dev(&self) -> &str {
        &self.failed_devs[Self::newest(self.last_failed_dev)]
    }

    /// `last_failed_errno_show`'s value.
    pub fn last_failed_errno(&self) -> i32 {
        self.errno[Self::newest(self.last_failed_errno)]
    }

    /// `last_failed_step_show`'s name (empty for `SUSPEND_WORKING`).
    pub fn last_failed_step(&self) -> &'static str {
        let raw = self.failed_steps[Self::newest(self.last_failed_step)];
        SuspendStep::ALL
            .into_iter()
            .find(|s| *s as u8 == raw)
            .map_or("", SuspendStep::name)
    }

    /// `step_failures[step - 1]`.
    pub fn failures(&self, step: SuspendStep) -> u32 {
        self.step_failures[step as usize - 1]
    }
}

static STATS: IrqSafeSpinLock<SuspendStats> = IrqSafeSpinLock::new(SuspendStats::new());

/// A copy of the statistics.
pub fn snapshot() -> SuspendStats {
    STATS.lock().clone()
}

/// `dpm_save_failed_dev(name)`.
pub fn dpm_save_failed_dev(name: &str) {
    let mut name_end = name.len().min(FAILED_DEV_LEN);
    while !name.is_char_boundary(name_end) {
        name_end -= 1;
    }
    let mut stats = STATS.lock();
    let i = stats.last_failed_dev;
    stats.failed_devs[i] = String::from(&name[..name_end]);
    stats.last_failed_dev = (i + 1) % REC_FAILED_NUM;
}

/// `dpm_save_failed_step(step)`.
pub fn dpm_save_failed_step(step: SuspendStep) {
    let mut stats = STATS.lock();
    stats.step_failures[step as usize - 1] = stats.step_failures[step as usize - 1].wrapping_add(1);
    let i = stats.last_failed_step;
    stats.failed_steps[i] = step as u8;
    stats.last_failed_step = (i + 1) % REC_FAILED_NUM;
}

/// `dpm_save_errno(err)`: 0 counts a success, a (negative) errno a failure.
pub fn dpm_save_errno(err: i32) {
    let mut stats = STATS.lock();
    if err == 0 {
        stats.success = stats.success.wrapping_add(1);
        return;
    }
    stats.fail = stats.fail.wrapping_add(1);
    let i = stats.last_failed_errno;
    stats.errno[i] = err;
    stats.last_failed_errno = (i + 1) % REC_FAILED_NUM;
}

/// `pm_report_hw_sleep_time(t)`: the time (µs) the last suspend spent in
/// the hardware's deepest state, as the platform reported it.
pub fn pm_report_hw_sleep_time(t: u64) {
    let mut stats = STATS.lock();
    stats.last_hw_sleep = t;
    stats.total_hw_sleep = stats.total_hw_sleep.wrapping_add(t);
}

/// `pm_report_max_hw_sleep(t)`: the longest hardware sleep the platform's
/// counter can report (µs).
pub fn pm_report_max_hw_sleep(t: u64) {
    STATS.lock().max_hw_sleep = t;
}

/// Linux errno values used below.
const EPERM: i32 = 1;
const EAGAIN: i32 = 11;
const EBUSY: i32 = 16;
const EINVAL: i32 = 22;

/// The (negative) errno a suspend failure records:
/// - `AuthorityRevoked` → `-EPERM` (the caller may not suspend);
/// - `AlreadySuspending` → `-EBUSY` (`enter_state`'s
///   `system_transition_mutex` trylock);
/// - `NotImplemented` → `-EINVAL` (`enter_state`'s `!valid_state`: the state
///   cannot be entered on this machine);
/// - `UnsupportedTest` → `-EAGAIN` (`enter_state`, suspend-to-idle under
///   `pm_test` `processors` or `core`);
/// - `Aborted` → `-EBUSY` (a device or prepare hook refused, or a wakeup
///   event arrived: `dpm_suspend`'s `-EBUSY` for a pending wakeup; a
///   driver's own errno is not carried through the fan-out report).
pub fn suspend_errno(error: SuspendError) -> i32 {
    -match error {
        SuspendError::AuthorityRevoked => EPERM,
        SuspendError::AlreadySuspending => EBUSY,
        SuspendError::NotImplemented => EINVAL,
        SuspendError::UnsupportedTest => EAGAIN,
        SuspendError::Aborted => EBUSY,
    }
}

/// `pm_suspend`'s `dpm_save_errno(error)` for one suspend entry.
pub fn record_suspend(result: Result<(), SuspendError>) {
    dpm_save_errno(result.err().map_or(0, suspend_errno));
}

/// A failed asynchronous prepare bracket ([`crate::system_pm`]): the
/// failing hook is the failed device, the step `SUSPEND_PREPARE`
/// (`dpm_prepare`'s failure in `dpm_suspend_start`).
pub(crate) fn prepare_failed(transition: &crate::system_pm::AsyncSystemPmTransition) {
    if let Some(failure) = transition.failure() {
        dpm_save_failed_dev(&failure.name);
    }
    dpm_save_failed_step(SuspendStep::Prepare);
}

/// `dpm_suspend`'s `pm_wakeup_pending()` check before the devices
/// suspend: a wakeup event registered since userspace saved
/// `/sys/power/wakeup_count` aborts the transition (`-EBUSY`,
/// `SUSPEND_SUSPEND`). Without a saved count nothing is checked.
pub(crate) fn wakeup_pending_abort() -> bool {
    if !narf_bus::wakeup_count::pm_wakeup_pending() {
        return false;
    }
    dpm_save_failed_step(SuspendStep::Suspend);
    true
}

/// Zero every statistic.
#[doc(hidden)]
pub fn __reset_for_test() {
    *STATS.lock() = SuspendStats::new();
}

/// Put back statistics a fixture saved with [`snapshot`].
#[doc(hidden)]
pub fn __restore_for_test(stats: SuspendStats) {
    *STATS.lock() = stats;
}

pub(crate) mod debugfs;
