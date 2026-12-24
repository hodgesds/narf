// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! PM debug knobs: Linux `kernel/power/main.c` under `CONFIG_PM_DEBUG`
//! (`pm_test`, `pm_print_times`, `pm_debug_messages`, `pm_trace`,
//! `pm_trace_dev_match`), exposed by
//! [`crate::sysfs_power`].
//!
//! `pm_test` makes the suspend core run up to a named point, wait
//! `pm_test_delay` (5 s, Linux's `suspend.pm_test_delay` default),
//! then unwind through the resume path and report success — the
//! bring-up bisect for "which phase hangs" without entering S3.
//! Offered levels are the ones NARF's suspend core actually has
//! abort points for: `freezer` (after processes freeze, in
//! [`crate::suspend::suspend_frozen`]), `devices` (after the device
//! fan-out suspends) and `platform` (after the platform prepare —
//! ACPI transition begun, framebuffer blanked — before the
//! platform-off step), in both the S3 and s2idle cores.
//!
//! A machine whose sleep states are not armed offers neither `freeze` nor
//! `mem`. While a level is set it offers those it supports, so the test runs
//! can be made there on purpose ([`testing`]); `none` withdraws them again.
//!
//! `core` is offered: the S3 core runs the syscore phase
//! ([`crate::syscore`]) and tests after it, as Linux does.
//! `processors` is offered whenever the nonboot-CPU disable
//! phase can run ([`crate::nonboot_cpu::phase_available`]):
//! the S3 core disables nonboot CPUs before syscore and tests
//! after it (#4086). Suspend-to-idle has neither test point: with one
//! of these two levels it is refused with `-EAGAIN`, as in Linux
//! ([`crate::s2idle`]). The synchronous `suspend()` / `suspend_to_idle()`
//! entries do not freeze, so `freezer` fires only on the async
//! entries, as in Linux where the freeze is `enter_state`'s.
//!
//! `pm_print_times` prints each device-PM callback's duration
//! (Linux `dpm_show_time`); `pm_debug_messages` enables the PM
//! core's extra console lines at the test points and device
//! callbacks (Linux `pm_debug_messages_on` gating `dev_dbg`).

use core::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};

/// A `pm_test` level (`suspend_test_level_t`, offered subset).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum PmTestLevel {
    None = 0,
    Freezer = 1,
    Devices = 2,
    Platform = 3,
    // Linux `TEST_PROCESSORS` = 4: named in the phase plan but
    // not offered (no nonboot-CPU disable phase yet, #4086).
    Processors = 4,
    Core = 5,
}

impl PmTestLevel {
    /// Offered levels in `pm_test_show` order.
    pub const ALL: [PmTestLevel; 5] = [
        PmTestLevel::None,
        PmTestLevel::Freezer,
        PmTestLevel::Devices,
        PmTestLevel::Platform,
        PmTestLevel::Core,
    ];

    pub fn label(self) -> &'static str {
        match self {
            PmTestLevel::None => "none",
            PmTestLevel::Freezer => "freezer",
            PmTestLevel::Devices => "devices",
            PmTestLevel::Platform => "platform",
            PmTestLevel::Processors => "processors",
            PmTestLevel::Core => "core",
        }
    }

    pub fn parse(label: &[u8]) -> Option<PmTestLevel> {
        if label == b"processors" && PmTestLevel::Processors.offered() {
            return Some(PmTestLevel::Processors);
        }
        PmTestLevel::ALL
            .into_iter()
            .find(|level| level.label().as_bytes() == label)
    }

    /// Whether sysfs offers this level: every level whose abort
    /// point a suspend core actually reaches. `processors` joins
    /// [`Self::ALL`] when the nonboot-CPU disable phase exists
    /// (#4086); until then selecting it would promise a test
    /// point that never fires.
    pub fn offered(self) -> bool {
        Self::ALL.contains(&self)
            || (self == PmTestLevel::Processors && crate::nonboot_cpu::phase_available())
    }

    /// The suspend phases that have run when this level's test
    /// point aborts the transition, in Linux
    /// `suspend_devices_and_enter` order: freezer, devices,
    /// platform prepare, `disable_nonboot_cpus`, syscore. The
    /// plan is the contract the two suspend cores sequence
    /// against — `core` includes the processors phase even
    /// though that level is not yet offered, so adding the
    /// CPU-disable phase is inserting one step (and its test
    /// point) between platform and syscore, not reordering.
    pub fn phases_before_abort(self) -> PmPhases {
        match self {
            PmTestLevel::None => PmPhases::NONE,
            PmTestLevel::Freezer => PmPhases::FREEZER,
            PmTestLevel::Devices => PmPhases::FREEZER.union(PmPhases::DEVICES),
            PmTestLevel::Platform => PmTestLevel::Devices
                .phases_before_abort()
                .union(PmPhases::PLATFORM),
            PmTestLevel::Processors => PmTestLevel::Platform
                .phases_before_abort()
                .union(PmPhases::PROCESSORS),
            PmTestLevel::Core => PmTestLevel::Processors
                .phases_before_abort()
                .union(PmPhases::SYSCORE),
        }
    }
}

/// One suspend phase in the `pm_test` plan (see
/// [`PmTestLevel::phases_before_abort`]).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PmPhases(u8);

impl PmPhases {
    pub const NONE: PmPhases = PmPhases(0);
    pub const FREEZER: PmPhases = PmPhases(1 << 0);
    pub const DEVICES: PmPhases = PmPhases(1 << 1);
    pub const PLATFORM: PmPhases = PmPhases(1 << 2);
    pub const PROCESSORS: PmPhases = PmPhases(1 << 3);
    pub const SYSCORE: PmPhases = PmPhases(1 << 4);

    pub const fn union(self, other: PmPhases) -> PmPhases {
        PmPhases(self.0 | other.0)
    }

    pub const fn contains(self, phase: PmPhases) -> bool {
        self.0 & phase.0 == phase.0
    }
}

static TEST_LEVEL: AtomicU8 = AtomicU8::new(PmTestLevel::None as u8);
static PRINT_TIMES: AtomicBool = AtomicBool::new(false);
static DEBUG_MESSAGES: AtomicBool = AtomicBool::new(false);
static TRACE: AtomicBool = AtomicBool::new(false);
static TRACE_DEV_MATCH: AtomicBool = AtomicBool::new(false);
/// Device callbacks traced while `pm_trace` was on.
static TRACED: AtomicU64 = AtomicU64::new(0);
/// `suspend.pm_test_delay` in milliseconds (Linux default 5000).
static TEST_DELAY_MS: AtomicU64 = AtomicU64::new(5000);
/// Device callbacks timed while `pm_print_times` was on.
static TIMES_PRINTED: AtomicU64 = AtomicU64::new(0);

pub fn test_level() -> PmTestLevel {
    match TEST_LEVEL.load(Ordering::Acquire) {
        1 => PmTestLevel::Freezer,
        2 => PmTestLevel::Devices,
        3 => PmTestLevel::Platform,
        4 => PmTestLevel::Processors,
        5 => PmTestLevel::Core,
        _ => PmTestLevel::None,
    }
}

/// Whether a test level is set: a suspend then ends at its test point, or is
/// refused, and never sleeps, so `freeze` and `mem` are offered for it even
/// where the real state cannot be entered.
pub fn testing() -> bool {
    test_level() != PmTestLevel::None
}

pub fn set_test_level(level: PmTestLevel) {
    TEST_LEVEL.store(level as u8, Ordering::Release);
}

pub fn print_times() -> bool {
    PRINT_TIMES.load(Ordering::Acquire)
}

pub fn set_print_times(on: bool) {
    PRINT_TIMES.store(on, Ordering::Release);
}

pub fn debug_messages() -> bool {
    DEBUG_MESSAGES.load(Ordering::Acquire)
}

pub fn set_debug_messages(on: bool) {
    DEBUG_MESSAGES.store(on, Ordering::Release);
}

pub fn trace() -> bool {
    TRACE.load(Ordering::Acquire)
}

pub fn set_trace(on: bool) {
    TRACE.store(on, Ordering::Release);
}

pub fn trace_dev_match() -> bool {
    TRACE_DEV_MATCH.load(Ordering::Acquire)
}

pub fn set_trace_dev_match(on: bool) {
    TRACE_DEV_MATCH.store(on, Ordering::Release);
}

/// Linux `pm_trace` (`kernel/power/main.c::pm_trace_store`,
/// `drivers/base/power/trace.c`): mark each device-PM callback so
/// a hang during suspend/resume names the last device touched.
/// Linux hashes the device name into RTC CMOS bytes that survive
/// the reset (`drivers/base/power/trace.c::set_trace_device`):
/// the same FNV-style hash is kept here in a retained slot, and
/// with `pm_trace_dev_match` on, a callback whose hash matches
/// the retained one is announced as the device that hung the
/// previous transition.
static TRACE_HASH: AtomicU64 = AtomicU64::new(0);

/// The `pm_trace` device-name hash (Linux `hash_string` shape:
/// polynomial rolling hash over the name bytes).
pub fn trace_hash(name: &str) -> u64 {
    let mut hash: u64 = 0x811c_9dc5;
    for byte in name.bytes() {
        hash = hash.wrapping_mul(0x0100_0193) ^ u64::from(byte);
    }
    hash
}

/// The retained hash from the last traced callback (0 = none).
pub fn retained_trace_hash() -> u64 {
    TRACE_HASH.load(Ordering::Acquire)
}

pub fn trace_device(name: &str, phase: &str) {
    if !trace() {
        return;
    }
    TRACED.fetch_add(1, Ordering::Relaxed);
    let hash = trace_hash(name);
    if trace_dev_match() && retained_trace_hash() == hash {
        narf_console::write_str(&alloc::format!(
            "PM: trace: {phase} {name} matches the retained pm_trace hash\n"
        ));
    }
    TRACE_HASH.store(hash, Ordering::Release);
    narf_console::write_str(&alloc::format!("PM: trace: {phase} {name}\n"));
}

#[cfg(test)]
mod pm_trace_hash_tests {
    use super::trace_hash;

    #[test]
    fn hash_is_stable_and_name_sensitive() {
        assert_eq!(trace_hash("rtc0"), trace_hash("rtc0"));
        assert_ne!(trace_hash("rtc0"), trace_hash("rtc1"));
        assert_ne!(trace_hash(""), 0);
    }
}

/// A `pm_debug_messages`-gated console line.
pub fn debug_log(message: &str) {
    if debug_messages() {
        narf_console::write_str(message);
    }
}

/// Linux `suspend_test(level)`: at the selected level, announce,
/// wait `pm_test_delay`, and tell the caller to unwind as a
/// successful suspend. Every other level is a no-op.
pub fn suspend_test(level: PmTestLevel) -> bool {
    if level == PmTestLevel::None || test_level() != level {
        return false;
    }
    narf_console::write_str(&alloc::format!(
        "PM: suspend_test: {} level reached, waiting {} ms\n",
        level.label(),
        TEST_DELAY_MS.load(Ordering::Acquire)
    ));
    let delay_ms = TEST_DELAY_MS.load(Ordering::Acquire);
    if delay_ms > 0 {
        // The caller holds the suspend transition with devices
        // quiesced; a plain wait, pumps running, as Linux's msleep
        // in this spot also just waits out the observation window.
        let deadline =
            narf_time::wall::monotonic_ns().saturating_add(delay_ms.saturating_mul(1_000_000));
        // A wakeup ends the wait early.
        while narf_time::wall::monotonic_ns() < deadline
            && !narf_bus::wakeup_count::pm_wakeup_pending()
        {
            narf_scheduler::sleep_pumps::run();
            core::hint::spin_loop();
        }
    }
    true
}

/// `dpm_show_time`: one device callback's duration, when
/// `pm_print_times` is on.
pub fn show_device_time(name: &str, phase: &str, elapsed_ns: u64) {
    if !print_times() {
        return;
    }
    TIMES_PRINTED.fetch_add(1, Ordering::Relaxed);
    narf_console::write_str(&alloc::format!(
        "PM: {phase} of {name} complete after {}.{:03} msecs\n",
        elapsed_ns / 1_000_000,
        (elapsed_ns % 1_000_000) / 1_000
    ));
}

/// Restore defaults (`none`, both switches off, 5 s delay).
#[doc(hidden)]
pub fn __reset_for_test() {
    set_test_level(PmTestLevel::None);
    set_print_times(false);
    set_debug_messages(false);
    set_trace(false);
    set_trace_dev_match(false);
    TRACED.store(0, Ordering::Release);
    TEST_DELAY_MS.store(5000, Ordering::Release);
    TIMES_PRINTED.store(0, Ordering::Release);
}

/// Shorten the observation wait so a kernel test does not sit out
/// Linux's 5 s.
#[doc(hidden)]
pub fn __test_set_delay_ms(ms: u64) {
    TEST_DELAY_MS.store(ms, Ordering::Release);
}

/// Device callbacks traced under `pm_trace` since the reset.
#[doc(hidden)]
pub fn __test_traced() -> u64 {
    TRACED.load(Ordering::Acquire)
}

/// Device callbacks timed under `pm_print_times` since the reset.
#[doc(hidden)]
pub fn __test_times_printed() -> u64 {
    TIMES_PRINTED.load(Ordering::Acquire)
}

/// Whether the `processors` pm_test level may be offered
/// (#4086), pure for the sysfs projection: Linux tests it
/// after `disable_nonboot_cpus()`, so offering it before
/// NARF's suspend core has that phase would promise a test
/// point that never fires. Admission needs the phase *and*
/// more than one online CPU (on a uniprocessor the phase is
/// a no-op and the level would silently equal `platform`).
/// Until this returns true, `processors` stays unoffered.
pub fn processors_level_admitted(nonboot_disable_phase: bool, online_cpus: usize) -> bool {
    nonboot_disable_phase && online_cpus > 1
}

#[cfg(test)]
mod w2l5_pm_test_processors_tests {
    use super::{processors_level_admitted, PmTestLevel};

    #[test]
    fn processors_admission() {
        assert!(!processors_level_admitted(false, 8));
        assert!(!processors_level_admitted(true, 1));
        assert!(!processors_level_admitted(true, 0));
        assert!(processors_level_admitted(true, 2));
        // Still unoffered today: the phase does not exist yet.
        assert!(!PmTestLevel::Processors.offered());
    }
}
