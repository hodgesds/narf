// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Panther s2idle device-PM contract + entry model (#5733).
//!
//! Evidence [image, via #5733 design]: PSCI idle-states, c2
//! per cluster — ananke (A55) suspend-param `0x10000`, entry
//! 70us / exit 160us / min-residency 2000us; hercules (A78)
//! 150/190/2500us; hera (X1) 235/220/3500us.
//! `samsung,exynos-cpupm` cpd_cl0/1/2 target-residency
//! 10000us, siblings 0-3 / 4-5 / 6-7.
//! `suspend_diag_log_reserved@fd90c000+0x1000` no-map: a
//! read-only diag surface, never a write target.
//!
//! Tree audit: `crate::s2idle`, `crate::device_pm`,
//! `crate::psci_idle`, and `crate::wakeup_count` already
//! implement the x86-laptop s2idle core (the former draft
//! #5362 is closed/merged), the synchronous device-PM
//! fan-out with parent ordering, PSCI `CPU_SUSPEND` idle
//! discovery, and wakeup-count accounting. This module does
//! not duplicate them: it is the panther contract layer the
//! design calls for first — DT admission for the GS201 idle
//! topology, the fail-closed PM-callback registry panther
//! drivers register into, wake-source accounting, and the
//! entry/abort sequence model wiring will drive through the
//! existing cores. Silicon entry (50/50 cycles) is the named
//! remainder, gated on D3 drivers being stable.
//!
//! Policy leans from the design, applied: Wi-Fi unloads
//! around sleep in the first slice (keep/wake-on-WLAN is a
//! named remainder, refused here by name); s2idle only, no
//! S3-class state invented; manual + RTC wake first, no
//! autosleep policy; a driver without a PM callback blocks
//! entry with a named refusal — never silently left powered.

use alloc::string::String;
use alloc::vec::Vec;

/// Suspend-diag reserved log base [image]; no-map, read-only.
pub const SUSPEND_DIAG_BASE: u64 = 0xfd90_c000;
/// Suspend-diag reserved log size [image].
pub const SUSPEND_DIAG_SIZE: u64 = 0x1000;
/// Exynos cpupm cluster target residency, us [image].
pub const CPUPM_TARGET_RESIDENCY_US: u32 = 10_000;

/// One cluster's c2 idle state from DT [image].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClusterIdle {
    /// Cluster name (`ananke` / `hercules` / `hera`).
    pub name: &'static str,
    /// PSCI suspend-param.
    pub suspend_param: u32,
    /// Entry latency, us.
    pub entry_us: u32,
    /// Exit latency, us.
    pub exit_us: u32,
    /// Minimum residency, us.
    pub min_residency_us: u32,
    /// CPU siblings in this cluster (cpupm cpd node).
    pub siblings: &'static [u32],
}

/// The panther c2 topology [image]. ananke's suspend-param is
/// the sourced `0x10000`; hercules/hera params are not in the
/// design evidence, so they are `0` here meaning unsourced —
/// admission requires wiring to supply them, never a guess.
pub const PANTHER_CLUSTERS: [ClusterIdle; 3] = [
    ClusterIdle {
        name: "ananke",
        suspend_param: 0x1_0000,
        entry_us: 70,
        exit_us: 160,
        min_residency_us: 2_000,
        siblings: &[0, 1, 2, 3],
    },
    ClusterIdle {
        name: "hercules",
        suspend_param: 0,
        entry_us: 150,
        exit_us: 190,
        min_residency_us: 2_500,
        siblings: &[4, 5],
    },
    ClusterIdle {
        name: "hera",
        suspend_param: 0,
        entry_us: 235,
        exit_us: 220,
        min_residency_us: 3_500,
        siblings: &[6, 7],
    },
];

/// A DT shape presented for admission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PantherPmDt<'a> {
    /// Idle enable-method; must be PSCI.
    pub enable_method: &'a str,
    /// Per-cluster c2 (entry, exit, min-residency) us, in
    /// ananke/hercules/hera order.
    pub cluster_latencies_us: [(u32, u32, u32); 3],
    /// cpupm target residency, us.
    pub cpupm_target_residency_us: u32,
    /// Suspend-diag reserved (base, size).
    pub suspend_diag: (u64, u64),
    /// Suspend-diag region carries `no-map`.
    pub suspend_diag_no_map: bool,
    /// A suspend-to-RAM (S3-class) state is advertised.
    /// Refused: no DT/PSCI evidence supports it on panther.
    pub advertises_suspend_to_ram: bool,
}

/// Why admission refused; every variant fail-closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PantherPmAdmitError {
    /// Enable-method is not PSCI.
    NotPsci,
    /// Cluster latencies differ from the panther evidence.
    ClusterMismatch,
    /// cpupm target residency differs from evidence.
    CpupmMismatch,
    /// Diag region differs, or is mappable/writable-shaped.
    DiagMismatch,
    /// S3-class state advertised without evidence.
    SuspendToRamUnsupported,
}

/// Admit the panther PM DT shape against [image] evidence.
pub fn admit(dt: &PantherPmDt<'_>) -> Result<(), PantherPmAdmitError> {
    if dt.enable_method != "psci" {
        return Err(PantherPmAdmitError::NotPsci);
    }
    for (i, cluster) in PANTHER_CLUSTERS.iter().enumerate() {
        let want = (cluster.entry_us, cluster.exit_us, cluster.min_residency_us);
        if dt.cluster_latencies_us[i] != want {
            return Err(PantherPmAdmitError::ClusterMismatch);
        }
    }
    if dt.cpupm_target_residency_us != CPUPM_TARGET_RESIDENCY_US {
        return Err(PantherPmAdmitError::CpupmMismatch);
    }
    if dt.suspend_diag != (SUSPEND_DIAG_BASE, SUSPEND_DIAG_SIZE) || !dt.suspend_diag_no_map {
        return Err(PantherPmAdmitError::DiagMismatch);
    }
    if dt.advertises_suspend_to_ram {
        return Err(PantherPmAdmitError::SuspendToRamUnsupported);
    }
    Ok(())
}

/// Wi-Fi policy around sleep. `Keep` exists only to be
/// refused by name in the first slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WifiSleepPolicy {
    /// Unload Wi-Fi before entry (community default, lean).
    Unload,
    /// Keep Wi-Fi powered for wake-on-WLAN. Named remainder.
    Keep,
}

/// Wake sources accounted by the contract. Modem wakeups are
/// counted and disclosed, never serviced (modem is out of
/// programme scope).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WakeSource {
    /// Power button (PMIC/gpio-keys).
    PowerButton,
    /// Volume-down key.
    VolumeDown,
    /// RTC alarm.
    RtcAlarm,
    /// USB plug.
    UsbPlug,
    /// Thermal trip during sleep: wake, never cook.
    ThermalTrip,
    /// Modem-originated wakeup: counted, not serviced.
    Modem,
    /// Wake with no attributable source: resume + count.
    Spurious,
}

/// One registered panther driver in the PM contract.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PmDriver {
    /// Driver/device name, used in named refusals.
    pub name: String,
    /// Parent driver name, if any: children suspend before
    /// parents, resume after them.
    pub parent: Option<String>,
    /// Suspend/resume callbacks are implemented.
    pub has_pm_callback: bool,
    /// Declared wake source, if this driver can wake.
    pub wake_source: Option<WakeSource>,
}

/// Why entry was refused or aborted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SuspendError {
    /// A driver has no PM callback; entry blocks and names
    /// it (fail-closed lean).
    MissingPmCallback(String),
    /// Parent name does not resolve, or ordering cycles.
    BadTopology(String),
    /// Wi-Fi keep policy requested in the first slice.
    WifiKeepUnsupported,
    /// Wakeup count changed since the caller read it: a
    /// wakeup event raced entry (Linux wakeup_count).
    WakeupRace,
    /// A suspend callback failed; abort unwound in reverse.
    CallbackFailed(String),
    /// Duplicate driver registration.
    DuplicateDriver(String),
}

/// Entry sequence phases, in order. Abort unwinds completed
/// phases in reverse; resume is the mirror image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SuspendPhase {
    /// Freeze userspace.
    FreezeUserspace,
    /// Device suspend, children before parents.
    DeviceSuspend,
    /// cpupm cluster power-down.
    ClusterPowerDown,
    /// PSCI CPU_SUSPEND c2 park.
    PsciPark,
}

/// The panther s2idle contract: driver registry, ordering,
/// wake accounting, and the entry model. Wiring drives the
/// real callbacks through `crate::device_pm` / `crate::s2idle`;
/// this layer decides whether entry may proceed at all, and
/// in what order.
#[derive(Debug)]
pub struct PantherS2idle {
    drivers: Vec<PmDriver>,
    wakeup_count: u64,
    wake_log: Vec<WakeSource>,
    cycles_completed: u64,
    cycles_aborted: u64,
    /// Total time asleep across completed cycles, ms, as
    /// reported by wiring after resume.
    total_sleep_ms: u64,
    /// Longest single sleep, ms.
    longest_sleep_ms: u64,
    /// A completed cycle has not yet reported its duration.
    duration_pending: bool,
}

impl PantherS2idle {
    /// Empty registry, no cycles.
    pub fn new() -> Self {
        Self {
            drivers: Vec::new(),
            wakeup_count: 0,
            wake_log: Vec::new(),
            cycles_completed: 0,
            cycles_aborted: 0,
            total_sleep_ms: 0,
            longest_sleep_ms: 0,
            duration_pending: false,
        }
    }

    /// Register a driver. Duplicates refuse; a missing PM
    /// callback is recorded, not refused here, so entry can
    /// name every offender at once.
    pub fn register(&mut self, driver: PmDriver) -> Result<(), SuspendError> {
        if self.drivers.iter().any(|d| d.name == driver.name) {
            return Err(SuspendError::DuplicateDriver(driver.name));
        }
        self.drivers.push(driver);
        Ok(())
    }

    /// Registered drivers.
    pub fn drivers(&self) -> &[PmDriver] {
        &self.drivers
    }

    /// Current wakeup count (read before deciding to sleep,
    /// pass back to [`Self::enter`]).
    pub const fn wakeup_count(&self) -> u64 {
        self.wakeup_count
    }

    /// Record a wakeup event: bumps the count every entry
    /// checks, and logs the source for accounting.
    pub fn record_wakeup(&mut self, source: WakeSource) {
        self.wakeup_count += 1;
        self.wake_log.push(source);
    }

    /// Wake-source accounting log, in arrival order.
    pub fn wake_log(&self) -> &[WakeSource] {
        &self.wake_log
    }

    /// Completed sleep/wake cycles (silicon exit is 50/50).
    pub const fn cycles_completed(&self) -> u64 {
        self.cycles_completed
    }

    /// Aborted entry attempts.
    pub const fn cycles_aborted(&self) -> u64 {
        self.cycles_aborted
    }

    /// Suspend order: children before parents (topological,
    /// registration order within a level). Resume order is
    /// the exact reverse. Missing parents and cycles refuse.
    pub fn suspend_order(&self) -> Result<Vec<String>, SuspendError> {
        for d in &self.drivers {
            if let Some(parent) = &d.parent {
                if !self.drivers.iter().any(|p| &p.name == parent) {
                    return Err(SuspendError::BadTopology(d.name.clone()));
                }
            }
        }
        let mut order: Vec<String> = Vec::new();
        let mut remaining: Vec<&PmDriver> = self.drivers.iter().collect();
        while !remaining.is_empty() {
            // A driver is ready once every child of it (a
            // driver naming it as parent) is already ordered.
            let ready: Vec<String> = remaining
                .iter()
                .filter(|d| {
                    !remaining
                        .iter()
                        .any(|c| c.parent.as_deref() == Some(d.name.as_str()))
                })
                .map(|d| d.name.clone())
                .collect();
            if ready.is_empty() {
                return Err(SuspendError::BadTopology(remaining[0].name.clone()));
            }
            for name in &ready {
                order.push(name.clone());
            }
            remaining.retain(|d| !ready.contains(&d.name));
        }
        Ok(order)
    }

    /// Pre-entry gate, checked before anything freezes:
    /// Wi-Fi policy, wakeup-count race, every driver has a
    /// PM callback, topology orders. Returns suspend order.
    pub fn check_entry(
        &self,
        wifi: WifiSleepPolicy,
        saved_wakeup_count: u64,
    ) -> Result<Vec<String>, SuspendError> {
        if wifi == WifiSleepPolicy::Keep {
            return Err(SuspendError::WifiKeepUnsupported);
        }
        if saved_wakeup_count != self.wakeup_count {
            return Err(SuspendError::WakeupRace);
        }
        if let Some(d) = self.drivers.iter().find(|d| !d.has_pm_callback) {
            return Err(SuspendError::MissingPmCallback(d.name.clone()));
        }
        self.suspend_order()
    }

    /// Model one entry attempt. `fail_at` names a driver
    /// whose suspend callback fails (fixture/wiring seam):
    /// devices already suspended unwind in reverse resume
    /// order, and the returned plan records both. On success
    /// the plan is the full phase sequence and the wake
    /// source that ended the sleep is accounted.
    pub fn enter(
        &mut self,
        wifi: WifiSleepPolicy,
        saved_wakeup_count: u64,
        fail_at: Option<&str>,
        wake: WakeSource,
    ) -> Result<SuspendPlan, SuspendError> {
        let order = match self.check_entry(wifi, saved_wakeup_count) {
            Ok(o) => o,
            Err(e) => {
                self.cycles_aborted += 1;
                return Err(e);
            }
        };
        if let Some(fail) = fail_at {
            if let Some(pos) = order.iter().position(|n| n == fail) {
                self.cycles_aborted += 1;
                let suspended = order[..pos].to_vec();
                let mut unwind = suspended.clone();
                unwind.reverse();
                return Ok(SuspendPlan {
                    phases: alloc::vec![SuspendPhase::FreezeUserspace, SuspendPhase::DeviceSuspend,],
                    suspended,
                    unwind,
                    woke_by: None,
                });
            }
        }
        self.record_wakeup(wake);
        self.cycles_completed += 1;
        self.duration_pending = true;
        let mut unwind = order.clone();
        unwind.reverse();
        Ok(SuspendPlan {
            phases: alloc::vec![
                SuspendPhase::FreezeUserspace,
                SuspendPhase::DeviceSuspend,
                SuspendPhase::ClusterPowerDown,
                SuspendPhase::PsciPark,
            ],
            suspended: order,
            unwind,
            woke_by: Some(wake),
        })
    }
}

impl Default for PantherS2idle {
    fn default() -> Self {
        Self::new()
    }
}

/// What one entry attempt did (or would do, in wiring).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuspendPlan {
    /// Phases reached, in order.
    pub phases: Vec<SuspendPhase>,
    /// Drivers suspended, in suspend order.
    pub suspended: Vec<String>,
    /// Resume/unwind order: exact reverse of `suspended`.
    pub unwind: Vec<String>,
    /// Wake source that ended the sleep; `None` on abort.
    pub woke_by: Option<WakeSource>,
}

/// Sleep accounting summary for the silicon 50/50 exit and
/// for spotting pathological wake patterns (spurious/modem
/// storms) before they are mistaken for stability.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SleepStats {
    /// Completed sleep/wake cycles.
    pub cycles_completed: u64,
    /// Aborted entry attempts.
    pub cycles_aborted: u64,
    /// Total asleep time reported by wiring, ms.
    pub total_sleep_ms: u64,
    /// Longest single sleep, ms.
    pub longest_sleep_ms: u64,
    /// Wakes attributed to the modem (counted, not serviced).
    pub modem_wakes: u64,
    /// Wakes with no attributable source.
    pub spurious_wakes: u64,
    /// Thermal-trip wakes during sleep.
    pub thermal_wakes: u64,
}

impl PantherS2idle {
    /// Report how long the last completed cycle slept.
    /// Refused when no completed cycle is awaiting a report:
    /// durations are never double-counted or invented.
    pub fn note_sleep_duration(&mut self, slept_ms: u64) -> Result<(), SuspendError> {
        if !self.duration_pending {
            return Err(SuspendError::WakeupRace);
        }
        self.duration_pending = false;
        self.total_sleep_ms = self.total_sleep_ms.saturating_add(slept_ms);
        self.longest_sleep_ms = self.longest_sleep_ms.max(slept_ms);
        Ok(())
    }

    /// Current sleep accounting.
    pub fn sleep_stats(&self) -> SleepStats {
        let count = |src: WakeSource| self.wake_log.iter().filter(|w| **w == src).count() as u64;
        SleepStats {
            cycles_completed: self.cycles_completed,
            cycles_aborted: self.cycles_aborted,
            total_sleep_ms: self.total_sleep_ms,
            longest_sleep_ms: self.longest_sleep_ms,
            modem_wakes: count(WakeSource::Modem),
            spurious_wakes: count(WakeSource::Spurious),
            thermal_wakes: count(WakeSource::ThermalTrip),
        }
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use alloc::string::ToString;

    use narf_kernel_test::{kernel_test_in, TestResult};

    use super::*;

    fn panther_dt() -> PantherPmDt<'static> {
        PantherPmDt {
            enable_method: "psci",
            cluster_latencies_us: [(70, 160, 2_000), (150, 190, 2_500), (235, 220, 3_500)],
            cpupm_target_residency_us: CPUPM_TARGET_RESIDENCY_US,
            suspend_diag: (SUSPEND_DIAG_BASE, SUSPEND_DIAG_SIZE),
            suspend_diag_no_map: true,
            advertises_suspend_to_ram: false,
        }
    }

    fn driver(name: &str, parent: Option<&str>, pm: bool) -> PmDriver {
        PmDriver {
            name: name.to_string(),
            parent: parent.map(|p| p.to_string()),
            has_pm_callback: pm,
            wake_source: None,
        }
    }

    fn registry() -> PantherS2idle {
        let mut s = PantherS2idle::new();
        let _ = s.register(driver("decon", None, true));
        let _ = s.register(driver("panel", Some("decon"), true));
        let _ = s.register(driver("ufs", None, true));
        let _ = s.register(driver("wifi", None, true));
        s
    }

    fn smoke_panther_pm_admission() -> TestResult {
        if admit(&panther_dt()).is_err() {
            return TestResult::Fail("panther DT refused");
        }
        let mut dt = panther_dt();
        dt.advertises_suspend_to_ram = true;
        if admit(&dt) != Err(PantherPmAdmitError::SuspendToRamUnsupported) {
            return TestResult::Fail("invented S3 admitted");
        }
        let mut dt = panther_dt();
        dt.suspend_diag_no_map = false;
        if admit(&dt) != Err(PantherPmAdmitError::DiagMismatch) {
            return TestResult::Fail("writable diag log admitted");
        }
        let mut dt = panther_dt();
        dt.cluster_latencies_us[2] = (235, 220, 3_000);
        if admit(&dt) != Err(PantherPmAdmitError::ClusterMismatch) {
            return TestResult::Fail("wrong hera residency admitted");
        }
        TestResult::Pass
    }
    kernel_test_in!("power/panther_s2idle", smoke_panther_pm_admission);

    fn smoke_panther_pm_missing_callback_blocks() -> TestResult {
        let mut s = registry();
        let _ = s.register(driver("aoc", None, false));
        let count = s.wakeup_count();
        match s.check_entry(WifiSleepPolicy::Unload, count) {
            Err(SuspendError::MissingPmCallback(name)) if name == "aoc" => {}
            _ => return TestResult::Fail("missing callback not named/blocking"),
        }
        if s.check_entry(WifiSleepPolicy::Keep, count) != Err(SuspendError::WifiKeepUnsupported) {
            return TestResult::Fail("wifi keep admitted in first slice");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "power/panther_s2idle",
        smoke_panther_pm_missing_callback_blocks
    );

    fn smoke_panther_pm_order_and_cycle() -> TestResult {
        let mut s = registry();
        let order = match s.suspend_order() {
            Ok(o) => o,
            Err(_) => return TestResult::Fail("order refused"),
        };
        let panel = order.iter().position(|n| n == "panel");
        let decon = order.iter().position(|n| n == "decon");
        if panel.is_none() || decon.is_none() || panel > decon {
            return TestResult::Fail("child not suspended before parent");
        }
        let count = s.wakeup_count();
        let plan = match s.enter(WifiSleepPolicy::Unload, count, None, WakeSource::RtcAlarm) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("entry refused"),
        };
        let mut reversed = plan.suspended.clone();
        reversed.reverse();
        if plan.unwind != reversed
            || plan.woke_by != Some(WakeSource::RtcAlarm)
            || plan.phases.len() != 4
            || s.cycles_completed() != 1
            || s.wake_log() != [WakeSource::RtcAlarm]
        {
            return TestResult::Fail("cycle plan/accounting wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("power/panther_s2idle", smoke_panther_pm_order_and_cycle);

    fn smoke_panther_pm_abort_and_race() -> TestResult {
        let mut s = registry();
        // Wakeup race: count moved since the caller read it.
        let saved = s.wakeup_count();
        s.record_wakeup(WakeSource::PowerButton);
        if s.enter(WifiSleepPolicy::Unload, saved, None, WakeSource::RtcAlarm)
            != Err(SuspendError::WakeupRace)
        {
            return TestResult::Fail("wakeup race slept through");
        }
        // Callback failure unwinds already-suspended drivers
        // in reverse, and never reaches cluster power-down.
        let count = s.wakeup_count();
        let order = match s.suspend_order() {
            Ok(o) => o,
            Err(_) => return TestResult::Fail("order"),
        };
        let fail = order[order.len() - 1].clone();
        let plan = match s.enter(
            WifiSleepPolicy::Unload,
            count,
            Some(&fail),
            WakeSource::RtcAlarm,
        ) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("abort plan refused"),
        };
        let mut reversed = plan.suspended.clone();
        reversed.reverse();
        if plan.unwind != reversed
            || plan.woke_by.is_some()
            || plan.phases.contains(&SuspendPhase::ClusterPowerDown)
            || s.cycles_completed() != 0
            || s.cycles_aborted() != 2
        {
            return TestResult::Fail("abort unwind wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("power/panther_s2idle", smoke_panther_pm_abort_and_race);

    fn smoke_panther_pm_sleep_stats() -> TestResult {
        let mut s = registry();
        // No completed cycle: duration report refuses.
        if s.note_sleep_duration(1000).is_ok() {
            return TestResult::Fail("duration without cycle");
        }
        let count = s.wakeup_count();
        if s.enter(WifiSleepPolicy::Unload, count, None, WakeSource::Modem)
            .is_err()
        {
            return TestResult::Fail("enter modem wake");
        }
        if s.note_sleep_duration(60_000).is_err() || s.note_sleep_duration(1).is_ok() {
            return TestResult::Fail("duration accounting");
        }
        let count = s.wakeup_count();
        if s.enter(WifiSleepPolicy::Unload, count, None, WakeSource::Spurious)
            .is_err()
            || s.note_sleep_duration(5_000).is_err()
        {
            return TestResult::Fail("second cycle");
        }
        let stats = s.sleep_stats();
        if stats.cycles_completed != 2
            || stats.total_sleep_ms != 65_000
            || stats.longest_sleep_ms != 60_000
            || stats.modem_wakes != 1
            || stats.spurious_wakes != 1
            || stats.thermal_wakes != 0
        {
            return TestResult::Fail("stats wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("power/panther_s2idle", smoke_panther_pm_sleep_stats);
}
