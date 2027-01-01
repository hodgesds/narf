// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Panther s2idle wiring contract (#5733 follow-up slice;
//! the contract layer is [`crate::panther_s2idle`]).
//!
//! The first slice decided whether entry may proceed and in
//! what order. This slice is the wiring-facing remainder
//! that is host-modelable today:
//! - the D0-D3 driver PM manifest, cross-checked against
//!   both the panther registry and the live
//!   [`crate::device_pm`] registry: a manifest driver with
//!   no registered PM callback blocks entry and is named
//!   (fail-closed lean, never silently left powered);
//! - Wi-Fi unload-first as an explicit ordered plan
//!   (unload before freeze, reload after resume); keep /
//!   wake-on-WLAN stays refused by name;
//! - the [`crate::wakeup_count`] save/check handshake, so
//!   a wakeup racing entry aborts before anything freezes;
//! - the PSCI c2 park plan per cluster, gated on sourced
//!   suspend-params (hercules/hera are unsourced in the
//!   design evidence and block by name, never guessed) and
//!   on retention: `psci_idle` enters retention states
//!   only, so a context-losing c2 refuses until
//!   cpu_suspend context save/restore exists;
//! - watchdog petting suspended only on sourced semantics
//!   (#5681), suspend-diag as a read-only post-resume
//!   classification surface, autosleep refused (manual +
//!   RTC lean), and the 50/50 silicon cycle tracker.
//!
//! Honest boundary: `s2idle_supported()` is x86_64-only
//! today — aarch64 has no armed wake line reaching the
//! park yet (#868), so an unbounded park there would be a
//! one-way door. This module does not flip that. It
//! validates the whole contract and then refuses the park
//! itself by name until the wake route is sourced and
//! silicon-validated; the 50/50 exit stays a silicon
//! remainder (no device interaction in this lane).

use alloc::string::String;
use alloc::vec::Vec;

use crate::panther_s2idle::{
    PantherS2idle, SuspendError, WakeSource, WifiSleepPolicy, PANTHER_CLUSTERS,
};
#[cfg(target_arch = "aarch64")]
pub use crate::psci_idle::DtIdleState;
use crate::wakeup_count::WakeupAccounting;

/// Field-identical mirror of `psci_idle::DtIdleState` for
/// non-aarch64 builds: `psci_idle` itself is aarch64-only
/// (it drives PSCI `CPU_SUSPEND`), but this wiring
/// contract is host-modelable and its fixtures run on
/// every arch, so the park gates need the state shape
/// without the driver. On aarch64 the real type is
/// re-exported above; keep the fields in sync with it.
#[cfg(not(target_arch = "aarch64"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DtIdleState {
    /// The node name without its unit address.
    pub name: String,
    /// `idle-state-name`, else the node name.
    pub desc: String,
    /// Exit latency in microseconds.
    pub exit_latency_us: u32,
    /// Target residency in microseconds.
    pub target_residency_us: u32,
    /// `arm,psci-suspend-param`.
    pub power_state: u32,
    /// `local-timer-stop` (`CPUIDLE_FLAG_TIMER_STOP`).
    pub timer_stop: bool,
}

#[cfg(not(target_arch = "aarch64"))]
impl DtIdleState {
    /// Whether NARF can enter it: a retention state that
    /// keeps the local timer running (mirrors
    /// `psci_idle::DtIdleState::enterable`).
    pub fn enterable(&self, loses_context: &dyn Fn(u32) -> bool) -> bool {
        !self.timer_stop && !loses_context(self.power_state)
    }
}

/// One D0-D3 driver the desktop programme expects to have
/// a PM callback before panther s2idle may enter. Names
/// are the registry names wiring registers under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ManifestDriver {
    /// Registry name.
    pub name: &'static str,
    /// Parent registry name, if any (children suspend
    /// before parents).
    pub parent: Option<&'static str>,
    /// Declared wake source, if this driver can wake.
    pub wake_source: Option<WakeSource>,
}

/// The panther D0-D3 PM manifest. Every entry must have a
/// registered PM callback or entry blocks naming it.
/// Wi-Fi is present as a driver but unloads around sleep
/// (see [`EntryPlan`]); it never declares a wake source in
/// this slice.
pub const PANTHER_PM_MANIFEST: &[ManifestDriver] = &[
    ManifestDriver {
        name: "gs201-clocks",
        parent: None,
        wake_source: None,
    },
    ManifestDriver {
        name: "gs201-pinctrl",
        parent: None,
        wake_source: None,
    },
    ManifestDriver {
        name: "decon",
        parent: None,
        wake_source: None,
    },
    ManifestDriver {
        name: "panel-s6e3fc3",
        parent: Some("decon"),
        wake_source: None,
    },
    ManifestDriver {
        name: "ft3658-touch",
        parent: None,
        wake_source: None,
    },
    ManifestDriver {
        name: "gpio-keys",
        parent: None,
        wake_source: Some(WakeSource::PowerButton),
    },
    ManifestDriver {
        name: "max77759",
        parent: None,
        wake_source: Some(WakeSource::PowerButton),
    },
    ManifestDriver {
        name: "exynos-ufs",
        parent: None,
        wake_source: None,
    },
    ManifestDriver {
        name: "dwc3-gs201",
        parent: None,
        wake_source: Some(WakeSource::UsbPlug),
    },
    ManifestDriver {
        name: "gs201-pcie",
        parent: None,
        wake_source: None,
    },
    ManifestDriver {
        name: "bcm4389-wifi",
        parent: Some("gs201-pcie"),
        wake_source: None,
    },
    ManifestDriver {
        name: "bcm4389-bt",
        parent: None,
        wake_source: None,
    },
    ManifestDriver {
        name: "aoc",
        parent: None,
        wake_source: None,
    },
    ManifestDriver {
        name: "aoc-sensors",
        parent: Some("aoc"),
        wake_source: None,
    },
    ManifestDriver {
        name: "gs201-thermal",
        parent: None,
        wake_source: Some(WakeSource::ThermalTrip),
    },
    ManifestDriver {
        name: "gs201-watchdog",
        parent: None,
        wake_source: None,
    },
];

/// How sleep is initiated. Autosleep exists only to be
/// refused by name (manual + RTC lean, #5733).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SleepTrigger {
    /// Explicit user/system request.
    Manual,
    /// RTC alarm wake programmed, manual entry.
    ManualWithRtcWake,
    /// Screen-off timeout auto-suspend. Named remainder,
    /// gated on battery data (#5686).
    Autosleep,
}

/// One ordered step of a validated entry/resume plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanStep {
    /// Unload Wi-Fi (unload-first lean) before freeze.
    WifiUnload,
    /// Freeze userspace.
    FreezeUserspace,
    /// Suspend one driver (children before parents).
    SuspendDriver(String),
    /// cpupm cluster power-down.
    ClusterPowerDown,
    /// PSCI CPU_SUSPEND c2 park. Only ever the last entry
    /// step, and only once every park gate passes.
    PsciPark,
    /// Resume one driver (exact reverse of suspend).
    ResumeDriver(String),
    /// Reload Wi-Fi after resume completes.
    WifiReload,
    /// Read the suspend-diag log (read-only) and classify.
    ReadSuspendDiag,
}

/// Why wiring refused to build or execute a plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WiringError {
    /// Contract-layer refusal (missing callback, topology,
    /// Wi-Fi keep, wakeup race).
    Contract(SuspendError),
    /// A manifest driver has no callback in the live
    /// device_pm registry; entry blocks and names it.
    MissingDevicePm(String),
    /// Autosleep requested; manual + RTC only in this slice.
    AutosleepUnsupported,
    /// A wakeup source is active or raced the save/check
    /// handshake (`pm_wakeup_pending`).
    WakeupPending,
    /// A cluster's PSCI suspend-param is unsourced in the
    /// design evidence; named, never guessed.
    UnsourcedSuspendParam(&'static str),
    /// c2 loses CPU context and cpu_suspend save/restore
    /// does not exist yet; retention-only park refuses.
    ContextLosingState(&'static str),
    /// Watchdog petting would stop without sourced
    /// semantics (#5681) or disarm evidence.
    WatchdogSemanticsUnsourced,
    /// The aarch64 park itself: no armed wake line reaches
    /// it yet (#868), `s2idle_supported()` stays false.
    /// The contract validated; silicon entry is the
    /// remainder.
    ParkUnsupported,
}

/// Watchdog evidence wiring presents at entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchdogEvidence {
    /// Petting semantics sourced (#5681): how petting is
    /// suspended/resumed around sleep is known.
    SemanticsSourced,
    /// Watchdog proven disarmed for the sleep window.
    Disarmed,
    /// Neither: entry blocks rather than risk a reset
    /// mid-sleep or silently disable the watchdog.
    Unknown,
}

/// A validated entry plan plus its resume mirror.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryPlan {
    /// Ordered entry steps, ending in the park.
    pub entry: Vec<PlanStep>,
    /// Ordered resume steps (reverse suspend, Wi-Fi
    /// reload, diag read last).
    pub resume: Vec<PlanStep>,
}

/// Inputs wiring supplies to validate one entry attempt.
#[derive(Debug, Clone, Copy)]
pub struct EntryRequest {
    /// Wi-Fi policy (unload only; keep refuses).
    pub wifi: WifiSleepPolicy,
    /// How sleep was triggered.
    pub trigger: SleepTrigger,
    /// Watchdog evidence.
    pub watchdog: WatchdogEvidence,
    /// Whether c2 loses context on this SoC, per sourced
    /// PSCI evidence (`psci_power_state_loses_context`).
    /// `None` = unsourced, which also blocks the park.
    pub c2_loses_context: Option<bool>,
}

/// Cross-check the manifest against a set of registered
/// PM names (the live `device_pm` registry in wiring, a
/// fixture list in tests). Returns the first manifest
/// driver with no registered callback, named.
pub fn manifest_gap(registered: &[String]) -> Option<&'static str> {
    PANTHER_PM_MANIFEST
        .iter()
        .find(|m| !registered.iter().any(|r| r == m.name))
        .map(|m| m.name)
}

/// The live-registry cross-check: manifest drivers missing
/// from [`crate::device_pm::registered_devices`].
pub fn live_manifest_gap() -> Option<&'static str> {
    let names: Vec<String> = crate::device_pm::registered_devices()
        .into_iter()
        .map(|e| e.name)
        .collect();
    manifest_gap(&names)
}

/// Build the per-cluster PSCI idle states from the
/// contract topology. A cluster whose suspend-param is
/// unsourced (0 in the evidence table) blocks by name.
pub fn cluster_idle_states() -> Result<Vec<DtIdleState>, WiringError> {
    let mut out = Vec::new();
    for cluster in PANTHER_CLUSTERS.iter() {
        if cluster.suspend_param == 0 {
            return Err(WiringError::UnsourcedSuspendParam(cluster.name));
        }
        out.push(DtIdleState {
            name: String::from(cluster.name),
            desc: String::from(cluster.name),
            exit_latency_us: cluster.entry_us + cluster.exit_us,
            target_residency_us: cluster.min_residency_us,
            power_state: cluster.suspend_param,
            timer_stop: false,
        });
    }
    Ok(out)
}

/// Validate one entry attempt end to end and return the
/// ordered plan. Gates, in order: trigger policy, Wi-Fi
/// policy + contract registry (missing callback named,
/// topology), manifest vs live-registry names supplied by
/// wiring, wakeup save/check handshake, watchdog
/// evidence, PSCI park gates (sourced params, retention),
/// and finally the aarch64 park boundary itself — which
/// refuses [`WiringError::ParkUnsupported`] until the wake
/// route exists, however clean the contract is. Callers
/// that only need contract validation use
/// [`validate_contract`].
pub fn build_entry_plan(
    contract: &PantherS2idle,
    registered_pm: &[String],
    wakeups: &mut WakeupAccounting,
    saved_wakeup_count: u64,
    request: &EntryRequest,
) -> Result<EntryPlan, WiringError> {
    let plan = validate_contract(
        contract,
        registered_pm,
        wakeups,
        saved_wakeup_count,
        request,
    )?;
    // The park itself: aarch64 s2idle is not supported
    // until an armed wake line reaches it (#868). Never
    // flip s2idle_supported() from this layer.
    if !crate::s2idle::s2idle_supported() {
        return Err(WiringError::ParkUnsupported);
    }
    Ok(plan)
}

/// Contract validation without the park boundary: every
/// gate except `s2idle_supported()`. This is what host
/// fixtures exercise today; silicon entry additionally
/// needs the wake route and the 50/50 exit.
pub fn validate_contract(
    contract: &PantherS2idle,
    registered_pm: &[String],
    wakeups: &mut WakeupAccounting,
    saved_wakeup_count: u64,
    request: &EntryRequest,
) -> Result<EntryPlan, WiringError> {
    if request.trigger == SleepTrigger::Autosleep {
        return Err(WiringError::AutosleepUnsupported);
    }
    // Contract layer: Wi-Fi keep refused, wakeup-count race,
    // missing PM callback named, topology ordered.
    let order = contract
        .check_entry(request.wifi, contract.wakeup_count())
        .map_err(WiringError::Contract)?;
    // Manifest vs live device_pm registry names.
    if let Some(gap) = manifest_gap(registered_pm) {
        return Err(WiringError::MissingDevicePm(String::from(gap)));
    }
    // Wakeup save/check handshake (pm_save_wakeup_count /
    // pm_wakeup_pending): an active source or a count that
    // moved since userspace read it aborts before freeze.
    if !wakeups.save_count(saved_wakeup_count) || wakeups.wakeup_pending() {
        return Err(WiringError::WakeupPending);
    }
    if request.watchdog == WatchdogEvidence::Unknown {
        return Err(WiringError::WatchdogSemanticsUnsourced);
    }
    // PSCI park gates: sourced params, then retention.
    let _states = cluster_idle_states()?;
    match request.c2_loses_context {
        Some(false) => {}
        _ => return Err(WiringError::ContextLosingState("c2")),
    }

    let mut entry = Vec::new();
    entry.push(PlanStep::WifiUnload);
    entry.push(PlanStep::FreezeUserspace);
    for name in &order {
        entry.push(PlanStep::SuspendDriver(name.clone()));
    }
    entry.push(PlanStep::ClusterPowerDown);
    entry.push(PlanStep::PsciPark);

    let mut resume: Vec<PlanStep> = order
        .iter()
        .rev()
        .map(|name| PlanStep::ResumeDriver(name.clone()))
        .collect();
    resume.push(PlanStep::WifiReload);
    resume.push(PlanStep::ReadSuspendDiag);

    Ok(EntryPlan { entry, resume })
}

/// Post-resume classification from the wake source and
/// whether the suspend-diag log held a record. The diag
/// region is read-only evidence; its format is [unknown],
/// so classification uses presence only, never invented
/// fields, and nothing here writes the region.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WakeClassification {
    /// Expected wake (power/RTC/USB/volume): clean cycle.
    Clean(WakeSource),
    /// Thermal trip woke the system: counted, investigated,
    /// never a clean cycle.
    ThermalTrip,
    /// Modem wakeup: counted and disclosed, never serviced.
    ModemCounted,
    /// Spurious wake with a diag record to inspect.
    SpuriousWithDiag,
    /// Spurious wake, diag empty: resume + count, not hang.
    SpuriousNoDiag,
}

/// Classify one wake. `diag_present` is wiring's read-only
/// observation of the suspend-diag reserved log.
pub fn classify_wake(source: WakeSource, diag_present: bool) -> WakeClassification {
    match source {
        WakeSource::ThermalTrip => WakeClassification::ThermalTrip,
        WakeSource::Modem => WakeClassification::ModemCounted,
        WakeSource::Spurious if diag_present => WakeClassification::SpuriousWithDiag,
        WakeSource::Spurious => WakeClassification::SpuriousNoDiag,
        clean => WakeClassification::Clean(clean),
    }
}

/// The 50/50 silicon exit tracker: fifty consecutive clean
/// sleep/wake cycles (power/RTC class), no watchdog or
/// thermal reset. Any failure, thermal trip, or watchdog
/// reset breaks the streak; resume latency is recorded
/// for the exit report.
#[derive(Debug, Clone, Default)]
pub struct CycleTracker {
    streak: u32,
    total_clean: u64,
    total_failed: u64,
    last_resume_latency_us: Option<u64>,
    max_resume_latency_us: u64,
}

/// Cycles required for the #5733 silicon exit.
pub const SILICON_EXIT_CYCLES: u32 = 50;

impl CycleTracker {
    /// A fresh tracker, no cycles recorded.
    pub fn new() -> Self {
        Self::default()
    }

    /// Record one silicon cycle. Clean wakes extend the
    /// streak; everything else breaks it.
    pub fn record(&mut self, class: WakeClassification, resume_latency_us: u64) {
        self.last_resume_latency_us = Some(resume_latency_us);
        self.max_resume_latency_us = self.max_resume_latency_us.max(resume_latency_us);
        match class {
            WakeClassification::Clean(_) => {
                self.streak += 1;
                self.total_clean += 1;
            }
            _ => {
                self.streak = 0;
                self.total_failed += 1;
            }
        }
    }

    /// Record a watchdog/thermal reset during sleep: the
    /// streak breaks and the cycle counts failed.
    pub fn record_reset(&mut self) {
        self.streak = 0;
        self.total_failed += 1;
    }

    /// Consecutive clean cycles.
    pub const fn streak(&self) -> u32 {
        self.streak
    }

    /// Total clean cycles recorded.
    pub const fn total_clean(&self) -> u64 {
        self.total_clean
    }

    /// Total failed cycles recorded.
    pub const fn total_failed(&self) -> u64 {
        self.total_failed
    }

    /// Worst resume latency observed, us.
    pub const fn max_resume_latency_us(&self) -> u64 {
        self.max_resume_latency_us
    }

    /// Whether the 50/50 silicon exit is met.
    pub const fn exit_met(&self) -> bool {
        self.streak >= SILICON_EXIT_CYCLES
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use alloc::string::ToString;

    use narf_kernel_test::{kernel_test_in, TestResult};

    use super::*;
    use crate::panther_s2idle::PmDriver;

    fn contract() -> PantherS2idle {
        let mut s = PantherS2idle::new();
        for m in PANTHER_PM_MANIFEST {
            let _ = s.register(PmDriver {
                name: m.name.to_string(),
                parent: m.parent.map(|p| p.to_string()),
                has_pm_callback: true,
                wake_source: m.wake_source,
            });
        }
        s
    }

    fn registered() -> Vec<String> {
        PANTHER_PM_MANIFEST
            .iter()
            .map(|m| m.name.to_string())
            .collect()
    }

    fn request() -> EntryRequest {
        EntryRequest {
            wifi: WifiSleepPolicy::Unload,
            trigger: SleepTrigger::ManualWithRtcWake,
            watchdog: WatchdogEvidence::SemanticsSourced,
            c2_loses_context: Some(false),
        }
    }

    fn smoke_manifest_gap_blocks() -> TestResult {
        let mut names = registered();
        names.retain(|n| n != "exynos-ufs");
        if manifest_gap(&names) != Some("exynos-ufs") {
            return TestResult::Fail("manifest gap not named");
        }
        let contract = contract();
        let mut wakeups = WakeupAccounting::new();
        match validate_contract(&contract, &names, &mut wakeups, 0, &request()) {
            Err(WiringError::MissingDevicePm(name)) if name == "exynos-ufs" => {}
            _ => return TestResult::Fail("missing device_pm callback not blocking"),
        }
        TestResult::Pass
    }
    kernel_test_in!("power/panther_s2idle_wiring", smoke_manifest_gap_blocks);

    fn smoke_policy_refusals() -> TestResult {
        let contract = contract();
        let names = registered();
        let mut wakeups = WakeupAccounting::new();
        let mut req = request();
        req.wifi = WifiSleepPolicy::Keep;
        if validate_contract(&contract, &names, &mut wakeups, 0, &req)
            != Err(WiringError::Contract(SuspendError::WifiKeepUnsupported))
        {
            return TestResult::Fail("wifi keep admitted");
        }
        req = request();
        req.trigger = SleepTrigger::Autosleep;
        if validate_contract(&contract, &names, &mut wakeups, 0, &req)
            != Err(WiringError::AutosleepUnsupported)
        {
            return TestResult::Fail("autosleep admitted");
        }
        req = request();
        req.watchdog = WatchdogEvidence::Unknown;
        // Park gates run after watchdog; unsourced cluster
        // params would also block, watchdog must name first.
        if validate_contract(&contract, &names, &mut wakeups, 0, &req)
            != Err(WiringError::WatchdogSemanticsUnsourced)
        {
            return TestResult::Fail("unknown watchdog semantics admitted");
        }
        TestResult::Pass
    }
    kernel_test_in!("power/panther_s2idle_wiring", smoke_policy_refusals);

    fn smoke_wakeup_race_and_park_gates() -> TestResult {
        let contract = contract();
        let names = registered();
        // Wakeup raced the save: count moved.
        let mut wakeups = WakeupAccounting::new();
        wakeups.wakeup_event("rtc");
        wakeups.deactivate("rtc");
        if validate_contract(&contract, &names, &mut wakeups, 0, &request())
            != Err(WiringError::WakeupPending)
        {
            return TestResult::Fail("wakeup race slept through");
        }
        // Clean handshake reaches the PSCI gates: hercules
        // suspend-param is unsourced in evidence and blocks
        // by name rather than being guessed.
        let mut wakeups = WakeupAccounting::new();
        match validate_contract(&contract, &names, &mut wakeups, 0, &request()) {
            Err(WiringError::UnsourcedSuspendParam("hercules")) => {}
            _ => return TestResult::Fail("unsourced suspend-param not named"),
        }
        if cluster_idle_states() != Err(WiringError::UnsourcedSuspendParam("hercules")) {
            return TestResult::Fail("cluster states invented a param");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "power/panther_s2idle_wiring",
        smoke_wakeup_race_and_park_gates
    );

    fn smoke_classify_and_cycles() -> TestResult {
        if classify_wake(WakeSource::RtcAlarm, false)
            != WakeClassification::Clean(WakeSource::RtcAlarm)
            || classify_wake(WakeSource::ThermalTrip, true) != WakeClassification::ThermalTrip
            || classify_wake(WakeSource::Modem, true) != WakeClassification::ModemCounted
            || classify_wake(WakeSource::Spurious, false) != WakeClassification::SpuriousNoDiag
        {
            return TestResult::Fail("wake classification wrong");
        }
        let mut tracker = CycleTracker::new();
        for _ in 0..49 {
            tracker.record(WakeClassification::Clean(WakeSource::PowerButton), 12_000);
        }
        if tracker.exit_met() || tracker.streak() != 49 {
            return TestResult::Fail("exit met before 50 cycles");
        }
        tracker.record(WakeClassification::ThermalTrip, 9_000);
        if tracker.streak() != 0 || tracker.total_failed() != 1 {
            return TestResult::Fail("thermal trip did not break streak");
        }
        for _ in 0..50 {
            tracker.record(WakeClassification::Clean(WakeSource::RtcAlarm), 11_000);
        }
        if !tracker.exit_met() || tracker.max_resume_latency_us() != 12_000 {
            return TestResult::Fail("50/50 exit not met");
        }
        tracker.record_reset();
        if tracker.exit_met() {
            return TestResult::Fail("reset did not break exit streak");
        }
        TestResult::Pass
    }
    kernel_test_in!("power/panther_s2idle_wiring", smoke_classify_and_cycles);
}
