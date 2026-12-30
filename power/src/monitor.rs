// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Power monitor — the periodic watcher (Refs #750).
//!
//! This is the re-enabled `power-monitor` initcall. It was
//! bisect-disabled as a no-op stub: the original code evaluated live
//! AML methods (`_BST` etc.) synchronously on the boot path, and on
//! the bring-up laptop that evaluation could be slow or hang, so the
//! initcall was stubbed to isolate the wedge.
//!
//! The re-enable keeps the boot path cheap on purpose. The initcall
//! only spawns the watcher task; every provider poll happens in that
//! task, off the boot path, via [`crate::service::snapshot`]. A
//! slow or hung EC method can therefore wedge at most this task —
//! never boot, and never the service worker, which runs in its own
//! task. The snapshot itself is the same provider evaluation the
//! platform composition already performs on demand; the watcher adds
//! a cadence, not a new evaluation path.
//!
//! Each poll:
//!
//! 1. Produces a fused snapshot through the registered
//!    [`crate::service::StateProviders`] (battery `_BIF`/`_BST`, AC
//!    `_PSR`, cached lid state, temperatures). Producing the snapshot
//!    is what fires the service's edge-triggered critical-battery
//!    warning hook — the watcher is the production caller that makes
//!    that hook live; before it, `snapshot()` had only test callers.
//! 2. Diffs the AC and lid fields against the previous poll and feeds
//!    genuine transitions into the service intake
//!    ([`crate::service::on_ac_changed`],
//!    [`crate::service::on_lid_changed`]), so a transition the EC /
//!    AML-Notify event path missed still reaches policy (lid close →
//!    suspend request) and the event-cached snapshot fallback. The
//!    feed is edge-triggered, not level: a lid that stays closed
//!    across polls requests suspend exactly once.
//! 3. Caches the snapshot as [`latest`] so diagnostics and the UI can
//!    read the last polled state without re-evaluating AML. The
//!    watcher owns the button-counter drain cadence: a direct
//!    `snapshot()` caller sees presses since the last watcher poll.
//!
//! The first poll only seeds the baseline — it never feeds a
//! transition. The event path owns the initial state (a lid that was
//! already closed when the watcher started must not suspend the
//! machine five seconds after boot, e.g. a docked laptop); the
//! watcher is a backstop for transitions after it starts, not a
//! second trigger for pre-existing state.
//!
//! A transition delivered by *both* the event path and the next poll
//! is fed twice. That is benign: the service's pending-action bits
//! coalesce, so at most one extra suspend executes, and only if the
//! first request already ran — which matches the still-closed lid
//! policy anyway. AC double-feeds only rewrite the same cache slot.

use core::sync::atomic::{AtomicBool, Ordering};

use narf_acpi::ac_adapter::AcAdapterState;
use narf_acpi::lid::LidState;
use narf_lib::sync::SharedRegistryLock;

use crate::laptop_state::LaptopStateSnapshot;
use crate::service;

/// Poll interval in milliseconds. Battery / AC / lid transitions are
/// human-scale, and each poll may evaluate AML methods; 5 s keeps the
/// EC traffic at UI/diagnostic rate, matching the snapshot cadence
/// the platform composition documents for `StateProviders`.
pub const POLL_INTERVAL_MS: u64 = 5_000;

/// Watcher state: the previous poll's AC / lid observations (the
/// edge-detection baseline), the last produced snapshot, and a poll
/// counter for diagnostics.
#[derive(Default)]
struct MonitorState {
    prev_ac: Option<AcAdapterState>,
    prev_lid: Option<LidState>,
    latest: Option<LaptopStateSnapshot>,
    polls: u64,
}

/// The watcher writes this in the firmware domain; the shell, sysfs and the
/// resume path read it in theirs, so the snapshot's strings are shared memory.
static MONITOR: SharedRegistryLock<MonitorState> = SharedRegistryLock::new(MonitorState {
    prev_ac: None,
    prev_lid: None,
    latest: None,
    polls: 0,
});

static WATCHER_SPAWNED: AtomicBool = AtomicBool::new(false);

/// Poll once: produce a fused snapshot through the registered
/// providers, feed AC / lid transitions since the previous poll into
/// the service intake, cache the snapshot for [`latest`], and return
/// it. Synchronous and deterministic — this is the step the watcher
/// task runs, and the step the fixtures exercise directly.
///
/// The first call seeds the baseline and feeds nothing (see the
/// module docs for why). A poll whose snapshot carries no AC / lid
/// reading (`None`) likewise seeds that field without feeding: a
/// provider that appears later starts from a fresh baseline.
pub fn poll_once() -> LaptopStateSnapshot {
    let snap = service::snapshot();
    // Diff against the previous poll under one short lock, then feed
    // transitions with no lock held: intake takes the service lock,
    // and the providers (already evaluated, above) are never called
    // under any lock.
    let (ac_transition, lid_transition, first_poll) = {
        let mut m = MONITOR.lock();
        let first_poll = m.polls == 0;
        let ac_transition = match (snap.ac_adapter, m.prev_ac) {
            (Some(now), Some(prev)) if now != prev => Some(now),
            _ => None,
        };
        let lid_transition = match (snap.lid, m.prev_lid) {
            (Some(now), Some(prev)) if now != prev => Some(now),
            _ => None,
        };
        m.prev_ac = snap.ac_adapter;
        m.prev_lid = snap.lid;
        m.latest = Some(snap.clone());
        m.polls += 1;
        (ac_transition, lid_transition, first_poll)
    };
    if first_poll {
        return snap;
    }
    if let Some(ac) = ac_transition {
        service::on_ac_changed(ac);
        log_transition(&alloc::format!("power-monitor: AC -> {ac:?}"));
    }
    match lid_transition {
        Some(LidState::Closed) => {
            service::on_lid_changed(true);
            log_transition("power-monitor: lid -> Closed");
        }
        Some(LidState::Open) => {
            service::on_lid_changed(false);
            log_transition("power-monitor: lid -> Open");
        }
        // No lid reading (`None`) is not a transition the service
        // can act on: it carries no lid position, so feeding it
        // would clear a real cached state with nothing.
        _ => {}
    }
    snap
}

/// Invalidate the cached snapshot — the `update_time = 0`
/// equivalent: after this call [`latest`] returns `None` until the
/// next poll re-reads the providers live, so nothing serves
/// pre-suspend battery / AC data. The AC / lid baselines and the
/// poll counter are deliberately kept: the resume re-poll diffs
/// against the pre-suspend baseline, so a plug / unplug or lid
/// transition that happened while asleep is still caught and fed
/// to the service intake instead of being re-seeded away.
/// (Refs #2737; Linux `battery.c:1531-1545` zeroes `update_time`
/// on resume and re-reads info + state + alarm on
/// `PM_POST_SUSPEND`.)
pub fn invalidate() {
    MONITOR.lock().latest = None;
}

/// Compare the battery fields of a pre-suspend snapshot against a
/// freshly re-read one. Returns `(info_changed, state_changed)`.
/// `None` on either side (no battery, or a silent provider)
/// compares unequal only when the other side has a value — a
/// battery that appears or disappears across suspend is an info
/// change, not a silent no-op. No pre-suspend baseline at all
/// (first poll never ran) compares as no change: there is nothing
/// a transition could be measured against.
fn diff_battery(old: &Option<LaptopStateSnapshot>, new: &LaptopStateSnapshot) -> (bool, bool) {
    let Some(old) = old else {
        return (false, false);
    };
    let extra_infos_differ = old
        .extra_batteries
        .iter()
        .map(|(info, _)| info)
        .ne(new.extra_batteries.iter().map(|(info, _)| info));
    let extra_states_differ = old
        .extra_batteries
        .iter()
        .map(|(_, state)| state)
        .ne(new.extra_batteries.iter().map(|(_, state)| state));
    (
        old.battery_info != new.battery_info || extra_infos_differ,
        old.battery_state != new.battery_state || extra_states_differ,
    )
}

/// Resume-time re-read — the tree's `PM_POST_SUSPEND` equivalent
/// (Refs #2737): invalidate the cached snapshot, re-read `_PSR`
/// (AC) and `_BIX` / `_BST` (battery) live, feed any sleep-time
/// AC / lid transition into the service intake, and fan out a
/// battery notify on a genuine info / state change. Returns the
/// fresh snapshot.
///
/// Runs from the [`crate::system_pm`] async resume hook (see
/// [`crate::resume`]), after the synchronous device fan-out has
/// restored the transports — the same phase Linux's
/// `acpi_battery_resume` / `acpi_ac_resume` run in. The AC side
/// additionally resyncs `power::ac`'s `last_present` cache via
/// [`crate::ac::resume`], which notifies only on change.
///
/// The battery notify goes through the existing
/// [`crate::battery::notify`] fan-out (0x80 status / 0x81 info);
/// the uevent push that would carry it to userspace is #2724's
/// scope, not this lane's — the re-read + state update alone
/// closes the staleness gap, and the next 5 s poll would have
/// caught the change anyway.
pub fn resume_refresh() -> LaptopStateSnapshot {
    let old = latest();
    invalidate();
    let _ = crate::ac::resume();
    let snap = poll_once();
    let (info_changed, state_changed) = diff_battery(&old, &snap);
    if info_changed {
        crate::battery::notify(0x81);
        log_transition("power-monitor: battery info changed across resume");
    }
    if state_changed {
        crate::battery::notify(0x80);
        log_transition("power-monitor: battery status changed across resume");
    }
    snap
}

/// The most recent snapshot the watcher produced, if it has polled at
/// least once. Cheap (a clone of the cached snapshot); never evaluates
/// AML, so diagnostics and the UI read this instead of polling the
/// providers themselves.
pub fn latest() -> Option<LaptopStateSnapshot> {
    MONITOR.lock().latest.clone()
}

/// Number of polls completed (diagnostics; also lets a fixture assert
/// a poll ran without depending on snapshot contents).
pub fn poll_count() -> u64 {
    MONITOR.lock().polls
}

/// Spawn the periodic watcher task (idempotent). Called from the
/// Stage::Late `power-monitor` initcall; the task sleeps
/// [`POLL_INTERVAL_MS`] between [`poll_once`] calls for the life of
/// the system. Spawning — not polling — is what the initcall does,
/// so no AML evaluation ever runs on the boot path. The task has its own
/// stack, so that its AML sleeps for the EC and for AML mutexes.
pub fn start_watcher() {
    if WATCHER_SPAWNED.swap(true, Ordering::AcqRel) {
        return;
    }
    // On its own stack: the providers evaluate AML, which sleeps.
    narf_scheduler::spawn_stackful_in_domain(
        async {
            loop {
                let deadline = narf_time::Deadline::after_ms(POLL_INTERVAL_MS);
                narf_time::SleepUntil::new(deadline.as_instant()).await;
                let _ = poll_once();
            }
        },
        narf_lib::id::DomainId::ACPI,
    );
}

/// One-line transition log. Kept to transitions only (human-scale)
/// so the watcher never spams the serial console per poll.
fn log_transition(line: &str) {
    use core::fmt::Write as _;
    let _ = writeln!(narf_console::Writer, "  {line}");
}

/// Test-only reset: baseline, cached snapshot, and poll counter.
/// The watcher task, once spawned, is process-global and is not
/// un-spawned — fixtures exercise [`poll_once`] directly and never
/// call [`start_watcher`], so no background task can drain button
/// counters between a fixture's press and its snapshot assertion.
#[doc(hidden)]
pub fn __reset_for_test() {
    *MONITOR.lock() = MonitorState::default();
}

// ── Tests ───────────────────────────────────────────────────────────

mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};
    use narf_lib::sync::IrqSafeSpinLock;

    fn test_info(last_full: u32) -> narf_acpi::battery::BatteryInfo {
        use narf_acpi::battery::{BatteryTech, PowerUnit};
        narf_acpi::battery::BatteryInfo {
            power_unit: PowerUnit::MilliWatt,
            design_capacity: 50_000,
            last_full_capacity: last_full,
            technology: BatteryTech::Secondary,
            design_voltage_mv: 12_000,
            design_capacity_warning: 5_000,
            design_capacity_low: 2_500,
            model_number: "Model-X".into(),
            serial_number: "SN-1".into(),
            battery_type: "LIon".into(),
            oem_info: "ACME".into(),
        }
    }

    fn test_state(remaining: u32, discharging: bool) -> narf_acpi::battery::BatteryState {
        use narf_acpi::battery::BatteryStatus;
        narf_acpi::battery::BatteryState {
            status: BatteryStatus(if discharging {
                BatteryStatus::DISCHARGING
            } else {
                BatteryStatus::CHARGING
            }),
            present_rate: 1_000,
            remaining_capacity: remaining,
            present_voltage_mv: 11_200,
        }
    }

    fn smoke_monitor_resume_diff_battery() -> TestResult {
        // Pure old-vs-new comparison over synthetic snapshots — no
        // globals, no AML. (Refs #2737.)
        let snap_with = |info: Option<narf_acpi::battery::BatteryInfo>,
                         state: Option<narf_acpi::battery::BatteryState>| {
            LaptopStateSnapshot {
                battery_info: info,
                battery_state: state,
                ..Default::default()
            }
        };

        // No pre-suspend baseline: nothing to measure a change
        // against, so no notify either way.
        let new = snap_with(Some(test_info(47_000)), Some(test_state(23_500, true)));
        if diff_battery(&None, &new) != (false, false) {
            return TestResult::Fail("missing baseline must compare as no change");
        }
        // Identical snapshots: no change.
        let old = Some(new.clone());
        if diff_battery(&old, &new) != (false, false) {
            return TestResult::Fail("identical snapshots must compare as no change");
        }
        // State-only change (drained further): status, not info.
        let drained = snap_with(Some(test_info(47_000)), Some(test_state(20_000, true)));
        if diff_battery(&old, &drained) != (false, true) {
            return TestResult::Fail("remaining-capacity change must be a state change only");
        }
        // Info-only change (last-full recalibrated): info, not state.
        let recalibrated = snap_with(Some(test_info(46_000)), Some(test_state(23_500, true)));
        if diff_battery(&old, &recalibrated) != (true, false) {
            return TestResult::Fail("last-full change must be an info change only");
        }
        // Battery appears / disappears across suspend: both change.
        let empty = snap_with(None, None);
        if diff_battery(&Some(empty.clone()), &new) != (true, true) {
            return TestResult::Fail("battery appearing must change info and state");
        }
        if diff_battery(&old, &empty) != (true, true) {
            return TestResult::Fail("battery disappearing must change info and state");
        }
        TestResult::Pass
    }
    kernel_test_in!("power/monitor", smoke_monitor_resume_diff_battery);

    /// The watcher polls in the firmware domain; what it leaves is read and
    /// dropped by everybody else.
    fn smoke_monitor_snapshot_is_shared_memory() -> TestResult {
        use narf_lib::id::DomainId;
        use narf_scheduler::domain_scope::BuiltinDomainScope;
        __reset_for_test();
        {
            let _watcher = BuiltinDomainScope::enter(DomainId::ACPI);
            let snap = LaptopStateSnapshot {
                extra_batteries: alloc::vec![(test_info(47_000), test_state(23_500, true))],
                ..Default::default()
            };
            // The lock comes first, as in `poll_once`: the copy is shared memory
            // because it is made with the lock held.
            let mut monitor = MONITOR.lock();
            monitor.latest = Some(snap.clone());
        }
        let _reader = BuiltinDomainScope::enter(DomainId::USERSPACE_K);
        let shared = MONITOR
            .lock()
            .latest
            .as_ref()
            .is_some_and(|snap| narf_memory::is_shared(snap.extra_batteries.as_slice()));
        let read = latest().is_some_and(|snap| snap.extra_batteries.len() == 1);
        __reset_for_test();
        if !shared || !read {
            return TestResult::Fail("the cached snapshot is the watcher's own memory");
        }
        TestResult::Pass
    }
    kernel_test_in!("power/monitor", smoke_monitor_snapshot_is_shared_memory);

    fn smoke_monitor_invalidate_keeps_baseline() -> TestResult {
        // `invalidate` clears the cached snapshot (the
        // `update_time = 0` equivalent) without resetting the
        // monitor's poll state — the resume re-poll must diff
        // against the pre-suspend baseline, not re-seed it.
        // (Refs #2737.)
        crate::service::__reset_for_test();
        __reset_for_test();

        // No cached snapshot yet; invalidate is a no-op, not a panic.
        invalidate();
        if latest().is_some() {
            return TestResult::Fail("invalidate must not fabricate a snapshot");
        }
        // One poll caches; invalidate clears the cache but keeps
        // the poll counter (the observable proxy for "monitor
        // state was not reset wholesale").
        let polls_before = poll_count();
        let _ = poll_once();
        if latest().is_none() {
            return TestResult::Fail("poll_once must cache a snapshot");
        }
        if poll_count() != polls_before + 1 {
            return TestResult::Fail("poll_once must advance the poll counter by one");
        }
        let polls_after_poll = poll_count();
        invalidate();
        if latest().is_some() {
            return TestResult::Fail("invalidate must clear the cached snapshot");
        }
        if poll_count() != polls_after_poll {
            return TestResult::Fail("invalidate must keep the poll counter");
        }
        crate::service::__reset_for_test();
        __reset_for_test();
        TestResult::Pass
    }
    kernel_test_in!("power/monitor", smoke_monitor_invalidate_keeps_baseline);

    fn smoke_monitor_resume_refresh_rereads_battery() -> TestResult {
        // End-to-end resume re-read over fake providers: seed a
        // pre-suspend baseline, change the readings as if the
        // battery drained and the AC was plugged in while asleep,
        // then `resume_refresh` must return the fresh values and
        // fan out exactly one status notify. (Refs #2737.)
        use alloc::sync::Arc;
        use alloc::vec::Vec;
        use narf_acpi::ac_adapter::AcAdapterState;

        crate::service::__reset_for_test();
        __reset_for_test();
        crate::battery::__reset_for_test();
        crate::ac::__reset_for_test();

        let battery_reading = Arc::new(IrqSafeSpinLock::new((
            test_info(47_000),
            test_state(23_500, true),
        )));
        let ac_reading = Arc::new(IrqSafeSpinLock::new(AcAdapterState::Offline));
        let bat = battery_reading.clone();
        let acr = ac_reading.clone();
        let cap = crate::bootstrap_power_authority();
        let providers = crate::service::StateProviders {
            battery: Some(Arc::new(move || {
                let (info, state) = bat.lock().clone();
                alloc::vec![(info, state)]
            })),
            ac_adapter: Some(Arc::new(move || Some(*acr.lock()))),
            ..Default::default()
        };
        if crate::service::register_state_providers(&cap, providers).is_err() {
            return TestResult::Fail("register_state_providers rejected the bootstrap cap");
        }

        let events: Arc<IrqSafeSpinLock<Vec<crate::battery::BatteryTripEvent>>> =
            Arc::new(IrqSafeSpinLock::new(Vec::new()));
        let ev = events.clone();
        crate::battery::subscribe(move |e| {
            ev.lock().push(*e);
        });

        // First poll seeds the pre-suspend baseline and feeds nothing.
        let first = poll_once();
        if first.battery_state.map(|s| s.remaining_capacity) != Some(23_500) {
            return TestResult::Fail("seeding poll must read the initial _BST");
        }
        if latest().is_none() {
            return TestResult::Fail("seeding poll must cache a snapshot");
        }
        if !events.lock().is_empty() {
            return TestResult::Fail("seeding poll must not notify");
        }

        // Sleep-time change: battery drained, AC plugged in.
        *battery_reading.lock() = (test_info(47_000), test_state(20_000, true));
        *ac_reading.lock() = AcAdapterState::Online;

        let snap = resume_refresh();
        if snap.battery_state.map(|s| s.remaining_capacity) != Some(20_000) {
            return TestResult::Fail("resume_refresh must re-read _BST");
        }
        if snap.ac_adapter != Some(AcAdapterState::Online) {
            return TestResult::Fail("resume_refresh must re-read _PSR");
        }
        if latest().is_none() {
            return TestResult::Fail("resume_refresh must re-cache the fresh snapshot");
        }
        {
            let evs = events.lock();
            if evs.len() != 1 || evs[0] != crate::battery::BatteryTripEvent::StatusChanged {
                return TestResult::Fail(
                    "state-only change across resume must fan out exactly one StatusChanged",
                );
            }
        }

        // Second resume: info change (last-full recalibrated) plus
        // a further state change — InfoChanged first, then
        // StatusChanged.
        *battery_reading.lock() = (test_info(46_000), test_state(19_000, true));
        let _ = resume_refresh();
        {
            let evs = events.lock();
            if evs.len() != 3
                || evs[1] != crate::battery::BatteryTripEvent::InfoChanged
                || evs[2] != crate::battery::BatteryTripEvent::StatusChanged
            {
                return TestResult::Fail(
                    "info+state change must fan out InfoChanged then StatusChanged",
                );
            }
        }

        // Third resume: nothing changed — no further notify.
        let _ = resume_refresh();
        if events.lock().len() != 3 {
            return TestResult::Fail("unchanged resume must not notify");
        }

        crate::service::__reset_for_test();
        __reset_for_test();
        crate::battery::__reset_for_test();
        crate::ac::__reset_for_test();
        TestResult::Pass
    }
    kernel_test_in!(
        "power/monitor",
        smoke_monitor_resume_refresh_rereads_battery
    );
}
