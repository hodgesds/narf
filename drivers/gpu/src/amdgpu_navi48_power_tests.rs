// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use super::*;
#[path = "amdgpu_navi48_profile_tests.rs"]
mod profile_tests;
use alloc::format;
use narf_kernel_test::{kernel_test_in, TestResult};

fn limits(fan: bool) -> Limits {
    Limits {
        edge_crit_milli: 100_000,
        edge_emergency_milli: 105_000,
        hotspot_crit_milli: 110_000,
        hotspot_emergency_milli: 115_000,
        mem_crit_milli: 108_000,
        mem_emergency_milli: 113_000,
        software_shutdown_c: 118,
        software_shutdown_offset_c: -10,
        fan_max_rpm: fan.then_some(3300),
        ppt_default_w: 304,
        ppt_min_w: 273,
        ppt_max_w: 340,
    }
}
fn navi48_power_cap_writes_follow_amdgpu_hwmon_units_and_range() -> TestResult {
    let l = Some(limits(true));
    // Microwatts truncate to watts, as amdgpu_hwmon_set_power_cap.
    assert_eq!(power_cap_request(l, b"300000000\n"), Ok(300));
    assert_eq!(power_cap_request(l, b"273999999"), Ok(273));
    assert_eq!(power_cap_request(l, b"340000000"), Ok(340));
    for bad in [
        &b"272999999"[..],
        b"341000000",
        b"0",
        b"",
        b"-5",
        b"3e8",
        b"300 W",
    ] {
        assert_eq!(
            power_cap_request(l, bad),
            Err(FsError::InvalidData),
            "{bad:?}"
        );
    }
    assert_eq!(
        power_cap_request(None, b"300000000"),
        Err(FsError::NoDevice)
    );
    let snapshot = state(l, None);
    let mut smu = owner(60);
    assert_eq!(
        text(&mut smu, Some(&snapshot), "power1_cap_min"),
        "273000000\n"
    );
    assert_eq!(
        text(&mut smu, Some(&snapshot), "power1_cap_max"),
        "340000000\n"
    );
    assert_eq!(smu.reads, 0);
    assert!(attributes(false).contains(&"power1_cap_min"));
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/navi48-power",
    navi48_power_cap_writes_follow_amdgpu_hwmon_units_and_range
);
fn metrics(hotspot_c: i32, throttlers: u32) -> Metrics {
    Metrics {
        counter: 7,
        edge_milli: 61_000,
        hotspot_milli: hotspot_c * 1000,
        mem_milli: 70_000,
        fan_rpm: 1620,
        fan_pwm: 127,
        socket_power_w: 287,
        vddgfx_mv: 1050,
        vddsoc_mv: Some(950),
        gfx_mhz: 2450,
        uclk_mhz: 1258,
        throttlers,
        ..Metrics::default()
    }
}
fn seed(limits: Option<Limits>, ppt_limit_w: Option<u32>) -> Seed {
    Seed {
        limits,
        level: ForcedLevel::Auto,
        profile: smu::PowerProfile::BootupDefault,
        coefficients: None,
        ppt_limit_w,
    }
}
fn state(limits: Option<Limits>, ppt_limit_w: Option<u32>) -> Snapshot {
    seed(limits, ppt_limit_w).snapshot()
}

/// The SMU owner as a sensor reader sees it: every metrics read that
/// reaches it is counted.
struct Smu {
    metrics: Metrics,
    answer: Result<(), smu::Error>,
    reads: u32,
}
impl Source for Smu {
    async fn metrics(&mut self) -> Result<Metrics, smu::Error> {
        self.reads += 1;
        self.answer.map(|()| self.metrics)
    }
}
fn owner(hotspot_c: i32) -> Smu {
    Smu {
        metrics: metrics(hotspot_c, 0),
        answer: Ok(()),
        reads: 0,
    }
}
fn run<T>(future: impl core::future::Future<Output = T>) -> T {
    narf_scheduler::block_on_spin(future)
}
/// Run `test` against a scratch published snapshot, then restore the one
/// that was there.
fn with_published<T>(test: impl FnOnce() -> T) -> T {
    let saved = *SNAPSHOT.lock();
    *SNAPSHOT.lock() = None;
    let result = test();
    *SNAPSHOT.lock() = saved;
    result
}

/// A new owner spawns no poller and asks PMFW nothing: an idle system has
/// no SMU sensor traffic. (The removed monitor was a task spawned with
/// every owner that sampled at once and every second after.)
fn navi48_power_owner_polls_nothing() -> TestResult {
    with_published(|| {
        let tasks = narf_scheduler::total_task_count();
        restart(seed(Some(limits(true)), Some(304)));
        if narf_scheduler::total_task_count() != tasks {
            return TestResult::Fail("a new power owner spawned a task");
        }
        let s = snapshot().unwrap();
        if (s.reads, s.metrics, s.error) != (0, None, None) {
            return TestResult::Fail("a new owner already carries a reading");
        }
        if s.edge_milli(0, u64::MAX).is_some() {
            return TestResult::Fail("temperature without a read");
        }
        // The first read is a reading, not an event: PMFW's throttler
        // status is a field of it, and no temperature in it is acted on
        // (the software CTF check belongs to the THM interrupt).
        let first = metrics(200, (1 << 1) | (1 << 14));
        note(&Ok(first), 31_000_000_000);
        let s = snapshot().unwrap();
        if (s.reads, s.metrics, s.error) != (1, Some((31_000_000_000, first)), None) {
            return TestResult::Fail("the read is recorded as a reading");
        }
        if HOT_NOTIFIED.load(Ordering::Acquire) {
            return TestResult::Fail("a sensor read ran the thermal shutdown check");
        }
        // A failed read is counted and keeps the last reading.
        note(&Err(smu::Error::Rejected(0xfc)), 32_000_000_000);
        let s = snapshot().unwrap();
        assert_eq!((s.reads, s.metrics), (2, Some((31_000_000_000, first))));
        assert_eq!(s.edge_milli(31_000_000_005, 10), Some(61_000));
        assert_eq!(s.edge_milli(31_000_000_011, 10), None);
        // A stopped owner refuses readers before the platform owner is
        // waited on, records nothing, and reports no temperature.
        stop();
        assert_eq!(run(read_metrics()), Err(smu::Error::Busy));
        note(&Ok(metrics(90, 0)), 33_000_000_000);
        let s = snapshot().unwrap();
        assert_eq!((s.reads, s.error), (2, Some(smu::Error::Busy)));
        assert_eq!(s.edge_milli(31_000_000_005, 10), None);
        assert!(!controls_live(Some(s)));
        // Its successor starts clean.
        restart(seed(Some(limits(true)), None));
        let s = snapshot().unwrap();
        assert_eq!((s.reads, s.metrics, s.error), (0, None, None));
        TestResult::Pass
    })
}
kernel_test_in!("drivers/gpu/navi48-power", navi48_power_owner_polls_nothing);

/// A hwmon measurement is one metrics read, made when the attribute is
/// read; labels, board limits and `power1_cap` ask the SMU nothing.
fn navi48_hwmon_reads_metrics_on_demand() -> TestResult {
    let s = state(Some(limits(true)), Some(250));
    let mut smu = owner(77);
    for name in [
        "temp1_label",
        "temp2_crit",
        "temp3_crit_hyst",
        "temp2_emergency",
        "pwm1_enable",
        "pwm1_max",
        "fan1_min",
        "fan1_max",
        "in0_label",
        "power1_cap",
        "power1_cap_default",
        "power1_cap_min",
        "power1_cap_max",
        "power1_label",
        "freq2_label",
    ] {
        assert!(!measured(name), "{name}");
        assert!(!run(show(&mut smu, Some(&s), name)).unwrap().is_empty());
    }
    if smu.reads != 0 {
        return TestResult::Fail("a label, limit or power1_cap reached the SMU");
    }
    for name in [
        "temp1_input",
        "temp2_input",
        "temp3_input",
        "pwm1",
        "fan1_input",
        "in0_input",
        "in1_input",
        "power1_average",
        "power1_input",
        "freq1_input",
        "freq2_input",
    ] {
        smu.reads = 0;
        assert!(measured(name), "{name}");
        assert!(!run(show(&mut smu, Some(&s), name)).unwrap().is_empty());
        if smu.reads != 1 {
            return TestResult::Fail("one metrics read per measurement");
        }
    }
    // Every visible attribute is either static or one metrics read.
    assert_eq!(
        attributes(true)
            .into_iter()
            .filter(|name| measured(name))
            .count(),
        11
    );
    // The value shown is the one this read fetched.
    assert_eq!(
        run(show(&mut smu, Some(&s), "temp2_input")).unwrap(),
        "77000\n"
    );
    smu.metrics = metrics(81, 0);
    assert_eq!(
        run(show(&mut smu, Some(&s), "temp2_input")).unwrap(),
        "81000\n"
    );
    // A failed read is that read's errno; static attributes still answer.
    for (cause, errno) in [
        (smu::Error::Busy, FsError::Busy),
        (smu::Error::DeviceGone, FsError::NoDevice),
        (smu::Error::Rejected(0xfd), FsError::InvalidData),
        (smu::Error::Timeout, FsError::InvalidData),
    ] {
        smu.answer = Err(cause);
        assert_eq!(run(show(&mut smu, Some(&s), "temp1_input")), Err(errno));
        assert_eq!(
            run(show(&mut smu, Some(&s), "temp1_crit")).unwrap(),
            "100000\n"
        );
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/navi48-power",
    navi48_hwmon_reads_metrics_on_demand
);

fn text(smu: &mut Smu, state: Option<&Snapshot>, name: &str) -> String {
    run(show(smu, state, name)).unwrap()
}
fn navi48_hwmon_follows_linux_amdgpu_units_and_visibility() -> TestResult {
    let names = attributes(true);
    assert_eq!(names.len(), 37); // includes SOC voltage/input power and cap bounds
    assert!(names.contains(&"pwm1") && names.contains(&"fan1_max"));
    let fanless = attributes(false);
    assert!(!fanless
        .iter()
        .any(|n| n.starts_with("pwm") || n.starts_with("fan")));
    let mut smu = owner(77);
    // No fake zeroes before limits exist; labels and fixed ranges are static.
    let bare = state(None, None);
    for name in ["temp1_crit", "power1_cap", "fan1_max", "power1_cap_min"] {
        assert_eq!(text(&mut smu, Some(&bare), name), "");
    }
    assert_eq!(text(&mut smu, None, "temp2_label"), "junction\n");
    assert_eq!(text(&mut smu, None, "pwm1_enable"), "2\n");
    assert_eq!(text(&mut smu, None, "pwm1_max"), "255\n");
    let s = state(Some(limits(true)), Some(304));
    for (name, value) in [
        ("temp1_input", "61000\n"),
        ("temp2_input", "77000\n"),
        ("temp3_input", "70000\n"),
        ("temp1_crit", "100000\n"),
        ("temp2_crit", "110000\n"),
        ("temp3_crit", "108000\n"),
        ("temp1_crit_hyst", "-273150\n"),
        ("temp2_emergency", "115000\n"),
        ("temp3_emergency", "113000\n"),
        ("temp1_label", "edge\n"),
        ("temp3_label", "mem\n"),
        ("pwm1", "127\n"),
        ("fan1_input", "1620\n"),
        ("fan1_min", "0\n"),
        ("fan1_max", "3300\n"),
        ("in0_input", "1050\n"),
        ("in0_label", "vddgfx\n"),
        ("in1_input", "950\n"),
        ("in1_label", "vddsoc\n"),
        ("power1_average", "287000000\n"),
        ("power1_input", "287000000\n"),
        ("power1_cap", "304000000\n"),
        ("power1_cap_default", "304000000\n"),
        ("power1_label", "PPT\n"),
        ("freq1_input", "2450000000\n"),
        ("freq1_label", "sclk\n"),
        ("freq2_input", "1258000000\n"),
        ("freq2_label", "mclk\n"),
        ("unknown", ""),
    ] {
        assert_eq!(text(&mut smu, Some(&s), name), value, "{name}");
    }
    for name in &names {
        assert!(!text(&mut smu, Some(&s), name).is_empty(), "{name}");
    }
    // `power1_cap` is `smu->current_power_limit`: PMFW's limit at start,
    // then the last accepted write; the board default if PMFW was not asked.
    assert_eq!(
        text(
            &mut smu,
            Some(&state(Some(limits(true)), Some(280))),
            "power1_cap"
        ),
        "280000000\n"
    );
    assert_eq!(
        text(
            &mut smu,
            Some(&state(Some(limits(true)), None)),
            "power1_cap"
        ),
        "304000000\n"
    );
    with_published(|| {
        restart(seed(Some(limits(true)), Some(304)));
        applied_power_cap(290);
        assert_eq!(snapshot().unwrap().ppt_limit_w, Some(290));
    });
    smu.metrics.vddsoc_mv = None;
    smu.metrics.socket_power_w = u16::MAX;
    assert_eq!(text(&mut smu, Some(&s), "in1_input"), "");
    assert_eq!(text(&mut smu, Some(&s), "power1_input"), "");
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/navi48-power",
    navi48_hwmon_follows_linux_amdgpu_units_and_visibility
);

fn navi48_hwmon_publishes_next_free_class_node() -> TestResult {
    use narf_filesystem::sysfs::{class_device_register, class_register};
    let class = class_register("hwmon");
    let before = class.child_names();
    // Occupy the next index so publication must skip it.
    let next = (0..)
        .find(|i| !before.iter().any(|n| *n == format!("hwmon{i}")))
        .unwrap();
    class_device_register(class.clone(), &format!("hwmon{next}"));
    publish(Some(limits(false)));
    let node = class.get_child(&format!("hwmon{}", next + 1)).unwrap();
    assert_eq!(node.attr_show("name").as_deref(), Some("amdgpu\n"));
    assert_eq!(node.attr_show("temp1_label").as_deref(), Some("edge\n"));
    assert!(node.has_attr("power1_average") && !node.has_attr("pwm1"));
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/navi48-power",
    navi48_hwmon_publishes_next_free_class_node
);

/// `smu_swctf_delayed_work_handler`: the high-threshold interrupt is
/// confirmed by one hotspot read after the delay, and only that interrupt
/// runs the check.
fn navi48_thermal_shutdown_confirms_the_interrupt_once_per_hot_episode() -> TestResult {
    use core::sync::atomic::AtomicBool;
    let hot = AtomicBool::new(false);
    // Cooled below the limit by the time of the read: nothing.
    assert!(!thermal_trip(&hot, Some(117_999), 118));
    // Confirmed at the limit: shutdown, once per hot episode.
    assert!(thermal_trip(&hot, Some(118_000), 118));
    assert!(!thermal_trip(&hot, Some(119_000), 118));
    // A reading below the limit ends the episode.
    assert!(!thermal_trip(&hot, Some(100_000), 118));
    assert!(thermal_trip(&hot, Some(118_000), 118));
    assert!(!thermal_trip(&hot, Some(40_000), 118));
    // A high IRQ cannot be dismissed without a reading below the limit.
    assert!(thermal_trip(&hot, None, 118));
    assert!(!thermal_trip(&hot, None, 118));
    assert!(!thermal_trip(&hot, Some(40_000), 118));
    // No software shutdown temperature: Linux skips the read and shuts down.
    assert!(thermal_trip(&hot, Some(20_000), 0));
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/navi48-power",
    navi48_thermal_shutdown_confirms_the_interrupt_once_per_hot_episode
);

fn navi48_thermal_alert_cancellation_and_owner_change_cannot_notify_successor() -> TestResult {
    use core::future::{pending, Future};
    use core::sync::atomic::AtomicBool;
    use core::task::{Context, Waker};
    let slots = AlertSlots(AtomicU64::new(0));
    let owner = AtomicU64::new(4);
    let hot = AtomicBool::new(false);
    let mut cx = Context::from_waker(Waker::noop());
    {
        let lease = slots.claim(4).unwrap();
        assert!(slots.claim(4).is_none());
        let mut task = alloc::boxed::Box::pin(alert_delay(lease, pending()));
        assert!(task.as_mut().poll(&mut cx).is_pending());
    }
    assert!(slots.claim(4).is_some());
    let old = slots.claim(4).unwrap();
    slots.cancel();
    owner.store(5, Ordering::Release);
    let new = slots.claim(5).unwrap();
    drop(old);
    assert!(slots.claim(5).is_none());
    assert!(!thermal_trip_if_current(
        &owner,
        4,
        &hot,
        Some(200_000),
        118
    ));
    assert!(!hot.load(Ordering::Acquire));
    assert!(thermal_trip_if_current(&owner, 5, &hot, None, 118));
    drop(new);
    assert!(slots.claim(5).is_some());
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/navi48-power",
    navi48_thermal_alert_cancellation_and_owner_change_cannot_notify_successor
);

fn navi48_performance_controls_parse_and_read_native_levels() -> TestResult {
    for (text, wanted) in [
        ("auto\n", Ok(ForcedLevel::Auto)),
        (" low ", Ok(ForcedLevel::Low)),
        ("high", Ok(ForcedLevel::High)),
        ("manual\n", Ok(ForcedLevel::Manual)),
        ("profile_standard", Err(FsError::Unsupported)),
        ("profile_min_sclk", Err(FsError::Unsupported)),
        ("profile_min_mclk", Err(FsError::Unsupported)),
        ("profile_peak", Err(FsError::Unsupported)),
        ("profile_exit", Err(FsError::Unsupported)),
        ("perf_determinism", Err(FsError::Unsupported)),
        ("turbo", Err(FsError::InvalidData)),
        ("HIGH", Err(FsError::InvalidData)),
        ("", Err(FsError::InvalidData)),
    ] {
        assert_eq!(parse_level(text), wanted);
    }
    let mut applied = state(Some(limits(true)), Some(304));
    assert_eq!(level_name(None), "auto");
    for (level, name) in [
        (ForcedLevel::Auto, "auto"),
        (ForcedLevel::Low, "low"),
        (ForcedLevel::Manual, "manual"),
        (ForcedLevel::High, "high"),
    ] {
        applied.level = level;
        assert_eq!(level_name(Some(applied)), name);
    }
    assert!(controls_live(Some(applied)));
    // A stopped owner (reset, suspend) takes no control writes.
    for error in [smu::Error::Busy, smu::Error::DeviceGone] {
        applied.error = Some(error);
        assert!(!controls_live(Some(applied)));
        assert_eq!(level_name(Some(applied)), "high");
    }
    assert!(!controls_live(None));
    // Exercise actual DrmCard dispatch for every listed family member:
    // malformed native input is validated before device readiness, and
    // every member — Navi48 and Navi44 alike — gets pp_dpm controls.
    use crate::drm_registry::DrmCard;
    for device in crate::amdgpu_rdna4::KNOWN_DEVICES {
        let card = crate::drm_devfs_bridge::AmdgpuCard::new(
            alloc::string::String::new(),
            crate::amdgpu::AMD_VENDOR,
            device.did,
            0,
            0,
            None,
        );
        assert!(card.pp_dpm_clocks());
        assert_eq!(
            card.set_performance_level("turbo"),
            Err(FsError::InvalidData)
        );
        assert_eq!(
            card.set_performance_level("profile_peak"),
            Err(FsError::Unsupported)
        );
    }
    let foreign = crate::drm_devfs_bridge::AmdgpuCard::new(
        alloc::string::String::new(),
        0x8086,
        0x7550,
        0,
        0,
        None,
    );
    assert_eq!(
        foreign.set_performance_level("turbo"),
        Err(FsError::Unsupported)
    );
    assert_eq!(foreign.performance_level(), "auto");
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/navi48-power",
    navi48_performance_controls_parse_and_read_native_levels
);

/// Queued control writes apply one at a time, in the order they were
/// accepted, none folded into a later one: `auto` then `manual` must leave
/// what Linux leaves (`auto`'s bounds, kept by `manual`), not `manual` over
/// the bounds before `auto`. A rejected or cancelled write publishes
/// nothing and releases the queue.
fn navi48_performance_writes_apply_in_order_and_cancel_without_applying() -> TestResult {
    use core::{
        cell::RefCell,
        future::{pending, Future},
        task::{Context, Poll, Waker},
    };
    let serial = Mutex::new(());
    let applied = RefCell::new(Vec::new());
    let mut cx = Context::from_waker(Waker::noop());
    let held = serial.try_lock().unwrap();
    let mut first = alloc::boxed::Box::pin(run_level_request(&serial, async {
        applied.borrow_mut().push(ForcedLevel::Auto);
        Ok::<(), smu::Error>(())
    }));
    let mut second = alloc::boxed::Box::pin(run_level_request(&serial, async {
        applied.borrow_mut().push(ForcedLevel::Manual);
        Ok::<(), smu::Error>(())
    }));
    assert!(first.as_mut().poll(&mut cx).is_pending());
    assert!(second.as_mut().poll(&mut cx).is_pending());
    assert!(applied.borrow().is_empty());
    drop(held);
    assert_eq!(first.as_mut().poll(&mut cx), Poll::Ready(Ok(())));
    assert_eq!(second.as_mut().poll(&mut cx), Poll::Ready(Ok(())));
    assert_eq!(*applied.borrow(), [ForcedLevel::Auto, ForcedLevel::Manual]);
    // A rejected request never reaches the publication path.
    let mut rejected = alloc::boxed::Box::pin(run_level_request(&serial, async {
        Err::<(), _>(smu::Error::Rejected(0xfc))?;
        applied.borrow_mut().push(ForcedLevel::Low);
        Ok(())
    }));
    assert_eq!(
        rejected.as_mut().poll(&mut cx),
        Poll::Ready(Err(smu::Error::Rejected(0xfc)))
    );
    let mut cancelled = alloc::boxed::Box::pin(run_level_request(&serial, async {
        pending::<()>().await;
        applied.borrow_mut().push(ForcedLevel::Low);
        Ok::<(), smu::Error>(())
    }));
    assert!(cancelled.as_mut().poll(&mut cx).is_pending());
    drop(cancelled);
    assert!(serial.try_lock().is_some());
    assert_eq!(*applied.borrow(), [ForcedLevel::Auto, ForcedLevel::Manual]);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/navi48-power",
    navi48_performance_writes_apply_in_order_and_cancel_without_applying
);

/// A `pp_dpm_*` store needs `manual` (Linux `smu_force_smuclk_levels`):
/// the level the queued level writes leave counts, so `manual` then a pin
/// is accepted before the `manual` task ran; once every level write has
/// finished, the applied level answers again.
fn navi48_pp_dpm_pin_needs_the_level_queued_writes_leave() -> TestResult {
    static QUEUE: crate::amdgpu_dpm_level::PendingLevel =
        crate::amdgpu_dpm_level::PendingLevel::new();
    assert_eq!(QUEUE.level(ForcedLevel::High), ForcedLevel::High);
    let Ok(manual) = QUEUE.push(ForcedLevel::High, ForcedLevel::Manual) else {
        return TestResult::Fail("manual refused");
    };
    assert_eq!(QUEUE.level(ForcedLevel::High), ForcedLevel::Manual);
    let Ok(auto) = QUEUE.push(ForcedLevel::High, ForcedLevel::Auto) else {
        return TestResult::Fail("auto refused");
    };
    // The older write finishing does not end the newer one.
    drop(manual);
    assert_eq!(QUEUE.level(ForcedLevel::Manual), ForcedLevel::Auto);
    drop(auto);
    assert_eq!(QUEUE.level(ForcedLevel::Auto), ForcedLevel::Auto);
    // Without a published owner a pin is ENODEV before the level check,
    // and malformed text is EINVAL before either.
    with_published(|| {
        assert_eq!(
            request_dpm_level("pp_dpm_sclk", "x"),
            Err(FsError::InvalidData)
        );
        assert_eq!(
            request_dpm_level("pp_dpm_sclk", "1"),
            Err(FsError::NoDevice)
        );
        // A live owner at `auto` refuses the pin with EINVAL.
        *SNAPSHOT.lock() = Some(state(Some(limits(true)), Some(304)));
        assert_eq!(
            request_dpm_level("pp_dpm_sclk", "1"),
            Err(FsError::InvalidData)
        );
    });
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/navi48-power",
    navi48_pp_dpm_pin_needs_the_level_queued_writes_leave
);

/// What the IH drain does with a high-threshold thermal event: the
/// monitor's `Ok(true)` raises one delayed software-CTF confirmation
/// (`thermal_alert`), and a second event while it is pending raises no
/// second one. This is the drain → `thermal_alert` link, driven
/// through the production entry point: a full `Service::drain` needs
/// hardware IH rings and a real-MMIO monitor, so no fixture can drive
/// it, and the spawned confirmation itself ends in a poweroff on a
/// confirmed trip, so the test never lets it get there — it bumps
/// `GENERATION` and cancels the slot right after the claim, so the
/// spawned task sees a stale generation and returns before reading
/// metrics. `GENERATION` is left bumped on purpose: restoring it
/// would re-arm the trip.
fn navi48_ih_thermal_event_raises_one_delayed_confirmation() -> TestResult {
    let generation = GENERATION.load(Ordering::Acquire);
    // The drain's `Ok(true)` arm, exactly: one alert per hot episode.
    thermal_alert(118);
    if ALERTS.claim(generation).is_some() {
        return TestResult::Fail("a pending alert must refuse a second claim");
    }
    // A second event while the confirmation is pending raises nothing.
    thermal_alert(118);
    if ALERTS.claim(generation).is_some() {
        return TestResult::Fail("a second thermal event must not raise a second alert");
    }
    // Disarm the spawned confirmation before it can run: it must see a
    // stale generation and return without reading metrics or tripping.
    GENERATION.store(generation.wrapping_add(1).max(1), Ordering::Release);
    ALERTS.cancel();
    if ALERTS.claim(GENERATION.load(Ordering::Acquire)).is_none() {
        return TestResult::Fail("the alert slot must be free again after cancel");
    }
    ALERTS.cancel();
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/navi48-power",
    navi48_ih_thermal_event_raises_one_delayed_confirmation
);
