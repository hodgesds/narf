// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Runtime-PM core and PCI-layer kernel tests (`power/runtime`). Time is a
//! fake clock ([`ManualEnv`]); nothing waits on wall-clock deadlines.

extern crate alloc;

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use core::task::{Context, Poll, Waker};
use narf_lib::tcb_arena::TcbArc;

use narf_bus::pci::{PciError, PciPowerState};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use crate::runtime_pm::{
    ManualEnv, RpmEnv, RpmError, RpmFuture, RpmOk, RpmStatus, RuntimePmDevice, RuntimePmOps,
};
use crate::runtime_pm_pci::{register_with_io, GatedPlatformPm, PciPlatformPm, PciPmIo, PciTarget};

fn run<T>(f: impl Future<Output = T>) -> T {
    narf_scheduler::block_on_spin(f)
}

type Log = Arc<IrqSafeSpinLock<Vec<String>>>;
fn new_log() -> Log {
    Arc::new(IrqSafeSpinLock::new(Vec::new()))
}
fn log(l: &Log, s: &str) {
    l.lock().push(String::from(s));
}
fn taken(l: &Log) -> Vec<String> {
    core::mem::take(&mut *l.lock())
}

const OK: u8 = 0;
const BUSY: u8 = 1;
const FAIL: u8 = 2;
const PEND: u8 = 3;
fn outcome(mode: &AtomicU8) -> Result<(), RpmError> {
    match mode.load(Ordering::Acquire) {
        BUSY => Err(RpmError::Busy),
        FAIL => Err(RpmError::Failed),
        _ => Ok(()),
    }
}

/// Never ready: models a callback whose hardware wait never completes.
struct Forever;
impl Future for Forever {
    type Output = ();
    fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<()> {
        Poll::Pending
    }
}

struct Ops {
    name: &'static str,
    log: Log,
    suspend: AtomicU8,
    resume: AtomicU8,
    idle: AtomicU8,
}
impl Ops {
    fn new(name: &'static str, log: &Log) -> TcbArc<Self> {
        TcbArc::new(Self {
            name,
            log: log.clone(),
            suspend: AtomicU8::new(OK),
            resume: AtomicU8::new(OK),
            idle: AtomicU8::new(OK),
        })
    }
    fn event(&self, what: &str) {
        let mut s = String::from(self.name);
        s.push(':');
        s.push_str(what);
        self.log.lock().push(s);
    }
}
impl RuntimePmOps for Ops {
    fn runtime_suspend(&self) -> RpmFuture<'_> {
        Box::pin(async move {
            self.event("suspend");
            if self.suspend.load(Ordering::Acquire) == PEND {
                Forever.await;
            }
            outcome(&self.suspend)
        })
    }
    fn runtime_resume(&self) -> RpmFuture<'_> {
        Box::pin(async move {
            self.event("resume");
            outcome(&self.resume)
        })
    }
    fn runtime_idle(&self) -> RpmFuture<'_> {
        Box::pin(async move {
            self.event("idle");
            outcome(&self.idle)
        })
    }
}

/// An active, enabled device with the probe reference dropped and runtime
/// PM allowed (no autosuspend unless the test sets it).
fn device(
    name: &'static str,
    log: &Log,
    parent: Option<TcbArc<RuntimePmDevice>>,
    env: &TcbArc<ManualEnv>,
) -> (TcbArc<RuntimePmDevice>, TcbArc<Ops>) {
    let ops = Ops::new(name, log);
    let env: TcbArc<dyn RpmEnv> = env.clone();
    let dev = RuntimePmDevice::new(name, Some(ops.clone()), parent, env);
    dev.set_active().unwrap();
    dev.enable();
    (dev, ops)
}

fn runtime_pm_autosuspend_follows_last_busy() -> TestResult {
    let env = ManualEnv::new();
    let l = new_log();
    let (dev, _ops) = device("gpu", &l, None, &env);
    // Configure under a reference (amdgpu's probe holds one), then drop it.
    dev.get_noresume();
    run(dev.set_autosuspend_delay(5000));
    run(dev.use_autosuspend(true));
    if dev.put_autosuspend() != Ok(RpmOk::Queued) {
        return TestResult::Fail("put_autosuspend did not arm the timer");
    }
    run(env.run_pending());
    if dev.status() != RpmStatus::Active || dev.state().timer_expires_ns != 5_000_000_000 {
        return TestResult::Fail("autosuspend did not arm at last_busy + delay");
    }
    // An access at 4.9 s: get_sync on an active device, put_autosuspend.
    env.advance_ms(4900);
    if run(dev.get_sync()) != Ok(RpmOk::Already) || dev.put_autosuspend() != Ok(RpmOk::Queued) {
        return TestResult::Fail("get_sync/put_autosuspend on an active device");
    }
    env.advance_ms(100); // 5.0 s: the first timer fires and re-arms for 9.9 s.
    run(env.run_pending());
    if dev.status() != RpmStatus::Active || dev.state().timer_expires_ns != 9_900_000_000 {
        return TestResult::Fail("mark_last_busy did not postpone the autosuspend");
    }
    env.advance_ms(4899);
    run(env.run_pending());
    if dev.status() != RpmStatus::Active {
        return TestResult::Fail("suspended before the delay expired");
    }
    env.advance_ms(1);
    run(env.run_pending());
    let st = dev.state();
    if st.status != RpmStatus::Suspended || st.suspends != 1 || taken(&l) != ["gpu:suspend"] {
        return TestResult::Fail("did not autosuspend exactly once at the expiry");
    }
    TestResult::Pass
}
kernel_test_in!("power/runtime", runtime_pm_autosuspend_follows_last_busy);

/// `pm_runtime_barrier`: a pending resume is carried out, everything else is
/// dropped, and runtime PM goes on.
fn runtime_pm_barrier_settles_what_is_pending() -> TestResult {
    let env = ManualEnv::new();
    let l = new_log();
    let (dev, _ops) = device("i2c", &l, None, &env);
    let _ = dev.request_idle();
    dev.get_noresume();
    run(dev.barrier());
    dev.put_noidle();
    run(env.run_pending());
    if dev.status() != RpmStatus::Active || !taken(&l).is_empty() {
        return TestResult::Fail("a pending idle check outlived the barrier");
    }
    if run(dev.suspend()) != Ok(RpmOk::Done) || dev.request_resume() != Ok(RpmOk::Queued) {
        return TestResult::Fail("the barrier left runtime PM disabled");
    }
    run(dev.barrier());
    if dev.status() != RpmStatus::Active || dev.state().disable_depth != 0 {
        return TestResult::Fail("the barrier did not carry out a pending resume");
    }
    TestResult::Pass
}
kernel_test_in!("power/runtime", runtime_pm_barrier_settles_what_is_pending);

fn runtime_pm_resume_on_access_and_usage_counts() -> TestResult {
    let env = ManualEnv::new();
    let l = new_log();
    let (dev, _ops) = device("gpu", &l, None, &env);
    if run(dev.suspend()) != Ok(RpmOk::Done) || dev.status() != RpmStatus::Suspended {
        return TestResult::Fail("synchronous suspend of an idle device");
    }
    // Two users: the device stays up until both have put.
    if run(dev.get_sync()) != Ok(RpmOk::Done) || run(dev.get_sync()) != Ok(RpmOk::Already) {
        return TestResult::Fail("get_sync did not resume exactly once");
    }
    if dev.put() != Ok(RpmOk::Done) {
        return TestResult::Fail("first put");
    }
    run(env.run_pending());
    if dev.status() != RpmStatus::Active || dev.state().usage_count != 1 {
        return TestResult::Fail("suspended while a user held a reference");
    }
    if run(dev.suspend()) != Err(RpmError::Again) {
        return TestResult::Fail("suspend with a usage reference must be EAGAIN");
    }
    let _ = dev.put();
    run(env.run_pending());
    if dev.status() != RpmStatus::Suspended {
        return TestResult::Fail("last put did not idle-suspend");
    }
    if dev.put() != Err(RpmError::Invalid) || dev.state().usage_count != 0 {
        return TestResult::Fail("usage-count underflow accepted");
    }
    if taken(&l) != ["gpu:suspend", "gpu:resume", "gpu:idle", "gpu:suspend"] {
        return TestResult::Fail("callback order");
    }
    // pm_runtime_get_if_active never wakes.
    if dev.get_if_active() != Ok(false) {
        return TestResult::Fail("get_if_active took a reference on a suspended device");
    }
    // pm_runtime_get: reference plus an asynchronous resume.
    if dev.get() != Ok(RpmOk::Queued) || dev.status() != RpmStatus::Suspended {
        return TestResult::Fail("pm_runtime_get resumed synchronously");
    }
    run(env.run_pending());
    if dev.status() != RpmStatus::Active || dev.get_if_active() != Ok(true) {
        return TestResult::Fail("queued resume did not run");
    }
    TestResult::Pass
}
kernel_test_in!(
    "power/runtime",
    runtime_pm_resume_on_access_and_usage_counts
);

fn runtime_pm_parent_child_ordering() -> TestResult {
    let env = ManualEnv::new();
    let l = new_log();
    let (bridge, _) = device("bridge", &l, None, &env);
    let (gpu, _) = device("gpu", &l, Some(bridge.clone()), &env);
    if bridge.state().child_count != 1 {
        return TestResult::Fail("an active child is not counted");
    }
    if run(bridge.suspend()) != Err(RpmError::Busy) {
        return TestResult::Fail("parent suspended under an active child");
    }
    // The child's suspend queues the parent's idle check.
    let _ = run(gpu.suspend());
    run(env.run_pending());
    if gpu.status() != RpmStatus::Suspended || bridge.status() != RpmStatus::Suspended {
        return TestResult::Fail("parent did not follow its last child down");
    }
    // Resuming the child resumes the parent first.
    let _ = run(gpu.get_sync());
    if bridge.status() != RpmStatus::Active || bridge.state().child_count != 1 {
        return TestResult::Fail("parent not active and counting after child resume");
    }
    if taken(&l)
        != [
            "gpu:suspend",
            "bridge:idle",
            "bridge:suspend",
            "bridge:resume",
            "gpu:resume",
        ]
    {
        return TestResult::Fail("child suspends before parent; parent resumes before child");
    }
    // A child that cannot resume its parent fails with EBUSY.
    let _ = gpu.put();
    run(env.run_pending());
    let (bridge2, bops) = device("b2", &l, None, &env);
    let (gpu2, _) = device("g2", &l, Some(bridge2.clone()), &env);
    let _ = run(gpu2.suspend());
    run(env.run_pending());
    bops.resume.store(BUSY, Ordering::Release);
    if run(gpu2.get_sync()) != Err(RpmError::Busy) || gpu2.status() != RpmStatus::Suspended {
        return TestResult::Fail("child resumed under a suspended parent");
    }
    if bridge2.state().usage_count != 0 {
        return TestResult::Fail("failed child resume leaked the parent reference");
    }
    TestResult::Pass
}
kernel_test_in!("power/runtime", runtime_pm_parent_child_ordering);

fn runtime_pm_callback_failures() -> TestResult {
    let env = ManualEnv::new();
    let l = new_log();
    let (dev, ops) = device("gpu", &l, None, &env);
    // runtime_idle refusing: no suspend.
    ops.idle.store(BUSY, Ordering::Release);
    if run(dev.idle()) != Err(RpmError::Busy) || dev.status() != RpmStatus::Active {
        return TestResult::Fail("refusing runtime_idle still suspended");
    }
    ops.idle.store(OK, Ordering::Release);
    // A transient suspend refusal keeps runtime PM usable.
    ops.suspend.store(BUSY, Ordering::Release);
    if run(dev.suspend()) != Err(RpmError::Busy)
        || dev.status() != RpmStatus::Active
        || dev.state().runtime_error.is_some()
    {
        return TestResult::Fail("EBUSY from runtime_suspend must be transient");
    }
    // A hard failure is sticky until the state is re-established.
    ops.suspend.store(FAIL, Ordering::Release);
    if run(dev.suspend()) != Err(RpmError::Failed)
        || dev.state().runtime_error != Some(RpmError::Failed)
        || run(dev.get_sync()) != Err(RpmError::Invalid)
    {
        return TestResult::Fail("hard suspend failure not sticky");
    }
    let _ = dev.put();
    run(dev.disable());
    if dev.set_active().is_err() || dev.state().runtime_error.is_some() {
        return TestResult::Fail("set_active while disabled did not clear the error");
    }
    if run(dev.suspend()) != Err(RpmError::Access) {
        return TestResult::Fail("disabled device suspended");
    }
    dev.enable();
    ops.suspend.store(OK, Ordering::Release);
    let _ = run(dev.suspend());
    // Resume failure: stays suspended with the error recorded.
    ops.resume.store(FAIL, Ordering::Release);
    if run(dev.get_sync()) != Err(RpmError::Failed)
        || dev.status() != RpmStatus::Suspended
        || run(dev.resume()) != Err(RpmError::Invalid)
    {
        return TestResult::Fail("resume failure");
    }
    TestResult::Pass
}
kernel_test_in!("power/runtime", runtime_pm_callback_failures);

fn runtime_pm_forbid_allow_and_cancellation() -> TestResult {
    let env = ManualEnv::new();
    let l = new_log();
    let (dev, ops) = device("gpu", &l, None, &env);
    let _ = run(dev.forbid());
    if run(dev.suspend()) != Err(RpmError::Again) {
        return TestResult::Fail("forbidden device suspended");
    }
    dev.allow();
    run(env.run_pending());
    if dev.status() != RpmStatus::Suspended {
        return TestResult::Fail("allow did not idle-suspend");
    }
    let _ = run(dev.forbid());
    if dev.status() != RpmStatus::Active {
        return TestResult::Fail("forbid did not resume");
    }
    // Cancel a suspend whose callback never completes. allow() queues an
    // idle check that this test never runs.
    dev.allow();
    ops.suspend.store(PEND, Ordering::Release);
    {
        let mut f = core::pin::pin!(dev.suspend());
        if f.as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_ready()
        {
            return TestResult::Fail("pending callback completed");
        }
    }
    let st = dev.state();
    if st.runtime_error != Some(RpmError::Cancelled) || st.status != RpmStatus::Suspending {
        return TestResult::Fail("cancelled transition not recorded");
    }
    if run(dev.get_sync()) != Err(RpmError::Invalid) {
        return TestResult::Fail("transition after cancellation must fail");
    }
    TestResult::Pass
}
kernel_test_in!("power/runtime", runtime_pm_forbid_allow_and_cancellation);

/// PCI function model: PMCSR, saved state and the order of operations.
struct PciModel {
    log: Log,
    state: IrqSafeSpinLock<Option<PciPowerState>>,
    gone_after_suspend: AtomicBool,
    fail_save: AtomicBool,
}
impl PciPmIo for PciModel {
    fn power_state(&self) -> Result<Option<PciPowerState>, PciError> {
        Ok(*self.state.lock())
    }
    fn set_power_state(&self, state: PciPowerState) -> Result<(), PciError> {
        log(
            &self.log,
            if state == PciPowerState::D0 {
                "pci:D0"
            } else {
                "pci:D3hot"
            },
        );
        *self.state.lock() =
            if state != PciPowerState::D0 && self.gone_after_suspend.load(Ordering::Acquire) {
                None
            } else {
                Some(state)
            };
        Ok(())
    }
    fn save_state(&self) -> Result<(), PciError> {
        if self.fail_save.load(Ordering::Acquire) {
            return Err(PciError::BadOffset);
        }
        log(&self.log, "pci:save");
        Ok(())
    }
    fn restore_state(&self) -> Result<(), PciError> {
        log(&self.log, "pci:restore");
        Ok(())
    }
    fn delay_ms(&self, ms: u64) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        log(
            &self.log,
            if ms == 10 {
                "pci:delay10"
            } else {
                "pci:delay?"
            },
        );
        Box::pin(async {})
    }
}
struct Platform(Log);
impl PciPlatformPm for Platform {
    fn d3cold_supported(&self) -> bool {
        true
    }
    fn power_off(&self) -> Pin<Box<dyn Future<Output = Result<(), PciError>> + Send + '_>> {
        log(&self.0, "plat:off");
        Box::pin(async { Ok(()) })
    }
    fn power_on(&self) -> Pin<Box<dyn Future<Output = Result<(), PciError>> + Send + '_>> {
        log(&self.0, "plat:on");
        Box::pin(async { Ok(()) })
    }
}

fn runtime_pm_pci_d3_and_state_save() -> TestResult {
    for d3cold in [false, true] {
        let env = ManualEnv::new();
        let l = new_log();
        let model = Arc::new(PciModel {
            log: l.clone(),
            state: IrqSafeSpinLock::new(Some(PciPowerState::D0)),
            gone_after_suspend: AtomicBool::new(false),
            fail_save: AtomicBool::new(false),
        });
        let driver = Ops::new("drv", &l);
        let platform: Option<TcbArc<dyn PciPlatformPm>> =
            d3cold.then(|| TcbArc::new(Platform(l.clone())) as TcbArc<dyn PciPlatformPm>);
        let env_dyn: TcbArc<dyn RpmEnv> = env.clone();
        let node = register_with_io(
            "gpu",
            model.clone(),
            driver.clone(),
            platform,
            None,
            env_dyn,
        )
        .unwrap();
        // amdgpu probe: allow + put_autosuspend after configuring autosuspend.
        run(node.device.use_autosuspend(true));
        run(node.device.set_autosuspend_delay(5000));
        node.device.allow();
        let _ = node.device.put_autosuspend();
        env.advance_ms(5000);
        run(env.run_pending());
        let want_down: &[&str] = if d3cold {
            &[
                "drv:suspend",
                "pci:save",
                "pci:D3hot",
                "pci:delay10",
                "plat:off",
            ]
        } else {
            &["drv:suspend", "pci:save", "pci:D3hot", "pci:delay10"]
        };
        let target = if d3cold {
            PciTarget::D3Cold
        } else {
            PciTarget::D3Hot
        };
        if taken(&l) != want_down || node.pci.current() != target {
            return TestResult::Fail("pci_pm_runtime_suspend order or target state");
        }
        let _ = run(node.device.get_sync());
        let want_up: &[&str] = if d3cold {
            &[
                "plat:on",
                "pci:D0",
                "pci:delay10",
                "pci:restore",
                "drv:resume",
            ]
        } else {
            &["pci:D0", "pci:delay10", "pci:restore", "drv:resume"]
        };
        if taken(&l) != want_up || node.pci.current() != PciTarget::D0 {
            return TestResult::Fail("pci_pm_runtime_resume order");
        }
    }
    TestResult::Pass
}
kernel_test_in!("power/runtime", runtime_pm_pci_d3_and_state_save);

/// A platform half that can remove power (`_PR3` resources present).
struct WakePlatform {
    log: Log,
    supported: AtomicBool,
}
impl crate::pci_pm::PciPlatformWake for WakePlatform {
    fn set_wakeup(&self, _enable: bool) -> i32 {
        0
    }
    fn set_power_state(&self, state: crate::pci_pm::PciState) -> i32 {
        log(
            &self.log,
            match state {
                crate::pci_pm::PciState::D3Cold => "plat:off",
                crate::pci_pm::PciState::D0 => "plat:on",
                _ => "plat:other",
            },
        );
        0
    }
    fn d3cold_supported(&self) -> bool {
        self.supported.load(Ordering::Acquire)
    }
    fn pr3_present(&self) -> Option<bool> {
        Some(self.supported.load(Ordering::Acquire))
    }
}

fn runtime_pm_pci_gated_platform_selects_d3cold_only_when_allowed() -> TestResult {
    // (gate open, platform supports, parks to D3cold)
    for (gate, supported, cold) in [
        (false, true, false),
        (true, false, false),
        (true, true, true),
    ] {
        let env = ManualEnv::new();
        let l = new_log();
        let model = Arc::new(PciModel {
            log: l.clone(),
            state: IrqSafeSpinLock::new(Some(PciPowerState::D0)),
            gone_after_suspend: AtomicBool::new(false),
            fail_save: AtomicBool::new(false),
        });
        let wake = TcbArc::new(WakePlatform {
            log: l.clone(),
            supported: AtomicBool::new(supported),
        });
        let platform = GatedPlatformPm::new(wake);
        platform.set_allowed(gate);
        if platform.platform_d3cold_supported() != supported
            || platform.pr3_present() != Some(supported)
        {
            return TestResult::Fail("gated platform misreported its platform half");
        }
        let driver = Ops::new("drv", &l);
        let env_dyn: TcbArc<dyn RpmEnv> = env.clone();
        let node = register_with_io(
            "gpu",
            model.clone(),
            driver.clone(),
            Some(platform.clone() as TcbArc<dyn PciPlatformPm>),
            None,
            env_dyn,
        )
        .unwrap();
        node.device.allow();
        node.device.put_noidle();
        if run(node.device.suspend()).is_err() {
            return TestResult::Fail("gated park refused");
        }
        let want = if cold {
            PciTarget::D3Cold
        } else {
            PciTarget::D3Hot
        };
        if node.pci.current() != want {
            return TestResult::Fail("gate/platform combination selected the wrong D-state");
        }
        let down = taken(&l);
        if down.iter().any(|e| e == "plat:off") != cold {
            return TestResult::Fail("power was removed without a proven, allowed route");
        }
        // Resume powers back on only from D3cold, before D0.
        let _ = run(node.device.get_sync());
        let up = taken(&l);
        if up.iter().any(|e| e == "plat:on") != cold || node.pci.current() != PciTarget::D0 {
            return TestResult::Fail("resume did not restore platform power exactly from D3cold");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "power/runtime",
    runtime_pm_pci_gated_platform_selects_d3cold_only_when_allowed
);

fn runtime_pm_pci_failures() -> TestResult {
    let env = ManualEnv::new();
    let l = new_log();
    let model = Arc::new(PciModel {
        log: l.clone(),
        state: IrqSafeSpinLock::new(Some(PciPowerState::D0)),
        gone_after_suspend: AtomicBool::new(false),
        fail_save: AtomicBool::new(false),
    });
    let driver = Ops::new("drv", &l);
    let env_dyn: TcbArc<dyn RpmEnv> = env.clone();
    let node = register_with_io("gpu", model.clone(), driver.clone(), None, None, env_dyn).unwrap();
    node.device.allow();
    node.device.put_noidle();
    // Driver refusal: no state save, no D3.
    driver.suspend.store(BUSY, Ordering::Release);
    if run(node.device.suspend()) != Err(RpmError::Busy)
        || taken(&l) != ["drv:suspend"]
        || node.pci.current() != PciTarget::D0
    {
        return TestResult::Fail("refused driver suspend touched PCI state");
    }
    driver.suspend.store(OK, Ordering::Release);
    // The function vanishing while suspended fails the resume (the
    // device-gone check of amdgpu_pmops_runtime_resume).
    model.gone_after_suspend.store(true, Ordering::Release);
    let _ = run(node.device.suspend());
    let _ = taken(&l);
    if run(node.device.get_sync()) != Err(RpmError::Failed)
        || node.device.status() != RpmStatus::Suspended
        || taken(&l).iter().any(|e| e == "drv:resume")
    {
        return TestResult::Fail("resume of a vanished function reached the driver");
    }
    TestResult::Pass
}
kernel_test_in!("power/runtime", runtime_pm_pci_failures);

fn runtime_pm_accounting_stale_sample_cannot_recount_an_interval() -> TestResult {
    struct Clock(core::sync::atomic::AtomicU64);
    impl RpmEnv for Clock {
        fn now_ns(&self) -> u64 {
            self.0.load(Ordering::Acquire)
        }
        fn queue_work(&self, _: TcbArc<RuntimePmDevice>) {}
        fn arm_timer(&self, _: TcbArc<RuntimePmDevice>, _: u64) {}
    }
    let clock = TcbArc::new(Clock(core::sync::atomic::AtomicU64::new(0)));
    let device = RuntimePmDevice::new("accounting-order", None, None, clock.clone());
    device.set_active().unwrap();
    device.enable();
    clock.0.store(101, Ordering::Release);
    assert_eq!(device.state().active_time_ns, 101);
    // Model a CPU that sampled before the newer CPU took the state lock.
    clock.0.store(100, Ordering::Release);
    assert_eq!(device.state().active_time_ns, 101);
    clock.0.store(102, Ordering::Release);
    let state = device.state();
    assert_eq!((state.active_time_ns, state.suspended_time_ns), (102, 0));
    TestResult::Pass
}
kernel_test_in!(
    "power/runtime",
    runtime_pm_accounting_stale_sample_cannot_recount_an_interval
);

/// The runtime-PM owner of a PCI function feeding its system-sleep PCI
/// state (`runtime_pm_pci::link_pci_dev_pm`): runtime suspend arms PME
/// through `pci_finish_runtime_suspend`'s `__pci_enable_wake(dev, target,
/// pci_dev_run_wake(dev))`, so the function joins the PME poll list and
/// counts as `pm_runtime_suspended`; a PME the scan finds
/// (`pci_pme_list_scan` → `pci_pme_wakeup` → `pci_check_pme_status`, which
/// acks PME_Status and clears PME_En) queues the owner's resume
/// (`pm_request_resume`), and the resume disarms PME
/// (`pci_pm_runtime_resume`'s `pci_enable_wake(dev, PCI_D0, false)`) and
/// leaves the list.
///
/// A successful `rpm_resume` ends with `rpm_idle(dev, RPM_ASYNC)`, and
/// `rpm_idle` suspends again unless the driver's `runtime_idle` refuses
/// (`retval ? retval : rpm_suspend(dev, rpmflags | RPM_AUTO)`). So with
/// the driver busy the function stays active and disarmed; with the driver
/// idle a PME's resume is followed by a new suspend that re-arms PME.
fn runtime_pm_pci_owner_feeds_the_pme_poll_list() -> TestResult {
    use crate::pci_pm::{PciDevPm, PciSleepIo, PciState};
    use narf_bus::{BusAddr, BusDevice, BusDeviceCap, BusKind, DeviceId, PcieAddr};
    use narf_capabilities::{Cap, Write};
    /// PMCSR with a W1C PME_Status, PMC: PME from D0 and D3hot.
    struct Sleep(IrqSafeSpinLock<u16>);
    impl PciSleepIo for Sleep {
        fn pmc(&self) -> Option<u16> {
            Some(0b01001 << 11 | 3)
        }
        fn read_pmcsr(&self) -> u16 {
            *self.0.lock()
        }
        fn write_pmcsr(&self, v: u16) {
            let mut reg = self.0.lock();
            let status = *reg & 0x8000 & !(v & 0x8000);
            *reg = (v & !0x8008) | status;
        }
        fn save_state(&self) -> Result<(), PciError> {
            Ok(())
        }
        fn restore_state(&self) -> Result<(), PciError> {
            Ok(())
        }
        fn delay_us(&self, _: u64) {}
    }
    let addr = PcieAddr::new(0x7f52, 3, 1, 0);
    let device = BusDevice {
        addr: BusAddr::Pcie(addr),
        id: DeviceId {
            vendor: 0x1d6a,
            device: 0x04c0,
            class: 0x020000,
            subsystem_vendor: 0,
            subsystem_id: 0,
        },
        kind: BusKind::Pcie {
            addr,
            cfg_phys: narf_memory::PhysAddr::new(0),
        },
    };
    let cap = Cap::<BusDeviceCap, Write>::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)");
    let sleep = TcbArc::new(Sleep(IrqSafeSpinLock::new(0)));
    let io: TcbArc<dyn PciSleepIo> = sleep.clone();
    let dev_pm = PciDevPm::with_io(cap, device, io, None, true);
    let env = ManualEnv::new();
    let l = new_log();
    let model = Arc::new(PciModel {
        log: l.clone(),
        state: IrqSafeSpinLock::new(Some(PciPowerState::D0)),
        gone_after_suspend: AtomicBool::new(false),
        fail_save: AtomicBool::new(false),
    });
    let driver = Ops::new("drv", &l);
    let env_dyn: TcbArc<dyn RpmEnv> = env.clone();
    let Ok(node) = register_with_io("nic", model, driver.clone(), None, None, env_dyn) else {
        return TestResult::Fail("runtime PM registration");
    };
    crate::runtime_pm_pci::link_pci_dev_pm(&node, Some(&dev_pm));
    crate::pci_pm::__test_hold_pme_work(true);
    // The driver's callbacks only (the log also has the PCI model's accesses).
    let driver_events = |l: &Log| {
        taken(l)
            .into_iter()
            .filter(|e| e.starts_with("drv:"))
            .collect::<Vec<_>>()
    };
    let r = (|| {
        node.device.allow();
        node.device.put_noidle();
        if run(node.device.suspend()) != Ok(RpmOk::Done) {
            return Err("runtime suspend failed");
        }
        if !dev_pm.pm_runtime_suspended()
            || !dev_pm.on_pme_list()
            || !dev_pm.wakeup_prepared()
            || dev_pm.current_state() != PciState::D3Hot
        {
            return Err("pci_finish_runtime_suspend must arm PME and join the poll list");
        }
        // A PME latched in D3hot: the scan finds it and queues the resume.
        // The driver's runtime_idle refuses (-EBUSY), so the idle that
        // rpm_resume queues leaves the function active.
        driver.idle.store(BUSY, Ordering::Release);
        let _ = taken(&l);
        *sleep.0.lock() = 0x8103;
        let _ = crate::pci_pm::pci_pme_list_scan();
        let _ = run(env.run_pending());
        let pmcsr = *sleep.0.lock();
        if driver_events(&l) != ["drv:resume", "drv:idle"]
            || node.device.status() != RpmStatus::Active
            || dev_pm.pm_runtime_suspended()
            || dev_pm.on_pme_list()
            || dev_pm.wakeup_prepared()
            || dev_pm.current_state() != PciState::D0
            || pmcsr != 0x0003
        {
            return Err("a polled PME must resume the owner and disarm PME");
        }
        // The driver idle again: pm_runtime_idle suspends and re-arms PME.
        driver.idle.store(OK, Ordering::Release);
        if run(node.device.idle()).is_err()
            || node.device.status() != RpmStatus::Suspended
            || !dev_pm.on_pme_list()
            || !dev_pm.wakeup_prepared()
        {
            return Err("pm_runtime_idle must suspend the owner and re-arm PME");
        }
        // The next PME: resume, then rpm_idle(dev, RPM_ASYNC) suspends the
        // function again, so PME is armed and polled once more.
        let _ = taken(&l);
        *sleep.0.lock() |= 0x8000;
        let _ = crate::pci_pm::pci_pme_list_scan();
        let _ = run(env.run_pending());
        let pmcsr = *sleep.0.lock();
        if driver_events(&l) != ["drv:resume", "drv:idle", "drv:suspend"]
            || node.device.status() != RpmStatus::Suspended
            || !dev_pm.pm_runtime_suspended()
            || !dev_pm.on_pme_list()
            || !dev_pm.wakeup_prepared()
            || dev_pm.current_state() != PciState::D3Hot
            || pmcsr != 0x0103
        {
            return Err("rpm_resume's rpm_idle(dev, RPM_ASYNC) must suspend again and re-arm PME");
        }
        Ok(())
    })();
    // Leave the poll list before the poll work is released.
    dev_pm.pci_pme_active(false);
    crate::runtime_pm_pci::link_pci_dev_pm(&node, None);
    crate::pci_pm::__test_hold_pme_work(false);
    let _ = narf_bus::wakeup::device_set_wakeup_capable(&cap, &device, false);
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!(
    "power/runtime",
    runtime_pm_pci_owner_feeds_the_pme_poll_list
);
