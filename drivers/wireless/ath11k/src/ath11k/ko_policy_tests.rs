//! `ath11k.ko` decisions ([`super::ko_policy`]) against Linux. Every
//! expected value names its Linux origin; none is read back from the code
//! under test.

extern crate alloc;

use narf_kernel_test::{kernel_test_in, TestResult};

use super::ko_policy::*;

type R = Result<(), &'static str>;

fn run_test(f: impl FnOnce() -> R) -> TestResult {
    match f() {
        Ok(()) => TestResult::Pass,
        Err(m) => TestResult::Fail(m),
    }
}

macro_rules! ensure {
    ($cond:expr, $msg:expr) => {
        if !$cond {
            return Err($msg);
        }
    };
}

/// A firmware restart disconnects an associated station the way mac80211
/// does for a `support_fw_mac_sequence` chip, and leaves an idle one alone.
fn smoke_ath11k_ko_restart_disconnects_station() -> TestResult {
    run_test(|| {
        let bssid = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let d = restart_disconnect(true, bssid).ok_or("associated STA kept after restart")?;
        // mlme.c:8910-8912: WLAN_REASON_UNSPECIFIED (ieee80211.h: 1), sent
        // by us (tx = true → locally generated), as a deauthentication.
        ensure!(d.reason == 1, "reason is WLAN_REASON_UNSPECIFIED");
        ensure!(!d.from_ap, "locally generated");
        ensure!(d.deauth, "deauthentication, not disassociation");
        ensure!(d.bssid == bssid, "names the AP it left");
        // mac.c:9286: only `arvif->is_up` STA vifs are disconnected.
        ensure!(
            restart_disconnect(false, bssid).is_none(),
            "an unassociated station reports no disconnect"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_ko_restart_disconnects_station
);

/// The module side of `narf_register_device_pm`'s polled protocol
/// (`modules/src/module_pm.rs`: 1 = in progress, 0 / -errno = done).
fn smoke_ath11k_ko_polled_pm_protocol() -> TestResult {
    run_test(|| {
        let op = PolledPm::new();
        let mut started = 0;
        // First call starts the work once and reports it running.
        ensure!(
            op.poll(pm::SUSPEND, || started += 1) == pm::IN_PROGRESS,
            "first suspend call not in progress"
        );
        ensure!(
            op.poll(pm::SUSPEND, || started += 1) == pm::IN_PROGRESS,
            "suspend still running"
        );
        ensure!(started == 1, "work started more than once");
        // Another phase while one runs is -EBUSY (errno-base.h: 16).
        ensure!(
            op.poll(pm::RESUME, || {}) == -16,
            "overlapping phase accepted"
        );
        // A finish for the wrong phase is ignored.
        op.finish(pm::RESUME, 0);
        ensure!(
            op.poll(pm::SUSPEND, || {}) == pm::IN_PROGRESS,
            "wrong-phase finish completed the suspend"
        );
        // The real finish is collected once, then the op is idle again.
        op.finish(pm::SUSPEND, -5);
        ensure!(op.poll(pm::SUSPEND, || {}) == -5, "suspend result lost");
        let mut resumed = 0;
        ensure!(
            op.poll(pm::RESUME, || resumed += 1) == pm::IN_PROGRESS,
            "resume did not start after the suspend was collected"
        );
        ensure!(resumed == 1, "resume work not started");
        op.finish(pm::RESUME, 0);
        ensure!(op.poll(pm::RESUME, || {}) == 0, "resume result lost");
        // Work that finishes inside `start` completes on the same call.
        let op2 = PolledPm::new();
        ensure!(
            op2.poll(pm::SUSPEND, || op2.finish(pm::SUSPEND, 0)) == 0,
            "synchronous completion not collected"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_ko_polled_pm_protocol
);

static WAKES: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

fn counting_waker() -> core::task::Waker {
    use core::task::{RawWaker, RawWakerVTable, Waker};
    fn clone(_: *const ()) -> RawWaker {
        RawWaker::new(core::ptr::null(), &VTABLE)
    }
    fn wake(_: *const ()) {
        WAKES.fetch_add(1, core::sync::atomic::Ordering::AcqRel);
    }
    fn drop(_: *const ()) {}
    static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, wake, wake, drop);
    // SAFETY: the vtable ignores the data pointer.
    unsafe { Waker::from_raw(RawWaker::new(core::ptr::null(), &VTABLE)) }
}

/// The TX pump's doorbell (dp F12): idle means parked, not a 1 ms timer.
fn smoke_ath11k_ko_tx_doorbell() -> TestResult {
    use core::future::Future;
    use core::sync::atomic::Ordering;
    use core::task::{Context, Poll};
    run_test(|| {
        let bell = Doorbell::new();
        let waker = counting_waker();
        let mut cx = Context::from_waker(&waker);
        WAKES.store(0, Ordering::Release);
        // Idle: the wait parks and registers its waker.
        let mut wait = core::pin::pin!(bell.wait());
        ensure!(
            wait.as_mut().poll(&mut cx).is_pending(),
            "idle pump not parked"
        );
        ensure!(WAKES.load(Ordering::Acquire) == 0, "woken without a frame");
        // A queued frame wakes it, and the next poll completes.
        bell.ring();
        ensure!(
            WAKES.load(Ordering::Acquire) == 1,
            "ring did not wake the pump"
        );
        ensure!(
            wait.as_mut().poll(&mut cx) == Poll::Ready(()),
            "rung wait not ready"
        );
        // The ring is consumed: the following wait parks again.
        let mut again = core::pin::pin!(bell.wait());
        ensure!(
            again.as_mut().poll(&mut cx).is_pending(),
            "ring counted twice"
        );
        // A ring before the wait is not lost.
        let bell2 = Doorbell::new();
        bell2.ring();
        let mut early = core::pin::pin!(bell2.wait());
        ensure!(
            early.as_mut().poll(&mut cx) == Poll::Ready(()),
            "early ring lost"
        );
        Ok(())
    })
}
kernel_test_in!("drivers/wireless/ath11k", smoke_ath11k_ko_tx_doorbell);
