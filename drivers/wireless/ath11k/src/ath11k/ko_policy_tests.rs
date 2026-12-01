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
