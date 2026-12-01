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
