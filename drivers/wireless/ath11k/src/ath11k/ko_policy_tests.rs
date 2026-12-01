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

/// The module's `SCAN_REQUEST` decode (audit SC-3): the colocated-6 GHz
/// hint and the random source address reach the MAC's scan request. The
/// record is written byte by byte from the host's documented layout
/// (`wireless/src/module_host.rs` `encode_scan_request`).
fn smoke_ath11k_ko_scan_request_flags() -> TestResult {
    run_test(|| {
        let mut rec = alloc::vec![0x01 | 0x02 | 0x04, 1, 1, 0];
        rec.extend_from_slice(&3u16.to_le_bytes());
        rec.extend_from_slice(&0u16.to_le_bytes());
        rec.extend_from_slice(&5955u32.to_le_bytes());
        rec.push(4);
        rec.extend_from_slice(b"narf");
        rec.extend_from_slice(&[0xdd, 0x01, 0x00]);
        let addr = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let mask = [0xff, 0xff, 0xff, 0, 0, 0];
        rec.extend_from_slice(&addr);
        rec.extend_from_slice(&mask);
        let req = decode_scan_request(&rec).ok_or("valid record refused")?;
        ensure!(req.active, "active bit lost");
        ensure!(req.colocated_6ghz, "NL80211_SCAN_FLAG_COLOCATED_6GHZ lost");
        let random = req.random_mac.ok_or("NL80211_SCAN_FLAG_RANDOM_ADDR lost")?;
        ensure!(
            random.addr == addr && random.mask == mask,
            "random addr/mask"
        );
        ensure!(req.frequencies_mhz == [5955], "frequency");
        ensure!(req.ssids.len() == 1 && req.ssids[0] == b"narf", "ssid");
        ensure!(req.extra_ies == [0xdd, 0x01, 0x00], "ies");
        // Without the flag bits: a passive scan with neither.
        let mut plain = rec[..20].to_vec();
        plain[0] = 0;
        let req = decode_scan_request(&plain).ok_or("plain record refused")?;
        ensure!(
            !req.active && !req.colocated_6ghz && req.random_mac.is_none(),
            "absent flags decoded as set"
        );
        // RANDOM_ADDR set but the address truncated: refused.
        let mut short = rec.clone();
        short.truncate(rec.len() - 1);
        ensure!(
            decode_scan_request(&short).is_none(),
            "truncated address accepted"
        );
        ensure!(
            decode_scan_request(&rec[..7]).is_none(),
            "short header accepted"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_ko_scan_request_flags
);

/// A host `SCAN_ABORT` ends the scan in flight (Linux
/// `ath11k_mac_op_cancel_hw_scan` → `ath11k_scan_abort`): the future races
/// the doorbell, and an old ring is cleared when a new scan starts.
fn smoke_ath11k_ko_scan_abort_races_the_scan() -> TestResult {
    use core::future::Future;
    use core::task::{Context, Poll};
    run_test(|| {
        let waker = counting_waker();
        let mut cx = Context::from_waker(&waker);
        let bell = Doorbell::new();
        // Completes when not aborted.
        let mut done = core::pin::pin!(bell.until_rung(async { 7u32 }));
        ensure!(
            done.as_mut().poll(&mut cx) == Poll::Ready(Some(7)),
            "scan result lost"
        );
        // Aborted while pending.
        let mut pending = core::pin::pin!(bell.until_rung(core::future::pending::<u32>()));
        ensure!(
            pending.as_mut().poll(&mut cx).is_pending(),
            "scan not running"
        );
        bell.ring();
        ensure!(
            pending.as_mut().poll(&mut cx) == Poll::Ready(None),
            "abort ignored"
        );
        // A stale abort does not end the next scan.
        bell.ring();
        bell.clear();
        let mut next = core::pin::pin!(bell.until_rung(core::future::pending::<u32>()));
        ensure!(
            next.as_mut().poll(&mut cx).is_pending(),
            "stale abort ended a new scan"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_ko_scan_abort_races_the_scan
);

fn bss(
    bssid: u8,
    ssid: &[u8],
    freq: u32,
    rssi: i8,
    security: narf_wireless::scan::BssSecurity,
) -> narf_wireless::BssInfo {
    narf_wireless::BssInfo {
        bssid: [0x02, 0, 0, 0, 0, bssid],
        ssid: ssid.to_vec(),
        frequency_mhz: freq,
        channel: 0,
        rssi,
        security,
    }
}

/// `CONNECT` without a BSSID (audit M-2), against cfg80211's
/// `__cfg80211_get_bss` filters: SSID, the requested channel, the security
/// the in-driver SME will run (a WPA2/WPA3 transition AP serves SAE).
fn smoke_ath11k_ko_select_bss() -> TestResult {
    use narf_wireless::scan::BssSecurity::*;
    run_test(|| {
        let scan = [
            bss(1, b"lab", 2437, -40, Wpa2),
            bss(2, b"narf", 2437, -70, Wpa2),
            bss(3, b"narf", 5180, -50, Wpa2),
            bss(4, b"narf", 5955, -45, Wpa3),
            bss(5, b"narf", 2412, -30, Open),
        ];
        // Only bssid 3 offers SAE among the WPA2-classified entries.
        let sae = |b: &narf_wireless::BssInfo| b.bssid[5] == 3;
        let id = |r: Option<([u8; 6], u32)>| r.map(|(b, f)| (b[5], f));
        ensure!(
            id(select_bss(&scan, b"narf", 0, ConnSecurity::Psk, sae)) == Some((3, 5180)),
            "PSK: strongest WPA2 match, never the SAE-only or open BSS"
        );
        ensure!(
            id(select_bss(&scan, b"narf", 0, ConnSecurity::Sae, sae)) == Some((4, 5955)),
            "SAE: strongest of SAE-only and transition"
        );
        ensure!(
            id(select_bss(&scan, b"narf", 5180, ConnSecurity::Sae, sae)) == Some((3, 5180)),
            "SAE on 5180 takes the transition AP there"
        );
        ensure!(
            id(select_bss(&scan, b"narf", 2437, ConnSecurity::Psk, sae)) == Some((2, 2437)),
            "requested channel restricts the match"
        );
        ensure!(
            id(select_bss(&scan, b"narf", 0, ConnSecurity::Open, sae)) == Some((5, 2412)),
            "open connect takes the open BSS"
        );
        ensure!(
            select_bss(&scan, b"narf", 2437, ConnSecurity::Sae, sae).is_none(),
            "no SAE BSS on 2437"
        );
        ensure!(
            select_bss(&scan, b"none", 0, ConnSecurity::Psk, sae).is_none(),
            "unknown SSID matched"
        );
        // net/wireless/scan.c:78: 30 * HZ.
        ensure!(SCAN_RESULT_EXPIRE_MS == 30_000, "scan result expiry");
        Ok(())
    })
}
kernel_test_in!("drivers/wireless/ath11k", smoke_ath11k_ko_select_bss);
