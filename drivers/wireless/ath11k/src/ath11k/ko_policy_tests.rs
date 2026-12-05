// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/ath/ath11k/. See LICENSES.md.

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

/// The userspace-supplicant records (audit SEC-2) round-trip from the WIFI
/// host's encoders (`narf_wireless::module_host`) through the module's
/// decoders, so the two sides of `FLAG_EXTERNAL_SME` agree byte for byte.
fn smoke_ath11k_ko_external_sme_wire() -> TestResult {
    use narf_wireless::module_host as host;
    use narf_wireless::{
        AssociateRequest, ControlPort, ExternalSecurity, KeyParams, SecurityConfig,
    };
    run_test(|| {
        let ext = ExternalSecurity {
            use_mfp: true,
            privacy: true,
            control_port: ControlPort {
                enabled: true,
                ethertype: 0x888e,
                no_encrypt: true,
                over_nl80211: true,
                no_preauth: false,
            },
        };
        let rec = host::encode_external_security(&ext);
        ensure!(
            ext_sme::decode_external_security(&rec) == Some(ext),
            "external security record"
        );
        // Not a 0/1 flag: refused.
        let mut bad = rec;
        bad[0] = 2;
        ensure!(
            ext_sme::decode_external_security(&bad).is_none(),
            "flag 2 accepted"
        );
        // A whole CONNECT: the host refuses External without the flag and
        // carries it with FLAG_EXTERNAL_SME as SECURITY_EXTERNAL (3).
        let req = AssociateRequest {
            bssid: [0x02, 1, 2, 3, 4, 5],
            ssid: b"corp".to_vec(),
            frequency_mhz: 5180,
            channel: 36,
            security: SecurityConfig::External(ext),
            ie: alloc::vec![0x30, 0x02, 0x01, 0x00],
        };
        ensure!(
            host::encode_connect(&req, host::FLAG_PSK_OFFLOAD | host::FLAG_SAE_OFFLOAD).is_err(),
            "External sent to a module without FLAG_EXTERNAL_SME"
        );
        let connect = host::encode_connect(&req, host::FLAG_EXTERNAL_SME)
            .map_err(|_| "External CONNECT refused with the flag")?;
        ensure!(connect[6] == host::SECURITY_EXTERNAL, "security selector");
        ensure!(connect[connect.len() - 8..] == rec, "secret is the record");
        // ADD_KEY: a CCMP PTK with its RSC.
        let key = KeyParams {
            idx: 0,
            pairwise: true,
            peer: Some([0x02, 1, 2, 3, 4, 5]),
            cipher: narf_wireless::CIPHER_SUITE_CCMP,
            key: alloc::vec![0x11; 16],
            seq: alloc::vec![1, 0, 0, 0, 0, 0],
            default_mgmt: false,
        };
        let add = host::encode_add_key(&key).map_err(|_| "ADD_KEY refused")?;
        ensure!(
            ext_sme::decode_add_key(&add) == Some(key.clone()),
            "ADD_KEY round trip"
        );
        ensure!(
            ext_sme::decode_add_key(&add[..add.len() - 1]).is_none(),
            "short ADD_KEY"
        );
        // CONTROL_PORT_RX from a received EAPOL frame: src, BE proto,
        // unencrypted = !decrypted, then the PDU.
        let mut eth = alloc::vec![0x02, 0, 0, 0, 0, 9, 0x02, 1, 2, 3, 4, 5, 0x88, 0x8e];
        eth.extend_from_slice(&[1, 3, 0, 4]);
        let rx = ext_sme::encode_control_port_rx(&eth, false).ok_or("rx record")?;
        ensure!(
            rx == [0x02, 1, 2, 3, 4, 5, 0x88, 0x8e, 1, 0, 1, 3, 0, 4],
            "CONTROL_PORT_RX layout"
        );
        Ok(())
    })
}
kernel_test_in!("drivers/wireless/ath11k", smoke_ath11k_ko_external_sme_wire);

/// The synchronous checks before a key, port or control-port operation is
/// queued, against mac80211's errors (`ieee80211_add_key` /
/// `ieee80211_del_key` / `sta_info_get_bss`: -ENOENT (2); an unsupported
/// cipher: -EOPNOTSUPP (95); `ieee80211_tx_control_port`'s protocol check:
/// -EINVAL (22)).
fn smoke_ath11k_ko_external_sme_checks() -> TestResult {
    use narf_wireless::{ControlPort, KeyParams};
    run_test(|| {
        let ap = [0x02, 1, 2, 3, 4, 5];
        let other = [0x02, 9, 9, 9, 9, 9];
        let key = |pairwise, peer, cipher, idx| KeyParams {
            idx,
            pairwise,
            peer,
            cipher,
            key: alloc::vec![0; 16],
            seq: alloc::vec::Vec::new(),
            default_mgmt: false,
        };
        let ccmp = narf_wireless::CIPHER_SUITE_CCMP;
        let mut sme = ext_sme::StationSme::default();
        sme.reset(Some(ControlPort {
            enabled: true,
            ethertype: 0x888e,
            no_encrypt: true,
            over_nl80211: true,
            no_preauth: false,
        }));
        ensure!(
            sme.add_key(None, &key(false, None, ccmp, 1)) == Err(2),
            "key before assoc"
        );
        ensure!(
            sme.add_key(Some(ap), &key(true, Some(other), ccmp, 0)) == Err(2),
            "PTK for another peer"
        );
        // WLAN_CIPHER_SUITE_WEP40 (00-0F-AC:1) is not on WCN6855's list.
        ensure!(
            sme.add_key(Some(ap), &key(false, None, 0x000f_ac01, 1)) == Err(95),
            "WEP accepted"
        );
        ensure!(
            sme.add_key(Some(ap), &key(true, Some(ap), ccmp, 0)).is_ok(),
            "PTK"
        );
        ensure!(
            sme.add_key(Some(ap), &key(false, None, ccmp, 1)).is_ok(),
            "GTK 1"
        );
        ensure!(
            sme.del_key(Some(ap), 2, false, None) == Err(2),
            "absent GTK 2 deleted"
        );
        ensure!(
            sme.del_key(Some(ap), 1, false, None).is_ok(),
            "GTK 1 delete"
        );
        ensure!(
            sme.del_key(Some(ap), 1, false, None) == Err(2),
            "GTK 1 deleted twice"
        );
        ensure!(
            sme.del_key(Some(ap), 0, true, Some(ap)).is_ok(),
            "PTK delete"
        );
        ensure!(
            sme.authorize(Some(ap), other) == Err(2),
            "authorize another peer"
        );
        ensure!(sme.authorize(Some(ap), ap).is_ok(), "authorize the AP");
        ensure!(sme.control_port_tx(0x888e).is_ok(), "EAPOL");
        // ETH_P_PREAUTH (0x88c7) is always allowed; IPv4 is not.
        ensure!(sme.control_port_tx(0x88c7).is_ok(), "pre-authentication");
        ensure!(
            sme.control_port_tx(0x0800) == Err(22),
            "IPv4 over the control port"
        );
        // Without an external association there is no control port.
        sme.reset(None);
        ensure!(
            sme.control_port_tx(0x888e) == Err(22),
            "control port without CONNECT"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_ko_external_sme_checks
);

/// The module copy-mode host charges remain outstanding during async
/// submission and out-of-order device completion, not just FIFO admission.
fn smoke_ath11k_ko_tx_ownership_frontier() -> TestResult {
    use super::ko_tx::{CopyTx, BATCH, CAPACITY};
    run_test(|| {
        let mut q = CopyTx::new();
        for _ in 0..CAPACITY {
            ensure!(q.admit(&[0; 60]), "admission capacity too small");
        }
        ensure!(!q.admit(&[0; 60]), "full queue did not backpressure");
        let batch = q.take_batch();
        ensure!(
            batch.len() == BATCH,
            "submission exceeded its bounded batch"
        );
        ensure!(
            !q.admit(&[0; 60]),
            "async submission prematurely released host capacity"
        );
        let a = batch[0].ticket;
        let b = batch[1].ticket;
        q.submitted(a, Ok(11));
        q.submitted(b, Ok(12));
        q.terminal(b);
        ensure!(
            q.retirable() == (0, 0),
            "out-of-order completion overtook FIFO head"
        );
        ensure!(
            !q.admit(&[0; 60]),
            "later completion freed capacity before FIFO retirement"
        );
        q.terminal(a);
        ensure!(
            q.retirable() == (2, 120),
            "ordered byte/packet frontier is wrong"
        );
        q.retire(2);
        ensure!(
            q.admit(&[0; 70]) && q.admit(&[0; 80]),
            "completion did not release exact slots"
        );
        ensure!(!q.admit(&[0; 60]), "completion released extra slots");
        // Immediate runtime rejection is terminal, but cannot pass an older
        // submitting frame. Purge/reset cancels waiting IDs and both FIFOs.
        q.submitted(batch[2].ticket, Err(-107));
        ensure!(
            q.retirable() == (1, 60),
            "runtime rejection did not become terminal"
        );
        q.submitted(batch[3].ticket, Ok(13));
        ensure!(
            q.cancel_ids() == alloc::vec![13],
            "cancel missed or invented a live status ID"
        );
        let stale = batch[3].ticket;
        q.clear();
        ensure!(
            !q.has_pending() && !q.has_queued(),
            "reset retained source ownership"
        );
        ensure!(q.admit(&[0; 91]), "reset did not reopen capacity");
        let new = q.take_batch().remove(0);
        q.submitted(new.ticket, Ok(14));
        q.terminal(stale);
        ensure!(
            q.retirable() == (0, 0),
            "old completion retired a frame after reset"
        );
        q.terminal(new.ticket);
        ensure!(
            q.retirable() == (1, 91),
            "reset lost the original Ethernet length"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_ko_tx_ownership_frontier
);

/// A bounded scan rotates past an unfinished head rather than permanently
/// hiding later device completions behind its first64 entries.
fn smoke_ath11k_ko_tx_status_scan_rotates() -> TestResult {
    use super::ko_tx::{CopyTx, BATCH};
    run_test(|| {
        let mut q = CopyTx::new();
        for _ in 0..BATCH * 2 {
            ensure!(q.admit(&[0; 60]), "admit");
        }
        let first = q.take_batch();
        let second = q.take_batch();
        for (i, frame) in first.iter().chain(&second).enumerate() {
            q.submitted(frame.ticket, Ok(i as u32 + 1));
        }
        let first_ids = q.poll_ids();
        let second_ids = q.poll_ids();
        ensure!(
            first_ids.len() == BATCH && second_ids.len() == BATCH,
            "scan budget changed"
        );
        ensure!(
            first_ids[0].1 == 1 && second_ids[0].1 == 65,
            "scan starved later statuses"
        );
        for (ticket, _) in second_ids {
            q.terminal(ticket);
        }
        ensure!(
            q.retirable() == (0, 0),
            "scan changed FIFO completion order"
        );
        for (ticket, _) in first_ids {
            q.terminal(ticket);
        }
        ensure!(
            q.retirable() == (128, 7680),
            "out-of-order statuses lost byte ownership"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_ko_tx_status_scan_rotates
);

/// Stale loss cleanup must not drop a newer association's admitted frames or
/// reopen a queue after system suspend won the TX gate.
fn smoke_ath11k_ko_loss_cleanup_lifecycle_winner() -> TestResult {
    use super::ko_tx::{link_loss_cleanup_needed, CopyTx};
    run_test(|| {
        let mut q = CopyTx::new();
        ensure!(q.admit(&[1; 60]), "old association admission");
        // Loss publishes down/paused while holding MAC, then releases MAC to
        // take TX gate. A new gated association wins, cancels old ownership,
        // admits its own frames, and only then releases the gate.
        q.clear();
        ensure!(q.admit(&[2; 70]), "new association admission");
        if link_loss_cleanup_needed(true, false, false) {
            q.clear();
        }
        let new = q.take_batch();
        ensure!(
            new.len() == 1 && new[0].frame == [2; 70],
            "stale loss erased the new association"
        );
        ensure!(
            !link_loss_cleanup_needed(false, true, false),
            "loss would reopen suspended TX"
        );
        ensure!(
            !link_loss_cleanup_needed(false, false, true),
            "loss would reopen failed/removed TX"
        );
        ensure!(
            link_loss_cleanup_needed(false, false, false),
            "active disconnected queue was not purged"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_ko_loss_cleanup_lifecycle_winner
);
