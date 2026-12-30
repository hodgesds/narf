// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/ath/ath10k/. See LICENSES.md.

//! Associated dwell through the actual retained netdev, CE, HTT and RSNA.
//! The scan future is deliberately parked while DHCP/IP use the normal drain.
use super::super::super::associated_scan_tests as firmware_scan;
use super::*;
use alloc::boxed::Box;
use core::sync::atomic::{AtomicUsize, Ordering};
use narf_lib::tcb_arena::TcbArc;
use core::{
    future::Future,
    pin::Pin,
    task::{Context, Poll, Waker},
};

fn request(active: bool, frequencies: &[u16]) -> ScanRequest {
    ScanRequest {
        ssids: vec![b"narf".to_vec()],
        frequencies_mhz: frequencies.iter().copied().map(u32::from).collect(),
        channels: Vec::new(),
        active,
        random_mac: None,
        colocated_6ghz: false,
        duration_tu: None,
        duration_mandatory: false,
        extra_ies: Vec::new(),
    }
}
fn arm(h: &Harness, dialect: Dialect, width: u8, active: bool, frequencies: &[u16]) {
    let receive = h
        .device
        .radio
        .try_lock()
        .unwrap()
        .configured_channels()
        .to_vec();
    h.model(|m| {
        m.associated = Some(firmware_scan::Fixture::new(
            dialect,
            &receive,
            h.frequency,
            width,
            frequencies,
            active,
        ))
    });
}
fn hold<F: Future>(h: &Harness, mut operation: Pin<&mut F>) -> Result<(), &'static str> {
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..64 {
        if operation.as_mut().poll(&mut cx).is_ready() {
            return Err("scan completed before native terminal");
        }
        if let Some(radio) = h.device.radio.try_lock() {
            if radio
                .htt
                .wmi
                .htc
                .transport
                .associated
                .as_ref()
                .is_some_and(|f| f.started)
            {
                return Ok(());
            }
        }
    }
    Err("associated scan did not release owner during dwell")
}
fn finish<F: Future<Output = Result<Vec<narf_wireless::BssInfo>, WirelessError>>>(
    h: &Harness,
    operation: Pin<&mut F>,
) -> Result<(), &'static str> {
    h.model(firmware_scan::complete);
    if !matches!(drive(operation), Poll::Ready(Ok(_)))
        || !h.model(|m| m.associated.as_ref().unwrap().done)
        || h.device.radio.try_lock().unwrap().scan_in_progress()
        || !h.device.link_up()
    {
        return Err("matched scan completion/home restore lost retained station");
    }
    Ok(())
}
fn offchannel_beacon(h: &Harness) {
    h.model(|m| {
        let mut frame = m.data.as_ref().unwrap().beacon();
        frame[10] = 4;
        frame[16] = 4;
        let mut at = 36;
        while at + 2 <= frame.len() {
            let len = usize::from(frame[at + 1]);
            if frame[at] == 3 {
                frame[at + 2] = 6;
            }
            at += 2 + len;
        }
        let previous = m.frequency;
        m.frequency = 2437;
        super::super::super::management_frame(m, frame);
        m.frequency = previous;
    });
}
fn traffic(h: &Harness) -> Result<(), &'static str> {
    let lease = narf_net::dhcp::dhcp_acquire(&h.name, 0)
        .map_err(|_| "DHCP stalled behind associated scan owner")?;
    if !network().matches_lease(&lease) {
        return Err("associated scan DHCP lease changed");
    }
    let (up, down) = packets();
    narf_net::iface::send_on(&h.name, &up).map_err(|_| "associated scan host TX enqueue")?;
    h.pump();
    h.model(|m| {
        let f = m.data.as_mut().unwrap();
        let frame = f.downlink(&down);
        f.queue.push_back(frame);
    });
    h.pump();
    if !h.received(&down)
        || !h.model(|m| m.data.as_ref().unwrap().uplink.contains(&up))
        || !h.device.link_up()
    {
        return Err("associated dwell did not deliver both native IP directions");
    }
    Ok(())
}
fn smoke_ath10k_associated_scan_six_dialects_open_wpa2_dhcp_ip_and_home_cache() -> TestResult {
    for (version, dialect) in BAND_DIALECTS {
        for secured in [false, true] {
            for active in [false, true] {
                let result = (|| {
                    let h = Harness::new_scan(version, dialect, secured, true);
                    h.join()?;
                    arm(&h, dialect, 0, active, &[2412, 2437]);
                    let mut operation = Box::pin(h.device.scan(request(active, &[2412, 2437])));
                    hold(&h, operation.as_mut())?;
                    offchannel_beacon(&h);
                    traffic(&h)?;
                    if !matches!(
                        drive(h.device.scan(request(active, &[2412]))),
                        Poll::Ready(Err(WirelessError::Busy | WirelessError::HardwareError))
                    ) {
                        return Err("concurrent scan reused native request owner");
                    }
                    finish(&h, operation.as_mut())?;
                    if h.device
                        .radio
                        .try_lock()
                        .unwrap()
                        .information_elements(AP)
                        .is_none()
                    {
                        return Err("off-channel report erased associated home beacon identity");
                    }
                    Ok(())
                })();
                if let Err(e) = result {
                    return TestResult::Fail(e);
                }
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath10k/associated-scan",
    smoke_ath10k_associated_scan_six_dialects_open_wpa2_dhcp_ip_and_home_cache
);

fn smoke_ath10k_associated_scan_drop_retains_exact_stop_and_native_peer_teardown() -> TestResult {
    for (version, dialect) in BAND_DIALECTS {
        let result = (|| {
            let h = Harness::new_scan(version, dialect, true, true);
            h.join()?;
            arm(&h, dialect, 0, true, &[2412, 2437]);
            let mut operation = Box::pin(h.device.scan(request(true, &[2412, 2437])));
            hold(&h, operation.as_mut())?;
            drop(operation);
            h.model(|m| teardown_tests::arm_data_disconnect(m, false));
            if !h.closed()
                || !matches!(drive(h.device.cleanup_failed_scan()), Poll::Ready(Ok(true)))
                || !h.model(|m| {
                    m.associated.as_ref().unwrap().stopped
                        && teardown_tests::data_disconnect_completed(m)
                        && m.ce.as_ref().unwrap().retained()
                })
                || h.device.link_up()
            {
                return Err("dropped scan lost exact firmware STOP/delete/unmap/vdev receipts");
            }
            Ok(())
        })();
        if let Err(e) = result {
            return TestResult::Fail(e);
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath10k/associated-scan",
    smoke_ath10k_associated_scan_drop_retains_exact_stop_and_native_peer_teardown
);

/// One worker pass of a station that closed for good asks for recovery.
fn worker_asks_for_recovery(h: &Harness) -> bool {
    matches!(
        drive(h.device.cleanup_worker_step()),
        Poll::Ready(Err(radio::Error::Failed))
    )
}
/// One worker pass after which the same radio takes requests again.
fn worker_reopens(h: &Harness) -> bool {
    matches!(
        drive(h.device.cleanup_worker_step()),
        Poll::Ready(Ok(false))
    ) && h.device.radio_generation_for_test().is_some()
}
fn verdict(result: Result<(), &'static str>) -> TestResult {
    result.map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
/// A link lost while a scan runs: the worker stops the scan, retires the peer
/// and joins again on the same radio.
fn smoke_ath10k_link_lost_during_a_scan_joins_again_after_the_stop() -> TestResult {
    verdict((|| {
        let h = Harness::new_scan(4, Dialect::Tlv, true, true);
        h.join()?;
        if !worker_reopens(&h) {
            return Err("an open station ended its worker");
        }
        arm(&h, Dialect::Tlv, 0, true, &[2437]);
        let mut operation = Box::pin(h.device.scan(request(true, &[2437])));
        hold(&h, operation.as_mut())?;
        let domain = h.policy.lock().clone();
        h.policy.lock().as_mut().unwrap().rules.clear();
        h.pump();
        if !h.closed() || !matches!(drive(operation.as_mut()), Poll::Ready(Err(_))) {
            return Err("lost link left the associated scan running");
        }
        drop(operation);
        h.model(|m| teardown_tests::arm_data_disconnect(m, false));
        if !worker_reopens(&h) || !h.model(|m| teardown_tests::data_disconnect_completed(m)) {
            return Err("link lost during a scan was not retired after the stop");
        }
        *h.policy.lock() = domain;
        h.rearm();
        // The network is still in the scan table. Firmware has the scan's
        // channel list, so the join sends the whole one first.
        h.model(|m| {
            m.channel_list = Some(super::super::super::active_scan_tests::receive_on(
                Dialect::Tlv,
                &[2412, 2437, 5180],
            ));
        });
        if !matches!(
            drive(h.device.associate_for_test(h.request(), [0x73; 32])),
            Poll::Ready(Ok(()))
        ) || h.model(|m| m.channel_list.is_some())
        {
            return Err("the same radio did not associate again");
        }
        h.uplink()
    })())
}
kernel_test_in!(
    "drivers/wireless/ath10k/associated-scan",
    smoke_ath10k_link_lost_during_a_scan_joins_again_after_the_stop
);

/// A disconnect takes the peer and its vdev down, and the next join uses the
/// same radio, as often as asked.
fn smoke_ath10k_disconnect_and_join_again_on_the_same_radio() -> TestResult {
    verdict((|| {
        for secured in [false, true] {
            let h = Harness::new(4, Dialect::Tlv, secured);
            h.join()?;
            for _ in 0..2 {
                h.model(|m| teardown_tests::arm_data_disconnect(m, false));
                if !matches!(drive(h.device.disassociate()), Poll::Ready(Ok(())))
                    || h.device.link_up()
                    || !h.model(|m| teardown_tests::data_disconnect_completed(m))
                    || !worker_reopens(&h)
                {
                    return Err("completed disconnect closed the radio");
                }
                h.join_again()?;
            }
        }
        Ok(())
    })())
}
kernel_test_in!(
    "drivers/wireless/ath10k/associated-scan",
    smoke_ath10k_disconnect_and_join_again_on_the_same_radio
);

/// A lost association is retired by the worker, which then finds the network
/// again with what the lost connection retained.
fn smoke_ath10k_lost_association_is_retired_and_joined_again() -> TestResult {
    verdict((|| {
        let h = Harness::new(4, Dialect::Tlv, true);
        h.join()?;
        h.device.radio.try_lock().unwrap().expire_data_for_test();
        h.pump();
        if !h.closed() || h.device.radio_generation_for_test().is_some() {
            return Err("lost association stayed open");
        }
        h.model(|m| teardown_tests::arm_data_disconnect(m, false));
        if !worker_reopens(&h) || !h.model(|m| teardown_tests::data_disconnect_completed(m)) {
            return Err("lost association closed the radio");
        }
        h.rearm();
        if drive(h.device.replay_retained_for_test([0x73; 32])) != Poll::Ready(Ok(true))
            || !h.device.link_up()
        {
            return Err("lost association was not joined again");
        }
        h.uplink()
    })())
}
kernel_test_in!(
    "drivers/wireless/ath10k/associated-scan",
    smoke_ath10k_lost_association_is_retired_and_joined_again
);

/// Two joins at once: the later one gives way and the link of the first stays.
fn smoke_ath10k_second_join_leaves_the_first_ones_link() -> TestResult {
    verdict((|| {
        let h = Harness::new(4, Dialect::Tlv, true);
        h.scan()?;
        let mut first = Box::pin(h.device.associate_for_test(h.request(), [0x73; 32]));
        let mut second = Box::pin(h.device.associate_for_test(h.request(), [0x74; 32]));
        let mut cx = Context::from_waker(Waker::noop());
        if first.as_mut().poll(&mut cx).is_ready() || second.as_mut().poll(&mut cx).is_ready() {
            return Err("a join did not wait");
        }
        if !matches!(drive(first.as_mut()), Poll::Ready(Ok(())))
            || !matches!(
                drive(second.as_mut()),
                Poll::Ready(Err(WirelessError::Busy))
            )
            || !h.device.link_up()
            || h.device.radio_generation_for_test().is_none()
        {
            return Err("the later join took the link down");
        }
        h.uplink()
    })())
}
kernel_test_in!(
    "drivers/wireless/ath10k/associated-scan",
    smoke_ath10k_second_join_leaves_the_first_ones_link
);

/// A request still waiting for the radio when a disconnect takes it ends with
/// that association, and leaves the radio to the next join.
fn smoke_ath10k_request_from_before_a_disconnect_ends_with_it() -> TestResult {
    verdict((|| {
        let h = Harness::new(4, Dialect::Tlv, true);
        h.join()?;
        {
            let mut late = Box::pin(h.device.scan(request(false, &[2412])));
            {
                let _held = h.device.radio.try_lock().ok_or("radio is busy")?;
                let mut cx = Context::from_waker(Waker::noop());
                if late.as_mut().poll(&mut cx).is_ready() {
                    return Err("scan did not wait for the radio");
                }
            }
            h.model(|m| teardown_tests::arm_data_disconnect(m, false));
            if !matches!(drive(h.device.disassociate()), Poll::Ready(Ok(()))) {
                return Err("disconnect failed");
            }
            if !matches!(drive(late.as_mut()), Poll::Ready(Err(WirelessError::Busy)))
                || h.device.radio_generation_for_test().is_none()
            {
                return Err("an old request ran on, or closed the radio again");
            }
        }
        h.join_again()
    })())
}
kernel_test_in!(
    "drivers/wireless/ath10k/associated-scan",
    smoke_ath10k_request_from_before_a_disconnect_ends_with_it
);

/// A join dropped in the key handshake, with a frame firmware has not given
/// back: the peer is retired, the frame's memory stays firmware's, and the
/// next join works.
fn smoke_ath10k_dropped_join_is_retired_and_keeps_its_frame() -> TestResult {
    verdict((|| {
        let h = Harness::new(4, Dialect::Tlv, true);
        h.scan()?;
        h.model(|m| m.data.as_mut().unwrap().hold_m4 = true);
        {
            let mut join = core::pin::pin!(h.device.associate_for_test(h.request(), [0x73; 32]));
            let mut cx = Context::from_waker(Waker::noop());
            for _ in 0..48 {
                if join.as_mut().poll(&mut cx).is_ready() {
                    return Err("join finished without its last receipt");
                }
            }
        }
        let held = || h.model(|m| m.inner.storage.as_ref().unwrap().tx.pending());
        if held() != 1 {
            return Err("no frame was left with firmware");
        }
        h.model(|m| teardown_tests::arm_data_disconnect(m, false));
        if !worker_reopens(&h) || held() != 1 {
            return Err("dropped join closed the radio or freed firmware's frame");
        }
        h.join_again()?;
        if held() != 1 {
            return Err("a later join freed firmware's frame");
        }
        Ok(())
    })())
}
kernel_test_in!(
    "drivers/wireless/ath10k/associated-scan",
    smoke_ath10k_dropped_join_is_retired_and_keeps_its_frame
);

/// A disconnect firmware did not take is not repeated, and a closure that is
/// not the association's is final: both ask for recovery.
fn smoke_ath10k_unconfirmed_disconnect_asks_for_recovery() -> TestResult {
    verdict((|| {
        {
            let h = Harness::new(4, Dialect::Tlv, true);
            h.join()?;
            h.model(|m| teardown_tests::arm_data_disconnect(m, true));
            if !matches!(drive(h.device.disassociate()), Poll::Ready(Err(_))) {
                return Err("failed disconnect was reported as done");
            }
            let sent = h.model(|m| m.sent.len());
            if !worker_asks_for_recovery(&h)
                || h.model(|m| m.sent.len()) != sent
                || h.device.radio_generation_for_test().is_some()
            {
                return Err("failed disconnect was repeated or reopened the radio");
            }
        }
        let h = Harness::new(4, Dialect::Tlv, true);
        h.join()?;
        h.device.close_before_lock_for_test();
        if !worker_asks_for_recovery(&h) || h.device.radio_generation_for_test().is_some() {
            return Err("a final closure was reopened");
        }
        Ok(())
    })())
}
kernel_test_in!(
    "drivers/wireless/ath10k/associated-scan",
    smoke_ath10k_unconfirmed_disconnect_asks_for_recovery
);

/// A join to a network that is not there fails before it has a peer, and the
/// next one works; a retired generation only ends its worker.
fn smoke_ath10k_join_without_a_peer_leaves_the_radio_usable() -> TestResult {
    verdict((|| {
        let h = Harness::new(4, Dialect::Tlv, true);
        h.scan()?;
        let mut absent = h.request();
        absent.bssid[5] ^= 1;
        if !matches!(
            drive(h.device.associate_for_test(absent, [0x73; 32])),
            Poll::Ready(Err(_))
        ) || !worker_reopens(&h)
        {
            return Err("join without a peer closed the radio");
        }
        h.join()?;
        h.device.retire_host();
        if !matches!(drive(h.device.cleanup_worker_step()), Poll::Ready(Ok(true))) {
            return Err("retired generation asked for recovery");
        }
        Ok(())
    })())
}
kernel_test_in!(
    "drivers/wireless/ath10k/associated-scan",
    smoke_ath10k_join_without_a_peer_leaves_the_radio_usable
);

fn smoke_ath10k_associated_scan_disassociate_defers_delete_to_retained_worker() -> TestResult {
    let result = (|| {
        let h = Harness::new_scan(4, Dialect::Tlv, true, true);
        h.join()?;
        arm(&h, Dialect::Tlv, 0, true, &[2412, 2437]);
        let mut operation = Box::pin(h.device.scan(request(true, &[2412, 2437])));
        hold(&h, operation.as_mut())?;
        let before = h.model(|m| m.sent.len());
        if !matches!(
            drive(h.device.disassociate()),
            Poll::Ready(Err(WirelessError::Busy))
        ) || !h.closed()
            || h.model(|m| m.sent.len()) != before
        {
            return Err("disassociate submitted native DELETE before scan terminal");
        }
        if !matches!(drive(operation.as_mut()), Poll::Ready(Err(_))) {
            return Err("closed host scan retained a public result");
        }
        drop(operation);
        h.model(|m| teardown_tests::arm_data_disconnect(m, false));
        if !matches!(drive(h.device.cleanup_failed_scan()), Poll::Ready(Ok(true)))
            || !matches!(drive(h.device.disassociate()), Poll::Ready(Ok(())))
        {
            return Err("retained scan stop failed to finish pending disassociation");
        }
        Ok(())
    })();
    match result {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!(
    "drivers/wireless/ath10k/associated-scan",
    smoke_ath10k_associated_scan_disassociate_defers_delete_to_retained_worker
);

fn smoke_ath10k_associated_scan_retired_generation_cannot_continue_cleanup() -> TestResult {
    for during_stop in [false, true] {
        let result = (|| {
            let h = Harness::new_scan(4, Dialect::Tlv, true, true);
            h.join()?;
            arm(&h, Dialect::Tlv, 0, true, &[2412, 2437]);
            let mut operation = Box::pin(h.device.scan(request(true, &[2412, 2437])));
            hold(&h, operation.as_mut())?;
            drop(operation);
            let before = h.model(|m| m.sent.len());
            if during_stop {
                h.model(|m| m.associated.as_mut().unwrap().stall = Some(4));
                let mut cleanup = Box::pin(h.device.cleanup_failed_scan());
                let mut cx = Context::from_waker(Waker::noop());
                for _ in 0..16 {
                    if cleanup.as_mut().poll(&mut cx).is_ready() {
                        return Err("retirement fixture failed to hold native STOP source");
                    }
                }
                h.device.retire_host();
                if !matches!(
                    drive(cleanup.as_mut()),
                    Poll::Ready(Err(radio::Error::Failed))
                ) {
                    return Err("retired generation continued its pending source waiter");
                }
                drop(cleanup);
            } else {
                h.device.retire_host();
            }
            let after = h.model(|m| m.sent.len());
            if after != before + usize::from(during_stop)
                || !matches!(
                    drive(h.device.cleanup_failed_scan()),
                    Poll::Ready(Ok(false))
                )
                || h.model(|m| m.sent.len()) != after
                || !h.model(|m| m.ce.as_ref().unwrap().retained())
            {
                return Err("late cleanup touched retired hardware or released uncertain DMA");
            }
            Ok(())
        })();
        if let Err(error) = result {
            return TestResult::Fail(error);
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath10k/associated-scan",
    smoke_ath10k_associated_scan_retired_generation_cannot_continue_cleanup
);

fn smoke_ath10k_associated_scan_final_callback_rechecks_probe_permission() -> TestResult {
    let result = (|| {
        let mut h = Harness::new_scan(4, Dialect::Tlv, true, true);
        let remaining = Arc::new(AtomicUsize::new(usize::MAX));
        let scripted = remaining.clone();
        let policy = h.policy.clone();
        let device = TcbArc::new(Device::for_test(
            &h.name,
            OWN,
            h.device.radio.clone(),
            move || {
                let mut domain = policy.lock().clone()?;
                let count = scripted.load(Ordering::Acquire);
                if count == 0 {
                    domain.rules.push(narf_wireless::reg::RegRule {
                        freq_start_mhz: 2427,
                        freq_end_mhz: 2447,
                        max_bandwidth_mhz: 20,
                        max_power_dbm: 17,
                        flags: narf_wireless::reg::RegFlags::NO_IR,
                                            dfs_cac_ms: 0,
                    });
                } else if count != usize::MAX {
                    scripted.fetch_sub(1, Ordering::AcqRel);
                }
                Some(domain)
            },
        ));
        narf_net::iface::register_with_context(&h.name, OWN, device.generation_for_test(), send);
        *ACTIVE_TEST.lock() = Some(device.clone());
        h.device = device;
        h.join()?;
        arm(&h, Dialect::Tlv, 0, true, &[2437]);
        let mut operation = Box::pin(h.device.scan(request(true, &[2437])));
        hold(&h, operation.as_mut())?;
        let before = narf_net::iface::lookup(&h.name).unwrap().stats.rx_packets;
        h.device.set_receive_hook_for_test(move |point| {
            if point == crate::ath10k::interface::ReceivePoint::BeforeCallbackAdmission {
                // The Radio admission sees the old policy; only the final
                // copied callback read loses the off-channel probe grant.
                remaining.store(1, Ordering::Release);
            }
        });
        let (_, down) = packets();
        h.model(|m| {
            let f = m.data.as_mut().unwrap();
            let frame = f.downlink(&down);
            f.queue.push_back(frame);
        });
        h.pump();
        if !h.closed() || narf_net::iface::lookup(&h.name).unwrap().stats.rx_packets != before {
            return Err(
                "final callback ignored revoked probe permission while home remained allowed",
            );
        }
        drop(operation);
        h.model(|m| teardown_tests::arm_data_disconnect(m, false));
        if !matches!(drive(h.device.cleanup_failed_scan()), Poll::Ready(Ok(true))) {
            return Err("final callback policy loss did not retain native scan STOP");
        }
        Ok(())
    })();
    match result {
        Ok(()) => TestResult::Pass,
        Err(error) => TestResult::Fail(error),
    }
}
kernel_test_in!(
    "drivers/wireless/ath10k/associated-scan",
    smoke_ath10k_associated_scan_final_callback_rechecks_probe_permission
);

fn smoke_ath10k_associated_scan_cpu_poll_count_cannot_expire_valid_dwell() -> TestResult {
    let result = (|| {
        let h = Harness::new_scan(4, Dialect::Tlv, false, true);
        h.join()?;
        arm(&h, Dialect::Tlv, 0, true, &[2437]);
        let mut operation = Box::pin(h.device.scan(request(true, &[2437])));
        hold(&h, operation.as_mut())?;
        let started = narf_time::wall::monotonic_ns();
        let mut cx = Context::from_waker(Waker::noop());
        for poll in 0..70_000 {
            if poll % 128 == 0 {
                h.model(|m| {
                    let frame = m.data.as_ref().unwrap().beacon();
                    super::super::super::management_frame(m, frame);
                });
            }
            if operation.as_mut().poll(&mut cx).is_ready() {
                if narf_time::wall::monotonic_ns().saturating_sub(started) >= 24_000_000_000 {
                    return Ok(false); // Environment cannot exercise the early CPU-count boundary.
                }
                return Err("CPU polling exhausted a valid scan before its actual deadline");
            }
        }
        finish(&h, operation.as_mut())?;
        Ok(true)
    })();
    match result {
        Ok(true) => TestResult::Pass,
        Ok(false) => TestResult::Skip("emulated polling reached the actual scan deadline"),
        Err(error) => TestResult::Fail(error),
    }
}
kernel_test_in!(
    "drivers/wireless/ath10k/associated-scan",
    smoke_ath10k_associated_scan_cpu_poll_count_cannot_expire_valid_dwell
);

fn smoke_ath10k_registered_unassociated_scan_drop_preserves_wmi_stop_owner() -> TestResult {
    let result = (|| {
        let h = Harness::new_scan(4, Dialect::Tlv, false, true);
        h.model(|m| {
            let scan = m.active.as_mut().unwrap();
            scan.extra_ies.clear();
            scan.hold_terminal = true;
            scan.hold_start_source();
        });
        let mut operation = Box::pin(h.device.scan(request(true, &[2412, 2437])));
        let mut cx = Context::from_waker(Waker::noop());
        for _ in 0..64 {
            if operation.as_mut().poll(&mut cx).is_ready() {
                return Err("unassociated scan did not hold its actual START CE receipt");
            }
        }
        drop(operation);
        if !h.never_opened() || !h.model(|m| m.active.as_ref().unwrap().is_started()) {
            return Err("unassociated cancellation fixture did not publish START");
        }
        h.model(|m| m.ce.as_mut().unwrap().hold_source(false));
        if !matches!(drive(h.device.cleanup_failed_scan()), Poll::Ready(Ok(true)))
            || !h.model(|m| {
                m.active.as_ref().unwrap().is_stopped() && m.ce.as_ref().unwrap().retained()
            })
        {
            return Err("unassociated public drop poisoned away retained native STOP");
        }
        Ok(())
    })();
    match result {
        Ok(()) => TestResult::Pass,
        Err(error) => TestResult::Fail(error),
    }
}
kernel_test_in!(
    "drivers/wireless/ath10k/associated-scan",
    smoke_ath10k_registered_unassociated_scan_drop_preserves_wmi_stop_owner
);

fn smoke_ath10k_associated_scan_missing_terminal_does_not_delete_or_reclaim() -> TestResult {
    let h = Harness::new_scan(4, Dialect::Tlv, true, true);
    if let Err(e) = h.join() {
        return TestResult::Fail(e);
    }
    arm(&h, Dialect::Tlv, 0, true, &[2412, 2437]);
    h.model(|m| m.associated.as_mut().unwrap().stop_receipt = false);
    let mut operation = Box::pin(h.device.scan(request(true, &[2412, 2437])));
    if let Err(e) = hold(&h, operation.as_mut()) {
        return TestResult::Fail(e);
    }
    drop(operation);
    h.model(|m| teardown_tests::arm_data_disconnect(m, false));
    let mut cleanup = Box::pin(h.device.cleanup_failed_scan());
    let mut result = drive(cleanup.as_mut());
    if result.is_pending() {
        result = drive(cleanup.as_mut());
    }
    if !matches!(result, Poll::Ready(Err(radio::Error::Timeout)))
        || !h.closed()
        || !h.model(|m| {
            m.associated.as_ref().unwrap().stopped
                && !teardown_tests::data_disconnect_completed(m)
                && m.ce.as_ref().unwrap().retained()
        })
    {
        return TestResult::Fail(
            "STOP publication or foreign terminal was treated as idle/DMA receipt",
        );
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath10k/associated-scan",
    smoke_ath10k_associated_scan_missing_terminal_does_not_delete_or_reclaim
);

fn smoke_ath10k_associated_scan_live_probe_or_home_restriction_quiesces_without_restore(
) -> TestResult {
    for fault in 0..4 {
        let result = (|| {
            let h = Harness::new_scan(4, Dialect::Tlv, true, true);
            h.join()?;
            arm(&h, Dialect::Tlv, 0, true, &[2437]);
            let mut operation = Box::pin(h.device.scan(request(true, &[2437])));
            hold(&h, operation.as_mut())?;
            {
                let mut policy = h.policy.lock();
                let domain = policy.as_mut().unwrap();
                match fault {
                    0 => domain.rules.push(narf_wireless::reg::RegRule {
                        freq_start_mhz: 2427,
                        freq_end_mhz: 2447,
                        max_bandwidth_mhz: 20,
                        max_power_dbm: 9,
                        flags: narf_wireless::reg::RegFlags::empty(),
                                            dfs_cac_ms: 0,
                    }),
                    1 => domain.rules[0].flags = narf_wireless::reg::RegFlags::NO_IR,
                    2 => domain.country_code = *b"CA",
                    _ => domain.rules.clear(),
                }
            }
            let before = h.model(|m| m.sent.len());
            h.pump();
            if !h.closed() || !matches!(drive(operation.as_mut()), Poll::Ready(Err(_))) {
                return Err("changed scan probe/home policy kept autonomous owner live");
            }
            drop(operation);
            h.model(|m| teardown_tests::arm_data_disconnect(m, false));
            if !matches!(drive(h.device.cleanup_failed_scan()), Poll::Ready(Ok(true)))
                || h.model(|m| m.sent.len()) != before + 4
            {
                return Err("policy loss restored obsolete power/inventory instead of STOP/DOWN/DELETE/STOP");
            }
            Ok(())
        })();
        if let Err(e) = result {
            return TestResult::Fail(e);
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath10k/associated-scan",
    smoke_ath10k_associated_scan_live_probe_or_home_restriction_quiesces_without_restore
);

fn smoke_ath10k_associated_scan_each_setup_drop_and_restore_drop_retains_owner() -> TestResult {
    for publication in 0..=4 {
        let result = (|| {
            let h = Harness::new_scan(4, Dialect::Tlv, true, true);
            h.join()?;
            arm(&h, Dialect::Tlv, 0, true, &[2412, 2437]);
            h.model(|m| m.associated.as_mut().unwrap().stall = Some(publication));
            let mut operation = Box::pin(h.device.scan(request(true, &[2412, 2437])));
            if publication == 4 {
                hold(&h, operation.as_mut())?;
                h.model(firmware_scan::complete);
            }
            if !drive(operation.as_mut()).is_pending() {
                return Err("native publication cancellation fixture did not hold");
            }
            drop(operation);
            let before = h.model(|m| m.sent.len());
            // STOP must first wait for the old source's actual device CE
            // receipt. The model checks every byte of that owned bounce on
            // three waiting polls before advancing native CURRENT_SRRI.
            h.model(|m| {
                let bytes = m.ce.as_ref().unwrap().source_bytes(3);
                m.associated.as_mut().unwrap().release_after_ready = Some((3, bytes));
            });
            h.model(|m| teardown_tests::arm_data_disconnect(m, false));
            if !h.closed()
                || !matches!(drive(h.device.cleanup_failed_scan()), Poll::Ready(Ok(true)))
                || !h.model(|m| {
                    teardown_tests::data_disconnect_completed(m)
                        && m.ce.as_ref().unwrap().retained()
                })
                || h.model(|m| m.sent.len()) != before + if publication == 4 { 3 } else { 4 }
            {
                return Err(
                    "cancelled setup/restore reused firmware owner or forgot terminal proof",
                );
            }
            Ok(())
        })();
        if let Err(e) = result {
            return TestResult::Fail(e);
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath10k/associated-scan",
    smoke_ath10k_associated_scan_each_setup_drop_and_restore_drop_retains_owner
);

fn smoke_ath10k_associated_scan_rekey_keeps_native_reply_gate_and_carrier() -> TestResult {
    let result = (|| {
        let h = Harness::new_scan(4, Dialect::Tlv, true, true);
        h.join()?;
        arm(&h, Dialect::Tlv, 0, true, &[2412, 2437]);
        let mut operation = Box::pin(h.device.scan(request(true, &[2412, 2437])));
        hold(&h, operation.as_mut())?;
        h.model(|m| {
            let f = m.data.as_mut().unwrap();
            f.hold_data = true;
            let group = f.group_rekey();
            f.queue.push_back(group);
        });
        h.pump();
        let before = h.model(|m| m.data.as_ref().unwrap().uplink.len());
        let (up, _) = packets();
        narf_net::iface::send_on(&h.name, &up).map_err(|_| "scan rekey host enqueue")?;
        h.pump();
        if !h.device.link_up()
            || h.device
                .radio
                .try_lock()
                .unwrap()
                .data_permission()
                .is_some()
            || h.model(|m| m.data.as_ref().unwrap().uplink.len()) != before
        {
            return Err("scan dwell bypassed rekey receipt gate or flapped carrier");
        }
        h.model(|m| {
            let f = m.data.as_mut().unwrap();
            f.hold_data = false;
            let id = f.held.pop_front().unwrap();
            complete(m, id, 0);
        });
        h.pump();
        if !h.model(|m| m.data.as_ref().unwrap().uplink.contains(&up)) {
            return Err("scan rekey receipt did not release queued host data");
        }
        finish(&h, operation.as_mut())
    })();
    match result {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!(
    "drivers/wireless/ath10k/associated-scan",
    smoke_ath10k_associated_scan_rekey_keeps_native_reply_gate_and_carrier
);

fn smoke_ath10k_associated_scan_ht40_vht80_inventory_and_ba_survive_dwell() -> TestResult {
    for width in [40, 80] {
        let result = (|| {
            let h = Harness::new_on(4, Dialect::Tlv, true, false, 5180, 0x8348);
            if width == 40 {
                ht40_conversation_tests::enable(&h)?;
            } else {
                vht_conversation_tests::enable(&h, 2)?;
            }
            h.join()?;
            arm(&h, Dialect::Tlv, width, true, &[2412]);
            let mut operation = Box::pin(h.device.scan(request(true, &[2412])));
            hold(&h, operation.as_mut())?;
            h.model(|m| m.data.as_mut().unwrap().receive_sequence = Some(0));
            h.model(|m| {
                m.inner
                    .inner
                    .rx
                    .push_back((m.inner.receive_pipe, header(1, &[5, 8, 0x80, 0x70])))
            }); // peer1800/TID0
            h.pump();
            if h.device.radio.try_lock().unwrap().receive_ba_for_test(0) != Some((1800, 8, 0, None))
            {
                return Err("scan dwell bypassed exact native HTT BA owner");
            }
            traffic(&h)?;
            finish(&h, operation.as_mut())?;
            if h.device
                .radio
                .try_lock()
                .unwrap()
                .receive_ba_for_test(0)
                .is_none()
            {
                return Err("scan restore erased native BA agreement");
            }
            Ok(())
        })();
        if let Err(e) = result {
            return TestResult::Fail(e);
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath10k/associated-scan",
    smoke_ath10k_associated_scan_ht40_vht80_inventory_and_ba_survive_dwell
);
