// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/ath/ath11k/. See LICENSES.md.

//! Physical CE/HTC/WMI statistics transactions; no mock of the send path.
use super::*;

fn response(pdev: u32, half_dbm: u32) -> Vec<u8> {
    let mut header = [0; 44];
    header[0] = 4;
    header[4] = 1;
    header[28..32].copy_from_slice(&pdev.to_le_bytes());
    let mut record = [0; 228];
    record[24..28].copy_from_slice(&half_dbm.to_le_bytes());
    wmi_event(0x1d004, &[tlv(0x46, &header), tlv(17, &record)])
}
fn rig(rev: HwRev) -> Result<Up, &'static str> {
    let u = up_down_caps_for_rev(wpa2_cfg(), |_| {}, rev)?;
    ensure!(
        narf_net::iface::set_link_state(u.name, true),
        "statistics fixture IFF_UP"
    );
    pump(&u, 1);
    connect(&u)?;
    Ok(u)
}
fn count(u: &Up) -> usize {
    u.dev
        .st
        .borrow()
        .wmi
        .iter()
        .filter(|c| c.cmd_id == 0x16001)
        .count()
}

fn smoke_ath11k_int_firmware_power_native_readback() -> TestResult {
    check(|| {
        for rev in [HwRev::Wcn6855Hw21, HwRev::Qca6390Hw20] {
            let u = rig(rev)?;
            let pdev = run!(u.netdev.mac.lock())
                .tx_power_query_pdev()
                .ok_or("missing live power query context")?;
            // Unsolicited target statistics cannot overwrite the fallback.
            u.dev
                .st
                .borrow_mut()
                .world
                .events
                .push_back(response(pdev, 80));
            pump(&u, 2);
            ensure!(
                u.shared.firmware_tx_power_dbm().is_none(),
                "unsolicited pdev stats ignored"
            );
            let fallback = run!(u.netdev.mac.lock()).tx_power_dbm();
            ensure!(
                u.netdev.tx_power_dbm() == fallback,
                "GET_INTERFACE retains bss_conf fallback"
            );
            // Multiple readers/vdev workers share one untagged transaction.
            for _ in 0..3 {
                u.shared.request_tx_power();
            }
            pump(&u, 2);
            ensure!(count(&u) == 1, "one coalesced physical PDEV request");
            let command = u
                .dev
                .st
                .borrow()
                .wmi
                .iter()
                .find(|c| c.cmd_id == 0x16001)
                .cloned()
                .ok_or("missing actual CE/HTC command")?;
            let mut literal = vec![
                20, 0, 0x8f, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            ];
            literal.extend_from_slice(&pdev.to_le_bytes());
            ensure!(
                command.buf == literal,
                "native command uses exact pdev/no peer/no vdev wire"
            );
            u.dev
                .st
                .borrow_mut()
                .world
                .events
                .push_back(response(pdev + 1, 80));
            let mut short = response(pdev, 23);
            short.pop();
            u.dev.st.borrow_mut().world.events.push_back(short);
            pump(&u, 2);
            ensure!(
                u.shared.firmware_tx_power_dbm().is_none(),
                "foreign/truncated firmware stats do not publish"
            );
            run!(u.shared.refresh_tx_power(pdev)).map_err(|_| "coalesced query")?;
            pump(&u, 1);
            ensure!(
                count(&u) == 1,
                "malformed receipts do not recycle transaction"
            );
            u.dev
                .st
                .borrow_mut()
                .world
                .events
                .push_back(response(pdev, 23));
            pump(&u, 2);
            ensure!(
                u.shared.firmware_tx_power_dbm() == Some(11),
                "actual firmware half-dBm minimum cached"
            );
            ensure!(
                u.netdev.tx_power_dbm() == Some(11),
                "GET_INTERFACE reads actual target power"
            );
            u.shared.restore_operating_channel(0, 2417);
            ensure!(
                u.shared.firmware_tx_power_dbm().is_none(),
                "channel change invalidates physical telemetry"
            );
        }
        Ok(())
    })
}

fn smoke_ath11k_int_power_query_cancelled_lock_retains_owner() -> TestResult {
    check(|| {
        let u = rig(HwRev::Wcn6855Hw21)?;
        let pdev = run!(u.netdev.mac.lock())
            .tx_power_query_pdev()
            .ok_or("power context")?;
        let held = run!(u.shared.lock());
        {
            let mut future = heap_future(|| u.shared.refresh_tx_power(pdev));
            ensure!(
                future
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending(),
                "statistics waits for real runtime lock"
            );
        }
        drop(held);
        run!(u.shared.refresh_tx_power(pdev)).map_err(|_| "cancelled query coalescing")?;
        pump(&u, 1);
        ensure!(
            count(&u) == 0,
            "cancelled reservation cannot publish a successor"
        );
        // Even a foreign/unsolicited response cannot ACK an unpublished
        // cancelled request. A completed reset is its only recovery route.
        u.dev
            .st
            .borrow_mut()
            .world
            .events
            .push_back(response(pdev, 23));
        pump(&u, 2);
        ensure!(
            u.shared.firmware_tx_power_dbm().is_none(),
            "unpublished cancellation not acknowledged by unsolicited event"
        );
        Ok(())
    })
}

fn smoke_ath11k_int_power_query_native_failure_and_late_receipt() -> TestResult {
    check(|| {
        let u = rig(HwRev::Wcn6855Hw21)?;
        let pdev = run!(u.netdev.mac.lock())
            .tx_power_query_pdev()
            .ok_or("power context")?;
        // Sends route by pdev (`wmi_ab.wmi[pdev_idx]`), so disconnect
        // the pdev endpoint list as well as the soc handle.
        let endpoints = {
            let mut rt = run!(u.shared.lock());
            (
                rt.core.wmi_ep.take(),
                core::mem::take(&mut rt.core.wmi_pdev_eps),
            )
        };
        ensure!(
            run!(u.shared.refresh_tx_power(pdev)).is_err(),
            "missing native WMI endpoint fails send"
        );
        {
            let mut rt = run!(u.shared.lock());
            rt.core.wmi_ep = endpoints.0;
            rt.core.wmi_pdev_eps = endpoints.1;
        }
        run!(u.shared.refresh_tx_power(pdev)).map_err(|_| "known unpublished failure retry")?;
        pump(&u, 1);
        ensure!(
            count(&u) == 1,
            "failed native send releases only unpublished reservation"
        );
        NOW.fetch_add(1001, Ordering::Relaxed);
        run!(u.shared.refresh_tx_power(pdev)).map_err(|_| "expired transaction remains owned")?;
        pump(&u, 1);
        ensure!(count(&u) == 1, "timeout cannot reuse untagged request");
        u.dev
            .st
            .borrow_mut()
            .world
            .events
            .push_back(response(pdev, 23));
        pump(&u, 2);
        ensure!(
            u.shared.firmware_tx_power_dbm().is_none(),
            "late native response not published as fresh power"
        );
        run!(u.shared.refresh_tx_power(pdev))
            .map_err(|_| "actual terminal response permits next query")?;
        pump(&u, 1);
        ensure!(
            count(&u) == 2,
            "actual terminal receipt retires expired request"
        );
        run!(u.shared.lock()).pre_reconfigure_recovery();
        ensure!(
            u.shared.firmware_tx_power_dbm().is_none(),
            "crash closes target power cache"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k/integration",
    smoke_ath11k_int_firmware_power_native_readback
);
kernel_test_in!(
    "drivers/wireless/ath11k/integration",
    smoke_ath11k_int_power_query_cancelled_lock_retains_owner
);
kernel_test_in!(
    "drivers/wireless/ath11k/integration",
    smoke_ath11k_int_power_query_native_failure_and_late_receipt
);

fn smoke_ath11k_int_power_query_old_waiter_cannot_post_after_reset() -> TestResult {
    check(|| {
        let u = rig(HwRev::Wcn6855Hw21)?;
        let pdev = run!(u.netdev.mac.lock())
            .tx_power_query_pdev()
            .ok_or("power context")?;
        let held = run!(u.shared.lock());
        let mut old = heap_future(|| u.shared.refresh_tx_power(pdev));
        ensure!(
            old.as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending(),
            "old stats query waits for native runtime lock"
        );
        drop(held);
        // Actual firmware/CE/HTC/DP reset and MAC reconstruction while the
        // old task is unscheduled, then a real successor native query.
        crash(&u, FwNotice::Reset(MhiNotify::SysError));
        let (_, error, _, _) = latched(|| pump(&u, 1));
        ensure!(
            error == 0 && !u.shared.is_dead(),
            "physical reset/native MAC reconstruction"
        );
        ensure!(
            run!(u.netdev.mac.lock()).tx_power_query_pdev() == Some(pdev),
            "successor query uses actually restored MAC channel context"
        );
        run!(u.shared.refresh_tx_power(pdev)).map_err(|_| "successor stats request")?;
        pump(&u, 1);
        ensure!(
            count(&u) == 1,
            "successor owns sole post-reset native query"
        );
        ensure!(
            old.as_mut().poll(&mut Context::from_waker(Waker::noop()))
                == Poll::Ready(Err(runtime::ESHUTDOWN)),
            "old task cannot post into successor runtime"
        );
        pump(&u, 1);
        ensure!(count(&u) == 1, "old task never publishes duplicate request");
        u.dev
            .st
            .borrow_mut()
            .world
            .events
            .push_back(response(pdev, 23));
        pump(&u, 2);
        ensure!(
            u.shared.firmware_tx_power_dbm() == Some(11),
            "old task preserves successor response ownership"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k/integration",
    smoke_ath11k_int_power_query_old_waiter_cannot_post_after_reset
);

/// cfg80211 `wiphy_suspend` (net/wireless/sysfs.c): `rdev_suspend` → 1 (what
/// `ath11k_wow_op_suspend` returns for any arming failure) means "suspend
/// again without WoWLAN" (`cfg80211_leave_all` + `rdev_suspend(NULL)`), not
/// a failed system suspend; only a completed arming stays in WoWLAN.
fn smoke_ath11k_wowlan_suspend_failure_falls_back_cold() -> TestResult {
    check(|| {
        use super::super::iface::wowlan_suspend_falls_back;
        ensure!(
            !wowlan_suspend_falls_back(Ok(true)),
            "armed + MHI M3: WoWLAN suspend"
        );
        ensure!(
            wowlan_suspend_falls_back(Ok(false)),
            "no open interface to arm: cold suspend"
        );
        // A WOW_ENABLE suspend-ACK timeout (ETIMEDOUT 110), an MHI M3
        // refusal (EBUSY 16) and an NACKed enable (EIO 5) all return 1
        // from ath11k_wow_op_suspend.
        for errno in [110, 16, 5] {
            ensure!(
                wowlan_suspend_falls_back(Err(errno)),
                "failed arming: cold suspend, not a failed suspend"
            );
        }
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k/integration",
    smoke_ath11k_wowlan_suspend_failure_falls_back_cold
);

/// `ath11k_pdev_ctl_failsafe_check_event` (wmi.c:8316-8339): a pdev-wide
/// diagnostic consumed once by the runtime; a non-zero status (firmware
/// capped TX power at 10 dBm, no CTL entry in the BDF) is warned about.
fn smoke_ath11k_int_ctl_failsafe_check_event() -> TestResult {
    check(|| {
        let u = rig(HwRev::Wcn6855Hw21)?;
        let failsafe = |status: u32| wmi_event(0x401d, &[tlv(0x2fa, &le(&[0, status]))]);
        u.dev.st.borrow_mut().world.events.push_back(failsafe(1));
        pump(&u, 2);
        {
            let rt = run!(u.shared.lock());
            ensure!(
                rt.stats.ctl_failsafe_events == 1 && rt.stats.ctl_failsafe_status == 1,
                "failsafe status 1 recorded"
            );
        }
        u.dev.st.borrow_mut().world.events.push_back(failsafe(0));
        pump(&u, 2);
        let rt = run!(u.shared.lock());
        ensure!(
            rt.stats.ctl_failsafe_events == 2 && rt.stats.ctl_failsafe_status == 0,
            "status 0: the BDF CTL entry is used"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k/integration",
    smoke_ath11k_int_ctl_failsafe_check_event
);

fn sent(u: &Up, cmd_id: u32) -> Vec<WmiCmd> {
    u.dev
        .st
        .borrow()
        .wmi
        .iter()
        .filter(|c| c.cmd_id == cmd_id)
        .cloned()
        .collect()
}

/// thermal.c over the composed fake: `ath11k_thermal_show_temp` sends
/// `WMI_PDEV_GET_TEMPERATURE_CMDID` and waits (5 s) for
/// `WMI_PDEV_TEMPERATURE_EVENTID`, reporting millidegrees; a single-pdev
/// part takes the event whatever its pdev id. No event is -ETIMEDOUT
/// after 5 s; a closed radio is -ENETDOWN with nothing sent. The cooling
/// device's set_cur_state sends `WMI_THERM_THROT_SET_CONF_CMDID` and
/// records the state, refuses > 100 with -EINVAL, and with the radio off
/// only records it.
fn smoke_ath11k_int_thermal_temperature_and_throttling() -> TestResult {
    check(|| {
        let u = rig(HwRev::Wcn6855Hw21)?;
        let pdev = run!(u.netdev.mac.lock()).pdev_id();
        // The firmware answers the command (never before it reaches the
        // target), echoing a foreign pdev id.
        u.dev.st.borrow_mut().world.temperature = Some((45, pdev + 1));
        let r = run!(u.shared.read_temperature_millic(pdev));
        ensure!(r == Ok(45_000), "45 C reported as 45000 m°C");
        ensure!(
            sent(&u, 0x4010) == [super::super::wmi::pdev_get_temperature_cmd(pdev)],
            "one PDEV_GET_TEMPERATURE"
        );
        u.dev.st.borrow_mut().world.temperature = None;
        let t0 = NOW.load(Ordering::Relaxed);
        let r = run!(u.shared.read_temperature_millic(pdev));
        ensure!(
            r == Err(runtime::ETIMEDOUT) && NOW.load(Ordering::Relaxed) - t0 >= 5_000,
            "no event: -ETIMEDOUT after ATH11K_THERMAL_SYNC_TIMEOUT_HZ"
        );
        ensure!(
            run!(u.shared.set_thermal_throttling(pdev, 50)).is_ok()
                && run!(u.shared.thermal_throttle_state()) == 50,
            "throttle state 50 recorded"
        );
        // wmi_send returns once the command is on the CE ring; let the
        // device model consume it before reading what it saw.
        u.dev.step();
        ensure!(
            sent(&u, 0x1d017) == [super::super::wmi::therm_throt_set_conf_cmd(pdev, 50)],
            "THERM_THROT_SET_CONF sent"
        );
        let refused = run!(u.shared.set_thermal_throttling(pdev, 101));
        u.dev.step();
        ensure!(
            refused == Err(runtime::EINVAL)
                && run!(u.shared.thermal_throttle_state()) == 50
                && sent(&u, 0x1d017).len() == 1,
            "101 > ATH11K_THERMAL_THROTTLE_MAX: -EINVAL, nothing sent"
        );
        drop(u);

        // The radio never opened (ar->state != ATH11K_STATE_ON).
        let u = up_down(wpa2_cfg())?;
        ensure!(
            run!(u.shared.read_temperature_millic(0)) == Err(runtime::ENETDOWN),
            "closed radio: -ENETDOWN"
        );
        ensure!(
            run!(u.shared.set_thermal_throttling(0, 20)).is_ok()
                && run!(u.shared.thermal_throttle_state()) == 20,
            "closed radio: state recorded"
        );
        ensure!(
            sent(&u, 0x4010).is_empty() && sent(&u, 0x1d017).is_empty(),
            "closed radio: nothing sent"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k/integration",
    smoke_ath11k_int_thermal_temperature_and_throttling
);

/// A second open station vif (vdev 1) on the rig's physical radio.
struct WowSibling {
    dev: narf_lib::tcb_arena::TcbArc<TNetdev>,
    name: &'static str,
    shared: Arc<TShared>,
}
impl Drop for WowSibling {
    fn drop(&mut self) {
        narf_net::iface::unregister(self.name);
        self.shared.release_vdev(1);
    }
}

/// The rig with WMI_TLV_SERVICE_WOW advertised to both vifs' MACs.
fn wow_rig() -> Result<(Up, WowSibling), &'static str> {
    let u = up_caps(wpa2_cfg(), |caps| {
        caps.svc.set(super::super::wmi::WMI_TLV_SERVICE_WOW)
    })?;
    ensure!(
        u.shared.reserve_vdev() == Some(1) && u.shared.assign_vdev_iftype(1, 2),
        "sibling station slot"
    );
    let (mut caps, reg) = {
        let rt = run!(u.shared.lock());
        (
            rt.device_caps().map_err(|_| "sibling caps")?,
            rt.core.reg_info.clone(),
        )
    };
    caps.svc.set(super::super::wmi::WMI_TLV_SERVICE_WOW);
    let own = [2, 3, 7, 0x12, 0x34, 0x58];
    caps.mac_addr = own;
    let mac = Mac::new(
        Port(u.shared.clone(), 1, 0),
        Port(u.shared.clone(), 1, 0),
        caps,
        MacConfig::wcn6855().with_vdev(1),
        reg.as_deref(),
    );
    let name = narf_net::iface::reserve_name("wlan%d");
    let (nd, _consumer) = Ath11kNetdev::new_on_vdev(
        name,
        u.shared.clone(),
        mac,
        own,
        Sinks {
            rx: rx_sink,
            link: link_sink,
            admin: admin_sink,
            disconnected: disc_sink,
            mlme_tx: mlme_tx_sink,
            control_port: control_port_sink,
        },
        1,
        2,
    );
    let dev = narf_lib::tcb_arena::TcbArc::new(nd);
    narf_net::iface::register(name, own, test_send);
    let sibling = WowSibling {
        dev,
        name,
        shared: u.shared.clone(),
    };
    sibling.dev.request_admin(true);
    run!(sibling.dev.service_once());
    ensure!(
        run!(sibling.dev.mac.lock()).vif().is_some(),
        "sibling vif open"
    );
    Ok((u, sibling))
}

fn wow_armed(dev: &narf_lib::tcb_arena::TcbArc<TNetdev>) -> bool {
    run!(dev.mac.lock()).wow_armed()
}

/// wow.c: `ath11k_wow_op_suspend` sets every arvif up, then
/// `ath11k_wow_enable` sends the pdev-wide WMI_WOW_ENABLE once for the radio
/// (retrying only after an endpoint-zero NACK, up to ATH11K_WOW_RETRY_NUM =
/// 3 tries, then -ETIMEDOUT with every vif cleaned up). Resume sends one
/// `ath11k_wow_wakeup` (WMI_WOW_HOSTWAKEUP_FROM_SLEEP) for the radio, then
/// each vif's cleanup.
fn smoke_ath11k_int_wowlan_enable_once_per_radio() -> TestResult {
    check(|| {
        use super::super::wmi as w;
        let (u, s) = wow_rig()?;
        let config = narf_wireless::WowlanConfig {
            disconnect: true,
            magic_packet: true,
            gtk_rekey_failure: false,
            patterns: Vec::new(),
            net_detect: None,
        };
        u.netdev
            .set_wowlan(Some(config.clone()))
            .map_err(|_| "root SET_WOWLAN")?;
        s.dev
            .set_wowlan(Some(config))
            .map_err(|_| "sibling SET_WOWLAN")?;
        let devices = vec![u.netdev.clone(), s.dev.clone()];
        let armed = run!(TNetdev::arm_wowlan_radio(&devices)).map_err(|_| "arm")?;
        u.dev.step();
        ensure!(
            armed.len() == 2 && wow_armed(&u.netdev) && wow_armed(&s.dev),
            "both open vifs armed"
        );
        let events = sent(&u, w::WMI_WOW_ENABLE_DISABLE_WAKE_EVENT_CMDID);
        ensure!(
            [0, 1].into_iter().all(|vdev| {
                events.contains(&w::wow_wakeup_event_cmd(vdev, w::wow_event::DEAUTH, true).unwrap())
            }),
            "each vif programmed its own wake sources"
        );
        ensure!(
            sent(&u, w::WMI_WOW_ENABLE_CMDID) == [w::wow_enable_cmd()],
            "one WMI_WOW_ENABLE for the radio"
        );
        run!(TNetdev::wake_wowlan_radio(&devices)).map_err(|_| "wake")?;
        u.dev.step();
        ensure!(
            sent(&u, w::WMI_WOW_HOSTWAKEUP_FROM_SLEEP_CMDID).len() == 1,
            "one host wakeup for the radio"
        );
        ensure!(
            !wow_armed(&u.netdev) && !wow_armed(&s.dev),
            "both vifs resumed"
        );

        // Endpoint zero NACKs every try: three WOW_ENABLE, then -ETIMEDOUT,
        // and the vifs are cleaned up, not armed.
        u.dev.st.borrow_mut().wow_nacks = 3;
        let r = run!(TNetdev::arm_wowlan_radio(&devices));
        u.dev.step();
        ensure!(
            r.is_err_and(|e| e.errno == runtime::ETIMEDOUT),
            "NACKed enable: -ETIMEDOUT"
        );
        ensure!(
            sent(&u, w::WMI_WOW_ENABLE_CMDID).len() == 1 + 3,
            "ATH11K_WOW_RETRY_NUM tries"
        );
        ensure!(
            !wow_armed(&u.netdev) && !wow_armed(&s.dev),
            "no vif left armed"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k/integration",
    smoke_ath11k_int_wowlan_enable_once_per_radio
);
