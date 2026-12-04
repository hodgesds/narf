// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! Station power-save command layouts against Linux fw/api/power.h and the
//! mvm/mld/mac80211 decision sequence.
use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

fn word(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}
fn half(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}
fn check(f: impl FnOnce() -> Result<(), &'static str>) -> TestResult {
    f().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
fn require(condition: bool, why: &'static str) -> Result<(), &'static str> {
    condition.then_some(()).ok_or(why)
}

const AP: [u8; 6] = [2, 0x11, 0x22, 0x33, 0x44, 0x55];

fn fw(mac_pm_version: u8) -> Firmware {
    Firmware {
        mac_pm_version,
        device_power_version: 7,
        beacon_filter_v4: true,
        uapsd: true,
        p2p_scm_uapsd: false,
        short_pm_timeouts: false,
        dynamic_quota: true,
        ext_clock_valid: false,
    }
}

fn bss(dtim: u8) -> Bss {
    Bss {
        ap: AP,
        dtim_period: dtim,
        beacon_int: 100,
        radar: false,
        queues: [Queue::default(); 4],
    }
}

fn smoke_iwl_ps_device_power_flags_follow_scheme_and_d3() -> TestResult {
    check(|| {
        require(
            device_power(OpMode::Mvm, PowerScheme::Bps, false, false, 6, false) == [1, 0, 0, 0],
            "mvm BPS device power-save flag",
        )?;
        require(
            device_power(OpMode::Mvm, PowerScheme::Cam, false, false, 7, false) == [0; 4],
            "mvm CAM keeps the device awake",
        )?;
        require(
            device_power(OpMode::Mvm, PowerScheme::Bps, true, false, 7, false) == [0; 4],
            "mvm ps_disabled (CSA) keeps the device awake",
        )?;
        // NO_SLEEP_TILL_D3 needs POWER_TABLE_CMD v7 on mvm, not on mld.
        require(
            device_power(OpMode::Mvm, PowerScheme::Bps, false, true, 6, false) == [1, 0, 0, 0],
            "mvm v6 has no D3 no-sleep flag",
        )?;
        require(
            device_power(OpMode::Mvm, PowerScheme::Bps, false, true, 7, true) == [0x81, 0x10, 0, 0],
            "mvm v7 D3 + 32K clock flags",
        )?;
        require(
            device_power(OpMode::Mld, PowerScheme::Bps, false, true, 0, false) == [0x81, 0, 0, 0],
            "mld D3 device power",
        )?;
        require(ps_on_by_default(POWER_SCHEME), "PS_ON_BY_DEFAULT under BPS")?;
        require(
            !ps_on_by_default(PowerScheme::Cam),
            "CAM clears PS_ON_BY_DEFAULT",
        )
    })
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/ps",
    smoke_iwl_ps_device_power_flags_follow_scheme_and_d3
);

fn smoke_iwl_ps_mvm_mac_power_v2_layout() -> TestResult {
    check(|| {
        let mut input = MacInputs {
            id_and_color: 0x0102,
            dtim_period: 3,
            beacon_int: 100,
            ps: false,
            pm_enabled: true,
            allow_uapsd: true,
            ..MacInputs::default()
        };
        let firmware = fw(1);
        // Awake: keep-alive max(ceil(3*3*100*1024us), 25s) and PS allowed.
        let awake = mvm_mac_power(&input, &firmware, PowerScheme::Bps);
        require(awake.len() == 40, "iwl_mac_power_cmd_v2 is 40 bytes")?;
        require(word(&awake, 0) == 0x0102, "id_and_color")?;
        require(half(&awake, 4) == POWER_SAVE_ENA, "awake flags")?;
        require(half(&awake, 6) == 25, "keep-alive floor")?;
        require(awake[8..].iter().all(|b| *b == 0), "awake has no timeouts")?;
        input.dtim_period = 100;
        require(
            half(&mvm_mac_power(&input, &firmware, PowerScheme::Bps), 6) == 31,
            "keep-alive 3*DTIM rounded up",
        )?;
        input.dtim_period = 1;
        input.ps = true;
        let ps = mvm_mac_power(&input, &firmware, PowerScheme::Bps);
        require(
            half(&ps, 4) == POWER_SAVE_ENA | POWER_MANAGEMENT_ENA | UAPSD_MISBEHAVING_ENA,
            "PM flags without SMPS on MAC_PM v1",
        )?;
        require(
            word(&ps, 8) == 100_000 && word(&ps, 12) == 100_000,
            "default PS timeouts",
        )?;
        require(
            word(&ps, 16) == 50_000 && word(&ps, 20) == 50_000,
            "uAPSD timeouts",
        )?;
        require(ps[34..38] == [20, 8, 50, 50], "heavy traffic thresholds")?;
        require(ps[32] == 0 && ps[31] == 0, "no uAPSD ACs")?;
        // v2 adds ENABLE_SMPS; LPRX on a 1/6 Mbps beacon; LP skips DTIM.
        input.beacon_lprx = true;
        let lp = mvm_mac_power(&input, &fw(2), PowerScheme::Lp);
        require(half(&lp, 4) & ENABLE_SMPS != 0, "SMPS on MAC_PM v2")?;
        require(
            half(&lp, 4) & LPRX_ENA != 0 && lp[24] == 75,
            "LPRX threshold",
        )?;
        require(
            half(&lp, 4) & SKIP_OVER_DTIM != 0 && lp[25] == 2,
            "LP skips 2 DTIMs",
        )?;
        // A misbehaving AP / AP concurrency removes the uAPSD block.
        input.allow_uapsd = false;
        let plain = mvm_mac_power(&input, &firmware, PowerScheme::Bps);
        require(plain[16..24].iter().all(|b| *b == 0), "no uAPSD block")?;
        require(
            half(&plain, 4) & UAPSD_MISBEHAVING_ENA == 0,
            "no misbehaving flag",
        )?;
        // All four uAPSD ACs: snooze and the VO QNDP TID.
        input.allow_uapsd = true;
        input.queues = [Queue {
            uapsd: true,
            acm: false,
        }; 4];
        let all = mvm_mac_power(&input, &firmware, PowerScheme::Bps);
        require(
            half(&all, 4) & (ADVANCE_PM_ENA | SNOOZE_ENA) == ADVANCE_PM_ENA | SNOOZE_ENA,
            "snooze",
        )?;
        require(all[32] == 0xf && all[31] == 6, "AC flags and QNDP TID")?;
        require(
            half(&all, 26) == 25 && half(&all, 28) == 50,
            "snooze interval/window",
        )?;
        require(all[34..36] == [30, 20], "snooze heavy thresholds")?;
        // CAM / ps_disabled send only identity and keep-alive.
        input.ps_disabled = true;
        let off = mvm_mac_power(&input, &firmware, PowerScheme::Bps);
        require(
            half(&off, 4) == 0 && off[8..].iter().all(|b| *b == 0),
            "ps_disabled",
        )
    })
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/ps",
    smoke_iwl_ps_mvm_mac_power_v2_layout
);

fn smoke_iwl_ps_mld_mac_power_v2_v3_layouts() -> TestResult {
    check(|| {
        let mut input = MacInputs {
            dtim_period: 1,
            beacon_int: 100,
            ..MacInputs::default()
        };
        let v3 = mld_mac_power(&input, &fw(3), PowerScheme::Bps);
        require(v3.len() == 20, "iwl_mac_power_cmd v3 is 20 bytes")?;
        require(half(&v3, 4) == POWER_SAVE_ENA, "v3 awake flags")?;
        require(word(&v3, 8) == 100_000, "v3 timeouts even when awake")?;
        let v2 = mld_mac_power(&input, &fw(2), PowerScheme::Bps);
        require(
            v2.len() == 40 && v2[8..].iter().all(|b| *b == 0),
            "v2 awake returns early",
        )?;
        input.ps = true;
        let v3 = mld_mac_power(&input, &fw(3), PowerScheme::Bps);
        require(
            half(&v3, 4) == POWER_SAVE_ENA | POWER_MANAGEMENT_ENA | ENABLE_SMPS,
            "mld PS flags",
        )?;
        input.tdls = true;
        let tdls = mld_mac_power(&input, &fw(3), PowerScheme::Bps);
        require(half(&tdls, 4) == POWER_SAVE_ENA, "TDLS peer blocks PM")?;
        input.tdls = false;
        input.queues[2] = Queue {
            uapsd: true,
            acm: false,
        };
        let v2 = mld_mac_power(&input, &fw(2), PowerScheme::Bps);
        require(
            half(&v2, 4) & (ADVANCE_PM_ENA | UAPSD_MISBEHAVING_ENA)
                == ADVANCE_PM_ENA | UAPSD_MISBEHAVING_ENA,
            "v2 uAPSD flags",
        )?;
        require(v2[32] == 1 << 2 && v2[31] == 0, "BE uAPSD AC and QNDP TID0")?;
        require(
            word(&v2, 16) == 50_000 && v2[34..38] == [0; 4],
            "v2 uAPSD timeouts only",
        )?;
        input.d3 = true;
        input.dtim_period = 3;
        let d3 = mld_mac_power(&input, &fw(3), PowerScheme::Bps);
        require(
            half(&d3, 4) & SKIP_OVER_DTIM != 0 && d3[17] == 3,
            "D3 skip 900/300 TU",
        )?;
        require(word(&d3, 8) == 10_000, "D3 timeouts")
    })
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/ps",
    smoke_iwl_ps_mld_mac_power_v2_v3_layouts
);

fn smoke_iwl_ps_beacon_filter_layout_and_cqm() -> TestResult {
    check(|| {
        let v4 = beacon_filter(true, false, None, false);
        require(
            v4.len() == 60 && beacon_filter(false, true, None, false).len() == 44,
            "lengths",
        )?;
        let expected = [5u32, 1, 72, 112, 1, 5, 1, 0, 0, 6, 0];
        for (index, value) in expected.iter().enumerate() {
            require(word(&v4, index * 4) == *value, "IWL_BF_CMD_CONFIG_DEFAULTS")?;
        }
        require(v4[44..].iter().all(|b| *b == 0), "no absolute thresholds")?;
        let cqm = beacon_filter(true, true, Some((-70, 4)), true);
        require(
            word(&cqm, 0) == 4 && word(&cqm, 8) == 70,
            "CQM hysteresis/threshold",
        )?;
        require(
            word(&cqm, 36) == 9 && word(&cqm, 40) == 1,
            "D3 escape and beacon abort",
        )?;
        require(
            beacon_filter_disabled(true) == alloc::vec![0; 60],
            "disabled form",
        )
    })
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/ps",
    smoke_iwl_ps_beacon_filter_layout_and_cqm
);

fn smoke_iwl_ps_beacon_rate_lprx_formats() -> TestResult {
    check(|| {
        require(beacon_rate_lprx(0, 2), "v2 CCK 1M")?;
        require(beacon_rate_lprx(1 << 8, 3), "v3 OFDM 6M")?;
        require(!beacon_rate_lprx((1 << 8) | 1, 2), "v2 OFDM 9M")?;
        require(!beacon_rate_lprx(2 << 8, 2), "v2 HT")?;
        require(beacon_rate_lprx(10 | (1 << 9), 1), "v1 CCK 1M PLCP")?;
        require(beacon_rate_lprx(13, 1), "v1 OFDM 6M PLCP")?;
        require(!beacon_rate_lprx(13 | (1 << 8), 1), "v1 HT")
    })
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/ps",
    smoke_iwl_ps_beacon_rate_lprx_formats
);

fn smoke_iwl_ps_station_follows_mac80211_powersave_allowed() -> TestResult {
    check(|| {
        let device = device_power(OpMode::Mvm, PowerScheme::Bps, false, false, 7, false);
        require(
            Station::new(
                OpMode::Mvm,
                fw(99),
                PowerScheme::Bps,
                0,
                false,
                false,
                device,
            )
            .is_err(),
            "unknown MAC power version refused",
        )?;
        let mut station = Station::new(
            OpMode::Mvm,
            fw(1),
            PowerScheme::Bps,
            0,
            false,
            false,
            device,
        )
        .map_err(|_| "known ABI refused")?;
        require(station.next().is_none(), "nothing before association")?;
        station.associate(bss(2), true, false);
        // Associated (BEACON_INFO), not authorized: awake MAC power and the
        // beacon filter without beacon abort.
        let mac = station.next().ok_or("assoc MAC power")?;
        require(
            (mac.group, mac.command, mac.slot) == (1, 0xa9, Slot::Mac),
            "MAC slot",
        )?;
        require(
            half(&mac.body, 4) == POWER_SAVE_ENA,
            "awake before AUTHORIZED",
        )?;
        require(station.next().is_none(), "one command in flight")?;
        station.complete(true);
        let filter = station.next().ok_or("BEACON_INFO beacon filter")?;
        require(word(&filter.body, 40) == 0, "no beacon abort before PS")?;
        station.complete(true);
        require(!station.pending(), "reconciled")?;
        // Port opens: PM in MAC power, beacon filter with beacon abort.
        station.set_authorized(true);
        let mac = station.next().ok_or("authorized MAC power")?;
        require(
            half(&mac.body, 4) & POWER_MANAGEMENT_ENA != 0,
            "PM after AUTHORIZED",
        )?;
        station.complete(true);
        let filter = station.next().ok_or("beacon filter")?;
        require(
            (filter.command, filter.slot) == (0xd2, Slot::Filter),
            "filter slot",
        )?;
        require(word(&filter.body, 40) == 1, "beacon abort with PM")?;
        station.complete(true);
        require(station.next().is_none(), "steady state")?;
        // User disables PS: PM off and beacon abort off, in Linux's order.
        station.set_user_ps(false);
        let mac = station.next().ok_or("PS off MAC power")?;
        require(half(&mac.body, 4) == POWER_SAVE_ENA, "PS off")?;
        station.complete(true);
        let filter = station.next().ok_or("PS off filter")?;
        require(word(&filter.body, 40) == 0, "no beacon abort while awake")?;
        // A failed receipt is resent.
        station.complete(false);
        require(
            station.next().is_some_and(|c| c.slot == Slot::Filter),
            "resend",
        )?;
        station.complete(true);
        // The misbehaving-AP notification removes the uAPSD block.
        station.set_user_ps(true);
        require(
            station.uapsd_misbehaving(&[1, 0, 0, 0, 0, 0, 0, 0], 1),
            "misbehaving AP recorded",
        )?;
        let mac = station.next().ok_or("misbehaving MAC power")?;
        require(
            half(&mac.body, 4) & UAPSD_MISBEHAVING_ENA == 0,
            "uAPSD disabled for AP",
        )?;
        station.complete(true);
        let _ = station.next().map(|_| station.complete(true));
        // Re-association to the same AP keeps it, a different AP clears it.
        station.disassociate();
        station.associate(
            Bss {
                ap: [2; 6],
                ..bss(1)
            },
            true,
            true,
        );
        station.set_authorized(true);
        let mac = station.next().ok_or("new AP MAC power")?;
        require(
            half(&mac.body, 4) & (UAPSD_MISBEHAVING_ENA | LPRX_ENA)
                == UAPSD_MISBEHAVING_ENA | LPRX_ENA,
            "new AP: uAPSD and LPRX",
        )
    })
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/ps",
    smoke_iwl_ps_station_follows_mac80211_powersave_allowed
);

fn smoke_iwl_ps_mld_station_needs_beacon_info_and_uapsd_default_off() -> TestResult {
    check(|| {
        let device = device_power(OpMode::Mld, PowerScheme::Bps, false, false, 7, false);
        let mut station = Station::new(
            OpMode::Mld,
            fw(3),
            PowerScheme::Bps,
            0,
            false,
            false,
            device,
        )
        .map_err(|_| "mld ABI refused")?;
        require(!station.supports_uapsd(), "uapsd_disable default")?;
        let mut queues = bss(0);
        queues.queues[0].uapsd = true;
        station.associate(queues, false, false);
        station.set_authorized(true);
        require(
            !station.vif_ps(),
            "no PS without have_beacon on a non-MLO wiphy",
        )?;
        let mac = station.next().ok_or("mld awake MAC power")?;
        require(mac.body.len() == 20 && mac.body[19] == 0, "masked uAPSD AC")?;
        station.complete(true);
        require(station.next().is_none(), "no filter before BEACON_INFO/CQM")?;
        require(
            station.observe_beacon(Some(0), true),
            "first beacon is BEACON_INFO",
        )?;
        require(
            !station.observe_beacon(Some(3), true),
            "later beacons are not",
        )?;
        require(station.vif_ps(), "PS allowed after the beacon")?;
        let mac = station.next().ok_or("mld PS MAC power")?;
        require(
            half(&mac.body, 4) == POWER_SAVE_ENA | POWER_MANAGEMENT_ENA | ENABLE_SMPS | LPRX_ENA,
            "mld PS + LPRX flags",
        )?;
        station.complete(true);
        let filter = station.next().ok_or("mld filter")?;
        require(
            word(&filter.body, 40) == 1,
            "mld always enables beacon abort",
        )?;
        station.complete(true);
        station.set_cqm(Some((-75, 3)));
        let filter = station.next().ok_or("CQM filter update")?;
        require(
            word(&filter.body, 0) == 3 && word(&filter.body, 8) == 75,
            "CQM thresholds",
        )
    })
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/ps",
    smoke_iwl_ps_mld_station_needs_beacon_info_and_uapsd_default_off
);

fn smoke_iwl_ps_cqm_signal_follows_update_link_sig() -> TestResult {
    check(|| {
        let device = device_power(OpMode::Mvm, PowerScheme::Bps, false, false, 7, false);
        let mut station = Station::new(
            OpMode::Mvm,
            fw(1),
            PowerScheme::Bps,
            0,
            false,
            false,
            device,
        )
        .map_err(|_| "mvm ABI refused")?;
        require(
            station.cqm_signal(-60).is_none(),
            "no event before association",
        )?;
        station.associate(bss(1), true, false);
        require(
            station.cqm_signal(-60).is_none(),
            "no event without a threshold",
        )?;
        station.set_cqm(Some((-70, 5)));
        require(station.cqm_signal(0).is_none(), "zero RSSI is skipped")?;
        require(
            station.cqm_signal(-60) == Some((true, -60)),
            "first event above",
        )?;
        require(station.cqm_signal(-62).is_none(), "inside hysteresis")?;
        require(
            station.cqm_signal(-75) == Some((false, -75)),
            "below threshold",
        )?;
        require(
            station.cqm_signal(-78).is_none(),
            "below, within hysteresis",
        )?;
        require(
            station.cqm_signal(-81) == Some((false, -81)),
            "below by more than hyst",
        )?;
        require(station.cqm_signal(-69) == Some((true, -69)), "back above")?;
        // mvm forgets the last event on BSS_CHANGED_CQM.
        station.set_cqm(Some((-50, 2)));
        require(
            station.cqm_signal(-69) == Some((false, -69)),
            "mvm reset last event",
        )?;
        station.set_cqm(None);
        require(station.cqm_signal(-90).is_none(), "disabled")
    })
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/ps",
    smoke_iwl_ps_cqm_signal_follows_update_link_sig
);

fn smoke_iwl_ps_statistics_beacon_filter_energy_layouts() -> TestResult {
    check(|| {
        let mut legacy = alloc::vec![0u8; 480];
        legacy[1] = 15;
        legacy[2..4].copy_from_slice(&480u16.to_le_bytes());
        legacy[8..12].copy_from_slice(&63u32.to_le_bytes());
        legacy[36..40].copy_from_slice(&40u32.to_le_bytes());
        require(
            legacy_stats_filter_energy(&legacy, 15, 0) == Some(63),
            "v15 per_mac[0]",
        )?;
        require(
            legacy_stats_filter_energy(&legacy, 15, 1) == Some(40),
            "v15 per_mac[1]",
        )?;
        require(
            legacy_stats_filter_energy(&legacy, 14, 0).is_none(),
            "v14 not admitted",
        )?;
        legacy[0] = 1;
        require(
            legacy_stats_filter_energy(&legacy, 15, 0).is_none(),
            "non-operational type",
        )?;
        let mut oper = alloc::vec![0u8; 444];
        oper[4..8].copy_from_slice(&58u32.to_le_bytes());
        require(
            oper_stats_filter_energy(OpMode::Mvm, &oper, 0) == Some(58),
            "v3 per_link[0]",
        )?;
        oper.resize(492, 0);
        require(
            oper_stats_filter_energy(OpMode::Mvm, &oper, 0).is_none(),
            "mvm needs v3",
        )?;
        require(
            oper_stats_filter_energy(OpMode::Mld, &oper, 0) == Some(58),
            "mld v4",
        )
    })
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/ps",
    smoke_iwl_ps_statistics_beacon_filter_energy_layouts
);
