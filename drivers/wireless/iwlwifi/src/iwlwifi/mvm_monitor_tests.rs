// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.

use super::*;
use alloc::vec;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_wireless::monitor::Channel;

/// ADD_STA v12 sniffer station against `struct iwl_mvm_add_sta_cmd`
/// (add_modify@0, tid_disable_tx@2, mac_id_n_color@4, addr@8, sta_id@16,
/// station_type@35, tfd_queue_msk@40; 48 octets).
fn smoke_iwl_mvm_monitor_snif_station_layout() -> TestResult {
    let body = snif_station(SNIF_STA);
    if body.len() != 48
        || body[0] != 0
        || body[2..4] != [0xff, 0xff]
        || body[4..8] != [0; 4]
        || body[8..14] != [0; 6]
        || body[16] != SNIF_STA
        || body[35] != 1
        || body[40..44] != [0; 4]
    {
        return TestResult::Fail("sniffer ADD_STA differs from iwl_mvm_add_int_sta_common");
    }
    let mut rest = body;
    rest[2] = 0;
    rest[3] = 0;
    rest[16] = 0;
    rest[35] = 0;
    if rest != [0; 48] {
        return TestResult::Fail("sniffer ADD_STA sets fields Linux leaves zero");
    }
    if snif_station(5)[16] != 5 {
        return TestResult::Fail("sniffer ADD_STA ignores the station id");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/monitor",
    smoke_iwl_mvm_monitor_snif_station_layout
);

/// The legacy PHY span recovered from a monitor plan reproduces
/// `iwl_mvm_get_ctrl_pos` and the cfg80211 center for 40/80/160MHz.
fn smoke_iwl_mvm_monitor_span_matches_ctrl_pos() -> TestResult {
    let mut flags = vec![0u32; 51];
    for (i, f) in flags.iter_mut().enumerate() {
        *f = match i {
            0..=10 => 1 | (1 << 9),
            // 36..64: valid, 40/80/160MHz.
            14..=21 => 1 | (1 << 9) | (1 << 10) | (1 << 11),
            _ => 0,
        };
    }
    let mut phy =
        super::super::super::ht_vht::Local::from_nvm(0x1c, 3, 3).with_nvm_channels(&flags);
    // VHT160 also needs the rate format v2/v3 the 160MHz offer encodes.
    phy.native_rates = 2;
    let channels = [
        1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 36, 40, 44, 48, 52, 56, 60, 64,
    ];
    let plan = |frequency_mhz, width, center1_mhz| {
        Plan::new(
            Channel {
                frequency_mhz,
                width,
                center1_mhz,
                center2_mhz: 0,
            },
            phy,
            &channels,
            &[],
        )
    };
    let cases: [(u32, u32, u32, u8, u8); 6] = [
        (2412, 2, 2422, 3, 1),
        (5200, 2, 5190, 38, 1),
        (5180, 3, 5210, 42, 2),
        (5220, 3, 5210, 42, 2),
        (5180, 5, 5250, 50, 3),
        (5300, 5, 5250, 50, 3),
    ];
    for (frequency, width, center, span_center, span_width) in cases {
        let Ok(plan) = plan(frequency, width, center) else {
            return TestResult::Fail("usable monitor chandef refused");
        };
        let Some(span) = span(&plan) else {
            return TestResult::Fail("wide monitor plan has no PHY span");
        };
        if span.center != span_center
            || span.width != span_width
            || span.control_position(plan.primary.number) != plan.ctrl_pos
        {
            return TestResult::Fail("monitor PHY span differs from the chandef");
        }
    }
    match plan(2437, 1, 2437) {
        Ok(p) if span(&p).is_none() => TestResult::Pass,
        _ => TestResult::Fail("20MHz monitor plan carries a span"),
    }
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/monitor",
    smoke_iwl_mvm_monitor_span_matches_ctrl_pos
);

/// The API77 injection program (tag11): its fence qualifies only monitor
/// injection (never an AP/GO role, nor an AP fence a monitor), its link
/// power is the lowest host ceiling of every subchannel capped at mvm's
/// 22 dBm NVM default, and a subchannel without initiation refuses it.
fn smoke_iwl_mvm_monitor_injection_power_role() -> TestResult {
    use narf_wireless::reg::{db::Database, RegFlags, RegRule, RegulatoryDomain};
    let rule = |start, end, power, flags| RegRule {
        freq_start_mhz: start,
        freq_end_mhz: end,
        max_bandwidth_mhz: 80,
        max_power_dbm: power,
        flags,
        dfs_cac_ms: 0,
    };
    let domain = |rules| RegulatoryDomain {
        country_code: *b"US",
        rules,
    };
    let own = [0x02, 0, 0, 0, 0, 1];
    // 36/40/44/48 at 80MHz around center 42.
    let span = Some(Span {
        center: 42,
        width: 2,
    });
    let open = domain(vec![rule(5170, 5250, 23, RegFlags::empty())]);
    let Ok(monitor) = ap_power::Plan::new_monitor(TxPowerSource::Linux, own, 36, span, &open)
    else {
        return TestResult::Fail("Linux monitor power plan refused an open 80MHz span");
    };
    if monitor.fence.check_monitor().is_err()
        || monitor.fence.check_role(false).is_ok()
        || monitor.fence.check_role(true).is_ok()
    {
        return TestResult::Fail("monitor fence role differs from MonitorInject");
    }
    if monitor.fence.radiated_dbm() != Ok(22) {
        return TestResult::Fail("Linux monitor power is not capped at the 22 dBm NVM default");
    }
    let Ok(ap) = ap_power::Plan::new(TxPowerSource::Linux, own, 36, &open) else {
        return TestResult::Fail("Linux AP power plan refused an open channel");
    };
    if ap.fence.check_monitor().is_ok() {
        return TestResult::Fail("an AP fence qualified monitor injection");
    }
    // A covering rule plus a lower one over channel 48 only.
    let low = domain(vec![
        rule(5170, 5250, 23, RegFlags::empty()),
        rule(5230, 5250, 14, RegFlags::empty()),
    ]);
    match ap_power::Plan::new_monitor(TxPowerSource::Linux, own, 36, span, &low) {
        Ok(plan) if plan.fence.radiated_dbm() == Ok(14) => {}
        _ => return TestResult::Fail("monitor power ignores the lowest subchannel ceiling"),
    }
    let passive = domain(vec![
        rule(5170, 5250, 23, RegFlags::empty()),
        rule(5230, 5250, 23, RegFlags::NO_IR),
    ]);
    if ap_power::Plan::new_monitor(TxPowerSource::Linux, own, 36, span, &passive).is_ok() {
        return TestResult::Fail("monitor power accepted a NO_IR subchannel");
    }
    // A policy transaction binds the monitor dispatch to a monitor fence.
    let db = alloc::sync::Arc::new(Database::new());
    db.install(open.clone());
    let source = mld_policy::Source::database(db.clone());
    let Ok(snapshot) = source.snapshot() else {
        return TestResult::Fail("policy fixture snapshot absent");
    };
    let Ok(transaction) = source.transaction(&snapshot) else {
        return TestResult::Fail("policy fixture transaction refused");
    };
    if transaction.with_mvm_monitor(ap.fence.clone()).is_ok() {
        return TestResult::Fail("monitor transaction accepted an AP fence");
    }
    let Ok(transaction) = source.transaction(&snapshot) else {
        return TestResult::Fail("policy fixture transaction refused");
    };
    if transaction.with_mvm_monitor(monitor.fence.clone()).is_err() {
        return TestResult::Fail("monitor transaction refused its own fence");
    }
    let emission = super::super::power::Emission::MonitorInject;
    if emission.tag() != 11 || emission.features() != 0 {
        return TestResult::Fail("MonitorInject NIPW tag or feature bits differ");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/monitor",
    smoke_iwl_mvm_monitor_injection_power_role
);
