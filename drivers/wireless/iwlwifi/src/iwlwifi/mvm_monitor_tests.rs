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
