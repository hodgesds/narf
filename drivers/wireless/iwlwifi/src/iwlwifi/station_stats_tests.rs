// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! Station statistics: rate_n_flags decoding (iwl_mvm_set_sta_rate), the
//! RX signal, TX status accounting, the v15 / OPER / PART1 statistics
//! layouts and the published GET_STATION / GET_SURVEY records.
use super::*;
use alloc::vec;
use narf_kernel_test::{kernel_test_in, TestResult};

fn check(f: impl FnOnce() -> Result<(), &'static str>) -> TestResult {
    f().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
fn require(condition: bool, why: &'static str) -> Result<(), &'static str> {
    condition.then_some(()).ok_or(why)
}
fn put(payload: &mut [u8], at: usize, value: u32) {
    payload[at..at + 4].copy_from_slice(&value.to_le_bytes());
}
fn put64(payload: &mut [u8], at: usize, value: u64) {
    payload[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

fn smoke_iwl_station_rate_n_flags_to_rate_info() -> TestResult {
    check(|| {
        // CCK index 3 = 11 Mb/s; OFDM index 7 (+IWL_FIRST_OFDM_RATE) = 54.
        require(
            rate_info(0x0003).map(|r| r.bitrate_100kbps) == Some(110),
            "CCK 11M",
        )?;
        require(
            rate_info(0x0107).map(|r| r.bitrate_100kbps) == Some(540),
            "OFDM 54M",
        )?;
        require(rate_info(0x0004).is_none(), "CCK index 4 is not a rate")?;
        // HT: NSS bit 5 -> MCS 15, 40 MHz, short GI.
        let ht = rate_info(0x0200 | 0x20 | 7 | (1 << 11) | (1 << 20)).ok_or("HT")?;
        require(
            ht.ht_mcs == Some(15)
                && ht.width_mhz == 40
                && ht.short_gi
                && ht.bitrate_100kbps == 3000,
            "HT MCS15 40 MHz SGI",
        )?;
        // VHT MCS 9, 2 SS, 80 MHz.
        let vht = rate_info(0x0300 | 0x20 | 9 | (2 << 11)).ok_or("VHT")?;
        require(
            vht.vht_mcs == Some((9, 2)) && vht.width_mhz == 80 && vht.bitrate_100kbps == 7800,
            "VHT MCS9 2SS 80 MHz",
        )?;
        // HE SU, GI/LTF 2 -> 1.6 us; HE trigger-based GI/LTF 0 -> 1.6 us;
        // 106-tone RU and DCM.
        let su = rate_info(0x0400 | 11 | (2 << 11) | (2 << 20)).ok_or("HE SU")?;
        require(
            su.he_mcs == Some((11, 1, 1)) && su.he_ru_alloc.is_none(),
            "HE SU GI",
        )?;
        let tb = rate_info(0x0400 | 7 | (3 << 23) | (1 << 26) | (1 << 18)).ok_or("HE TB")?;
        require(
            tb.he_mcs == Some((7, 1, 1)) && tb.he_ru_alloc == Some(2) && tb.he_dcm,
            "HE TB GI, RU 106 and DCM",
        )?;
        // EHT and 320 MHz cannot be carried.
        require(rate_info(0x0500 | 3).is_none(), "EHT")?;
        require(rate_info(0x0400 | 3 | (4 << 11)).is_none(), "320 MHz")?;
        // iwl_v3_rate_from_v2_v3: v2 NSS bit 4 -> v3 bit 5; v1 refused.
        require(
            rate_v3(0x0300 | 0x10 | 9, Some(2)) == Some(0x0300 | 0x20 | 9),
            "v2 NSS",
        )?;
        require(rate_v3(0x1234, Some(3)) == Some(0x1234), "v3 as is")?;
        require(rate_v3(0x1234, Some(1)).is_none(), "v1 refused")?;
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/stats",
    smoke_iwl_station_rate_n_flags_to_rate_info
);

fn smoke_iwl_station_rx_tx_accounting() -> TestResult {
    check(|| {
        let (signal, chains) = rx_signal([40, 0], 1 << 14);
        require(signal == -40 && chains == [Some(-40), None], "chain A only")?;
        require(rx_signal([0, 0], 0).0 == i8::MIN, "no energy is S8_MIN")?;
        let mut radio = Radio::default();
        radio.tx_response(2, true, 5);
        let mut stats = Counters::new(OpMode::Mvm, Some(3), true, &radio, 1_000);
        radio.tx_response(3, false, 6);
        radio.tx_response(1, true, 1_500);
        // Unicast QoS data from the AP: bytes, packets, signal, last rate.
        let mut data = vec![0u8; 60];
        data[0] = 0x88;
        data[1] = 0x02;
        stats.rx(&data, [50, 45], 0x0300 | 9 | (3 << 14), 1_200);
        // A beacon (group addressed) counts but leaves the rate alone.
        let mut beacon = vec![0u8; 40];
        beacon[0] = 0x80;
        beacon[4] = 0xff;
        stats.rx(&beacon, [52, 0], 0x0003 | (1 << 14), 1_400);
        stats.tx(100);
        stats.tx(1500);
        // TLC update for station 0 with IWL_TLC_NOTIF_FLAG_RATE.
        let mut tlc = [0u8; 20];
        put(&mut tlc, 4, 1);
        put(&mut tlc, 8, 0x0200 | 7);
        stats.tlc(&tlc);
        let mut foreign = tlc;
        foreign[0] = 3;
        put(&mut foreign, 8, 0x0003);
        stats.tlc(&foreign);
        let info = stats.snapshot(&radio, [2; 6], true, false).at(4_000);
        require(
            info.rx_packets == Some(2) && info.rx_bytes == Some(100),
            "RX packets/bytes",
        )?;
        require(
            info.tx_packets == Some(2) && info.tx_bytes == Some(1600),
            "TX packets/bytes",
        )?;
        require(
            info.tx_retries == Some(4) && info.tx_failed == Some(1),
            "TX status since the station was added",
        )?;
        require(info.signal_dbm == Some(-52), "last signal")?;
        require(
            info.chain_signal_dbm[0] == Some(-52) && info.chain_signal_dbm[1].is_none(),
            "last chains",
        )?;
        require(
            info.rx_bitrate.and_then(|r| r.vht_mcs) == Some((9, 1)),
            "RX rate from unicast data only",
        )?;
        require(
            info.tx_bitrate.and_then(|r| r.ht_mcs) == Some(7),
            "TLC TX rate",
        )?;
        require(
            info.expected_throughput_kbps == Some(58576),
            "mac80211 expected throughput from the TX rate",
        )?;
        require(
            info.connected_time_s == Some(3) && info.inactive_time_ms == Some(2_500),
            "connected and inactive time",
        )?;
        require(
            info.beacon_loss_count == Some(0) && info.signal_avg_dbm.is_none(),
            "beacon loss / no average yet",
        )?;
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/stats",
    smoke_iwl_station_rx_tx_accounting
);

fn smoke_iwl_station_statistics_notifications() -> TestResult {
    check(|| {
        // TLV v15 (480 octets): header, CLEAR flag, per_mac[0] beacon
        // counter/energy, per_sta[0] energy, radio times.
        let mut v15 = vec![0u8; 480];
        v15[1] = 15;
        v15[2..4].copy_from_slice(&480u16.to_le_bytes());
        put(&mut v15, 4, 1);
        put(&mut v15, 16, 100);
        put(&mut v15, 20, 55);
        put(&mut v15, 384, 60);
        put64(&mut v15, 448, 9_000);
        put64(&mut v15, 456, 4_000);
        put64(&mut v15, 464, 50_000);
        put64(&mut v15, 472, 2_000);
        let mut radio = Radio::default();
        let mut stats = Counters::new(OpMode::Mvm, Some(2), false, &radio, 0);
        let mut wrong = v15.clone();
        wrong[1] = 14;
        stats.legacy_statistics(&mut radio, &wrong, 14);
        require(radio.survey(true).is_none(), "v14 refused")?;
        stats.legacy_statistics(&mut radio, &v15, 15);
        let info = stats.snapshot(&radio, [1; 6], true, false).at(0);
        require(
            info.beacon_rx == Some(200)
                && info.beacon_signal_avg_dbm == Some(-55)
                && info.signal_avg_dbm == Some(-60),
            "mvm beacon/energy from v15",
        )?;
        let survey = radio.survey(true).ok_or("survey")?;
        require(
            survey.frequency_mhz == 0
                && survey.time_rx_ms == Some(9)
                && survey.time_tx_ms == Some(4)
                && survey.time_ms == Some(50)
                && survey.time_scan_ms == Some(2),
            "legacy radio-wide survey record",
        )?;
        require(radio.survey(false).is_none(), "RADIO_BEACON_STATS required")?;

        // STATISTICS_OPER_NOTIF v3 (mvm) after a clear: accumulates.
        let mut oper = vec![0u8; 444];
        put(&mut oper, 12, 10);
        put(&mut oper, 16, 70);
        put(&mut oper, 380, 66);
        let mut mvm = Counters::new(OpMode::Mvm, Some(3), false, &radio, 0);
        mvm.oper_statistics(&oper);
        mvm.statistics_cleared();
        mvm.oper_statistics(&oper);
        let info = mvm.snapshot(&radio, [1; 6], true, false).at(0);
        require(
            info.beacon_rx == Some(20) && info.signal_avg_dbm == Some(-66),
            "mvm OPER v3 beacons and station energy",
        )?;
        require(
            {
                let mut v4 = oper.clone();
                v4.resize(492, 0);
                let mut c = Counters::new(OpMode::Mvm, Some(3), false, &radio, 0);
                c.oper_statistics(&v4);
                c.snapshot(&radio, [1; 6], true, false)
                    .at(0)
                    .signal_avg_dbm
                    .is_none()
            },
            "mvm refuses OPER v4",
        )?;
        // mld v4: beacon average only, no BEACON_RX; EMLSR drops driver fields.
        let mut v4 = vec![0u8; 492];
        put(&mut v4, 16, 61);
        put(&mut v4, 428, 63);
        let mut mld = Counters::new(OpMode::Mld, Some(3), false, &radio, 0);
        mld.oper_statistics(&v4);
        let info = mld.snapshot(&radio, [1; 6], true, false).at(0);
        require(
            info.beacon_rx.is_none()
                && info.beacon_signal_avg_dbm == Some(-61)
                && info.signal_avg_dbm == Some(-63),
            "mld OPER v4",
        )?;
        let emlsr = mld.snapshot(&radio, [1; 6], false, true).at(0);
        require(
            emlsr.signal_avg_dbm.is_none() && emlsr.beacon_signal_avg_dbm.is_none(),
            "mld EMLSR",
        )?;

        // PART1 v4: radio times summed over the per-link entries.
        let mut part1 = vec![0u8; 144];
        put64(&mut part1, 4, 3_000);
        put64(&mut part1, 12, 1_000);
        put64(&mut part1, 36, 2_000);
        let mut gen3 = Radio::default();
        gen3.part1(&part1, Some(3));
        require(gen3.survey(true).is_none(), "PART1 v3 refused")?;
        gen3.part1(&part1, Some(4));
        gen3.accumulate();
        let survey = gen3.survey(true).ok_or("PART1 survey")?;
        require(
            survey.time_rx_ms == Some(10)
                && survey.time_tx_ms == Some(2)
                && survey.time_ms.is_none()
                && survey.time_scan_ms.is_none(),
            "PART1 radio record (accumulated + current)",
        )?;
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/stats",
    smoke_iwl_station_statistics_notifications
);

#[cfg(feature = "builtin")]
fn smoke_iwl_station_published_record() -> TestResult {
    check(|| {
        let radio = Radio::default();
        let published = Published::new();
        require(published.station(Some([1; 6]), 0).is_none(), "empty")?;
        let stats = Counters::new(OpMode::Mld, Some(3), false, &radio, 0);
        published.publish(Some(stats.snapshot(&radio, [1; 6], true, false)), None);
        require(published.station(Some([1; 6]), 10).is_some(), "current BSS")?;
        require(published.station(Some([2; 6]), 10).is_none(), "other BSS")?;
        require(published.station(None, 10).is_none(), "not associated")?;
        require(published.survey().is_empty(), "no survey record")?;
        Ok(())
    })
}
#[cfg(feature = "builtin")]
kernel_test_in!(
    "drivers/wireless/iwlwifi/stats",
    smoke_iwl_station_published_record
);
