// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/realtek/rtw89/. See LICENSES.md.

use super::*;
use alloc::vec;
use narf_kernel_test::{kernel_test_in, TestResult};
include!("golden.rs");

pub(super) fn packet(kind: u8, payload: &[u8], long: bool, driver: usize) -> Vec<u8> {
    let offset = 4 + if long { 32 } else { 16 } + driver * 8;
    let mut bytes = vec![0; offset + payload.len()];
    let info = bytes.len() as u32 | 0xc000;
    bytes[..4].copy_from_slice(&info.to_le_bytes());
    let d0 = payload.len() as u32
        | ((kind as u32) << 24)
        | ((driver as u32) << 28)
        | if long { 1 << 31 } else { 0 };
    bytes[4..8].copy_from_slice(&d0.to_le_bytes());
    bytes[offset..].copy_from_slice(payload);
    bytes
}
fn smoke_rtw89_rx_metadata_matches_frozen_references() -> TestResult {
    for &(input, expected) in RXD {
        let mut bytes = vec![0; 128];
        for (offset, value) in [4, 8, 16].into_iter().zip(input) {
            bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        let actual = Descriptor::parse(&bytes).unwrap();
        let values = [
            actual.size as u32,
            actual.offset as u32,
            actual.kind as u32,
            actual.rate as u32,
            actual.bandwidth as u32,
            actual.crc_error as u32,
            actual.icv_error as u32,
        ];
        if values != expected {
            return TestResult::Fail("AX RXD layout differs from the frozen reference");
        }
    }
    for &(words, expected) in C2H {
        let mut bytes = vec![0; 12];
        bytes[..4].copy_from_slice(&words[0].to_le_bytes());
        bytes[4..8].copy_from_slice(&words[1].to_le_bytes());
        let parsed = C2h::parse(bytes).unwrap();
        if [
            parsed.category as u16,
            parsed.class as u16,
            parsed.function as u16,
            parsed.bytes.len() as u16,
        ] != expected
        {
            return TestResult::Fail("C2H envelope differs from the frozen reference");
        }
    }
    for &(word, expected) in RPP {
        let parsed = tx_transport::parse_report(&word.to_le_bytes()).unwrap();
        if [
            parsed.sequence,
            parsed.qsel as u16,
            parsed.status as u16,
            parsed.channel as u16,
            parsed.mac_id as u16,
        ] != expected
        {
            return TestResult::Fail("RPQ identity/channel differs from the frozen reference");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtw89",
    smoke_rtw89_rx_metadata_matches_frozen_references
);

fn smoke_rtw89_rx_segment_fcs_report_and_ack_boundaries() -> TestResult {
    let payload: Vec<u8> = (0..40).collect();
    for long in [false, true] {
        for driver in 0..8 {
            let bytes = packet(0, &payload, long, driver);
            let mut assembler = Assembler::default();
            match assembler.segment(&bytes, false) {
                Ok(Some(Event::Wifi(_, frame))) if frame == payload[..36] => {}
                _ => return TestResult::Fail("RX long/short/driver-info/FCS geometry"),
            }
        }
    }
    let mut first = packet(0, &payload, false, 0);
    first.truncate(4 + 16 + 13);
    let size = first.len() as u32 | 0x8000;
    first[..4].copy_from_slice(&size.to_le_bytes());
    let mut last = vec![0; 4];
    last.extend_from_slice(&payload[13..]);
    let size = last.len() as u32 | 0x4000;
    last[..4].copy_from_slice(&size.to_le_bytes());
    let mut assembler = Assembler::default();
    if assembler.segment(&first, false) != Ok(None)
        || !matches!(assembler.segment(&last, false), Ok(Some(Event::Wifi(_, frame))) if frame == payload[..36])
    {
        return TestResult::Fail("RX bounded multi-descriptor packet assembly");
    }
    // RXD claims one four-byte release, while the real RXBD contains two.
    let reports = [0x0000_1201u32, 0x0001_0001];
    let body: Vec<u8> = reports.into_iter().flat_map(u32::to_le_bytes).collect();
    let mut bytes = packet(7, &body, true, 2);
    let d0 = word(&bytes, 4).unwrap();
    bytes[4..8].copy_from_slice(&((d0 & !0x3fff) | 4).to_le_bytes());
    if !matches!(Assembler::default().segment(&bytes, true),
        Ok(Some(Event::Releases(records))) if records.len() == 2 && records[0].channel == 8 && records[1].channel == 0)
    {
        return TestResult::Fail("RPQ used RXD size instead of actual RXBD write_size");
    }
    bytes[4..8].copy_from_slice(&(d0 & !0x3fff).to_le_bytes());
    if !matches!(Assembler::default().segment(&bytes, true),
        Ok(Some(Event::Releases(records))) if records.len() == 2)
    {
        return TestResult::Fail("RPQ imposed an unused RXD packet-size requirement");
    }
    for done in [false, true] {
        let mut c2h = vec![0; 12];
        c2h[0] = 1;
        c2h[1] = u8::from(done);
        c2h[4] = 12;
        let w2: u32 = 1
            | (3 << 2)
            | (0x42 << 8)
            | if done {
                (9 << 16) | (0x8e << 24)
            } else {
                0x8e << 16
            };
        c2h[8..12].copy_from_slice(&w2.to_le_bytes());
        let parsed = C2h::parse(c2h).unwrap();
        if parsed.ack()
            != Ok(Some(Ack {
                category: 1,
                class: 3,
                function: 0x42,
                sequence: 0x8e,
                result: done.then_some(9),
            }))
        {
            return TestResult::Fail("receive/execution C2H acknowledgements confused");
        }
        if !matches!(Assembler::default().segment(&packet(10, &parsed.bytes, false, 0), false),
            Ok(Some(Event::Firmware(event))) if event.bytes.len() == 12)
        {
            return TestResult::Fail("C2H data incorrectly stripped a Wi-Fi FCS");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtw89",
    smoke_rtw89_rx_segment_fcs_report_and_ack_boundaries
);

fn smoke_rtw89_rx_malformed_extent_and_profile_never_publish_frames() -> TestResult {
    let payload = vec![0x5a; 40];
    let base = packet(0, &payload, false, 0);
    for end in 0..base.len() {
        if Assembler::default().segment(&base[..end], false).is_ok() {
            return TestResult::Fail("truncated RXBD or RXD accepted");
        }
    }
    for (offset, mask) in [(4, 0x4000u32), (4, 1 << 22), (4, 7 << 28)] {
        let mut bytes = base.clone();
        let w = word(&bytes, offset).unwrap() | mask;
        bytes[offset..offset + 4].copy_from_slice(&w.to_le_bytes());
        if Assembler::default().segment(&bytes, false).is_ok() {
            return TestResult::Fail("unsupported RXD shift/PHY/driver extent accepted");
        }
    }
    // A-MPDU subframes are ordinary MPDUs for the packet owner to admit.
    let mut ampdu = base.clone();
    ampdu[16..20].copy_from_slice(&(1u32 << 3).to_le_bytes());
    if !matches!(
        Assembler::default().segment(&ampdu, false),
        Ok(Some(Event::Wifi(meta, _))) if meta.ampdu && !meta.aggregate
    ) {
        return TestResult::Fail("A-MPDU subframe not surfaced with its flag");
    }
    for flag in [4, 1 << 9, 1 << 10] {
        let mut bytes = base.clone();
        bytes[16..20].copy_from_slice(&(flag as u32).to_le_bytes());
        if Assembler::default().segment(&bytes, false) != Ok(Some(Event::Dropped)) {
            return TestResult::Fail("bad FCS/ICV/hardware crypto became station RX");
        }
    }
    // AX_RXD_AMSDU / AMSDU_CUT (audit #2947 D4): Linux ignores these
    // descriptor bits and delivers the MPDU for mac80211 de-aggregation,
    // so the assembler surfaces it with the aggregate flag set.
    for flag in [1u32 << 5, 1 << 6] {
        let mut bytes = base.clone();
        bytes[16..20].copy_from_slice(&flag.to_le_bytes());
        if !matches!(
            Assembler::default().segment(&bytes, false),
            Ok(Some(Event::Wifi(meta, _))) if meta.aggregate
        ) {
            return TestResult::Fail("A-MSDU MPDU not surfaced for de-aggregation");
        }
    }
    let mut bytes = base.clone();
    bytes[1] &= !0x80;
    if Assembler::default().segment(&bytes, false) != Err(Error::Segment) {
        return TestResult::Fail("continuation without first descriptor accepted");
    }
    let mut c2h = vec![0; 12];
    c2h[0] = 1;
    c2h[4] = 11;
    if C2h::parse(c2h).is_ok() {
        return TestResult::Fail("inconsistent C2H header extent accepted");
    }
    let mut short = vec![0; 8];
    short[0] = 1;
    short[4] = 8;
    if C2h::parse(short).is_ok() {
        return TestResult::Fail("MAC ACK without actual third dword accepted");
    }
    let mut polluted = packet(7, &0x8000_0000u32.to_le_bytes(), false, 0);
    if Assembler::default().segment(&polluted, true).is_ok() {
        return TestResult::Fail("polluted RPQ report accepted");
    }
    polluted.pop();
    if Assembler::default().segment(&polluted, true).is_ok() {
        return TestResult::Fail("partial RPQ release record accepted");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtw89",
    smoke_rtw89_rx_malformed_extent_and_profile_never_publish_frames
);

/// PPDU status report: MAC info (one user, odd count padded), PLCP, then a
/// PHY status header with one fixed-length IE.
fn ppdu(rssi: u8, ie_map: u32, valid: bool, extra: usize) -> Vec<u8> {
    let mut body = vec![0u8; 8 + 8 + 8];
    body[0..4].copy_from_slice(&1u32.to_le_bytes()); // USR_NUM 1
    body[4..8].copy_from_slice(&(1u32 << 16).to_le_bytes()); // PLCP 8 bytes
                                                             // IE 4 is 8 bytes fixed; header 8 + IE 8 = 16 bytes.
    let w0 = ie_map
        | if valid { 1 << 7 } else { 0 }
        | ((2 + extra as u32) << 8)
        | (u32::from(rssi) << 24);
    let mut status = vec![0u8; 16 + extra * 8];
    status[0..4].copy_from_slice(&w0.to_le_bytes());
    status[8..12].copy_from_slice(&4u32.to_le_bytes());
    for i in 0..extra {
        status[16 + i * 8..20 + i * 8].copy_from_slice(&4u32.to_le_bytes());
    }
    body.extend_from_slice(&status);
    body
}
fn ppdu_packet(body: &[u8], to_self: bool, mac_id: u8) -> Vec<u8> {
    let mut bytes = packet(1, body, true, 0);
    let d0 = u32::from_le_bytes(bytes[4..8].try_into().unwrap()) | (1 << 23);
    bytes[4..8].copy_from_slice(&d0.to_le_bytes());
    bytes[16..20].copy_from_slice(&u32::from(to_self).to_le_bytes());
    bytes[24..28].copy_from_slice(&(u32::from(mac_id) << 16).to_le_bytes());
    bytes
}
fn smoke_rtw89_rx_ppdu_status_yields_rssi_only_when_linux_accepts() -> TestResult {
    let mut assembler = Assembler::default();
    let accepted = ppdu_packet(&ppdu(150, 11, true, 1), true, 0);
    if assembler.segment(&accepted, false)
        != Ok(Some(Event::PhyStatus(PhyStatus {
            mac_id: 0,
            rssi: 150,
            cfo: None,
            evm: 0,
            class: PpduClass::Cck,
        })))
    {
        return TestResult::Fail("valid PPDU status did not yield RSSI_AVG");
    }
    for (bytes, why) in [
        (
            ppdu_packet(&ppdu(150, 11, true, 1), false, 0),
            "not A1-matched",
        ),
        (
            ppdu_packet(&ppdu(150, 10, true, 1), true, 0),
            "IE map below RTW89_CCK_PKT",
        ),
        (
            ppdu_packet(&ppdu(150, 11, false, 1), true, 0),
            "PHY status not valid",
        ),
    ] {
        if assembler.segment(&bytes, false) != Ok(Some(Event::Dropped)) {
            return TestResult::Fail(why);
        }
    }
    // Header length disagreeing with the report, or an IE overrunning it.
    let mut short = ppdu(150, 11, true, 1);
    short.truncate(short.len() - 8);
    if phy_status(
        &Descriptor::parse(&ppdu_packet(&short, true, 0)).unwrap(),
        &short,
        false,
    )
    .is_some()
    {
        return TestResult::Fail("PHY status length mismatch accepted");
    }
    let mut overrun = ppdu(150, 11, true, 1);
    overrun[16 + 16..16 + 20].copy_from_slice(&1u32.to_le_bytes()); // IE1 is 32 bytes
    if phy_status(
        &Descriptor::parse(&ppdu_packet(&overrun, true, 0)).unwrap(),
        &overrun,
        false,
    )
    .is_some()
    {
        return TestResult::Fail("IE overrunning the PHY status accepted");
    }
    // MAC ID comes from long RXD dword5.
    let other = ppdu_packet(&ppdu(90, 11, true, 0), true, 3);
    if assembler.segment(&other, false)
        != Ok(Some(Event::PhyStatus(PhyStatus {
            mac_id: 3,
            rssi: 90,
            cfo: None,
            evm: 0,
            class: PpduClass::Cck,
        })))
    {
        return TestResult::Fail("PPDU status MAC ID not taken from RXD dword5");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtw89",
    smoke_rtw89_rx_ppdu_status_yields_rssi_only_when_linux_accepts
);

fn smoke_rtw89_rx_ppdu_status_ie01_cfo_matches_linux() -> TestResult {
    // One IE01 (32 bytes) carrying FD_CFO -3 (S(12,2)) in w1 [19:8].
    let mut body = vec![0u8; 24];
    body[0..4].copy_from_slice(&1u32.to_le_bytes());
    body[4..8].copy_from_slice(&(1u32 << 16).to_le_bytes());
    let w0 = 11 | (1 << 7) | (5 << 8) | (120 << 24);
    let mut status = vec![0u8; 40];
    status[0..4].copy_from_slice(&(w0 as u32).to_le_bytes());
    status[8..12].copy_from_slice(&1u32.to_le_bytes());
    status[12..16].copy_from_slice(&((0xffdu32) << 8).to_le_bytes());
    body.extend_from_slice(&status);
    let mut ofdm = ppdu_packet(&body, true, 0);
    let d1 = 4u32 << 16; // RTW89_HW_RATE_OFDM6
    ofdm[8..12].copy_from_slice(&d1.to_le_bytes());
    let mut assembler = Assembler::default();
    if assembler.segment(&ofdm, false)
        != Ok(Some(Event::PhyStatus(PhyStatus {
            mac_id: 0,
            rssi: 120,
            cfo: Some(-3),
            evm: 0,
            class: PpduClass::Ofdm,
        })))
    {
        return TestResult::Fail("IE01 FD_CFO not sign-extended from S(12,2)");
    }
    // CCK PPDUs carry no CFO sample (rate below RTW89_HW_RATE_OFDM6).
    let cck = ppdu_packet(&body, true, 0);
    if assembler.segment(&cck, false)
        != Ok(Some(Event::PhyStatus(PhyStatus {
            mac_id: 0,
            rssi: 120,
            cfo: None,
            evm: 0,
            class: PpduClass::Cck,
        })))
    {
        return TestResult::Fail("CCK PPDU produced a CFO sample");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtw89",
    smoke_rtw89_rx_ppdu_status_ie01_cfo_matches_linux
);
fn smoke_rtw89_rx_ppdu_class_follows_rate_mode_and_ofdm6() -> TestResult {
    // txrx.h `rtw89_get_data_rate_mode` + phy.c `sts_instance_add`:
    // NON_HT below OFDM6 -> CCK, NON_HT at/above OFDM6 -> OFDM, any
    // other mode -> non-legacy.
    for (rate, class) in [
        (0, PpduClass::Cck),
        (3, PpduClass::Cck),
        (4, PpduClass::Ofdm),
        (11, PpduClass::Ofdm),
        (0x80, PpduClass::NonLegacy),
        (0x8f, PpduClass::NonLegacy),
        (0x100, PpduClass::NonLegacy),
        (0x109, PpduClass::NonLegacy),
        (0x180, PpduClass::NonLegacy),
        (0x18b, PpduClass::NonLegacy),
    ] {
        if ppdu_class(rate) != class {
            return TestResult::Fail("PPDU class differs from the rate-mode split");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtw89",
    smoke_rtw89_rx_ppdu_class_follows_rate_mode_and_ofdm6
);
fn smoke_rtw89_rx_ppdu_status_ie01_evm_matches_linux() -> TestResult {
    // One IE01 (32 bytes) carrying `ofdm.evm_min` 0x2a in w2 [23:16].
    let mut body = vec![0u8; 24];
    body[0..4].copy_from_slice(&1u32.to_le_bytes());
    body[4..8].copy_from_slice(&(1u32 << 16).to_le_bytes());
    let w0 = 11 | (1 << 7) | (5 << 8) | (120 << 24);
    let mut status = vec![0u8; 40];
    status[0..4].copy_from_slice(&(w0 as u32).to_le_bytes());
    status[8..12].copy_from_slice(&1u32.to_le_bytes());
    status[12..16].copy_from_slice(&((0xffdu32) << 8).to_le_bytes());
    status[16..20].copy_from_slice(&(0x2au32 << 16).to_le_bytes());
    body.extend_from_slice(&status);
    let mut ofdm = ppdu_packet(&body, true, 0);
    let d1 = 4u32 << 16; // RTW89_HW_RATE_OFDM6
    ofdm[8..12].copy_from_slice(&d1.to_le_bytes());
    let mut assembler = Assembler::default();
    if assembler.segment(&ofdm, false)
        != Ok(Some(Event::PhyStatus(PhyStatus {
            mac_id: 0,
            rssi: 120,
            cfo: Some(-3),
            evm: 0x2a,
            class: PpduClass::Ofdm,
        })))
    {
        return TestResult::Fail("IE01 evm_min not taken from w2 GENMASK(23,16)");
    }
    // CCK PPDUs carry no EVM sample (rate below RTW89_HW_RATE_OFDM6):
    // Linux leaves `ofdm.evm_min` zeroed.
    let cck = ppdu_packet(&body, true, 0);
    if assembler.segment(&cck, false)
        != Ok(Some(Event::PhyStatus(PhyStatus {
            mac_id: 0,
            rssi: 120,
            cfo: None,
            evm: 0,
            class: PpduClass::Cck,
        })))
    {
        return TestResult::Fail("CCK PPDU produced an EVM sample");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtw89",
    smoke_rtw89_rx_ppdu_status_ie01_evm_matches_linux
);
fn smoke_rtw8852c_rx_ppdu_status_ie01_takes_premb_cfo() -> TestResult {
    // IE01 w1: FD_CFO [19:8] = -3, PREMB_CFO [31:20] = -5 (S(12,2)).
    let mut body = vec![0u8; 24];
    body[0..4].copy_from_slice(&1u32.to_le_bytes());
    body[4..8].copy_from_slice(&(1u32 << 16).to_le_bytes());
    let w0 = 11 | (1 << 7) | (5 << 8) | (120 << 24);
    let mut status = vec![0u8; 40];
    status[0..4].copy_from_slice(&(w0 as u32).to_le_bytes());
    status[8..12].copy_from_slice(&1u32.to_le_bytes());
    status[12..16].copy_from_slice(&((0xffdu32 << 8) | (0xffbu32 << 20)).to_le_bytes());
    body.extend_from_slice(&status);
    let mut ofdm = ppdu_packet(&body, true, 0);
    ofdm[8..12].copy_from_slice(&(4u32 << 16).to_le_bytes()); // OFDM6
    let descriptor = Descriptor::parse(&ofdm).unwrap();
    // core.c rtw89_core_parse_phy_status_ie01: cfo_src_fd (B) vs not (C).
    if phy_status(&descriptor, &body, false) != Some((120, Some(-3), 0))
        || phy_status(&descriptor, &body, true) != Some((120, Some(-5), 0))
    {
        return TestResult::Fail("IE01 CFO source does not follow cfo_src_fd");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtw89",
    smoke_rtw8852c_rx_ppdu_status_ie01_takes_premb_cfo
);

fn smoke_rtw89_b_rx_wide_bandwidth_and_vht_rates_reach_packet_owner() -> TestResult {
    let payload = vec![0x5a; 40];
    let with = |rate: u32, bw: u32| {
        let mut bytes = packet(0, &payload, false, 0);
        let d1 = rate << 16 | bw << 30;
        bytes[8..12].copy_from_slice(&d1.to_le_bytes());
        bytes
    };
    // RTL8852B: 40/80MHz and VHT NSS1/NSS2 MCS0..9 are surfaced (the packet
    // owner bounds them by the programmed width).
    for (rate, bw) in [(0x105, 2), (0x119, 1), (0x87, 1), (0x18b, 2), (4, 1)] {
        if !matches!(
            Assembler::default().segment(&with(rate, bw), false),
            Ok(Some(Event::Wifi(meta, _))) if meta.bandwidth == bw as u8 && meta.rate == rate as u16
        ) {
            return TestResult::Fail("RTL8852B wide/VHT PPDU not surfaced with its bandwidth");
        }
    }
    // 160MHz and undefined VHT rates stay dropped.
    for (rate, bw) in [(0x105, 3), (0x10a, 0), (0x11a, 1)] {
        if Assembler::default().segment(&with(rate, bw), false) != Ok(Some(Event::Dropped)) {
            return TestResult::Fail("RTL8852B PPDU outside 20/40/80MHz VHT0..9 surfaced");
        }
    }
    // RTL8852C: the same VHT rule over the v1 descriptor bandwidth
    // (`AX_RXD_BW_v1_MASK` [31:29]) up to RTW89_CHANNEL_WIDTH_160 (C
    // `support_bandwidths`; the packet owner bounds it by the programmed
    // width); 80+80/320 (4, 5) stay dropped.
    let c = || Assembler::for_chip(crate::rtw89::mac::ChipId::Rtl8852C);
    let with_v1 = |rate: u32, bw: u32| {
        let mut bytes = packet(0, &payload, false, 0);
        bytes[8..12].copy_from_slice(&(rate << 16 | bw << 29).to_le_bytes());
        bytes
    };
    for (rate, bw) in [(0x105, 2), (0x119, 1), (0x87, 0), (0x105, 3), (0x18b, 3)] {
        if !matches!(
            c().segment(&with_v1(rate, bw), false),
            Ok(Some(Event::Wifi(meta, _))) if meta.bandwidth == bw as u8 && meta.rate == rate as u16
        ) {
            return TestResult::Fail("RTL8852C wide/VHT PPDU not surfaced with its v1 bandwidth");
        }
    }
    for bw in [4, 5] {
        if c().segment(&with_v1(0x105, bw), false) != Ok(Some(Event::Dropped)) {
            return TestResult::Fail("RTL8852C assembler admitted a width above 160MHz");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtw89",
    smoke_rtw89_b_rx_wide_bandwidth_and_vht_rates_reach_packet_owner
);
