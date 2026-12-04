// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.

use super::*;
use alloc::vec;
use narf_kernel_test::{kernel_test_in, TestResult};

/// A QoS data MPDU (26 octets) plus its four-octet FCS trailer.
fn mpdu_bytes() -> Vec<u8> {
    let mut frame = vec![0; 30];
    frame[..2].copy_from_slice(&[0x88, 0x02]);
    frame[4..10].copy_from_slice(&[0x02, 0, 0, 0, 0, 1]);
    frame[26..].copy_from_slice(&[0xa1, 0xa2, 0xa3, 0xa4]);
    frame
}

/// `iwl_rx_mpdu_desc` v3: CRC/overrun OK, MIC_CRC_LEN = 2 words.
fn v3(rate: u32, phy_info: u16, band: u8, channel: u8, energy: (u8, u8)) -> Vec<u8> {
    let frame = mpdu_bytes();
    let mut d = vec![0u8; 64];
    d[0..2].copy_from_slice(&(frame.len() as u16).to_le_bytes());
    d[2] = 2 << 4;
    d[5..7].copy_from_slice(&phy_info.to_le_bytes());
    d[7] = band << 6;
    d[12..16].copy_from_slice(&3u32.to_le_bytes());
    d[36..40].copy_from_slice(&rate.to_le_bytes());
    d[40] = energy.0;
    d[41] = energy.1;
    d[42] = channel;
    d[44..48].copy_from_slice(&0x0102_0304u32.to_le_bytes());
    d[48..56].copy_from_slice(&0x1000u64.to_le_bytes());
    d.extend_from_slice(&frame);
    d
}

/// mld/rx.c: HE SU rate-only radiotap, per-chain signal from the antenna
/// bits, TIMESTAMP from GP2, no TSFT, HE-type single-frame EOF details.
fn smoke_iwl_monitor_rx_mld_he_su_rate_only_radiotap() -> TestResult {
    // HE (4<<8), MCS 7, NSS2 (v3 bit5), 80MHz (2<<11), ant A|B, LDPC,
    // GI/LTF 1 (2xLTF+0.8us), SU.
    let rate = 7 | (1 << 5) | (4 << 8) | (2 << 11) | (3 << 14) | (1 << 16) | (1 << 20);
    let Some(mut capture) = Capture::new(Decoder::Mld, Layout::V3, 3, true) else {
        return TestResult::Fail("rates v3 MLD capture refused");
    };
    let Some(bytes) = capture.capture(&v3(rate, PHY_EOF_INDICATION, 0, 36, (40, 45)), 0) else {
        return TestResult::Fail("valid HE MPDU produced no capture");
    };
    let mut status = RxStatus::new(
        5180,
        Encoding::He {
            mcs: 7,
            nss: 2,
            dcm: false,
            gi: 0,
            ru: None,
        },
    );
    status.mcs_details |= monitor::MCS_HAVE_FEC | monitor::MCS_HAVE_STBC;
    status.vht_details |= monitor::VHT_KNOWN_STBC | monitor::VHT_KNOWN_BEAMFORMED;
    status.signal_dbm = Some(-40);
    status.chain_signal_dbm = [Some(-40), Some(-45), None, None];
    status.width_mhz = 80;
    status.ldpc = true;
    // mld reads RATE_MCS_SGI_MSK for HE too.
    status.short_gi = true;
    status.fcs = true;
    status.timestamp = Some(Timestamp {
        value: 0x0102_0304,
        sixty_four_bit: false,
        units_pos: 0x11,
        accuracy: Some(22),
    });
    status.ampdu = Some(Ampdu {
        eof_known: true,
        eof: true,
        ..Ampdu::default()
    });
    let mut he = [0u8; 12];
    he[0..2].copy_from_slice(&(0x42e0u16).to_le_bytes());
    he[2..4].copy_from_slice(&0x0012u16.to_le_bytes());
    he[8..10].copy_from_slice(&(2u16 << 6).to_le_bytes());
    status.he = Some(he);
    let Ok(want) = monitor::encode_rx(&mpdu_bytes(), &status) else {
        return TestResult::Fail("reference radiotap refused");
    };
    if bytes != want {
        return TestResult::Fail("MLD HE monitor status differs from mld/rx.c");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/monitor",
    smoke_iwl_monitor_rx_mld_he_su_rate_only_radiotap
);

/// mvm/rxmq.c on a 48-octet v1 descriptor: CCK short preamble with a
/// PLCP-start TSF, v2 rates and no band-in-RX.
fn smoke_iwl_monitor_rx_mvm_v1_cck_tsft_and_v2_rates() -> TestResult {
    let frame = mpdu_bytes();
    let mut d = vec![0u8; 48];
    d[0..2].copy_from_slice(&(frame.len() as u16).to_le_bytes());
    d[2] = 2 << 4;
    d[5..7].copy_from_slice(&PHY_SHORT_PREAMBLE.to_le_bytes());
    d[12..16].copy_from_slice(&3u32.to_le_bytes());
    // CCK 11Mbps (index 3), antenna A.
    d[28..32].copy_from_slice(&(3u32 | (1 << 14)).to_le_bytes());
    d[32] = 50;
    d[34] = 6;
    d[36..40].copy_from_slice(&7u32.to_le_bytes());
    d[40..48].copy_from_slice(&2000u64.to_le_bytes());
    d.extend_from_slice(&frame);
    let Some(mut capture) = Capture::new(Decoder::Mvm, Layout::V1, 2, false) else {
        return TestResult::Fail("rates v2 MVM capture refused");
    };
    let Some(bytes) = capture.capture(&d, 0) else {
        return TestResult::Fail("valid CCK MPDU produced no capture");
    };
    let mut status = RxStatus::new(
        2437,
        Encoding::Legacy {
            bitrate_100kbps: Some(110),
            erp_g: false,
        },
    );
    status.mcs_details |= monitor::MCS_HAVE_FEC | monitor::MCS_HAVE_STBC;
    status.vht_details |= monitor::VHT_KNOWN_STBC | monitor::VHT_KNOWN_BEAMFORMED;
    status.signal_dbm = Some(-50);
    status.chain_signal_dbm = [Some(-50), None, None, None];
    status.short_preamble = true;
    status.mactime_plcp_start = Some(2000);
    status.fcs = true;
    status.timestamp = Some(Timestamp {
        value: 7,
        sixty_four_bit: false,
        units_pos: 0x11,
        accuracy: Some(22),
    });
    if bytes != monitor::encode_rx(&frame, &status).unwrap() {
        return TestResult::Fail("MVM CCK monitor status differs from mvm/rxmq.c");
    }
    // CCK is not allowed in the high band: no fabricated RATE.
    d[34] = 36;
    let bytes = capture.capture(&d, 0).unwrap();
    if u32::from_le_bytes(bytes[4..8].try_into().unwrap()) & (1 << 2 | 1) != 0 {
        return TestResult::Fail("5GHz CCK fabricated a legacy rate or TSFT");
    }
    // A CRC failure is dropped (no MNTR_FLAG_FCSFAIL).
    d[12..16].copy_from_slice(&2u32.to_le_bytes());
    if capture.capture(&d, 0).is_some() {
        return TestResult::Fail("CRC-failed MPDU reached the monitor");
    }
    // v2 NSS bit4 becomes v3 bit5.
    if capture.rate_v3(0x0310 | 9) != 0x0320 | 9 {
        return TestResult::Fail("iwl_v3_rate_from_v2_v3 conversion wrong");
    }
    if Capture::new(Decoder::Mvm, Layout::V1, 1, false).is_some() {
        return TestResult::Fail("rates v1 capture admitted without its converter");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/monitor",
    smoke_iwl_monitor_rx_mvm_v1_cck_tsft_and_v2_rates
);

/// mvm HE-MU with TSF_OVERLOAD: HE common/MU PHY words, RU allocation,
/// HE-MU SIG-B, L-SIG length, A-MPDU reference and first-subframe EOF.
fn smoke_iwl_monitor_rx_mvm_he_mu_phy_data() -> TestResult {
    // HE MU (2<<23), MCS 5, 40MHz, GI/LTF 0.
    let rate = 5 | (4 << 8) | (1 << 11) | (1 << 14) | (2 << 23);
    let mut d = v3(
        rate,
        PHY_TSF_OVERLOAD | PHY_AMPDU | PHY_AMPDU_TOGGLE,
        0,
        36,
        (30, 0),
    );
    // d0: BSS color 5, UL, spatial reuse 3, TXOP 9, delimiter EOF.
    let d0: u32 = (5 << 2) | (1 << 1) | (3 << 8) | (9 << 13) | (1 << 31);
    // d1: info type HE_MU (7), L-SIG length 0x123, RU alloc 54 (106T, off1),
    // SIG-B symbols 4, compression.
    let d1 = (7u32 << 28) | (0x123 << 16) | (54 << 9) | (4 << 1) | 1;
    d[48..52].copy_from_slice(&d0.to_le_bytes());
    d[52..56].copy_from_slice(&d1.to_le_bytes());
    let Some(mut capture) = Capture::new(Decoder::Mvm, Layout::V3, 3, true) else {
        return TestResult::Fail("MVM v3 capture refused");
    };
    let Some(status) = capture.status(&d, 0).map(|(_, status)| status) else {
        return TestResult::Fail("HE-MU descriptor refused");
    };
    let he = status.he.unwrap_or([0; 12]);
    let word = |at: usize| u16::from_le_bytes([he[at], he[at + 1]]);
    let mu = status.he_mu.unwrap_or([0; 12]);
    if status.mactime_plcp_start.is_some()
        || status.encoding
            != (Encoding::He {
                mcs: 5,
                nss: 1,
                dcm: false,
                gi: 0,
                ru: Some(2),
            })
        || word(0) != 0x42e0 | 0x0100 | 0x8000 | 0x0004 | 0x0010 | 0x0400 | 2
        || word(2) != 0x0012 | 0x0008 | 0x0020 | 0x0040 | 0x0004 | (1 << 8) | 0x0001 | 0x4000
        || word(4) != 5 | 0x0080
        || word(6) != 3
        || word(8) != 3 << 6
        || word(10) != 9 << 8
        || u16::from_le_bytes([mu[0], mu[1]]) != 0x0010 | 0x0040 | 0x8000 | 0x4000
        || u16::from_le_bytes([mu[2], mu[3]]) != 0x0400 | 0x0004 | (4 << 4) | 0x0008 | 1
        || status.lsig != Some([2, 0, 0x30, 0x12])
        || status.ampdu
            != Some(Ampdu {
                reference: 1,
                eof_known: true,
                eof: true,
                ..Ampdu::default()
            })
    {
        return TestResult::Fail("HE-MU PHY data differs from iwl_mvm_decode_he_phy_data");
    }
    // The same toggle continues the A-MPDU without a new EOF report.
    let status = capture.status(&d, 0).unwrap().1;
    if status.ampdu.map(|a| (a.reference, a.eof_known)) != Some((1, false)) {
        return TestResult::Fail("A-MPDU subframe restarted its reference");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/monitor",
    smoke_iwl_monitor_rx_mvm_he_mu_phy_data
);

/// mld/rx.c EHT data frame: the EHT TLV with GI/LTF known and one
/// user_info word; the MPDU's pad after the MAC header is removed.
fn smoke_iwl_monitor_rx_mld_eht_tlv_and_pad() -> TestResult {
    // EHT (5<<8), MCS 12, NSS 1, 320MHz (4<<11), GI/LTF 1, BF, LDPC.
    let rate = 12 | (5 << 8) | (4 << 11) | (1 << 14) | (1 << 16) | (1 << 19) | (1 << 20);
    let mut d = v3(rate, 0, 2, 37, (20, 0));
    // Firmware pad: two octets after the 26-octet header.
    d[3] = 0x20;
    let mut frame = mpdu_bytes();
    frame.splice(26..26, [0xee, 0xee]);
    d.truncate(64);
    d[0..2].copy_from_slice(&(frame.len() as u16).to_le_bytes());
    d.extend_from_slice(&frame);
    let Some(mut capture) = Capture::new(Decoder::Mld, Layout::V3, 3, true) else {
        return TestResult::Fail("MLD capture refused");
    };
    let Some((_, status)) = capture.status(&d, 0) else {
        return TestResult::Fail("EHT descriptor refused");
    };
    if status.frequency_mhz != 6135 || status.width_mhz != 320 || status.tlvs.len() != 48 {
        return TestResult::Fail("6GHz EHT320 status or TLV extent wrong");
    }
    let t = &status.tlvs;
    let word = |at: usize| u32::from_le_bytes(t[at..at + 4].try_into().unwrap());
    if t[0..4] != [34, 0, 44, 0]
        || word(4) != 0x4
        || word(8) != (2 << 9) | (1 << 7)
        || word(44) != 0x2 | 0x4 | 0x10 | 0x20 | 0x80 | 0x2000_0000 | 0x0008_0000 | (12 << 20)
    {
        return TestResult::Fail("EHT TLV differs from iwl_mld_rx_eht");
    }
    let Some(bytes) = capture.capture(&d, 0) else {
        return TestResult::Fail("EHT capture refused");
    };
    let header = usize::from(u16::from_le_bytes([bytes[2], bytes[3]]));
    if bytes[header..] != mpdu_bytes()[..] {
        return TestResult::Fail("firmware MAC-header pad leaked into the capture");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/monitor",
    smoke_iwl_monitor_rx_mld_eht_tlv_and_pad
);

/// `struct iwl_rx_no_data` (40 octets): info@0, rssi@4 (chain A, chain B,
/// channel), on_air_rise_time@8, fr_time@12, rate@16, phy_info[2]@20,
/// rx_vec[2]@28.
fn no_data(info: u32, rate: u32, rx_vec0: u32) -> Vec<u8> {
    let mut d = vec![0u8; 40];
    d[0..4].copy_from_slice(&info.to_le_bytes());
    d[4..8].copy_from_slice(&(40u32 | (42 << 8) | (36 << 16)).to_le_bytes());
    d[8..12].copy_from_slice(&0x0102_0304u32.to_le_bytes());
    d[16..20].copy_from_slice(&rate.to_le_bytes());
    d[28..32].copy_from_slice(&rx_vec0.to_le_bytes());
    d
}

/// mvm/rxmq.c `iwl_mvm_rx_monitor_no_data`: a VHT NDP becomes a
/// radiotap-only SOUNDING capture with the RX-vector NSS; a PHY error is
/// BADPLCP/VENDOR; MLD and a short version-3 notification are refused.
fn smoke_iwl_monitor_no_data_capture() -> TestResult {
    // VHT 80MHz MCS0 on chain A, rate format v2; NSTS 1 -> two streams.
    let rate = (3u32 << 8) | (2 << 11) | (1 << 14);
    let Some(capture) = Capture::new(Decoder::Mvm, Layout::V1, 2, false) else {
        return TestResult::Fail("rates v2 MVM capture refused");
    };
    let mut capture = capture.with_no_data_version(0);
    let Some(bytes) = capture.no_data(&no_data(2, rate, 1 << 27)) else {
        return TestResult::Fail("VHT NDP notification produced no capture");
    };
    let mut status = RxStatus::new(5180, Encoding::Vht { mcs: 0, nss: 2 });
    status.mcs_details |= monitor::MCS_HAVE_FEC | monitor::MCS_HAVE_STBC;
    status.vht_details |= monitor::VHT_KNOWN_STBC | monitor::VHT_KNOWN_BEAMFORMED;
    status.width_mhz = 80;
    status.signal_dbm = Some(-40);
    status.chain_signal_dbm = [Some(-40), None, None, None];
    status.timestamp = Some(Timestamp {
        value: 0x0102_0304,
        sixty_four_bit: false,
        units_pos: 0x11,
        accuracy: Some(22),
    });
    status.zero_length_psdu = Some(monitor::ZERO_LEN_PSDU_SOUNDING);
    if monitor::encode_rx(&[], &status).ok() != Some(bytes) {
        return TestResult::Fail("VHT NDP capture differs from iwl_mvm_rx_monitor_no_data");
    }
    // RX_ERR with BAD_PLCP: vendor type and RX_FLAG_FAILED_PLCP_CRC.
    let Some(bytes) = capture.no_data(&no_data(1 | (1 << 8), rate, 1 << 27)) else {
        return TestResult::Fail("PHY-error notification produced no capture");
    };
    status.zero_length_psdu = Some(monitor::ZERO_LEN_PSDU_VENDOR);
    status.failed_plcp = true;
    if monitor::encode_rx(&[], &status).ok() != Some(bytes) {
        return TestResult::Fail("PHY-error capture lacks BADPLCP/VENDOR");
    }
    let mut v3 = Capture::new(Decoder::Mvm, Layout::V3, 2, false)
        .unwrap()
        .with_no_data_version(3);
    if v3.no_data(&no_data(2, rate, 0)).is_some() {
        return TestResult::Fail("a 40-octet version-3 notification was decoded");
    }
    let mut mld = Capture::new(Decoder::Mld, Layout::V3, 3, true).unwrap();
    if mld.no_data(&no_data(2, rate, 0)).is_some() {
        return TestResult::Fail("the MLD decoder accepted RX_NO_DATA");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/monitor",
    smoke_iwl_monitor_no_data_capture
);
