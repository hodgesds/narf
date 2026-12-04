// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use super::*;
use alloc::vec;
use narf_kernel_test::{kernel_test_in, TestResult};

fn smoke_monitor_radiotap_preserves_raw_headers_and_only_observed_metadata() -> TestResult {
    let mut frame = vec![0; 30];
    frame[..2].copy_from_slice(&[0x88, 0xc2]);
    frame[24..30].copy_from_slice(&[5, 0, 0x1b, 0, 0, 0]);
    let Ok(bytes) = encode(
        &frame,
        Metadata {
            frequency_mhz: 5180,
            signal_dbm: Some(-42),
        },
    ) else {
        return TestResult::Fail("raw +HTC monitor frame rejected");
    };
    if bytes[..15] != [0, 0, 15, 0, 0x2a, 0, 0, 0, 4, 0, 0x3c, 0x14, 0, 1, 214]
        || bytes[15..] != frame
    {
        return TestResult::Fail(
            "radiotap alignment/presence/literal metadata or original MPDU changed",
        );
    }
    let mut ack = vec![0; 10];
    ack[0] = 0xd4;
    let Ok(bytes) = encode(
        &ack,
        Metadata {
            frequency_mhz: 5975,
            signal_dbm: None,
        },
    ) else {
        return TestResult::Fail("monitor ACK or exact six-GHz identity refused");
    };
    if bytes[..14] != [0, 0, 14, 0, 0x0a, 0, 0, 0, 0, 0, 0x57, 0x17, 0, 0] || bytes[14..] != ack {
        return TestResult::Fail("absent metadata was synthesized or six-GHz mislabeled");
    }
    for n in 0..10 {
        if encode(
            &ack[..n],
            Metadata {
                frequency_mhz: 2412,
                signal_dbm: None,
            },
        )
        .is_ok()
        {
            return TestResult::Fail("truncated monitor header admitted");
        }
    }
    if encode(
        &frame,
        Metadata {
            frequency_mhz: 5001,
            signal_dbm: None,
        },
    ) != Err(Error::Frequency)
    {
        return TestResult::Fail("invalid RX frequency became valid radiotap metadata");
    }
    let mut block_ack = vec![0; 32];
    block_ack[0] = 0x94;
    block_ack[22] = 0xff;
    let encoded = encode(
        &block_ack,
        Metadata {
            frequency_mhz: 2412,
            signal_dbm: None,
        },
    )
    .unwrap();
    if encoded[8] != 0 {
        return TestResult::Fail("control bitmap byte fabricated sequence-fragment metadata");
    }
    if encode(
        &ack,
        Metadata {
            frequency_mhz: 5965,
            signal_dbm: None,
        },
    ) != Err(Error::Frequency)
    {
        return TestResult::Fail("six-GHz center-only frequency became primary RX metadata");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/monitor",
    smoke_monitor_radiotap_preserves_raw_headers_and_only_observed_metadata
);

fn qos_frame_with_fcs() -> alloc::vec::Vec<u8> {
    let mut frame = vec![0; 30];
    frame[..2].copy_from_slice(&[0x88, 0x01]);
    frame[26..].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
    frame
}

/// mac80211 ieee80211_add_rx_radiotap_header: per-chain present words,
/// HT MCS, A-MPDU and the hardware TIMESTAMP field, literal offsets.
fn smoke_monitor_rx_status_matches_mac80211_chain_ht_ampdu_layout() -> TestResult {
    let frame = qos_frame_with_fcs();
    let mut status = RxStatus::new(
        5180,
        Encoding::Ht {
            mcs: 7,
            greenfield: false,
        },
    );
    status.signal_dbm = Some(-40);
    status.chain_signal_dbm = [Some(-41), Some(-43), None, None];
    status.fcs = true;
    status.width_mhz = 40;
    status.short_gi = true;
    status.ldpc = true;
    status.mcs_details |= MCS_HAVE_FEC | MCS_HAVE_STBC;
    status.ampdu = Some(Ampdu {
        reference: 7,
        eof_known: true,
        ..Ampdu::default()
    });
    status.timestamp = Some(Timestamp {
        value: 0x1122_3344,
        sixty_four_bit: false,
        units_pos: 0x11,
        accuracy: Some(22),
    });
    let Ok(bytes) = encode_rx(&frame, &status) else {
        return TestResult::Fail("HT monitor status refused");
    };
    let mut want = vec![0u8, 0, 56, 0];
    want.extend_from_slice(&0xa058_402au32.to_le_bytes());
    want.extend_from_slice(&0xa000_0820u32.to_le_bytes());
    want.extend_from_slice(&0x0000_0820u32.to_le_bytes());
    want.extend_from_slice(&[0x10, 0, 0x3c, 0x14, 0x40, 0x01, 0xd8, 0, 0, 0]);
    want.extend_from_slice(&[0x37, 0x15, 7, 0, 0, 0]);
    want.extend_from_slice(&[7, 0, 0, 0, 0x80, 0, 0, 0]);
    want.extend_from_slice(&[0x44, 0x33, 0x22, 0x11, 0, 0, 0, 0, 22, 0, 0x11, 3]);
    want.extend_from_slice(&[0xd7, 0, 0xd5, 1]);
    if bytes[..56] != want[..] || bytes[56..] != frame[..] {
        return TestResult::Fail("chain/HT/A-MPDU/TIMESTAMP radiotap differs from mac80211");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/monitor",
    smoke_monitor_rx_status_matches_mac80211_chain_ht_ampdu_layout
);

/// Legacy CCK: TSFT from a PLCP-start mactime (+96us short preamble),
/// RATE in 500kb/s, CCK|2GHz channel flags and the ANTENNA byte.
fn smoke_monitor_rx_status_legacy_tsft_rate_and_antenna() -> TestResult {
    let mut frame = vec![0; 24];
    frame[0] = 0x80;
    let mut status = RxStatus::new(
        2412,
        Encoding::Legacy {
            bitrate_100kbps: Some(110),
            erp_g: false,
        },
    );
    status.signal_dbm = Some(-50);
    status.short_preamble = true;
    status.mactime_plcp_start = Some(1000);
    let Ok(bytes) = encode_rx(&frame, &status) else {
        return TestResult::Fail("legacy monitor status refused");
    };
    let mut want = vec![0u8, 0, 26, 0];
    want.extend_from_slice(&0x482fu32.to_le_bytes());
    want.extend_from_slice(&1096u64.to_le_bytes());
    want.extend_from_slice(&[0x02, 22, 0x6c, 0x09, 0xa0, 0, 0xce, 0, 0, 0]);
    if bytes[..26] != want[..] || bytes[26..] != frame[..] {
        return TestResult::Fail("legacy TSFT/RATE/CHANNEL/ANTENNA differ from mac80211");
    }
    // An unknown rate keeps the RATE byte as padding and omits TSFT.
    status.encoding = Encoding::Legacy {
        bitrate_100kbps: None,
        erp_g: false,
    };
    let bytes = encode_rx(&frame, &status).unwrap();
    if bytes[2] != 18 || bytes[4..8] != 0x482au32.to_le_bytes() || bytes[9] != 0 {
        return TestResult::Fail("unknown legacy rate fabricated RATE or TSFT");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/monitor",
    smoke_monitor_rx_status_legacy_tsft_rate_and_antenna
);

/// RX_FLAG_RADIOTAP_HE: mac80211 completes the driver structure with
/// NSTS, MCS, coding, GI and BW; VHT is mac80211-filled; TLVs end the
/// header on a four-octet boundary with bit28 in the last present word.
fn smoke_monitor_rx_status_he_vht_fill_and_tlv_tail() -> TestResult {
    let frame = qos_frame_with_fcs();
    let mut he = [0u8; 12];
    he[0..2].copy_from_slice(&0x42e0u16.to_le_bytes());
    he[2..4].copy_from_slice(&0x0012u16.to_le_bytes());
    he[8..10].copy_from_slice(&0x0080u16.to_le_bytes());
    let mut status = RxStatus::new(
        5500,
        Encoding::He {
            mcs: 9,
            nss: 2,
            dcm: false,
            gi: 0,
            ru: None,
        },
    );
    status.width_mhz = 80;
    status.ldpc = true;
    status.he = Some(he);
    status.tlvs = tlv(34, &[1, 2, 3, 4, 5]).unwrap();
    let Ok(bytes) = encode_rx(&frame, &status) else {
        return TestResult::Fail("HE monitor status refused");
    };
    // Header8, FLAGS/RATE/CHANNEL8..14, ANTENNA14, RX_FLAGS16, HE18..30,
    // TLV at32 (4 + 8 padded).
    if bytes[2] != 44
        || bytes[4..8]
            != ((1u32 << 1) | (1 << 3) | (1 << 11) | (1 << 14) | (1 << 23) | (1 << 28))
                .to_le_bytes()
        || bytes[18..30] != [0xe0, 0x42, 0x12, 0, 0, 0x29, 0, 0, 0x82, 0, 2, 0]
        || bytes[32..44] != [34, 0, 5, 0, 1, 2, 3, 4, 5, 0, 0, 0]
        || bytes[44..] != frame[..]
    {
        return TestResult::Fail("HE fill or TLV tail differs from mac80211");
    }
    let mut status = RxStatus::new(5180, Encoding::Vht { mcs: 8, nss: 2 });
    status.width_mhz = 160;
    status.short_gi = true;
    status.stbc = 1;
    status.ldpc = true;
    status.vht_details |= VHT_KNOWN_STBC | VHT_KNOWN_BEAMFORMED;
    let bytes = encode_rx(&frame, &status).unwrap();
    // VHT at18: known GI|BW|STBC|BF, flags SGI|STBC, 160MHz, 0x82, LDPC0.
    if bytes[18..30] != [0x65, 0, 0x05, 11, 0x82, 0, 0, 0, 1, 0, 0, 0] {
        return TestResult::Fail("mac80211 VHT fill rules differ");
    }
    if tlv(33, &[0; 12]).unwrap().len() != 16 {
        return TestResult::Fail("radiotap TLV length or padding wrong");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/monitor",
    smoke_monitor_rx_status_he_vht_fill_and_tlv_tail
);

/// RX_FLAG_NO_PSDU and RX_FLAG_FAILED_PLCP_CRC as
/// `ieee80211_add_rx_radiotap_header` writes them: RX_FLAGS BADPLCP and the
/// one-octet ZERO_LEN_PSDU (bit 26) after HE-MU, with no MPDU or FCS.
fn smoke_monitor_rx_zero_length_psdu() -> TestResult {
    let mut status = RxStatus::new(5180, Encoding::Vht { mcs: 0, nss: 1 });
    status.zero_length_psdu = Some(ZERO_LEN_PSDU_NOT_CAPTURED);
    status.failed_plcp = true;
    if encode_rx(&[0x80, 0, 0, 0], &status).is_ok() {
        return TestResult::Fail("a no-PSDU capture accepted an MPDU");
    }
    let Ok(bytes) = encode_rx(&[], &status) else {
        return TestResult::Fail("a no-PSDU capture was refused");
    };
    let present = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
    // header 8, FLAGS 8, RATE 9, CHANNEL 10..14, ANTENNA 14, pad,
    // RX_FLAGS 16..18, VHT 18..30, ZERO_LEN_PSDU 30.
    if bytes.len() != 31
        || u16::from_le_bytes([bytes[2], bytes[3]]) != 31
        || present != (1 << 1) | (1 << 3) | (1 << 11) | (1 << 14) | (1 << 21) | (1 << 26)
        || bytes[16..18] != [2, 0]
        || bytes[30] != ZERO_LEN_PSDU_NOT_CAPTURED
    {
        return TestResult::Fail("ZERO_LEN_PSDU or BADPLCP differs from mac80211");
    }
    status.fcs = true;
    if encode_rx(&[], &status).is_ok() {
        return TestResult::Fail("a no-PSDU capture claimed an FCS");
    }
    TestResult::Pass
}
kernel_test_in!("wireless/monitor", smoke_monitor_rx_zero_length_psdu);

fn injected(radiotap: &[u8], mpdu: &[u8]) -> alloc::vec::Vec<u8> {
    let mut frame = radiotap.to_vec();
    frame.extend_from_slice(mpdu);
    frame
}

/// ieee80211_parse_tx_radiotap over FLAGS/RATE/TX_FLAGS/DATA_RETRIES, the
/// FCS trim and ieee80211_monitor_start_xmit's extent checks.
fn smoke_monitor_parse_tx_legacy_flags() -> TestResult {
    let mut beacon = vec![0u8; 28];
    beacon[0] = 0x80;
    let plain = injected(&[0, 0, 8, 0, 0, 0, 0, 0], &beacon[..24]);
    let Ok(base) = parse_tx(&plain, 20) else {
        return TestResult::Fail("minimal radiotap injection refused");
    };
    if base.header_len != 8
        || base.end != 32
        || base.mac_header_len != 24
        || !base.dont_encrypt
        || !base.dont_fragment
        || base.no_ack
        || base.rate.is_some()
    {
        return TestResult::Fail("minimal injection defaults differ from mac80211");
    }
    // FLAGS@8 (FCS|WEP|FRAG), RATE@9 (6Mbps), TX_FLAGS@10 (NOACK|NOSEQNO),
    // DATA_RETRIES@12.
    let present: u32 = (1 << 1) | (1 << 2) | (1 << 15) | (1 << 17);
    let mut header = vec![0, 0, 13, 0];
    header.extend_from_slice(&present.to_le_bytes());
    header.extend_from_slice(&[0x1c, 12, 0x18, 0, 3]);
    let frame = injected(&header, &beacon);
    let Ok(parsed) = parse_tx(&frame, 20) else {
        return TestResult::Fail("legacy injection refused");
    };
    if parsed.header_len != 13
        || parsed.end != frame.len() - 4
        || parsed.mpdu(&frame) != &beacon[..24]
        || parsed.dont_encrypt
        || parsed.dont_fragment
        || !parsed.no_ack
        || !parsed.no_seqno
        || parsed.dont_reorder
        || parsed.rate
            != Some(TxRate {
                kind: TxRateKind::Legacy(12),
                short_gi: false,
                width_mhz: 20,
                count: 4,
            })
    {
        return TestResult::Fail("legacy radiotap fields differ from mac80211");
    }
    // Too short for the claimed radiotap/802.11 extents.
    if parse_tx(&[0, 0, 20, 0, 0, 0, 0, 0, 0x80, 0], 20).is_ok()
        || parse_tx(&[1, 0, 8, 0, 0, 0, 0, 0, 0x80, 0], 20).is_ok()
        || parse_tx(&injected(&[0, 0, 8, 0, 0, 0, 0, 0], &beacon[..20]), 20).is_ok()
        || parse_tx(&injected(&[0, 0, 8, 0, 4, 0, 0, 0], &beacon[..24]), 20).is_ok()
    {
        return TestResult::Fail("truncated injection admitted");
    }
    TestResult::Pass
}
kernel_test_in!("wireless/monitor", smoke_monitor_parse_tx_legacy_flags);

/// MCS and VHT injected rates, antenna reset and ieee80211_rate_bw_usable.
fn smoke_monitor_parse_tx_ht_vht() -> TestResult {
    let mut data = vec![0u8; 26];
    data[0] = 0x88;
    // MCS@8: known BW|MCS|GI|FEC|STBC, flags BW40|SGI|LDPC|STBC1, MCS 15.
    let mut header = vec![0, 0, 11, 0];
    header.extend_from_slice(&(1u32 << 19).to_le_bytes());
    header.extend_from_slice(&[0x37, 0x01 | 0x04 | 0x10 | 0x20, 15]);
    let frame = injected(&header, &data);
    let Ok(ht) = parse_tx(&frame, 40) else {
        return TestResult::Fail("HT40 injection refused on a 40MHz chandef");
    };
    if ht.mac_header_len != 26
        || !ht.ldpc
        || ht.stbc != 1
        || ht.antennas != 0
        || ht.rate
            != Some(TxRate {
                kind: TxRateKind::Ht(15),
                short_gi: true,
                width_mhz: 40,
                count: 1,
            })
    {
        return TestResult::Fail("MCS radiotap differs from mac80211");
    }
    if parse_tx(&frame, 20).is_ok() {
        return TestResult::Fail("40MHz rate admitted on a 20MHz chandef");
    }
    // VHT@8 (align 2, 12 octets): known GI|BW, SGI, 80MHz, MCS9 NSS2.
    let mut header = vec![0, 0, 20, 0];
    header.extend_from_slice(&(1u32 << 21).to_le_bytes());
    header.extend_from_slice(&[0x44, 0, 0x04, 4, (9 << 4) | 2, 0, 0, 0, 0, 0, 0, 0]);
    let frame = injected(&header, &data);
    match parse_tx(&frame, 80).map(|p| p.rate) {
        Ok(Some(TxRate {
            kind: TxRateKind::Vht { mcs: 9, nss: 2 },
            short_gi: true,
            width_mhz: 80,
            count: 1,
        })) => {}
        _ => return TestResult::Fail("VHT radiotap differs from mac80211"),
    }
    // Out-of-range VHT MCS/NSS fall back to MCS0/NSS1.
    let mut bad = frame.clone();
    bad[12] = 0xff;
    bad[11] = 0;
    match parse_tx(&bad, 20).map(|p| p.rate.map(|r| r.kind)) {
        Ok(Some(TxRateKind::Vht { mcs: 0, nss: 1 })) => TestResult::Pass,
        _ => TestResult::Fail("VHT MCS/NSS clamping differs from mac80211"),
    }
}
kernel_test_in!("wireless/monitor", smoke_monitor_parse_tx_ht_vht);

/// The radiotap iterator: extended bitmaps with a namespace reset, and an
/// unknown radiotap field ending the parse (-ENOENT) without failing.
fn smoke_monitor_parse_tx_iterator_namespaces() -> TestResult {
    let mut mgmt = vec![0u8; 24];
    mgmt[0] = 0xd0;
    // present0 = RADIOTAP_NS|EXT, present1 = FLAGS (WEP), FLAGS@12.
    let mut header = vec![0, 0, 13, 0];
    header.extend_from_slice(&((1u32 << 29) | (1 << 31)).to_le_bytes());
    header.extend_from_slice(&(1u32 << 1).to_le_bytes());
    header.push(0x04);
    match parse_tx(&injected(&header, &mgmt), 20) {
        Ok(p) if !p.dont_encrypt && p.header_len == 13 => {}
        _ => return TestResult::Fail("namespace reset lost the extended FLAGS"),
    }
    // FLAGS then the (unknown to Linux) HE field: parsing stops cleanly.
    let mut header = vec![0, 0, 9, 0];
    header.extend_from_slice(&((1u32 << 1) | (1 << 23)).to_le_bytes());
    header.push(0x08);
    match parse_tx(&injected(&header, &mgmt), 20) {
        Ok(p) if p.dont_encrypt && !p.dont_fragment => {}
        _ => return TestResult::Fail("unknown radiotap field was not -ENOENT"),
    }
    if hdrlen(0x00d4) != 10
        || hdrlen(0x00b4) != 16
        || hdrlen(0x0088) != 26
        || hdrlen(0x8088) != 30
        || hdrlen(0x0308) != 30
        || hdrlen(0x8080) != 28
        || hdrlen(0x000c) != 4
    {
        return TestResult::Fail("ieee80211_hdrlen differs");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/monitor",
    smoke_monitor_parse_tx_iterator_namespaces
);
