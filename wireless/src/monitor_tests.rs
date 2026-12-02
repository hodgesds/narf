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
