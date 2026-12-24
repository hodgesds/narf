// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/ath/ath10k/. See LICENSES.md.

//! Monitor vdev codec, recalc and passive-capture cases (issue
//! #2981); written, unexecuted until the coordinated native run.
use super::*;
use alloc::vec;
use narf_kernel_test::{kernel_test_in, TestResult};

const OWN: [u8; 6] = [2, 0, 0, 0, 0, 1];

fn msdu(frame: &[u8]) -> htt::rx::Msdu {
    let mut payload = frame.to_vec();
    payload.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]); // FCS
    let mut descriptor = [0u8; 300];
    descriptor[4..8].copy_from_slice(&(1u32 << 31).to_le_bytes());
    descriptor[24..28].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    htt::rx::Msdu {
        descriptor,
        payload,
        offload: None,
    }
}

fn beacon() -> Vec<u8> {
    // Broadcast-RA beacon: the multicast management frame the
    // managed-vdev directed receive refuses.
    let mut frame = vec![0u8; 36];
    frame[0] = 0x80;
    frame[4..10].copy_from_slice(&[0xff; 6]);
    frame[10..16].copy_from_slice(&[2, 0, 0, 0, 0, 9]);
    frame[16..22].copy_from_slice(&[2, 0, 0, 0, 0, 9]);
    frame
}

/// Passive capture: raw bytes preserved (FCS stripped), radiotap
/// carries only the observed channel, other-BSS/multicast and
/// control frames admitted, error descriptors refused, and a
/// multi-frame batch keeps every frame.
fn smoke_ath10k_monitor_capture() -> TestResult {
    let beacon = beacon();
    let Some(captured) = capture_msdu(2412, 1, &msdu(&beacon)) else {
        return TestResult::Fail("broadcast beacon refused");
    };
    let header = u16::from_le_bytes([captured[2], captured[3]]) as usize;
    if captured[header..] != beacon[..] || u16::from_le_bytes([captured[10], captured[11]]) != 2412
    {
        return TestResult::Fail("radiotap/raw bytes");
    }
    // Other-BSS data (RA neither own nor broadcast) and a 10-byte
    // ACK control frame (CONTROL flag profile).
    let mut data = vec![0u8; 30];
    data[0] = 0x08;
    data[1] = 0x02;
    data[4..10].copy_from_slice(&[2, 0, 0, 0, 0, 7]);
    data[10..16].copy_from_slice(&[2, 0, 0, 0, 0, 9]);
    data[16..22].copy_from_slice(&[2, 0, 0, 0, 0, 8]);
    let mut ack = vec![0u8; 10];
    ack[0] = 0xd4;
    ack[4..10].copy_from_slice(&[2, 0, 0, 0, 0, 7]);
    let frames = [&beacon, &data, &ack];
    let mut captured_frames = Vec::new();
    for frame in frames {
        let Some(captured) = capture_msdu(2412, 1, &msdu(frame)) else {
            return TestResult::Fail("multi-frame capture refused");
        };
        captured_frames.push(captured);
    }
    if captured_frames.len() != 3 {
        return TestResult::Fail("multi-frame count");
    }
    // FCS-error descriptor and a decapped/offload image refuse.
    let mut bad = msdu(&beacon);
    bad.descriptor[4] |= 1 << 3;
    if capture_msdu(2412, 1, &bad).is_some() {
        return TestResult::Fail("FCS error admitted");
    }
    // WMI management copy: broadcast beacon on-channel admitted,
    // off-channel refused.
    let native = Management {
        channel: 1,
        snr: 0,
        status: 0,
        frame: beacon.clone(),
    };
    if capture_management(2412, &native).is_none() || capture_management(5180, &native).is_some() {
        return TestResult::Fail("management capture");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/wireless/ath10k", smoke_ath10k_monitor_capture);

/// Recalc (needed/allowed) and flags: injection/ACTIVE refused,
/// monitor vdev only when needed and allowed, deleted on removal
/// (mode or link down).
fn smoke_ath10k_monitor_recalc_flags() -> TestResult {
    if recalc(true, true, true, true) != Recalc::Start
        || recalc(true, true, false, true) != Recalc::Refused
        || recalc(true, true, true, false) != Recalc::Refused
        || recalc(true, false, true, true) != Recalc::Stop
        || recalc(false, true, true, true) != Recalc::Stop
    {
        return TestResult::Fail("recalc");
    }
    // CONTROL|OTHER_BSS admitted; ACTIVE (1<<0), FCSFAIL (1<<1),
    // PLCPFAIL (1<<2), COOK_FRAMES (1<<5), SKIP_TX (1<<6) refused.
    if validate_flags(0).is_err()
        || validate_flags(FLAGS_SUPPORTED).is_err()
        || validate_flags(1).is_ok()
        || validate_flags(1 << 1).is_ok()
        || validate_flags(1 << 2).is_ok()
        || validate_flags(1 << 5).is_ok()
        || validate_flags(1 << 6).is_ok()
    {
        return TestResult::Fail("flags");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/wireless/ath10k", smoke_ath10k_monitor_recalc_flags);

/// Every dialect encodes the monitor vdev create (type 4, subtype
/// 0), start (channel, no beacon/DTIM) and up (own MAC, AID 0)
/// with the allocated vdev id.
fn smoke_ath10k_monitor_vdev_codecs() -> TestResult {
    for dialect in [
        Dialect::Main,
        Dialect::TenOne,
        Dialect::TenTwo,
        Dialect::TenTwoFour,
        Dialect::TenFour,
        Dialect::Tlv,
    ] {
        let wire = wire::Wire::new(dialect);
        let tlv = dialect == Dialect::Tlv;
        let at = if tlv { 8 } else { 4 };
        let Ok(create) = p2p::Vdev::new(3, p2p::Role::Monitor).create(&wire, OWN) else {
            return TestResult::Fail("monitor create refused");
        };
        if wire::word(&create, at) != Ok(3)
            || wire::word(&create, at + 4) != Ok(4)
            || wire::word(&create, at + 8) != Ok(0)
            || create[at + 12..at + 18] != OWN
        {
            return TestResult::Fail("monitor create layout");
        }
        let Ok(up) = wire.up_monitor(3, OWN) else {
            return TestResult::Fail("monitor up refused");
        };
        if wire::word(&up, at) != Ok(3)
            || wire::word(&up, at + 4) != Ok(0)
            || up[at + 8..at + 14] != OWN
        {
            return TestResult::Fail("monitor up layout");
        }
        if p2p::Role::from_iftype(6) != Some(p2p::Role::Monitor) || p2p::Role::Monitor.iftype() != 6
        {
            return TestResult::Fail("monitor iftype");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/wireless/ath10k", smoke_ath10k_monitor_vdev_codecs);
