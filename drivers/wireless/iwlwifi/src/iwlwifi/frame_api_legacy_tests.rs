// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! TKIP/WEP receive (`iwl_mvm_rx_crypto`/`iwl_mld_rx_crypto`, mac80211
//! `ieee80211_tkip_decrypt_data`, `ieee80211_rx_h_michael_mic_verify`,
//! `ieee80211_wep_decrypt`) and transmit helpers.
use super::super::{receive, Replay};
use super::*;
use alloc::{vec, vec::Vec};
use narf_kernel_test::{kernel_test_in, TestResult};

const STA: [u8; 6] = [2, 0, 0, 0, 0, 1];
const AP: [u8; 6] = [2, 0, 0, 0, 0, 2];
const SA: [u8; 6] = [2, 0, 0, 0, 0, 3];
/// The nl80211 TKIP key: TK, TX Michael key (16), RX Michael key (24).
const TKIP_KEY: [u8; 32] = {
    let mut key = [0x11; 32];
    let mut i = 16;
    while i < 24 {
        key[i] = 0x22;
        i += 1;
    }
    while i < 32 {
        key[i] = 0x33;
        i += 1;
    }
    key
};
const SEC_TKIP_OK: u32 = 3 | SEC_TKIP | ICV_OK | MIC_OK;

/// A FromDS Protected data frame header to this station from `SA`.
fn header(sn: u16) -> Vec<u8> {
    let mut frame = vec![0x08, 0x42, 0, 0];
    frame.extend_from_slice(&STA);
    frame.extend_from_slice(&AP);
    frame.extend_from_slice(&SA);
    frame.extend_from_slice(&(sn << 4).to_le_bytes());
    frame
}

/// The TKIP IV for `tsc` and key index 0.
fn tkip_iv(tsc: u64) -> [u8; 8] {
    let b = tsc.to_le_bytes();
    [
        b[1],
        (b[1] | 0x20) & 0x7f,
        b[0],
        0x20,
        b[2],
        b[3],
        b[4],
        b[5],
    ]
}

/// The v3 RX envelope around `frame`, with `status` and a 4-octet FCS
/// trailer the parser strips.
fn envelope(frame: &[u8], status: u32) -> Vec<u8> {
    let mut payload = vec![0; 64 + frame.len() + 4];
    payload[..2].copy_from_slice(&((frame.len() + 4) as u16).to_le_bytes());
    payload[2] = 2 << 4;
    payload[12..16].copy_from_slice(&status.to_le_bytes());
    payload[42] = 1;
    payload[64..64 + frame.len()].copy_from_slice(frame);
    payload
}

const MSDU: [u8; 10] = [0xaa, 0xaa, 3, 0, 0, 0, 0x08, 0x00, 0x45, 0x00];

fn tkip_replay() -> Replay {
    let mut replay = Replay::default();
    replay.legacy_mut().install_tkip(true, 0, &TKIP_KEY);
    replay
}

fn check_tkip_firmware_mic_and_replay() -> Result<(), &'static str> {
    let mut replay = tkip_replay();
    let frame = |sn, tsc| {
        let mut f = header(sn);
        f.extend_from_slice(&tkip_iv(tsc));
        f.extend_from_slice(&MSDU);
        f
    };
    // RADA: ICV and Michael MIC stripped and verified by the data path.
    let bytes = envelope(&frame(1, 5), SEC_TKIP_OK);
    let mpdu = scan_api_mpdu(&bytes)?;
    let ethernet = receive(&mpdu, STA, AP, true, &mut replay).ok_or("TKIP frame dropped")?;
    if ethernet[..6] != STA || ethernet[6..12] != SA || ethernet[12..] != [0x08, 0x00, 0x45, 0x00] {
        return Err("TKIP frame converted wrongly");
    }
    // The same TSC again is a replay (TKIP_DECRYPT_REPLAY), a higher one not.
    let bytes = envelope(&frame(2, 5), SEC_TKIP_OK);
    if receive(&scan_api_mpdu(&bytes)?, STA, AP, true, &mut replay).is_some() {
        return Err("replayed TSC admitted");
    }
    let bytes = envelope(&frame(3, 0x1_0000), SEC_TKIP_OK);
    if receive(&scan_api_mpdu(&bytes)?, STA, AP, true, &mut replay).is_none() {
        return Err("advancing iv32 refused");
    }
    // ICV_OK is required; !MIC_OK is a Michael MIC failure for the key.
    let bytes = envelope(&frame(4, 0x1_0001), SEC_TKIP_OK & !ICV_OK);
    if receive(&scan_api_mpdu(&bytes)?, STA, AP, true, &mut replay).is_some() {
        return Err("TKIP frame without ICV_OK admitted");
    }
    let bytes = envelope(&frame(5, 0x1_0002), SEC_TKIP_OK & !MIC_OK);
    if receive(&scan_api_mpdu(&bytes)?, STA, AP, true, &mut replay).is_some()
        || replay.take_michael_failure()
            != Some(MichaelFailure {
                group: false,
                key_idx: 0,
            })
    {
        return Err("firmware MIC failure not reported");
    }
    // A failure does not advance the TSC.
    let bytes = envelope(&frame(6, 0x1_0002), SEC_TKIP_OK);
    if receive(&scan_api_mpdu(&bytes)?, STA, AP, true, &mut replay).is_none() {
        return Err("TSC advanced by a failed frame");
    }
    // Before DEPRECATE_TTAK, status bit 7 is TTAK_OK.
    replay.legacy_mut().ttak_status = true;
    let bytes = envelope(&frame(7, 0x1_0003), SEC_TKIP_OK);
    if receive(&scan_api_mpdu(&bytes)?, STA, AP, true, &mut replay).is_some() {
        return Err("TKIP frame without TTAK_OK admitted");
    }
    Ok(())
}

fn scan_api_mpdu(bytes: &[u8]) -> Result<Mpdu<'_>, &'static str> {
    super::super::super::scan_api::mpdu(bytes).ok_or("RX envelope")
}

fn smoke_iwl_tkip_rx_firmware_mic_and_tsc_replay() -> TestResult {
    match check_tkip_firmware_mic_and_replay() {
        Ok(()) => TestResult::Pass,
        Err(reason) => TestResult::Fail(reason),
    }
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/legacy",
    smoke_iwl_tkip_rx_firmware_mic_and_tsc_replay
);

fn check_tkip_host_michael() -> Result<(), &'static str> {
    let mut replay = tkip_replay();
    let rx_key: [u8; 8] = TKIP_KEY[24..32].try_into().unwrap();
    let mic = narf_crypto::michael_mic::michael_mic(&rx_key, &STA, &SA, 0, &MSDU);
    let frame = |sn, tsc, mic: &[u8]| {
        let mut f = header(sn);
        f.extend_from_slice(&tkip_iv(tsc));
        f.extend_from_slice(&MSDU);
        f.extend_from_slice(mic);
        f.extend_from_slice(&[0xee; 4]); // ICV, stripped by the host
        f
    };
    // Without FH_RSCSR_RADA_EN the host strips the ICV and checks Michael.
    let bytes = envelope(&frame(1, 1, &mic), SEC_TKIP_OK);
    let mpdu = scan_api_mpdu(&bytes)?.with_packet_flags(0);
    let ethernet = receive(&mpdu, STA, AP, true, &mut replay).ok_or("host Michael refused")?;
    if ethernet[12..] != [0x08, 0x00, 0x45, 0x00] {
        return Err("Michael MIC or ICV not stripped");
    }
    let mut bad = mic;
    bad[0] ^= 1;
    let bytes = envelope(&frame(2, 2, &bad), SEC_TKIP_OK);
    let mpdu = scan_api_mpdu(&bytes)?.with_packet_flags(0);
    if receive(&mpdu, STA, AP, true, &mut replay).is_some()
        || replay.take_michael_failure().is_none()
    {
        return Err("host Michael MIC failure not reported");
    }
    // RADA set: the body ends at the MSDU.
    let mut stripped = header(3);
    stripped.extend_from_slice(&tkip_iv(3));
    stripped.extend_from_slice(&MSDU);
    let bytes = envelope(&stripped, SEC_TKIP_OK);
    let mpdu =
        scan_api_mpdu(&bytes)?.with_packet_flags(super::super::super::scan_api::FH_RSCSR_RADA_EN);
    match receive(&mpdu, STA, AP, true, &mut replay) {
        Some(ethernet) if ethernet[12..] == [0x08, 0x00, 0x45, 0x00] => {}
        _ => return Err("RADA-stripped TKIP frame"),
    }
    Ok(())
}

fn smoke_iwl_tkip_rx_host_michael_without_rada() -> TestResult {
    match check_tkip_host_michael() {
        Ok(()) => TestResult::Pass,
        Err(reason) => TestResult::Fail(reason),
    }
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/legacy",
    smoke_iwl_tkip_rx_host_michael_without_rada
);

fn check_wep() -> Result<(), &'static str> {
    // IEEE CRC-32 check value.
    if crc32(b"123456789") != 0xcbf4_3926 {
        return Err("CRC-32 check value");
    }
    let key = [0x0b, 0x02, 0x04, 0x01, 0x05];
    // Host encryption (mld): IV + key index, RC4 over body || ICV.
    let mut frame = header(1);
    frame.extend_from_slice(&MSDU);
    let plain = frame.clone();
    wep_encrypt(&mut frame, 24, [1, 2, 3], 2, &key);
    if frame.len() != plain.len() + WEP_IV_LEN + ICV_LEN
        || frame[24..28] != [1, 2, 3, 2 << 6]
        || frame[28..38] == MSDU
    {
        return Err("WEP encryption layout");
    }
    let decrypted = wep_decrypt(&frame[24..27], &key, &frame[28..]).ok_or("WEP round trip")?;
    if decrypted != MSDU {
        return Err("WEP round trip plaintext");
    }
    let mut corrupt = frame.clone();
    corrupt[30] ^= 0x80;
    if wep_decrypt(&corrupt[24..27], &key, &corrupt[28..]).is_some() {
        return Err("WEP ICV mismatch admitted");
    }
    // Software WEP receive: firmware left it undecrypted (SEC_NONE).
    let mut replay = Replay::default();
    if !replay.legacy_mut().install_wep(2, &key) {
        return Err("WEP key install");
    }
    let bytes = envelope(&frame, 3);
    let ethernet = receive(&scan_api_mpdu(&bytes)?, STA, AP, true, &mut replay)
        .ok_or("software WEP frame dropped")?;
    if ethernet[12..] != [0x08, 0x00, 0x45, 0x00] {
        return Err("software WEP frame converted wrongly");
    }
    // Firmware WEP (mvm): SEC_WEP with ICV_OK, the IV still in place.
    let mut hw = header(2);
    hw.extend_from_slice(&[9, 9, 9, 0]);
    hw.extend_from_slice(&MSDU);
    let bytes = envelope(&hw, 3 | SEC_WEP | ICV_OK);
    if receive(&scan_api_mpdu(&bytes)?, STA, AP, true, &mut replay).is_some() {
        return Err("firmware WEP frame without an installed firmware key");
    }
    replay.legacy_mut().firmware_wep = true;
    if receive(&scan_api_mpdu(&bytes)?, STA, AP, true, &mut replay).is_none() {
        return Err("firmware WEP frame dropped");
    }
    let bytes = envelope(&hw, 3 | SEC_WEP);
    if receive(&scan_api_mpdu(&bytes)?, STA, AP, true, &mut replay).is_some() {
        return Err("firmware WEP frame without ICV_OK admitted");
    }
    // ieee80211_wep_get_iv skips the weak class xx:ff:B with 3 <= B < 3+len.
    let mut state = 0x0003_feff;
    if next_wep_iv(&mut state, 5) != [0x04, 0x00, 0x00] {
        return Err("weak WEP IV not skipped");
    }
    let mut state = 0x0009_feff;
    if next_wep_iv(&mut state, 5) != [0x09, 0xff, 0x00] {
        return Err("strong WEP IV skipped");
    }
    // PUT_MIC_SPACE: eight zero octets after the MSDU.
    let mut tx = header(3);
    tx.extend_from_slice(&MSDU);
    let len = tx.len();
    put_mic_space(&mut tx);
    if tx.len() != len + MIC_LEN || tx[len..] != [0; MIC_LEN] {
        return Err("TKIP MIC space");
    }
    Ok(())
}

fn smoke_iwl_wep_host_crypto_and_firmware_rx() -> TestResult {
    match check_wep() {
        Ok(()) => TestResult::Pass,
        Err(reason) => TestResult::Fail(reason),
    }
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/legacy",
    smoke_iwl_wep_host_crypto_and_firmware_rx
);
