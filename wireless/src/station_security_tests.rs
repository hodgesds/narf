// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use super::*;
#[path = "station_security_amsdu_tests.rs"]
mod amsdu_tests;
#[path = "station_security_epd_tests.rs"]
mod epd_tests;
#[path = "station_security_htc_tests.rs"]
mod htc_tests;
#[path = "station_security_mlo_tests.rs"]
mod mlo_tests;
#[path = "station_security_offload_tests.rs"]
mod offload_tests;
#[path = "station_security_sae_tests.rs"]
mod sae_tests;
use crate::eapol::{self, KeyFrame, KeyMgmt, Ptk};
use narf_kernel_test::{kernel_test_in, TestResult};
const OWN: [u8; 6] = [2, 0, 0, 0, 0, 1];
const AP: [u8; 6] = [2, 0, 0, 0, 0, 2];
const PMK: [u8; 32] = [0x55; 32];
const AN: [u8; 32] = [0x11; 32];
const SN: [u8; 32] = [0x22; 32];
const GTK: [u8; 16] = [0x7c; 16];
fn rsne() -> Vec<u8> {
    crate::rsn::RsnIe::wpa2_psk_ccmp().encode_body()
}
fn security() -> Security {
    Security::new(OWN, AP, &PMK, &rsne(), &rsne(), None, 2).unwrap()
}
fn ptk(an: [u8; 32], sn: [u8; 32]) -> Ptk {
    eapol::wpa_pmk_to_ptk(KeyMgmt::Psk, &PMK, &AP, &OWN, &an, &sn, 16)
}
fn key_frame(ki: u16, rc: u64, nonce: [u8; 32], key_data: &[u8], ptk: Option<&Ptk>) -> Vec<u8> {
    let mut frame = KeyFrame::empty(16);
    frame.key_information = ki;
    frame.key_length = 16;
    frame.replay_counter = rc;
    frame.key_nonce = nonce;
    frame.key_rsc = [5, 0, 0, 0, 0, 0, 0, 0];
    frame.key_data = if ki & 0x1000 != 0 {
        let mut padded = key_data.to_vec();
        if padded.len() % 8 != 0 || padded.len() < 16 {
            padded.push(0xdd);
            while padded.len() % 8 != 0 || padded.len() < 16 {
                padded.push(0);
            }
        }
        narf_crypto::aes_kw::aes_wrap(ptk.unwrap().kek.as_slice().try_into().unwrap(), &padded)
            .unwrap()
    } else {
        key_data.to_vec()
    };
    let mut bytes = frame.into_eapol();
    bytes[0] = 2;
    if ki & 0x100 != 0 {
        let mic = narf_crypto::pbkdf2_sha1::hmac_sha1(&ptk.unwrap().kck, &bytes);
        bytes[81..97].copy_from_slice(&mic[..16]);
    }
    bytes
}
fn kde(gtk: [u8; 16]) -> Vec<u8> {
    let mut bytes = ie(48, &rsne()).unwrap();
    bytes.extend_from_slice(&[0xdd, 22, 0, 0x0f, 0xac, 1, 2, 0]);
    bytes.extend_from_slice(&gtk);
    bytes
}
fn native(body: &[u8], multicast: bool) -> Vec<u8> {
    let mut frame = vec![8, 2, 0, 0];
    frame.extend_from_slice(&if multicast { [255; 6] } else { OWN });
    frame.extend_from_slice(&AP);
    frame.extend_from_slice(&AP);
    frame.extend_from_slice(&[0, 0]);
    frame.extend_from_slice(&[0xaa, 0xaa, 3, 0, 0, 0, 0x88, 0x8e]);
    frame.extend_from_slice(body);
    frame
}
struct Mpdu {
    bytes: Vec<u8>,
    raw: bool,
}
impl RawFrame for Mpdu {
    fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    fn unmodified(&self) -> bool {
        self.raw
    }
}
fn mpdu(bytes: Vec<u8>) -> Mpdu {
    Mpdu { bytes, raw: true }
}
struct Ccm;
impl crate::ccmp::AesCcm for Ccm {
    fn encrypt(
        &self,
        key: &[u8; 16],
        nonce: &[u8; 13],
        aad: &[u8],
        body: &mut [u8],
    ) -> Result<[u8; 8], crate::ccmp::CcmpError> {
        narf_crypto::aes_ccm::seal(key, nonce, aad, body).map_err(|error| match error {
            narf_crypto::aes_ccm::Error::Length => crate::ccmp::CcmpError::TooLong,
            narf_crypto::aes_ccm::Error::Authentication => crate::ccmp::CcmpError::AuthFailed,
        })
    }
    fn decrypt(
        &self,
        key: &[u8; 16],
        nonce: &[u8; 13],
        aad: &[u8],
        body: &mut [u8],
        tag: &[u8; 8],
    ) -> Result<(), crate::ccmp::CcmpError> {
        narf_crypto::aes_ccm::open(key, nonce, aad, body, tag)
            .map_err(|_| crate::ccmp::CcmpError::AuthFailed)
    }
}
fn encrypt(frame: &[u8], tk: &[u8], pn: u64, id: u8) -> Vec<u8> {
    let mut header = frame[..24].to_vec();
    header[1] |= 0x40;
    let mut body = frame[24..].to_vec();
    let wire = crate::ccmp::protect(
        &Ccm,
        &header,
        tk.try_into().unwrap(),
        pn,
        id,
        0,
        false,
        &mut body,
    )
    .unwrap();
    header.extend_from_slice(&wire);
    header
}
fn decrypt(frame: &[u8], tk: &[u8]) -> Vec<u8> {
    let mut window = crate::ccmp::ReplayWindow { last_seen_pn: 0 };
    let mut wire = frame[24..].to_vec();
    crate::ccmp::unprotect(
        &Ccm,
        &frame[..24],
        tk.try_into().unwrap(),
        0,
        false,
        &mut window,
        &mut wire,
    )
    .unwrap()
}
fn deliver(security: &mut Security) {
    let length = security.pending_frame().unwrap().len();
    security.reply_delivered(length).unwrap();
}
fn established() -> Security {
    established_with_seed(2)
}
fn established_with_seed(sequence: u16) -> Security {
    let mut s = Security::new(OWN, AP, &PMK, &rsne(), &rsne(), None, sequence).unwrap();
    let p = ptk(AN, SN);
    assert_eq!(
        s.receive(&mpdu(native(&key_frame(0x8a, 1, AN, &[], None), false)), SN),
        Ok(Rx::ReplyReady)
    );
    deliver(&mut s);
    assert_eq!(
        s.receive(
            &mpdu(native(
                &key_frame(0x13ca, 2, AN, &kde(GTK), Some(&p)),
                false
            )),
            SN
        ),
        Ok(Rx::ReplyReady)
    );
    deliver(&mut s);
    s
}
fn smoke_station_plain_null_reserves_shared_sn_without_consuming_ccmp_state() -> TestResult {
    let mut s = established_with_seed(4092);
    let mut ethernet = vec![2, 0, 0, 0, 0, 9];
    ethernet.extend_from_slice(&OWN);
    ethernet.extend_from_slice(&[8, 0, 0x45, 0, 0, 0]);
    let Ok(first) = s.transmit_ethernet(&ethernet) else {
        return TestResult::Fail("first encrypted DATA before plaintext Null");
    };
    let Ok(reserved) = s.reserve_plain_control_sequence() else {
        return TestResult::Fail("established owner refused plaintext Null SN");
    };
    // The native driver independently owns this exact DONT_ENCRYPT Null.
    // Its payload-free bytes do not pass through the CCMP packet key.
    let mut null = vec![0x48, 0x11, 0, 0];
    null.extend_from_slice(&AP);
    null.extend_from_slice(&OWN);
    null.extend_from_slice(&AP);
    null.extend_from_slice(&(reserved << 4).to_le_bytes());
    let Ok(second) = s.transmit_ethernet(&ethernet) else {
        return TestResult::Fail("second encrypted DATA after plaintext Null");
    };
    let sn = |frame: &[u8]| u16::from_le_bytes([frame[22], frame[23]]) >> 4;
    if sn(&first) != 4094 || sn(&null) != 4095 || sn(&second) != 0 || null.len() != 24 {
        return TestResult::Fail("plaintext Null did not share wrapping non-QoS DATA/EAPOL SN");
    }
    let tk = ptk(AN, SN).tk;
    let mut replay = crate::ccmp::ReplayWindow { last_seen_pn: 0 };
    for (index, frame) in [&first, &second].into_iter().enumerate() {
        let mut wire = frame[24..].to_vec();
        let plain = crate::ccmp::unprotect(
            &Ccm,
            &frame[..24],
            tk.as_slice().try_into().unwrap(),
            0,
            false,
            &mut replay,
            &mut wire,
        );
        let mut expected = vec![0xaa, 0xaa, 3, 0, 0, 0, 8, 0];
        expected.extend_from_slice(&ethernet[14..]);
        if plain != Ok(expected) || replay.last_seen_pn != (index as u64 + 1) {
            return TestResult::Fail("plaintext Null consumed PN or changed installed DATA key");
        }
    }
    let mut replayed = first[24..].to_vec();
    if crate::ccmp::unprotect(
        &Ccm,
        &first[..24],
        tk.as_slice().try_into().unwrap(),
        0,
        false,
        &mut replay,
        &mut replayed,
    ) != Err(crate::ccmp::CcmpError::Replay)
        || replay.last_seen_pn != 2
        || !s.port_open()
        || s.next_qos_sequence(7) != Ok(4092)
    {
        return TestResult::Fail("plaintext Null changed replay, port or independent QoS SN state");
    }
    let mut closed = security();
    let before = closed.sequence;
    if closed.reserve_plain_control_sequence() != Err(Error::State) || closed.sequence != before {
        return TestResult::Fail("closed owner consumed plaintext control SN");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/station_security",
    smoke_station_plain_null_reserves_shared_sn_without_consuming_ccmp_state
);
/// mac80211 `ieee80211_crypto_ccmp_decrypt` drops a protected frame that is
/// too short for its CCMP header and MIC. The association, its keys and its
/// replay counters stay as they were.
fn smoke_station_short_protected_frames_leave_the_session_open() -> TestResult {
    let mut s = established();
    let p = ptk(AN, SN);
    let mut data = native(&[0x45; 20], false);
    data[30..32].copy_from_slice(&0x0800u16.to_be_bytes());
    for multicast in [false, true] {
        for qos in [false, true] {
            // Up to one octet less than an empty CCMP body.
            for body in 0..16 {
                let mut short = native(&[], multicast)[..24].to_vec();
                short[1] |= 0x40;
                if qos {
                    short[0] = 0x88;
                    short.extend_from_slice(&[0, 0]);
                }
                short.extend_from_slice(&[0x20; 16][..body]);
                if s.receive(&mpdu(short), [0; 32]) != Ok(Rx::Ignored) || !s.port_open() {
                    return TestResult::Fail("short protected frame ended the session");
                }
            }
        }
    }
    // The first real frame under the same key still opens, and only once.
    let sealed = encrypt(&data, &p.tk, 1, 0);
    if !matches!(s.receive(&mpdu(sealed.clone()), [0; 32]), Ok(Rx::Data(_)))
        || s.receive(&mpdu(sealed), [0; 32]) != Ok(Rx::Ignored)
        || !s.port_open()
    {
        return TestResult::Fail("ordinary protected data after short frames");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/station_security",
    smoke_station_short_protected_frames_leave_the_session_open
);
fn smoke_station_raw_admission_precedes_nonce_and_key_state() -> TestResult {
    let mut security = security();
    let mut frame = mpdu(native(&key_frame(0x8a, 1, AN, &[], None), false));
    frame.raw = false;
    let mut requested = false;
    let result = security.receive_with_nonce(&frame, || {
        requested = true;
        Some(SN)
    });
    if result != Ok(Rx::Ignored)
        || requested
        || security.pending_frame().is_some()
        || security.pair.is_some()
        || security.port_open()
    {
        return TestResult::Fail("non-raw descriptor admission changed nonce/key/port ownership");
    }
    frame.raw = true;
    if security.receive(&frame, SN) != Ok(Rx::ReplyReady) {
        return TestResult::Fail("rejected descriptor poisoned subsequent valid native EAPOL");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/station_security",
    smoke_station_raw_admission_precedes_nonce_and_key_state
);
fn smoke_station_retained_rsna_commits_only_after_exact_m4_delivery() -> TestResult {
    let mut s = security();
    let p = ptk(AN, SN);
    if s.port_open() {
        return TestResult::Fail("fresh association opened controlled port");
    }
    s.receive(&mpdu(native(&key_frame(0x8a, 1, AN, &[], None), false)), SN)
        .unwrap();
    if s.port_open() || s.pair.is_some() || s.pending_frame().unwrap()[1] & 0x40 != 0 {
        return TestResult::Fail("M1 installed packet keys or invented protection");
    }
    deliver(&mut s);
    s.receive(
        &mpdu(native(
            &key_frame(0x13ca, 2, AN, &kde(GTK), Some(&p)),
            false,
        )),
        SN,
    )
    .unwrap();
    if s.port_open() || s.pair.is_some() || s.group[2].is_some() {
        return TestResult::Fail("M3 opened before delivered M4");
    }
    deliver(&mut s);
    // Frozen independently with Python hmac/hashlib PRF-SHA1; no driver
    // derivation is used for this expected TK.
    if s.pair.as_ref().unwrap().material.as_slice()
        != [
            9, 36, 33, 102, 2, 66, 205, 32, 165, 12, 21, 137, 224, 88, 150, 106,
        ]
    {
        return TestResult::Fail("installed PTK differs from independent PSK vector");
    }
    if !s.port_open()
        || s.pair.as_ref().unwrap().material.as_slice() != p.tk
        || s.group[2].as_ref().unwrap().material.as_slice() != GTK
        || s.history.len() != 2
    {
        return TestResult::Fail("terminal M4 did not commit retained PTK/GTK");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/station_security",
    smoke_station_retained_rsna_commits_only_after_exact_m4_delivery
);
fn smoke_station_rsna_peer_binding_and_bad_delivery_fail_closed() -> TestResult {
    let m1 = native(&key_frame(0x8a, 1, AN, &[], None), false);
    for offset in [4, 10, 16, 22] {
        let mut s = security();
        let mut wrong = m1.clone();
        wrong[offset] ^= 1;
        if s.receive(&mpdu(wrong), SN) != Ok(Rx::Ignored)
            || s.pending_frame().is_some()
            || s.port_open()
        {
            return TestResult::Fail("foreign EAPOL identity/fragment advanced RSNA");
        }
    }
    let mut s = security();
    s.receive(&mpdu(m1), SN).unwrap();
    let n = s.pending_frame().unwrap().len();
    if s.reply_delivered(n - 1) != Err(Error::Protocol)
        || s.port_open()
        || s.handshake_active()
        || !s.failed
    {
        return TestResult::Fail("short host reply delivery opened port");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/station_security",
    smoke_station_rsna_peer_binding_and_bad_delivery_fail_closed
);
fn smoke_station_rsna_rekey_reply_uses_old_packet_key_then_commits_new() -> TestResult {
    let mut s = established();
    if s.handshake_active() {
        return TestResult::Fail("established owner retained a completed handshake");
    }
    let old = ptk(AN, SN);
    let new = ptk([0x33; 32], [0x44; 32]);
    let m1 = encrypt(
        &native(&key_frame(0x8a, 3, [0x33; 32], &[], None), false),
        &old.tk,
        1,
        0,
    );
    if s.receive(&mpdu(m1), [0x44; 32]) != Ok(Rx::ReplyReady)
        || s.port_open()
        || !s.handshake_active()
    {
        return TestResult::Fail("rekey M1 did not serialize reply");
    }
    let m2 = decrypt(s.pending_frame().unwrap(), &old.tk);
    if m2[..8] != [0xaa, 0xaa, 3, 0, 0, 0, 0x88, 0x8e] {
        return TestResult::Fail("M2 did not use installed old packet key");
    }
    deliver(&mut s);
    if s.pending_frame().is_some() || !s.port_open() || !s.handshake_active() {
        return TestResult::Fail("M2 receipt lost M3 wait while old-key port reopened");
    }
    let m3 = encrypt(
        &native(
            &key_frame(0x13ca, 4, [0x33; 32], &kde([0x7d; 16]), Some(&new)),
            false,
        ),
        &old.tk,
        2,
        0,
    );
    if s.receive(&mpdu(m3), [0x44; 32]) != Ok(Rx::ReplyReady)
        || s.pair.as_ref().unwrap().material.as_slice() != old.tk
        || s.port_open()
        || !s.handshake_active()
    {
        return TestResult::Fail("new PTK committed before M4 terminal delivery");
    }
    decrypt(s.pending_frame().unwrap(), &old.tk);
    deliver(&mut s);
    if !s.port_open()
        || s.handshake_active()
        || s.pair.as_ref().unwrap().material.as_slice() != new.tk
        || s.history.len() != 4
    {
        return TestResult::Fail("rekey lost retained state or new packet key");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/station_security",
    smoke_station_rsna_rekey_reply_uses_old_packet_key_then_commits_new
);
fn smoke_station_controlled_port_and_ccmp_replay_survive_forgery() -> TestResult {
    let mut s = established();
    let p = ptk(AN, SN);
    let mut plain = native(&[0x45; 20], false);
    plain[30..32].copy_from_slice(&0x0800u16.to_be_bytes());
    if s.receive(&mpdu(plain.clone()), [0; 32]) != Ok(Rx::Ignored) {
        return TestResult::Fail("unprotected data crossed WPA2 controlled port");
    }
    let mut forged = encrypt(&plain, &p.tk, (1u64 << 48) - 1, 0);
    *forged.last_mut().unwrap() ^= 1;
    if s.receive(&mpdu(forged), [0; 32]) != Ok(Rx::Ignored) {
        return TestResult::Fail("forged data was delivered");
    }
    let valid = encrypt(&plain, &p.tk, 1, 0);
    if !matches!(s.receive(&mpdu(valid.clone()), [0; 32]), Ok(Rx::Data(_)))
        || s.receive(&mpdu(valid), [0; 32]) != Ok(Rx::Ignored)
    {
        return TestResult::Fail("MIC failure poisoned replay or duplicate was delivered");
    }
    let mut eth = vec![2, 0, 0, 0, 0, 3];
    eth.extend_from_slice(&OWN);
    eth.extend_from_slice(&[0x88, 0x8e, 1, 2, 3]);
    if s.transmit_ethernet(&eth) != Err(Error::Profile) {
        return TestResult::Fail("ring client injected EAPOL");
    }
    eth[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    let wire = s.transmit_ethernet(&eth).unwrap();
    if wire[24..32] != [1, 0, 0, 0x20, 0, 0, 0, 0] {
        return TestResult::Fail("rejected ring EAPOL consumed or reset PN");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/station_security",
    smoke_station_controlled_port_and_ccmp_replay_survive_forgery
);

fn smoke_station_retired_temporal_key_cannot_restart_packet_numbers() -> TestResult {
    let mut s = established();
    let first = ptk(AN, SN);
    let second = ptk([0x33; 32], [0x44; 32]);
    s.receive(
        &mpdu(encrypt(
            &native(&key_frame(0x8a, 3, [0x33; 32], &[], None), false),
            &first.tk,
            1,
            0,
        )),
        [0x44; 32],
    )
    .unwrap();
    deliver(&mut s);
    s.receive(
        &mpdu(encrypt(
            &native(
                &key_frame(0x13ca, 4, [0x33; 32], &kde([0x7d; 16]), Some(&second)),
                false,
            ),
            &first.tk,
            2,
            0,
        )),
        [0x44; 32],
    )
    .unwrap();
    deliver(&mut s);
    // Explicit repeated-nonce fixture forces previously retired TK material;
    // this must fail even though the EAPOL replay counter and MIC are fresh.
    s.receive(
        &mpdu(encrypt(
            &native(&key_frame(0x8a, 5, AN, &[], None), false),
            &second.tk,
            1,
            0,
        )),
        SN,
    )
    .unwrap();
    deliver(&mut s);
    let rx = s.receive(
        &mpdu(encrypt(
            &native(
                &key_frame(0x13ca, 6, AN, &kde([0x7e; 16]), Some(&first)),
                false,
            ),
            &second.tk,
            2,
            0,
        )),
        SN,
    );
    if rx != Err(Error::KeyReuse)
        || s.port_open()
        || s.pending_frame().is_some()
        || s.history.len() != 4
        || s.pair.as_ref().unwrap().material.as_slice() != second.tk
    {
        return TestResult::Fail("retired TK reappeared with a fresh CCMP owner");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/station_security",
    smoke_station_retired_temporal_key_cannot_restart_packet_numbers
);
fn smoke_station_qos_tx_authenticates_tid_header_and_shared_packet_numbers() -> TestResult {
    let p = ptk(AN, SN);
    let mut eth = vec![2, 0, 0, 0, 0, 3];
    eth.extend_from_slice(&OWN);
    eth.extend_from_slice(&[8, 0, 0x45, 0x80, 0, 0xff]);
    let mut expected = vec![0xaa, 0xaa, 3, 0, 0, 0];
    expected.extend_from_slice(&eth[12..]);
    let mut s = established();
    for tid in 0u8..16 {
        let frame = s.transmit_ethernet_qos(&eth, tid).unwrap();
        if frame[..2] != [0x88, 0x41]
            || frame[4..10] != AP
            || frame[10..16] != OWN
            || frame[16..22] != eth[..6]
            || frame[24..26] != [tid, 0]
            || frame[26] != tid + 1
        {
            return TestResult::Fail("QoS TX header, identity or shared PN mismatch");
        }
        let mut replay = crate::ccmp::ReplayWindow { last_seen_pn: 0 };
        let mut forged_header = frame[..26].to_vec();
        forged_header[24] ^= 1;
        let mut forged_body = frame[26..].to_vec();
        if crate::ccmp::unprotect(
            &Ccm,
            &forged_header,
            p.tk.as_slice().try_into().unwrap(),
            tid ^ 1,
            false,
            &mut replay,
            &mut forged_body,
        )
        .is_ok()
            || replay.last_seen_pn != 0
        {
            return TestResult::Fail("rewritten QoS TID authenticated or advanced replay");
        }
        let mut body = frame[26..].to_vec();
        if !matches!(crate::ccmp::unprotect(&Ccm, &frame[..26], p.tk.as_slice().try_into().unwrap(),
            tid, false, &mut replay, &mut body), Ok(ref bytes) if *bytes == expected)
        {
            return TestResult::Fail("native QoS TID/CCMP nonce could not authenticate");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/station_security",
    smoke_station_qos_tx_authenticates_tid_header_and_shared_packet_numbers
);

fn smoke_station_qos_tx_invalid_tid_and_ring_eapol_do_not_consume_key_state() -> TestResult {
    let mut s = established();
    let mut eth = vec![2, 0, 0, 0, 0, 3];
    eth.extend_from_slice(&OWN);
    eth.extend_from_slice(&[8, 0, 0x45]);
    for tid in [16, 255] {
        if s.transmit_ethernet_qos(&eth, tid) != Err(Error::Profile) {
            return TestResult::Fail("invalid TID reached packet encryption");
        }
    }
    eth[12..14].copy_from_slice(&[0x88, 0x8e]);
    if s.transmit_ethernet_qos(&eth, 0) != Err(Error::Profile) {
        return TestResult::Fail("ring EAPOL escaped QoS controlled-port admission");
    }
    eth[12..14].copy_from_slice(&[8, 0]);
    if s.transmit_ethernet(&eth).unwrap()[24] != 1
        || s.transmit_ethernet_qos(&eth, 15).unwrap()[26] != 2
    {
        return TestResult::Fail("rejected QoS input consumed or split packet-key PN");
    }
    s.fail();
    if s.transmit_ethernet_qos(&eth, 0) != Err(Error::State)
        || security().transmit_ethernet_qos(&eth, 0) != Err(Error::State)
    {
        return TestResult::Fail("QoS data escaped failed or preauthorization owner");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/station_security",
    smoke_station_qos_tx_invalid_tid_and_ring_eapol_do_not_consume_key_state
);

fn smoke_station_qos_sequences_are_per_tid_and_independent_of_eapol() -> TestResult {
    let mut s = established();
    let mut eth = vec![2, 0, 0, 0, 0, 3];
    eth.extend_from_slice(&OWN);
    eth.extend_from_slice(&[8, 0, 0x45]);
    let legacy = s.transmit_ethernet(&eth).unwrap();
    if legacy[22..24] != [64, 0] || legacy[24] != 1 {
        return TestResult::Fail("non-QoS counter did not retain genuine M2/M4 sequence progress");
    }
    for tid in 0..16 {
        if s.next_qos_sequence(tid) != Ok(2) || s.next_qos_sequence(tid) != Ok(2) {
            return TestResult::Fail(
                "sampling/other TID/EAPOL consumed the requested QoS sequence",
            );
        }
        let frame = s.transmit_ethernet_qos(&eth, tid).unwrap();
        if frame[22..24] != [32, 0]
            || frame[24..26] != [tid, 0]
            || frame[26] != tid + 2
            || s.next_qos_sequence(tid) != Ok(3)
        {
            return TestResult::Fail(
                "native QoS header did not consume the exact sampled SN and shared PN",
            );
        }
    }
    for tid in [16, 255] {
        if s.next_qos_sequence(tid) != Err(Error::Profile) {
            return TestResult::Fail("unsupported QoS sequence sample admitted a TID");
        }
    }
    let p = ptk(AN, SN);
    let repeated = key_frame(0x13ca, 3, AN, &kde(GTK), Some(&p));
    if s.receive(&mpdu(native(&repeated, false)), SN) != Ok(Rx::ReplyReady)
        || s.next_qos_sequence(0) != Err(Error::State)
    {
        return TestResult::Fail("pending real rekey reply allowed a QoS BA sequence sample");
    }
    deliver(&mut s);
    let frame = s.transmit_ethernet_qos(&eth, 0).unwrap();
    if frame[22..24] != [48, 0] || frame[26] != 19 || s.next_qos_sequence(15) != Ok(3) {
        return TestResult::Fail("non-QoS key reply changed/reset a QoS counter or packet PN");
    }
    s.fail();
    if s.next_qos_sequence(0) != Err(Error::State)
        || security().next_qos_sequence(0) != Err(Error::State)
    {
        return TestResult::Fail("failed or unopened owner supplied a BA starting sequence");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/station_security",
    smoke_station_qos_sequences_are_per_tid_and_independent_of_eapol
);

fn smoke_station_qos_sequence_wrap_is_per_tid_and_queries_do_not_consume_pn() -> TestResult {
    let mut s = established_with_seed(4095);
    let mut eth = vec![2, 0, 0, 0, 0, 3];
    eth.extend_from_slice(&OWN);
    eth.extend_from_slice(&[8, 0, 0x45]);
    for _ in 0..32 {
        if s.next_qos_sequence(15) != Ok(4095) || s.next_qos_sequence(0) != Ok(4095) {
            return TestResult::Fail(
                "side-effect-free sequence sample changed initialized native SN",
            );
        }
    }
    let first = s.transmit_ethernet_qos(&eth, 15).unwrap();
    let second = s.transmit_ethernet_qos(&eth, 15).unwrap();
    let other = s.transmit_ethernet_qos(&eth, 0).unwrap();
    if first[22..24] != [0xf0, 0xff]
        || second[22..24] != [0, 0]
        || other[22..24] != [0xf0, 0xff]
        || [first[26], second[26], other[26]] != [1, 2, 3]
        || s.next_qos_sequence(15) != Ok(1)
        || s.next_qos_sequence(0) != Ok(0)
    {
        return TestResult::Fail(
            "native12-bit sequence wrap leaked across TIDs or consumed key PN",
        );
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/station_security",
    smoke_station_qos_sequence_wrap_is_per_tid_and_queries_do_not_consume_pn
);

fn smoke_station_rsna_retry_does_not_reset_installed_key_state() -> TestResult {
    let mut s = established();
    let p = ptk(AN, SN);
    let mut eth = vec![2, 0, 0, 0, 0, 3];
    eth.extend_from_slice(&OWN);
    eth.extend_from_slice(&[8, 0, 0x45]);
    let first = s.transmit_ethernet(&eth).unwrap();
    if first[24] != 1 {
        return TestResult::Fail("initial protected data PN");
    }
    let repeated = key_frame(0x13ca, 3, AN, &kde(GTK), Some(&p));
    if s.receive(&mpdu(native(&repeated, false)), SN) != Ok(Rx::ReplyReady) {
        return TestResult::Fail("fresh-counter M3 retry not answered");
    }
    let reply = s.pending_frame().unwrap();
    if reply[1] & 0x40 == 0 || reply[24] != 2 {
        return TestResult::Fail("M3 retry did not retain installed TX PN");
    }
    deliver(&mut s);
    let second = s.transmit_ethernet(&eth).unwrap();
    if second[24] != 3 || s.history.len() != 2 {
        return TestResult::Fail("retry reinstalled TK or reset TX PN");
    }
    let qos = s.transmit_ethernet_qos(&eth, 0).unwrap();
    if qos[26] != 4 || qos[24..26] != [0, 0] {
        return TestResult::Fail("QoS after M3 retry restarted the shared key PN");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/station_security",
    smoke_station_rsna_retry_does_not_reset_installed_key_state
);
fn smoke_station_group_rekey_zero_is_receive_only_and_keeps_replay_separate() -> TestResult {
    let mut s = established();
    let p = ptk(AN, SN);
    let mut data = kde([0x7d; 16]);
    // GTK KDE KeyID0, distinct from the installed pairwise KeyID0.
    data[28] = 0;
    let group = key_frame(0x1382, 3, [0; 32], &data, Some(&p));
    if s.receive(&mpdu(encrypt(&native(&group, false), &p.tk, 1, 0)), SN) != Ok(Rx::ReplyReady) {
        return TestResult::Fail("authenticated group rekey not answered");
    }
    deliver(&mut s);
    let mut plain = native(&[0x45; 20], true);
    plain[30..32].copy_from_slice(&[8, 0]);
    let frame = encrypt(&plain, &[0x7d; 16], 6, 0);
    if !matches!(s.receive(&mpdu(frame.clone()), SN), Ok(Rx::Data(_)))
        || s.receive(&mpdu(frame), SN) != Ok(Rx::Ignored)
    {
        return TestResult::Fail("GTK0 replay/role selection failed");
    }
    let previous = encrypt(&plain, &GTK, 6, 2);
    if !matches!(s.receive(&mpdu(previous), SN), Ok(Rx::Data(_))) {
        return TestResult::Fail("GTK0 replay poisoned retained GTK2");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/station_security",
    smoke_station_group_rekey_zero_is_receive_only_and_keeps_replay_separate
);

fn smoke_station_rsna_forged_m3_and_original_ap_rsne_binding() -> TestResult {
    let p = ptk(AN, SN);
    let mut s = security();
    s.receive(&mpdu(native(&key_frame(0x8a, 1, AN, &[], None), false)), SN)
        .unwrap();
    deliver(&mut s);
    let valid = key_frame(0x13ca, 2, AN, &kde(GTK), Some(&p));
    let mut forged = valid.clone();
    forged[81] ^= 1;
    if s.receive(&mpdu(native(&forged, false)), SN) != Ok(Rx::Ignored)
        || s.pending_frame().is_some()
        || s.pair.is_some()
    {
        return TestResult::Fail("forged M3 installed keys or reply");
    }
    if s.receive(&mpdu(native(&valid, false)), SN) != Ok(Rx::ReplyReady) {
        return TestResult::Fail("forged M3 poisoned authentic handshake");
    }
    let mut ap = crate::rsn::RsnIe::wpa2_psk_ccmp();
    ap.rsn_capabilities = 0x80;
    let mut s = Security::new(OWN, AP, &PMK, &rsne(), &ap.encode_body(), None, 2).unwrap();
    s.receive(&mpdu(native(&key_frame(0x8a, 1, AN, &[], None), false)), SN)
        .unwrap();
    deliver(&mut s);
    if s.receive(&mpdu(native(&valid, false)), SN) != Err(Error::Protocol)
        || s.port_open()
        || s.pair.is_some()
    {
        return TestResult::Fail("M3 substituted canonical station RSNE for original AP RSNE");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/station_security",
    smoke_station_rsna_forged_m3_and_original_ap_rsne_binding
);

#[path = "station_security_fragment_tests.rs"]
mod fragment_tests;

fn smoke_station_suspend_floors_match_keys_and_consume_nothing() -> TestResult {
    if security().suspend_floors().is_some() || security().suspend_keys().is_some() {
        return TestResult::Fail("unsettled port produced a suspend snapshot");
    }
    let mut s = established();
    let p = ptk(AN, SN);
    let (Some(keys), Some(before)) = (s.suspend_keys(), s.suspend_floors()) else {
        return TestResult::Fail("settled port refused the suspend snapshot");
    };
    let key_ids: Vec<u8> = keys.groups.iter().map(|(id, _)| *id).collect();
    let floor_ids: Vec<u8> = before.groups.iter().map(|(id, _)| *id).collect();
    if key_ids != floor_ids || key_ids != [2] || before.pairwise_tx != 0 || before.pairwise_rx != 0
    {
        return TestResult::Fail("floors do not name the key set");
    }
    let group_floor = before.groups[0].1;
    let mut plain = native(&[0x45; 20], false);
    plain[30..32].copy_from_slice(&0x0800u16.to_be_bytes());
    if !matches!(
        s.receive(&mpdu(encrypt(&plain, &p.tk, 7, 0)), [0; 32]),
        Ok(Rx::Data(_))
    ) {
        return TestResult::Fail("valid PTK data refused");
    }
    let mut eth = vec![2, 0, 0, 0, 0, 3];
    eth.extend_from_slice(&OWN);
    eth.extend_from_slice(&[0x08, 0x00, 1, 2, 3]);
    if s.transmit_ethernet(&eth).map(|w| w[24..32].to_vec()) != Ok(vec![1, 0, 0, 0x20, 0, 0, 0, 0])
    {
        return TestResult::Fail("first transmit PN");
    }
    let Some(after) = s.suspend_floors() else {
        return TestResult::Fail("floors vanished after traffic");
    };
    if after.pairwise_rx != 7 || after.pairwise_tx != 1 || after.groups != [(2, group_floor)] {
        return TestResult::Fail("floors do not track the highest accepted/used PN");
    }
    // Reading the snapshot consumed no PN: the next frame still uses 2.
    if s.transmit_ethernet(&eth).map(|w| w[24..32].to_vec()) != Ok(vec![2, 0, 0, 0x20, 0, 0, 0, 0])
    {
        return TestResult::Fail("suspend snapshot consumed a transmit PN");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/station_security",
    smoke_station_suspend_floors_match_keys_and_consume_nothing
);
