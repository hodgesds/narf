// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/ath/ath9k/. See LICENSES.md.

//! Actual retained non-EDMA descriptors, original crypto and air BA actions.
use super::*;
use crate::ath9k::{
    ht,
    packet::tests::Model,
    station::tests::{self as station, AP, PMK, SSID},
};
use alloc::{collections::VecDeque, sync::Arc, vec, vec::Vec};
use core::sync::atomic::Ordering;
use narf_kernel_test::{kernel_test_in, TestResult};
use zeroize::Zeroizing;
const OWN: [u8; 6] = [2, 1, 2, 3, 4, 5];
const AGGR: u32 = 1 << 17;
const FIRST: u32 = 1 << 29;
const MORE: u32 = 1 << 16;
pub(in crate::ath9k) fn qualify(model: &Arc<Model>, window: u8) -> Cap<FirmwareBlob, Read> {
    let base = model.ht.borrow().clone().unwrap();
    let r = request(&base);
    let mut b = vec![0; 96];
    b[..8].copy_from_slice(&[b'N', b'8', b'5', b'B', base.version(), 0, 96, 0]);
    b[8..12].copy_from_slice(&96u32.to_le_bytes());
    b[12..16].copy_from_slice(&[0x8c, 0x16, 0x2b, 0]);
    b[16..48].copy_from_slice(&r.identity);
    b[48..54].copy_from_slice(&r.mac);
    b[54..58].copy_from_slice(&base.child_geometry(1));
    b[58..60].copy_from_slice(&12i16.to_le_bytes());
    b[60] = window;
    b[62..64].copy_from_slice(&40i16.to_le_bytes());
    let cap = Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let g = Source::Verified {
        bytes: b,
        signer: Some([0x85; 32]),
        cap,
    }
    .load(base)
    .unwrap();
    *model.ba.borrow_mut() = Some(g);
    cap
}
fn fixture(protected: bool, window: u8) -> station::Fixture {
    let mut f = station::fixture_ht(protected, 255).unwrap();
    qualify(&f.model, window);
    station::complete(
        f.radio
            .associate(AP, SSID, protected.then(|| Zeroizing::new(PMK)), &[]),
    )
    .unwrap();
    f
}
pub(in crate::ath9k) fn addba(
    tid: u8,
    ssn: u16,
    window: u16,
    timeout: u16,
    amsdu: bool,
) -> Vec<u8> {
    let mut f = vec![0xd0, 0, 0, 0];
    f.extend_from_slice(&OWN);
    f.extend_from_slice(&AP);
    f.extend_from_slice(&AP);
    f.extend_from_slice(&[0, 0, 3, 0, 7 + tid]);
    f.extend_from_slice(
        &((window << 6) | (u16::from(tid) << 2) | 2 | u16::from(amsdu)).to_le_bytes(),
    );
    f.extend_from_slice(&timeout.to_le_bytes());
    f.extend_from_slice(&(ssn << 4).to_le_bytes());
    f
}
fn begin(f: &mut station::Fixture, tid: u8, ssn: u16, window: u16, timeout: u16, amsdu: bool) {
    f.model
        .inject(&addba(tid, ssn, window, timeout, amsdu), 0)
        .unwrap();
    f.radio.poll().unwrap();
    f.radio.poll().unwrap();
}
fn bar(tid: u8, ssn: u16) -> Vec<u8> {
    let mut f = vec![0x84, 0, 0, 0];
    f.extend_from_slice(&OWN);
    f.extend_from_slice(&AP);
    f.extend_from_slice(&(4u16 | (u16::from(tid) << 12)).to_le_bytes());
    f.extend_from_slice(&(ssn << 4).to_le_bytes());
    f
}
fn peer_delba(tid: u8) -> Vec<u8> {
    let mut f = vec![0xd0, 0, 0, 0];
    f.extend_from_slice(&OWN);
    f.extend_from_slice(&AP);
    f.extend_from_slice(&AP);
    f.extend_from_slice(&[0, 0, 3, 2]);
    f.extend_from_slice(&(0x800u16 | (u16::from(tid) << 12)).to_le_bytes());
    f.extend_from_slice(&37u16.to_le_bytes());
    f
}
fn packet(f: &station::Fixture, n: u8) -> Vec<u8> {
    narf_wifi_fixtures::udp_ipv4(
        OWN,
        AP,
        f.plan.server_ip,
        f.plan.lease_ip,
        4501,
        4502,
        &[n; 8],
    )
}
fn raw(
    f: &station::Fixture,
    seq: u16,
    tid: u8,
    pn: u64,
    ack: u8,
    aggregate: Option<&[u8]>,
) -> (Vec<u8>, Vec<u8>) {
    let ethernet = packet(f, pn as u8);
    let protected = f.peer.lock().ap.protected();
    let mut h = vec![0x88, if protected { 0x42 } else { 2 }, 0, 0];
    h.extend_from_slice(&OWN);
    h.extend_from_slice(&AP);
    h.extend_from_slice(&AP);
    h.extend_from_slice(&(seq << 4).to_le_bytes());
    h.extend_from_slice(&[tid | ack | if aggregate.is_some() { 0x80 } else { 0 }, 0]);
    let mut body = if let Some(a) = aggregate {
        a.to_vec()
    } else {
        let mut b = vec![0xaa, 0xaa, 3, 0, 0, 0];
        b.extend_from_slice(&ethernet[12..]);
        b
    };
    if protected {
        let key: [u8; 16] = f
            .peer
            .lock()
            .ptk
            .as_ref()
            .unwrap()
            .tk
            .as_slice()
            .try_into()
            .unwrap();
        body = narf_wireless::ccmp::protect(&station::Ccm, &h, &key, pn, 0, tid, false, &mut body)
            .unwrap();
    }
    h.extend_from_slice(&body);
    (h, ethernet)
}
fn inject(f: &station::Fixture, wire: &[u8], flags: u32) {
    f.model.inject(wire, 0).unwrap();
    let d = f.model.last_rx.get().unwrap();
    f.model.put(d + 48, 3 | flags).unwrap();
}
fn tick(f: &station::Fixture, ms: u64) {
    f.env.now.fetch_add(ms, Ordering::AcqRel);
    f.model.now.set(f.model.now.get() + ms * 1000);
}
fn smoke_ar9285_rx_ba_exact_signed_board_contract_and_native_filter_readback() -> TestResult {
    let _policy = ht::tests::Policy::install();
    let mut f = station::fixture_ht(true, 255).unwrap();
    let base = f.model.ht.borrow().clone().unwrap();
    let r = request(&base);
    if r.identity == base.ba_identity().0 || !r.filename.starts_with("ath9k/ar9285-rxba-v1-") {
        return TestResult::Fail("RX BA qualification aliased HT source");
    }
    let cap = qualify(&f.model, 4);
    station::complete(f.radio.associate(AP, SSID, Some(Zeroizing::new(PMK)), &[])).unwrap();
    if f.model.registers.borrow().get(&0x803c) != Some(&0x17) {
        return TestResult::Fail("optional asset itself changed live RX filter");
    }
    begin(&mut f, 3, 100, 64, 0, true);
    if f.model.registers.borrow().get(&0x803c) != Some(&0x417)
        || f.peer.lock().ba_accepts.last().unwrap()[29..31]
            != ((4u16 << 6) | (3 << 2) | 3).to_le_bytes()
    {
        return TestResult::Fail("native BAR filter/readback or measured window narrowing");
    }
    cap.revoke();
    if f.radio.poll().is_ok() || f.radio.peer().is_some() {
        return TestResult::Fail("revoked RX BA source left data/automatic-response owner open");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath9k/rx-ba",
    smoke_ar9285_rx_ba_exact_signed_board_contract_and_native_filter_readback
);
fn smoke_ar9285_rx_ba_native_air_ssn_wrap_duplicate_add_and_original_pn_order() -> TestResult {
    let _policy = ht::tests::Policy::install();
    for protected in [false, true] {
        let mut f = fixture(protected, 64);
        begin(&mut f, 3, 4095, 64, 0, true);
        let (later, later_eth) = raw(&f, 0, 3, 2, 0x60, None);
        let (first, first_eth) = raw(&f, 4095, 3, 1, 0x60, None);
        inject(&f, &later, AGGR | FIRST | MORE);
        if !f.radio.poll().unwrap().is_empty() {
            return TestResult::Fail("air SSN was replaced by first native sequence");
        }
        inject(&f, &first, AGGR);
        if f.radio.poll().unwrap() != vec![first_eth, later_eth] {
            return TestResult::Fail(
                "native wrap MPDUs were decrypted/PN committed before ordering",
            );
        }
        begin(&mut f, 3, 4095, 64, 0, true);
        let (next, eth) = raw(&f, 1, 3, 3, 0x60, None);
        inject(&f, &next, AGGR | FIRST);
        if f.radio.poll().unwrap() != vec![eth] {
            return TestResult::Fail("duplicate native acknowledged ADDBA reset live SSN");
        }
        inject(&f, &later, AGGR | FIRST);
        if !f.radio.poll().unwrap().is_empty() {
            return TestResult::Fail("duplicate old sequence/replay escaped native BA");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath9k/rx-ba",
    smoke_ar9285_rx_ba_native_air_ssn_wrap_duplicate_add_and_original_pn_order
);
fn smoke_ar9285_rx_ba_native_bar_future_window_holes_and_sixteen_tid_owners() -> TestResult {
    let _policy = ht::tests::Policy::install();
    let mut f = fixture(true, 4);
    for tid in 0..16 {
        begin(&mut f, tid, 10, 4, 0, false);
        let (wire, expected) = raw(&f, 14, tid, 5, 0x60, None);
        inject(&f, &wire, AGGR | FIRST);
        if !f.radio.poll().unwrap().is_empty() {
            return TestResult::Fail("future window did not retain a bounded hole");
        }
        let mut foreign = bar(tid, 14);
        foreign[10] ^= 2;
        f.model.inject(&foreign, 0).unwrap();
        if !f.radio.poll().unwrap().is_empty() {
            return TestResult::Fail("foreign BAR advanced native reorder");
        }
        f.model.inject(&bar(tid, 14), 0).unwrap();
        if f.radio.poll().unwrap() != vec![expected] {
            return TestResult::Fail(
                "actual compressed BAR/current native TID did not release ordered original",
            );
        }
        let (old, _) = raw(&f, 11, tid, 6, 0x60, None);
        inject(&f, &old, AGGR | FIRST);
        if !f.radio.poll().unwrap().is_empty() {
            return TestResult::Fail("late old sequence advanced a current PN");
        }
        let (next, expected) = raw(&f, 15, tid, 6, 0x60, None);
        inject(&f, &next, AGGR | FIRST);
        if f.radio.poll().unwrap() != vec![expected] {
            return TestResult::Fail(
                "TID PN/window shared another session or old drop committed PN",
            );
        }
    }
    let (hole, expected) = raw(&f, 17, 0, 7, 0x60, None);
    inject(&f, &hole, AGGR | FIRST);
    assert!(f.radio.poll().unwrap().is_empty());
    tick(&f, 99);
    if !f.radio.poll().unwrap().is_empty() {
        return TestResult::Fail("hole timeout released early");
    }
    tick(&f, 1);
    if f.radio.poll().unwrap() != vec![expected] {
        return TestResult::Fail("native Idle did not expire bounded reorder hole");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath9k/rx-ba",
    smoke_ar9285_rx_ba_native_bar_future_window_holes_and_sixteen_tid_owners
);
fn smoke_ar9285_rx_ba_native_ack_idle_admission_delba_and_cancel_retire_originals() -> TestResult {
    let _policy = ht::tests::Policy::install();
    for cancel in [false, true] {
        let mut f = fixture(true, 64);
        f.peer.lock().hold_ba = true;
        f.model.inject(&addba(5, 1, 64, 0, true), 0).unwrap();
        f.radio.poll().unwrap();
        let desc = f.model.tx.get().unwrap();
        if f.model.word(desc + 8).unwrap() & 0xfff != 37
            || f.model.word(desc + 12).unwrap() & 0xfff != 33
            || f.model.word(desc + 20) != Ok(0x1b)
        {
            return TestResult::Fail("accepted BA did not consume actual legacy native descriptor");
        }
        let (wire, expected) = raw(&f, 1, 5, 1, 0x60, None);
        inject(&f, &wire, AGGR | FIRST);
        assert!(f.radio.poll().unwrap().is_empty());
        let retained = f
            .model
            .regions
            .borrow()
            .iter()
            .map(|r| (r.bus, r.cpu, r.len))
            .collect::<Vec<_>>();
        if cancel {
            f.radio.stop().unwrap();
            f.model.complete(true).unwrap();
            if f.radio.poll().is_ok() || f.radio.peer().is_some() {
                return TestResult::Fail("cancelled held BA response authorized late receipt");
            }
        } else {
            f.model.complete(true).unwrap();
            if f.radio.poll().unwrap() != vec![expected.clone()] {
                return TestResult::Fail(
                    "positive native ACK+idle lost bounded staged first burst",
                );
            }
            inject(&f, &wire, AGGR | FIRST);
            if !f.radio.poll().unwrap().is_empty() {
                return TestResult::Fail(
                    "staged native original delivered twice or replayed after ACK",
                );
            }
            let (buffered, _) = raw(&f, 3, 5, 2, 0x60, None);
            inject(&f, &buffered, AGGR | FIRST);
            assert!(f.radio.poll().unwrap().is_empty());
            f.model.inject(&peer_delba(5), 0).unwrap();
            if !f.radio.poll().unwrap().is_empty() {
                return TestResult::Fail("peer DELBA implicitly delivered buffered original");
            }
            tick(&f, 100);
            if !f.radio.poll().unwrap().is_empty() {
                return TestResult::Fail("retired DELBA owner released old timeout data");
            }
        }
        if retained
            != f.model
                .regions
                .borrow()
                .iter()
                .map(|r| (r.bus, r.cpu, r.len))
                .collect::<Vec<_>>()
        {
            return TestResult::Fail("BA ACK/cancel/DELBA replaced retained native DMA");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath9k/rx-ba",
    smoke_ar9285_rx_ba_native_ack_idle_admission_delba_and_cancel_retire_originals
);
/// `ath_rx_tasklet` drops a subframe with a CRC error and passes the others: the
/// MAC has put them into its Block Ack, so the peer repeats only the bad one.
fn smoke_ar9285_rx_ba_bad_subframe_costs_only_itself() -> TestResult {
    let _policy = ht::tests::Policy::install();
    let mut f = fixture(true, 64);
    begin(&mut f, 15, 1, 64, 0, true);
    let (first, first_ethernet) = raw(&f, 1, 15, 1, 0x60, None);
    let (second, second_ethernet) = raw(&f, 2, 15, 2, 0x60, None);
    let (third, third_ethernet) = raw(&f, 3, 15, 3, 0x60, None);
    inject(&f, &first, AGGR | FIRST | MORE);
    let d = f.model.last_rx.get().unwrap();
    // AR_RxDone and AR_CRCErr without AR_RxFrameOK.
    f.model.put(d + 48, 5 | AGGR | FIRST | MORE).unwrap();
    inject(&f, &second, AGGR | MORE);
    inject(&f, &third, AGGR);
    if !f.radio.poll().unwrap().is_empty() {
        return TestResult::Fail("a frame passed the hole that the bad subframe left");
    }
    inject(&f, &first, AGGR | FIRST);
    if f.radio.poll().unwrap() != vec![first_ethernet, second_ethernet, third_ethernet] {
        return TestResult::Fail("a bad subframe took the rest of its A-MPDU along");
    }
    // What arrives while a key reply is out waits for it: mac80211 goes on with
    // data and with its sessions, and a group key touches neither.
    f.peer.lock().hold_group = true;
    let group = f.peer.lock().group_rekey();
    f.model.inject(&group, 0).unwrap();
    f.radio.poll().unwrap();
    let (fourth, fourth_ethernet) = raw(&f, 4, 15, 4, 0x60, None);
    inject(&f, &fourth, AGGR | FIRST | MORE);
    assert!(f.radio.poll().unwrap().is_empty());
    f.model.complete(true).unwrap();
    if f.radio.poll().unwrap() != vec![fourth_ethernet] {
        return TestResult::Fail("a frame that came during a key exchange was lost");
    }
    inject(&f, &fourth, AGGR);
    if !f.radio.poll().unwrap().is_empty() {
        return TestResult::Fail("a frame that came during a key exchange came twice");
    }
    // `ieee80211_rx_reorder_ampdu` without a session: deliver, do not reorder.
    let (other, ethernet) = raw(&f, 2, 14, 2, 0x60, None);
    inject(&f, &other, AGGR | FIRST | MORE);
    if f.radio.poll().unwrap() != vec![ethernet] {
        return TestResult::Fail("aggregated data without a session was dropped");
    }
    // Its DELBA goes out behind it.
    f.radio.poll().unwrap();
    let delbas = f.peer.lock().delbas.clone();
    if delbas.len() != 1 || delbas[0][24..30] != [3, 2, 0, 0xe0, 38, 0] {
        return TestResult::Fail("aggregated data without a session got no DELBA");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath9k/rx-ba",
    smoke_ar9285_rx_ba_bad_subframe_costs_only_itself
);
fn smoke_ar9285_rx_ba_original_full3839_amsdu_normal_and_block_ack_are_ordered_atomically(
) -> TestResult {
    let _policy = ht::tests::Policy::install();
    for protected in [false, true] {
        for ack in [0, 0x60] {
            let mut f = fixture(protected, 64);
            begin(&mut f, 15, 1, 64, 0, true);
            let (body, expected) = ht::tests::aggregate_body(OWN);
            let (later, _) = raw(&f, 2, 15, 2, ack, Some(&body));
            let (first, _) = raw(&f, 1, 15, 1, ack, Some(&body));
            inject(&f, &later, AGGR | FIRST | MORE);
            assert!(f.radio.poll().unwrap().is_empty());
            inject(&f, &first, AGGR);
            let mut pair = expected.clone();
            pair.extend(expected);
            if f.radio.poll().unwrap() != pair {
                return TestResult::Fail(
                    "original3839 A-MSDU in native AMPDU lost source/header/order/atomic PN",
                );
            }
            let (mut body, expected) = ht::tests::aggregate_body(OWN);
            body[3060..3062].copy_from_slice(&0xffffu16.to_be_bytes());
            let (bad, _) = raw(&f, 3, 15, 3, ack, Some(&body));
            inject(&f, &bad, AGGR | FIRST);
            assert!(f.radio.poll().unwrap().is_empty());
            let (valid_body, _) = ht::tests::aggregate_body(OWN);
            let (valid, _) = raw(&f, 4, 15, 3, ack, Some(&valid_body));
            inject(&f, &valid, AGGR | FIRST);
            if f.radio.poll().unwrap() != expected {
                return TestResult::Fail(
                    "later malformed subframe consumed PN before new ordered sequence",
                );
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath9k/rx-ba",
    smoke_ar9285_rx_ba_original_full3839_amsdu_normal_and_block_ack_are_ordered_atomically
);
fn smoke_ar9285_rx_ba_stbc1_whole3839_each_subframe_by_its_own_status() -> TestResult {
    let _policy = ht::tests::Policy::install();
    for protected in [false, true] {
        for ack in [0, 0x60] {
            let mut f = station::fixture_ht_stbc(protected, true, true).unwrap();
            qualify(&f.model, 64);
            station::complete(f.radio.associate(
                AP,
                SSID,
                protected.then(|| Zeroizing::new(PMK)),
                &[],
            ))
            .unwrap();
            begin(&mut f, 15, 1, 64, 0, true);
            let (body, expected) = ht::tests::aggregate_body(OWN);
            let (second, _) = raw(&f, 2, 15, 2, ack, Some(&body));
            let (first, _) = raw(&f, 1, 15, 1, ack, Some(&body));
            inject(&f, &second, AGGR | FIRST | MORE);
            f.model.put(f.model.last_rx.get().unwrap() + 28, 8).unwrap();
            assert!(f.radio.poll().unwrap().is_empty());
            inject(&f, &first, AGGR);
            f.model.put(f.model.last_rx.get().unwrap() + 28, 8).unwrap();
            let mut pair = expected.clone();
            pair.extend(expected.clone());
            if f.radio.poll().unwrap() != pair {
                return TestResult::Fail("STBC1 whole3839 original aggregate/order/header/PN");
            }
            let (third, _) = raw(&f, 3, 15, 3, ack, Some(&body));
            inject(&f, &third, AGGR | FIRST | MORE);
            f.model.put(f.model.last_rx.get().unwrap() + 28, 8).unwrap();
            if f.radio.poll().unwrap() != expected {
                return TestResult::Fail("source-backed STBC1 FIRST was not delivered");
            }
            let (fourth, _) = raw(&f, 4, 15, 4, ack, Some(&body));
            // Linux judges each MPDU by its own status, not by its neighbours.
            inject(&f, &fourth, AGGR);
            if f.radio.poll().unwrap() != expected {
                return TestResult::Fail("a good subframe was dropped for another's coding");
            }
            inject(&f, &fourth, AGGR | FIRST);
            f.model.put(f.model.last_rx.get().unwrap() + 28, 8).unwrap();
            if !f.radio.poll().unwrap().is_empty() {
                return TestResult::Fail("a repeated subframe was delivered twice");
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath9k/rx-ba",
    smoke_ar9285_rx_ba_stbc1_whole3839_each_subframe_by_its_own_status
);
fn smoke_ar9285_rx_ba_native_tu_activity_bar_refresh_and_delba_receipt_are_real() -> TestResult {
    let _policy = ht::tests::Policy::install();
    for timeout in [1, 10, u16::MAX] {
        let mut f = fixture(true, 64);
        begin(&mut f, 4, 1, 64, timeout, false);
        f.peer.lock().hold_delba = true;
        let request = f.peer.lock().ba_accepts.last().unwrap().clone();
        if request[31..33] != timeout.to_le_bytes() {
            return TestResult::Fail("native accepted ADDBA did not retain TU field");
        }
        if timeout == u16::MAX {
            let (wire, expected) = raw(&f, 1, 4, 1, 0x60, None);
            inject(&f, &wire, AGGR | FIRST);
            assert_eq!(f.radio.poll().unwrap(), vec![expected]);
            tick(&f, 100);
            f.radio.poll().unwrap();
            if !f.peer.lock().delbas.is_empty() {
                return TestResult::Fail("maximum TU overflowed to short inactivity");
            }
            continue;
        }
        tick(&f, u64::from(timeout));
        f.radio.poll().unwrap();
        if !f.peer.lock().delbas.is_empty() {
            return TestResult::Fail("TU treated as milliseconds or expired early");
        }
        f.model.inject(&bar(4, 1), 0).unwrap();
        f.radio.poll().unwrap();
        tick(&f, u64::from(timeout));
        f.radio.poll().unwrap();
        if !f.peer.lock().delbas.is_empty() {
            return TestResult::Fail("actual BAR failed to refresh inactivity");
        }
        tick(&f, 1);
        f.radio.poll().unwrap();
        let desc = f.model.tx.get().unwrap();
        let delba = f.peer.lock().delbas.last().unwrap().clone();
        if delba[24..30] != [3, 2, 0, 0x40, 39, 0]
            || f.model.word(desc + 8).unwrap() & 0xfff != 34
            || f.model.word(desc + 12).unwrap() & 0xfff != 30
            || f.model.word(desc + 20) != Ok(0x1b)
        {
            return TestResult::Fail("TU expiry lacked actual recipient DELBA legacy DMA");
        }
        f.model.inject(&addba(4, 10, 64, 0, false), 0).unwrap();
        f.radio.poll().unwrap();
        if f.peer.lock().ba_accepts.len() != 1 {
            return TestResult::Fail("held DELBA ticket allowed new BA before native ACK+idle");
        }
        f.model.complete(true).unwrap();
        f.radio.poll().unwrap();
        f.radio.poll().unwrap();
        if f.peer.lock().ba_accepts.len() != 2 {
            return TestResult::Fail(
                "terminal native DELBA ACK+idle did not retire old agreement ticket",
            );
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath9k/rx-ba",
    smoke_ar9285_rx_ba_native_tu_activity_bar_refresh_and_delba_receipt_are_real
);
/// mac80211 sends its ADDBA responses, DELBAs and key replies without asking
/// whether they were acknowledged. The peer repeats what it needs an answer to.
fn smoke_ar9285_rx_ba_unacknowledged_control_frames_keep_the_link() -> TestResult {
    let _policy = ht::tests::Policy::install();
    let mut f = fixture(true, 64);
    f.peer.lock().hold_ba = true;
    f.model.inject(&addba(7, 1, 64, 1, false), 0).unwrap();
    f.radio.poll().unwrap();
    let (wire, expected) = raw(&f, 1, 7, 1, 0x60, None);
    inject(&f, &wire, AGGR | FIRST);
    assert!(f.radio.poll().unwrap().is_empty());
    f.model.complete(false).unwrap();
    if f.radio.poll().ok() != Some(vec![expected]) {
        return TestResult::Fail("an ADDBA response without an ACK ended its session or the link");
    }
    f.peer.lock().hold_ba = false;
    f.peer.lock().hold_delba = true;
    tick(&f, 2);
    f.radio.poll().unwrap();
    if f.peer.lock().delbas.len() != 1 {
        return TestResult::Fail("an idle session sent no DELBA");
    }
    f.model.complete(false).unwrap();
    if f.radio.poll().is_err() || f.radio.peer().is_none() {
        return TestResult::Fail("a DELBA without an ACK ended the link");
    }
    f.peer.lock().hold_delba = false;
    f.peer.lock().hold_group = true;
    let group = f.peer.lock().group_rekey();
    f.model.inject(&group, 0).unwrap();
    f.radio.poll().unwrap();
    f.model.complete(false).unwrap();
    if f.radio.poll().is_err() || !f.radio.receive_open() {
        return TestResult::Fail("a key reply without an ACK ended the link");
    }
    begin(&mut f, 7, 2, 64, 0, false);
    let (wire, expected) = raw(&f, 2, 7, 2, 0, None);
    inject(&f, &wire, 0);
    if f.radio.poll().unwrap() != vec![expected] {
        return TestResult::Fail("no new session after control frames without an ACK");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath9k/rx-ba",
    smoke_ar9285_rx_ba_unacknowledged_control_frames_keep_the_link
);
fn smoke_ar9285_rx_ba_native_failed_response_delba_source_and_mutated_receipts_close() -> TestResult
{
    let _policy = ht::tests::Policy::install();
    for mode in 1..5 {
        let mut f = fixture(true, 64);
        let cap = f.model.ba.borrow().as_ref().unwrap().cap;
        f.peer.lock().hold_ba = true;
        f.model.inject(&addba(7, 1, 64, 0, false), 0).unwrap();
        f.radio.poll().unwrap();
        let d = f.model.tx.get().unwrap();
        let (stage, _) = raw(&f, 1, 7, 1, 0x60, None);
        inject(&f, &stage, AGGR | FIRST);
        if !f.radio.poll().unwrap().is_empty() {
            return TestResult::Fail(
                "unacknowledged BA proposal authenticated/published staged data",
            );
        }
        let retained = f
            .model
            .regions
            .borrow()
            .iter()
            .map(|r| (r.bus, r.cpu, r.len))
            .collect::<Vec<_>>();
        match mode {
            1 => {
                let addr = f.model.word(d + 4).unwrap();
                let old = f.model.word(addr + 28).unwrap();
                f.model.put(addr + 28, old ^ 0x100).unwrap();
                f.model.complete(true).unwrap();
            }
            2 => cap.revoke(),
            3 => f.model.allowed.set(false),
            _ => {
                f.model.registers.borrow_mut().insert(0x803c, 0x17);
            }
        }
        if f.radio.poll().is_ok() || f.radio.peer().is_some() {
            return TestResult::Fail(
                "failed/modified/foreign-source BA response authorized native ordering",
            );
        }
        f.model.allowed.set(true);
        if f.radio.poll().is_ok()
            || retained
                != f.model
                    .regions
                    .borrow()
                    .iter()
                    .map(|r| (r.bus, r.cpu, r.len))
                    .collect::<Vec<_>>()
        {
            return TestResult::Fail("restored BA policy reopened or released retained owner");
        }
    }
    for fault in 1..3 {
        let mut f = fixture(true, 64);
        begin(&mut f, 7, 1, 64, 1, false);
        f.peer.lock().hold_delba = true;
        tick(&f, 2);
        f.radio.poll().unwrap();
        assert!(!f.peer.lock().delbas.is_empty());
        if fault == 1 {
            f.model.ba.borrow().as_ref().unwrap().cap.revoke();
        } else {
            f.model.allowed.set(false);
        }
        if f.radio.poll().is_ok() || f.radio.peer().is_some() {
            return TestResult::Fail("native inactivity DELBA failed current source/ACK fence");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath9k/rx-ba",
    smoke_ar9285_rx_ba_native_failed_response_delba_source_and_mutated_receipts_close
);
fn smoke_ar9285_rx_ba_native_foreign_malformed_addba_stay_closed() -> TestResult {
    let _policy = ht::tests::Policy::install();
    let mut f = fixture(true, 64);
    let valid = addba(3, 1, 64, 0, false);
    for (at, mask) in [(4, 2), (10, 2), (16, 2), (22, 1)] {
        let mut bad = valid.clone();
        bad[at] ^= mask;
        let n = f.model.transmitted.borrow().len();
        f.model.inject(&bad, 0).unwrap();
        f.radio.poll().unwrap();
        if f.model.transmitted.borrow().len() != n {
            return TestResult::Fail("foreign/malformed ADDBA created native agreement response");
        }
    }
    let mut oversize = valid.clone();
    oversize[27..29].copy_from_slice(&((65u16 << 6) | (3 << 2) | 2).to_le_bytes());
    f.model.inject(&oversize, 0).unwrap();
    f.radio.poll().unwrap();
    f.radio.poll().unwrap();
    if f.peer.lock().declines.len() != 1 || !f.peer.lock().ba_accepts.is_empty() {
        return TestResult::Fail("HT buffer>64 did not receive real decline");
    }
    begin(&mut f, 3, 1, 64, 0, false);
    // mac80211 does not hold the peer to the A-MSDU bit of the agreement.
    let (body, frames) = ht::tests::aggregate_body(OWN);
    let (aggregate, _) = raw(&f, 1, 3, 1, 0x60, Some(&body));
    inject(&f, &aggregate, AGGR | FIRST);
    if f.radio.poll().unwrap() != frames {
        return TestResult::Fail("an A-MSDU inside an A-MPDU was dropped");
    }
    let (valid, expected) = raw(&f, 2, 3, 2, 0x60, None);
    inject(&f, &valid, AGGR | FIRST);
    if f.radio.poll().unwrap() != vec![expected] {
        return TestResult::Fail("the frame after an A-MSDU was dropped");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath9k/rx-ba",
    smoke_ar9285_rx_ba_native_foreign_malformed_addba_stay_closed
);
/// `__ieee80211_start_rx_ba_session`, `ieee80211_rx_h_ctrl` and the start of
/// `ieee80211_sta_manage_reorder_buf`.
fn smoke_ar9285_rx_ba_repeats_replacement_and_refusals() -> TestResult {
    let _policy = ht::tests::Policy::install();
    let mut f = fixture(true, 64);
    begin(&mut f, 5, 1, 64, 0, false);
    let (before, before_ethernet) = raw(&f, 0, 5, 1, 0, None);
    inject(&f, &before, 0);
    if f.radio.poll().unwrap() != vec![before_ethernet] {
        return TestResult::Fail("a frame from before the session was dropped");
    }
    let (first, first_ethernet) = raw(&f, 1, 5, 2, 0, None);
    let (second, second_ethernet) = raw(&f, 2, 5, 3, 0, None);
    inject(&f, &second, 0);
    assert!(f.radio.poll().unwrap().is_empty());
    // The same token, sent again and with an ADDBA Extension element.
    let mut again = addba(5, 1, 64, 0, false);
    again[1] = 8;
    again[22] = 0x10; // The first copy of this one was lost.
    again.extend_from_slice(&[159, 1, 1]);
    f.model.inject(&again, 0).unwrap();
    f.radio.poll().unwrap();
    f.radio.poll().unwrap();
    if f.peer.lock().ba_accepts.len() != 2 {
        return TestResult::Fail("a repeated request got no answer");
    }
    inject(&f, &first, 0);
    if f.radio.poll().unwrap() != vec![first_ethernet, second_ethernet] {
        return TestResult::Fail("a repeated request lost the frame that was held");
    }
    let mut delayed = addba(3, 1, 64, 0, false);
    delayed[27] &= !2;
    for (bytes, answer) in [
        (addba(5, 1, 64, 100, false), [12, 37]),
        (delayed, [10, 38]),
        (addba(3, 1, 65, 0, false), [10, 38]),
    ] {
        f.model.inject(&bytes, 0).unwrap();
        f.radio.poll().unwrap();
        f.radio.poll().unwrap();
        let decline = f.peer.lock().declines.last().cloned();
        if decline.is_none_or(|b| b[26..28] != answer) {
            return TestResult::Fail("a refused request got another status than in mac80211");
        }
    }
    // Another token replaces the session and its window.
    let mut other = addba(5, 100, 64, 0, false);
    other[26] = 99;
    f.model.inject(&other, 0).unwrap();
    f.radio.poll().unwrap();
    f.radio.poll().unwrap();
    let accepted = f.peer.lock().ba_accepts.last().cloned();
    let (next, ethernet) = raw(&f, 100, 5, 4, 0, None);
    inject(&f, &next, 0);
    if accepted.is_none_or(|b| b[26..29] != [99, 0, 0]) || f.radio.poll().unwrap() != vec![ethernet]
    {
        return TestResult::Fail("a new token did not replace the live session");
    }
    // A BlockAckReq without a session gets one DELBA, reason 38.
    for _ in 0..2 {
        f.model.inject(&bar(3, 5), 0).unwrap();
        for _ in 0..3 {
            f.radio.poll().unwrap();
        }
    }
    let delbas = f.peer.lock().delbas.clone();
    if delbas.len() != 1 || delbas[0][24..30] != [3, 2, 0, 0x30, 38, 0] {
        return TestResult::Fail("a BlockAckReq without a session was not refused once");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath9k/rx-ba",
    smoke_ar9285_rx_ba_repeats_replacement_and_refusals
);
/// A fragmented frame ends its TID's session and is lost. The next one passes.
fn smoke_ar9285_rx_ba_fragments_are_put_together() -> TestResult {
    let _policy = ht::tests::Policy::install();
    let mut f = fixture(false, 64);
    begin(&mut f, 5, 1, 64, 0, false);
    for n in 1..=2u16 {
        let (wire, ethernet) = raw(&f, n, 5, u64::from(n), 0, None);
        let (mut first, mut last) = (wire[..46].to_vec(), wire[..26].to_vec());
        first[1] |= 4;
        last[22] |= 1;
        last.extend_from_slice(&wire[46..]);
        inject(&f, &first, 0);
        inject(&f, &last, 0);
        let mut received = f.radio.poll().unwrap();
        for _ in 0..3 {
            received.extend(f.radio.poll().unwrap());
        }
        let expected = if n == 1 { Vec::new() } else { vec![ethernet] };
        if received != expected {
            return TestResult::Fail("fragments and the session differ from mac80211");
        }
    }
    let delbas = f.peer.lock().delbas.clone();
    if delbas.len() != 1 || delbas[0][24..30] != [3, 2, 0, 0x50, 38, 0] {
        return TestResult::Fail("a fragment did not end its session with one DELBA");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath9k/rx-ba",
    smoke_ar9285_rx_ba_fragments_are_put_together
);
/// mac80211 has the session before the answer to its ADDBA is out, so a later
/// fragment ends it then too, and never passes what came before it.
fn smoke_ar9285_rx_ba_later_fragment_ends_a_proposal_in_order() -> TestResult {
    let _policy = ht::tests::Policy::install();
    let mut f = fixture(false, 64);
    f.peer.lock().hold_ba = true;
    f.model.inject(&addba(5, 1, 64, 0, false), 0).unwrap();
    f.radio.poll().unwrap();
    let (whole, ethernet) = raw(&f, 1, 5, 1, 0, None);
    inject(&f, &whole, 0);
    let mut expected = vec![ethernet];
    let mut early = f.radio.poll().unwrap();
    // The first fragmented frame loses its later piece, the next one passes.
    for n in 2..=3u16 {
        let (wire, ethernet) = raw(&f, n, 5, u64::from(n), 0, None);
        let (mut first, mut last) = (wire[..46].to_vec(), wire[..26].to_vec());
        first[1] |= 4;
        last[22] |= 1;
        last.extend_from_slice(&wire[46..]);
        inject(&f, &first, 0);
        inject(&f, &last, 0);
        early.extend(f.radio.poll().unwrap());
        if n == 3 {
            expected.push(ethernet);
        }
    }
    if !early.is_empty() {
        return TestResult::Fail("data of a proposed session passed the answer to its ADDBA");
    }
    f.peer.lock().hold_ba = false;
    f.model.complete(true).unwrap();
    let mut received = f.radio.poll().unwrap();
    for _ in 0..3 {
        received.extend(f.radio.poll().unwrap());
    }
    let delbas = f.peer.lock().delbas.clone();
    if received != expected || delbas.len() != 1 || delbas[0][24..30] != [3, 2, 0, 0x50, 38, 0] {
        return TestResult::Fail("a later fragment did not end the proposed session in order");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath9k/rx-ba",
    smoke_ar9285_rx_ba_later_fragment_ends_a_proposal_in_order
);
fn smoke_ar9285_rx_ba_pending_first_burst_delba_drops_and_group_key_keeps() -> TestResult {
    let _policy = ht::tests::Policy::install();
    for key_change in [false, true] {
        let mut f = fixture(true, 64);
        f.peer.lock().hold_ba = true;
        f.model.inject(&addba(15, 1, 64, 0, true), 0).unwrap();
        f.radio.poll().unwrap();
        let (wire, expected) = raw(&f, 1, 15, 1, 0x60, None);
        inject(&f, &wire, AGGR | FIRST);
        assert!(f.radio.poll().unwrap().is_empty());
        if key_change {
            f.peer.lock().hold_group = true;
            let group = f.peer.lock().group_rekey();
            f.model.inject(&group, 0).unwrap();
            assert!(f.radio.poll().unwrap().is_empty());
            f.model.complete(true).unwrap();
            if !f.radio.poll().unwrap().is_empty() || f.peer.lock().group_replies != 1 {
                return TestResult::Fail("staged data did not wait for the group key reply");
            }
            f.model.complete(true).unwrap();
            // mac80211 keeps its sessions, and what they hold, over a group key.
            if f.radio.poll().unwrap() != vec![expected] {
                return TestResult::Fail("a group key exchange lost the data of a new session");
            }
            let (fresh, next) = raw(&f, 2, 15, 2, 0x60, None);
            inject(&f, &fresh, AGGR | FIRST);
            if f.radio.poll().unwrap() != vec![next] {
                return TestResult::Fail("a group key exchange ended a new session");
            }
        } else {
            f.model.inject(&peer_delba(15), 0).unwrap();
            assert!(f.radio.poll().unwrap().is_empty());
            f.model.complete(true).unwrap();
            if !f.radio.poll().unwrap().is_empty() {
                return TestResult::Fail(
                    "peer DELBA let late positive receipt activate staged originals",
                );
            }
            f.peer.lock().hold_ba = false;
            begin(&mut f, 15, 1, 64, 0, true);
            inject(&f, &wire, AGGR | FIRST);
            if f.radio.poll().unwrap() != vec![expected] {
                return TestResult::Fail(
                    "cancelled proposal consumed PN or prevented fresh actual agreement",
                );
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath9k/rx-ba",
    smoke_ar9285_rx_ba_pending_first_burst_delba_drops_and_group_key_keeps
);
fn smoke_ar9285_rx_ba_current_recipient_session_preserves_native_group_key_path() -> TestResult {
    let _policy = ht::tests::Policy::install();
    let mut f = fixture(true, 64);
    begin(&mut f, 15, 1, 64, 0, true);
    let (body, expected) = ht::tests::aggregate_body([255; 6]);
    let first = ht::tests::aggregate(&f, &body, true, 15, 1, true);
    inject(&f, &first, 0);
    if f.radio.poll().unwrap() != expected {
        return TestResult::Fail("unicast BA session captured independent normal-ACK GTK traffic");
    }
    let valid = ht::tests::aggregate(&f, &body, true, 15, 2, true);
    let mut invalid = valid.clone();
    invalid[24] |= 0x60;
    inject(&f, &invalid, 0);
    if !f.radio.poll().unwrap().is_empty() {
        return TestResult::Fail("group BlockAck policy acquired native BA admission");
    }
    inject(&f, &valid, 0);
    if f.radio.poll().unwrap() != expected {
        return TestResult::Fail("rejected group BlockAck metadata consumed GTK PN");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath9k/rx-ba",
    smoke_ar9285_rx_ba_current_recipient_session_preserves_native_group_key_path
);
fn smoke_ar9285_rx_ba_busy_ring_waits_for_the_response_in_flight() -> TestResult {
    let _policy = ht::tests::Policy::install();
    let mut f = fixture(true, 64);
    f.peer.lock().hold_ba = true;
    f.model.inject(&addba(5, 1, 64, 0, false), 0).unwrap();
    f.radio.poll().unwrap();
    let mut expected = Vec::new();
    let mut air = VecDeque::new();
    for n in 0..320u16 {
        let (wire, ethernet) = raw(&f, n, 3, u64::from(n) + 1, 0, None);
        air.push_back(wire);
        expected.push(ethernet);
    }
    let first = air.pop_front().unwrap();
    *f.model.air.borrow_mut() = air;
    f.model.inject(&first, 0).unwrap();
    for _ in 0..12 {
        if f.radio.poll().ok() != Some(Vec::new()) {
            return TestResult::Fail("traffic behind a held ADDBA response ended the link");
        }
    }
    f.model.complete(true).unwrap();
    // The ring is still busy: a full step stands in for an idle ring.
    let mut received = f.radio.poll().unwrap();
    if received.is_empty() {
        return TestResult::Fail("a busy ring held back the ADDBA receipt");
    }
    for _ in 0..12 {
        received.extend(f.radio.poll().unwrap());
    }
    if received != expected {
        return TestResult::Fail("traffic behind a held ADDBA response was lost");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath9k/rx-ba",
    smoke_ar9285_rx_ba_busy_ring_waits_for_the_response_in_flight
);
fn smoke_ar9285_rx_ba_full_stage_drops_the_newest_and_keeps_the_link() -> TestResult {
    let _policy = ht::tests::Policy::install();
    let mut f = fixture(true, 64);
    f.peer.lock().hold_ba = true;
    f.model.inject(&addba(5, 1, 64, 0, false), 0).unwrap();
    f.radio.poll().unwrap();
    let mut expected = Vec::new();
    for n in 1..=70u16 {
        let (wire, ethernet) = raw(&f, n, 5, u64::from(n), 0, None);
        inject(&f, &wire, 0);
        if f.radio.poll().ok() != Some(Vec::new()) {
            return TestResult::Fail("data ahead of the ADDBA receipt ended the link");
        }
        expected.push(ethernet);
    }
    f.model.complete(true).unwrap();
    if f.radio.poll().unwrap() != expected[..64] {
        return TestResult::Fail("the ADDBA receipt did not release what was staged");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath9k/rx-ba",
    smoke_ar9285_rx_ba_full_stage_drops_the_newest_and_keeps_the_link
);
fn smoke_ar9285_rx_ba_timers_of_many_tids_release_in_steps() -> TestResult {
    let _policy = ht::tests::Policy::install();
    let mut f = fixture(true, 64);
    let mut expected = Vec::new();
    // 315 frames behind five holes: more than the receive queue holds.
    for tid in 0..5 {
        begin(&mut f, tid, 1, 64, 0, false);
        for n in 2..=64u16 {
            let (wire, ethernet) = raw(&f, n, tid, u64::from(n), 0, None);
            inject(&f, &wire, 0);
            assert!(f.radio.poll().unwrap().is_empty());
            expected.push(ethernet);
        }
    }
    tick(&f, 100);
    let mut received = Vec::new();
    for _ in 0..12 {
        let Ok(frames) = f.radio.poll() else {
            return TestResult::Fail("reorder timers of several TIDs ended the link");
        };
        received.extend(frames);
    }
    if received != expected {
        return TestResult::Fail("reorder timers of several TIDs lost frames");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath9k/rx-ba",
    smoke_ar9285_rx_ba_timers_of_many_tids_release_in_steps
);
/// An A-MSDU body of 40 small frames, as an AP sends TCP acknowledgements, and
/// those frames.
fn small_subframes() -> (Vec<u8>, Vec<Vec<u8>>) {
    let mut body = Vec::new();
    let mut frames = Vec::new();
    for index in 0..40u8 {
        let mut ethernet = vec![index; 60];
        ethernet[..6].copy_from_slice(&OWN);
        ethernet[6..12].copy_from_slice(&AP);
        ethernet[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        body.extend_from_slice(&ethernet[..12]);
        body.extend_from_slice(&54u16.to_be_bytes());
        body.extend_from_slice(&[0xaa, 0xaa, 3, 0, 0, 0]);
        body.extend_from_slice(&ethernet[12..]);
        frames.push(ethernet);
    }
    (body, frames)
}
fn smoke_ar9285_small_amsdu_subframes_are_delivered_in_steps() -> TestResult {
    let _policy = ht::tests::Policy::install();
    let mut f = fixture(true, 64);
    let signal = station::interrupts(&mut f);
    let mut expected = Vec::new();
    for n in 0..4u16 {
        let (body, frames) = small_subframes();
        let (wire, _) = raw(&f, n, 3, u64::from(n) + 1, 0, Some(&body));
        inject(&f, &wire, 0);
        expected.extend(frames);
    }
    let mut received = Vec::new();
    for _ in 0..3 {
        let seen = signal.count();
        let Ok(frames) = f.radio.poll() else {
            return TestResult::Fail("small A-MSDU subframes ended the link");
        };
        received.extend(frames);
        if received.len() < expected.len() && signal.count() == seen {
            return TestResult::Fail("a step left queued frames without waking the worker");
        }
    }
    if received != expected {
        return TestResult::Fail("small A-MSDU subframes were lost");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath9k/rx-ba",
    smoke_ar9285_small_amsdu_subframes_are_delivered_in_steps
);
fn smoke_ar9285_rx_ba_delba_keeps_the_frames_ahead_of_it() -> TestResult {
    let _policy = ht::tests::Policy::install();
    let mut f = fixture(true, 64);
    begin(&mut f, 5, 1, 64, 0, false);
    let (first, first_ethernet) = raw(&f, 1, 5, 1, 0, None);
    let (second, second_ethernet) = raw(&f, 2, 5, 2, 0, None);
    for wire in [&second, &first] {
        inject(&f, wire, 0);
    }
    f.model.inject(&peer_delba(5), 0).unwrap();
    if f.radio.poll().unwrap() != vec![first_ethernet, second_ethernet] {
        return TestResult::Fail("a DELBA dropped data read ahead of it");
    }
    // Without the session a gap in the sequence holds nothing back.
    let (later, ethernet) = raw(&f, 9, 5, 3, 0, None);
    inject(&f, &later, 0);
    if f.radio.poll().unwrap() != vec![ethernet] {
        return TestResult::Fail("the DELBA did not end the session");
    }
    // The access point missed the ACK and sends a frame again. Without crypto
    // only the sequence number tells.
    let mut open = fixture(false, 64);
    let (mut wire, ethernet) = raw(&open, 9, 5, 3, 0, None);
    inject(&open, &wire, 0);
    let first = open.radio.poll().unwrap();
    wire[1] |= 8;
    inject(&open, &wire, 0);
    if first != vec![ethernet] || !open.radio.poll().unwrap().is_empty() {
        return TestResult::Fail("a retransmitted frame was not delivered exactly once");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath9k/rx-ba",
    smoke_ar9285_rx_ba_delba_keeps_the_frames_ahead_of_it
);
/// An open link whose power-save notice is on the air but not acknowledged yet.
fn notice_in_flight() -> station::Fixture {
    let mut f = station::fixture_ht(false, 255).unwrap();
    qualify(&f.model, 64);
    crate::ath9k::ps::tests::qualify(&f.model);
    f.peer.lock().ps_test = true;
    station::complete(f.radio.associate(AP, SSID, None, &[])).unwrap();
    f.peer.lock().hold_ps = true;
    f.radio.set_power_save(true).unwrap();
    let mut beacon = f.peer.lock().beacon();
    beacon[24..32].copy_from_slice(&102_400u64.to_le_bytes());
    beacon[32..34].copy_from_slice(&100u16.to_le_bytes());
    // A TIM without buffered traffic: the station may announce sleep.
    beacon.extend_from_slice(&[5, 5, 0, 2, 4, 0, 0]);
    for bytes in [None, Some(&beacon)] {
        if let Some(bytes) = bytes {
            f.model.inject(bytes, 0).unwrap();
        }
        for _ in 0..4 {
            f.radio.poll().unwrap();
        }
    }
    f
}
/// A-MSDUs outlast every step, so neither the ring nor the queue ever empties.
/// The receipt of a power-save notice needs only what was read before it: held
/// back for longer, the notice times out and ends the link.
fn smoke_ar9285_rx_ba_busy_queue_commits_the_power_save_receipt() -> TestResult {
    let _policy = ht::tests::Policy::install();
    let mut f = notice_in_flight();
    if f.peer.lock().ps_notices.len() != 1 {
        return TestResult::Fail("no power-save notice in flight");
    }
    let (body, _) = small_subframes();
    let mut air: VecDeque<_> = (0..240u16)
        .map(|n| raw(&f, n, 3, u64::from(n) + 1, 0, Some(&body)).0)
        .collect();
    let first = air.pop_front().unwrap();
    *f.model.air.borrow_mut() = air;
    f.model.inject(&first, 0).unwrap();
    f.model.complete(true).unwrap();
    for _ in 0..20 {
        if f.radio.poll().is_err() {
            return TestResult::Fail("A-MSDU traffic ended the link");
        }
    }
    if f.model.air.borrow().is_empty() {
        return TestResult::Fail("the ring did not stay busy");
    }
    tick(&f, 100);
    if f.radio.poll().is_err() {
        return TestResult::Fail("a busy queue held the power-save receipt until it timed out");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath9k/rx-ba",
    smoke_ar9285_rx_ba_busy_queue_commits_the_power_save_receipt
);
/// Answers to ADDBA requests wait behind a held power-save notice. A-MSDUs keep
/// the queue filled for longer than that, so its end must not be a condition.
fn smoke_ar9285_rx_ba_busy_queue_sends_answers_after_the_power_save_receipt() -> TestResult {
    let _policy = ht::tests::Policy::install();
    let mut f = notice_in_flight();
    if f.peer.lock().ps_notices.len() != 1 {
        return TestResult::Fail("no power-save notice in flight");
    }
    let (body, _) = small_subframes();
    let mut air: VecDeque<_> = (0..240u16)
        .map(|n| raw(&f, n, 3, u64::from(n) + 1, 0, Some(&body)).0)
        .collect();
    let first = air.pop_front().unwrap();
    // One request is accepted. The other TID has to wait for that proposal, and
    // the peer may ask for it more often than answers are kept.
    for _ in 0..12 {
        air.push_front(addba(6, 1, 64, 0, false));
    }
    air.push_front(addba(5, 1, 64, 0, false));
    *f.model.air.borrow_mut() = air;
    f.model.inject(&first, 0).unwrap();
    f.model.complete(true).unwrap();
    for _ in 0..30 {
        if f.radio.poll().is_err() {
            return TestResult::Fail("ADDBA requests behind a power-save notice ended the link");
        }
    }
    if f.model.air.borrow().is_empty() {
        return TestResult::Fail("the ring did not stay busy");
    }
    let (accepted, declined) = {
        let peer = f.peer.lock();
        (peer.ba_accepts.len(), peer.declines.len())
    };
    if (accepted, declined) != (1, 7) {
        return TestResult::Fail("a busy queue held back the answers to ADDBA requests");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath9k/rx-ba",
    smoke_ar9285_rx_ba_busy_queue_sends_answers_after_the_power_save_receipt
);
