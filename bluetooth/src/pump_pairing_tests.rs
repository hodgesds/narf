// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Whole pairings over the pump, with one of the state machines as the
//! peer on the other end of a scripted controller.

use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_filesystem::bluetooth::{BT_SECURITY_HIGH, BT_SECURITY_MEDIUM};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use super::tests::{
    classic_link, gatt_client_bring_up_connected, run_fixture, set_bondable, smp888_acl,
    smp888_bring_up_connect, smp888_encryption_change_event, smp888_ltk_request_event,
    smp888_replenish, smp888_step_acls, smp888_step_event, ScriptedTransport, SEC_HANDLE, SEC_PEER,
    SMP888_HANDLE, SMP888_LOCAL_ADDR, SMP888_PEER_ADDR,
};
use super::{
    link_state, pump_once, smp_user_confirm, test_entropy, with_core, NarfSmpCrypto, SmpSession,
};
use crate::bond_store::{Bond, KeyRole};
use crate::classic_security::{LinkKey, LK_UNAUTH_COMBINATION_P192, LK_UNAUTH_COMBINATION_P256};
use crate::event::EventCode;
use crate::gap::DISCONNECT_REASON_AUTH_FAILURE;
use crate::hci::Event;
use crate::l2cap::CID_BREDR_SMP;
use crate::opcode as op;
use crate::smp::{
    link_key_from_ltk, ltk_from_link_key, Initiator, KeyOffer, Pdu, SecureConnections,
    SMP_ENCRYPTION_INFORMATION, SMP_FAILED_AUTH_REQUIREMENTS, SMP_FAILED_KEY_REJECTED,
    SMP_IDENTITY_INFORMATION, SMP_PAIRING_FAILED, SMP_PAIRING_KEYPRESS_NOTIFICATION,
    SMP_PAIRING_REQUEST, SMP_PAIRING_RESPONSE, SMP_SECURITY_REQUEST,
};

/// Hand `pdus` to the pump as the peer's, and return its answers.
fn send(fake: &ScriptedTransport, pdus: &[Pdu]) -> Vec<Pdu> {
    let acls: Vec<Vec<u8>> = pdus
        .iter()
        .map(|pdu| smp888_acl(SMP888_HANDLE, pdu.code, &pdu.payload))
        .collect();
    smp888_replenish(fake, SMP888_HANDLE);
    decode(smp888_step_acls(fake, &acls, SMP888_HANDLE))
}

fn decode(payloads: Vec<Vec<u8>>) -> Vec<Pdu> {
    payloads.iter().filter_map(|p| Pdu::decode(p)).collect()
}

/// Have the peer take `pdus`, and return its answers.
fn receive(peer: &mut Initiator<NarfSmpCrypto>, pdus: &[Pdu]) -> Result<Vec<Pdu>, &'static str> {
    let mut answers = Vec::new();
    for pdu in pdus {
        answers.extend(peer.feed(pdu).map_err(|_| "the peer refused a PDU")?);
    }
    Ok(answers)
}

/// The key of the last LE Long Term Key Request Reply.
fn last_ltk_reply(fake: &ScriptedTransport) -> Option<Vec<u8>> {
    fake.sent_command_params()
        .into_iter()
        .rev()
        .find(|(opcode, _)| *opcode == op::HCI_LE_LTK_REQUEST_REPLY)
        .map(|(_, params)| params[2..].to_vec())
}

/// The bond held with the peer for one side of a link.
fn bond_for(role: KeyRole) -> Option<Bond> {
    with_core(0, |core| {
        core.bonds.lookup(&SMP888_PEER_ADDR, role).cloned()
    })
    .flatten()
}

/// A central that does no Secure Connections pairs by legacy pairing: the
/// link is encrypted with the short term key, each side hands out its long
/// term key, and the one of this side opens the next encryption. The link
/// has no more than the level of the pairing.
fn smoke_pump_legacy_pairing() -> TestResult {
    run_fixture(|| {
        test_entropy::install_stream(0x0123_4567_89AB_CDEF);
        let fake = Arc::new(ScriptedTransport::new());
        smp888_bring_up_connect(&fake)?;
        let mut peer = Initiator::new(NarfSmpCrypto, SMP888_PEER_ADDR, SMP888_LOCAL_ADDR);
        peer.offer(KeyOffer {
            secure: SecureConnections::Off,
            ..KeyOffer::default()
        });
        let request = peer.start();
        let response = send(&fake, &[request]);
        let _ = receive(&mut peer, &response)?;
        let confirm = peer
            .confirm_numeric_comparison(true)
            .map_err(|_| "the peer was not asked whether to pair")?;
        if !send(&fake, &confirm).is_empty() {
            return Err("the pairing went on without its user");
        }
        if smp_user_confirm(0, &SMP888_PEER_ADDR, true) != Some(true) {
            return Err("the pairing did not wait for its user");
        }
        let answer = send(&fake, &[]);
        let random = receive(&mut peer, &answer)?;
        let answer = send(&fake, &random);
        let _ = receive(&mut peer, &answer)?;
        fake.enqueue_event(smp888_ltk_request_event(SMP888_HANDLE, 0, 0));
        let _ = pump_once(0);
        if last_ltk_reply(&fake).as_deref() != Some(&peer.ltk[..]) {
            return Err("the link was not encrypted with the short term key");
        }
        let on = smp888_encryption_change_event(SMP888_HANDLE, 0, 1);
        let keys = decode(smp888_step_event(&fake, on, SMP888_HANDLE));
        let _ = peer.begin_distribution();
        let keys = receive(&mut peer, &keys)?;
        let _ = send(&fake, &keys);
        let (Some(central), Some(peripheral)) =
            (bond_for(KeyRole::Central), bond_for(KeyRole::Peripheral))
        else {
            return Err("the long term keys of the two sides are not both held");
        };
        let (ours, theirs) = peer.legacy_keys();
        if ours.map(|key| key.ltk) != Some(peripheral.ltk)
            || theirs.map(|key| key.ltk) != Some(central.ltk)
            || central.role != KeyRole::Central
            || peripheral.role != KeyRole::Peripheral
            || peripheral.sec_level() != BT_SECURITY_MEDIUM
        {
            return Err("the long term keys are not those that were handed out");
        }
        if link_state(0, SMP888_HANDLE).map(|s| s.sec_level) != Some(BT_SECURITY_MEDIUM) {
            return Err("the link does not have the level of its pairing");
        }
        let rand = u64::from_le_bytes(peripheral.rand);
        let next = smp888_ltk_request_event(SMP888_HANDLE, rand, peripheral.ediv);
        fake.enqueue_event(next);
        let _ = pump_once(0);
        if last_ltk_reply(&fake).as_deref() != Some(&peripheral.ltk[..]) {
            return Err("the long term key does not open the next encryption");
        }
        let mut authenticated = peripheral.clone();
        authenticated.authenticated = true;
        if authenticated.sec_level() != BT_SECURITY_HIGH {
            return Err("a legacy key counts as one from Secure Connections");
        }
        Ok(())
    })
}
kernel_test_in!("bluetooth/pump", smoke_pump_legacy_pairing);

/// SET_SECURE_CONN: Secure Connections Only mode is a mode of its own next to
/// the setting, which it switches on, and a peer without them is refused.
fn smoke_pump_secure_connections_only() -> TestResult {
    run_fixture(|| {
        test_entropy::install_stream(0x0123_4567_89AB_CDEF);
        let fake = Arc::new(ScriptedTransport::new());
        smp888_bring_up_connect(&fake)?;
        let set = |mode: u8| {
            // SET_SECURE_CONN for controller 0, one octet long.
            let command = [0x2d, 0x00, 0x00, 0x00, 0x01, 0x00, mode];
            let _ = crate::mgmt::handle(&command);
            crate::mgmt::secure_connections(0)
        };
        if [set(0), set(1), set(2), set(3)]
            != [
                SecureConnections::Off,
                SecureConnections::On,
                SecureConnections::Only,
                SecureConnections::Only,
            ]
        {
            return Err("SET_SECURE_CONN did not set what it was given");
        }
        // NoInputNoOutput, no Secure Connections.
        let request = Pdu {
            code: SMP_PAIRING_REQUEST,
            payload: alloc::vec![0x03, 0x00, 0x01, 0x10, 0x05, 0x05],
        };
        let refused = send(&fake, core::slice::from_ref(&request));
        let failed = Pdu {
            code: SMP_PAIRING_FAILED,
            payload: alloc::vec![SMP_FAILED_AUTH_REQUIREMENTS],
        };
        if refused != [failed] {
            return Err("a legacy pairing was taken in Secure Connections Only mode");
        }
        let answers = set(1) == SecureConnections::On
            && send(&fake, &[request]).first().map(|pdu| pdu.code) == Some(SMP_PAIRING_RESPONSE);
        if !answers {
            return Err("a legacy pairing was refused outside of that mode");
        }
        Ok(())
    })
}
kernel_test_in!("bluetooth/pump", smoke_pump_secure_connections_only);

/// Two sides that do not bond pair all the same: the key is reported, with
/// the hint that it is not to be stored, and opens the next encryption for as
/// long as nothing takes its place.
fn smoke_pump_pairing_without_bonding() -> TestResult {
    KEYS_REPORTED.lock().clear();
    let previous = narf_filesystem::bluetooth::install_mgmt_event_sink(note_new_keys);
    let result = run_fixture(|| {
        test_entropy::install_stream(0x0123_4567_89AB_CDEF);
        let fake = Arc::new(ScriptedTransport::new());
        smp888_bring_up_connect(&fake)?;
        let mut peer = Initiator::new(NarfSmpCrypto, SMP888_PEER_ADDR, SMP888_LOCAL_ADDR);
        peer.offer(KeyOffer {
            bonding: false,
            ..KeyOffer::default()
        });
        pair_securely(&fake, &mut peer)?;
        let held = bond_for(KeyRole::Both).ok_or("the key of the pairing is not held")?;
        if held.bonding || held.ltk != peer.ltk {
            return Err("the key counts as one of a bond");
        }
        // NEW_LONG_TERM_KEY: not to be stored, the address, MGMT_LTK_P256_UNAUTH.
        let hinted = KEYS_REPORTED.lock().clone();
        if hinted != [(0x000a, 0)] {
            return Err("the key was not reported as one not to be stored");
        }
        fake.enqueue_event(smp888_ltk_request_event(SMP888_HANDLE, 0, 0));
        let _ = pump_once(0);
        if last_ltk_reply(&fake).as_deref() != Some(&held.ltk[..]) {
            return Err("the key does not open the next encryption");
        }
        Ok(())
    });
    if let Some(previous) = previous {
        narf_filesystem::bluetooth::install_mgmt_event_sink(previous);
    }
    result
}
kernel_test_in!("bluetooth/pump", smoke_pump_pairing_without_bonding);

/// A pairing with Secure Connections between two sides that do BR/EDR too
/// gives them the link key of that transport.
fn smoke_pump_le_pairing_gives_a_link_key() -> TestResult {
    run_fixture(|| {
        test_entropy::install_stream(0x0123_4567_89AB_CDEF);
        let fake = Arc::new(ScriptedTransport::new());
        smp888_bring_up_connect(&fake)?;
        // SET_SSP for controller 0.
        let _ = crate::mgmt::handle(&[0x0b, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01]);
        let mut peer = Initiator::new(NarfSmpCrypto, SMP888_PEER_ADDR, SMP888_LOCAL_ADDR);
        peer.offer(KeyOffer {
            cross_transport: true,
            ..KeyOffer::default()
        });
        pair_securely(&fake, &mut peer)?;
        let mut address = [0u8; 6];
        address.copy_from_slice(&SMP888_PEER_ADDR[1..]);
        let held = crate::mgmt::link_key(0, &address).ok_or("no link key is held")?;
        let derived = link_key_from_ltk(&NarfSmpCrypto, &peer.ltk, true);
        if held.value != derived
            || peer.link_key != Some(derived)
            || held.key_type != LK_UNAUTH_COMBINATION_P256
        {
            return Err("the link key is not the one of the pairing");
        }
        Ok(())
    })
}
kernel_test_in!("bluetooth/pump", smoke_pump_le_pairing_gives_a_link_key);

/// Event and `store_hint` of the NEW_*_KEY events since the last clear.
static KEYS_REPORTED: IrqSafeSpinLock<Vec<(u16, u8)>> = IrqSafeSpinLock::new(Vec::new());

fn note_new_keys(event: &[u8], _audience: narf_filesystem::bluetooth::MgmtAudience) {
    let code = u16::from_le_bytes([event[0], event[1]]);
    // NEW_LINK_KEY, NEW_LONG_TERM_KEY, NEW_IRK, NEW_CSRK.
    if [0x0009, 0x000a, 0x0018, 0x0019].contains(&code) && event.len() > 6 {
        KEYS_REPORTED.lock().push((code, event[6]));
    }
}

/// Run a Just Works pairing with Secure Connections that `peer` starts, as
/// far as the peer's last PDU.
fn pair_securely(
    fake: &ScriptedTransport,
    peer: &mut Initiator<NarfSmpCrypto>,
) -> Result<(), &'static str> {
    let request = peer.start();
    let mut to_pump = alloc::vec![request];
    // Features, public keys with the confirm value, randoms.
    for _ in 0..3 {
        let answer = send(fake, &to_pump);
        to_pump = receive(peer, &answer)?;
    }
    let check = peer
        .confirm_numeric_comparison(true)
        .map_err(|_| "the peer was not asked whether to pair")?;
    if smp_user_confirm(0, &SMP888_PEER_ADDR, true) != Some(true) {
        return Err("the pairing did not wait for its user");
    }
    let answer = send(fake, &check);
    let _ = receive(peer, &answer)?;
    let on = smp888_encryption_change_event(SMP888_HANDLE, 0, 1);
    let keys = decode(smp888_step_event(fake, on, SMP888_HANDLE));
    let mut own = peer.begin_distribution();
    own.extend(receive(peer, &keys)?);
    let _ = send(fake, &own);
    Ok(())
}

/// A PDU that comes out of turn is dropped and the pairing goes on, whatever
/// the step, but for a key that nobody waits for, which ends it.
fn smoke_pump_pdu_out_of_turn() -> TestResult {
    run_fixture(|| {
        test_entropy::install_stream(0x0123_4567_89AB_CDEF);
        let fake = Arc::new(ScriptedTransport::new());
        smp888_bring_up_connect(&fake)?;
        let stray = |code: u8, len: usize| Pdu {
            code,
            payload: alloc::vec![0x03; len],
        };
        let mut peer = Initiator::new(NarfSmpCrypto, SMP888_PEER_ADDR, SMP888_LOCAL_ADDR);
        let mut to_pump = alloc::vec![peer.start()];
        for _ in 0..3 {
            let answer = send(&fake, &to_pump);
            to_pump = receive(&mut peer, &answer)?;
            let strays = [
                stray(SMP_PAIRING_REQUEST, 6),
                stray(SMP_PAIRING_RESPONSE, 6),
                stray(SMP_ENCRYPTION_INFORMATION, 16),
                stray(SMP_SECURITY_REQUEST, 1),
                stray(SMP_PAIRING_KEYPRESS_NOTIFICATION, 1),
                stray(0x0F, 1),
            ];
            if !send(&fake, &strays).is_empty() {
                return Err("a PDU out of turn was answered");
            }
        }
        let waits = with_core(0, |core| {
            core.connections[0]
                .smp
                .as_ref()
                .is_some_and(SmpSession::awaits_confirm)
        });
        if waits != Some(true) {
            return Err("the pairing did not go on after PDUs out of turn");
        }
        let failed = Pdu {
            code: SMP_PAIRING_FAILED,
            payload: alloc::vec![SMP_FAILED_KEY_REJECTED],
        };
        if send(&fake, &[stray(SMP_IDENTITY_INFORMATION, 16)]) != [failed] {
            return Err("a key that nobody waits for did not end the pairing");
        }
        Ok(())
    })
}
kernel_test_in!("bluetooth/pump", smoke_pump_pdu_out_of_turn);

/// The peripheral may start a pairing too, which is computed over the two
/// ends of the link as they are. A peer that ends one loses the link.
fn smoke_pump_peripheral_starts_a_pairing() -> TestResult {
    run_fixture(|| {
        test_entropy::install_stream(0x0123_4567_89AB_CDEF);
        let fake = Arc::new(ScriptedTransport::new());
        let handle = gatt_client_bring_up_connected(fake.clone())?;
        set_bondable(true);
        let pdu = |code, payload: &[u8]| smp888_acl(handle, code, payload);
        let request = pdu(SMP_PAIRING_REQUEST, &[0x03, 0x00, 0x09, 0x10, 0x00, 0x00]);
        let answer = smp888_step_acls(&fake, &[request], handle);
        if answer.first().and_then(|a| a.first()) != Some(&SMP_PAIRING_RESPONSE) {
            return Err("the peripheral's Pairing Request was not answered");
        }
        let hung_up = || {
            let [lo, hi] = handle.to_le_bytes();
            let params = alloc::vec![lo, hi, DISCONNECT_REASON_AUTH_FAILURE];
            fake.sent_command_params()
                .contains(&(op::HCI_DISCONNECT, params))
        };
        if hung_up() {
            return Err("the link was dropped before the peer ended the pairing");
        }
        let over = pdu(SMP_PAIRING_FAILED, &[0x08]);
        if !smp888_step_acls(&fake, &[over], handle).is_empty() || !hung_up() {
            return Err("the link outlived a pairing that its peer ended");
        }
        Ok(())
    })
}
kernel_test_in!("bluetooth/pump", smoke_pump_peripheral_starts_a_pairing);

/// The Security Manager channel of a BR/EDR link: a Security Request has no
/// place there, a link without AES-CCM gives no keys for LE, and one with it
/// gives the long term key that goes with its link key.
fn smoke_pump_bredr_link_gives_a_long_term_key() -> TestResult {
    run_fixture(|| {
        test_entropy::install_stream(0x0123_4567_89AB_CDEF);
        let fake = Arc::new(ScriptedTransport::new());
        classic_link(&fake)?;
        set_bondable(true);
        let mut address = [0u8; 6];
        address.copy_from_slice(&SEC_PEER);
        let key = LinkKey {
            bd_addr: address,
            key_type: LK_UNAUTH_COMBINATION_P256,
            value: [0x3C; 16],
            pin_len: 0,
        };
        let _ = crate::mgmt::store_link_key(0, key);
        // CT2, a full key, EncKey both ways.
        let request = Pdu {
            code: SMP_PAIRING_REQUEST,
            payload: alloc::vec![0x00, 0x00, 0x20, 0x10, 0x01, 0x01],
        };
        let step = |pdu: &Pdu| {
            let conn_idx = with_core(0, |core| {
                let conn_idx = core
                    .connections
                    .iter()
                    .position(|c| c.handle == SEC_HANDLE)?;
                core.route_bredr_smp(conn_idx, pdu);
                Some(conn_idx)
            });
            let before = fake.sent_acl_frames().len();
            let _ = pump_once(0);
            let sent = fake.sent_acl_frames().into_iter().skip(before);
            let frames = sent.filter(|(_, f)| f.cid == CID_BREDR_SMP);
            let answers: Vec<Vec<u8>> = frames.map(|(_, f)| f.payload).collect();
            conn_idx.flatten().map(|_| answers).unwrap_or_default()
        };
        let ask = Pdu {
            code: SMP_SECURITY_REQUEST,
            payload: alloc::vec![0x09],
        };
        if step(&ask) != [[SMP_PAIRING_FAILED, 0x07]]
            || step(&request) != [[SMP_PAIRING_FAILED, 0x0E]]
        {
            return Err("a request that has no place here was not refused");
        }
        fake.enqueue_event(smp888_encryption_change_event(SEC_HANDLE, 0, 2));
        let _ = pump_once(0);
        let answer = step(&request);
        if answer.first().and_then(|pdu| pdu.first()) != Some(&SMP_PAIRING_RESPONSE) {
            return Err("the Pairing Request was not answered over the encrypted link");
        }
        let mut peer = [0u8; 7];
        peer[1..].copy_from_slice(&address);
        let held = with_core(0, |core| {
            core.bonds.lookup(&peer, KeyRole::Both).map(|b| b.ltk)
        });
        if held.flatten() != Some(ltk_from_link_key(&NarfSmpCrypto, &[0x3C; 16], true)) {
            return Err("the long term key is not the one of the link key");
        }
        Ok(())
    })
}
kernel_test_in!(
    "bluetooth/pump",
    smoke_pump_bredr_link_gives_a_long_term_key
);

/// A controller without Secure Connections on BR/EDR has no Security Manager
/// channel there. With `force_bredr_smp` it does, and its links give the keys
/// of LE whatever they are encrypted with.
fn smoke_pump_force_bredr_smp() -> TestResult {
    run_fixture(|| {
        test_entropy::install_stream(0x0123_4567_89AB_CDEF);
        let fake = Arc::new(ScriptedTransport::new());
        classic_link(&fake)?;
        set_bondable(true);
        let mut address = [0u8; 6];
        address.copy_from_slice(&SEC_PEER);
        let key = LinkKey {
            bd_addr: address,
            key_type: LK_UNAUTH_COMBINATION_P192,
            value: [0x3C; 16],
            pin_len: 0,
        };
        let _ = crate::mgmt::store_link_key(0, key);
        // Encrypted with E0.
        fake.enqueue_event(smp888_encryption_change_event(SEC_HANDLE, 0, 1));
        let _ = pump_once(0);
        crate::mgmt::__test_set_capable(0, false);
        // CT2, a full key, EncKey both ways.
        let request = Pdu {
            code: SMP_PAIRING_REQUEST,
            payload: alloc::vec![0x00, 0x00, 0x20, 0x10, 0x01, 0x01],
        };
        // Whether the channel is offered, and the code of the answer.
        let step = || {
            let before = fake.sent_acl_frames().len();
            let offered = with_core(0, |core| {
                let conn_idx = core
                    .connections
                    .iter()
                    .position(|c| c.handle == SEC_HANDLE)?;
                core.route_bredr_smp(conn_idx, &request);
                Some(core.offers_bredr_smp())
            });
            let _ = pump_once(0);
            let sent = fake.sent_acl_frames().into_iter().skip(before);
            let mut frames = sent.filter(|(_, f)| f.cid == CID_BREDR_SMP);
            let code = frames.next().and_then(|(_, f)| f.payload.first().copied());
            (offered.flatten(), code)
        };
        if step() != (Some(false), None) {
            return Err("the channel is there without Secure Connections on BR/EDR");
        }
        crate::mgmt::force_bredr_smp(0, true);
        if step() != (Some(true), Some(SMP_PAIRING_RESPONSE)) {
            return Err("force_bredr_smp did not have the link give keys for LE");
        }
        Ok(())
    })
}
kernel_test_in!("bluetooth/pump", smoke_pump_force_bredr_smp);

/// The two sides of a BR/EDR link may switch roles. The one that is the
/// central by then starts the pairing for the keys of LE.
fn smoke_pump_bredr_role_switch_is_followed() -> TestResult {
    run_fixture(|| {
        let fake = Arc::new(ScriptedTransport::new());
        classic_link(&fake)?;
        let is_central = || {
            with_core(0, |core| {
                core.connections
                    .iter()
                    .any(|c| c.handle == SEC_HANDLE && c.cross.central)
            })
        };
        let changes = |status: u8, peer: &[u8], role: u8| {
            let mut params = alloc::vec![status];
            params.extend_from_slice(peer);
            params.push(role);
            fake.enqueue_event(Event {
                code: EventCode::RoleChange as u8,
                params,
            });
            let _ = pump_once(0);
        };
        if is_central() != Some(false) {
            return Err("the side that was called is the central");
        }
        changes(0x0C, &SEC_PEER, 0x00);
        changes(0x00, &[0x77; 6], 0x00);
        if is_central() != Some(false) {
            return Err("a switch that was refused, or of another link, counted");
        }
        changes(0x00, &SEC_PEER, 0x00);
        if is_central() != Some(true) {
            return Err("the switch to the central was not followed");
        }
        // Role Discovery: success, handle, peripheral.
        let [low, high] = SEC_HANDLE.to_le_bytes();
        let [op_low, op_high] = op::HCI_ROLE_DISCOVERY.to_le_bytes();
        fake.enqueue_event(Event {
            code: EventCode::CommandComplete as u8,
            params: alloc::vec![1, op_low, op_high, 0x00, low, high, 0x01],
        });
        let _ = pump_once(0);
        if is_central() != Some(false) {
            return Err("the role that the controller has named was not taken");
        }
        Ok(())
    })
}
kernel_test_in!("bluetooth/pump", smoke_pump_bredr_role_switch_is_followed);
