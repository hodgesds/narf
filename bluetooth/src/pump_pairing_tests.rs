// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Whole pairings over the pump, with one of the state machines as the
//! peer on the other end of a scripted controller.

use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_filesystem::bluetooth::{BT_SECURITY_HIGH, BT_SECURITY_MEDIUM};
use narf_kernel_test::{kernel_test_in, TestResult};

use super::tests::{
    run_fixture, smp888_acl, smp888_bring_up_connect, smp888_encryption_change_event,
    smp888_ltk_request_event, smp888_replenish, smp888_step_acls, smp888_step_event,
    ScriptedTransport, SMP888_HANDLE, SMP888_LOCAL_ADDR, SMP888_PEER_ADDR,
};
use super::{link_state, pump_once, smp_user_confirm, test_entropy, with_core, NarfSmpCrypto};
use crate::bond_store::{Bond, KeyRole};
use crate::opcode as op;
use crate::smp::{
    Initiator, KeyOffer, Pdu, SecureConnections, SMP_FAILED_AUTH_REQUIREMENTS, SMP_PAIRING_FAILED,
    SMP_PAIRING_REQUEST, SMP_PAIRING_RESPONSE,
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
