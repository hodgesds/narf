// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What is advertised with the sets of a controller with LE Extended
//! Advertising, which answers each command at once.

use super::*;
use crate::mgmt::{adv_sets, facts};

/// mgmt REMOVE_ADVERTISING.
const REMOVE_ADVERTISING: u16 = 0x003f;

/// The commands about advertising sets, by a letter each in what [`told`]
/// gives.
const NAMES: [(u16, char); 7] = [
    (op::HCI_LE_SET_EXTENDED_ADVERTISING_PARAMETERS, 'P'),
    (op::HCI_LE_SET_EXTENDED_ADVERTISING_DATA, 'D'),
    (op::HCI_LE_SET_ADVERTISING_SET_RANDOM_ADDRESS, 'R'),
    (op::HCI_LE_SET_EXTENDED_SCAN_RESPONSE_DATA, 'S'),
    (op::HCI_LE_SET_EXTENDED_ADVERTISING_ENABLE, 'E'),
    (op::HCI_LE_REMOVE_ADVERTISING_SET, 'X'),
    (op::HCI_LE_CLEAR_ADVERTISING_SETS, 'C'),
];

/// Those from before Bluetooth 5, which such a controller is not to get.
const EARLIER: [u16; 5] = [
    op::HCI_LE_SET_ADVERTISING_PARAMETERS,
    op::HCI_LE_READ_ADVERTISING_CHANNEL_TX_POWER,
    op::HCI_LE_SET_ADVERTISING_DATA,
    op::HCI_LE_SET_SCAN_RESPONSE_DATA,
    op::HCI_LE_SET_ADVERTISING_ENABLE,
];

/// What `radio` was told of advertising: the letter of each command, and its
/// parameters.
fn told(radio: &Obedient) -> Result<(alloc::string::String, Vec<Vec<u8>>), &'static str> {
    let mut letters = alloc::string::String::new();
    let mut params = Vec::new();
    for command in radio.sent() {
        if EARLIER.contains(&command.opcode) {
            return Err("a command from before Bluetooth 5 was sent");
        }
        let name = NAMES.iter().find(|(opcode, _)| *opcode == command.opcode);
        if let Some((_, letter)) = name {
            letters.push(*letter);
            params.push(command.params);
        }
    }
    Ok((letters, params))
}

/// Set Extended Advertising Enable for the set `handle`, for `duration` in
/// 10 ms.
fn switch(on: u8, handle: u8, duration: u16) -> Vec<u8> {
    let [low, high] = duration.to_le_bytes();
    alloc::vec![on, 1, handle, low, high, 0]
}

impl Obedient {
    /// The controller has ended the set `handle`, with `status`, for the link
    /// `link` if that is 0.
    fn ends_set(&self, status: u8, handle: u8, link: u8) {
        self.event(EventCode::LeMeta, &[0x12, status, handle, link, 0, 0]);
    }
}

/// ADD_ADVERTISING's parameters for the instance `id`, connectable and without
/// data, of which its set is told nothing (Linux `hci_set_ext_adv_data_sync`).
fn instance(id: u8, timeout: u8) -> [u8; 11] {
    [id, 1, 0, 0, 0, 0, 0, timeout, 0, 0, 0]
}

/// SET_ADVERTISING and each instance have a set of their own, on the air at
/// once, with the TX power that the controller has chosen. The controller ends
/// an instance whose time is up, which is then gone, and no command from before
/// Bluetooth 5 is sent.
fn smoke_pump_sets_are_on_the_air_at_once() -> TestResult {
    run_fixture(|| {
        let radio = Obedient::powered(EXTENDED)?;
        let _ = told(&radio)?;
        radio.set(SET_CONNECTABLE, &[1])?;
        radio.set(SET_ADVERTISING, &[1])?;
        let (letters, params) = told(&radio)?;
        // Set 0: ADV_IND, 1.28 s, all channels, the public address, any TX
        // power, LE 1M.
        let mut wanted = alloc::vec![0, 0x13, 0, 0x00, 0x08, 0, 0x00, 0x08, 0, 0x07];
        wanted.extend_from_slice(&[0; 9]);
        wanted.extend_from_slice(&[0x7F, 1, 0, 1, 0, 0]);
        if letters != "PDSE" || params[0] != wanted || params[3] != switch(1, 0, 0) {
            return Err("SET_ADVERTISING did not get the set 0");
        }
        if params[1] != [0, 3, 1, 3, 0x02, 0x0A, 0x11] {
            return Err("the data do not have the TX power of the set");
        }
        radio.set(ADD_ADVERTISING, &instance(1, 3))?;
        radio.set(ADD_ADVERTISING, &instance(2, 0))?;
        let (letters, params) = told(&radio)?;
        // The controller counts the three seconds.
        if letters != "PEPE" || params[1] != switch(1, 1, 300) || params[3] != switch(1, 2, 0) {
            return Err("an instance did not get a set of its own next to the others");
        }
        // Advertising Timeout.
        radio.ends_set(0x3C, 1, 0);
        if adv_sets::in_use(0) != [0, 2] || identity::advertised(0).is_none() {
            return Err("the instance whose time was up has stayed, or others went");
        }
        radio.set(REMOVE_ADVERTISING, &[2])?;
        let (letters, params) = told(&radio)?;
        if letters != "EX" || params[0] != switch(0, 2, 0) || params[1] != [2] {
            return Err("the set of a removed instance was not removed");
        }
        radio.set(SET_ADVERTISING, &[0])?;
        if told(&radio)? != ("E".into(), alloc::vec![switch(0, 0, 0)])
            || identity::advertised(0).is_some()
        {
            return Err("SET_ADVERTISING was not taken off the air");
        }
        Ok(())
    })
}
kernel_test_in!("bluetooth/pump", smoke_pump_sets_are_on_the_air_at_once);

/// SET_ADVERTISING that is switched off next to a link is only recorded, and
/// its set stays on the air (Linux `set_advertising`). It does not come back
/// after a call, and SET_LE 0 removes it.
fn smoke_pump_set_that_is_not_in_use() -> TestResult {
    run_fixture(|| {
        let radio = Obedient::powered(EXTENDED)?;
        radio.set(SET_ADVERTISING, &[1])?;
        radio.set(ADD_ADVERTISING, &instance(1, 0))?;
        radio.links(0x40, 1, PEER);
        radio.ends_set(0x00, 1, 0x40);
        let _ = told(&radio)?;
        radio.set(SET_ADVERTISING, &[0])?;
        if !told(&radio)?.0.is_empty() || identity::advertised(0).is_none() {
            return Err("SET_ADVERTISING next to a link was more than recorded");
        }
        let _ = with_core(0, |core| core.pause_advertising());
        radio.settle();
        if adv_sets::switch(0, true).is_some() {
            return Err("a set that a call took off the air is taken for one on it");
        }
        let _ = with_core(0, |core| core.resume_advertising());
        radio.settle();
        if told(&radio)? != ("E".into(), alloc::vec![alloc::vec![0, 0]]) {
            return Err("a set that is not in use came back after the call");
        }
        radio.set(REMOVE_ADVERTISING, &[1])?;
        let _ = told(&radio)?;
        radio.set(SET_LE, &[0])?;
        if told(&radio)?.0 != "EC" {
            return Err("a set was left with LE off");
        }
        Ok(())
    })
}
kernel_test_in!("bluetooth/pump", smoke_pump_set_that_is_not_in_use);

/// An instance goes when ADD_EXT_ADV_DATA has data for it that are refused,
/// and one that is on the air goes off it first.
fn smoke_pump_refused_data_end_the_set() -> TestResult {
    run_fixture(|| {
        let radio = Obedient::powered(EXTENDED)?;
        radio.set(ADD_ADVERTISING, &instance(1, 0))?;
        let _ = told(&radio)?;
        // A record that is longer than the data.
        let refused = answer(ADD_EXT_ADV_DATA, &[1, 2, 0, 5, 0xFF]).is_empty();
        if !refused || answer(READ_ADV_FEATURES, &[]).get(8) != Some(&0) {
            return Err("the instance has stayed with data that are refused");
        }
        if told(&radio)? != ("E".into(), alloc::vec![switch(0, 1, 0)])
            || identity::advertised(0).is_some()
        {
            return Err("the instance has gone, and its set is on the air");
        }
        Ok(())
    })
}
kernel_test_in!("bluetooth/pump", smoke_pump_refused_data_end_the_set);

/// A link ends the set that it came of and no other, and that goes on when the
/// link has ended. A call takes all of them off the air until it has ended, and
/// an instance that the controller does not go on with is removed.
fn smoke_pump_sets_go_on_after_links_and_calls() -> TestResult {
    run_fixture(|| {
        let radio = Obedient::powered(EXTENDED)?;
        radio.set(ADD_ADVERTISING, &instance(1, 0))?;
        radio.set(ADD_ADVERTISING, &instance(2, 0))?;
        let _ = told(&radio)?;
        radio.links(0x40, 1, PEER);
        radio.ends_set(0x00, 2, 0x40);
        if identity::advertised(0).is_none() || !told(&radio)?.0.is_empty() {
            return Err("a link has ended more than its set");
        }
        radio.unlinks(0x40);
        if told(&radio)? != ("E".into(), alloc::vec![switch(1, 2, 0)]) {
            return Err("the set of the link did not go on after it");
        }

        let mut block = PEER.to_vec();
        block.push(0x01);
        radio.set(BLOCK_DEVICE, &block)?;
        radio.links(0x41, 1, PEER);
        radio.ends_set(0x00, 1, 0x41);
        let _ = told(&radio)?;
        radio.unlinks(0x41);
        if told(&radio)? != ("E".into(), alloc::vec![switch(1, 1, 0)]) {
            return Err("the set did not go on after the link of a blocked peer");
        }

        let _ = with_core(0, |core| core.pause_advertising());
        radio.settle();
        if told(&radio)? != ("E".into(), alloc::vec![alloc::vec![0, 0]])
            || identity::advertised(0).is_some()
        {
            return Err("a call did not take every set off the air");
        }
        let _ = with_core(0, |core| core.resume_advertising());
        radio.settle();
        let (letters, params) = told(&radio)?;
        if letters != "EE"
            || !params.contains(&switch(1, 1, 0))
            || !params.contains(&switch(1, 2, 0))
        {
            return Err("the sets did not go on after the call");
        }

        let _ = with_core(0, |core| core.pause_advertising());
        radio.settle();
        *radio.refuses.lock() = Some(op::HCI_LE_SET_EXTENDED_ADVERTISING_ENABLE);
        let _ = with_core(0, |core| core.resume_advertising());
        radio.settle();
        if answer(READ_ADV_FEATURES, &[]).get(8) != Some(&0) {
            return Err("an instance that cannot go on has stayed");
        }
        Ok(())
    })
}
kernel_test_in!(
    "bluetooth/pump",
    smoke_pump_sets_go_on_after_links_and_calls
);

/// With privacy each set goes out under an address of its own, and a link has
/// the address of the set that it came of. When the time of this side's address
/// is over and SET_ADVERTISING is on, what was put on the air last begins anew,
/// under another address if its own is old, and the others stay as they are
/// (Linux `rpa_expired`).
fn smoke_pump_each_set_has_an_address() -> TestResult {
    run_fixture(|| {
        let radio = Obedient::powered(EXTENDED)?;
        know_the_keys();
        radio.set(SET_CONNECTABLE, &[1])?;
        let _ = told(&radio)?;
        radio.set(SET_ADVERTISING, &[1])?;
        radio.set(ADD_ADVERTISING, &instance(1, 0))?;
        // The address that each set was given.
        let given = || -> Result<Vec<(u8, [u8; 6])>, &'static str> {
            let (letters, params) = told(&radio)?;
            let given = letters.chars().zip(params).filter(|(l, _)| *l == 'R');
            let address = |p: Vec<u8>| Some((p[0], *p.last_chunk::<6>()?));
            Ok(given.filter_map(|(_, p)| address(p)).collect())
        };
        let first = given()?;
        let [(0, global), (1, own)] = first[..] else {
            return Err("a set did not get an address");
        };
        let is_ours = |address: &[u8; 6]| identity::irk_matches(&OWN_IRK, address);
        if global == own || !is_ours(&global) || !is_ours(&own) {
            return Err("the sets do not have a private address each");
        }
        radio.links(0x40, 1, PEER);
        radio.ends_set(0x00, 1, 0x40);
        let on_air = with_core(0, |core| core.connection(0x40).map(|c| c.own_on_air));
        if on_air.flatten().is_none_or(|a| a[0] != 1 || a[1..] != own) {
            return Err("the link does not have the address of its set");
        }
        radio.unlinks(0x40);
        let _ = told(&radio)?;

        let time_is_over = || {
            identity::expire_own_rpa(0);
            adv_sets::expire_addresses(0);
            identity::__test_end_rpa_timer(0);
            radio.settle();
            radio.settle();
        };
        time_is_over();
        let second = given()?;
        let [(1, renewed)] = second[..] else {
            return Err("not the instance alone has got another address");
        };
        if renewed == own || !is_ours(&renewed) || adv_sets::next_change(0).is_some() {
            return Err("the instance did not go out under a new address, once");
        }
        // SET_ADVERTISING is what was put on the air last.
        radio.set(SET_ADVERTISING, &[0])?;
        radio.set(SET_ADVERTISING, &[1])?;
        let _ = told(&radio)?;
        time_is_over();
        let third = given()?;
        let [(0, renewed)] = third[..] else {
            return Err("not SET_ADVERTISING alone has got another address");
        };
        if renewed == global || !is_ours(&renewed) {
            return Err("SET_ADVERTISING did not go out under a new address");
        }
        if adv_sets::next_change(0).is_none_or(|at| at.expired()) {
            return Err("the new address is not used for a time");
        }
        // Without SET_ADVERTISING nothing begins anew.
        radio.set(SET_ADVERTISING, &[0])?;
        let _ = told(&radio)?;
        time_is_over();
        if !told(&radio)?.0.is_empty() {
            return Err("an instance began anew without SET_ADVERTISING");
        }
        Ok(())
    })
}
kernel_test_in!("bluetooth/pump", smoke_pump_each_set_has_an_address);

/// A directed advertisement has the set 0, made anew without an interval and
/// with the data of SET_ADVERTISING (Linux
/// `hci_le_ext_directed_advertising_sync`). The instances make way for that and
/// go on next to it, and SET_ADVERTISING has the set again afterwards. A
/// controller that refuses one of the commands fails the connect at once.
fn smoke_pump_directed_advertising_with_a_set() -> TestResult {
    run_fixture(|| {
        let radio = Obedient::powered(EXTENDED)?;
        radio.set(SET_CONNECTABLE, &[1])?;
        radio.set(ADD_ADVERTISING, &instance(1, 0))?;
        radio.set(SET_ADVERTISING, &[1])?;
        let _ = told(&radio)?;
        // ADV_DIRECT_IND to the peer.
        let mut wanted = alloc::vec![0, 0x15, 0, 0, 0, 0, 0, 0, 0, 0x07, 0, 0];
        wanted.extend_from_slice(&PEER);
        wanted.extend_from_slice(&[0, 0x7F, 1, 0, 1, 0, 0]);
        for given_up in [true, false] {
            if connect(0, peer_socket(), 0x0080, true, false) != BtConnectStatus::Pending {
                return Err("the connect does not wait for the peer");
            }
            radio.settle();
            let (letters, params) = told(&radio)?;
            if letters != "EXPDEE" || params[0] != [0, 0] || params[2] != wanted {
                return Err("the peer was not asked to connect");
            }
            // The TX power of the set.
            if params[3] != [0, 3, 1, 3, 0x02, 0x0A, 0x11] {
                return Err("the directed advertisement did not get the data");
            }
            if params[4..] != [switch(1, 0, 0), switch(1, 1, 0)] {
                return Err("the instance does not go on next to the directed advertisement");
            }
            if given_up {
                let _ = cancel_connect(0, peer_socket(), 0x0080, true, false);
                radio.settle();
            } else {
                radio.links(0x40, 1, PEER);
                radio.ends_set(0x00, 0, 0x40);
                if !told(&radio)?.0.is_empty() {
                    return Err("SET_ADVERTISING did not wait for the end of the link");
                }
                radio.unlinks(0x40);
            }
            let (letters, params) = told(&radio)?;
            let again = if given_up { "EPDSE" } else { "PDSE" };
            if letters != again || params.last() != Some(&switch(1, 0, 0)) {
                return Err("SET_ADVERTISING did not get its set back");
            }
        }
        // The end of the link is told first.
        let _ = cancel_connect(0, peer_socket(), 0x0080, true, false);
        radio.settle();
        *radio.refuses.lock() = Some(op::HCI_LE_SET_EXTENDED_ADVERTISING_DATA);
        let _ = connect(0, peer_socket(), 0x0080, true, false);
        radio.settle();
        if connect(0, peer_socket(), 0x0080, true, false) != BtConnectStatus::Failed {
            return Err("the connect did not fail with the command");
        }
        Ok(())
    })
}
kernel_test_in!("bluetooth/pump", smoke_pump_directed_advertising_with_a_set);

/// An instance of a controller with sets may have 251 octets of data, a TX
/// power and a secondary PHY. mgmt answers with the power that the controller
/// has chosen. A power-off removes the sets, and every instance.
fn smoke_pump_instances_of_a_set() -> TestResult {
    run_fixture(|| {
        // LE 2M as well.
        let radio = Obedient::powered([0, 0x11, 0, 0, 0, 0, 0, 0])?;
        let _ = told(&radio)?;
        let features = answer(READ_ADV_FEATURES, &[]);
        // TX power, LE 1M, LE 2M, no LE Coded, a power to be set, offload.
        let flags = u16::from_le_bytes([features[1], features[2]]);
        if flags & 0x0F90 != 0x0D90 || features[5..9] != [251, 251, SETS, 0] {
            return Err("READ_ADV_FEATURES does not show what the sets can do");
        }
        // Connectable, LE 2M as the secondary PHY, TX power -5 dBm.
        let mut params = [0u8; 18];
        params[..4].copy_from_slice(&[3, 0x01, 0x81, 0]);
        params[17] = 0xFB;
        if answer(ADD_EXT_ADV_PARAMS, &params) != [0, 3, 0x11, 251, 251] {
            return Err("the TX power of the controller was not told");
        }
        let (letters, sent) = told(&radio)?;
        // The octets of the TX power and the PHYs.
        if letters != "P" || sent[0][..3] != [3, 0x01, 0] || sent[0][19..23] != [0xFB, 1, 0, 2] {
            return Err("the parameters were not given to the set");
        }
        let mut data = alloc::vec![3, 200, 0, 199, 0xFF];
        data.resize(3 + 200, 0x5A);
        radio.set(ADD_EXT_ADV_DATA, &data)?;
        let (letters, sent) = told(&radio)?;
        if letters != "DE" || sent[0][..4] != [3, 3, 1, 200] || sent[1] != switch(1, 3, 0) {
            return Err("the data were not given to the set");
        }
        // Two secondary PHYs.
        params[1..3].copy_from_slice(&[0x81, 0x81]);
        if !answer(ADD_EXT_ADV_PARAMS, &params).is_empty() {
            return Err("an instance with two secondary PHYs was taken");
        }
        radio.set(SET_POWERED, &[0])?;
        let (letters, sent) = told(&radio)?;
        if letters != "EC" || sent[0] != [0, 0] || !adv_sets::in_use(0).is_empty() {
            return Err("a power-off has left a set or an instance");
        }
        // Without power it is only recorded, and goes out at the power-on.
        radio.set(ADD_ADVERTISING, &instance(4, 0))?;
        let recorded = told(&radio)?.0.is_empty();
        radio.set(SET_POWERED, &[1])?;
        let (letters, sent) = told(&radio)?;
        if !recorded || letters != "PE" || sent[1] != switch(1, 4, 0) {
            return Err("the instance was not put on the air at the power-on");
        }
        Ok(())
    })
}
kernel_test_in!("bluetooth/pump", smoke_pump_instances_of_a_set);

/// A controller with one set has it for SET_ADVERTISING, and for instance 1
/// while that is off (Linux `adv_overridden_by_global`).
fn smoke_pump_one_set_is_shared() -> TestResult {
    run_fixture(|| {
        let radio = Obedient::powered(EXTENDED)?;
        let one = facts::Facts {
            adv_sets: 1,
            ..facts::Facts::default()
        };
        facts::__test_set(0, one);
        let _ = told(&radio)?;
        radio.set(ADD_ADVERTISING, &instance(1, 0))?;
        let (letters, params) = told(&radio)?;
        if letters != "PE" || params[1] != switch(1, 0, 0) {
            return Err("instance 1 did not get the only set");
        }
        if radio.set(ADD_ADVERTISING, &instance(2, 0)).is_ok() {
            return Err("there are more instances than sets");
        }
        radio.set(SET_ADVERTISING, &[2])?;
        if told(&radio)?.0 != "EPDSE" || adv_sets::in_use(0) != [0] {
            return Err("SET_ADVERTISING did not get the set");
        }
        radio.set(SET_ADVERTISING, &[0])?;
        if told(&radio)?.0 != "EPE" || adv_sets::in_use(0) != [1] {
            return Err("instance 1 did not get the set back");
        }
        Ok(())
    })
}
kernel_test_in!("bluetooth/pump", smoke_pump_one_set_is_shared);

/// A set changes during a discovery as well: it has a random address of its
/// own, which a scan does not hold (Linux `hci_update_connectable_sync`).
fn smoke_pump_sets_change_during_a_discovery() -> TestResult {
    run_fixture(|| {
        let radio = Obedient::powered(EXTENDED)?;
        radio.set(SET_ADVERTISING, &[1])?;
        radio.set(START_DISCOVERY, &[0x06])?;
        let _ = told(&radio)?;
        radio.set(SET_CONNECTABLE, &[1])?;
        let (letters, params) = told(&radio)?;
        // ADV_IND.
        let changed = letters
            .find('P')
            .and_then(|at| params.get(at)?.get(1).copied());
        if changed != Some(0x13) || !letters.ends_with('E') {
            return Err("SET_CONNECTABLE did not reach the air during the discovery");
        }
        Ok(())
    })
}
kernel_test_in!("bluetooth/pump", smoke_pump_sets_change_during_a_discovery);

/// SET_CONNECTABLE, a new name and a new appearance reach what was put on the
/// air last, and the data of an instance are sent when userspace has given
/// others (Linux `hci_update_connectable_sync`, `set_name_sync`,
/// `adv_expire_sync`, `hci_set_ext_adv_data_sync`).
fn smoke_pump_a_change_reaches_the_set_enabled_last() -> TestResult {
    run_fixture(|| {
        let radio = Obedient::powered(EXTENDED)?;
        radio.set(SET_ADVERTISING, &[1])?;
        // Connectable, with the appearance and the name in its scan response,
        // and with data.
        let named = |id: u8, last: u8| [id, 0x61, 0, 0, 0, 0, 0, 0, 0, 3, 0, 2, 0xFF, last];
        radio.set(ADD_ADVERTISING, &named(1, 1))?;
        radio.set(ADD_ADVERTISING, &named(2, 1))?;
        if told(&radio)?.0 != "PDRSEPDSEPDSE" {
            return Err("the data of an instance were not sent");
        }
        radio.set(SET_CONNECTABLE, &[1])?;
        let (letters, params) = told(&radio)?;
        if letters != "EPE" || params[0] != switch(0, 2, 0) || params[2] != switch(1, 2, 0) {
            return Err("SET_CONNECTABLE did not reach the last instance alone");
        }
        // The instance shows the name, and makes way for the next one, whose
        // scan response is as userspace gave it.
        let mut name = alloc::vec![0u8; 260];
        name[0] = b'n';
        radio.set(SET_LOCAL_NAME, &name)?;
        let (letters, params) = told(&radio)?;
        if letters != "EPE" || params[0] != switch(0, 1, 0) || params[2] != switch(1, 1, 0) {
            return Err("a new name did not have the next instance begin anew");
        }
        radio.set(SET_APPEARANCE, &[0x41, 0x03])?;
        let (letters, params) = told(&radio)?;
        if letters != "EPE" || params[0] != switch(0, 2, 0) {
            return Err("a new appearance did not have the next instance begin anew");
        }
        // The same data again are not sent, others are, and the scan response
        // with the name each time.
        radio.set(ADD_ADVERTISING, &named(2, 2))?;
        let (letters, params) = told(&radio)?;
        if letters != "EPDSE" || params[2][0] != 2 || params[3][0] != 2 {
            return Err("the new data of an instance were not sent");
        }

        radio.set(SET_ADVERTISING, &[0])?;
        radio.set(SET_ADVERTISING, &[1])?;
        let _ = told(&radio)?;
        name[0] = b'm';
        radio.set(SET_LOCAL_NAME, &name)?;
        let (letters, params) = told(&radio)?;
        if letters != "S" || params[0][0] != 0 {
            return Err("SET_ADVERTISING does not show the new name");
        }
        radio.set(SET_APPEARANCE, &[0x42, 0x03])?;
        if !told(&radio)?.0.is_empty() {
            return Err("a new appearance has reached SET_ADVERTISING");
        }
        Ok(())
    })
}
kernel_test_in!(
    "bluetooth/pump",
    smoke_pump_a_change_reaches_the_set_enabled_last
);

/// REMOVE_ADVERTISING for all takes the set of SET_ADVERTISING as well, which
/// stays on, and nothing puts it back before that or its settings change (Linux
/// `hci_clear_adv_sets_sync`).
fn smoke_pump_remove_all_takes_every_set() -> TestResult {
    run_fixture(|| {
        let radio = Obedient::powered(EXTENDED)?;
        radio.set(SET_ADVERTISING, &[1])?;
        radio.set(ADD_ADVERTISING, &instance(1, 0))?;
        let _ = told(&radio)?;
        radio.set(REMOVE_ADVERTISING, &[0])?;
        let (letters, params) = told(&radio)?;
        if letters != "EC" || params[0] != [0, 0] || identity::advertised(0).is_some() {
            return Err("a set was left, or came back");
        }
        if crate::mgmt::current_settings(0) & SETTING_ADVERTISING == 0 {
            return Err("SET_ADVERTISING did not stay on");
        }
        let _ = with_core(0, |core| core.pause_advertising());
        let _ = with_core(0, |core| core.resume_advertising());
        radio.settle();
        if !told(&radio)?.0.is_empty() {
            return Err("a call has put the removed set back");
        }
        radio.set(SET_CONNECTABLE, &[1])?;
        if told(&radio)?.0 != "EPDSE" || identity::advertised(0).is_none() {
            return Err("SET_CONNECTABLE did not begin the advertisement anew");
        }
        Ok(())
    })
}
kernel_test_in!("bluetooth/pump", smoke_pump_remove_all_takes_every_set);
