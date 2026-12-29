// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The commands that put on the air what userspace advertises, with
//! SET_ADVERTISING or the instance whose turn it is (Linux v7.4 `hci_start_adv_sync`,
//! `hci_enable_advertising_sync`). mgmt waits for each of them, and the pump
//! sends the next one when the controller has answered. A controller with LE
//! Extended Advertising gets those of `mgmt_adv_sets.rs` instead.

use alloc::vec::Vec;

use super::adv_sets::{self, Step};
use super::{
    adv_data_param, advertising_active, advertising_mode, controller, current_settings,
    discoverable, identity, instances, is_powered, issue, op, own_random_address, privacy_mode,
    static_in_use, LE_LL_PRIVACY, PRIVACY_LIMITED, SETTING_BONDABLE, SETTING_CONNECTABLE,
    SETTING_DISCOVERABLE, SETTING_LE, STATUS_FAILED, STATUS_INVALID_INDEX, STATUS_INVALID_PARAMS,
};

/// What else the controller does with LE.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct OnAir {
    /// It is the peripheral of a link.
    pub(crate) peripheral: bool,
    /// It is the central of a link.
    pub(crate) central: bool,
    /// It scans or calls a peer, and takes no other random address (§7.8.4):
    /// what is advertised keeps the one there is until then (Linux
    /// `hci_update_random_address_sync`).
    pub(crate) busy: bool,
}

/// The commands for an advertisement, in order. Each is sent when the one
/// before has succeeded, and [`Plan::done`] is told of that.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Plan {
    pub(super) commands: Vec<(u16, Vec<u8>)>,
    /// The address it goes out under. `None` when it only ends.
    pub(crate) own: Option<[u8; 7]>,
}

impl Plan {
    /// The commands, for whoever sends them one by one.
    pub(crate) fn steps(self) -> impl Iterator<Item = Step> {
        let commands = self.commands.into_iter();
        commands.map(|(opcode, params)| Step::Command(adv_sets::GLOBAL, opcode, params))
    }

    /// The controller has carried out `opcode` with `params`.
    pub(crate) fn done(index: u16, own: Option<[u8; 7]>, opcode: u16, params: &[u8]) {
        if opcode == op::HCI_LE_SET_RANDOM_ADDRESS {
            identity::set_programmed(index, params.first_chunk().copied());
        } else if opcode == op::HCI_LE_SET_ADVERTISING_ENABLE {
            identity::set_advertised(index, own.filter(|_| params == [1]));
        }
    }
}

/// Whether a controller with the LE states `states` advertises next to the
/// links it has (Linux `is_advertising_allowed`; the bits are those of
/// §7.8.27).
pub(crate) fn allowed(states: &[u8; 8], air: OnAir, connectable: bool) -> bool {
    let has = |bit: usize| states[bit / 8] & (1 << (bit % 8)) != 0;
    let peripheral = if connectable {
        has(38) && has(21)
    } else {
        has(20)
    };
    let central = if connectable {
        has(35) && has(19)
    } else {
        // Bit 18 is the one that Linux names, and 17 the one it looks at.
        has(17)
    };
    (!air.peripheral || peripheral) && (!air.central || central)
}

/// Whether controller `index` is to advertise (Linux
/// `hci_enable_advertising`).
pub(crate) fn wanted(index: u16) -> bool {
    is_powered(index) && current_settings(index) & SETTING_LE != 0 && advertising_active(index)
}

/// Whether SET_ADVERTISING is on: a socket that opens an LE channel then has
/// its peer connect (Linux `l2cap_chan_connect` with `HCI_ADVERTISING`).
pub(crate) fn calls_by_advertising(index: u16) -> bool {
    is_powered(index) && advertising_mode(index) != 0
}

/// The command that has the advertisement on the air show the flags of
/// `settings`, which the controller takes at any time (Linux
/// `hci_set_adv_data_sync`). None when nothing is on the air.
pub(crate) fn new_flags(index: u16, settings: u32) -> Option<(u16, Vec<u8>)> {
    let _ = identity::advertised(index)?;
    let instance = if advertising_mode(index) == 0 {
        instances::get(index, instances::current(index))
    } else {
        None
    };
    let data = instances::advertising_data(index, settings, instance.as_ref());
    Some((op::HCI_LE_SET_ADVERTISING_DATA, adv_data_param(&data)))
}

/// The command that has SET_ADVERTISING's advertisement on the air show a new
/// name, at any time as well (Linux `__hci_set_scan_rsp_data_sync`).
pub(super) fn new_name(index: u16) -> Option<(u16, Vec<u8>)> {
    let _ = identity::advertised(index)?;
    let data = instances::scan_response(index, None);
    Some((op::HCI_LE_SET_SCAN_RESPONSE_DATA, adv_data_param(&data)))
}

/// What controller `index` advertises is taken off the air for something else.
/// With SET_ADVERTISING on this side is not discoverable from then on.
pub(crate) fn pausing(index: u16) {
    if advertising_mode(index) != 0 {
        discoverable::pause(index);
    }
}

/// The command that takes what is on the air off it for a moment, or puts it
/// back, for this side to change its address or the resolving list (§7.8.4,
/// §7.8.38). None where nothing is to be put back.
pub(crate) fn switch(index: u16, on: bool) -> Option<(u16, Vec<u8>)> {
    if adv_sets::used(index) {
        return adv_sets::switch(index, on);
    }
    let params = alloc::vec![u8::from(on)];
    Some((op::HCI_LE_SET_ADVERTISING_ENABLE, params))
}

/// LE is switched off: nothing is on the air any more, and no advertising set
/// is left (Linux `set_le_sync`).
pub(super) fn end(index: u16) -> Result<(), u8> {
    if adv_sets::used(index) {
        let _ = adv_sets::clear(index);
        adv_sets::reset(index);
        return Ok(());
    }
    issue(index, op::HCI_LE_SET_ADVERTISING_ENABLE, &[0]).map(|_| ())
}

/// Whether an advertisement with `flags` goes out under a resolvable private
/// address: with limited privacy not when whoever finds this side is to pair
/// with it (Linux `adv_use_rpa`).
pub(super) fn uses_private_address(index: u16, settings: u32, flags: u32) -> bool {
    match privacy_mode(index) {
        0 => false,
        PRIVACY_LIMITED => flags & instances::FLAG_DISCOV == 0 || settings & SETTING_BONDABLE == 0,
        _ => true,
    }
}

/// Take whatever is advertised off the air, and wait for that.
pub(super) fn stop(index: u16) {
    if identity::advertised(index).is_some() {
        let _ = issue(index, op::HCI_LE_SET_ADVERTISING_ENABLE, &[0]);
        identity::set_advertised(index, None);
    }
}

/// The commands that have controller `index` advertise what userspace asked
/// for with `settings`, or nothing. An instance without a turn gets one.
/// `random` makes an address that nobody can resolve.
pub(crate) fn plan(
    index: u16,
    settings: u32,
    air: OnAir,
    random: impl FnOnce() -> Result<[u8; 6], u8>,
) -> Result<Plan, u8> {
    let mode = advertising_mode(index);
    // SET_ADVERTISING comes first (Linux `set_adv_sync`).
    let instance = if mode == 0 {
        instances::on_turn(index)
    } else {
        None
    };
    let info = controller(index).ok_or(STATUS_INVALID_INDEX)?.info();
    let mut commands = Vec::with_capacity(6);
    let off = mode == 0 && instance.is_none();
    let flags = match &instance {
        Some(inst) => inst.flags,
        None => instances::global_flags(index, settings),
    };
    let connectable =
        flags & instances::FLAG_CONNECTABLE != 0 || settings & SETTING_CONNECTABLE != 0;
    if !off && !allowed(&info.le_states, air, connectable) {
        return Err(STATUS_INVALID_PARAMS);
    }
    // While it advertises the controller takes neither another address
    // (§7.8.4) nor other parameters (§7.8.5), so it stops first.
    if identity::advertised(index).is_some() {
        commands.push((op::HCI_LE_SET_ADVERTISING_ENABLE, alloc::vec![0]));
    }
    if off {
        return Ok(Plan {
            commands,
            own: None,
        });
    }
    let private = uses_private_address(index, settings, flags);
    // One that nobody can connect to needs no address of this side's own
    // (Linux `hci_update_random_address_sync` with `require_privacy`).
    let own_random = private || static_in_use(index, settings) || !connectable;
    let mut own = [u8::from(own_random); 7];
    if own_random {
        let programmed = identity::programmed(index);
        let address = match programmed.filter(|_| air.busy) {
            Some(address) => address,
            None if private || connectable => {
                own_random_address(index, settings, private)?.ok_or(STATUS_FAILED)?
            }
            None => random()?,
        };
        if programmed != Some(address) {
            commands.push((op::HCI_LE_SET_RANDOM_ADDRESS, address.to_vec()));
        }
        own[1..].copy_from_slice(&address);
    } else {
        own[1..].copy_from_slice(&info.bd_addr);
    }
    let own_type = match (
        own_random,
        private && info.le_features[0] & LE_LL_PRIVACY != 0,
    ) {
        (false, _) => 0x00,
        (true, false) => 0x01,
        // The controller makes the address of its own identity's key, or
        // sends the programmed one where it cannot.
        (true, true) => 0x03,
    };
    let adv_type = match &instance {
        _ if connectable => ADV_IND,
        Some(inst) if !inst.is_scannable() => ADV_NONCONN_IND,
        _ => ADV_SCAN_IND,
    };
    let general = settings & SETTING_DISCOVERABLE != 0 && !discoverable::limited(index);
    let interval = if connectable || general {
        let (least, greatest) = instance.as_ref().map_or(INTERVALS, |i| i.intervals);
        (least as u16, greatest as u16)
    } else {
        INTERVAL_FAST
    };
    commands.push((
        op::HCI_LE_SET_ADVERTISING_PARAMETERS,
        parameters(interval, adv_type, own_type, &[0; 7]),
    ));
    let adv_data = instances::advertising_data(index, settings, instance.as_ref());
    let scan_rsp = instances::scan_response(index, instance.as_ref());
    commands.push((op::HCI_LE_SET_ADVERTISING_DATA, adv_data_param(&adv_data)));
    commands.push((op::HCI_LE_SET_SCAN_RESPONSE_DATA, adv_data_param(&scan_rsp)));
    commands.push((op::HCI_LE_SET_ADVERTISING_ENABLE, alloc::vec![1]));
    Ok(Plan {
        commands,
        own: Some(own),
    })
}

/// Advertising_Type (§7.8.5).
const ADV_IND: u8 = 0x00;
pub(crate) const ADV_DIRECT_IND: u8 = 0x01;
const ADV_SCAN_IND: u8 = 0x02;
const ADV_NONCONN_IND: u8 = 0x03;

/// The interval of an advertisement to everybody, unless its instance has one
/// (Linux `le_adv_min_interval`, `le_adv_max_interval`).
pub(super) const INTERVALS: (u32, u32) = (0x0800, 0x0800);

/// The least and the greatest one of an advertisement that nobody can connect
/// to while this side is not discoverable in general (Linux
/// `DISCOV_LE_FAST_ADV_INT_MIN`, `DISCOV_LE_FAST_ADV_INT_MAX`).
const INTERVAL_FAST: (u16, u16) = (0x00A0, 0x00F0);

/// LE Set Advertising Parameters (§7.8.5), on all channels, for the peer
/// `peer` with its address type if the type of advertisement names one.
pub(crate) fn parameters(
    interval: (u16, u16),
    adv_type: u8,
    own_type: u8,
    peer: &[u8; 7],
) -> Vec<u8> {
    let mut params = Vec::with_capacity(15);
    params.extend_from_slice(&interval.0.to_le_bytes());
    params.extend_from_slice(&interval.1.to_le_bytes());
    params.extend_from_slice(&[adv_type, own_type]);
    params.extend_from_slice(peer);
    // Channels 37 to 39; everybody may scan and connect.
    params.extend_from_slice(&[0x07, 0x00]);
    params
}
