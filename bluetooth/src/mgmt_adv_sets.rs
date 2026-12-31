// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Advertising with the extended commands (§7.8.52 to §7.8.60), which a
//! controller with LE Extended Advertising gets, and no others (Linux v7.4
//! `hci_setup_ext_adv_instance_sync`, `hci_start_ext_adv_sync`). Each
//! instance has a set of the controller with an address of its own, and the
//! controller has them all on the air at once and ends one with a timeout by
//! itself. SET_ADVERTISING has the set 0, and so has a directed
//! advertisement. A controller with one set has it for instance 1 as well.
//!
//! As in `mgmt_advertise.rs`, mgmt waits for each command, and the pump sends
//! the next one when the controller has answered.

use alloc::vec::Vec;

use narf_time::Deadline;

use super::advertise::{allowed, uses_private_address, OnAir};
use super::instances::{self, Instance};
use super::{
    advertising_mode, controller, facts, generate_non_resolvable, identity, issue, local_irk, op,
    own_random_address, static_identity, LE_LL_PRIVACY, SETTING_BREDR, SETTING_CONNECTABLE,
    STATUS_FAILED, STATUS_INVALID_INDEX, STATUS_INVALID_PARAMS, STATUS_REJECTED,
};
use crate::gap;

/// What makes an address that nobody can resolve.
pub(crate) type Random<'a> = &'a dyn Fn() -> Result<[u8; 6], u8>;

/// SET_ADVERTISING's place among the instances.
pub(crate) const GLOBAL: u8 = 0;

/// The place of an advertisement that asks one peer to connect. No instance
/// has that number.
pub(crate) const DIRECTED: u8 = 0xFF;

/// What the controller has of one advertisement (Linux `struct adv_info`, and
/// `HCI_LE_ADV_0` for SET_ADVERTISING).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Set {
    /// The set has the parameters of this advertisement.
    ready: bool,
    /// It is on the air.
    enabled: bool,
    /// It was, and goes on when that is possible again.
    paused: bool,
    /// It is to be given to the controller anew when it goes on.
    anew: bool,
    /// The address it goes out under, with its type.
    own: Option<[u8; 7]>,
    /// When that address has been used for long enough, if it is a resolvable
    /// private one.
    until: Option<Deadline>,
    /// The TX power that the controller has chosen, in dBm.
    pub(super) power: Option<i8>,
}

impl Set {
    /// The controller has it on the air. After REMOVE_ADVERTISING for all,
    /// SET_ADVERTISING's set counts as enabled without being there (Linux
    /// `HCI_LE_ADV_0`).
    fn on_air(&self) -> bool {
        self.ready && self.enabled
    }

    fn address_is_old(&self) -> bool {
        self.until.is_some_and(|until| until.expired())
    }
}

/// Whether controller `index` advertises with sets.
pub(crate) fn used(index: u16) -> bool {
    facts::extended_advertising(index)
}

/// The advertising handle of `id`: its number, but for instance 1 of a
/// controller that has one set (Linux `hci_add_adv_instance`).
fn handle(index: u16, id: u8) -> u8 {
    match id {
        DIRECTED => 0,
        1 if instances::most(index) == 1 => 0,
        _ => id,
    }
}

/// Those that the set `handle` can be for.
fn sharers(index: u16, handle: u8) -> [u8; 3] {
    if handle != 0 {
        return [handle; 3];
    }
    let only = u8::from(instances::most(index) == 1);
    [GLOBAL, DIRECTED, only]
}

/// Whether SET_ADVERTISING has the set of instance `id` (Linux
/// `adv_overridden_by_global`).
pub(super) fn overridden(index: u16, id: u8) -> bool {
    id != GLOBAL && handle(index, id) == 0 && advertising_mode(index) != 0
}

fn get(index: u16, id: u8) -> Option<Set> {
    instances::with_set(index, id, |set| *set)
}

/// Whether the set of `id` counts as enabled.
pub(super) fn is_on(index: u16, id: u8) -> bool {
    get(index, id).is_some_and(|set| set.enabled)
}

/// Whether the set `handle` is on the air, for whomever.
fn handle_is_on(index: u16, handle: u8) -> bool {
    let mut ids = sharers(index, handle).into_iter();
    ids.any(|id| is_on(index, id))
}

/// SET_ADVERTISING if it is on, and the instances that userspace has made
/// in full and that have a set. A set left on the air by a SET_ADVERTISING
/// that was only recorded is not in use: a pause takes it off for good.
pub(crate) fn in_use(index: u16) -> Vec<u8> {
    let mut ids = Vec::new();
    if advertising_mode(index) != 0 {
        ids.push(GLOBAL);
    }
    ids.extend(instances::complete(index));
    ids.retain(|id| !overridden(index, *id));
    ids
}

// ── What the controller is told ─────────────────────────────────────

/// One command, for an instance, [`GLOBAL`] or [`DIRECTED`]. Data are put
/// together when it is their turn: by then the controller has said with
/// which TX power it sends them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    /// An opcode with its parameters.
    Command(u8, u16, Vec<u8>),
    /// The advertising data, with the settings bitmap.
    Data(u8, u32),
    /// The answer to a scan.
    Answer(u8),
}

impl Step {
    pub(crate) fn id(&self) -> u8 {
        match self {
            Self::Command(id, ..) | Self::Data(id, _) | Self::Answer(id) => *id,
        }
    }

    /// The command, unless its instance has gone, or its set has these data:
    /// they are sent when userspace has given others, and for the set 0 each
    /// time (Linux `hci_set_ext_adv_data_sync`,
    /// `hci_set_ext_scan_rsp_data_sync`).
    pub(crate) fn command(&self, index: u16) -> Option<(u16, Vec<u8>)> {
        let instance = instances::get(index, self.id());
        if instance.is_none() && !matches!(self.id(), GLOBAL | DIRECTED) {
            return None;
        }
        let has = |changed: fn(&Instance) -> bool| instance.as_ref().is_some_and(|i| !changed(i));
        let (opcode, data) = match self {
            Self::Command(_, opcode, params) => return Some((*opcode, params.clone())),
            Self::Data(..) if has(|i| i.data_changed) => return None,
            Self::Answer(_) if has(|i| i.scan_rsp_changed) => return None,
            Self::Data(_, settings) => (
                op::HCI_LE_SET_EXTENDED_ADVERTISING_DATA,
                instances::advertising_data(index, *settings, instance.as_ref()),
            ),
            Self::Answer(_) => (
                op::HCI_LE_SET_EXTENDED_SCAN_RESPONSE_DATA,
                instances::scan_response(index, instance.as_ref()),
            ),
        };
        let params = gap::ExtendedAdvertisingData {
            handle: handle(index, self.id()),
            operation: gap::AdvertisingDataOperation::Complete,
            fragment_preference: gap::FragmentPreference::MinimizeFragmentation,
            data: &data,
        };
        Some((opcode, params.encode()))
    }
}

/// Take the set of `id` off the air.
pub(crate) fn disable(index: u16, id: u8) -> Step {
    let params = gap::ExtendedAdvertisingEnable::disable_one(handle(index, id));
    Step::Command(
        id,
        op::HCI_LE_SET_EXTENDED_ADVERTISING_ENABLE,
        params.to_vec(),
    )
}

/// For how long `id` is to be on the air, in 10 ms, 0 for no end: the
/// controller ends it (Linux `hci_enable_ext_advertising_sync`).
fn duration(index: u16, id: u8) -> u16 {
    let seconds = instances::get(index, id).map_or(0, |i| i.timeout_s);
    seconds.saturating_mul(100)
}

/// Put `id` on the air as its set has it.
fn enable(index: u16, id: u8) -> Step {
    let set = (handle(index, id), duration(index, id), 0);
    let params = gap::ExtendedAdvertisingEnable {
        enable: true,
        sets: &[set],
    };
    Step::Command(
        id,
        op::HCI_LE_SET_EXTENDED_ADVERTISING_ENABLE,
        params.encode(),
    )
}

/// Remove the set of `id` from the controller.
pub(crate) fn remove_set(index: u16, id: u8) -> Step {
    let handle = handle(index, id);
    Step::Command(id, op::HCI_LE_REMOVE_ADVERTISING_SET, alloc::vec![handle])
}

/// The command that takes every set off the air for a moment, or puts those
/// back that were there, if any was.
pub(crate) fn switch(index: u16, on: bool) -> Option<(u16, Vec<u8>)> {
    let opcode = op::HCI_LE_SET_EXTENDED_ADVERTISING_ENABLE;
    if !on {
        let params = gap::ExtendedAdvertisingEnable::disable_all();
        return Some((opcode, params.to_vec()));
    }
    let mut ids = instances::ids(index);
    ids.extend([GLOBAL, DIRECTED]);
    ids.retain(|id| get(index, *id).is_some_and(|set| set.on_air()));
    let sets: Vec<(u8, u16, u8)> = ids
        .into_iter()
        .map(|id| (handle(index, id), duration(index, id), 0))
        .collect();
    let params = gap::ExtendedAdvertisingEnable {
        enable: true,
        sets: &sets,
    };
    (!sets.is_empty()).then(|| (opcode, params.encode()))
}

/// `address` as a random one.
fn random_address(address: [u8; 6]) -> [u8; 7] {
    let mut own = [1u8; 7];
    own[1..].copy_from_slice(&address);
    own
}

/// The address that `id` is to go out under (Linux
/// `hci_get_random_address`): with `private` the resolvable private one that
/// its set has, or a new one when that is old.
fn own_address(
    index: u16,
    id: u8,
    settings: u32,
    private: bool,
    connectable: bool,
    random: Random<'_>,
) -> Result<[u8; 7], u8> {
    if private {
        // SET_ADVERTISING shares its address with scans and calls.
        let held = get(index, id).filter(|_| id != GLOBAL);
        let held = held.filter(|set| set.until.is_some() && !set.address_is_old());
        if let Some(own) = held.and_then(|set| set.own) {
            return Ok(own);
        }
        let irk = local_irk(index).ok_or(STATUS_FAILED)?;
        let address = if id == GLOBAL {
            identity::own_rpa(index, &irk)
        } else {
            identity::generate_rpa(&irk)
        };
        return address.map(random_address).ok_or(STATUS_FAILED);
    }
    if !connectable {
        return random().map(random_address);
    }
    if let Some(address) = own_random_address(index, settings, false)? {
        return Ok(random_address(address));
    }
    let info = controller(index).ok_or(STATUS_INVALID_INDEX)?.info();
    let mut own = [0u8; 7];
    own[1..].copy_from_slice(&info.bd_addr);
    Ok(own)
}

/// Own_Address_Type for the address `own`, and what the Peer_Address
/// parameters are then for: the identity whose key the controller makes the
/// address with.
fn own_type(index: u16, own: &[u8; 7], private: bool) -> (gap::OwnAddressType, [u8; 7]) {
    let info = controller(index).map(|c| c.info()).unwrap_or_default();
    if own[0] == 0 {
        return (gap::OwnAddressType::Public, [0; 7]);
    }
    if !private || info.le_features[0] & LE_LL_PRIVACY == 0 {
        return (gap::OwnAddressType::Random, [0; 7]);
    }
    let identity = match static_identity(index) {
        Some(address) => random_address(address),
        None => {
            let mut public = [0u8; 7];
            public[1..].copy_from_slice(&info.bd_addr);
            public
        }
    };
    (gap::OwnAddressType::ResolvableRandom, identity)
}

/// `params` for the peer, or the identity, `peer`, and then the address
/// `own` if the set has another.
fn configure(
    index: u16,
    id: u8,
    mut params: gap::ExtendedAdvertisingParameters,
    peer: &[u8; 7],
    own: &[u8; 7],
) -> (Step, Option<Step>) {
    params.handle = handle(index, id);
    params.peer_address_type = if peer[0] == 0 {
        gap::PeerAddressType::Public
    } else {
        gap::PeerAddressType::Random
    };
    params.peer_address.copy_from_slice(&peer[1..]);
    let configured = Step::Command(
        id,
        op::HCI_LE_SET_EXTENDED_ADVERTISING_PARAMETERS,
        params.encode().to_vec(),
    );
    let held = get(index, id).and_then(|set| set.own);
    let mut address = [0u8; 6];
    address.copy_from_slice(&own[1..]);
    let given = (own[0] == 1 && held != Some(*own)).then(|| {
        let params = gap::AdvertisingSetRandomAddress {
            handle: params.handle,
            address,
        };
        Step::Command(
            id,
            op::HCI_LE_SET_ADVERTISING_SET_RANDOM_ADDRESS,
            params.encode().to_vec(),
        )
    });
    (configured, given)
}

/// The commands that ready the set of `id` with `settings`, off the air
/// (Linux `hci_setup_ext_adv_instance_sync`).
pub(super) fn set_up(
    index: u16,
    id: u8,
    settings: u32,
    air: OnAir,
    random: Random<'_>,
) -> Result<Vec<Step>, u8> {
    let instance = instances::get(index, id);
    if instance.is_none() && id != GLOBAL {
        return Err(STATUS_INVALID_PARAMS);
    }
    let info = controller(index).ok_or(STATUS_INVALID_INDEX)?.info();
    let flags = match &instance {
        Some(instance) => instance.flags,
        None => instances::global_flags(index, settings),
    };
    let connectable =
        flags & instances::FLAG_CONNECTABLE != 0 || settings & SETTING_CONNECTABLE != 0;
    if !allowed(&info.le_states, air, connectable) {
        return Err(STATUS_REJECTED);
    }
    let private = uses_private_address(index, settings, flags);
    let own = own_address(index, id, settings, private, connectable, random)?;
    let (own_address_type, peer) = own_type(index, &own, private);
    let (least, greatest) = instance
        .as_ref()
        .map_or(super::advertise::INTERVALS, |i| i.intervals);
    let (primary_phy, secondary_phy) = if flags & instances::FLAG_SEC_2M != 0 {
        (gap::LePhy::OneM, gap::LePhy::TwoM)
    } else if flags & instances::FLAG_SEC_CODED != 0 {
        (gap::LePhy::Coded, gap::LePhy::Coded)
    } else {
        (gap::LePhy::OneM, gap::LePhy::OneM)
    };
    let params = gap::ExtendedAdvertisingParameters {
        event_properties: properties(flags, connectable, instance.as_ref()),
        primary_interval_min: least,
        primary_interval_max: greatest,
        own_address_type,
        tx_power: instance
            .as_ref()
            .map_or(gap::EXT_ADV_TX_POWER_NO_PREFERENCE, |i| i.tx_power),
        primary_phy,
        secondary_phy,
        ..gap::ExtendedAdvertisingParameters::default()
    };
    let (configured, given) = configure(index, id, params, &peer, &own);
    let mut steps = Vec::with_capacity(6);
    if handle_is_on(index, handle(index, id)) {
        steps.push(disable(index, id));
    }
    steps.extend([configured, Step::Data(id, settings)]);
    steps.extend(given);
    Ok(steps)
}

/// Advertising_Event_Properties: PDUs from before Bluetooth 5, unless the
/// flags name a secondary PHY.
fn properties(flags: u32, connectable: bool, instance: Option<&Instance>) -> u16 {
    let secondary = flags & instances::FLAG_SEC_MASK != 0;
    let scannable =
        instance.is_none_or(Instance::is_scannable) || flags & instances::PARAM_SCAN_RSP != 0;
    let kind = match (connectable, scannable) {
        (true, _) if secondary => gap::ADV_PROP_CONNECTABLE,
        (true, _) => gap::ADV_PROP_CONNECTABLE | gap::ADV_PROP_SCANNABLE,
        (false, true) => gap::ADV_PROP_SCANNABLE,
        (false, false) => 0,
    };
    if secondary {
        kind
    } else {
        kind | gap::ADV_PROP_USE_LEGACY_PDUS
    }
}

/// The commands that put `id` on the air with `settings` (Linux
/// `hci_start_ext_adv_sync`).
fn start(
    index: u16,
    id: u8,
    settings: u32,
    air: OnAir,
    random: Random<'_>,
) -> Result<Vec<Step>, u8> {
    let mut steps = set_up(index, id, settings, air, random)?;
    steps.extend([Step::Answer(id), enable(index, id)]);
    Ok(steps)
}

/// The commands that have `id` on the air again after a link or a call, as its
/// set has it, or made anew after a directed advertisement and when its
/// address is over ([`address_over`]). None when that is nothing to be
/// advertised.
pub(crate) fn go_on(
    index: u16,
    id: u8,
    settings: u32,
    air: OnAir,
    random: Random<'_>,
) -> Result<Vec<Step>, u8> {
    // With one set instance 1 has it when SET_ADVERTISING does not.
    let id = match id {
        GLOBAL if advertising_mode(index) == 0 && instances::most(index) == 1 => 1,
        id => id,
    };
    if !in_use(index).contains(&id) {
        return Ok(Vec::new());
    }
    let set = get(index, id).unwrap_or_default();
    // The set 0 that was removed with all the others stays away until
    // SET_ADVERTISING or its settings change (Linux
    // `hci_resume_advertising_sync`).
    let removed = !set.ready && (set.enabled || set.paused);
    if !removed && (!set.ready || set.anew) {
        return start(index, id, settings, air, random);
    }
    if set.enabled {
        return Ok(Vec::new());
    }
    Ok(alloc::vec![enable(index, id)])
}

/// The commands that ask `peer` to connect, under the address `own` of the
/// type `kind` (Linux `hci_le_ext_directed_advertising_sync`). The set 0 is
/// made anew, and gets the data of SET_ADVERTISING with `settings` after its
/// parameters. Every set makes way for that; the instances are [`paused`].
pub(crate) fn directed(
    index: u16,
    settings: u32,
    own: &[u8; 7],
    kind: gap::OwnAddressType,
    peer: &[u8; 7],
) -> Vec<Step> {
    let mut steps = Vec::with_capacity(6);
    // Every set that is on the air makes way, in use or not.
    let ids = instances::ids(index).into_iter().chain([GLOBAL, DIRECTED]);
    let mut sets = ids.filter_map(|id| get(index, id));
    if sets.any(|set| set.on_air()) {
        let off = gap::ExtendedAdvertisingEnable::disable_all();
        steps.push(Step::Command(
            DIRECTED,
            op::HCI_LE_SET_EXTENDED_ADVERTISING_ENABLE,
            off.to_vec(),
        ));
        pause(index);
    }
    let mut holders = sharers(index, 0).into_iter();
    if holders.any(|id| get(index, id).is_some_and(|set| set.ready)) {
        steps.push(remove_set(index, DIRECTED));
        // The address goes with it.
        let _ = instances::with_set(index, DIRECTED, |set| set.own = None);
    }
    let params = gap::ExtendedAdvertisingParameters {
        event_properties: gap::ADV_PROP_CONNECTABLE
            | gap::ADV_PROP_DIRECTED
            | gap::ADV_PROP_USE_LEGACY_PDUS,
        // Linux leaves them 0.
        primary_interval_min: 0,
        primary_interval_max: 0,
        own_address_type: kind,
        ..gap::ExtendedAdvertisingParameters::default()
    };
    let (configured, given) = configure(index, DIRECTED, params, peer, own);
    steps.extend([configured, Step::Data(DIRECTED, settings)]);
    steps.extend(given);
    steps.push(enable(index, DIRECTED));
    steps
}

// ── What the controller has done ────────────────────────────────────

/// The controller has carried out `opcode` with `params` for `id`, and has
/// answered `ret`, whose first octet is the status.
pub(crate) fn done(index: u16, id: u8, opcode: u16, params: &[u8], ret: &[u8]) {
    let ids = sharers(index, handle(index, id));
    match opcode {
        op::HCI_LE_SET_EXTENDED_ADVERTISING_PARAMETERS => {
            for other in ids.into_iter().filter(|other| *other != id) {
                forget(index, other);
            }
            let public = params.get(10) == Some(&(gap::OwnAddressType::Public as u8));
            let mut address = [0u8; 7];
            if let Some(controller) = controller(index) {
                address[1..].copy_from_slice(&controller.info().bd_addr);
            }
            let _ = instances::with_set(index, id, |set| {
                set.ready = true;
                set.anew = false;
                set.power = ret.get(1).map(|power| *power as i8);
                if public {
                    set.own = Some(address);
                    set.until = None;
                }
            });
        }
        op::HCI_LE_SET_ADVERTISING_SET_RANDOM_ADDRESS => {
            let Some(address) = params.get(1..).and_then(|a| a.first_chunk::<6>()) else {
                return;
            };
            let own = random_address(*address);
            let until = identity::is_rpa(&own).then(|| identity::rpa_until(index));
            let _ = instances::with_set(index, id, |set| {
                set.own = Some(own);
                set.until = until;
            });
        }
        op::HCI_LE_SET_EXTENDED_ADVERTISING_DATA => {
            return instances::data_given(index, id, false);
        }
        op::HCI_LE_SET_EXTENDED_SCAN_RESPONSE_DATA => {
            return instances::data_given(index, id, true);
        }
        op::HCI_LE_SET_EXTENDED_ADVERTISING_ENABLE => {
            let on = params.first() == Some(&1);
            for other in ids {
                let _ = instances::with_set(index, other, |set| {
                    set.enabled = on && other == id;
                    set.paused = false;
                });
            }
            if on {
                instances::set_current(index, id);
            }
        }
        op::HCI_LE_REMOVE_ADVERTISING_SET => {
            for other in ids {
                forget(index, other);
            }
        }
        _ => return,
    }
    refresh(index);
}

/// Record whether anything is on the air, and under which address.
fn refresh(index: u16) {
    let mut ids = instances::ids(index);
    ids.extend([GLOBAL, DIRECTED]);
    let mut sets = ids.into_iter().filter_map(|id| get(index, id));
    let on_air = sets.find(Set::on_air);
    identity::set_advertised(index, on_air.map(|set| set.own.unwrap_or_default()));
}

/// The controller has been reset, or has none of the sets any more.
pub(super) fn reset(index: u16) {
    let mut ids = instances::ids(index);
    ids.extend([GLOBAL, DIRECTED]);
    for id in ids {
        let _ = instances::with_set(index, id, |set| *set = Set::default());
    }
    if used(index) {
        identity::set_advertised(index, None);
    }
}

/// It is not known what the controller has for `id`.
pub(crate) fn forget(index: u16, id: u8) {
    let _ = instances::with_set(index, id, |set| *set = Set::default());
    refresh(index);
}

/// The step that has the set of `id` show the flags of `settings`, if the
/// controller has been given that set (Linux `hci_update_adv_data_sync`).
pub(crate) fn new_flags(index: u16, id: u8, settings: u32) -> Option<Step> {
    let known = get(index, id).is_some_and(|set| set.ready || set.enabled);
    known.then_some(Step::Data(id, settings))
}

/// The set of `id` is to be given to the controller anew when it goes on.
pub(crate) fn begin_anew(index: u16, id: u8) {
    let _ = instances::with_set(index, id, |set| set.anew = true);
}

/// The advertisement `id` has ended without a command.
pub(crate) fn ended(index: u16, id: u8) {
    let _ = instances::with_set(index, id, |set| set.enabled = false);
    refresh(index);
}

/// Every set goes off the air, and those in use until [`paused`] asks for
/// them.
pub(crate) fn pause(index: u16) {
    let goes_on = in_use(index);
    let mut ids = instances::ids(index);
    ids.push(GLOBAL);
    for id in ids {
        let _ = instances::with_set(index, id, |set| {
            set.paused |= core::mem::take(&mut set.enabled) && goes_on.contains(&id);
        });
    }
    ended(index, DIRECTED);
}

/// Those that [`pause`] has taken off the air.
pub(crate) fn paused(index: u16) -> Vec<u8> {
    let mut ids = in_use(index);
    ids.retain(|id| get(index, *id).is_some_and(|set| set.paused));
    ids
}

/// The controller has refused `opcode` for `id`, which begins anew the next
/// time if it was not to go on the air yet. An instance that cannot go on after
/// a pause is removed (Linux `hci_resume_advertising_sync`): the command for
/// that.
pub(crate) fn refused(index: u16, id: u8, opcode: u16) -> Option<Step> {
    let set = get(index, id)?;
    if opcode != op::HCI_LE_SET_EXTENDED_ADVERTISING_ENABLE {
        if !set.enabled {
            forget(index, id);
        }
        return None;
    }
    if id == GLOBAL {
        let _ = instances::with_set(index, id, |set| set.paused = false);
    }
    let goes = set.paused && !matches!(id, GLOBAL | DIRECTED);
    goes.then(|| remove_set(index, id))
}

/// Whose advertisement the set `handle` was, now that it has ended (Linux
/// `hci_le_ext_adv_owner`), and the address of that. None for a set that is
/// not of this module.
pub(crate) fn owner(index: u16, handle: u8) -> Option<(u8, Option<[u8; 7]>)> {
    let mut ids = sharers(index, handle).into_iter();
    let id = ids.find(|id| is_on(index, *id)).unwrap_or(handle);
    let set = get(index, id).filter(|set| set.ready)?;
    Some((id, set.own))
}

/// Whether a peer is being asked to connect.
pub(crate) fn asks(index: u16) -> bool {
    is_on(index, DIRECTED)
}

// ── Private addresses ───────────────────────────────────────────────

/// When [`address_over`] is to be asked: while SET_ADVERTISING is on, once the
/// time of this side's address is over. An instance has a new address when it
/// is given to the controller anew for another reason (Linux `rpa_expired`).
pub(crate) fn next_change(index: u16) -> Option<Deadline> {
    identity::rpa_timer(index).filter(|_| advertising_mode(index) != 0)
}

/// That time is over: the advertisement that was put on the air last begins
/// anew, and has another address if its own is old (Linux
/// `rpa_expired_sync`).
pub(crate) fn address_over(index: u16) -> u8 {
    identity::clear_rpa_timer(index);
    let id = instances::current(index);
    begin_anew(index, id);
    id
}

/// No address is used any longer (Linux
/// `hci_adv_instances_set_rpa_expired`).
pub(crate) fn expire_addresses(index: u16) {
    for id in in_use(index) {
        let _ = instances::with_set(index, id, |set| {
            set.until = set.until.map(|_| Deadline::after_ns(0));
        });
    }
}

// ── mgmt ────────────────────────────────────────────────────────────

/// Have the controller carry out `steps`, one after the other.
pub(super) fn run(index: u16, steps: Vec<Step>) -> Result<(), u8> {
    for step in steps {
        let Some((opcode, params)) = step.command(index) else {
            continue;
        };
        match issue(index, opcode, &params) {
            Ok(ret) => done(index, step.id(), opcode, &params, &ret),
            Err(status) => {
                let _ = refused(index, step.id(), opcode);
                return Err(status);
            }
        }
    }
    // The pump changes a private address when its time has run out.
    crate::pump::kick(index as usize);
    Ok(())
}

/// Take the set of `id` off the air if it is there.
pub(super) fn take_off(index: u16, id: u8) -> Result<(), u8> {
    if !handle_is_on(index, handle(index, id)) {
        return Ok(());
    }
    run(index, alloc::vec![disable(index, id)])
}

/// Put `id` on the air with `settings`. What it was before does not stay
/// there when that is not possible.
pub(super) fn apply(index: u16, id: u8, settings: u32) -> Result<(), u8> {
    let air = crate::pump::on_air(index as usize);
    let steps = start(index, id, settings, air, &|| generate_non_resolvable(index));
    match steps {
        Ok(steps) => run(index, steps),
        Err(status) => {
            let _ = take_off(index, id);
            Err(status)
        }
    }
}

/// Ready the set of instance `id`, off the air, and return the TX power (Linux
/// `add_ext_adv_params_sync`).
pub(super) fn prepare(index: u16, id: u8, settings: u32) -> Result<i8, u8> {
    let air = crate::pump::on_air(index as usize);
    let random = || generate_non_resolvable(index);
    run(index, set_up(index, id, settings, air, &random)?)?;
    let power = get(index, id).and_then(|set| set.power);
    Ok(power.unwrap_or(gap::EXT_ADV_TX_POWER_NO_PREFERENCE))
}

/// Instance `id` has its data now: put it on the air (Linux
/// `add_ext_adv_data_sync`).
pub(super) fn complete(index: u16, id: u8, settings: u32) -> Result<(), u8> {
    let Some(set) = get(index, id).filter(|set| set.ready) else {
        return apply(index, id, settings);
    };
    let mut steps = alloc::vec![Step::Data(id, settings), Step::Answer(id)];
    if !set.enabled {
        steps.push(enable(index, id));
    }
    run(index, steps)
}

/// SET_ADVERTISING was switched, on or off (Linux `set_adv_sync`,
/// `set_advertising_complete`). The instances have sets of their own, and
/// those that are not on the air are put there when it is off.
pub(super) fn switch_global(index: u16, settings: u32) -> Result<(), u8> {
    if advertising_mode(index) != 0 {
        instances::set_current(index, GLOBAL);
        return apply(index, GLOBAL, settings);
    }
    if is_on(index, GLOBAL) {
        run(index, alloc::vec![disable(index, GLOBAL)])?;
    }
    let mut ids = in_use(index);
    ids.sort_unstable();
    for id in ids {
        if !is_on(index, id) {
            let _ = apply(index, id, settings);
        }
    }
    Ok(())
}

/// SET_CONNECTABLE has changed the settings to `settings`: the advertisement
/// that was put on the air last goes out anew, and the others have their
/// parameters until they do (Linux `hci_update_connectable_sync`). Without one,
/// as after its removal, that is the set 0.
pub(super) fn apply_current(index: u16, settings: u32) -> Result<(), u8> {
    let id = instances::current(index);
    if settings & SETTING_BREDR == 0 {
        // The Flags have changed with it.
        let _ = show_flags(index, id, settings);
    }
    apply(index, id, settings)
}

/// The Flags have changed: `id` shows those of `settings` (Linux
/// `hci_update_adv_data_sync`).
pub(super) fn show_flags(index: u16, id: u8, settings: u32) -> Result<(), u8> {
    let step = new_flags(index, id, settings);
    run(index, step.into_iter().collect())
}

/// The name has changed: with SET_ADVERTISING on the answer to a scan of what
/// was put on the air last shows it (Linux `set_name_sync`).
pub(super) fn show_name(index: u16) {
    let id = instances::current(index);
    if advertising_mode(index) != 0 && get(index, id).is_some_and(|set| set.ready) {
        let _ = run(index, alloc::vec![Step::Answer(id)]);
    }
}

/// The controller was powered on (Linux `hci_powered_update_adv_sync`): with
/// SET_ADVERTISING and instances it is the latter that are advertised. One
/// that is refused keeps none of the others off the air.
pub(super) fn power_on(index: u16, settings: u32) {
    let mut ids = in_use(index);
    if instances::any(index) {
        ids.retain(|id| *id != GLOBAL);
    }
    for id in ids {
        let _ = apply(index, id, settings);
    }
}

/// Remove instance `id` from the controller (Linux
/// `hci_remove_ext_adv_instance_sync`), or every set with 0. SET_ADVERTISING's
/// goes with these, while that stays on and counts as advertised (Linux
/// `hci_clear_adv_sets_sync`).
pub(super) fn remove(index: u16, id: u8) -> Result<(), u8> {
    if id == 0 {
        let global = is_on(index, GLOBAL);
        clear(index)?;
        if advertising_mode(index) != 0 {
            let _ = instances::with_set(index, GLOBAL, |set| set.enabled = global);
        }
        return Ok(());
    }
    if !overridden(index, id) && get(index, id).is_some_and(|set| set.ready) {
        take_off(index, id)?;
        run(index, alloc::vec![remove_set(index, id)])?;
    }
    // Without an instance and SET_ADVERTISING nothing is advertised (Linux
    // `remove_advertising_sync`).
    let last = instances::ids(index).iter().all(|held| *held == id);
    if last && advertising_mode(index) == 0 {
        take_off(index, GLOBAL)?;
    }
    Ok(())
}

/// Take everything off the air, and remove every set from the controller
/// (Linux `hci_clear_adv_sets_sync`).
pub(super) fn clear(index: u16) -> Result<(), u8> {
    let mut ids = instances::ids(index);
    ids.push(GLOBAL);
    ids.push(DIRECTED);
    if !ids
        .into_iter()
        .any(|id| get(index, id).is_some_and(|set| set.ready))
    {
        return Ok(());
    }
    let off = gap::ExtendedAdvertisingEnable::disable_all();
    issue(index, op::HCI_LE_SET_EXTENDED_ADVERTISING_ENABLE, &off)?;
    issue(index, op::HCI_LE_CLEAR_ADVERTISING_SETS, &[])?;
    reset(index);
    Ok(())
}
