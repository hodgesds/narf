// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The advertising instances of ADD_ADVERTISING, or of ADD_EXT_ADV_PARAMS and
//! ADD_EXT_ADV_DATA (Linux v7.4 `mgmt.c`, `hci_core.c`, `eir.c`). They take
//! turns on the air, each for its duration, until its timeout is used up
//! (`hci_schedule_adv_instance_sync`). SET_ADVERTISING comes before them.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use narf_filesystem::bluetooth::{publish_mgmt_event, MgmtSocket};
use narf_lib::sync::IrqSafeSpinLock;
use narf_time::Deadline;

use super::{
    adv_flags, advertise, advertising_mode, appearance, apply_advertising_with, cmd_complete,
    cmd_status, controller, current_settings, facts, frame, publish_but, EV_ADVERTISING_ADDED,
    EV_ADVERTISING_REMOVED, OP_ADD_ADVERTISING, OP_ADD_EXT_ADV_DATA, OP_ADD_EXT_ADV_PARAMS,
    OP_GET_ADV_SIZE_INFO, OP_READ_ADV_FEATURES, OP_REMOVE_ADVERTISING, SETTING_LE, SETTING_POWERED,
    STATUS_FAILED, STATUS_INVALID_INDEX, STATUS_INVALID_PARAMS, STATUS_REJECTED, STATUS_SUCCESS,
};
use crate::gap::{
    append_record, AD_APPEARANCE, AD_COMPLETE_LOCAL_NAME, AD_FLAGS, AD_SHORTENED_LOCAL_NAME,
    AD_TX_POWER_LEVEL, EXT_ADV_TX_POWER_NO_PREFERENCE,
};

/// `MGMT_ADV_FLAG_*` and `MGMT_ADV_PARAM_*` (mgmt.h).
pub(super) const FLAG_CONNECTABLE: u32 = 1 << 0;
pub(super) const FLAG_DISCOV: u32 = 1 << 1;
const FLAG_LIMITED_DISCOV: u32 = 1 << 2;
const FLAG_MANAGED_FLAGS: u32 = 1 << 3;
const FLAG_TX_POWER: u32 = 1 << 4;
pub(super) const FLAG_APPEARANCE: u32 = 1 << 5;
pub(super) const FLAG_LOCAL_NAME: u32 = 1 << 6;
const PARAM_DURATION: u32 = 1 << 12;
const PARAM_TIMEOUT: u32 = 1 << 13;
const PARAM_INTERVALS: u32 = 1 << 14;
const PARAM_TX_POWER: u32 = 1 << 15;
const PARAM_SCAN_RSP: u32 = 1 << 16;

/// How long an instance without a duration of its own is on the air at a
/// time, in seconds (Linux `HCI_DEFAULT_ADV_DURATION`).
const DEFAULT_DURATION: u16 = 2;

/// How many instances there may be (Linux `HCI_MAX_ADV_INSTANCES`).
const MAX_INSTANCES: u8 = 5;

/// The octets of advertising data and of a scan response (Linux
/// `HCI_MAX_AD_LENGTH`).
const MAX_DATA: usize = 31;

/// The octets of a name that is not cut (Linux `HCI_MAX_SHORT_NAME_LENGTH`).
const SHORT_NAME: usize = 10;

/// The Flags of advertising data: limited and general discoverable.
const AD_LIMITED: u8 = 0x01;
const AD_GENERAL: u8 = 0x02;

/// One instance (Linux `struct adv_info`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Instance {
    pub(super) id: u8,
    pub(super) flags: u32,
    data: Vec<u8>,
    scan_rsp: Vec<u8>,
    /// The least and the greatest interval, in 0.625 ms.
    pub(super) intervals: (u32, u32),
    duration_s: u16,
    /// 0 for no end. What is left of it is used up turn by turn.
    timeout_s: u16,
    remaining_s: u16,
    /// Userspace has not been answered that it is there.
    pending: bool,
}

impl Instance {
    /// Whether a scan of it is answered (Linux
    /// `hci_adv_instance_is_scannable`).
    pub(super) fn is_scannable(&self) -> bool {
        self.flags & (FLAG_APPEARANCE | FLAG_LOCAL_NAME) != 0 || !self.scan_rsp.is_empty()
    }
}

/// The instances of one controller.
#[derive(Debug, Default)]
struct Instances {
    /// The newest one first.
    list: Vec<Instance>,
    /// Whose turn it is, 0 for nobody's (Linux `cur_adv_instance`).
    current: u8,
    /// When that ends (Linux `adv_instance_expire`).
    turn: Option<Deadline>,
}

impl Instances {
    fn find(&self, id: u8) -> Option<&Instance> {
        self.list.iter().find(|i| i.id == id)
    }

    /// The one after `id`, and the first after the last (Linux
    /// `hci_get_next_instance`).
    fn after(&self, id: u8) -> Option<u8> {
        let pos = self.list.iter().position(|i| i.id == id)?;
        Some(self.list[(pos + 1) % self.list.len()].id)
    }

    /// `id` is on the air from now on, for its duration or what is left of
    /// its time.
    fn give_turn(&mut self, id: u8) {
        let Some(instance) = self.list.iter_mut().find(|i| i.id == id) else {
            return;
        };
        let mut seconds = instance.duration_s;
        if instance.timeout_s != 0 {
            seconds = seconds.min(instance.remaining_s);
            instance.remaining_s -= seconds;
        }
        self.current = id;
        self.turn = Some(Deadline::after_ms(u64::from(seconds) * 1000));
    }

    fn remove(&mut self, id: u8) {
        self.list.retain(|i| i.id != id);
        if self.current == id {
            self.current = 0;
            self.turn = None;
        }
    }
}

static INSTANCES: IrqSafeSpinLock<BTreeMap<u16, Instances>> = IrqSafeSpinLock::new(BTreeMap::new());

fn with<R>(index: u16, f: impl FnOnce(&mut Instances) -> R) -> R {
    f(INSTANCES.lock().entry(index).or_default())
}

/// Whether there is an instance.
pub(super) fn any(index: u16) -> bool {
    with(index, |s| !s.list.is_empty())
}

/// The instances of controller `index`, the newest one first.
pub(super) fn ids(index: u16) -> Vec<u8> {
    with(index, |s| s.list.iter().map(|i| i.id).collect())
}

/// Whose turn it is, 0 for nobody's.
pub(crate) fn current(index: u16) -> u8 {
    with(index, |s| s.current)
}

/// The instance to be advertised: the one that has its turn, or the newest
/// one, which gets it.
pub(super) fn on_turn(index: u16) -> Option<Instance> {
    with(index, |s| {
        if s.turn.is_none() {
            let first = s.list.first()?.id;
            let id = s.find(s.current).map_or(first, |i| i.id);
            s.give_turn(id);
        }
        s.find(s.current).cloned()
    })
}

/// When the turn of an instance ends, if one has it.
pub(crate) fn next_turn(index: u16) -> Option<Deadline> {
    with(index, |s| s.turn)
}

/// Nobody has a turn while the advertising pauses, or SET_ADVERTISING is on.
/// The one that had it is the next to get it.
pub(crate) fn pause_turns(index: u16) {
    with(index, |s| s.turn = None);
}

/// Nobody has had a turn: SET_ADVERTISING was on, or the controller off.
pub(super) fn restart_turns(index: u16) {
    with(index, |s| {
        s.turn = None;
        s.current = 0;
    });
}

/// A link that came of `id` has ended, which goes on (Linux
/// `hci_disconn_complete_evt`).
pub(crate) fn go_on_with(index: u16, id: u8) {
    with(index, |s| {
        if s.find(id).is_some() {
            s.current = id;
        }
    });
}

/// The turn is over (Linux `adv_timeout_expire`): the next one has it, and an
/// instance whose time is used up goes, of which every mgmt socket is told.
/// True when something else is to be on the air.
pub(crate) fn end_turn(index: u16) -> bool {
    let (changes, gone) = with(index, |s| {
        s.turn = None;
        let id = s.current;
        let next = s.after(id);
        let is_over = |i: &Instance| i.timeout_s != 0 && i.remaining_s == 0;
        let gone = s.find(id).is_some_and(is_over);
        if gone {
            s.remove(id);
        }
        if let Some(next) = next.filter(|n| !gone || *n != id) {
            s.give_turn(next);
        }
        (gone || next.is_some_and(|n| n != id), gone.then_some(id))
    });
    if let Some(id) = gone {
        publish_mgmt_event(&frame(EV_ADVERTISING_REMOVED, index, &[id]));
    }
    changes
}

/// The controller is powered off: the instances with a timeout go, each with
/// an ADVERTISING_REMOVED, and the others are advertised after the next
/// power-on (Linux `hci_clear_adv_sync`).
pub(super) fn power_off(index: u16) {
    remove_where(index, |i| i.timeout_s != 0);
    restart_turns(index);
}

/// LE is switched off, and no instance stays (Linux `set_le_sync`).
pub(super) fn remove_all(index: u16) {
    remove_where(index, |_| true);
}

fn remove_where(index: u16, goes: impl Fn(&Instance) -> bool) {
    let gone: Vec<u8> = with(index, |s| {
        let gone: Vec<u8> = s.list.iter().filter(|i| goes(i)).map(|i| i.id).collect();
        for id in &gone {
            s.remove(*id);
        }
        gone
    });
    for id in gone {
        publish_mgmt_event(&frame(EV_ADVERTISING_REMOVED, index, &[id]));
    }
}

/// Forget the controller.
pub(super) fn forget(index: u16) {
    INSTANCES.lock().remove(&index);
}

/// Test-only: forget all controllers.
pub(super) fn __test_reset() {
    INSTANCES.lock().clear();
}

/// Test-only: an instance without data, which is on the air for `timeout_s`.
#[cfg(any(test, feature = "kernel-test"))]
pub(super) fn __test_add(index: u16, id: u8, timeout_s: u16) {
    let instance = Instance {
        id,
        flags: 0,
        data: Vec::new(),
        scan_rsp: Vec::new(),
        intervals: advertise::INTERVALS,
        duration_s: DEFAULT_DURATION,
        timeout_s,
        remaining_s: timeout_s,
        pending: false,
    };
    with(index, |s| s.list.insert(0, instance));
}

/// Test-only: the turn of the moment is over.
#[cfg(any(test, feature = "kernel-test"))]
pub(crate) fn __test_expire_turn(index: u16) {
    with(index, |s| s.turn = s.turn.map(|_| Deadline::after_ms(0)));
}

// ── What is advertised ──────────────────────────────────────────────

/// Append the name (Linux `eir_append_local_name`): whole if it is short, else
/// the short name, else the start of it.
fn append_name(index: u16, out: &mut Vec<u8>) {
    let Some(info) = controller(index).map(|c| c.info()) else {
        return;
    };
    if MAX_DATA - out.len().min(MAX_DATA) < SHORT_NAME + 2 {
        return;
    }
    let significant = |name: &[u8]| name.iter().position(|b| *b == 0).unwrap_or(name.len());
    let whole = significant(&info.local_name);
    let short = significant(&info.short_name);
    if (1..=SHORT_NAME).contains(&whole) {
        append_record(out, AD_COMPLETE_LOCAL_NAME, &info.local_name[..whole]);
    } else if short > 0 {
        append_record(out, AD_SHORTENED_LOCAL_NAME, &info.short_name[..short]);
    } else if whole > 0 {
        append_record(out, AD_SHORTENED_LOCAL_NAME, &info.local_name[..SHORT_NAME]);
    }
}

/// Whether `data` has a record of the type `kind` (Linux `eir_get_data`).
fn has_record(data: &[u8], kind: u8) -> bool {
    let mut rest = data;
    while let [len, found, ..] = *rest {
        if len == 0 {
            return false;
        }
        if found == kind {
            return usize::from(len) < rest.len();
        }
        rest = rest.get(1 + usize::from(len)..).unwrap_or_default();
    }
    false
}

/// The advertising data of `instance`, or those of SET_ADVERTISING (Linux
/// `eir_create_adv_data`).
pub(super) fn advertising_data(index: u16, settings: u32, instance: Option<&Instance>) -> Vec<u8> {
    let own: &[u8] = instance.map_or(&[][..], |i| i.data.as_slice());
    let global = adv_flags(settings);
    // SET_ADVERTISING manages the flags and the TX power, and shows whether
    // this side is discoverable.
    let wants = match instance {
        Some(i) => i.flags,
        None if global & AD_GENERAL != 0 => FLAG_TX_POWER | FLAG_MANAGED_FLAGS | FLAG_DISCOV,
        None => FLAG_TX_POWER | FLAG_MANAGED_FLAGS,
    };
    let mut out = Vec::with_capacity(MAX_DATA);
    if !has_record(own, AD_FLAGS) {
        let mut flags = global & !AD_GENERAL;
        if wants & FLAG_DISCOV != 0 {
            flags |= AD_GENERAL;
        }
        if wants & FLAG_LIMITED_DISCOV != 0 {
            flags |= AD_LIMITED;
        }
        if flags == 0 && wants & FLAG_MANAGED_FLAGS != 0 {
            flags = global;
        }
        if flags != 0 && 3 + own.len() <= MAX_DATA {
            append_record(&mut out, AD_FLAGS, &[flags]);
        }
    }
    out.extend_from_slice(own);
    let power = facts::known(index).map_or(EXT_ADV_TX_POWER_NO_PREFERENCE, |f| f.adv_tx_power);
    if wants & FLAG_TX_POWER != 0
        && power != EXT_ADV_TX_POWER_NO_PREFERENCE
        && out.len() + 3 <= MAX_DATA
    {
        append_record(&mut out, AD_TX_POWER_LEVEL, &[power as u8]);
    }
    out
}

/// The answer to a scan of `instance`, or of what SET_ADVERTISING advertises
/// (Linux `eir_create_scan_rsp`).
pub(super) fn scan_response(index: u16, instance: Option<&Instance>) -> Vec<u8> {
    let wants = instance.map_or(FLAG_APPEARANCE | FLAG_LOCAL_NAME, |i| i.flags);
    let mut out = Vec::with_capacity(MAX_DATA);
    let shown = appearance(index);
    if wants & FLAG_APPEARANCE != 0 && shown != 0 {
        append_record(&mut out, AD_APPEARANCE, &shown.to_le_bytes());
    }
    out.extend_from_slice(instance.map_or(&[][..], |i| i.scan_rsp.as_slice()));
    if wants & FLAG_LOCAL_NAME != 0 {
        append_name(index, &mut out);
    }
    out
}

// ── The commands of mgmt ────────────────────────────────────────────

/// What ADD_ADVERTISING may ask of controller `index` (Linux
/// `get_supported_adv_flags`).
fn supported_flags(index: u16) -> u32 {
    let mut flags = FLAG_CONNECTABLE
        | FLAG_DISCOV
        | FLAG_LIMITED_DISCOV
        | FLAG_MANAGED_FLAGS
        | FLAG_APPEARANCE
        | FLAG_LOCAL_NAME
        | PARAM_DURATION
        | PARAM_TIMEOUT
        | PARAM_INTERVALS
        | PARAM_TX_POWER
        | PARAM_SCAN_RSP;
    if facts::learn(index).adv_tx_power != EXT_ADV_TX_POWER_NO_PREFERENCE {
        flags |= FLAG_TX_POWER;
    }
    flags
}

/// The octets left for userspace next to the records that `flags` asks for,
/// in the advertising data or the scan response (Linux `tlv_data_max_len`).
fn room_for_data(index: u16, flags: u32, advertising: bool) -> u8 {
    let mut left = MAX_DATA;
    if advertising {
        if flags & (FLAG_DISCOV | FLAG_LIMITED_DISCOV | FLAG_MANAGED_FLAGS) != 0 {
            left -= 3;
        }
        if flags & FLAG_TX_POWER != 0 {
            left -= 3;
        }
    } else {
        if flags & FLAG_LOCAL_NAME != 0 {
            let mut name = Vec::with_capacity(SHORT_NAME + 2);
            append_name(index, &mut name);
            left -= name.len();
        }
        if flags & FLAG_APPEARANCE != 0 {
            left -= 4;
        }
    }
    left as u8
}

/// Whether userspace may give `data`: it fits, is made of whole records, and
/// has none that `flags` leaves to this side (Linux `tlv_data_is_valid`).
fn data_is_valid(index: u16, flags: u32, data: &[u8], advertising: bool) -> bool {
    if data.len() > usize::from(room_for_data(index, flags, advertising)) {
        return false;
    }
    let managed = |wanted: u32| flags & wanted != 0;
    let mut rest = data;
    while let [len, after @ ..] = rest {
        let len = usize::from(*len);
        if len == 0 {
            rest = after;
            continue;
        }
        let Some(record) = after.get(..len) else {
            return false;
        };
        let taken = match record[0] {
            AD_FLAGS => {
                !advertising || managed(FLAG_DISCOV | FLAG_LIMITED_DISCOV | FLAG_MANAGED_FLAGS)
            }
            AD_TX_POWER_LEVEL => managed(FLAG_TX_POWER),
            AD_COMPLETE_LOCAL_NAME | AD_SHORTENED_LOCAL_NAME => managed(FLAG_LOCAL_NAME),
            AD_APPEARANCE => managed(FLAG_APPEARANCE),
            _ => false,
        };
        if taken {
            return false;
        }
        rest = &after[len..];
    }
    true
}

/// READ_ADV_FEATURES (0x003d, Linux `read_adv_features`), whether LE is
/// enabled or not. An instance is listed when its number is not above the
/// count of instances.
pub(super) fn read_features(index: u16) -> Vec<u8> {
    if (index as usize) >= crate::controller::controller_count() {
        return cmd_status(index, OP_READ_ADV_FEATURES, STATUS_INVALID_INDEX);
    }
    let mut listed = ids(index);
    let count = listed.len();
    listed.retain(|id| usize::from(*id) <= count);
    let mut data = supported_flags(index).to_le_bytes().to_vec();
    data.extend_from_slice(&[MAX_DATA as u8; 2]);
    data.extend_from_slice(&[MAX_INSTANCES, listed.len() as u8]);
    data.extend_from_slice(&listed);
    cmd_complete(index, OP_READ_ADV_FEATURES, STATUS_SUCCESS, &data)
}

/// GET_ADV_SIZE_INFO (0x0040, Linux `get_adv_size_info`): `instance (1) +
/// flags (4)`, the same with the room for data in either place out.
pub(super) fn size_info(index: u16, params: &[u8]) -> Vec<u8> {
    let opcode = OP_GET_ADV_SIZE_INFO;
    if (index as usize) >= crate::controller::controller_count() {
        return cmd_status(index, opcode, STATUS_INVALID_INDEX);
    }
    let [id, a, b, c, d] = *params else {
        return cmd_status(index, opcode, STATUS_INVALID_PARAMS);
    };
    let flags = u32::from_le_bytes([a, b, c, d]);
    if !(1..=MAX_INSTANCES).contains(&id) || flags & !supported_flags(index) != 0 {
        return cmd_status(index, opcode, STATUS_INVALID_PARAMS);
    }
    let data = [
        id,
        a,
        b,
        c,
        d,
        room_for_data(index, flags, true),
        room_for_data(index, flags, false),
    ];
    cmd_complete(index, opcode, STATUS_SUCCESS, &data)
}

/// The refusals that ADD_ADVERTISING and ADD_EXT_ADV_PARAMS share.
fn check_new(index: u16, id: u8) -> Result<u32, u8> {
    if (index as usize) >= crate::controller::controller_count() {
        return Err(STATUS_INVALID_INDEX);
    }
    let settings = current_settings(index);
    if settings & SETTING_LE == 0 {
        return Err(STATUS_REJECTED);
    }
    if !(1..=MAX_INSTANCES).contains(&id) {
        return Err(STATUS_INVALID_PARAMS);
    }
    Ok(settings)
}

/// Record `new`, in place of the instance with its number (Linux
/// `hci_add_adv_instance`). True when there was none, FAILED without room.
fn record(index: u16, mut new: Instance) -> Result<bool, u8> {
    let most = usize::from(MAX_INSTANCES);
    with(index, |s| {
        if let Some(held) = s.list.iter_mut().find(|i| i.id == new.id) {
            new.pending = held.pending;
            *held = new;
            return Ok(false);
        }
        if s.list.len() >= most {
            return Err(STATUS_FAILED);
        }
        s.list.insert(0, new);
        Ok(true)
    })
}

/// Which instance goes on the air now that `id` is new or another one: the
/// next one if it has its turn, itself if nobody has (Linux
/// `add_advertising`).
fn schedule(index: u16, id: u8) -> bool {
    with(index, |s| {
        let next = if s.current == id {
            s.after(id)
        } else {
            s.turn.is_none().then_some(id)
        };
        if let Some(next) = next {
            s.current = next;
            s.turn = None;
        }
        next.is_some()
    })
}

/// Put `id` on the air as [`schedule`] says, and answer `opcode`. Where that
/// fails the instances that userspace has had no answer for go (Linux
/// `add_adv_complete`).
fn advertise_new(index: u16, from: MgmtSocket, opcode: u16, id: u8) -> Vec<u8> {
    let settings = current_settings(index);
    let waits = settings & SETTING_POWERED == 0 || advertising_mode(index) != 0;
    let applied = if !waits && schedule(index, id) {
        apply_advertising_with(index, settings)
    } else {
        Ok(())
    };
    let Err(status) = applied else {
        with(index, |s| s.list.iter_mut().for_each(|i| i.pending = false));
        return cmd_complete(index, opcode, STATUS_SUCCESS, &[id]);
    };
    let gone: Vec<u8> = with(index, |s| {
        let pending = s.list.iter().filter(|i| i.pending).map(|i| i.id);
        let gone: Vec<u8> = pending.collect();
        gone.iter().for_each(|id| s.remove(*id));
        gone
    });
    for id in gone {
        publish_but(from, &frame(EV_ADVERTISING_REMOVED, index, &[id]));
    }
    cmd_status(index, opcode, status)
}

/// ADD_ADVERTISING (0x003e, Linux `add_advertising`): `instance (1) + flags
/// (4) + duration (2) + timeout (2) + adv_data_len (1) + scan_rsp_len (1) +
/// data`. The other sockets are told of an instance that is new.
pub(super) fn add(index: u16, from: MgmtSocket, params: &[u8]) -> Vec<u8> {
    let opcode = OP_ADD_ADVERTISING;
    let refuse = |status| cmd_status(index, opcode, status);
    let Some((head, data)) = params.split_first_chunk::<11>() else {
        return refuse(STATUS_INVALID_PARAMS);
    };
    let id = head[0];
    let settings = match check_new(index, id) {
        Ok(settings) => settings,
        Err(status) => return refuse(status),
    };
    let flags = u32::from_le_bytes([head[1], head[2], head[3], head[4]]);
    let duration = u16::from_le_bytes([head[5], head[6]]);
    let timeout = u16::from_le_bytes([head[7], head[8]]);
    let (adv_len, scan_len) = (usize::from(head[9]), usize::from(head[10]));
    if data.len() != adv_len + scan_len || flags & !supported_flags(index) != 0 {
        return refuse(STATUS_INVALID_PARAMS);
    }
    if timeout != 0 && settings & SETTING_POWERED == 0 {
        return refuse(STATUS_REJECTED);
    }
    let (data, scan_rsp) = data.split_at(adv_len);
    if !data_is_valid(index, flags, data, true) || !data_is_valid(index, flags, scan_rsp, false) {
        return refuse(STATUS_INVALID_PARAMS);
    }
    let instance = Instance {
        id,
        flags,
        data: data.to_vec(),
        scan_rsp: scan_rsp.to_vec(),
        intervals: advertise::INTERVALS,
        duration_s: if duration == 0 {
            DEFAULT_DURATION
        } else {
            duration
        },
        timeout_s: timeout,
        remaining_s: timeout,
        pending: true,
    };
    match record(index, instance) {
        Ok(true) => publish_but(from, &frame(EV_ADVERTISING_ADDED, index, &[id])),
        Ok(false) => {}
        Err(status) => return refuse(status),
    }
    advertise_new(index, from, opcode, id)
}

/// ADD_EXT_ADV_PARAMS (0x0054, Linux `add_ext_adv_params`): `instance (1) +
/// flags (4) + duration (2) + timeout (2) + min_interval (4) + max_interval
/// (4) + tx_power (1)`, and whatever a later version adds. The flags say which
/// of them count; the TX power is for controllers with extended commands alone. The instance has no data until ADD_EXT_ADV_DATA, which puts
/// it on the air. The answer is `instance (1) + tx_power (1)` and the room for
/// data in either place.
pub(super) fn add_params(index: u16, params: &[u8]) -> Vec<u8> {
    let opcode = OP_ADD_EXT_ADV_PARAMS;
    let refuse = |status| cmd_status(index, opcode, status);
    let Some(p) = params.first_chunk::<18>() else {
        return refuse(STATUS_INVALID_PARAMS);
    };
    let id = p[0];
    let settings = match check_new(index, id) {
        Ok(settings) => settings,
        Err(status) => return refuse(status),
    };
    let word = |at: usize| u32::from_le_bytes([p[at], p[at + 1], p[at + 2], p[at + 3]]);
    let half = |at: usize| u16::from_le_bytes([p[at], p[at + 1]]);
    let flags = word(1);
    if flags & !supported_flags(index) != 0 {
        return refuse(STATUS_INVALID_PARAMS);
    }
    if settings & SETTING_POWERED == 0 {
        return refuse(STATUS_REJECTED);
    }
    let given = |param: u32| flags & param != 0;
    let duration = Some(half(5)).filter(|d| given(PARAM_DURATION) && *d != 0);
    let timeout = Some(half(7)).filter(|_| given(PARAM_TIMEOUT)).unwrap_or(0);
    let instance = Instance {
        id,
        flags,
        data: Vec::new(),
        scan_rsp: Vec::new(),
        intervals: if given(PARAM_INTERVALS) {
            (word(9), word(13))
        } else {
            advertise::INTERVALS
        },
        duration_s: duration.unwrap_or(DEFAULT_DURATION),
        timeout_s: timeout,
        remaining_s: timeout,
        pending: true,
    };
    if let Err(status) = record(index, instance) {
        return refuse(status);
    }
    let data = [
        id,
        EXT_ADV_TX_POWER_NO_PREFERENCE as u8,
        room_for_data(index, flags, true),
        room_for_data(index, flags, false),
    ];
    cmd_complete(index, opcode, STATUS_SUCCESS, &data)
}

/// ADD_EXT_ADV_DATA (0x0055, Linux `add_ext_adv_data`): `instance (1) +
/// adv_data_len (1) + scan_rsp_len (1) + data`, for an instance of
/// [`add_params`]. It goes when they are refused. The other sockets are told
/// of it here.
pub(super) fn add_data(index: u16, from: MgmtSocket, params: &[u8]) -> Vec<u8> {
    let opcode = OP_ADD_EXT_ADV_DATA;
    let refuse = |status| cmd_status(index, opcode, status);
    if (index as usize) >= crate::controller::controller_count() {
        return refuse(STATUS_INVALID_INDEX);
    }
    let [id, adv_len, scan_len, data @ ..] = params else {
        return refuse(STATUS_INVALID_PARAMS);
    };
    let (id, adv_len, scan_len) = (*id, usize::from(*adv_len), usize::from(*scan_len));
    let Some(data) = data.get(..adv_len + scan_len) else {
        return refuse(STATUS_INVALID_PARAMS);
    };
    let Some((flags, new)) = with(index, |s| s.find(id).map(|i| (i.flags, i.pending))) else {
        return refuse(STATUS_INVALID_PARAMS);
    };
    let (data, scan_rsp) = data.split_at(adv_len);
    let refused = if current_settings(index) & SETTING_POWERED == 0 {
        Some(STATUS_REJECTED)
    } else if !data_is_valid(index, flags, data, true)
        || !data_is_valid(index, flags, scan_rsp, false)
    {
        Some(STATUS_INVALID_PARAMS)
    } else {
        None
    };
    if let Some(status) = refused {
        with(index, |s| s.remove(id));
        return refuse(status);
    }
    with(index, |s| {
        if let Some(held) = s.list.iter_mut().find(|i| i.id == id) {
            if !data.is_empty() {
                held.data = data.to_vec();
            }
            if !scan_rsp.is_empty() {
                held.scan_rsp = scan_rsp.to_vec();
            }
        }
    });
    if new {
        publish_but(from, &frame(EV_ADVERTISING_ADDED, index, &[id]));
    }
    advertise_new(index, from, opcode, id)
}

/// REMOVE_ADVERTISING (0x003f, Linux `remove_advertising`): `instance (1)`, 0
/// for all. When it had its turn the next one gets that, and without another
/// one nothing is advertised any more.
pub(super) fn remove(index: u16, from: MgmtSocket, params: &[u8]) -> Vec<u8> {
    let opcode = OP_REMOVE_ADVERTISING;
    if (index as usize) >= crate::controller::controller_count() {
        return cmd_status(index, opcode, STATUS_INVALID_INDEX);
    }
    let held = ids(index);
    let id = match *params {
        [id] if !held.is_empty() && (id == 0 || held.contains(&id)) => id,
        _ => return cmd_status(index, opcode, STATUS_INVALID_PARAMS),
    };
    let had_turn = with(index, |s| {
        let had_turn = id == 0 || s.current == id;
        let next = s.after(id);
        for gone in held.iter().filter(|h| id == 0 || **h == id) {
            s.remove(*gone);
        }
        if had_turn {
            s.current = next.filter(|n| *n != id).unwrap_or(0);
        }
        had_turn
    });
    for gone in held.into_iter().filter(|h| id == 0 || *h == id) {
        publish_but(from, &frame(EV_ADVERTISING_REMOVED, index, &[gone]));
    }
    let settings = current_settings(index);
    if had_turn && settings & SETTING_POWERED != 0 && advertising_mode(index) == 0 {
        // What is left may have to wait for the end of a link.
        if apply_advertising_with(index, settings).is_err() {
            advertise::stop(index);
        }
    }
    cmd_complete(index, opcode, STATUS_SUCCESS, &[id])
}

/// The name, or the appearance, has changed, which instances with `flag` show:
/// if the one on the air is one of them, the next one is put there (Linux
/// `adv_expire_sync`). True when that is to be done.
pub(super) fn expire(index: u16, flag: u32) -> bool {
    with(index, |s| {
        let shows = s.find(s.current).is_some_and(|i| i.flags & flag != 0);
        if shows {
            s.current = s.after(s.current).unwrap_or(0);
            s.turn = None;
        }
        shows
    })
}
