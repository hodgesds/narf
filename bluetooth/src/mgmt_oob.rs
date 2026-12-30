// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! mgmt's out of band data (Linux v7.4 `read_local_oob_data`,
//! `read_local_oob_ext_data`, `add_remote_oob_data`,
//! `remove_remote_oob_data`): what this side hands out over another channel,
//! as NFC, for a peer to pair with, and what it was given of a peer.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use narf_filesystem::bluetooth::{publish_mgmt_frame, MgmtAudience, MgmtSocket};
use narf_lib::sync::SharedRegistryLock;

use super::secure_conn::{bredr_secure, low_energy, secure_connections};
use super::{
    adv_flags, cmd_complete, cmd_status, controller, current_settings, frame, hci_status, op,
    privacy_mode, simple_pairing, uses_debug_keys, BringupError, ADDR_BREDR, ADDR_LE_PUBLIC,
    ADDR_LE_RANDOM, EV_LOCAL_OOB_DATA_UPDATED, OP_ADD_REMOTE_OOB_DATA, OP_READ_LOCAL_OOB_DATA,
    OP_READ_LOCAL_OOB_EXT_DATA, OP_REMOVE_REMOTE_OOB_DATA, SETTING_ADVERTISING, SETTING_BREDR,
    SETTING_POWERED, STATIC_ADDR, STATUS_FAILED, STATUS_INVALID_INDEX, STATUS_INVALID_PARAMS,
    STATUS_NOT_POWERED, STATUS_NOT_SUPPORTED, STATUS_REJECTED, STATUS_SUCCESS,
};
use crate::classic_security::mgmt_status_for;
use crate::gap::{append_record, AD_CLASS_OF_DEVICE, AD_FLAGS, AD_LE_ROLE};
use crate::smp::{LocalOob, OobData, SecureConnections};

/// What READ_LOCAL_OOB_EXT_DATA takes: one bit for each address type.
const TYPE_BREDR: u8 = 0x01;
const TYPE_LE: u8 = 0x06;

/// EIR and advertising data types of out of band data (Linux `EIR_SSP_*`,
/// `EIR_LE_*`).
const EIR_SSP_HASH_C192: u8 = 0x0e;
const EIR_SSP_RAND_R192: u8 = 0x0f;
const EIR_SSP_HASH_C256: u8 = 0x1d;
const EIR_SSP_RAND_R256: u8 = 0x1e;
const EIR_LE_BDADDR: u8 = 0x1b;
const EIR_LE_SC_CONFIRM: u8 = 0x22;
const EIR_LE_SC_RANDOM: u8 = 0x23;

/// HCI error: the controller does not know the command.
const UNKNOWN_COMMAND: u8 = 0x01;

/// What a peer has handed out (Linux `struct oob_data`), for Simple Pairing
/// with P-192, and for Secure Connections.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct RemoteOob {
    pub p192: Option<OobData>,
    pub p256: Option<OobData>,
}

impl RemoteOob {
    /// OOB_Data_Present of the IO Capability Request Reply (§7.1.29).
    pub(crate) fn present(&self) -> u8 {
        u8::from(self.p192.is_some()) | (u8::from(self.p256.is_some()) << 1)
    }
}

/// The data of one controller's peers, by mgmt address type and address.
type Remotes = BTreeMap<[u8; 7], RemoteOob>;

static REMOTE: SharedRegistryLock<BTreeMap<u16, Remotes>> =
    SharedRegistryLock::new(BTreeMap::new());

/// What this side has handed out for LE last, with its key pair (Linux
/// `struct smp_dev`).
static LOCAL: SharedRegistryLock<BTreeMap<u16, LocalOob>> =
    SharedRegistryLock::new(BTreeMap::new());

fn remote(index: u16, key: &[u8; 7]) -> Option<RemoteOob> {
    REMOTE.lock().get(&index)?.get(key).copied()
}

/// The data that LE peer `peer` (`[0 public / 1 random, bd_addr]`) has
/// handed out, if this side holds any.
pub(crate) fn remote_oob(index: u16, peer: &[u8; 7]) -> Option<OobData> {
    let mut key = *peer;
    key[0] = if peer[0] == 0 {
        ADDR_LE_PUBLIC
    } else {
        ADDR_LE_RANDOM
    };
    remote(index, &key)?.p256
}

/// All that peers have handed out, each with its mgmt address type.
pub(crate) fn remotes(index: u16) -> Vec<([u8; 7], RemoteOob)> {
    let all = REMOTE.lock();
    all.get(&index)
        .map(|peers| peers.iter().map(|(peer, data)| (*peer, *data)).collect())
        .unwrap_or_default()
}

/// The data that this side has handed out for LE, and its key pair.
pub(crate) fn local_oob(index: u16) -> Option<LocalOob> {
    LOCAL.lock().get(&index).cloned()
}

fn bredr_key(bd: &[u8; 6]) -> [u8; 7] {
    let mut key = [ADDR_BREDR; 7];
    key[1..].copy_from_slice(bd);
    key
}

/// Whether to say in an IO Capability Request Reply that there is data of the
/// BR/EDR peer `bd`, and of which kind (Linux `bredr_oob_data_present`).
pub(crate) fn bredr_present(index: u16, bd: &[u8; 6]) -> u8 {
    let Some(data) = remote(index, &bredr_key(bd)) else {
        return 0;
    };
    match (bredr_secure(index), secure_connections(index)) {
        (true, SecureConnections::Only) => data.present() & 0x02,
        (true, _) => data.present(),
        // Zeroes are no data.
        (false, _) => u8::from(data.p192.is_some_and(is_set)),
    }
}

/// The parameters of the reply to a Remote OOB Data Request for `bd` after
/// the address, or `None` without data: those for P-192, and with Secure
/// Connections those for P-256 as well (Linux
/// `hci_remote_oob_data_request_evt`).
pub(crate) fn bredr_answer(index: u16, bd: &[u8; 6]) -> Option<Vec<u8>> {
    let data = remote(index, &bredr_key(bd))?;
    let secure = bredr_secure(index);
    let only = secure && secure_connections(index) == SecureConnections::Only;
    let mut out = Vec::with_capacity(64);
    let mut push = |data: Option<OobData>| {
        let data = data.unwrap_or_default();
        out.extend_from_slice(&data.hash);
        out.extend_from_slice(&data.randomizer);
    };
    push(data.p192.filter(|_| !only));
    if secure {
        push(data.p256);
    }
    Some(out)
}

/// Whether neither value is zero, which stands for no data.
fn is_set(data: OobData) -> bool {
    data.hash != [0; 16] && data.randomizer != [0; 16]
}

/// ADD_REMOTE_OOB_DATA (0x0021): `addr (6) + type (1) + hash_192 (16) +
/// rand_192 (16) [+ hash_256 (16) + rand_256 (16)]`. The short form is for
/// BR/EDR alone. For LE the P-192 values have to be zero. A pair with a zero
/// value is no data. Usable while unpowered.
pub(super) fn add_remote_oob_data(index: u16, params: &[u8]) -> Vec<u8> {
    let opcode = OP_ADD_REMOTE_OOB_DATA;
    if usize::from(index) >= controller::controller_count() {
        return cmd_status(index, opcode, STATUS_INVALID_INDEX);
    }
    let value = |at: usize| {
        let octets = params.get(at..at + 16);
        octets.and_then(|o| o.first_chunk::<16>()).copied()
    };
    let pair = |at: usize| {
        Some(OobData {
            hash: value(at)?,
            randomizer: value(at + 16)?,
        })
    };
    let (Some(addr), Some(p192)) = (params.first_chunk::<7>(), pair(7)) else {
        return cmd_status(index, opcode, STATUS_INVALID_PARAMS);
    };
    let reply = |status| cmd_complete(index, opcode, status, addr);
    let bredr = addr[6] == ADDR_BREDR;
    if addr[6] > ADDR_LE_RANDOM {
        return reply(STATUS_INVALID_PARAMS);
    }
    let data = match (params.len(), pair(39)) {
        (39, _) if bredr => RemoteOob {
            p192: Some(p192),
            p256: None,
        },
        (39, _) => return reply(STATUS_INVALID_PARAMS),
        (71, _) if !bredr && p192 != OobData::default() => return reply(STATUS_INVALID_PARAMS),
        (71, p256) => RemoteOob {
            p192: Some(p192).filter(|data| is_set(*data)),
            p256: p256.filter(|data| is_set(*data)),
        },
        _ => return cmd_status(index, opcode, STATUS_INVALID_PARAMS),
    };
    let mut key = [addr[6]; 7];
    key[1..].copy_from_slice(&addr[..6]);
    REMOTE.lock().entry(index).or_default().insert(key, data);
    reply(STATUS_SUCCESS)
}

/// REMOVE_REMOTE_OOB_DATA (0x0022): `addr (6) + type (1)`, which has to be
/// BR/EDR. The zero address stands for every peer, those of LE included.
/// Usable while unpowered.
pub(super) fn remove_remote_oob_data(index: u16, params: &[u8]) -> Vec<u8> {
    let opcode = OP_REMOVE_REMOTE_OOB_DATA;
    if usize::from(index) >= controller::controller_count() {
        return cmd_status(index, opcode, STATUS_INVALID_INDEX);
    }
    let Some([bd @ .., kind]) = params.first_chunk::<7>() else {
        return cmd_status(index, opcode, STATUS_INVALID_PARAMS);
    };
    let removed = {
        let mut all = REMOTE.lock();
        let peers = all.entry(index).or_default();
        if *kind != ADDR_BREDR {
            false
        } else if *bd == [0; 6] {
            peers.clear();
            true
        } else {
            peers.remove(&bredr_key(bd)).is_some()
        }
    };
    let status = if removed {
        STATUS_SUCCESS
    } else {
        STATUS_INVALID_PARAMS
    };
    cmd_complete(index, opcode, status, &params[..7])
}

/// Have the controller make out of band data for BR/EDR: the pair for P-192,
/// and with Secure Connections the one for P-256.
fn read_bredr(index: u16) -> Result<(OobData, Option<OobData>), u8> {
    let secure = bredr_secure(index);
    let opcode = if secure {
        op::HCI_READ_LOCAL_OOB_EXTENDED_DATA
    } else {
        op::HCI_READ_LOCAL_OOB_DATA
    };
    let ctrl = super::controller(index).ok_or(STATUS_INVALID_INDEX)?;
    let ret = ctrl.issue_command(opcode, &[]).map_err(|e| match e {
        // One without Simple Pairing (Linux `lmp_ssp_capable`).
        BringupError::BadStatus { status, .. } if status == UNKNOWN_COMMAND => STATUS_NOT_SUPPORTED,
        BringupError::BadStatus { status, .. } => mgmt_status_for(status),
        e => hci_status(&e),
    })?;
    let pair = |at: usize| {
        Some(OobData {
            hash: *ret.get(at..)?.first_chunk()?,
            randomizer: *ret.get(at + 16..)?.first_chunk()?,
        })
    };
    let p192 = pair(1).ok_or(STATUS_FAILED)?;
    if !secure {
        return Ok((p192, None));
    }
    Ok((p192, Some(pair(33).ok_or(STATUS_FAILED)?)))
}

/// READ_LOCAL_OOB_DATA (0x0020): the hash and the randomizer for P-192, and
/// with Secure Connections those for P-256.
pub(super) fn read_local_oob_data(index: u16) -> Vec<u8> {
    let opcode = OP_READ_LOCAL_OOB_DATA;
    if usize::from(index) >= controller::controller_count() {
        return cmd_status(index, opcode, STATUS_INVALID_INDEX);
    }
    if current_settings(index) & SETTING_POWERED == 0 {
        return cmd_status(index, opcode, STATUS_NOT_POWERED);
    }
    match read_bredr(index) {
        Ok((p192, p256)) => {
            let mut data = Vec::with_capacity(64);
            for pair in [Some(p192), p256].into_iter().flatten() {
                data.extend_from_slice(&pair.hash);
                data.extend_from_slice(&pair.randomizer);
            }
            cmd_complete(index, opcode, STATUS_SUCCESS, &data)
        }
        Err(status) => cmd_status(index, opcode, status),
    }
}

/// The data for BR/EDR as EIR records: the class, and with Simple Pairing
/// what the controller makes, without P-192 where only Secure Connections
/// are done.
fn bredr_records(index: u16) -> Result<Vec<u8>, u8> {
    if current_settings(index) & SETTING_BREDR == 0 {
        return Err(STATUS_REJECTED);
    }
    let class = super::controller(index)
        .ok_or(STATUS_INVALID_INDEX)?
        .info()
        .dev_class;
    let mut eir = Vec::new();
    append_record(&mut eir, AD_CLASS_OF_DEVICE, &class);
    if !simple_pairing(index) {
        return Ok(eir);
    }
    let (p192, p256) = read_bredr(index)?;
    let only = p256.is_some() && secure_connections(index) == SecureConnections::Only;
    if !only {
        append_record(&mut eir, EIR_SSP_HASH_C192, &p192.hash);
        append_record(&mut eir, EIR_SSP_RAND_R192, &p192.randomizer);
    }
    if let Some(p256) = p256 {
        append_record(&mut eir, EIR_SSP_HASH_C256, &p256.hash);
        append_record(&mut eir, EIR_SSP_RAND_R256, &p256.randomizer);
    }
    Ok(eir)
}

/// The data for LE: address, role, and with Secure Connections a fresh hash
/// and randomizer, whose key pair the pairings of peers that have them use
/// from here on (Linux `smp_generate_oob`). REJECTED with privacy, as the
/// address would not be the one that this side goes out under.
fn le_records(index: u16) -> Result<Vec<u8>, u8> {
    if !low_energy(index) {
        return Err(STATUS_REJECTED);
    }
    let mut handed_out = None;
    if secure_connections(index) != SecureConnections::Off {
        let crypto = crate::pump::NarfSmpCrypto;
        let local = LocalOob::draw(&crypto, uses_debug_keys(index)).ok_or(STATUS_FAILED)?;
        handed_out = Some(local.data(&crypto));
        LOCAL.lock().insert(index, local);
    }
    if privacy_mode(index) != 0 {
        return Err(STATUS_REJECTED);
    }
    let settings = current_settings(index);
    let public = super::controller(index)
        .ok_or(STATUS_INVALID_INDEX)?
        .info()
        .bd_addr;
    let fixed = STATIC_ADDR.lock().get(&index).copied();
    let random = public == [0; 6] || (settings & SETTING_BREDR == 0 && fixed.is_some());
    let mut addr = [u8::from(random); 7];
    addr[..6].copy_from_slice(&if random {
        fixed.unwrap_or_default()
    } else {
        public
    });
    // Peripheral or central preferred for establishing a connection.
    let role = if settings & SETTING_ADVERTISING != 0 {
        0x02
    } else {
        0x01
    };
    let mut eir = Vec::new();
    append_record(&mut eir, EIR_LE_BDADDR, &addr);
    append_record(&mut eir, AD_LE_ROLE, &[role]);
    if let Some(data) = handed_out {
        append_record(&mut eir, EIR_LE_SC_CONFIRM, &data.hash);
        append_record(&mut eir, EIR_LE_SC_RANDOM, &data.randomizer);
    }
    append_record(&mut eir, AD_FLAGS, &[adv_flags(index, settings)]);
    Ok(eir)
}

/// READ_LOCAL_OOB_EXT_DATA (0x003b): `type (1)`, 0x01 for BR/EDR or 0x06 for
/// LE. Every answer is `type (1) + length (2) + EIR records`. The other
/// sockets that have used the command are told of the new data with
/// LOCAL_OOB_DATA_UPDATED.
pub(super) fn read_local_oob_ext_data(index: u16, from: MgmtSocket, params: &[u8]) -> Vec<u8> {
    let opcode = OP_READ_LOCAL_OOB_EXT_DATA;
    if usize::from(index) >= controller::controller_count() {
        return cmd_status(index, opcode, STATUS_INVALID_INDEX);
    }
    let [kind] = *params else {
        return cmd_status(index, opcode, STATUS_INVALID_PARAMS);
    };
    let records = if current_settings(index) & SETTING_POWERED == 0 {
        Err(STATUS_NOT_POWERED)
    } else {
        match kind {
            TYPE_BREDR => bredr_records(index),
            TYPE_LE => le_records(index),
            _ => Err(STATUS_INVALID_PARAMS),
        }
    };
    let (status, eir) = match records {
        Ok(eir) => (STATUS_SUCCESS, eir),
        Err(status) => (status, Vec::new()),
    };
    let mut data = alloc::vec![kind];
    data.extend_from_slice(&(eir.len() as u16).to_le_bytes());
    data.extend_from_slice(&eir);
    if status == STATUS_SUCCESS {
        publish_mgmt_frame(
            &frame(EV_LOCAL_OOB_DATA_UPDATED, index, &data),
            MgmtAudience::OobReadersBut(from),
        );
    }
    cmd_complete(index, opcode, status, &data)
}

/// The controller is powered off, and what it has handed out for LE void
/// (Linux `smp_unregister`).
pub(super) fn forget_local(index: u16) {
    LOCAL.lock().remove(&index);
}

/// Forget the controller.
pub(super) fn forget(index: u16) {
    forget_local(index);
    REMOTE.lock().remove(&index);
}

/// Test-only: forget all controllers.
pub(super) fn __test_reset() {
    LOCAL.lock().clear();
    REMOTE.lock().clear();
}
