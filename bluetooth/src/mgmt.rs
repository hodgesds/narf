// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux Bluetooth Management (mgmt) API — the `HCI_CHANNEL_CONTROL` protocol
//! that `bluetoothd` / `btmgmt` drive adapters through.
//!
//! Settings are no longer fiction (issue #815): every set-mode op
//! issues its HCI command through the controller's transport and
//! only records the setting once the controller accepts it. When
//! the controller is powered off, a setting is recorded and applied
//! on the next power-on (the Linux model, mgmt(7)); power-on runs
//! HCI_Reset + the event mask + a re-apply of every recorded
//! HCI-backed setting, so the bitmap and the controller agree.
//! READ_INFO reports the dev_class / name / short_name the
//! controller (or userspace, via SET_DEV_CLASS / SET_LOCAL_NAME)
//! actually holds. Discovery is the landed GAP central initiator
//! (#1312); pairing is the landed SMP initiator (#888) with the
//! MITM methods of #818: the IO capability is settable
//! (SET_IO_CAPABILITY, or per-pairing via PAIR_DEVICE) and the
//! user-confirm / passkey flows run through the mgmt
//! USER_CONFIRM / USER_PASSKEY request events and reply commands,
//! with the async Linux completion model (Command Status now,
//! Command Complete when the pairing finishes).
//! CANCEL_PAIR_DEVICE (0x001a, #1528) aborts an in-flight
//! mgmt-started pairing: the pump sends Pairing Failed and the
//! pending PAIR_DEVICE completes with CANCELLED (0x10); a
//! cancel with no pending pairing for that peer is
//! INVALID_PARAMS, as in the kernel.
//!
//! Wire format and status codes follow `/usr/src/linux`
//! `net/bluetooth/mgmt.c` + `include/net/bluetooth/mgmt.h`.
//! Behavioural notes cite `mgmt(7)` (BlueZ) where the reply or
//! error shape is not obvious from the header alone.

extern crate alloc;

use alloc::collections::btree_map::Entry;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_filesystem::bluetooth::{publish_mgmt_frame, MgmtAudience, MgmtSocket};
use narf_filesystem::FsError;
use narf_lib::sync::IrqSafeSpinLock;
use zeroize::Zeroize;

use crate::bond_store::KeyRole;
use crate::controller::{self, BringupError};
use crate::identity::{self, Irk, KeyKind};
use crate::opcode as op;

#[path = "mgmt_accept.rs"]
mod accept;
#[path = "mgmt_advertise.rs"]
pub(crate) mod advertise;
pub(crate) use accept::{accepts, scan_change};
#[path = "mgmt_ext_info.rs"]
mod ext_info;
#[path = "mgmt_facts.rs"]
pub(crate) mod facts;
#[path = "mgmt_oob.rs"]
mod oob;
pub(crate) use oob::{bredr_answer, bredr_present, local_oob, remote_oob, RemoteOob};
#[path = "mgmt_secure_conn.rs"]
mod secure_conn;
#[cfg(any(test, feature = "kernel-test"))]
pub(crate) use secure_conn::{__test_set_capable, __test_set_secure_conn};
pub(crate) use secure_conn::{
    force_bredr_smp, forces_bredr_smp, lacks_bredr_secure, leave_out_mitm, leaves_out_mitm,
    low_energy, secure_connections,
};

/// `struct mgmt_hdr` size: opcode(le16) + index(le16) + len(le16).
pub const MGMT_HDR_SIZE: usize = 6;
/// Adapter-independent command index (`MGMT_INDEX_NONE`).
pub const MGMT_INDEX_NONE: u16 = 0xffff;

// Commands we implement (mgmt.h MGMT_OP_*).
const OP_READ_VERSION: u16 = 0x0001;
const OP_READ_COMMANDS: u16 = 0x0002;
const OP_READ_INDEX_LIST: u16 = 0x0003;
const OP_READ_INFO: u16 = 0x0004;
const OP_SET_POWERED: u16 = 0x0005;
const OP_SET_DISCOVERABLE: u16 = 0x0006;
const OP_SET_CONNECTABLE: u16 = 0x0007;
const OP_SET_FAST_CONNECTABLE: u16 = 0x0008;
const OP_SET_BONDABLE: u16 = 0x0009;
const OP_SET_LINK_SECURITY: u16 = 0x000a;
const OP_SET_SSP: u16 = 0x000b;
const OP_SET_LE: u16 = 0x000d;
const OP_SET_DEV_CLASS: u16 = 0x000e;
const OP_SET_LOCAL_NAME: u16 = 0x000f;
const OP_LOAD_LINK_KEYS: u16 = 0x0012;
const OP_LOAD_LONG_TERM_KEYS: u16 = 0x0013;
const OP_DISCONNECT: u16 = 0x0014;
const OP_GET_CONNECTIONS: u16 = 0x0015;
const OP_PIN_CODE_REPLY: u16 = 0x0016;
const OP_PIN_CODE_NEG_REPLY: u16 = 0x0017;
const OP_SET_IO_CAPABILITY: u16 = 0x0018;
const OP_PAIR_DEVICE: u16 = 0x0019;
const OP_CANCEL_PAIR_DEVICE: u16 = 0x001a;
const OP_UNPAIR_DEVICE: u16 = 0x001b;
const OP_USER_CONFIRM_REPLY: u16 = 0x001c;
const OP_USER_CONFIRM_NEG_REPLY: u16 = 0x001d;
const OP_USER_PASSKEY_REPLY: u16 = 0x001e;
const OP_USER_PASSKEY_NEG_REPLY: u16 = 0x001f;
const OP_READ_LOCAL_OOB_DATA: u16 = 0x0020;
const OP_ADD_REMOTE_OOB_DATA: u16 = 0x0021;
const OP_REMOVE_REMOTE_OOB_DATA: u16 = 0x0022;
const OP_START_DISCOVERY: u16 = 0x0023;
const OP_STOP_DISCOVERY: u16 = 0x0024;
const OP_CONFIRM_NAME: u16 = 0x0025;
const OP_BLOCK_DEVICE: u16 = 0x0026;
const OP_UNBLOCK_DEVICE: u16 = 0x0027;
const OP_SET_DEVICE_ID: u16 = 0x0028;
const OP_SET_ADVERTISING: u16 = 0x0029;
const OP_SET_BREDR: u16 = 0x002a;
const OP_SET_STATIC_ADDRESS: u16 = 0x002b;
const OP_SET_SCAN_PARAMS: u16 = 0x002c;
const OP_SET_SECURE_CONN: u16 = 0x002d;
const OP_SET_DEBUG_KEYS: u16 = 0x002e;
const OP_SET_PRIVACY: u16 = 0x002f;
const OP_LOAD_IRKS: u16 = 0x0030;
const OP_ADD_DEVICE: u16 = 0x0033;
const OP_REMOVE_DEVICE: u16 = 0x0034;
const OP_GET_CONN_INFO: u16 = 0x0031;
const OP_LOAD_CONN_PARAM: u16 = 0x0035;
const OP_GET_CLOCK_INFO: u16 = 0x0032;
const OP_READ_UNCONF_INDEX_LIST: u16 = 0x0036;
const OP_READ_CONFIG_INFO: u16 = 0x0037;
const OP_SET_EXTERNAL_CONFIG: u16 = 0x0038;
const OP_SET_PUBLIC_ADDRESS: u16 = 0x0039;
const OP_START_SERVICE_DISCOVERY: u16 = 0x003a;
const OP_READ_LOCAL_OOB_EXT_DATA: u16 = 0x003b;
const OP_READ_EXT_INDEX_LIST: u16 = 0x003c;
const OP_READ_ADV_FEATURES: u16 = 0x003d;
const OP_ADD_ADVERTISING: u16 = 0x003e;
const OP_REMOVE_ADVERTISING: u16 = 0x003f;
const OP_GET_ADV_SIZE_INFO: u16 = 0x0040;
const OP_START_LIMITED_DISCOVERY: u16 = 0x0041;
const OP_READ_EXT_INFO: u16 = 0x0042;
const OP_SET_APPEARANCE: u16 = 0x0043;
const OP_GET_PHY_CONFIGURATION: u16 = 0x0044;
const OP_SET_PHY_CONFIGURATION: u16 = 0x0045;
const OP_SET_BLOCKED_KEYS: u16 = 0x0046;
const OP_SET_WIDEBAND_SPEECH: u16 = 0x0047;
const OP_GET_DEVICE_FLAGS: u16 = 0x004f;
const OP_SET_DEVICE_FLAGS: u16 = 0x0050;

// Events (mgmt.h MGMT_EV_*).
const EV_CMD_COMPLETE: u16 = 0x0001;
const EV_CMD_STATUS: u16 = 0x0002;
const EV_INDEX_ADDED: u16 = 0x0004;
const EV_INDEX_REMOVED: u16 = 0x0005;
const EV_NEW_SETTINGS: u16 = 0x0006;
const EV_CLASS_OF_DEV_CHANGED: u16 = 0x0007;
const EV_LOCAL_NAME_CHANGED: u16 = 0x0008;
const EV_NEW_LINK_KEY: u16 = 0x0009;
const EV_NEW_LONG_TERM_KEY: u16 = 0x000a;
const EV_DEVICE_CONNECTED: u16 = 0x000b;
const EV_DEVICE_DISCONNECTED: u16 = 0x000c;
const EV_CONNECT_FAILED: u16 = 0x000d;
const EV_PIN_CODE_REQUEST: u16 = 0x000e;
const EV_USER_CONFIRM_REQUEST: u16 = 0x000f;
const EV_USER_PASSKEY_REQUEST: u16 = 0x0010;
const EV_AUTH_FAILED: u16 = 0x0011;
const EV_DEVICE_FOUND: u16 = 0x0012;
const EV_DISCOVERING: u16 = 0x0013;
const EV_DEVICE_BLOCKED: u16 = 0x0014;
const EV_DEVICE_UNBLOCKED: u16 = 0x0015;
const EV_DEVICE_UNPAIRED: u16 = 0x0016;
const EV_PASSKEY_NOTIFY: u16 = 0x0017;
const EV_NEW_IRK: u16 = 0x0018;
const EV_NEW_CSRK: u16 = 0x0019;
const EV_DEVICE_ADDED: u16 = 0x001a;
const EV_DEVICE_REMOVED: u16 = 0x001b;
const EV_ADVERTISING_ADDED: u16 = 0x0023;
const EV_ADVERTISING_REMOVED: u16 = 0x0024;
const EV_EXT_INFO_CHANGED: u16 = 0x0025;
const EV_LOCAL_OOB_DATA_UPDATED: u16 = 0x0026;
const EV_DEVICE_FLAGS_CHANGED: u16 = 0x002a;
const EV_SECURITY_LEVEL_CHANGED: u16 = 0x0034;

// Status codes (mgmt.h MGMT_STATUS_*). The three the pump's
// pairing-completion hooks report are `pub(crate)`.
pub(crate) const STATUS_SUCCESS: u8 = 0x00;
const STATUS_UNKNOWN_COMMAND: u8 = 0x01;
const STATUS_NOT_CONNECTED: u8 = 0x02;
pub(crate) const STATUS_FAILED: u8 = 0x03;
pub(crate) const STATUS_AUTH_FAILED: u8 = 0x05;
const STATUS_NOT_PAIRED: u8 = 0x06;
const STATUS_TIMEOUT: u8 = 0x08;
const STATUS_BUSY: u8 = 0x0a;
const STATUS_REJECTED: u8 = 0x0b;
const STATUS_NOT_SUPPORTED: u8 = 0x0c;
const STATUS_INVALID_PARAMS: u8 = 0x0d;
pub(crate) const STATUS_DISCONNECTED: u8 = 0x0e;
pub(crate) const STATUS_NOT_POWERED: u8 = 0x0f;
/// `MGMT_STATUS_CANCELLED` (mgmt.h): the status a pending
/// PAIR_DEVICE completes with when userspace cancels it via
/// CANCEL_PAIR_DEVICE (issue #1528).
pub(crate) const STATUS_CANCELLED: u8 = 0x10;
const STATUS_INVALID_INDEX: u8 = 0x11;
/// The controller is soft-blocked by rfkill (Linux `MGMT_STATUS_RFKILLED`).
const STATUS_RFKILLED: u8 = 0x12;
const STATUS_ALREADY_PAIRED: u8 = 0x13;
/// The command needs a trusted socket (`MGMT_STATUS_PERMISSION_DENIED`).
const STATUS_PERMISSION_DENIED: u8 = 0x14;

// Address types (mgmt.h `struct mgmt_addr_info`, mgmt(7)).
pub(crate) const ADDR_BREDR: u8 = 0x00;
const ADDR_LE_PUBLIC: u8 = 0x01;
const ADDR_LE_RANDOM: u8 = 0x02;

// Discovery types (mgmt(7) Start Discovery): one bit for each address
// type, bit 0 BR/EDR, bit 1 LE public, bit 2 LE random. Of their
// combinations Linux takes three (`DISCOV_TYPE_*`).
pub(crate) const DISCOV_TYPE_BREDR: u8 = 0x01;
pub(crate) const DISCOV_TYPE_LE: u8 = 0x06;
pub(crate) const DISCOV_TYPE_INTERLEAVED: u8 = 0x07;

/// LE feature bit 6 (Vol 6 Part B §4.6), LL Privacy: the controller
/// resolves private addresses itself (Linux `HCI_LE_LL_PRIVACY`).
pub(crate) const LE_LL_PRIVACY: u8 = 0x40;
/// LE feature bit 12, in the second octet: LE Extended Advertising (Linux
/// `HCI_LE_EXT_ADV`).
const LE_EXTENDED_ADVERTISING: u8 = 0x10;
/// LE feature bit 7, Extended Scanning Filter Policies (Linux
/// `HCI_LE_EXT_SCAN_POLICY`).
pub(crate) const LE_EXTENDED_SCAN_POLICIES: u8 = 0x80;

// Device Found flags (mgmt.h MGMT_DEV_FOUND_*).
pub(crate) const DEV_FOUND_NOT_CONNECTABLE: u32 = 0x04;
const DEV_FOUND_NAME_REQUEST_FAILED: u32 = 0x20;

// Controller settings bitmap (mgmt.h MGMT_SETTING_*).
const SETTING_POWERED: u32 = 1 << 0;
const SETTING_CONNECTABLE: u32 = 1 << 1;
const SETTING_FAST_CONNECTABLE: u32 = 1 << 2;
const SETTING_DISCOVERABLE: u32 = 1 << 3;
const SETTING_BONDABLE: u32 = 1 << 4;
const SETTING_LINK_SECURITY: u32 = 1 << 5;
const SETTING_SSP: u32 = 1 << 6;
const SETTING_BREDR: u32 = 1 << 7;
const SETTING_LE: u32 = 1 << 9;
const SETTING_ADVERTISING: u32 = 1 << 10;
const SETTING_SECURE_CONN: u32 = 1 << 11;
/// Debug keys are kept (Linux `HCI_KEEP_DEBUG_KEYS`).
const SETTING_DEBUG_KEYS: u32 = 1 << 12;
const SETTING_PRIVACY: u32 = 1 << 13;
const SETTING_STATIC_ADDRESS: u32 = 1 << 15;
const SETTING_WIDEBAND_SPEECH: u32 = 1 << 17;

/// Per-controller current settings bitmap, keyed by HCI index. A controller
/// comes up configured (BR/EDR + LE capable) but not powered, matching how
/// mgmt reports an adapter before SET_POWERED.
static SETTINGS: IrqSafeSpinLock<BTreeMap<u16, u32>> = IrqSafeSpinLock::new(BTreeMap::new());
const DEFAULT_SETTINGS: u32 = SETTING_BREDR | SETTING_LE;

/// Active mgmt discovery, keyed by HCI index: the discovery type
/// byte passed to START_DISCOVERY. The pump's central scan is the
/// mechanism; this map is the mgmt-level record (it gates
/// DEVICE_FOUND publication and validates STOP_DISCOVERY).
static DISCOVERING: IrqSafeSpinLock<BTreeMap<u16, u8>> = IrqSafeSpinLock::new(BTreeMap::new());

/// Blocked peers per controller (BLOCK_DEVICE 0x0026 /
/// UNBLOCK_DEVICE 0x0027): `[address_type, bd_addr]` keys, the
/// same peer key shape as [`PENDING_PAIR`]. Linux keeps this as
/// the hdev reject list. The passive scan passes blocked peers
/// over, a PAIR_DEVICE for one waits, and the pump ends the link of
/// one that completes anyway (inbound or paged). A link from before
/// stays.
static BLOCKED: IrqSafeSpinLock<BTreeMap<u16, BTreeSet<[u8; 7]>>> =
    IrqSafeSpinLock::new(BTreeMap::new());

/// Whether `peer` (`[address_type, bd_addr]`, mgmt address types)
/// is blocked on controller `index`. The pump's auto-connect
/// engine translates its HCI address types before asking.
pub(crate) fn is_blocked(index: u16, peer: &[u8; 7]) -> bool {
    BLOCKED
        .lock()
        .get(&index)
        .is_some_and(|set| set.contains(peer))
}

/// Device ID recorded by SET_DEVICE_ID (0x0028), keyed by HCI
/// index: `(source, vendor, product, version)`. Linux puts this
/// in the BR/EDR EIR; NARF does not emit EIR yet, so the value is
/// stored (and survives power/SSP toggles, per mgmt(7)) for the
/// EIR writer, not advertised today — disclosed, not faked.
static DEVICE_ID: IrqSafeSpinLock<BTreeMap<u16, [u16; 4]>> = IrqSafeSpinLock::new(BTreeMap::new());

/// Whether wideband speech (mSBC eSCO) is enabled on `index`
/// (SET_WIDEBAND_SPEECH 0x0047). The SCO setup path consults
/// this before accepting a transparent-air-coding voice setting.
pub(crate) fn wideband_speech(index: u16) -> bool {
    current_settings(index) & SETTING_WIDEBAND_SPEECH != 0
}

/// LE scan parameters recorded by SET_SCAN_PARAMS, keyed by HCI
/// index: (interval, window) in 0.625 ms units. Used by the next
/// START_DISCOVERY; unset means the GAP default (30 ms / 30 ms).
static SCAN_PARAMS: IrqSafeSpinLock<BTreeMap<u16, (u16, u16)>> =
    IrqSafeSpinLock::new(BTreeMap::new());

/// Pairings started by mgmt PAIR_DEVICE and still awaiting their
/// async completion: (index, peer `[address_type, bd_addr]`), with the
/// socket that has asked. The
/// pump clears an entry (and publishes the Command Complete) when
/// the initiator session ends; responder pairings and direct
/// `pump::smp_initiate_pairing` calls never create one.
static PENDING_PAIR: IrqSafeSpinLock<BTreeMap<(u16, [u8; 7]), MgmtSocket>> =
    IrqSafeSpinLock::new(BTreeMap::new());

/// BR/EDR pairings started by mgmt PAIR_DEVICE and still owed their
/// Command Complete: (index, bd_addr). Kept apart from
/// [`PENDING_PAIR`], whose `[address_type, bd_addr]` key cannot tell
/// a BR/EDR peer from an LE public one with the same address.
static PENDING_PAIR_BREDR: IrqSafeSpinLock<BTreeMap<(u16, [u8; 6]), MgmtSocket>> =
    IrqSafeSpinLock::new(BTreeMap::new());

/// BR/EDR link keys per controller (Linux `hdev->link_keys`): filled
/// by Link Key Notifications as pairings complete and by
/// LOAD_LINK_KEYS from bluetoothd, read by the pump to answer Link
/// Key Requests. Every new key is reported to userspace with
/// NEW_LINK_KEY, which is how it reaches disk.
static LINK_KEYS: IrqSafeSpinLock<BTreeMap<u16, crate::classic_security::LinkKeyStore>> =
    IrqSafeSpinLock::new(BTreeMap::new());

/// The link key controller `index` holds for `bd_addr`, if any that
/// userspace has not blocked (Linux `hci_find_link_key`).
pub(crate) fn link_key(index: u16, bd_addr: &[u8; 6]) -> Option<crate::classic_security::LinkKey> {
    let held = LINK_KEYS
        .lock()
        .get(&index)
        .and_then(|keys| keys.lookup(bd_addr).copied());
    held.filter(|key| !identity::is_blocked(index, KeyKind::Link, &key.value))
}

/// Store a new link key for controller `index`, replacing the peer's
/// old one. Returns the replaced key's type.
pub(crate) fn store_link_key(index: u16, key: crate::classic_security::LinkKey) -> Option<u8> {
    LINK_KEYS.lock().entry(index).or_default().store(key)
}

/// Drop controller `index`'s link key for `bd_addr`. True when one
/// was held.
pub(crate) fn forget_link_key(index: u16, bd_addr: &[u8; 6]) -> bool {
    LINK_KEYS
        .lock()
        .get_mut(&index)
        .is_some_and(|keys| keys.forget(bd_addr))
}

/// Whether controller `index` is BONDABLE (mgmt SET_BONDABLE). The
/// pump refuses a bonding pairing on a controller that is not.
pub(crate) fn bondable(index: u16) -> bool {
    current_settings(index) & SETTING_BONDABLE != 0
}

/// Whether controller `index` is CONNECTABLE (mgmt SET_CONNECTABLE).
/// The pump refuses inbound BR/EDR connections on one that is not.
pub(crate) fn connectable(index: u16) -> bool {
    current_settings(index) & SETTING_CONNECTABLE != 0
}

/// Whether controller `index` does BR/EDR (mgmt SET_BREDR).
pub(crate) fn does_bredr(index: u16) -> bool {
    current_settings(index) & SETTING_BREDR != 0
}

/// Whether controller `index` does Secure Simple Pairing (mgmt SET_SSP).
pub(crate) fn simple_pairing(index: u16) -> bool {
    current_settings(index) & SETTING_SSP != 0
}

/// IO capability per controller, set by SET_IO_CAPABILITY
/// (mgmt-api 0x0018) and used for responder pairings and
/// Security-Request-triggered initiations; PAIR_DEVICE carries
/// its own io_cap, which temporarily overrides this for that one
/// pairing. Defaults to NoInputNoOutput (0x03) — the Just Works
/// behaviour all earlier pairings had.
static IO_CAPABILITY: IrqSafeSpinLock<BTreeMap<u16, u8>> = IrqSafeSpinLock::new(BTreeMap::new());

/// IO capability the pump advertises for controller `index`:
/// the SET_IO_CAPABILITY value, or NoInputNoOutput when unset.
pub(crate) fn io_capability(index: u16) -> u8 {
    *IO_CAPABILITY
        .lock()
        .get(&index)
        .unwrap_or(&(crate::smp::IoCapability::NoInputNoOutput as u8))
}

/// A DISCONNECT that waits for its link to end.
struct PendingDisconnect {
    index: u16,
    handle: u16,
    /// The mgmt addr_info that it named, for the Command Complete.
    addr_info: [u8; 7],
    /// Who has sent it.
    from: MgmtSocket,
}

/// Every DISCONNECT that has not been answered, in the order they came (issue
/// #1527). [`disconnect_complete`] answers those for one link;
/// `pump::disconnect` alone, as UNPAIR_DEVICE calls it, adds none.
static PENDING_DISCONNECT: IrqSafeSpinLock<Vec<PendingDisconnect>> =
    IrqSafeSpinLock::new(Vec::new());

/// Controllers whose local name / Class of Device userspace set via
/// mgmt (SET_LOCAL_NAME / SET_DEV_CLASS). Power-on re-writes those
/// stored values after HCI_Reset instead of re-reading the
/// controller's defaults (mgmt(7): the values "will be remembered
/// when switching the controller off and back on again").
static NAME_SET: IrqSafeSpinLock<BTreeSet<u16>> = IrqSafeSpinLock::new(BTreeSet::new());
static CLASS_SET: IrqSafeSpinLock<BTreeSet<u16>> = IrqSafeSpinLock::new(BTreeSet::new());

/// Controllers whose discoverable was enabled with a timeout
/// (mgmt(7): a timeout-based discoverable expires when the
/// controller is powered off). The timeout itself is accepted but
/// never enforced — there is no mgmt timer yet; see the remainder
/// note on the issue.
static DISCOV_TIMEOUT: IrqSafeSpinLock<BTreeSet<u16>> = IrqSafeSpinLock::new(BTreeSet::new());

/// Controllers whose own half of every pairing is the debug key pair of the
/// specification (SET_DEBUG_KEYS 0x02, Linux `HCI_USE_DEBUG_KEYS`).
static USE_DEBUG_KEYS: IrqSafeSpinLock<BTreeSet<u16>> = IrqSafeSpinLock::new(BTreeSet::new());

/// Whether controller `index` pairs with the debug key pair.
pub(crate) fn uses_debug_keys(index: u16) -> bool {
    USE_DEBUG_KEYS.lock().contains(&index)
}

/// Whether controller `index` keeps the debug keys that a pairing gives,
/// whichever side brought the debug key pair.
pub(crate) fn keeps_debug_keys(index: u16) -> bool {
    current_settings(index) & SETTING_DEBUG_KEYS != 0
}

/// Advertising mode recorded by SET_ADVERTISING (0x0029), keyed by
/// HCI index: 0 = off, 1 = on respecting the connectable setting,
/// 2 = connectable. The settings bitmap carries only the on/off
/// bit (SETTING_ADVERTISING), which says nothing of the instances of
/// ADD_ADVERTISING (Linux `get_current_settings`); the mode lives here
/// because the bitmap cannot distinguish 0x01 from 0x02.
static ADVERTISING: IrqSafeSpinLock<BTreeMap<u16, u8>> = IrqSafeSpinLock::new(BTreeMap::new());

/// Appearance recorded by SET_APPEARANCE (0x0043), keyed by HCI
/// index (`hdev->appearance`). Zero (absent) is Unknown and is not
/// emitted; a nonzero value is carried in the legacy advertising
/// scan response as the Appearance AD record (0x19), which is
/// where the kernel's scan-response render puts it
/// (`MGMT_ADV_FLAG_APPEARANCE`).
static APPEARANCE: IrqSafeSpinLock<BTreeMap<u16, u16>> = IrqSafeSpinLock::new(BTreeMap::new());

/// Selected PHYs recorded by SET_PHY_CONFIGURATION (0x0045), keyed
/// by HCI index (`hdev->le_selected_phys`): a `MGMT_PHY_*` bitmask.
/// Absent means the default selection — every supported PHY, which
/// is what a controller comes up with before userspace narrows it.
static SELECTED_PHY: IrqSafeSpinLock<BTreeMap<u16, u32>> = IrqSafeSpinLock::new(BTreeMap::new());

/// SET_EXTERNAL_CONFIG (0x0038) toggle per controller: whether
/// userspace owns controller configuration. Recorded only —
/// no controller in tree needs external config to come up, so
/// READ_CONFIG_INFO reports no missing options either way.
static EXTERNAL_CONFIG: IrqSafeSpinLock<BTreeMap<u16, bool>> =
    IrqSafeSpinLock::new(BTreeMap::new());

/// The appearance recorded for controller `index` (0 = Unknown).
pub(crate) fn appearance(index: u16) -> u16 {
    APPEARANCE.lock().get(&index).copied().unwrap_or(0)
}

/// One advertising instance recorded by ADD_ADVERTISING (0x003e),
/// keyed by HCI index. The legacy advertising path carries a single
/// set, so at most one instance exists per controller
/// (`max_instances` reports 1): adding a second, different instance
/// is BUSY until the first is removed, and re-adding the same
/// instance updates it in place. Extended-advertising multi-set
/// rotation is the remainder of #4064. The legacy set carries the
/// first one while the global SET_ADVERTISING mode (instance 0) is
/// off, and removing the last one then disables advertising.
#[derive(Clone, Debug, PartialEq, Eq)]
struct AdvInstance {
    id: u8,
    flags: u32,
    adv_data: Vec<u8>,
    scan_rsp: Vec<u8>,
    /// ADD_ADVERTISING duration/timeout seconds (0 = none);
    /// expiry is driven by [`tick_advertising`] through the
    /// shared adv-instance registry accounting (#4064).
    duration_s: u16,
    timeout_s: u16,
    elapsed_s: u32,
}
/// Every recorded instance per controller, in add order. The
/// legacy set carries the first; removing/expiring it rotates
/// the next onto the set. Capacity is the shared registry's
/// `MAX_INSTANCES`, reported by READ_ADV_FEATURES.
static ADV_INSTANCE: IrqSafeSpinLock<BTreeMap<u16, Vec<AdvInstance>>> =
    IrqSafeSpinLock::new(BTreeMap::new());

/// The instance the legacy set currently carries for `index`.
fn adv_instance(index: u16) -> Option<AdvInstance> {
    ADV_INSTANCE
        .lock()
        .get(&index)
        .and_then(|v| v.first().cloned())
}

/// All recorded instance IDs for `index`, in add order.
fn adv_instance_ids(index: u16) -> Vec<u8> {
    ADV_INSTANCE
        .lock()
        .get(&index)
        .map(|v| v.iter().map(|i| i.id).collect())
        .unwrap_or_default()
}

/// Whether anything (global mode or an instance) is advertising.
fn advertising_active(index: u16) -> bool {
    advertising_mode(index) != 0
        || ADV_INSTANCE
            .lock()
            .get(&index)
            .is_some_and(|v| !v.is_empty())
}

/// Static random address recorded by SET_STATIC_ADDRESS (0x002b),
/// keyed by HCI index. Present only while a non-ANY address is
/// configured; removing the entry disables it. The address is
/// programmed into the controller at power-on (LE Set Random
/// Address), never at set time — the kernel programs it during
/// setup, and setting it is limited to the powered-off state.
static STATIC_ADDR: IrqSafeSpinLock<BTreeMap<u16, [u8; 6]>> = IrqSafeSpinLock::new(BTreeMap::new());

/// Privacy mode + local IRK recorded by SET_PRIVACY (0x002f),
/// keyed by HCI index: (mode, local IRK). Present only while
/// privacy is on (mode 0x01 or 0x02); mode 0x00 removes the entry
/// and zeroes the IRK, as the kernel does. The IRK is the local
/// key for the resolvable private address — never a peer's key.
static PRIVACY: IrqSafeSpinLock<BTreeMap<u16, (u8, [u8; 16])>> =
    IrqSafeSpinLock::new(BTreeMap::new());

/// Test-only: drain all mgmt state (settings, discovery, scan
/// parameters, pending pairings, pending disconnects,
/// userspace-set identity, IO capability, remote OOB data,
/// advertising / static-address / privacy / loaded-key state).
#[doc(hidden)]
pub fn __test_reset() {
    crate::coex::__test_reset();
    SETTINGS.lock().clear();
    DISCOVERING.lock().clear();
    BLOCKED.lock().clear();
    DEVICE_ID.lock().clear();
    SCAN_PARAMS.lock().clear();
    PENDING_PAIR.lock().clear();
    PENDING_PAIR_BREDR.lock().clear();
    LINK_KEYS.lock().clear();
    IO_CAPABILITY.lock().clear();
    oob::__test_reset();
    PENDING_DISCONNECT.lock().clear();
    NAME_SET.lock().clear();
    CLASS_SET.lock().clear();
    DISCOV_TIMEOUT.lock().clear();
    USE_DEBUG_KEYS.lock().clear();
    secure_conn::__test_reset();
    facts::__test_reset();
    accept::__test_reset();
    ADVERTISING.lock().clear();
    APPEARANCE.lock().clear();
    SELECTED_PHY.lock().clear();
    ADV_INSTANCE.lock().clear();
    STATIC_ADDR.lock().clear();
    PRIVACY.lock().clear();
    identity::__test_reset();
    crate::autoconnect::__test_reset();
    crate::iso_conn::__test_reset();
    EXTERNAL_CONFIG.lock().clear();
}

/// Tell every mgmt socket of a change but `from`, which has asked for it and
/// reads of it in the reply (Linux `mgmt_event` with `skip_sk`).
fn publish_but(from: MgmtSocket, event: &[u8]) {
    publish_mgmt_frame(event, MgmtAudience::AllBut(from));
}

/// End a command of `from` that was not answered at once (Linux
/// `mgmt_cmd_complete` with the socket of the pending command).
fn answer(from: MgmtSocket, reply: &[u8]) {
    publish_mgmt_frame(reply, MgmtAudience::Only(from));
}

pub(crate) fn current_settings(index: u16) -> u32 {
    *SETTINGS.lock().entry(index).or_insert(DEFAULT_SETTINGS)
}

/// The mgmt state `hci_debugfs.c` shows for controller `index`.
#[derive(Clone, Debug, Default)]
pub(crate) struct DebugState {
    /// BR/EDR is enabled (`HCI_BREDR_ENABLED`).
    pub bredr: bool,
    /// `hdev->static_addr`, wire order.
    pub static_addr: Option<[u8; 6]>,
    /// `hdev->random_addr`: the address last programmed with LE Set
    /// Random Address, wire order.
    pub random_addr: Option<[u8; 6]>,
    /// `hdev->irk`, the local IRK (zero while privacy is off).
    pub irk: [u8; 16],
    /// `hdev->rpa`, wire order.
    pub rpa: Option<[u8; 6]>,
    /// The peers' identity resolving keys.
    pub irks: Vec<Irk>,
    /// SET_BLOCKED_KEYS' keys.
    pub blocked_keys: Vec<identity::BlockedKey>,
    /// ADD_REMOTE_OOB_DATA's data per peer, by mgmt address type.
    pub remote_oob: Vec<([u8; 7], RemoteOob)>,
}

/// Snapshot of controller `index`'s [`DebugState`].
pub(crate) fn debug_state(index: u16) -> DebugState {
    DebugState {
        bredr: SETTINGS
            .lock()
            .get(&index)
            .copied()
            .unwrap_or(DEFAULT_SETTINGS)
            & SETTING_BREDR
            != 0,
        static_addr: STATIC_ADDR.lock().get(&index).copied(),
        random_addr: identity::programmed(index),
        irk: PRIVACY.lock().get(&index).map_or([0; 16], |(_, irk)| *irk),
        rpa: identity::last_own_rpa(index).map(|(rpa, _)| rpa),
        irks: identity::irks(index).to_vec(),
        blocked_keys: identity::blocked(index).to_vec(),
        remote_oob: oob::remotes(index),
    }
}

fn set_setting_bit(index: u16, bit: u32, on: bool) -> u32 {
    let mut table = SETTINGS.lock();
    let settings = table.entry(index).or_insert(DEFAULT_SETTINGS);
    if on {
        *settings |= bit;
    } else {
        *settings &= !bit;
    }
    *settings
}

/// A mode-setting command (`SET_CONNECTABLE` / `SET_SSP` / …):
/// validate the index + the mode value, then push the new state to
/// the controller and record it only once the controller accepts
/// it. `max_val` is 1 for on/off modes, 2 for limited discoverable.
///
/// Couplings, from mgmt(7):
/// - SET_DISCOVERABLE(on) while connectable is off → REJECTED.
/// - SET_CONNECTABLE(0) also switches discoverable off (and
///   expires a discoverable timeout); switching connectable back
///   on does not restore discoverable.
/// - When the controller is not powered, the setting is recorded
///   and applied on the next power-on (no HCI now) — except a
///   discoverable-with-timeout, which is NOT_POWERED while off.
///
/// A failed HCI write leaves the bitmap unchanged and replies
/// CMD_STATUS with the failure (FAILED, or TIMEOUT when the
/// Command Complete never arrived).
fn set_mode(
    index: u16,
    from: MgmtSocket,
    opcode: u16,
    params: &[u8],
    bit: u32,
    max_val: u8,
) -> Vec<u8> {
    if (index as usize) >= controller::controller_count() {
        return cmd_status(index, opcode, STATUS_INVALID_INDEX);
    }
    if params.is_empty() || params[0] > max_val {
        return cmd_status(index, opcode, STATUS_INVALID_PARAMS);
    }
    let on = params[0] != 0;
    if bit == SETTING_FAST_CONNECTABLE && current_settings(index) & SETTING_BREDR == 0 {
        // Fast connectable needs BR/EDR (kernel set_fast_connectable
        // returns NOT_SUPPORTED without HCI_BREDR_ENABLED).
        return cmd_status(index, opcode, STATUS_NOT_SUPPORTED);
    }
    let current = current_settings(index);
    if bit == SETTING_DISCOVERABLE && on && current & SETTING_CONNECTABLE == 0 {
        return cmd_status(index, opcode, STATUS_REJECTED);
    }
    // Prospective bitmap, couplings included.
    let mut new = current;
    if on {
        new |= bit;
    } else {
        new &= !bit;
    }
    if bit == SETTING_CONNECTABLE && !on {
        new &= !SETTING_DISCOVERABLE;
    }
    let powered = current & SETTING_POWERED != 0;
    // Turning LE off also switches advertising off: advertising
    // without LE host support is meaningless, and the recorded
    // mode is dropped with the commit below (powered: the live
    // advertisement is disabled first; unpowered: nothing is live).
    let clear_advertising = bit == SETTING_LE && !on && advertising_active(index);
    if powered {
        // Issue the HCI first; record only on success.
        let mut result = if bit == SETTING_DISCOVERABLE || bit == SETTING_CONNECTABLE {
            apply_scan_enable(index, new)
        } else if bit == SETTING_BONDABLE {
            // Host policy only — no HCI command exists for bondable.
            Ok(())
        } else {
            apply_single_setting(index, bit, on)
        };
        if result.is_ok() && clear_advertising {
            result = issue(index, op::HCI_LE_SET_ADVERTISING_ENABLE, &[0]).map(|_| ());
        }
        // Connectable / discoverable change the advertising flags
        // (and, for mode 0x01, the advertising type): refresh the
        // live advertisement with the prospective bitmap so the air
        // matches the settings, still before the commit.
        if result.is_ok()
            && (bit == SETTING_DISCOVERABLE
                || bit == SETTING_CONNECTABLE
                // Limited privacy looks at it (Linux `set_bondable`).
                || (bit == SETTING_BONDABLE && privacy_mode(index) == PRIVACY_LIMITED))
            && advertising_active(index)
            && !DISCOVERING.lock().contains_key(&index)
        {
            result = apply_advertising_with(index, new);
            // SET_CONNECTABLE fails where the controller does not advertise
            // next to its links (Linux `hci_update_connectable_sync`); the
            // others leave the advertisement for the end of the link.
            if bit != SETTING_CONNECTABLE && result == Err(STATUS_INVALID_PARAMS) {
                result = Ok(());
            }
        }
        if let Err(status) = result {
            return cmd_status(index, opcode, status);
        }
    } else if bit == SETTING_DISCOVERABLE && on && params.len() >= 3 {
        // Discoverable with a timeout while unpowered → NOT_POWERED
        // (mgmt(7)). A timeout-less discoverable is recorded like
        // any other setting.
        let timeout = u16::from_le_bytes([params[1], params[2]]);
        if timeout != 0 {
            return cmd_status(index, opcode, STATUS_NOT_POWERED);
        }
    }
    // Commit the prospective bitmap (the coupling may have changed
    // two bits) and tell every mgmt socket the new state.
    if clear_advertising {
        new &= !SETTING_ADVERTISING;
    }
    {
        let mut table = SETTINGS.lock();
        *table.entry(index).or_insert(DEFAULT_SETTINGS) = new;
    }
    if clear_advertising {
        ADVERTISING.lock().remove(&index);
        identity::set_advertised(index, None);
        // The instance goes with the global mode (see
        // ADV_INSTANCE): LE off drops recorded advertising, and
        // userspace is told the instance is gone.
        let instances = ADV_INSTANCE.lock().remove(&index);
        if let Some(instances) = instances {
            for inst in instances {
                narf_filesystem::bluetooth::publish_mgmt_event(&frame(
                    EV_ADVERTISING_REMOVED,
                    index,
                    &[inst.id],
                ));
            }
        }
    }
    if bit == SETTING_DISCOVERABLE {
        if on && params.len() >= 3 && u16::from_le_bytes([params[1], params[2]]) != 0 {
            DISCOV_TIMEOUT.lock().insert(index);
        } else {
            DISCOV_TIMEOUT.lock().remove(&index);
        }
    } else if bit == SETTING_CONNECTABLE && !on {
        // The coupling switched discoverable off: its timeout (if
        // any) expires with it.
        DISCOV_TIMEOUT.lock().remove(&index);
    }
    if bit == SETTING_LE && on {
        // Peers that were waited for meanwhile are looked for again.
        crate::pump::kick(index as usize);
    }
    publish_but(from, &new_settings(index, new));
    cmd_complete(index, opcode, STATUS_SUCCESS, &new.to_le_bytes())
}

/// Power the controller on: HCI_Reset, the default event mask, the
/// identity (re-written when userspace set it, else re-read from
/// the controller — a reset restores the controller's defaults),
/// then every HCI-backed setting recorded in the bitmap. Any
/// failure aborts the power-on; POWERED stays off.
fn power_on_apply(index: u16) -> Result<(), u8> {
    let ctrl = controller(index).ok_or(STATUS_INVALID_INDEX)?;
    ctrl.reset().map_err(|e| hci_status(&e))?;
    crate::pump::note_controller_reset(index as usize);
    identity::set_advertised(index, None);
    identity::set_programmed(index, None);
    issue(
        index,
        op::HCI_SET_EVENT_MASK,
        &controller::DEFAULT_EVENT_MASK,
    )?;
    let _ = facts::learn(index);
    let Some(ctrl) = controller(index) else {
        return Err(STATUS_INVALID_INDEX);
    };
    // Identity: re-write what userspace set, which has been told of the
    // name when it was set, else re-read what the reset left and refresh
    // the stored copy (announcing only a change).
    if NAME_SET.lock().contains(&index) {
        let info = ctrl.info();
        issue(index, op::HCI_WRITE_LOCAL_NAME, &info.local_name)?;
    } else {
        let ret = issue(index, op::HCI_READ_LOCAL_NAME, &[])?;
        if ret.len() < 249 {
            return Err(STATUS_FAILED);
        }
        let mut name = [0u8; 248];
        name.copy_from_slice(&ret[1..249]);
        let old = ctrl.info();
        let short = old.short_name;
        ctrl.set_local_name(name, short);
        if old.local_name != name {
            let told = local_name_changed(index, &name, &short);
            narf_filesystem::bluetooth::publish_mgmt_event(&told);
            ext_info::changed(index, MgmtSocket::NONE);
        }
    }
    if CLASS_SET.lock().contains(&index) {
        let class = ctrl.info().dev_class;
        issue(index, op::HCI_WRITE_CLASS_OF_DEVICE, &class)?;
        narf_filesystem::bluetooth::publish_mgmt_event(&class_of_dev_changed(index, class));
        ext_info::changed(index, MgmtSocket::NONE);
    } else {
        let ret = issue(index, op::HCI_READ_CLASS_OF_DEVICE, &[])?;
        if ret.len() < 4 {
            return Err(STATUS_FAILED);
        }
        let mut class = [0u8; 3];
        class.copy_from_slice(&ret[1..4]);
        let old = ctrl.info().dev_class;
        ctrl.set_dev_class(class);
        if old != class {
            narf_filesystem::bluetooth::publish_mgmt_event(&class_of_dev_changed(index, class));
            ext_info::changed(index, MgmtSocket::NONE);
        }
    }
    // Recorded settings, in one place so power-on and set-mode
    // cannot drift apart: scan state, then the single settings.
    let settings = current_settings(index);
    apply_scan_enable(index, settings)?;
    apply_single_setting(
        index,
        SETTING_LINK_SECURITY,
        settings & SETTING_LINK_SECURITY != 0,
    )?;
    apply_single_setting(index, SETTING_SSP, settings & SETTING_SSP != 0)?;
    apply_single_setting(index, SETTING_LE, settings & SETTING_LE != 0)?;
    secure_conn::apply(index, settings & SETTING_SECURE_CONN != 0)?;
    apply_single_setting(
        index,
        SETTING_FAST_CONNECTABLE,
        settings & SETTING_FAST_CONNECTABLE != 0,
    )?;
    // Static address / privacy, then advertising: the random
    // address must be programmed before advertising starts (an
    // RPA when privacy is on, else the static address when one is
    // in use), the resolving list before address resolution is
    // enabled, and a recorded advertisement is re-started last.
    // Each step is a no-op (no HCI) unless its feature is on, so
    // the default power-on issues no extra commands.
    apply_le_event_mask(index)?;
    let _ = program_random_address(index, settings, privacy_mode(index) != 0)?;
    apply_resolving_list(index)?;
    // A recorded PHY selection survives the reset only if it is
    // re-programmed (HCI_LE_Set_Default_PHY); no selection recorded
    // means the controller default, so the common power-on issues
    // no extra command.
    if settings & SETTING_LE != 0 {
        let selected = SELECTED_PHY.lock().get(&index).copied();
        if let Some(selected) = selected {
            issue(
                index,
                op::HCI_LE_SET_DEFAULT_PHY,
                &[0, selected as u8, selected as u8],
            )?;
        }
    }
    if settings & SETTING_LE != 0 && advertising_active(index) {
        apply_advertising_with(index, settings)?;
    }
    Ok(())
}

/// Stop an active mgmt discovery without reporting a failure:
/// the LE scan must not outlive power-off. Best-effort — the scan
/// may already be stopped (a connect is in flight, or the pump is
/// gone); the mgmt state is cleared either way.
fn stop_discovery_quiet(index: u16) {
    let disc_type = DISCOVERING.lock().remove(&index);
    if let Some(disc_type) = disc_type {
        let _ = crate::pump::discovery_stop(index as usize);
        narf_filesystem::bluetooth::publish_mgmt_event(&discovering(index, disc_type, false));
    }
}

/// The power transition behind SET_POWERED and the HCIDEVUP/DOWN
/// ioctls. `Ok(settings)` is the post-transition bitmap;
/// `Err(status)` leaves the bitmap untouched (a failed power-on
/// keeps POWERED off; a failed power-off never happens — power-off
/// is host-side state, and its HCI is best-effort).
fn set_powered_inner(index: u16, from: MgmtSocket, on: bool) -> Result<u32, u8> {
    if (index as usize) >= controller::controller_count() {
        return Err(STATUS_INVALID_INDEX);
    }
    let current = current_settings(index);
    let powered = current & SETTING_POWERED != 0;
    if on == powered {
        return Ok(current);
    }
    if on {
        // Linux hci_dev_open_sync: -ERFKILL while HCI_RFKILLED.
        if crate::rfkill::is_blocked(index as usize) {
            return Err(STATUS_RFKILLED);
        }
        // Power-on resets the controller: the auto-connect engine
        // must reprogram its accept list and create.
        crate::autoconnect::note_power_on(index as usize);
        power_on_apply(index)?;
        let settings = set_setting_bit(index, SETTING_POWERED, true);
        // #820: power-on clears the mgmt park (power-off parks it below).
        apply_powered(index, true);
        publish_but(from, &new_settings(index, settings));
        Ok(settings)
    } else {
        drop_timed_instances(index);
        stop_discovery_quiet(index);
        // Nothing is scanned for or called while the host considers the
        // controller off, and no link stays.
        crate::pump::quiesce_background(index as usize);
        // Quiesce BR/EDR scans; best-effort — there is no HCI
        // power-off command in Core 5.3, and power-off must succeed
        // even against a wedged controller.
        let _ = issue(index, op::HCI_WRITE_SCAN_ENABLE, &[0]);
        accept::note_scan(index, 0);
        let mut settings = set_setting_bit(index, SETTING_POWERED, false);
        // #820: power-off parks the controller (its pump stops
        // touching the transport).
        apply_powered(index, false);
        // A timeout-based discoverable expires on power-off (mgmt(7)).
        if DISCOV_TIMEOUT.lock().remove(&index) {
            settings = set_setting_bit(index, SETTING_DISCOVERABLE, false);
        }
        // The RPA epoch ends with the power epoch: the next
        // power-on generates a fresh RPA, and any programmed
        // random address is forgotten with the controller state.
        identity::drop_own_rpa(index);
        oob::forget_local(index);
        identity::set_advertised(index, None);
        identity::set_programmed(index, None);
        publish_but(from, &new_settings(index, settings));
        Ok(settings)
    }
}

/// SET_DEV_CLASS (0x000e): `major, minor` (2 bytes). The stored
/// service byte is kept — the mgmt command carries no service
/// classes. Powered: write to the controller, store, announce,
/// reply the 3-byte class. Unpowered: store only; the reply is
/// 0x000000 and the value is announced on power-on (mgmt(7)).
fn set_dev_class(index: u16, params: &[u8]) -> Vec<u8> {
    if (index as usize) >= controller::controller_count() {
        return cmd_status(index, OP_SET_DEV_CLASS, STATUS_INVALID_INDEX);
    }
    if params.len() < 2 {
        return cmd_status(index, OP_SET_DEV_CLASS, STATUS_INVALID_PARAMS);
    }
    let Some(ctrl) = controller(index) else {
        return cmd_status(index, OP_SET_DEV_CLASS, STATUS_INVALID_INDEX);
    };
    let mut class = ctrl.info().dev_class;
    class[1] = params[0];
    class[2] = params[1];
    if current_settings(index) & SETTING_POWERED != 0 {
        if let Err(status) = issue(index, op::HCI_WRITE_CLASS_OF_DEVICE, &class) {
            return cmd_status(index, OP_SET_DEV_CLASS, status);
        }
        ctrl.set_dev_class(class);
        CLASS_SET.lock().insert(index);
        narf_filesystem::bluetooth::publish_mgmt_event(&class_of_dev_changed(index, class));
        ext_info::changed(index, MgmtSocket::NONE);
    } else {
        ctrl.set_dev_class(class);
        CLASS_SET.lock().insert(index);
        // No event, no HCI: the reply is the zeroed class and the
        // value is announced when the controller powers on.
        return cmd_complete(index, OP_SET_DEV_CLASS, STATUS_SUCCESS, &[0, 0, 0]);
    }
    cmd_complete(index, OP_SET_DEV_CLASS, STATUS_SUCCESS, &class)
}

/// SET_LOCAL_NAME (0x000f): 249-byte name + 11-byte short name.
/// Both must be NUL-terminated (mgmt(7)) or the command is
/// INVALID_PARAMS. Powered: written to the controller, stored and
/// echoed. Unpowered: stored and echoed, and the controller gets it at
/// power-on. The other mgmt sockets are told either way, and not when the
/// names are what they were (Linux `set_local_name`).
fn set_local_name(index: u16, from: MgmtSocket, params: &[u8]) -> Vec<u8> {
    if (index as usize) >= controller::controller_count() {
        return cmd_status(index, OP_SET_LOCAL_NAME, STATUS_INVALID_INDEX);
    }
    if params.len() < MGMT_MAX_NAME_LENGTH + MGMT_MAX_SHORT_NAME_LENGTH {
        return cmd_status(index, OP_SET_LOCAL_NAME, STATUS_INVALID_PARAMS);
    }
    // Echo: name (249) + short name (11), exactly as sent.
    let echo = &params[..MGMT_MAX_NAME_LENGTH + MGMT_MAX_SHORT_NAME_LENGTH];
    let (name, short) = echo.split_at(MGMT_MAX_NAME_LENGTH);
    if name[MGMT_MAX_NAME_LENGTH - 1] != 0 || short[MGMT_MAX_SHORT_NAME_LENGTH - 1] != 0 {
        return cmd_status(index, OP_SET_LOCAL_NAME, STATUS_INVALID_PARAMS);
    }
    let Some(ctrl) = controller(index) else {
        return cmd_status(index, OP_SET_LOCAL_NAME, STATUS_INVALID_INDEX);
    };
    let mut name248 = [0u8; 248];
    name248.copy_from_slice(&name[..248]);
    let mut short10 = [0u8; 10];
    short10.copy_from_slice(&short[..10]);
    let known = ctrl.info();
    if known.local_name == name248 && known.short_name == short10 {
        return cmd_complete(index, OP_SET_LOCAL_NAME, STATUS_SUCCESS, echo);
    }
    if current_settings(index) & SETTING_POWERED != 0 {
        if let Err(status) = issue(index, op::HCI_WRITE_LOCAL_NAME, &name248) {
            return cmd_status(index, OP_SET_LOCAL_NAME, status);
        }
    }
    ctrl.set_local_name(name248, short10);
    NAME_SET.lock().insert(index);
    publish_but(from, &local_name_changed(index, &name248, &short10));
    ext_info::changed(index, from);
    cmd_complete(index, OP_SET_LOCAL_NAME, STATUS_SUCCESS, echo)
}

/// SET_SCAN_PARAMS (0x002c): `interval, window` (LE, 0.625 ms
/// units). Bounds are the HCI LE scan bounds (§7.8.10):
/// 0x0004..=0x4000, window ≤ interval. No power gate — the
/// parameters are stored for the next START_DISCOVERY.
fn set_scan_params(index: u16, params: &[u8]) -> Vec<u8> {
    if (index as usize) >= controller::controller_count() {
        return cmd_status(index, OP_SET_SCAN_PARAMS, STATUS_INVALID_INDEX);
    }
    if params.len() < 4 {
        return cmd_status(index, OP_SET_SCAN_PARAMS, STATUS_INVALID_PARAMS);
    }
    let interval = u16::from_le_bytes([params[0], params[1]]);
    let window = u16::from_le_bytes([params[2], params[3]]);
    if !(0x0004..=0x4000).contains(&interval)
        || !(0x0004..=0x4000).contains(&window)
        || window > interval
    {
        return cmd_status(index, OP_SET_SCAN_PARAMS, STATUS_INVALID_PARAMS);
    }
    SCAN_PARAMS.lock().insert(index, (interval, window));
    crate::pump::kick(index as usize);
    cmd_complete(index, OP_SET_SCAN_PARAMS, STATUS_SUCCESS, &[])
}

/// Whether a discovery of type `kind` can run (Linux
/// `discovery_type_is_valid`).
fn check_discovery_type(index: u16, kind: u8) -> Result<(), u8> {
    let settings = current_settings(index);
    let needs = match kind {
        DISCOV_TYPE_BREDR => SETTING_BREDR,
        DISCOV_TYPE_LE => SETTING_LE,
        DISCOV_TYPE_INTERLEAVED => SETTING_BREDR | SETTING_LE,
        _ => return Err(STATUS_INVALID_PARAMS),
    };
    if settings & needs == needs {
        Ok(())
    } else {
        Err(STATUS_REJECTED)
    }
}

/// START_DISCOVERY (0x0023) and START_LIMITED_DISCOVERY (0x0041, only
/// devices that are discoverable for a limited time): `type (1)`, one of
/// `DISCOV_TYPE_*` (see [`check_discovery_type`]). Powered-only; a second
/// start while discovering is BUSY. Every answer echoes the type (Linux
/// `start_discovery_internal`). The discovery ends by itself, which
/// [`discovery_ended`] tells of.
fn start_discovery(index: u16, params: &[u8], opcode: u16, limited: bool) -> Vec<u8> {
    if (index as usize) >= controller::controller_count() {
        return cmd_status(index, opcode, STATUS_INVALID_INDEX);
    }
    let [kind] = *params else {
        return cmd_status(index, opcode, STATUS_INVALID_PARAMS);
    };
    if current_settings(index) & SETTING_POWERED == 0 {
        return cmd_complete(index, opcode, STATUS_NOT_POWERED, &[kind]);
    }
    if DISCOVERING.lock().contains_key(&index) {
        return cmd_complete(index, opcode, STATUS_BUSY, &[kind]);
    }
    if let Err(status) = check_discovery_type(index, kind) {
        return cmd_complete(index, opcode, status, &[kind]);
    }
    run_discovery(index, opcode, kind, limited, None)
}

/// START_SERVICE_DISCOVERY (0x003a, Linux `start_service_discovery`):
/// `type (1) + rssi (1) + uuid_count (2) + uuids (16 each)`. Only devices
/// with at least that RSSI (127 for any) that name one of the services are
/// reported, all of them without a UUID.
fn start_service_discovery(index: u16, params: &[u8]) -> Vec<u8> {
    let opcode = OP_START_SERVICE_DISCOVERY;
    if (index as usize) >= controller::controller_count() {
        return cmd_status(index, opcode, STATUS_INVALID_INDEX);
    }
    let [kind, rssi, lo, hi, uuids @ ..] = params else {
        return cmd_status(index, opcode, STATUS_INVALID_PARAMS);
    };
    let answer = |status| cmd_complete(index, opcode, status, &[*kind]);
    if current_settings(index) & SETTING_POWERED == 0 {
        return answer(STATUS_NOT_POWERED);
    }
    if DISCOVERING.lock().contains_key(&index) {
        return answer(STATUS_BUSY);
    }
    let count = usize::from(u16::from_le_bytes([*lo, *hi]));
    if uuids.len() != count * 16 {
        return answer(STATUS_INVALID_PARAMS);
    }
    if let Err(status) = check_discovery_type(index, *kind) {
        return answer(status);
    }
    let filter = crate::pump::ServiceFilter {
        rssi: *rssi as i8,
        uuids: uuids
            .chunks_exact(16)
            .filter_map(|uuid| uuid.first_chunk().copied())
            .collect(),
    };
    run_discovery(index, opcode, *kind, false, Some(filter))
}

/// Start the discovery that `opcode` asked for, and answer.
fn run_discovery(
    index: u16,
    opcode: u16,
    kind: u8,
    limited: bool,
    filter: Option<crate::pump::ServiceFilter>,
) -> Vec<u8> {
    use crate::pump::CentralError;
    DISCOVERING.lock().insert(index, kind);
    let status = match crate::pump::discovery_start(index as usize, kind, limited, filter) {
        Ok(()) => {
            narf_filesystem::bluetooth::publish_mgmt_event(&discovering(index, kind, true));
            return cmd_complete(index, opcode, STATUS_SUCCESS, &[kind]);
        }
        Err(CentralError::WrongPhase | CentralError::Busy) => STATUS_BUSY,
        Err(_) => STATUS_FAILED,
    };
    DISCOVERING.lock().remove(&index);
    cmd_complete(index, opcode, status, &[kind])
}

/// STOP_DISCOVERY (0x0024, Linux `stop_discovery`): `type`, which must be
/// that of the active discovery. BUSY while its scan is being started: a
/// retry lands once the scan is up.
fn stop_discovery(index: u16, params: &[u8]) -> Vec<u8> {
    let opcode = OP_STOP_DISCOVERY;
    if (index as usize) >= controller::controller_count() {
        return cmd_status(index, opcode, STATUS_INVALID_INDEX);
    }
    let [kind] = *params else {
        return cmd_status(index, opcode, STATUS_INVALID_PARAMS);
    };
    let active = DISCOVERING.lock().get(&index).copied();
    let status = match active {
        None => STATUS_REJECTED,
        Some(active) if active != kind => STATUS_INVALID_PARAMS,
        Some(_) => match crate::pump::discovery_stop(index as usize) {
            Ok(()) | Err(crate::pump::CentralError::NoPump) => {
                if DISCOVERING.lock().remove(&index).is_some() {
                    let ended = discovering(index, kind, false);
                    narf_filesystem::bluetooth::publish_mgmt_event(&ended);
                }
                STATUS_SUCCESS
            }
            Err(crate::pump::CentralError::Transport) => STATUS_FAILED,
            Err(_) => STATUS_BUSY,
        },
    };
    cmd_complete(index, opcode, status, &[kind])
}

/// CONFIRM_NAME (0x0025, Linux `confirm_name`): `addr (6) + type (1) +
/// name_known (1)`. Userspace says of a device that was reported with the
/// CONFIRM_NAME flag whether it knows its name. One whose name it does not
/// know is asked for it after the inquiry.
fn confirm_name(index: u16, params: &[u8]) -> Vec<u8> {
    let opcode = OP_CONFIRM_NAME;
    if (index as usize) >= controller::controller_count() {
        return cmd_status(index, opcode, STATUS_INVALID_INDEX);
    }
    let (Some(bd), Some(known)) = (params.first_chunk::<6>(), params.get(7)) else {
        return cmd_status(index, opcode, STATUS_INVALID_PARAMS);
    };
    let status = match crate::pump::discovery_confirm_name(index as usize, bd, *known != 0) {
        Some(Some(true)) => STATUS_SUCCESS,
        Some(Some(false)) => STATUS_INVALID_PARAMS,
        Some(None) | None => STATUS_FAILED,
    };
    cmd_complete(index, opcode, status, &params[..7])
}

/// The discovery of controller `index` has ended by itself (Linux
/// `hci_discovery_set_state` with `DISCOVERY_STOPPED`).
pub(crate) fn discovery_ended(index: usize) {
    let ended = DISCOVERING.lock().remove(&(index as u16));
    if let Some(kind) = ended {
        let event = discovering(index as u16, kind, false);
        narf_filesystem::bluetooth::publish_mgmt_event(&event);
    }
}

/// GET_CONNECTIONS (0x0015): count + one mgmt_addr_info per live
/// pump connection (mgmt.h `mgmt_rp_get_connections`). Powered-only;
/// an unattached pump reports an empty list.
fn get_connections(index: u16) -> Vec<u8> {
    if (index as usize) >= controller::controller_count() {
        return cmd_status(index, OP_GET_CONNECTIONS, STATUS_INVALID_INDEX);
    }
    if current_settings(index) & SETTING_POWERED == 0 {
        return cmd_status(index, OP_GET_CONNECTIONS, STATUS_NOT_POWERED);
    }
    // Those userspace has been told of, as Linux `get_connections`.
    let mut conns = crate::pump::connections(index as usize).unwrap_or_default();
    conns.retain(|c| c.told);
    let mut data = Vec::with_capacity(2 + 7 * conns.len());
    data.extend_from_slice(&(conns.len() as u16).to_le_bytes());
    for conn in conns {
        data.extend_from_slice(&conn.peer_addr[1..7]);
        data.push(if conn.le {
            match conn.peer_addr[0] {
                0 => ADDR_LE_PUBLIC,
                _ => ADDR_LE_RANDOM,
            }
        } else {
            ADDR_BREDR
        });
    }
    cmd_complete(index, OP_GET_CONNECTIONS, STATUS_SUCCESS, &data)
}

/// Handle of the live pump connection for `peer`
/// (`[address_type, bd_addr]`, HCI address type in [0]) on
/// transport `le`, if any. `None` covers both "no pump" and
/// "no such connection".
fn connection_handle(index: u16, peer: &[u8; 7], le: bool) -> Option<u16> {
    crate::pump::connections(index as usize).and_then(|conns| {
        conns
            .iter()
            .find(|c| c.peer_addr == *peer && c.le == le)
            .map(|c| c.handle)
    })
}

/// DISCONNECT (0x0014, Linux `disconnect`): `addr (6) + type (1)`, echoed in
/// every answer. A type past LE random is INVALID_PARAMS, an unpowered
/// controller NOT_POWERED, and a peer without a link DISCONNECTED. Otherwise
/// the link ends with reason Remote User Terminated Connection, and
/// [`disconnect_complete`] answers when it has. A second DISCONNECT for the
/// same peer waits for that too.
fn disconnect_device(index: u16, from: MgmtSocket, params: &[u8]) -> Vec<Vec<u8>> {
    if (index as usize) >= controller::controller_count() {
        return alloc::vec![cmd_status(index, OP_DISCONNECT, STATUS_INVALID_INDEX)];
    }
    let Some(&addr_info) = params.first_chunk::<7>() else {
        return alloc::vec![cmd_status(index, OP_DISCONNECT, STATUS_INVALID_PARAMS)];
    };
    let echo = |status: u8| alloc::vec![cmd_complete(index, OP_DISCONNECT, status, &addr_info)];
    let addr_type = addr_info[6];
    if addr_type > ADDR_LE_RANDOM {
        return echo(STATUS_INVALID_PARAMS);
    }
    if current_settings(index) & SETTING_POWERED == 0 {
        return echo(STATUS_NOT_POWERED);
    }
    let peer = le_peer_key(addr_type, &addr_info[..6]);
    let Some(handle) = connection_handle(index, &peer, addr_type != ADDR_BREDR) else {
        return echo(STATUS_DISCONNECTED);
    };
    use crate::pump::DisconnectError;
    match crate::pump::disconnect(index as usize, handle) {
        Some(Ok(()) | Err(DisconnectError::AlreadyDisconnecting)) => {
            PENDING_DISCONNECT.lock().push(PendingDisconnect {
                index,
                handle,
                addr_info,
                from,
            });
            Vec::new()
        }
        // The link has gone since it was looked up.
        Some(Err(DisconnectError::UnknownHandle)) => echo(STATUS_DISCONNECTED),
        // The disconnect could not be issued.
        Some(Err(DisconnectError::Transport)) | None => echo(STATUS_FAILED),
    }
}

/// PAIR_DEVICE (0x0019, Linux `pair_device`): `addr (6) + type (1) +
/// io_cap (1)`. Powered-only; LE setting off → REJECTED. BR/EDR goes to
/// [`pair_device_bredr`]. The io_cap temporarily overrides the controller's
/// SET_IO_CAPABILITY value for this one pairing (mgmt-api) and is
/// what the SMP initiator advertises — any of the five §3.5.1
/// values is accepted, so MITM methods (Numeric Comparison,
/// Passkey Entry) are reachable, not just Just Works (#818). A
/// peer that is not connected is NOT_CONNECTED. A bonded peer is
/// ALREADY_PAIRED. A refusal is a Command Complete that echoes the address.
/// A pairing that starts is not answered here: its one answer is the
/// Command Complete of [`pairing_complete`], when it ends.
fn pair_device(index: u16, from: MgmtSocket, params: &[u8]) -> Vec<Vec<u8>> {
    if (index as usize) >= controller::controller_count() {
        return alloc::vec![cmd_status(index, OP_PAIR_DEVICE, STATUS_INVALID_INDEX)];
    }
    if params.len() < 8 {
        return alloc::vec![cmd_status(index, OP_PAIR_DEVICE, STATUS_INVALID_PARAMS)];
    }
    match pair_device_start(index, from, params) {
        Ok(()) => Vec::new(),
        Err(status) => alloc::vec![cmd_complete(index, OP_PAIR_DEVICE, status, &params[..7])],
    }
}

/// Start the pairing [`pair_device`] is about, or say why not.
fn pair_device_start(index: u16, from: MgmtSocket, params: &[u8]) -> Result<(), u8> {
    let addr_type = params[6];
    let io_cap = params[7];
    if addr_type > ADDR_LE_RANDOM || crate::smp::IoCapability::from_u8(io_cap).is_none() {
        return Err(STATUS_INVALID_PARAMS);
    }
    if current_settings(index) & SETTING_POWERED == 0 {
        return Err(STATUS_NOT_POWERED);
    }
    // An LE peer that is known here goes by its identity (Linux
    // `hci_bdaddr_is_paired`, `hci_connect_le`).
    if addr_type == ADDR_BREDR {
        return pair_device_bredr(index, from, params, io_cap);
    }
    let peer = identity::resolve(index, &le_peer_key(addr_type, &params[..6]));
    if crate::pump::has_bond(index as usize, &peer).ok_or(STATUS_FAILED)? {
        return Err(STATUS_ALREADY_PAIRED);
    }
    // The device is remembered for later connections, whatever becomes of
    // the pairing.
    crate::autoconnect::remember(index as usize, &peer);
    if current_settings(index) & SETTING_LE == 0 {
        return Err(STATUS_REJECTED);
    }
    // The link to the peer over LE: one over BR/EDR to the same public
    // address is another.
    let Some(handle) = connection_handle(index, &peer, true) else {
        // It is called first.
        match PENDING_PAIR.lock().entry((index, peer)) {
            Entry::Vacant(slot) => {
                slot.insert(from);
            }
            Entry::Occupied(_) => return Err(STATUS_BUSY),
        }
        if crate::pump::call_and_pair(index as usize, peer, io_cap) {
            return Ok(());
        }
        PENDING_PAIR.lock().remove(&(index, peer));
        return Err(STATUS_FAILED);
    };
    match crate::pump::smp_initiate_pairing_with_io(index as usize, handle, io_cap) {
        Some(Ok(())) => {
            PENDING_PAIR.lock().insert((index, peer), from);
            Ok(())
        }
        Some(Err(crate::pump::SmpInitiateError::AlreadyPairing)) => Err(STATUS_BUSY),
        // Raced: the connection dropped between the snapshot and the
        // initiation.
        Some(Err(crate::pump::SmpInitiateError::UnknownHandle)) => Err(STATUS_NOT_CONNECTED),
        Some(Err(crate::pump::SmpInitiateError::NotLe)) => Err(STATUS_NOT_SUPPORTED),
        // Unreachable from here: io_cap was validated against
        // `IoCapability::from_u8` above, but the pump refuses
        // out-of-range bytes with this error.
        Some(Err(crate::pump::SmpInitiateError::InvalidIoCap)) => Err(STATUS_INVALID_PARAMS),
        None => Err(STATUS_FAILED),
    }
}

/// PAIR_DEVICE for a BR/EDR peer (Linux `pair_device` with
/// `BDADDR_BREDR`): refused when a link key is
/// already held (ALREADY_PAIRED, as Linux checks `hci_bdaddr_is_paired`),
/// when BR/EDR is off or the address is this side's own (REJECTED, Linux
/// `hci_connect_acl`), or a pairing with the peer is already pending
/// (BUSY). Otherwise the pump authenticates the link, paging the peer first
/// when no link is up, and switches encryption on; the Command Complete
/// follows through [`bredr_pairing_complete`].
fn pair_device_bredr(index: u16, from: MgmtSocket, params: &[u8], io_cap: u8) -> Result<(), u8> {
    let mut bd = [0u8; 6];
    bd.copy_from_slice(&params[..6]);
    if link_key(index, &bd).is_some() {
        return Err(STATUS_ALREADY_PAIRED);
    }
    if current_settings(index) & SETTING_BREDR == 0
        || controller(index).is_some_and(|c| c.info().bd_addr == bd)
    {
        return Err(STATUS_REJECTED);
    }
    // Insert before the pump runs so a completion it reports
    // synchronously still finds the pending entry.
    match PENDING_PAIR_BREDR.lock().entry((index, bd)) {
        Entry::Vacant(slot) => {
            slot.insert(from);
        }
        Entry::Occupied(_) => return Err(STATUS_BUSY),
    }
    let status = match crate::pump::classic_pair(index as usize, bd, io_cap) {
        Some(Ok(())) => return Ok(()),
        Some(Err(crate::pump::ClassicPairError::Busy)) => STATUS_BUSY,
        Some(Err(crate::pump::ClassicPairError::Transport)) | None => STATUS_FAILED,
    };
    PENDING_PAIR_BREDR.lock().remove(&(index, bd));
    Err(status)
}

/// CANCEL_PAIR_DEVICE (0x001a, Linux `cancel_pair_device`): `addr (6) + type
/// (1)`. NOT_POWERED while the controller is off, INVALID_PARAMS unless a
/// PAIR_DEVICE for the address is pending, both as a Command Status. The
/// PAIR_DEVICE completes with CANCELLED. The pairing ends, the keys of the peer
/// go, and so does its link if it was made for the pairing alone.
fn cancel_pair_device(index: u16, params: &[u8]) -> Vec<u8> {
    let opcode = OP_CANCEL_PAIR_DEVICE;
    if (index as usize) >= controller::controller_count() {
        return cmd_status(index, opcode, STATUS_INVALID_INDEX);
    }
    let Some(&addr_info) = params.first_chunk::<7>() else {
        return cmd_status(index, opcode, STATUS_INVALID_PARAMS);
    };
    if current_settings(index) & SETTING_POWERED == 0 {
        return cmd_status(index, opcode, STATUS_NOT_POWERED);
    }
    let mut bd = [0u8; 6];
    bd.copy_from_slice(&addr_info[..6]);
    let peer = identity::resolve(index, &le_peer_key(addr_info[6], &bd));
    // Whichever type the address was given with.
    let le = PENDING_PAIR
        .lock()
        .keys()
        .find(|(i, p)| *i == index && (p[1..] == bd || *p == peer))
        .map(|(_, p)| *p);
    if let Some(peer) = le {
        pairing_complete(index as usize, peer, STATUS_CANCELLED);
        crate::pump::cancel_pairing_of(index as usize, &peer);
    } else if PENDING_PAIR_BREDR.lock().contains_key(&(index, bd)) {
        bredr_pairing_complete(index as usize, bd, STATUS_CANCELLED);
        forget_link_key(index, &bd);
        let _ = crate::pump::classic_cancel_pair(index as usize, bd);
    } else {
        return cmd_status(index, opcode, STATUS_INVALID_PARAMS);
    }
    cmd_complete(index, opcode, STATUS_SUCCESS, &addr_info)
}

/// UNPAIR_DEVICE (0x001b): `addr (6) + type (1) + disconnect (1)`
/// (Linux `unpair_device`). Powered-only. A BR/EDR peer loses its link
/// key; an LE one its bond and its IRK, a pairing with it that is under
/// way ends (its PAIR_DEVICE completes AUTH_FAILED), and it is no longer
/// connected to by itself. One with neither key nor pairing is
/// NOT_PAIRED, and is left connected. With `disconnect` 1 the peer's link
/// is taken down as well (issue #1527); the reply does not wait for that,
/// and a disconnect that cannot be issued is FAILED, the keys being gone
/// all the same.
fn unpair_device(index: u16, from: MgmtSocket, params: &[u8]) -> Vec<u8> {
    if (index as usize) >= controller::controller_count() {
        return cmd_status(index, OP_UNPAIR_DEVICE, STATUS_INVALID_INDEX);
    }
    if params.len() < 8 {
        return cmd_status(index, OP_UNPAIR_DEVICE, STATUS_INVALID_PARAMS);
    }
    let addr_type = params[6];
    let disconnect = params[7];
    let mut addr_info = [0u8; 7];
    addr_info.copy_from_slice(&params[..7]);
    let refuse = |status| cmd_complete(index, OP_UNPAIR_DEVICE, status, &addr_info);
    if addr_type > ADDR_LE_RANDOM || disconnect > 1 {
        return refuse(STATUS_INVALID_PARAMS);
    }
    if current_settings(index) & SETTING_POWERED == 0 {
        return refuse(STATUS_NOT_POWERED);
    }
    // The LE bond store is keyed by `[hci_addr_type, addr]`; BR/EDR
    // bonds are link keys in [`LINK_KEYS`]. A BR/EDR unpair forgets
    // only the link key and never touches an LE bond for the same
    // address.
    let is_le = addr_type != ADDR_BREDR;
    let peer = le_peer_key(addr_type, &params[..6]);
    let paired = if is_le {
        match crate::pump::unpair(index as usize, &peer) {
            Some(paired) => paired,
            None => return refuse(STATUS_FAILED),
        }
    } else {
        forget_link_key(index, &peer[1..7].try_into().unwrap_or([0; 6]))
    };
    if !paired {
        return refuse(STATUS_NOT_PAIRED);
    }
    let handle = connection_handle(index, &peer, is_le);
    if is_le {
        let _ = crate::autoconnect::remove(index as usize, &peer);
        match handle {
            // They stay while the link does, in case the two pair again.
            Some(handle) => crate::pump::forget_parameters_at_end(index as usize, handle),
            None => crate::autoconnect::forget_peer(index as usize, &peer),
        }
    }
    // The keys are gone whatever comes of the link (Linux
    // `unpair_device_sync`).
    if let Some(handle) = handle.filter(|_| disconnect == 1) {
        let _ = crate::pump::disconnect(index as usize, handle);
    }
    publish_but(from, &device_unpaired(index, &addr_info));
    cmd_complete(index, OP_UNPAIR_DEVICE, STATUS_SUCCESS, &addr_info)
}

/// SET_IO_CAPABILITY (0x0018): `io_cap (1)`. Usable while the
/// controller is powered off (mgmt-api). The value is the §3.5.1
/// IO capability the pump advertises for responder pairings and
/// Security-Request-triggered initiations; PAIR_DEVICE's io_cap
/// overrides it for one pairing. Returns Command Complete with
/// no return parameters on success.
fn set_io_capability(index: u16, params: &[u8]) -> Vec<u8> {
    if (index as usize) >= controller::controller_count() {
        return cmd_status(index, OP_SET_IO_CAPABILITY, STATUS_INVALID_INDEX);
    }
    if params.is_empty() || crate::smp::IoCapability::from_u8(params[0]).is_none() {
        return cmd_status(index, OP_SET_IO_CAPABILITY, STATUS_INVALID_PARAMS);
    }
    IO_CAPABILITY.lock().insert(index, params[0]);
    cmd_complete(index, OP_SET_IO_CAPABILITY, STATUS_SUCCESS, &[])
}

/// Parse an `addr (6) + type (1)` parameter prefix into the
/// pump's `[address_type, bd_addr]` shape. BR/EDR is
/// NOT_SUPPORTED here (callers answer BR/EDR peers before asking);
/// any other type byte is INVALID_PARAMS.
fn le_peer(params: &[u8]) -> Result<[u8; 7], u8> {
    if params.len() < 7 {
        return Err(STATUS_INVALID_PARAMS);
    }
    let addr_type = params[6];
    if addr_type == ADDR_BREDR {
        return Err(STATUS_NOT_SUPPORTED);
    }
    if addr_type != ADDR_LE_PUBLIC && addr_type != ADDR_LE_RANDOM {
        return Err(STATUS_INVALID_PARAMS);
    }
    let mut peer = [0u8; 7];
    peer[0] = if addr_type == ADDR_LE_PUBLIC { 0 } else { 1 };
    peer[1..7].copy_from_slice(&params[..6]);
    Ok(peer)
}

/// `addr (6) + type (1)` return parameters for `peer`.
fn addr_reply(peer: &[u8; 7]) -> Vec<u8> {
    let mut data = Vec::with_capacity(7);
    data.extend_from_slice(&peer[1..7]);
    data.push(if peer[0] == 0 {
        ADDR_LE_PUBLIC
    } else {
        ADDR_LE_RANDOM
    });
    data
}

/// PIN_CODE_REPLY (0x0016) / PIN_CODE_NEG_REPLY (0x0017):
/// `addr (6) + type (1) [+ pin_len (1) + pin (16)]`. Answers the
/// PIN Code Request a legacy BR/EDR pairing raised for that peer
/// (Linux `pin_code_reply`). The PIN length is 1..=16. With no PIN
/// request waiting for the peer, or an LE address (PIN requests are
/// BR/EDR-only), the reply is NOT_CONNECTED. Success is Command
/// Complete with the address back.
fn pin_code_reply(index: u16, opcode: u16, params: &[u8]) -> Vec<u8> {
    if (index as usize) >= controller::controller_count() {
        return cmd_status(index, opcode, STATUS_INVALID_INDEX);
    }
    let need = if opcode == OP_PIN_CODE_REPLY { 24 } else { 7 };
    if params.len() < need || params[6] > ADDR_LE_RANDOM {
        return cmd_status(index, opcode, STATUS_INVALID_PARAMS);
    }
    if current_settings(index) & SETTING_POWERED == 0 {
        return cmd_status(index, opcode, STATUS_NOT_POWERED);
    }
    if params[6] != ADDR_BREDR {
        return cmd_status(index, opcode, STATUS_NOT_CONNECTED);
    }
    let mut bd = [0u8; 6];
    bd.copy_from_slice(&params[..6]);
    let pin = if opcode == OP_PIN_CODE_REPLY {
        let len = params[7];
        if len == 0 || len > 16 {
            return cmd_status(index, opcode, STATUS_INVALID_PARAMS);
        }
        let mut pin = [0u8; 16];
        pin.copy_from_slice(&params[8..24]);
        // Only a 16-digit PIN gives the key that was asked for: refuse any
        // other to the peer too.
        if len != 16 && crate::pump::classic_pin_must_be_full(index as usize, bd) {
            let _ = crate::pump::classic_pin_reply(index as usize, bd, None);
            return cmd_status(index, opcode, STATUS_INVALID_PARAMS);
        }
        Some((len, pin))
    } else {
        None
    };
    match crate::pump::classic_pin_reply(index as usize, bd, pin) {
        Some(true) => cmd_complete(index, opcode, STATUS_SUCCESS, &bredr_addr(&bd)),
        Some(false) => cmd_status(index, opcode, STATUS_NOT_CONNECTED),
        None => cmd_status(index, opcode, STATUS_FAILED),
    }
}

/// The BR/EDR peer an `addr (6) + type (1)` prefix names, when the
/// type is BR/EDR.
fn bredr_peer(params: &[u8]) -> Option<[u8; 6]> {
    if params.len() < 7 || params[6] != ADDR_BREDR {
        return None;
    }
    let mut bd = [0u8; 6];
    bd.copy_from_slice(&params[..6]);
    Some(bd)
}

/// Map a pump answer for a BR/EDR user reply to the mgmt reply.
fn bredr_user_reply(index: u16, opcode: u16, bd: &[u8; 6], answered: Option<bool>) -> Vec<u8> {
    match answered {
        Some(true) => cmd_complete(index, opcode, STATUS_SUCCESS, &bredr_addr(bd)),
        Some(false) => cmd_status(index, opcode, STATUS_NOT_CONNECTED),
        None => cmd_status(index, opcode, STATUS_FAILED),
    }
}

/// USER_CONFIRM_REPLY (0x001c) / USER_CONFIRM_NEG_REPLY (0x001d):
/// `addr (6) + type (1)`. Answers a pending Numeric Comparison
/// park for that peer. No parked confirm → NOT_CONNECTED; no
/// pump → FAILED. Success is Command Complete with the
/// address back.
fn user_confirm_reply(index: u16, opcode: u16, params: &[u8]) -> Vec<u8> {
    if (index as usize) >= controller::controller_count() {
        return cmd_status(index, opcode, STATUS_INVALID_INDEX);
    }
    if let Some(bd) = bredr_peer(params) {
        if current_settings(index) & SETTING_POWERED == 0 {
            return cmd_status(index, opcode, STATUS_NOT_POWERED);
        }
        let answered =
            crate::pump::classic_user_confirm(index as usize, bd, opcode == OP_USER_CONFIRM_REPLY);
        return bredr_user_reply(index, opcode, &bd, answered);
    }
    let peer = match le_peer(params) {
        Ok(peer) => peer,
        Err(status) => return cmd_status(index, opcode, status),
    };
    if current_settings(index) & SETTING_POWERED == 0 {
        return cmd_status(index, opcode, STATUS_NOT_POWERED);
    }
    match crate::pump::smp_user_confirm(index as usize, &peer, opcode == OP_USER_CONFIRM_REPLY) {
        Some(true) => cmd_complete(index, opcode, STATUS_SUCCESS, &addr_reply(&peer)),
        Some(false) => cmd_status(index, opcode, STATUS_NOT_CONNECTED),
        None => cmd_status(index, opcode, STATUS_FAILED),
    }
}

/// USER_PASSKEY_REPLY (0x001e): `addr (6) + type (1) + passkey
/// (4, LE)`; USER_PASSKEY_NEG_REPLY (0x001f): `addr (6) +
/// type (1)`. The passkey is six decimal digits — anything above
/// 999999 is INVALID_PARAMS. A negative reply fails the parked
/// passkey entry (Pairing Failed 0x01 at the pump).
fn user_passkey_reply(index: u16, opcode: u16, params: &[u8]) -> Vec<u8> {
    if (index as usize) >= controller::controller_count() {
        return cmd_status(index, opcode, STATUS_INVALID_INDEX);
    }
    if let Some(bd) = bredr_peer(params) {
        if current_settings(index) & SETTING_POWERED == 0 {
            return cmd_status(index, opcode, STATUS_NOT_POWERED);
        }
        let passkey = if opcode == OP_USER_PASSKEY_REPLY {
            if params.len() < 11 {
                return cmd_status(index, opcode, STATUS_INVALID_PARAMS);
            }
            let passkey = u32::from_le_bytes([params[7], params[8], params[9], params[10]]);
            if passkey > 999_999 {
                return cmd_status(index, opcode, STATUS_INVALID_PARAMS);
            }
            Some(passkey)
        } else {
            None
        };
        let answered = crate::pump::classic_user_passkey(index as usize, bd, passkey);
        return bredr_user_reply(index, opcode, &bd, answered);
    }
    let peer = match le_peer(params) {
        Ok(peer) => peer,
        Err(status) => return cmd_status(index, opcode, status),
    };
    if current_settings(index) & SETTING_POWERED == 0 {
        return cmd_status(index, opcode, STATUS_NOT_POWERED);
    }
    if opcode == OP_USER_PASSKEY_REPLY {
        if params.len() < 11 {
            return cmd_status(index, opcode, STATUS_INVALID_PARAMS);
        }
        let passkey = u32::from_le_bytes([params[7], params[8], params[9], params[10]]);
        if passkey > 999_999 {
            return cmd_status(index, opcode, STATUS_INVALID_PARAMS);
        }
        match crate::pump::smp_user_passkey(index as usize, &peer, passkey) {
            Some(true) => cmd_complete(index, opcode, STATUS_SUCCESS, &addr_reply(&peer)),
            Some(false) => cmd_status(index, opcode, STATUS_NOT_CONNECTED),
            None => cmd_status(index, opcode, STATUS_FAILED),
        }
    } else {
        match crate::pump::smp_user_passkey_cancel(index as usize, &peer) {
            Some(true) => cmd_complete(index, opcode, STATUS_SUCCESS, &addr_reply(&peer)),
            Some(false) => cmd_status(index, opcode, STATUS_NOT_CONNECTED),
            None => cmd_status(index, opcode, STATUS_FAILED),
        }
    }
}

/// Advertised mgmt protocol version/revision (`MGMT_VERSION` / `MGMT_REVISION`).
const MGMT_VERSION: u8 = 1;
const MGMT_REVISION: u16 = 22;

/// `HCI_MAX_NAME_LENGTH + 1` (mgmt.h MGMT_MAX_NAME_LENGTH).
const MGMT_MAX_NAME_LENGTH: usize = 249;
/// `HCI_MAX_SHORT_NAME_LENGTH + 1` (mgmt.h MGMT_MAX_SHORT_NAME_LENGTH).
const MGMT_MAX_SHORT_NAME_LENGTH: usize = 11;

/// Frame a mgmt message: `mgmt_hdr` (opcode/index/len, LE) + params.
fn frame(opcode: u16, index: u16, params: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(MGMT_HDR_SIZE + params.len());
    out.extend_from_slice(&opcode.to_le_bytes());
    out.extend_from_slice(&index.to_le_bytes());
    out.extend_from_slice(&(params.len() as u16).to_le_bytes());
    out.extend_from_slice(params);
    out
}

/// `MGMT_EV_CMD_COMPLETE`: body = command opcode(le16) + status + data.
fn cmd_complete(index: u16, opcode: u16, status: u8, data: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(3 + data.len());
    body.extend_from_slice(&opcode.to_le_bytes());
    body.push(status);
    body.extend_from_slice(data);
    frame(EV_CMD_COMPLETE, index, &body)
}

/// `MGMT_EV_CMD_STATUS`: body = command opcode(le16) + status.
fn cmd_status(index: u16, opcode: u16, status: u8) -> Vec<u8> {
    let mut body = [0u8; 3];
    body[0..2].copy_from_slice(&opcode.to_le_bytes());
    body[2] = status;
    frame(EV_CMD_STATUS, index, &body)
}

/// `mgmt_rp_read_info` for a controller: bdaddr(6) version(1) manufacturer(2)
/// supported_settings(4) current_settings(4) dev_class(3) name(249)
/// short_name(11).
/// Settings this profile lets userspace toggle (supported_settings).
const SUPPORTED_SETTINGS: u32 = SETTING_POWERED
    | SETTING_CONNECTABLE
    | SETTING_FAST_CONNECTABLE
    | SETTING_DISCOVERABLE
    | SETTING_BONDABLE
    | SETTING_LINK_SECURITY
    | SETTING_SSP
    | SETTING_BREDR
    | SETTING_LE
    | SETTING_ADVERTISING
    | SETTING_SECURE_CONN
    | SETTING_DEBUG_KEYS
    | SETTING_PRIVACY
    | SETTING_STATIC_ADDRESS
    | SETTING_WIDEBAND_SPEECH;

/// Supported settings for `index`: the base bitmap plus the LE
/// Audio bits 18-21 the controller's registered ISO features
/// earn (#4062). Unregistered controllers advertise none.
fn supported_settings(index: u16) -> u32 {
    SUPPORTED_SETTINGS | crate::iso_conn::settings_bits_for(index as usize)
}

fn read_info_rp(index: u16, info: &controller::ControllerInfo, current: u32) -> Vec<u8> {
    let mut d = Vec::with_capacity(
        6 + 1 + 2 + 4 + 4 + 3 + MGMT_MAX_NAME_LENGTH + MGMT_MAX_SHORT_NAME_LENGTH,
    );
    d.extend_from_slice(&info.bd_addr);
    d.push(info.hci_version);
    d.extend_from_slice(&info.manufacturer.to_le_bytes());
    d.extend_from_slice(&supported_settings(index).to_le_bytes());
    d.extend_from_slice(&current.to_le_bytes());
    // Real identity, not zeros: the Class of Device and local name
    // the bring-up read from the controller (or userspace wrote via
    // SET_DEV_CLASS / SET_LOCAL_NAME). A zeroed field here means the
    // value was never learned, never a fabricated one.
    d.extend_from_slice(&info.dev_class);
    d.extend_from_slice(&info.local_name);
    d.push(0); // NUL-terminate the 248-byte name into 249 bytes.
    d.extend_from_slice(&info.short_name);
    d.push(0); // NUL-terminate the 10-byte short name into 11 bytes.
    d
}

/// Map a controller HCI failure onto a mgmt status. A command that
/// timed out waiting for its Command Complete is TIMEOUT; every
/// other issuance failure (transport error, bad status, opcode
/// mismatch) is FAILED.
fn hci_status(err: &BringupError) -> u8 {
    match err {
        BringupError::Transport(crate::transport::TransportError::Timeout) => STATUS_TIMEOUT,
        _ => STATUS_FAILED,
    }
}

/// Resolve a controller by mgmt index.
fn controller(index: u16) -> Option<Arc<controller::Controller>> {
    controller::controllers().get(index as usize).cloned()
}

/// Issue one HCI command on controller `index` and wait for its
/// Command Complete. `Err` is the mgmt status to report (see
/// [`hci_status`]).
fn issue(index: u16, opcode: u16, params: &[u8]) -> Result<Vec<u8>, u8> {
    let Some(ctrl) = controller(index) else {
        return Err(STATUS_INVALID_INDEX);
    };
    ctrl.issue_command(opcode, params)
        .map_err(|e| hci_status(&e))
}

/// Push a settings bitmap's scan state to the controller
/// (HCI_Write_Scan_Enable). The discoverable/connectable pair
/// shares this one command, so both ops (and power-on) go through
/// here with the *prospective* bitmap.
fn apply_scan_enable(index: u16, settings: u32) -> Result<(), u8> {
    accept::apply_scan(index, settings)
}

/// Push one HCI-backed single setting to the controller. `bit` is
/// one of FAST_CONNECTABLE / LINK_SECURITY / SSP / LE; BONDABLE has no HCI
/// command and never reaches here.
fn apply_single_setting(index: u16, bit: u32, on: bool) -> Result<(), u8> {
    let v = on as u8;
    match bit {
        SETTING_FAST_CONNECTABLE => {
            // Interlaced page scan (§7.3.44) when fast-connectable.
            issue(index, op::HCI_WRITE_PAGE_SCAN_TYPE, &[v]).map(|_| ())
        }
        SETTING_LINK_SECURITY => {
            issue(index, op::HCI_WRITE_AUTHENTICATION_ENABLE, &[v]).map(|_| ())
        }
        SETTING_SSP => {
            // Without Simple Pairing there is no debug key pair to use
            // (Linux `hci_write_ssp_mode_sync`).
            if !on && simple_pairing(index) && uses_debug_keys(index) {
                let _ = issue(index, op::HCI_WRITE_SIMPLE_PAIRING_DEBUG_MODE, &[0]);
            }
            issue(index, op::HCI_WRITE_SIMPLE_PAIRING_MODE, &[v]).map(|_| ())
        }
        SETTING_LE => {
            // LE_Host_Supported + Simultaneous_LE_Host_Supported
            // (always 0: no simultaneous LE host, §7.3.66).
            issue(index, op::HCI_WRITE_LE_HOST_SUPPORT, &[v, 0]).map(|_| ())
        }
        _ => Ok(()),
    }
}

/// Advertising mode recorded by SET_ADVERTISING (0 = off).
fn advertising_mode(index: u16) -> u8 {
    ADVERTISING.lock().get(&index).copied().unwrap_or(0)
}

/// Whether a configured static address is the address the
/// controller actually uses (mgmt(7)): a dual-mode controller
/// with a public address keeps using the public address, so the
/// static address is in use only when there is no public address
/// (READ_INFO reports BDADDR_ANY) or BR/EDR is off.
fn static_in_use(index: u16, settings: u32) -> bool {
    if STATIC_ADDR.lock().get(&index).is_none() {
        return false;
    }
    let Some(ctrl) = controller(index) else {
        return false;
    };
    ctrl.info().bd_addr == [0; 6] || settings & SETTING_BREDR == 0
}

/// SET_PRIVACY's limited privacy (Linux `HCI_LIMITED_PRIVACY`).
const PRIVACY_LIMITED: u8 = 0x02;

/// Privacy mode recorded by SET_PRIVACY (0 = off).
fn privacy_mode(index: u16) -> u8 {
    PRIVACY
        .lock()
        .get(&index)
        .map(|(mode, _)| *mode)
        .unwrap_or(0)
}

/// Local IRK recorded by SET_PRIVACY, if privacy is on.
pub(crate) fn local_irk(index: u16) -> Option<[u8; 16]> {
    PRIVACY.lock().get(&index).map(|(_, irk)| *irk)
}

/// True when `addr` is a static random address: the two most
/// significant bits set (Core 5.3 Vol 6 Part B §1.3.2.1). The
/// kernel checks exactly this (`(bdaddr.b[5] & 0xc0) == 0xc0`)
/// for SET_STATIC_ADDRESS and for LE-random LTK/IRK entries.
fn is_static_random(addr: &[u8; 6]) -> bool {
    addr[5] & 0xc0 == 0xc0
}

/// Flags AD type bits (Core 5.3 Vol 3 Part C §11.1.3): bit 1 LE
/// General Discoverable, bit 2 BR/EDR Not Supported. (Bit 0 LE
/// Limited Discoverable is not tracked: SET_DISCOVERABLE records
/// only the bit, and limited vs general is already a known
/// remainder for discoverable.)
const ADV_FLAG_GENERAL_DISCOVERABLE: u8 = 0x02;
const ADV_FLAG_BREDR_NOT_SUPPORTED: u8 = 0x04;

/// Advertising flags for a settings bitmap.
fn adv_flags(settings: u32) -> u8 {
    let mut flags = 0u8;
    if settings & SETTING_DISCOVERABLE != 0 {
        flags |= ADV_FLAG_GENERAL_DISCOVERABLE;
    }
    if settings & SETTING_BREDR == 0 {
        flags |= ADV_FLAG_BREDR_NOT_SUPPORTED;
    }
    flags
}

/// Maximum legacy advertising / scan-response payload (§7.8.7/§7.8.8).
const ADV_MAX_DATA_LEN: usize = 31;

/// Build the legacy advertising data + scan response for the
/// controller's current name and settings (gap AD builders).
/// The layout is an implementation choice, not a spec mandate —
/// the Core Spec requires only the Flags record in advertising
/// data (Vol 3 Part C §11.1.3): advertising data carries Flags
/// plus the complete local name when it fits, else a shortened
/// name; the scan response carries the Appearance record when
/// SET_APPEARANCE recorded a nonzero value, then the complete
/// name when it fits there; a name that fits nowhere complete is
/// shortened in advertising data and omitted from the scan
/// response. An unset (all-zero) name contributes no name record
/// at all.
fn build_adv_data(index: u16, settings: u32) -> (Vec<u8>, Vec<u8>) {
    let mut adv = Vec::with_capacity(ADV_MAX_DATA_LEN);
    crate::gap::append_flags(&mut adv, adv_flags(settings));
    let mut scan_rsp = Vec::new();
    let appearance = appearance(index);
    if appearance != 0 {
        crate::gap::append_record(
            &mut scan_rsp,
            crate::gap::AD_APPEARANCE,
            &appearance.to_le_bytes(),
        );
    }
    let Some(ctrl) = controller(index) else {
        return (adv, scan_rsp);
    };
    let name_bytes = ctrl.info().local_name;
    let name_len = name_bytes
        .iter()
        .position(|b| *b == 0)
        .unwrap_or(name_bytes.len());
    if name_len == 0 {
        return (adv, scan_rsp);
    }
    let name = &name_bytes[..name_len];
    // Complete-name record needs 2 header bytes + the name.
    if adv.len() + 2 + name.len() <= ADV_MAX_DATA_LEN {
        crate::gap::append_record(&mut adv, crate::gap::AD_COMPLETE_LOCAL_NAME, name);
        return (adv, scan_rsp);
    }
    // Shortened name fills the advertising data; the complete
    // name goes in the scan response when it fits there (after
    // any Appearance record).
    let short_len = ADV_MAX_DATA_LEN - adv.len() - 2;
    if short_len > 0 {
        crate::gap::append_record(
            &mut adv,
            crate::gap::AD_SHORTENED_LOCAL_NAME,
            &name[..short_len],
        );
    }
    if scan_rsp.len() + name.len() + 2 <= ADV_MAX_DATA_LEN {
        crate::gap::append_record(&mut scan_rsp, crate::gap::AD_COMPLETE_LOCAL_NAME, name);
    }
    (adv, scan_rsp)
}

/// Frame a ≤ 31-byte payload for Set Advertising Data / Set Scan
/// Response Data (§7.8.7/§7.8.8): length (1) + 31 bytes,
/// zero-padded.
fn adv_data_param(data: &[u8]) -> Vec<u8> {
    debug_assert!(data.len() <= ADV_MAX_DATA_LEN);
    let mut params = Vec::with_capacity(32);
    params.push(data.len() as u8);
    params.extend_from_slice(data);
    params.resize(32, 0);
    params
}

/// Generate a fresh non-resolvable private address (Vol 6 Part B
/// §1.3.2.1): the two most significant bits `0b00`, at least one
/// 0 and one 1 among the rest. Randomness comes from HCI LE Rand.
fn generate_non_resolvable(index: u16) -> Result<[u8; 6], u8> {
    for _ in 0..3 {
        let rand = issue(index, op::HCI_LE_RAND, &[])?;
        if rand.len() < 7 {
            return Err(STATUS_FAILED);
        }
        let mut addr = [0u8; 6];
        addr.copy_from_slice(&rand[1..7]);
        addr[5] &= 0x3f;
        if addr != [0; 6] && addr != [0xff, 0xff, 0xff, 0xff, 0xff, 0x3f] {
            return Ok(addr);
        }
    }
    Err(STATUS_FAILED)
}

/// The random address to go out under for `settings`, if there is to be
/// one: the resolvable private address with `private`, else the static
/// address when one is in use (Linux `hci_update_random_address_sync`).
fn own_random_address(index: u16, settings: u32, private: bool) -> Result<Option<[u8; 6]>, u8> {
    if private {
        let irk = local_irk(index).ok_or(STATUS_FAILED)?;
        return identity::own_rpa(index, &irk)
            .map(Some)
            .ok_or(STATUS_FAILED);
    }
    if static_in_use(index, settings) {
        return Ok(STATIC_ADDR.lock().get(&index).copied());
    }
    Ok(None)
}

/// Program the address of [`own_random_address`] into the controller and
/// return it. A redundant Set Random Address is skipped when the address
/// is already programmed. While a scan or a connect is under way the
/// controller takes no other, so the programmed one stays (Linux
/// `hci_set_random_addr_sync`).
fn program_random_address(index: u16, settings: u32, private: bool) -> Result<Option<[u8; 6]>, u8> {
    use crate::gap::CentralPhase;
    if !private && !static_in_use(index, settings) {
        return Ok(None);
    }
    let programmed = identity::programmed(index);
    if programmed.is_some()
        && matches!(
            crate::pump::central_phase(index as usize),
            Some(CentralPhase::Connecting | CentralPhase::Scanning)
        )
    {
        return Ok(programmed);
    }
    let Some(addr) = own_random_address(index, settings, private)? else {
        return Ok(None);
    };
    if programmed != Some(addr) {
        issue(index, op::HCI_LE_SET_RANDOM_ADDRESS, &addr)?;
        identity::set_programmed(index, Some(addr));
    }
    Ok(Some(addr))
}

/// The random address that a scan or a connect of controller `index` goes
/// out under, if one is to be used, and whether the controller has to be
/// told of it first; the caller then does so. An advertisement on the air
/// keeps its address, and so does whatever goes out next to it. An error
/// when an address is to be used and none can be made.
pub(crate) fn link_address(index: u16) -> Result<Option<([u8; 6], bool)>, u8> {
    let settings = current_settings(index);
    let private = privacy_mode(index) != 0;
    if !private && !static_in_use(index, settings) {
        return Ok(None);
    }
    let programmed = identity::programmed(index);
    if let Some(addr) = programmed.filter(|_| identity::advertised(index).is_some()) {
        return Ok(Some((addr, false)));
    }
    let Some(addr) = own_random_address(index, settings, private)? else {
        return Ok(None);
    };
    identity::set_programmed(index, Some(addr));
    Ok(Some((addr, programmed != Some(addr))))
}

/// The static address that is this side's identity, if one is (Linux
/// `hci_copy_identity_address`).
pub(crate) fn static_identity(index: u16) -> Option<[u8; 6]> {
    if !static_in_use(index, current_settings(index)) {
        return None;
    }
    STATIC_ADDR.lock().get(&index).copied()
}

/// The address the advertisement on the air is to go on under, its own
/// having run out: the caller tells the controller (Linux
/// `rpa_expired_sync`). `None` without entropy.
pub(crate) fn renew_advertised_address(index: u16) -> Option<[u8; 6]> {
    let rpa = identity::own_rpa(index, &local_irk(index)?)?;
    let mut on_air = [1u8; 7];
    on_air[1..].copy_from_slice(&rpa);
    identity::set_programmed(index, Some(rpa));
    identity::set_advertised(index, Some(on_air));
    Some(rpa)
}

/// Tell a controller that resolves private addresses which one is this
/// side's own identity and key, with privacy (Linux
/// `hci_le_add_resolve_list_sync` without a peer). The peers are added when
/// they are scanned for (`pump_background.rs`), and one that is not in the
/// list is resolved by the host.
fn apply_resolving_list(index: u16) -> Result<(), u8> {
    let Some(ctrl) = controller(index) else {
        return Err(STATUS_INVALID_INDEX);
    };
    let info = ctrl.info();
    let Some(irk) = local_irk(index).filter(|_| info.le_features[0] & LE_LL_PRIVACY != 0) else {
        return Ok(());
    };
    let mut params = [0u8; 39];
    match static_identity(index) {
        Some(address) => {
            params[0] = 1;
            params[1..7].copy_from_slice(&address);
        }
        None => params[1..7].copy_from_slice(&info.bd_addr),
    }
    params[7..23].copy_from_slice(&irk);
    params[23..].copy_from_slice(&irk);
    issue(index, op::HCI_LE_ADD_DEVICE_TO_RESOLVING_LIST, &params).map(|_| ())
}

/// Have the controller tell of what its LE features bring beyond the events
/// it sends by default (§7.8.1): connections with resolved addresses,
/// directed advertising to private ones, and extended advertising (Linux
/// `hci_le_set_event_mask_sync`).
fn apply_le_event_mask(index: u16) -> Result<(), u8> {
    let features = controller(index).map_or([0; 8], |c| c.info().le_features);
    let mut mask = 0x1Fu64;
    if features[0] & LE_LL_PRIVACY != 0 {
        mask |= 1 << 9;
    }
    if features[0] & LE_EXTENDED_SCAN_POLICIES != 0 {
        mask |= 1 << 10;
    }
    if crate::gap::supports_extended_advertising(&features) {
        mask |= 1 << 9 | 1 << 12 | 0x0F << 16;
    }
    if mask == 0x1F {
        return Ok(());
    }
    issue(index, op::HCI_LE_SET_EVENT_MASK, &mask.to_le_bytes()).map(|_| ())
}

/// Push what is recorded to the controller, with the bitmap `settings`: the
/// commands of [`advertise::plan`], each waited for. The bitmap may be a
/// prospective one that a mode command has not committed yet.
fn apply_advertising_with(index: u16, settings: u32) -> Result<(), u8> {
    let air = crate::pump::on_air(index as usize);
    let plan = advertise::plan(index, settings, air, || generate_non_resolvable(index))?;
    for (opcode, params) in &plan.commands {
        issue(index, *opcode, params)?;
        advertise::Plan::done(index, plan.own, *opcode, params);
    }
    if plan.own.is_some() {
        // The pump changes a private address when its time has run out.
        crate::pump::kick(index as usize);
    }
    Ok(())
}

/// SET_ADVERTISING (0x0029): `val` 0x00/0x01/0x02 (mgmt(7)).
/// LE off → REJECTED (kernel `mgmt_le_support`); other values →
/// INVALID_PARAMS. While unpowered the mode is recorded and
/// applied on the next power-on. While powered and already in
/// the requested mode, no HCI is issued (kernel short-circuit).
/// While a discovery is running or a live LE connection exists
/// the mode is recorded with no HCI (kernel record-only
/// conditions); it is applied on the next SET_ADVERTISING or on
/// power-on. Otherwise the HCI sequence runs first and the mode
/// is recorded only on success.
fn set_advertising(index: u16, from: MgmtSocket, params: &[u8]) -> Vec<u8> {
    if (index as usize) >= controller::controller_count() {
        return cmd_status(index, OP_SET_ADVERTISING, STATUS_INVALID_INDEX);
    }
    if params.is_empty() {
        return cmd_status(index, OP_SET_ADVERTISING, STATUS_INVALID_PARAMS);
    }
    let val = params[0];
    if val > 2 {
        return cmd_status(index, OP_SET_ADVERTISING, STATUS_INVALID_PARAMS);
    }
    let settings = current_settings(index);
    if settings & SETTING_LE == 0 {
        return cmd_status(index, OP_SET_ADVERTISING, STATUS_REJECTED);
    }
    let mode = advertising_mode(index);
    if val == mode {
        return cmd_complete(
            index,
            OP_SET_ADVERTISING,
            STATUS_SUCCESS,
            &settings.to_le_bytes(),
        );
    }
    let powered = settings & SETTING_POWERED != 0;
    let record_only = !powered
        || DISCOVERING.lock().contains_key(&index)
        || crate::pump::connections(index as usize)
            .map(|conns| conns.iter().any(|c| c.le))
            .unwrap_or(false);
    if record_only {
        ADVERTISING.lock().insert(index, val);
        let new = set_setting_bit(index, SETTING_ADVERTISING, val != 0);
        if new != settings {
            publish_but(from, &new_settings(index, new));
        }
        return cmd_complete(
            index,
            OP_SET_ADVERTISING,
            STATUS_SUCCESS,
            &new.to_le_bytes(),
        );
    }
    // Live path: run the HCI first, record only on success.
    ADVERTISING.lock().insert(index, val);
    match apply_advertising_with(index, settings) {
        Ok(()) => {
            let new = set_setting_bit(index, SETTING_ADVERTISING, val != 0);
            publish_but(from, &new_settings(index, new));
            cmd_complete(
                index,
                OP_SET_ADVERTISING,
                STATUS_SUCCESS,
                &new.to_le_bytes(),
            )
        }
        Err(status) => {
            if mode == 0 {
                ADVERTISING.lock().remove(&index);
            } else {
                ADVERTISING.lock().insert(index, mode);
            }
            cmd_status(index, OP_SET_ADVERTISING, status)
        }
    }
}

/// Advertising instance flags (mgmt.h `MGMT_ADV_FLAG_*`).
const ADV_FLAG_CONNECTABLE: u32 = 1 << 0;
const ADV_FLAG_DISCOV: u32 = 1 << 1;
const ADV_FLAG_LIMITED_DISCOV: u32 = 1 << 2;
const ADV_FLAG_MANAGED_FLAGS: u32 = 1 << 3;
const ADV_FLAG_TX_POWER: u32 = 1 << 4;
const ADV_FLAG_APPEARANCE: u32 = 1 << 5;
const ADV_FLAG_LOCAL_NAME: u32 = 1 << 6;

/// The instance flags whose managed records this stack actually
/// renders into legacy advertising / scan response data
/// (`get_supported_adv_flags`): connectable and discoverable
/// advertising types, the managed Flags record, Appearance and
/// Local Name in the scan response. Not claimed: limited
/// discoverable (not tracked), TX power (no per-instance TX power
/// readback in the render), secondary-channel PHYs, scan-response
/// and TX-power-setting flags of extended advertising. The
/// legacy set carries one instance (ADD_ADVERTISING, #4064 slice
/// 2), so `max_instances` reports 1.
const ADV_SUPPORTED_FLAGS: u32 = ADV_FLAG_CONNECTABLE
    | ADV_FLAG_DISCOV
    | ADV_FLAG_MANAGED_FLAGS
    | ADV_FLAG_APPEARANCE
    | ADV_FLAG_LOCAL_NAME;

/// READ_ADV_FEATURES (0x003d): `mgmt_rp_read_adv_features` —
/// supported flags, the legacy 31-byte payload maxima
/// (`HCI_MAX_AD_LENGTH`), `max_instances` 1 (the single legacy
/// set) and the live instance IDs. LE off is NOT_SUPPORTED, as a
/// controller without LE capability answers in the kernel.
fn read_adv_features(index: u16) -> Vec<u8> {
    if (index as usize) >= controller::controller_count() {
        return cmd_status(index, OP_READ_ADV_FEATURES, STATUS_INVALID_INDEX);
    }
    if current_settings(index) & SETTING_LE == 0 {
        return cmd_status(index, OP_READ_ADV_FEATURES, STATUS_NOT_SUPPORTED);
    }
    let mut data = Vec::with_capacity(8);
    data.extend_from_slice(&ADV_SUPPORTED_FLAGS.to_le_bytes());
    data.push(ADV_MAX_DATA_LEN as u8); // max_adv_data_len
    data.push(ADV_MAX_DATA_LEN as u8); // max_scan_rsp_len
    data.push(crate::adv_instances::MAX_INSTANCES as u8);
    let ids = adv_instance_ids(index);
    data.push(ids.len() as u8); // num_instances
    data.extend_from_slice(&ids);
    cmd_complete(index, OP_READ_ADV_FEATURES, STATUS_SUCCESS, &data)
}

/// The scan-response bytes the managed Local Name record takes
/// (`calculate_name_len`): the 2-byte AD header plus the name
/// truncated to the 10-byte short-name length
/// (`HCI_MAX_SHORT_NAME_LENGTH`); an unset name takes none.
fn adv_name_record_len(index: u16) -> usize {
    let Some(ctrl) = controller(index) else {
        return 0;
    };
    let name = ctrl.info().local_name;
    let name_len = name.iter().position(|b| *b == 0).unwrap_or(name.len());
    if name_len == 0 {
        0
    } else {
        2 + name_len.min(10)
    }
}

/// `tlv_data_max_len`: the user-data room left in a 31-byte legacy
/// payload once the managed records `flags` asks for are rendered.
/// Advertising data loses 3 bytes to the Flags record when any of
/// discoverable/limited/managed-flags is set and 3 to TX power;
/// the scan response loses the Local Name record and 4 bytes to
/// Appearance. Flags outside the supported set still reserve
/// their record here — the kernel computes from the flags as
/// given — but READ_ADV_FEATURES does not advertise them.
fn adv_data_max_len(index: u16, flags: u32, is_adv_data: bool) -> u8 {
    let mut max_len = ADV_MAX_DATA_LEN;
    if is_adv_data {
        if flags & (ADV_FLAG_DISCOV | ADV_FLAG_LIMITED_DISCOV | ADV_FLAG_MANAGED_FLAGS) != 0 {
            max_len -= 3;
        }
        if flags & ADV_FLAG_TX_POWER != 0 {
            max_len -= 3;
        }
    } else {
        if flags & ADV_FLAG_LOCAL_NAME != 0 {
            max_len = max_len.saturating_sub(adv_name_record_len(index));
        }
        if flags & ADV_FLAG_APPEARANCE != 0 {
            max_len = max_len.saturating_sub(4);
        }
    }
    max_len as u8
}

/// GET_ADV_SIZE_INFO (0x0040): `instance (1) + flags (4)` in,
/// the same echoed with the per-flag payload maxima out
/// (`mgmt_rp_get_adv_size_info`). The instance is echoed, not
/// validated against the live instance: the size math is what
/// userspace asks before ADD_ADVERTISING, for any ID it may use.
fn get_adv_size_info(index: u16, params: &[u8]) -> Vec<u8> {
    if (index as usize) >= controller::controller_count() {
        return cmd_status(index, OP_GET_ADV_SIZE_INFO, STATUS_INVALID_INDEX);
    }
    if params.len() < 5 {
        return cmd_status(index, OP_GET_ADV_SIZE_INFO, STATUS_INVALID_PARAMS);
    }
    if current_settings(index) & SETTING_LE == 0 {
        return cmd_status(index, OP_GET_ADV_SIZE_INFO, STATUS_NOT_SUPPORTED);
    }
    let instance = params[0];
    let flags = u32::from_le_bytes([params[1], params[2], params[3], params[4]]);
    let mut data = Vec::with_capacity(7);
    data.push(instance);
    data.extend_from_slice(&flags.to_le_bytes());
    data.push(adv_data_max_len(index, flags, true));
    data.push(adv_data_max_len(index, flags, false));
    cmd_complete(index, OP_GET_ADV_SIZE_INFO, STATUS_SUCCESS, &data)
}

/// Render an instance's legacy payloads: the managed records its
/// flags ask for (Flags in advertising data when
/// discoverable/managed-flags, Appearance then Local Name in the
/// scan response — the kernel's `hci_update_adv_data_sync` /
/// `__hci_set_scan_rsp_data_sync` order), then the user data.
/// Sizes were validated against [`adv_data_max_len`] at add time,
/// so both payloads fit 31 bytes by construction.
fn build_instance_data(index: u16, settings: u32, inst: &AdvInstance) -> (Vec<u8>, Vec<u8>) {
    let mut adv = Vec::with_capacity(ADV_MAX_DATA_LEN);
    if inst.flags & (ADV_FLAG_DISCOV | ADV_FLAG_MANAGED_FLAGS) != 0 {
        let mut flags = adv_flags(settings);
        if inst.flags & ADV_FLAG_DISCOV == 0 {
            flags &= !ADV_FLAG_GENERAL_DISCOVERABLE;
        }
        crate::gap::append_flags(&mut adv, flags);
    }
    adv.extend_from_slice(&inst.adv_data);
    let mut scan_rsp = Vec::with_capacity(ADV_MAX_DATA_LEN);
    if inst.flags & ADV_FLAG_APPEARANCE != 0 && appearance(index) != 0 {
        crate::gap::append_record(
            &mut scan_rsp,
            crate::gap::AD_APPEARANCE,
            &appearance(index).to_le_bytes(),
        );
    }
    if inst.flags & ADV_FLAG_LOCAL_NAME != 0 {
        if let Some(ctrl) = controller(index) {
            let name_bytes = ctrl.info().local_name;
            let name_len = name_bytes
                .iter()
                .position(|b| *b == 0)
                .unwrap_or(name_bytes.len());
            if name_len > 0 {
                // `calculate_name_len`: at most the 10-byte short
                // name, shortened-type when truncated.
                let shown = name_len.min(10);
                let kind = if shown < name_len {
                    crate::gap::AD_SHORTENED_LOCAL_NAME
                } else {
                    crate::gap::AD_COMPLETE_LOCAL_NAME
                };
                crate::gap::append_record(&mut scan_rsp, kind, &name_bytes[..shown]);
            }
        }
    }
    scan_rsp.extend_from_slice(&inst.scan_rsp);
    debug_assert!(adv.len() <= ADV_MAX_DATA_LEN && scan_rsp.len() <= ADV_MAX_DATA_LEN);
    (adv, scan_rsp)
}

/// Whether a change of the instances must be recorded only: unpowered,
/// discovering, or while SET_ADVERTISING comes before them (Linux
/// `adv_overridden_by_global`). Recorded changes land on the next apply. Next to an LE link
/// the controller's states decide ([`advertise::allowed`]).
fn adv_record_only(index: u16, settings: u32) -> bool {
    settings & SETTING_POWERED == 0
        || DISCOVERING.lock().contains_key(&index)
        || advertising_mode(index) != 0
}

/// ADD_ADVERTISING (0x003e): `instance (1) + flags (4) + duration
/// (2) + timeout (2) + adv_data_len (1) + scan_rsp_len (1) + data`
/// in, `instance (1)` out (`mgmt_cp/rp_add_advertising`). Instance
/// 0 is the global set and is INVALID_PARAMS here; flags outside
/// the supported set and payloads past the per-flag maxima are
/// INVALID_PARAMS; a nonzero duration/timeout is NOT_SUPPORTED
/// (there is no mgmt timer yet — accepting and never expiring
/// would be a lie). One instance at a time (see [`AdvInstance`]):
/// a different second instance is BUSY, the same instance updates
/// in place with no ADVERTISING_ADDED event (the kernel events
/// only when the count grows). Live applies run the HCI first and
/// roll the record back on failure.
fn add_advertising(index: u16, from: MgmtSocket, params: &[u8]) -> Vec<u8> {
    if (index as usize) >= controller::controller_count() {
        return cmd_status(index, OP_ADD_ADVERTISING, STATUS_INVALID_INDEX);
    }
    if params.len() < 11 {
        return cmd_status(index, OP_ADD_ADVERTISING, STATUS_INVALID_PARAMS);
    }
    let settings = current_settings(index);
    if settings & SETTING_LE == 0 {
        return cmd_status(index, OP_ADD_ADVERTISING, STATUS_NOT_SUPPORTED);
    }
    let id = params[0];
    let flags = u32::from_le_bytes([params[1], params[2], params[3], params[4]]);
    let duration = u16::from_le_bytes([params[5], params[6]]);
    let timeout = u16::from_le_bytes([params[7], params[8]]);
    let adv_len = usize::from(params[9]);
    let scan_len = usize::from(params[10]);
    if id == 0
        || flags & !ADV_SUPPORTED_FLAGS != 0
        || params.len() < 11 + adv_len + scan_len
        || adv_len > usize::from(adv_data_max_len(index, flags, true))
        || scan_len > usize::from(adv_data_max_len(index, flags, false))
    {
        return cmd_status(index, OP_ADD_ADVERTISING, STATUS_INVALID_PARAMS);
    }
    // Duration/timeout are honoured by tick_advertising expiry
    // (#4064); capacity is the shared registry's MAX_INSTANCES,
    // beyond which ADD is BUSY as in the kernel.
    let previous = ADV_INSTANCE.lock().get(&index).cloned().unwrap_or_default();
    let is_new = !previous.iter().any(|i| i.id == id);
    if is_new && previous.len() >= crate::adv_instances::MAX_INSTANCES {
        return cmd_status(index, OP_ADD_ADVERTISING, STATUS_BUSY);
    }
    let inst = AdvInstance {
        id,
        flags,
        adv_data: params[11..11 + adv_len].to_vec(),
        scan_rsp: params[11 + adv_len..11 + adv_len + scan_len].to_vec(),
        duration_s: duration,
        timeout_s: timeout,
        elapsed_s: 0,
    };
    {
        let mut table = ADV_INSTANCE.lock();
        let list = table.entry(index).or_default();
        match list.iter_mut().find(|i| i.id == id) {
            Some(slot) => *slot = inst,
            None => list.push(inst),
        }
    }
    if !adv_record_only(index, settings) {
        if let Err(status) = apply_advertising_with(index, settings) {
            let mut table = ADV_INSTANCE.lock();
            if previous.is_empty() {
                table.remove(&index);
            } else {
                table.insert(index, previous.clone());
            }
            return cmd_status(index, OP_ADD_ADVERTISING, status);
        }
    }
    if is_new {
        publish_but(from, &frame(EV_ADVERTISING_ADDED, index, &[id]));
    }
    cmd_complete(index, OP_ADD_ADVERTISING, STATUS_SUCCESS, &[id])
}

/// REMOVE_ADVERTISING (0x003f): `instance (1)` in and out.
/// Instance 0 removes every instance (the one there is); an
/// unknown instance is INVALID_PARAMS. Removal is accepted with
/// LE off (cleanup). Live removal re-applies whatever remains —
/// the global mode, or advertising disable — rolling the record
/// back on HCI failure.
fn remove_advertising(index: u16, from: MgmtSocket, params: &[u8]) -> Vec<u8> {
    if (index as usize) >= controller::controller_count() {
        return cmd_status(index, OP_REMOVE_ADVERTISING, STATUS_INVALID_INDEX);
    }
    if params.is_empty() {
        return cmd_status(index, OP_REMOVE_ADVERTISING, STATUS_INVALID_PARAMS);
    }
    let id = params[0];
    let previous = ADV_INSTANCE.lock().get(&index).cloned().unwrap_or_default();
    if previous.is_empty() {
        // Removing all when there are none is success (kernel
        // clear-all); naming a specific absent instance is not.
        return if id == 0 {
            cmd_complete(index, OP_REMOVE_ADVERTISING, STATUS_SUCCESS, &[id])
        } else {
            cmd_status(index, OP_REMOVE_ADVERTISING, STATUS_INVALID_PARAMS)
        };
    }
    if id != 0 && !previous.iter().any(|i| i.id == id) {
        return cmd_status(index, OP_REMOVE_ADVERTISING, STATUS_INVALID_PARAMS);
    }
    let removed: Vec<u8> = if id == 0 {
        previous.iter().map(|i| i.id).collect()
    } else {
        alloc::vec![id]
    };
    {
        let mut table = ADV_INSTANCE.lock();
        if id == 0 {
            table.remove(&index);
        } else if let Some(list) = table.get_mut(&index) {
            list.retain(|i| i.id != id);
        }
    }
    let settings = current_settings(index);
    if !adv_record_only(index, settings) {
        let applied = apply_advertising_with(index, settings);
        // What is left may have to wait for the end of a link, off the air.
        if applied == Err(STATUS_INVALID_PARAMS) && identity::advertised(index).is_some() {
            let _ = issue(index, op::HCI_LE_SET_ADVERTISING_ENABLE, &[0]);
            identity::set_advertised(index, None);
        }
        if let Some(status) = applied.err().filter(|s| *s != STATUS_INVALID_PARAMS) {
            ADV_INSTANCE.lock().insert(index, previous);
            return cmd_status(index, OP_REMOVE_ADVERTISING, status);
        }
    }
    for removed_id in removed {
        publish_but(from, &frame(EV_ADVERTISING_REMOVED, index, &[removed_id]));
    }
    cmd_complete(index, OP_REMOVE_ADVERTISING, STATUS_SUCCESS, &[id])
}

/// Power-off ends the advertising instances that have a timeout, and tells
/// every mgmt socket; the others are advertised again after the next power-on
/// (Linux `hci_power_off_sync`, `hci_clear_adv_sync`). A controller with LE
/// Extended Advertising loses its sets there, and the host no instance.
fn drop_timed_instances(index: u16) {
    if controller(index).is_some_and(|c| c.info().le_features[1] & LE_EXTENDED_ADVERTISING != 0) {
        return;
    }
    let ended: Vec<u8> = {
        let mut table = ADV_INSTANCE.lock();
        let Some(list) = table.get_mut(&index) else {
            return;
        };
        let timed = list.iter().filter(|i| i.timeout_s != 0).map(|i| i.id);
        let ended = timed.collect();
        list.retain(|i| i.timeout_s == 0);
        if list.is_empty() {
            table.remove(&index);
        }
        ended
    };
    if ended.is_empty() {
        return;
    }
    for id in ended {
        let event = frame(EV_ADVERTISING_REMOVED, index, &[id]);
        narf_filesystem::bluetooth::publish_mgmt_event(&event);
    }
}

/// Advance advertising-instance clocks by `seconds` (#4064):
/// instances whose duration/timeout elapsed are removed, each
/// publishing ADVERTISING_REMOVED, and the legacy set rotates
/// to the next recorded instance (or the global mode / disable)
/// when the carried one expires. The pump owns the cadence;
/// returns the expired instance IDs.
pub fn tick_advertising(index: u16, seconds: u32) -> Vec<u8> {
    let expired: Vec<u8> = {
        let mut table = ADV_INSTANCE.lock();
        let Some(list) = table.get_mut(&index) else {
            return Vec::new();
        };
        for inst in list.iter_mut() {
            inst.elapsed_s = inst.elapsed_s.saturating_add(seconds);
        }
        let expired: Vec<u8> = list
            .iter()
            .filter(|i| {
                (i.timeout_s > 0 && i.elapsed_s >= u32::from(i.timeout_s))
                    || (i.duration_s > 0 && i.elapsed_s >= u32::from(i.duration_s))
            })
            .map(|i| i.id)
            .collect();
        list.retain(|i| !expired.contains(&i.id));
        if list.is_empty() {
            table.remove(&index);
        }
        expired
    };
    if expired.is_empty() {
        return expired;
    }
    let settings = current_settings(index);
    if !adv_record_only(index, settings) {
        let _ = apply_advertising_with(index, settings);
    }
    for id in &expired {
        narf_filesystem::bluetooth::publish_mgmt_event(&frame(
            EV_ADVERTISING_REMOVED,
            index,
            &[*id],
        ));
    }
    expired
}

/// GET_CLOCK_INFO (0x0032): `addr (6) + addr_type (1)` in, the
/// same plus `local_clock (4) + piconet_clock (4) + accuracy
/// (2)` out. Only the local clock is readable without a BR/EDR
/// connection handle mapping: a zero/BR-EDR address reads it via
/// HCI Read Clock (which_clock = local); a peer address is
/// NOT_CONNECTED rather than a fabricated piconet clock.
fn get_clock_info(index: u16, params: &[u8]) -> Vec<u8> {
    if (index as usize) >= controller::controller_count() {
        return cmd_status(index, OP_GET_CLOCK_INFO, STATUS_INVALID_INDEX);
    }
    if params.len() < 7 {
        return cmd_status(index, OP_GET_CLOCK_INFO, STATUS_INVALID_PARAMS);
    }
    if current_settings(index) & SETTING_BREDR == 0 {
        return cmd_status(index, OP_GET_CLOCK_INFO, STATUS_NOT_SUPPORTED);
    }
    if params[..6].iter().any(|b| *b != 0) {
        return cmd_status(index, OP_GET_CLOCK_INFO, STATUS_NOT_CONNECTED);
    }
    if current_settings(index) & SETTING_POWERED == 0 {
        return cmd_status(index, OP_GET_CLOCK_INFO, STATUS_NOT_POWERED);
    }
    // HCI_Read_Clock (Core §7.5.6): handle (2) + which_clock (1);
    // return status + handle + clock (4) + accuracy (2).
    const HCI_READ_CLOCK: u16 = 0x1407;
    match issue(index, HCI_READ_CLOCK, &[0, 0, 0]) {
        Ok(ret) if ret.len() >= 9 => {
            let mut data = Vec::with_capacity(17);
            data.extend_from_slice(&params[..7]);
            data.extend_from_slice(&ret[3..7]); // local clock
            data.extend_from_slice(&0u32.to_le_bytes()); // no piconet
            data.extend_from_slice(&ret[7..9]); // accuracy
            cmd_complete(index, OP_GET_CLOCK_INFO, STATUS_SUCCESS, &data)
        }
        Ok(_) => cmd_status(index, OP_GET_CLOCK_INFO, STATUS_FAILED),
        Err(status) => cmd_status(index, OP_GET_CLOCK_INFO, status),
    }
}

/// READ_UNCONF_INDEX_LIST (0x0036): controllers awaiting external
/// configuration. None in tree ever is: every controller comes
/// up configured, so the list is honestly empty.
fn read_unconf_index_list(index: u16) -> Vec<u8> {
    if index != MGMT_INDEX_NONE {
        return cmd_status(index, OP_READ_UNCONF_INDEX_LIST, STATUS_INVALID_INDEX);
    }
    cmd_complete(
        index,
        OP_READ_UNCONF_INDEX_LIST,
        STATUS_SUCCESS,
        &0u16.to_le_bytes(),
    )
}

/// READ_CONFIG_INFO (0x0037): `manufacturer (2) + supported
/// options (4) + missing options (4)`. No config options are
/// supported or missing: identity comes from the controller.
fn read_config_info(index: u16) -> Vec<u8> {
    let Some(ctrl) = controller::get_live(index as usize) else {
        return cmd_status(index, OP_READ_CONFIG_INFO, STATUS_INVALID_INDEX);
    };
    let mut data = Vec::with_capacity(10);
    data.extend_from_slice(&ctrl.info().manufacturer.to_le_bytes());
    data.extend_from_slice(&0u32.to_le_bytes());
    data.extend_from_slice(&0u32.to_le_bytes());
    cmd_complete(index, OP_READ_CONFIG_INFO, STATUS_SUCCESS, &data)
}

/// SET_EXTERNAL_CONFIG (0x0038): `external_config (1)` in, the
/// recorded toggle out. Only valid while unpowered, as Linux.
fn set_external_config(index: u16, params: &[u8]) -> Vec<u8> {
    if (index as usize) >= controller::controller_count() {
        return cmd_status(index, OP_SET_EXTERNAL_CONFIG, STATUS_INVALID_INDEX);
    }
    if params.is_empty() || params[0] > 1 {
        return cmd_status(index, OP_SET_EXTERNAL_CONFIG, STATUS_INVALID_PARAMS);
    }
    if current_settings(index) & SETTING_POWERED != 0 {
        return cmd_status(index, OP_SET_EXTERNAL_CONFIG, STATUS_BUSY);
    }
    EXTERNAL_CONFIG.lock().insert(index, params[0] != 0);
    cmd_complete(index, OP_SET_EXTERNAL_CONFIG, STATUS_SUCCESS, &[params[0]])
}

/// READ_EXT_INDEX_LIST (0x003c): `num_controllers (2)` then per
/// controller `index (2) + type (1) + bus (1)`. Type 0 is a
/// primary controller; bus 0 (virtual/unknown) — ControllerInfo
/// carries no bus fact, so none is invented.
fn read_ext_index_list(index: u16) -> Vec<u8> {
    if index != MGMT_INDEX_NONE {
        return cmd_status(index, OP_READ_EXT_INDEX_LIST, STATUS_INVALID_INDEX);
    }
    let live = controller::live_indices();
    let mut data = Vec::with_capacity(2 + 4 * live.len());
    data.extend_from_slice(&(live.len() as u16).to_le_bytes());
    for i in live {
        data.extend_from_slice(&(i as u16).to_le_bytes());
        data.push(0); // MGMT_TYPE_PRIMARY
        data.push(0); // MGMT_BUS_VIRTUAL / unknown
    }
    cmd_complete(index, OP_READ_EXT_INDEX_LIST, STATUS_SUCCESS, &data)
}

/// SET_APPEARANCE (0x0043): `appearance (2, LE)`, no return
/// parameters. The value is recorded and, while legacy
/// advertising is live, re-rendered into the scan response at
/// once; while unpowered, discovering or connected it is recorded
/// only and lands on the next advertising apply (the same
/// record-only conditions as SET_ADVERTISING). A failed live
/// re-render restores the previous value and reports the status.
fn set_appearance(index: u16, from: MgmtSocket, params: &[u8]) -> Vec<u8> {
    if (index as usize) >= controller::controller_count() {
        return cmd_status(index, OP_SET_APPEARANCE, STATUS_INVALID_INDEX);
    }
    if params.len() < 2 {
        return cmd_status(index, OP_SET_APPEARANCE, STATUS_INVALID_PARAMS);
    }
    let value = u16::from_le_bytes([params[0], params[1]]);
    let previous = appearance(index);
    if value == previous {
        return cmd_complete(index, OP_SET_APPEARANCE, STATUS_SUCCESS, &[]);
    }
    APPEARANCE.lock().insert(index, value);
    let settings = current_settings(index);
    let live = settings & SETTING_POWERED != 0
        && identity::advertised(index).is_some()
        && !DISCOVERING.lock().contains_key(&index);
    if live {
        if let Err(status) = apply_advertising_with(index, settings) {
            APPEARANCE.lock().insert(index, previous);
            return cmd_status(index, OP_SET_APPEARANCE, status);
        }
    }
    ext_info::changed(index, from);
    cmd_complete(index, OP_SET_APPEARANCE, STATUS_SUCCESS, &[])
}

/// Supported PHYs for controller `index` as a `MGMT_PHY_*` mask,
/// derived from the LE feature bitmap read at bring-up (§7.8.3):
/// LE 1M is mandatory for any LE controller, bit 8 adds LE 2M and
/// bit 11 adds LE Coded. A controller whose features were never
/// read (BR/EDR-only, or registered before this read existed)
/// reports 1M only — never a PHY it did not claim.
fn supported_phys(index: u16) -> u32 {
    let mut phys = MGMT_PHY_LE_1M;
    if let Some(ctrl) = controller(index) {
        let features = ctrl.info().le_features;
        if features[1] & 0x01 != 0 {
            phys |= MGMT_PHY_LE_2M;
        }
        if features[1] & 0x08 != 0 {
            phys |= MGMT_PHY_LE_CODED;
        }
    }
    phys
}

/// The selected PHYs in force: the recorded SET_PHY_CONFIGURATION
/// selection intersected with what the controller supports (a
/// selection recorded against a previous controller at this index
/// must not claim a PHY the new one lacks), or every supported
/// PHY when userspace never narrowed it.
fn selected_phys(index: u16) -> u32 {
    let supported = supported_phys(index);
    match SELECTED_PHY.lock().get(&index).copied() {
        Some(selected) if selected & supported != 0 => selected & supported,
        _ => supported,
    }
}

/// `mgmt_rp_get_phy_configuration`: supported, configurable and
/// selected PHY masks. Configurable equals supported here: every
/// supported PHY can be dropped from the selection (Linux reports
/// the same set unless the controller pins a PHY, which no
/// in-tree controller does).
fn phy_configuration_rp(index: u16) -> [u8; 12] {
    let supported = supported_phys(index);
    let mut data = [0u8; 12];
    data[0..4].copy_from_slice(&supported.to_le_bytes());
    data[4..8].copy_from_slice(&supported.to_le_bytes());
    data[8..12].copy_from_slice(&selected_phys(index).to_le_bytes());
    data
}

/// GET_PHY_CONFIGURATION (0x0044): no parameters; the three PHY
/// masks out. LE off is NOT_SUPPORTED, as for the advertising
/// read ops.
fn get_phy_configuration(index: u16) -> Vec<u8> {
    if (index as usize) >= controller::controller_count() {
        return cmd_status(index, OP_GET_PHY_CONFIGURATION, STATUS_INVALID_INDEX);
    }
    if current_settings(index) & SETTING_LE == 0 {
        return cmd_status(index, OP_GET_PHY_CONFIGURATION, STATUS_NOT_SUPPORTED);
    }
    cmd_complete(
        index,
        OP_GET_PHY_CONFIGURATION,
        STATUS_SUCCESS,
        &phy_configuration_rp(index),
    )
}

/// SET_PHY_CONFIGURATION (0x0045): `selected_phys (4, LE)` in, the
/// PHY-configuration reply out (Linux `mgmt_set_phy` replies with
/// the same `mgmt_rp_get_phy_configuration`). An empty selection,
/// unknown bits, or a PHY the controller does not support is
/// INVALID_PARAMS — silently narrowing would leave userspace
/// believing a PHY set the controller never accepted (see
/// [`phy_selection_valid`]). While powered the selection is
/// programmed at once with HCI_LE_Set_Default_PHY (ALL_PHYS = 0,
/// the mask for both TX and RX; per-connection LE_Set_PHY for
/// live links is the pump's follow-up) and recorded only on
/// success; while unpowered it is recorded and re-programmed on
/// power-on, like every other recorded setting.
fn set_phy_configuration(index: u16, params: &[u8]) -> Vec<u8> {
    if (index as usize) >= controller::controller_count() {
        return cmd_status(index, OP_SET_PHY_CONFIGURATION, STATUS_INVALID_INDEX);
    }
    if params.len() < 4 {
        return cmd_status(index, OP_SET_PHY_CONFIGURATION, STATUS_INVALID_PARAMS);
    }
    if current_settings(index) & SETTING_LE == 0 {
        return cmd_status(index, OP_SET_PHY_CONFIGURATION, STATUS_NOT_SUPPORTED);
    }
    let selected = u32::from_le_bytes([params[0], params[1], params[2], params[3]]);
    if !phy_selection_valid(selected, supported_phys(index)) {
        return cmd_status(index, OP_SET_PHY_CONFIGURATION, STATUS_INVALID_PARAMS);
    }
    if current_settings(index) & SETTING_POWERED != 0 {
        if let Err(status) = issue(
            index,
            op::HCI_LE_SET_DEFAULT_PHY,
            &[0, selected as u8, selected as u8],
        ) {
            return cmd_status(index, OP_SET_PHY_CONFIGURATION, status);
        }
    }
    SELECTED_PHY.lock().insert(index, selected);
    cmd_complete(
        index,
        OP_SET_PHY_CONFIGURATION,
        STATUS_SUCCESS,
        &phy_configuration_rp(index),
    )
}

/// SET_BREDR (0x002a): `val` 0x00/0x01 (mgmt(7)). LE off →
/// REJECTED; other values → INVALID_PARAMS. Disabling while
/// powered is REJECTED; re-enabling while powered is REJECTED
/// when a static address is configured or Secure Connections is
/// on (kernel set_bredr). Disabling while unpowered also clears
/// discoverable / SSP / link-security / fast-connectable
/// (kernel). Enabling while powered writes the page-scan type
/// for the (cleared) fast-connectable state and refreshes live
/// advertising flags; the bit is recorded only on success.
fn set_bredr(index: u16, from: MgmtSocket, params: &[u8]) -> Vec<u8> {
    if (index as usize) >= controller::controller_count() {
        return cmd_status(index, OP_SET_BREDR, STATUS_INVALID_INDEX);
    }
    if params.is_empty() {
        return cmd_status(index, OP_SET_BREDR, STATUS_INVALID_PARAMS);
    }
    let val = params[0];
    if val > 1 {
        return cmd_status(index, OP_SET_BREDR, STATUS_INVALID_PARAMS);
    }
    let settings = current_settings(index);
    if settings & SETTING_LE == 0 {
        return cmd_status(index, OP_SET_BREDR, STATUS_REJECTED);
    }
    let on = val != 0;
    let bredr_on = settings & SETTING_BREDR != 0;
    if on == bredr_on {
        return cmd_complete(index, OP_SET_BREDR, STATUS_SUCCESS, &settings.to_le_bytes());
    }
    let powered = settings & SETTING_POWERED != 0;
    if !powered {
        let mut new = settings;
        if on {
            new |= SETTING_BREDR;
        } else {
            new &= !SETTING_BREDR;
            new &= !SETTING_DISCOVERABLE;
            new &= !SETTING_SSP;
            new &= !SETTING_LINK_SECURITY;
            new &= !SETTING_FAST_CONNECTABLE;
        }
        {
            let mut table = SETTINGS.lock();
            *table.entry(index).or_insert(DEFAULT_SETTINGS) = new;
        }
        publish_but(from, &new_settings(index, new));
        return cmd_complete(index, OP_SET_BREDR, STATUS_SUCCESS, &new.to_le_bytes());
    }
    if !on {
        return cmd_status(index, OP_SET_BREDR, STATUS_REJECTED);
    }
    // Re-enabling while powered: rejected with a static address
    // configured or Secure Connections on (kernel set_bredr).
    if STATIC_ADDR.lock().contains_key(&index) || settings & SETTING_SECURE_CONN != 0 {
        return cmd_status(index, OP_SET_BREDR, STATUS_REJECTED);
    }
    let new = settings | SETTING_BREDR;
    // Kernel set_bredr_sync: fast-connectable (cleared on the
    // unpowered disable) is re-written, the scan is updated and
    // the advertising data flags refresh. The scan-enable byte
    // itself is unchanged (discoverable/connectable untouched).
    let mut result = issue(
        index,
        op::HCI_WRITE_PAGE_SCAN_TYPE,
        &[u8::from(new & SETTING_FAST_CONNECTABLE != 0)],
    )
    .map(|_| ());
    if result.is_ok() && advertising_active(index) && !DISCOVERING.lock().contains_key(&index) {
        result = apply_advertising_with(index, new);
        if result == Err(STATUS_INVALID_PARAMS) {
            // The controller does not advertise next to its links.
            result = Ok(());
        }
    }
    if let Err(status) = result {
        return cmd_status(index, OP_SET_BREDR, status);
    }
    {
        let mut table = SETTINGS.lock();
        *table.entry(index).or_insert(DEFAULT_SETTINGS) = new;
    }
    publish_but(from, &new_settings(index, new));
    cmd_complete(index, OP_SET_BREDR, STATUS_SUCCESS, &new.to_le_bytes())
}

/// SET_STATIC_ADDRESS (0x002b): 6-byte address (mgmt(7)). Only
/// for LE controllers (assumed here — there is no LE-capability
/// flag in `ControllerInfo`); powered → REJECTED; BDADDR_NONE
/// (FF:FF:FF:FF:FF:FF) → INVALID_PARAMS; a non-ANY address must
/// be a static random address (two most significant bits set) or
/// INVALID_PARAMS (kernel set_static_address). BDADDR_ANY clears
/// the configured address. No HCI at set time: the address is
/// programmed at power-on. The Static Address settings bit
/// tracks whether an address is configured.
fn set_static_address(index: u16, from: MgmtSocket, params: &[u8]) -> Vec<u8> {
    if (index as usize) >= controller::controller_count() {
        return cmd_status(index, OP_SET_STATIC_ADDRESS, STATUS_INVALID_INDEX);
    }
    if params.len() < 6 {
        return cmd_status(index, OP_SET_STATIC_ADDRESS, STATUS_INVALID_PARAMS);
    }
    if current_settings(index) & SETTING_POWERED != 0 {
        return cmd_status(index, OP_SET_STATIC_ADDRESS, STATUS_REJECTED);
    }
    let mut addr = [0u8; 6];
    addr.copy_from_slice(&params[..6]);
    if addr == [0xff; 6] {
        return cmd_status(index, OP_SET_STATIC_ADDRESS, STATUS_INVALID_PARAMS);
    }
    if addr != [0; 6] && !is_static_random(&addr) {
        return cmd_status(index, OP_SET_STATIC_ADDRESS, STATUS_INVALID_PARAMS);
    }
    let settings = if addr == [0; 6] {
        STATIC_ADDR.lock().remove(&index);
        set_setting_bit(index, SETTING_STATIC_ADDRESS, false)
    } else {
        STATIC_ADDR.lock().insert(index, addr);
        set_setting_bit(index, SETTING_STATIC_ADDRESS, true)
    };
    // A new static address invalidates any programmed random
    // address: the next power-on (or advertising apply) programs
    // the new one.
    identity::set_programmed(index, None);
    publish_but(from, &new_settings(index, settings));
    cmd_complete(
        index,
        OP_SET_STATIC_ADDRESS,
        STATUS_SUCCESS,
        &settings.to_le_bytes(),
    )
}

/// SET_PRIVACY (0x002f): `mode` (1) + local IRK (16) (mgmt(7)).
/// Modes 0x00 (off), 0x01 (privacy), 0x02 (limited privacy —
/// an advertisement shows the identity address while this side is
/// bondable and discoverable); other values → INVALID_PARAMS.
/// Powered → REJECTED (kernel set_privacy: privacy can only
/// change while powered off). The mode + IRK are recorded and
/// take effect at power-on (fresh RPA, resolving list,
/// address-resolution enable); mode 0x00 clears the stored IRK.
/// Pairings ask for the peers' identity from here on, and with
/// privacy hand out this side's.
fn set_privacy(index: u16, from: MgmtSocket, params: &[u8]) -> Vec<u8> {
    if (index as usize) >= controller::controller_count() {
        return cmd_status(index, OP_SET_PRIVACY, STATUS_INVALID_INDEX);
    }
    if params.len() < 17 {
        return cmd_status(index, OP_SET_PRIVACY, STATUS_INVALID_PARAMS);
    }
    let mode = params[0];
    if mode > 2 {
        return cmd_status(index, OP_SET_PRIVACY, STATUS_INVALID_PARAMS);
    }
    if current_settings(index) & SETTING_POWERED != 0 {
        return cmd_status(index, OP_SET_PRIVACY, STATUS_REJECTED);
    }
    let settings = if mode == 0 {
        if let Some((_, irk)) = PRIVACY.lock().get_mut(&index) {
            irk.zeroize();
        }
        PRIVACY.lock().remove(&index);
        set_setting_bit(index, SETTING_PRIVACY, false)
    } else {
        let mut irk = [0u8; 16];
        irk.copy_from_slice(&params[1..17]);
        PRIVACY.lock().insert(index, (mode, irk));
        set_setting_bit(index, SETTING_PRIVACY, true)
    };
    // A privacy change invalidates the cached RPA and any
    // programmed random address: the next power-on generates a
    // fresh RPA from the new IRK (or none, when privacy is off).
    identity::drop_own_rpa(index);
    identity::start_resolving(index);
    identity::set_programmed(index, None);
    publish_but(from, &new_settings(index, settings));
    cmd_complete(
        index,
        OP_SET_PRIVACY,
        STATUS_SUCCESS,
        &settings.to_le_bytes(),
    )
}

/// Record whether controller `index` keeps debug keys, and tell userspace
/// when that is new. Returns the settings.
fn keep_debug_keys(index: u16, from: MgmtSocket, keep: bool) -> u32 {
    let changed = keeps_debug_keys(index) != keep;
    let settings = set_setting_bit(index, SETTING_DEBUG_KEYS, keep);
    if changed {
        publish_but(from, &new_settings(index, settings));
    }
    settings
}

/// SET_DEBUG_KEYS (0x002e, Linux `set_debug_keys`): 0x00 drops the debug
/// keys that a peer's use of the debug key pair gives, as soon as the
/// pairing is over; 0x01 keeps them; 0x02 keeps them and has this side use
/// that key pair itself, over LE in SMP and over BR/EDR in the controller
/// (Write Simple Pairing Debug Mode). Allowed while powered off.
fn set_debug_keys(index: u16, from: MgmtSocket, params: &[u8]) -> Vec<u8> {
    if (index as usize) >= controller::controller_count() {
        return cmd_status(index, OP_SET_DEBUG_KEYS, STATUS_INVALID_INDEX);
    }
    let &[mode @ 0..=2] = params else {
        return cmd_status(index, OP_SET_DEBUG_KEYS, STATUS_INVALID_PARAMS);
    };
    let settings = keep_debug_keys(index, from, mode != 0);
    let use_them = mode == 2;
    let changed = {
        let mut using = USE_DEBUG_KEYS.lock();
        if use_them {
            using.insert(index)
        } else {
            using.remove(&index)
        }
    };
    if changed && settings & SETTING_POWERED != 0 && settings & SETTING_SSP != 0 {
        // As in Linux, a controller that refuses goes on with its own keys.
        let mode = [u8::from(use_them)];
        let _ = issue(index, op::HCI_WRITE_SIMPLE_PAIRING_DEBUG_MODE, &mode);
    }
    cmd_complete(
        index,
        OP_SET_DEBUG_KEYS,
        STATUS_SUCCESS,
        &settings.to_le_bytes(),
    )
}

/// LOAD_LINK_KEYS (0x0012): `debug_keys (1) + key_count (2, LE) +
/// key_count * (addr (6) + type (1) + key_type (1) + value (16) +
/// pin_len (1))` (BlueZ `doc/mgmt-api.txt`; Linux `load_link_keys`).
/// bluetoothd sends the keys it stored at start-up. The list
/// replaces the controller's link keys wholesale. The length must
/// be exact and `debug_keys` 0 or 1, which says from here on whether debug
/// keys are kept. An entry whose address is not BR/EDR or whose key type
/// is no defined one (0..=8) is skipped, and so are blocked keys and debug
/// keys, which need a new pairing.
/// Allowed while powered off, so keys are in place before the
/// first connection.
fn load_link_keys(index: u16, params: &[u8]) -> Vec<u8> {
    use crate::classic_security::{LinkKey, LinkKeyStore, LK_DEBUG_COMBINATION, MAX_LINK_KEYS};
    const ENTRY: usize = 25;
    if (index as usize) >= controller::controller_count() {
        return cmd_status(index, OP_LOAD_LINK_KEYS, STATUS_INVALID_INDEX);
    }
    if params.len() < 3 {
        return cmd_status(index, OP_LOAD_LINK_KEYS, STATUS_INVALID_PARAMS);
    }
    let debug_keys = params[0];
    let count = u16::from_le_bytes([params[1], params[2]]) as usize;
    if debug_keys > 1 || count > MAX_LINK_KEYS || params.len() != 3 + count * ENTRY {
        return cmd_status(index, OP_LOAD_LINK_KEYS, STATUS_INVALID_PARAMS);
    }
    let _ = keep_debug_keys(index, MgmtSocket::NONE, debug_keys == 1);
    let mut store = LinkKeyStore::new();
    for e in params[3..].chunks_exact(ENTRY) {
        if e[6] != ADDR_BREDR || e[7] > crate::classic_security::LK_AUTH_COMBINATION_P256 {
            continue;
        }
        let mut value = [0u8; 16];
        value.copy_from_slice(&e[8..24]);
        if e[7] == LK_DEBUG_COMBINATION || identity::is_blocked(index, KeyKind::Link, &value) {
            continue;
        }
        let mut bd_addr = [0u8; 6];
        bd_addr.copy_from_slice(&e[..6]);
        store.store(LinkKey {
            bd_addr,
            key_type: e[7],
            value,
            pin_len: e[24],
        });
    }
    LINK_KEYS.lock().insert(index, store);
    cmd_complete(index, OP_LOAD_LINK_KEYS, STATUS_SUCCESS, &[])
}

/// LOAD_LONG_TERM_KEYS (0x0013): `count` (2) + `count` entries
/// of { address (6), type (1), key type (1), master (1),
/// encryption size (1), EDIV (2), Rand (8), value (16) } — 36
/// bytes each (mgmt(7)). The length must match the count exactly
/// or INVALID_PARAMS (kernel). Entries are validated like the
/// kernel (`ltk_is_valid` + key-type switch): initiator must be
/// 0/1, the encryption size at most 16 (of a shorter key only that much
/// is used), the address LE public or a static LE random, key
/// types 0x00/0x01 (unauth/auth) and 0x02/0x03 (P-256 unauth/auth)
/// are accepted, 0x04 (debug), a blocked key and anything else is
/// skipped — the kernel skips invalid entries with a warning and still
/// replies success, and this does the same (there is no warning
/// channel here). The accepted keys replace all bonds in the pump's
/// BondStore, the store pairing fills: userspace was told of those
/// keys as they were made, so it loads the ones it has kept. A
/// legacy key serves this side only as the Central (`master` 1) or
/// only as the Peripheral, a P-256 one as both. Usable while
/// unpowered; a controller with no pump reports FAILED.
fn load_long_term_keys(index: u16, params: &[u8]) -> Vec<u8> {
    if (index as usize) >= controller::controller_count() {
        return cmd_status(index, OP_LOAD_LONG_TERM_KEYS, STATUS_INVALID_INDEX);
    }
    if params.len() < 2 {
        return cmd_status(index, OP_LOAD_LONG_TERM_KEYS, STATUS_INVALID_PARAMS);
    }
    let count = u16::from_le_bytes([params[0], params[1]]) as usize;
    if params.len() != 2 + 36 * count {
        return cmd_status(index, OP_LOAD_LONG_TERM_KEYS, STATUS_INVALID_PARAMS);
    }
    let mut bonds = Vec::with_capacity(count);
    for i in 0..count {
        let e = &params[2 + 36 * i..2 + 36 * (i + 1)];
        let addr_type = e[6];
        let key_type = e[7];
        let master = e[8];
        if master > 1 || e[9] > crate::smp::MAX_ENC_KEY_SIZE {
            continue;
        }
        let mut addr = [0u8; 6];
        addr.copy_from_slice(&e[..6]);
        let peer_type = match addr_type {
            ADDR_LE_PUBLIC => 0u8,
            ADDR_LE_RANDOM => {
                if !is_static_random(&addr) {
                    continue;
                }
                1u8
            }
            _ => continue,
        };
        let legacy = if master == 1 {
            KeyRole::Central
        } else {
            KeyRole::Peripheral
        };
        let (authenticated, role) = match key_type {
            0x00 => (false, legacy),
            0x01 => (true, legacy),
            0x02 => (false, KeyRole::Both),
            0x03 => (true, KeyRole::Both),
            _ => continue,
        };
        let mut peer = [0u8; 7];
        peer[0] = peer_type;
        peer[1..7].copy_from_slice(&addr);
        let mut ltk = [0u8; 16];
        ltk.copy_from_slice(&e[20..36]);
        if identity::is_blocked(index, KeyKind::LongTerm, &ltk) {
            continue;
        }
        let mut rand = [0u8; 8];
        rand.copy_from_slice(&e[12..20]);
        bonds.push(crate::bond_store::Bond {
            peer_addr: peer,
            role,
            ltk,
            key_size: e[9],
            ediv: u16::from_le_bytes([e[10], e[11]]),
            rand,
            authenticated,
            debug: false,
            bonding: true,
            peer_irk: identity::by_address(index, &peer).map(|i| i.key),
            peer_identity_addr: None,
            peer_csrk: None,
        });
    }
    if crate::pump::load_bonds(index as usize, &bonds).is_none() {
        return cmd_status(index, OP_LOAD_LONG_TERM_KEYS, STATUS_FAILED);
    }
    cmd_complete(index, OP_LOAD_LONG_TERM_KEYS, STATUS_SUCCESS, &[])
}

/// LOAD_IRKS (0x0030): `count` (2) + `count` entries of
/// { address (6), type (1), value (16) } — 23 bytes each
/// (mgmt(7)). The length must match the count exactly or
/// INVALID_PARAMS (kernel). Every entry is validated first
/// (`irk_is_valid`: LE public, or LE random with the static bits
/// set) — one invalid entry fails the whole command and nothing
/// is stored, as the kernel does. The load replaces the stored
/// list, blocked keys left out; each entry is also mirrored into an
/// existing bond's `peer_irk` where one exists. While powered with
/// privacy on, the controller copy is re-programmed too (clear + add +
/// address-resolution enable). As in the kernel the stored list is
/// what counts: a controller that does not take its copy now gets it
/// at the next power-on.
fn load_irks(index: u16, params: &[u8]) -> Vec<u8> {
    if (index as usize) >= controller::controller_count() {
        return cmd_status(index, OP_LOAD_IRKS, STATUS_INVALID_INDEX);
    }
    if params.len() < 2 {
        return cmd_status(index, OP_LOAD_IRKS, STATUS_INVALID_PARAMS);
    }
    let count = u16::from_le_bytes([params[0], params[1]]) as usize;
    if params.len() != 2 + 23 * count {
        return cmd_status(index, OP_LOAD_IRKS, STATUS_INVALID_PARAMS);
    }
    let mut entries = Vec::with_capacity(count);
    for i in 0..count {
        let e = &params[2 + 23 * i..2 + 23 * (i + 1)];
        let addr_type = e[6];
        let mut addr = [0u8; 6];
        addr.copy_from_slice(&e[..6]);
        let peer_type = match addr_type {
            ADDR_LE_PUBLIC => 0u8,
            ADDR_LE_RANDOM => {
                if !is_static_random(&addr) {
                    return cmd_status(index, OP_LOAD_IRKS, STATUS_INVALID_PARAMS);
                }
                1u8
            }
            _ => return cmd_status(index, OP_LOAD_IRKS, STATUS_INVALID_PARAMS),
        };
        let mut peer = [0u8; 7];
        peer[0] = peer_type;
        peer[1..7].copy_from_slice(&addr);
        let mut key = [0u8; 16];
        key.copy_from_slice(&e[7..23]);
        entries.push(Irk {
            identity: peer,
            key,
            rpa: [0; 6],
        });
    }
    identity::load(index, &entries);
    for entry in &identity::irks(index) {
        let _ = crate::pump::set_peer_irk(index as usize, &entry.identity, entry.key);
    }
    crate::pump::kick(index as usize);
    cmd_complete(index, OP_LOAD_IRKS, STATUS_SUCCESS, &[])
}

/// SET_BLOCKED_KEYS (0x0046): `key_count` (2) + that many entries of
/// { type (1), value (16) } (Linux `set_blocked_keys`): keys that are
/// known to others and so are not to be used, whether loaded, handed out
/// in a pairing or held already. Type 0 is a link key, 1 an LTK and 2 an
/// IRK. The length must match the count exactly. The list replaces the
/// one before it. Usable while unpowered.
fn set_blocked_keys(index: u16, params: &[u8]) -> Vec<u8> {
    const ENTRY: usize = 17;
    if (index as usize) >= controller::controller_count() {
        return cmd_status(index, OP_SET_BLOCKED_KEYS, STATUS_INVALID_INDEX);
    }
    if params.len() < 2 {
        return cmd_status(index, OP_SET_BLOCKED_KEYS, STATUS_INVALID_PARAMS);
    }
    let count = u16::from_le_bytes([params[0], params[1]]) as usize;
    if params.len() != 2 + count * ENTRY {
        return cmd_status(index, OP_SET_BLOCKED_KEYS, STATUS_INVALID_PARAMS);
    }
    let keys = params[2..].chunks_exact(ENTRY).map(|e| {
        let mut value = [0u8; 16];
        value.copy_from_slice(&e[1..]);
        (e[0], value)
    });
    identity::set_blocked(index, keys);
    cmd_complete(index, OP_SET_BLOCKED_KEYS, STATUS_SUCCESS, &[])
}

/// `MGMT_EV_NEW_SETTINGS` carrying the controller's current settings bitmap.
pub fn new_settings(index: u16, settings: u32) -> Vec<u8> {
    frame(EV_NEW_SETTINGS, index, &settings.to_le_bytes())
}

/// `MGMT_EV_DISCOVERING`: discovery type + whether discovery is
/// running (mgmt.h `mgmt_ev_discovering`).
pub fn discovering(index: u16, disc_type: u8, active: bool) -> Vec<u8> {
    frame(EV_DISCOVERING, index, &[disc_type, active as u8])
}

/// `MGMT_EV_CLASS_OF_DEV_CHANGED` carrying the 3-byte class.
pub fn class_of_dev_changed(index: u16, class: [u8; 3]) -> Vec<u8> {
    frame(EV_CLASS_OF_DEV_CHANGED, index, &class)
}

/// `MGMT_EV_LOCAL_NAME_CHANGED`: the name (249) and the short name (11),
/// each with a NUL at its end (`mgmt_ev_local_name_changed`).
pub fn local_name_changed(index: u16, name: &[u8; 248], short_name: &[u8; 10]) -> Vec<u8> {
    let mut names = [0u8; MGMT_MAX_NAME_LENGTH + MGMT_MAX_SHORT_NAME_LENGTH];
    names[..name.len()].copy_from_slice(name);
    names[MGMT_MAX_NAME_LENGTH..][..short_name.len()].copy_from_slice(short_name);
    frame(EV_LOCAL_NAME_CHANGED, index, &names)
}

/// `MGMT_EV_DEVICE_UNPAIRED` for `addr` (mgmt_addr_info).
pub fn device_unpaired(index: u16, addr: &[u8; 7]) -> Vec<u8> {
    frame(EV_DEVICE_UNPAIRED, index, addr)
}

/// DEVICE_FOUND event (0x0012, Linux `mgmt_device_found`): address and type
/// + rssi (1) + flags (4, LE) + `eir_len (2, LE)` + advertising data or EIR.
fn device_found(index: usize, addr: &[u8; 7], rssi: i8, flags: u32, eir: &[u8]) {
    let mut body = Vec::with_capacity(14 + eir.len());
    body.extend_from_slice(addr);
    body.push(rssi as u8);
    body.extend_from_slice(&flags.to_le_bytes());
    body.extend_from_slice(&(eir.len() as u16).to_le_bytes());
    body.extend_from_slice(eir);
    narf_filesystem::bluetooth::publish_mgmt_event(&frame(EV_DEVICE_FOUND, index as u16, &body));
}

/// The LE device `peer` was heard, and is one that userspace wants to know
/// of.
pub(crate) fn device_heard(index: usize, peer: &[u8; 7], rssi: i8, flags: u32, data: &[u8]) {
    device_found(index, &le_addr_info(peer), rssi, flags, data);
}

/// The BR/EDR device `bd` answered an inquiry.
pub(crate) fn classic_device_found(index: usize, bd: &[u8; 6], rssi: i8, flags: u32, eir: &[u8]) {
    let mut addr = [ADDR_BREDR; 7];
    addr[..6].copy_from_slice(bd);
    device_found(index, &addr, rssi, flags, eir);
}

/// The BR/EDR device `bd` said its name, or, when that is empty, did not
/// (Linux `mgmt_remote_name`).
pub(crate) fn remote_name(index: usize, bd: &[u8; 6], rssi: i8, name: &[u8]) {
    let mut eir = Vec::with_capacity(2 + name.len());
    let mut flags = DEV_FOUND_NAME_REQUEST_FAILED;
    if !name.is_empty() {
        flags = 0;
        crate::gap::append_record(&mut eir, crate::gap::AD_COMPLETE_LOCAL_NAME, name);
    }
    classic_device_found(index, bd, rssi, flags, &eir);
}

/// Whether controller `index` goes out under private addresses (Linux
/// `HCI_PRIVACY`).
pub(crate) fn is_private(index: u16) -> bool {
    privacy_mode(index) != 0
}

/// Interval and window of the passive scan: what SET_SCAN_PARAMS set, or
/// Linux's `DISCOV_LE_SCAN_INT_FAST` and `DISCOV_LE_SCAN_WIN_FAST`.
pub(crate) fn background_scan(index: u16) -> (u16, u16) {
    let set = SCAN_PARAMS.lock().get(&index).copied();
    set.unwrap_or((0x0060, 0x0030))
}

/// Whether an extended scan of controller `index` listens on the uncoded
/// PHYs, and on LE Coded: SET_PHY_CONFIGURATION says so, and without it
/// only the first.
pub(crate) fn scan_phys(index: u16) -> (bool, bool) {
    let selected = SELECTED_PHY.lock().get(&index).copied();
    selected.map_or((true, false), |phys| (phys & 0x03 != 0, phys & 0x04 != 0))
}

/// The flags SET_DEVICE_FLAGS takes on controller `index` (Linux
/// `hdev->conn_flags`).
fn supported_device_flags(index: u16) -> u32 {
    use crate::autoconnect::{FLAG_ADDRESS_RESOLUTION, FLAG_DEVICE_PRIVACY};
    if controller(index).is_some_and(|c| c.info().le_features[0] & LE_LL_PRIVACY != 0) {
        FLAG_ADDRESS_RESOLUTION | FLAG_DEVICE_PRIVACY
    } else {
        0
    }
}

/// GET_DEVICE_FLAGS (0x004f, Linux `get_device_flags`): `addr (6) + type
/// (1)` in, the same + supported flags (4, LE) + current flags (4, LE) out,
/// all zero for a device there is no record of.
fn get_device_flags(index: u16, params: &[u8]) -> Vec<u8> {
    let opcode = OP_GET_DEVICE_FLAGS;
    if (index as usize) >= controller::controller_count() {
        return cmd_status(index, opcode, STATUS_INVALID_INDEX);
    }
    if params.len() != 7 {
        return cmd_status(index, opcode, STATUS_INVALID_PARAMS);
    }
    let peer = le_peer_key(params[6], &params[..6]);
    let flags = if params[6] == ADDR_BREDR {
        accept::flags(index, &bd_of(params))
    } else {
        crate::autoconnect::is_known(index as usize, &peer)
            .then(|| crate::autoconnect::flags(index as usize, &peer))
    };
    let Some(flags) = flags else {
        return cmd_complete(index, opcode, STATUS_INVALID_PARAMS, &[0; 15]);
    };
    let mut data = params.to_vec();
    data.extend_from_slice(&supported_device_flags(index).to_le_bytes());
    data.extend_from_slice(&flags.to_le_bytes());
    cmd_complete(index, opcode, STATUS_SUCCESS, &data)
}

/// SET_DEVICE_FLAGS (0x0050, Linux `set_device_flags`): `addr (6) + type (1)
/// + flags (4, LE)`, of which none may be set that is not supported.
fn set_device_flags(index: u16, from: MgmtSocket, params: &[u8]) -> Vec<u8> {
    let opcode = OP_SET_DEVICE_FLAGS;
    if (index as usize) >= controller::controller_count() {
        return cmd_status(index, opcode, STATUS_INVALID_INDEX);
    }
    let Some(flags) = params.get(7..11).and_then(|f| f.first_chunk::<4>()) else {
        return cmd_status(index, opcode, STATUS_INVALID_PARAMS);
    };
    let flags = u32::from_le_bytes(*flags);
    let mut addr = [0u8; 7];
    addr.copy_from_slice(&params[..7]);
    let bredr = addr[6] == ADDR_BREDR;
    if flags & !supported_device_flags(index) != 0
        || (bredr && !accept::set_flags(index, &bd_of(&addr), flags))
    {
        return cmd_complete(index, opcode, STATUS_INVALID_PARAMS, &addr);
    }
    if !bredr {
        crate::autoconnect::set_flags(index as usize, &le_peer_key(addr[6], &addr[..6]), flags);
        crate::pump::kick(index as usize);
    }
    device_flags_changed(index, from, &addr, flags);
    cmd_complete(index, opcode, STATUS_SUCCESS, &addr)
}

/// DEVICE_FLAGS_CHANGED event (0x002a, Linux `device_flags_changed`).
fn device_flags_changed(index: u16, from: MgmtSocket, addr: &[u8; 7], flags: u32) {
    let mut data = addr.to_vec();
    data.extend_from_slice(&supported_device_flags(index).to_le_bytes());
    data.extend_from_slice(&flags.to_le_bytes());
    let event = frame(EV_DEVICE_FLAGS_CHANGED, index, &data);
    publish_but(from, &event);
}

/// The link `handle` that this side has disconnected is gone: answer each
/// DISCONNECT that waits for that. The first has ended the link, whatever the
/// controller said of it, and has SUCCESS; the others come too late and have
/// DISCONNECTED (Linux `disconnect_sync`).
pub fn disconnect_complete(index: usize, handle: u16) {
    let ended = |d: &PendingDisconnect| usize::from(d.index) == index && d.handle == handle;
    let waiting: Vec<PendingDisconnect> = {
        let mut pending = PENDING_DISCONNECT.lock();
        let (done, rest) = core::mem::take(&mut *pending).into_iter().partition(ended);
        *pending = rest;
        done
    };
    let mut status = STATUS_SUCCESS;
    for d in waiting {
        answer(
            d.from,
            &cmd_complete(d.index, OP_DISCONNECT, status, &d.addr_info),
        );
        status = STATUS_DISCONNECTED;
    }
}

/// Complete a mgmt-initiated pairing: called by the pump when an
/// initiator session ends. Only a pairing PAIR_DEVICE started (an
/// entry in PENDING_PAIR) gets a Command Complete — responder
/// pairings and direct `pump::smp_initiate_pairing` calls do not.
/// `status` is SUCCESS on a completed pairing, AUTH_FAILED on an
/// SMP failure, DISCONNECTED when the link died mid-pairing, and
/// CANCELLED when userspace cancelled it via CANCEL_PAIR_DEVICE
/// (issue #1528).
///
/// True when there was such a command.
pub fn pairing_complete(index: usize, peer: [u8; 7], status: u8) -> bool {
    let ended = PENDING_PAIR.lock().remove(&(index as u16, peer));
    if let Some(from) = ended {
        let reply = cmd_complete(index as u16, OP_PAIR_DEVICE, status, &le_addr_info(&peer));
        answer(from, &reply);
    }
    ended.is_some()
}

/// The LE peer known as `before` has said that it is `identity`: a
/// PAIR_DEVICE for it completes under that address (Linux
/// `mgmt_pairing_complete`).
pub(crate) fn pairing_peer_identified(index: usize, before: [u8; 7], identity: [u8; 7]) {
    let mut pending = PENDING_PAIR.lock();
    if let Some(from) = pending.remove(&(index as u16, before)) {
        pending.insert((index as u16, identity), from);
    }
}

/// `addr (6) + type (1)` for BR/EDR peer `bd`.
fn bredr_addr(bd: &[u8; 6]) -> Vec<u8> {
    let mut data = Vec::with_capacity(7);
    data.extend_from_slice(bd);
    data.push(ADDR_BREDR);
    data
}

/// Complete a BR/EDR PAIR_DEVICE with `status` (Linux
/// `pairing_complete`). Only a pairing PAIR_DEVICE started and that
/// is still pending gets a Command Complete; anything else is
/// ignored, so the pump may report every ending it sees.
pub fn bredr_pairing_complete(index: usize, bd: [u8; 6], status: u8) {
    let ended = PENDING_PAIR_BREDR.lock().remove(&(index as u16, bd));
    if let Some(from) = ended {
        let reply = cmd_complete(index as u16, OP_PAIR_DEVICE, status, &bredr_addr(&bd));
        answer(from, &reply);
    }
}

/// AUTH_FAILED event (0x0011): `addr (6) + type (1) + status (1)`,
/// the mgmt status for the HCI error a BR/EDR authentication ended
/// with (Linux `mgmt_auth_failed`). A socket whose PAIR_DEVICE ends with it
/// is told by the end of that.
pub fn bredr_auth_failed(index: usize, bd: [u8; 6], hci_status: u8) {
    let mut data = bredr_addr(&bd);
    data.push(crate::classic_security::mgmt_status_for(hci_status));
    let pairing = PENDING_PAIR_BREDR.lock().get(&(index as u16, bd)).copied();
    let event = frame(EV_AUTH_FAILED, index as u16, &data);
    publish_but(pairing.unwrap_or_default(), &event);
}

/// PIN_CODE_REQUEST event (0x000e): `addr (6) + type (1) + secure
/// (1)`. Legacy pairing wants a PIN, answered by PIN_CODE_REPLY or
/// PIN_CODE_NEG_REPLY; `secure` asks for a 16-digit one.
pub fn bredr_pin_code_request(index: usize, bd: [u8; 6], secure: bool) {
    let mut data = bredr_addr(&bd);
    data.push(u8::from(secure));
    narf_filesystem::bluetooth::publish_mgmt_event(&frame(
        EV_PIN_CODE_REQUEST,
        index as u16,
        &data,
    ));
}

/// USER_CONFIRM_REQUEST event for a BR/EDR peer: `addr (6) + type
/// (1) + confirm_hint (1) + value (4, LE)`. `confirm_hint` 1 asks
/// only to authorise a Just Works pairing.
pub fn bredr_user_confirm_request(index: usize, bd: [u8; 6], value: u32, confirm_hint: u8) {
    let mut data = bredr_addr(&bd);
    data.push(confirm_hint);
    data.extend_from_slice(&value.to_le_bytes());
    narf_filesystem::bluetooth::publish_mgmt_event(&frame(
        EV_USER_CONFIRM_REQUEST,
        index as u16,
        &data,
    ));
}

/// USER_PASSKEY_REQUEST event for a BR/EDR peer: `addr (6) + type
/// (1)`.
pub fn bredr_user_passkey_request(index: usize, bd: [u8; 6]) {
    narf_filesystem::bluetooth::publish_mgmt_event(&frame(
        EV_USER_PASSKEY_REQUEST,
        index as u16,
        &bredr_addr(&bd),
    ));
}

/// PASSKEY_NOTIFY event for a BR/EDR peer: `addr (6) + type (1) +
/// passkey (4, LE) + entered (1)`.
pub fn bredr_passkey_notify(index: usize, bd: [u8; 6], passkey: u32) {
    let mut data = bredr_addr(&bd);
    data.extend_from_slice(&passkey.to_le_bytes());
    data.push(0);
    narf_filesystem::bluetooth::publish_mgmt_event(&frame(EV_PASSKEY_NOTIFY, index as u16, &data));
}

/// NEW_LINK_KEY event (0x0009): `store_hint (1) + addr (6) + type
/// (1) + key_type (1) + value (16) + pin_len (1)`. bluetoothd writes
/// the key to disk when `store_hint` is set and hands it back with
/// LOAD_LINK_KEYS at the next start.
pub fn new_link_key(index: usize, key: &crate::classic_security::LinkKey, store_hint: bool) {
    let mut data = Vec::with_capacity(26);
    data.push(u8::from(store_hint));
    data.extend_from_slice(&key.bd_addr);
    data.push(ADDR_BREDR);
    data.push(key.key_type);
    data.extend_from_slice(&key.value);
    data.push(key.pin_len);
    narf_filesystem::bluetooth::publish_mgmt_event(&frame(EV_NEW_LINK_KEY, index as u16, &data));
}

/// NEW_LONG_TERM_KEY event (0x000a, Linux `mgmt_new_ltk`):
/// `store_hint (1)` + the 36-byte key entry LOAD_LONG_TERM_KEYS takes
/// back. bluetoothd writes the key to disk when `store_hint` is set, which
/// it is only when the two sides have bonded. A
/// key for a resolvable or non-resolvable private address is not worth
/// keeping, as the peer will not come back under it; a peer that pairs
/// from one is reported under the identity address it named.
/// Any other address is the identity already, whatever the peer names
/// (Linux `smp_cmd_ident_addr_info`).
pub(crate) fn new_long_term_key(index: usize, bond: &crate::bond_store::Bond) {
    let private = bond.peer_addr[0] == 1 && bond.peer_addr[6] & 0xc0 != 0xc0;
    let peer = bond
        .peer_identity_addr
        .filter(|_| private)
        .unwrap_or(bond.peer_addr);
    let mut addr = [0u8; 6];
    addr.copy_from_slice(&peer[1..7]);
    let random = peer[0] != 0;
    let mut data = Vec::with_capacity(37);
    let lasting = !random || is_static_random(&addr);
    data.push(u8::from(bond.bonding && lasting));
    data.extend_from_slice(&addr);
    data.push(if random {
        ADDR_LE_RANDOM
    } else {
        ADDR_LE_PUBLIC
    });
    // MGMT_LTK_P256_DEBUG, whatever the method was, or
    // MGMT_LTK_P256_UNAUTH / MGMT_LTK_P256_AUTH for the one key of LE Secure
    // Connections, which serves both roles; MGMT_LTK_UNAUTHENTICATED /
    // MGMT_LTK_AUTHENTICATED for one of legacy pairing, with initiator 1
    // when this side uses it as the Central.
    let legacy = bond.role != KeyRole::Both;
    data.push(match (bond.debug, legacy, bond.authenticated) {
        (true, ..) => 0x04,
        (false, true, authenticated) => u8::from(authenticated),
        (false, false, true) => 0x03,
        (false, false, false) => 0x02,
    });
    data.push(u8::from(bond.role == KeyRole::Central));
    data.push(bond.key_size);
    data.extend_from_slice(&bond.ediv.to_le_bytes());
    data.extend_from_slice(&bond.rand);
    data.extend_from_slice(&bond.ltk);
    narf_filesystem::bluetooth::publish_mgmt_event(&frame(
        EV_NEW_LONG_TERM_KEY,
        index as u16,
        &data,
    ));
}

/// NEW_IRK event (0x0018, Linux `mgmt_new_irk`): the identity a peer
/// handed out in a pairing. `store_hint (1)` + the private address it
/// paired from (6, zero when that was no resolvable one) + the 23-byte
/// entry LOAD_IRKS takes back. The hint is on when the two sides bonded.
pub(crate) fn new_irk(index: usize, bond: &crate::bond_store::Bond) {
    let (Some(identity), Some(irk)) = (bond.peer_identity_addr, bond.peer_irk) else {
        return;
    };
    let mut data = Vec::with_capacity(30);
    data.push(u8::from(bond.bonding));
    if bond.peer_addr[0] == 1 && bond.peer_addr[6] & 0xc0 == 0x40 {
        data.extend_from_slice(&bond.peer_addr[1..7]);
    } else {
        data.extend_from_slice(&[0; 6]);
    }
    data.extend_from_slice(&identity[1..7]);
    data.push(if identity[0] == 0 {
        ADDR_LE_PUBLIC
    } else {
        ADDR_LE_RANDOM
    });
    data.extend_from_slice(&irk);
    narf_filesystem::bluetooth::publish_mgmt_event(&frame(EV_NEW_IRK, index as u16, &data));
}

/// NEW_CSRK events (0x0019, Linux `mgmt_new_csrk`) for the signing keys of
/// a pairing, the peer's and `own`: `store_hint (1)` + address
/// and type + key type (1) + the key (16). The hint is off without bonding,
/// and for a private address, under which nothing is to be kept.
pub(crate) fn new_csrks(index: usize, bond: &crate::bond_store::Bond, own: Option<[u8; 16]>) {
    const REMOTE: u8 = 0x01;
    const AUTHENTICATED: u8 = 0x02;
    let from_mitm = if bond.authenticated { AUTHENTICATED } else { 0 };
    for (key, owner) in [(bond.peer_csrk, REMOTE), (own, 0)] {
        let Some(key) = key else {
            continue;
        };
        let mut data = Vec::with_capacity(25);
        let lasting = identity::is_identity(&bond.peer_addr);
        data.push(u8::from(bond.bonding && lasting));
        data.extend_from_slice(&le_addr_info(&bond.peer_addr));
        data.push(owner | from_mitm);
        data.extend_from_slice(&key);
        narf_filesystem::bluetooth::publish_mgmt_event(&frame(EV_NEW_CSRK, index as u16, &data));
    }
}

/// The address and type by which events name the peer of a link.
fn link_addr_info(le: bool, peer: &[u8; 7]) -> [u8; 7] {
    if le {
        return le_addr_info(peer);
    }
    let mut info = [ADDR_BREDR; 7];
    info[..6].copy_from_slice(&peer[1..]);
    info
}

/// DEVICE_CONNECTED event (0x000b, Linux `mgmt_device_connected`): address
/// and type + flags (4, LE; 0x08 when this side connected) + `eir_len (2,
/// LE)` + what is known of the peer: what it advertised over LE, or its name
/// and class.
pub(crate) fn device_connected(
    index: usize,
    le: bool,
    peer: &[u8; 7],
    initiated: bool,
    eir: &[u8],
) {
    const INITIATED_CONN: u32 = 0x08;
    let flags = if initiated { INITIATED_CONN } else { 0 };
    let mut data = Vec::with_capacity(13 + eir.len());
    data.extend_from_slice(&link_addr_info(le, peer));
    data.extend_from_slice(&flags.to_le_bytes());
    data.extend_from_slice(&(eir.len() as u16).to_le_bytes());
    data.extend_from_slice(eir);
    narf_filesystem::bluetooth::publish_mgmt_event(&frame(
        EV_DEVICE_CONNECTED,
        index as u16,
        &data,
    ));
}

/// CONNECT_FAILED event (0x000d, Linux `mgmt_connect_failed`): address and
/// type + the mgmt status for the HCI one.
pub(crate) fn connect_failed(index: usize, le: bool, peer: &[u8; 7], hci_status: u8) {
    let mut data = link_addr_info(le, peer).to_vec();
    data.push(crate::classic_security::mgmt_status_for(hci_status));
    narf_filesystem::bluetooth::publish_mgmt_event(&frame(EV_CONNECT_FAILED, index as u16, &data));
}

/// DEVICE_DISCONNECTED event (0x000c, Linux `mgmt_device_disconnected`):
/// address and type + reason, from the HCI one (Linux
/// `hci_to_mgmt_reason`), or that the peer had lost the key.
pub(crate) fn device_disconnected(
    index: usize,
    le: bool,
    peer: &[u8; 7],
    reason: u8,
    auth_failure: bool,
) {
    let reason = match reason {
        _ if auth_failure => 0x04,
        0x08 => 0x01,
        0x16 => 0x02,
        0x13..=0x15 => 0x03,
        _ => 0x00,
    };
    let mut data = link_addr_info(le, peer).to_vec();
    data.push(reason);
    narf_filesystem::bluetooth::publish_mgmt_event(&frame(
        EV_DEVICE_DISCONNECTED,
        index as u16,
        &data,
    ));
}

/// SECURITY_LEVEL_CHANGED event (0x0034, Linux
/// `mgmt_security_level_changed`): address and type + the length of the
/// rest (1) + two records of type (2, LE), length (1) and value (1): 0x0000
/// the `BT_SECURITY_*` level of the link, 0x0001 its encryption, 0x00 none,
/// 0x01 E0, 0x02 AES-CCM.
pub(crate) fn security_level_changed(
    index: usize,
    le: bool,
    peer: &[u8; 7],
    level: u8,
    encryption: u8,
) {
    let mut data = link_addr_info(le, peer).to_vec();
    data.extend_from_slice(&[8, 0x00, 0x00, 1, level, 0x01, 0x00, 1, encryption]);
    narf_filesystem::bluetooth::publish_mgmt_event(&frame(
        EV_SECURITY_LEVEL_CHANGED,
        index as u16,
        &data,
    ));
}

/// AUTH_FAILED event (0x0011) for an LE peer: a pairing with it has failed
/// (Linux `smp_failure`). See [`bredr_auth_failed`].
pub(crate) fn auth_failed(index: usize, peer: &[u8; 7]) {
    let mut data = le_addr_info(peer).to_vec();
    data.push(STATUS_AUTH_FAILED);
    let pairing = PENDING_PAIR.lock().get(&(index as u16, *peer)).copied();
    let event = frame(EV_AUTH_FAILED, index as u16, &data);
    publish_but(pairing.unwrap_or_default(), &event);
}

/// USER_CONFIRM_REQUEST event (0x000f): `addr (6) + type (1) +
/// confirm_hint (1) + value (4, LE)`. Raised when an SMP
/// session parks for its user, answered via USER_CONFIRM_REPLY or
/// USER_CONFIRM_NEG_REPLY. `confirm_hint` 0 is a full numeric
/// comparison — the user confirms the displayed value matches the
/// peer's; `confirm_hint` 1 is a plain yes or no to a Just Works
/// pairing, whose value need not be compared.
pub fn user_confirm_request(index: usize, peer: [u8; 7], value: u32, confirm_hint: bool) {
    let mut data = Vec::with_capacity(12);
    data.extend_from_slice(&peer[1..7]);
    data.push(if peer[0] == 0 {
        ADDR_LE_PUBLIC
    } else {
        ADDR_LE_RANDOM
    });
    data.push(u8::from(confirm_hint));
    data.extend_from_slice(&value.to_le_bytes());
    narf_filesystem::bluetooth::publish_mgmt_event(&frame(
        EV_USER_CONFIRM_REQUEST,
        index as u16,
        &data,
    ));
}

/// USER_PASSKEY_REQUEST event (0x0010): `addr (6) + type (1)`.
/// Raised when an SMP session parks for a typed-in passkey —
/// answered by USER_PASSKEY_REPLY (or cancelled by
/// USER_PASSKEY_NEG_REPLY).
pub fn user_passkey_request(index: usize, peer: [u8; 7]) {
    narf_filesystem::bluetooth::publish_mgmt_event(&frame(
        EV_USER_PASSKEY_REQUEST,
        index as u16,
        &addr_reply(&peer),
    ));
}

/// PASSKEY_NOTIFY event (0x0017): `addr (6) + type (1) +
/// passkey (4, LE) + entered (1)`. Informational — the session
/// generated a passkey to display on this device, and the peer
/// is typing it in. `entered` counts the digits the peer has
/// entered so far; this stack never sets the keypress bit, so
/// it is always 0.
pub fn passkey_notify(index: usize, peer: [u8; 7], passkey: u32) {
    let mut data = Vec::with_capacity(12);
    data.extend_from_slice(&peer[1..7]);
    data.push(if peer[0] == 0 {
        ADDR_LE_PUBLIC
    } else {
        ADDR_LE_RANDOM
    });
    data.extend_from_slice(&passkey.to_le_bytes());
    data.push(0);
    narf_filesystem::bluetooth::publish_mgmt_event(&frame(EV_PASSKEY_NOTIFY, index as u16, &data));
}

/// SET_DEVICE_ID (0x0028): `source, vendor, product, version`
/// (2 bytes LE each). Source 0 disables, 1 = Bluetooth SIG,
/// 2 = USB-IF; anything else is INVALID_PARAMS (mgmt(7)).
/// No return parameters. Stored for the EIR writer (see
/// [`DEVICE_ID`]); usable while unpowered.
fn set_device_id(index: u16, params: &[u8]) -> Vec<u8> {
    if (index as usize) >= controller::controller_count() {
        return cmd_status(index, OP_SET_DEVICE_ID, STATUS_INVALID_INDEX);
    }
    if params.len() < 8 {
        return cmd_status(index, OP_SET_DEVICE_ID, STATUS_INVALID_PARAMS);
    }
    let mut id = [0u16; 4];
    for (i, v) in id.iter_mut().enumerate() {
        *v = u16::from_le_bytes([params[2 * i], params[2 * i + 1]]);
    }
    if id[0] > 2 {
        return cmd_status(index, OP_SET_DEVICE_ID, STATUS_INVALID_PARAMS);
    }
    if id[0] == 0 {
        DEVICE_ID.lock().remove(&index);
    } else {
        DEVICE_ID.lock().insert(index, id);
    }
    cmd_complete(index, OP_SET_DEVICE_ID, STATUS_SUCCESS, &[])
}

/// GET_CONN_INFO (0x0031): `mgmt_addr_info` in, the same plus
/// `rssi, tx_power, max_tx_power` (i8 each) out. NARF does not
/// issue HCI Read RSSI / Read Transmit Power yet, so all three
/// report 127 — the mgmt(7) value for unknown — rather than a
/// fabricated measurement. A peer with no live link is
/// NOT_CONNECTED (reply still echoes the address, per mgmt(7)).
fn get_conn_info(index: u16, params: &[u8]) -> Vec<u8> {
    if (index as usize) >= controller::controller_count() {
        return cmd_status(index, OP_GET_CONN_INFO, STATUS_INVALID_INDEX);
    }
    if params.len() < 7 || params[6] > ADDR_LE_RANDOM {
        return cmd_status(index, OP_GET_CONN_INFO, STATUS_INVALID_PARAMS);
    }
    if current_settings(index) & SETTING_POWERED == 0 {
        return cmd_status(index, OP_GET_CONN_INFO, STATUS_NOT_POWERED);
    }
    let mut reply = Vec::with_capacity(10);
    reply.extend_from_slice(&params[..7]);
    reply.extend_from_slice(&[127, 127, 127]);
    let connected = crate::pump::connections(index as usize).is_some_and(|conns| {
        conns.iter().any(|c| {
            let ty = if c.le {
                if c.peer_addr[0] == 0 {
                    ADDR_LE_PUBLIC
                } else {
                    ADDR_LE_RANDOM
                }
            } else {
                ADDR_BREDR
            };
            ty == params[6] && c.peer_addr[1..7] == params[..6]
        })
    });
    if connected {
        cmd_complete(index, OP_GET_CONN_INFO, STATUS_SUCCESS, &reply)
    } else {
        cmd_complete(index, OP_GET_CONN_INFO, STATUS_NOT_CONNECTED, &reply)
    }
}

/// BLOCK_DEVICE (0x0026) / UNBLOCK_DEVICE (0x0027): params are
/// one `mgmt_addr_info` (bdaddr 6 + address type 1); the reply
/// echoes it (Linux `block_device`, `unblock_device`). An address type above
/// LE random is INVALID_PARAMS; blocking a peer that is blocked already, or
/// the all-zero address, is FAILED, and unblocking one that is not
/// INVALID_PARAMS. The all-zero address unblocks every peer. The other mgmt
/// sockets are told. A link that is up stays up: ending it is a DISCONNECT.
fn block_device(index: u16, from: MgmtSocket, opcode: u16, params: &[u8], block: bool) -> Vec<u8> {
    if (index as usize) >= controller::controller_count() {
        return cmd_status(index, opcode, STATUS_INVALID_INDEX);
    }
    if params.len() < 7 {
        return cmd_status(index, opcode, STATUS_INVALID_PARAMS);
    }
    let reply = |status| cmd_complete(index, opcode, status, &params[..7]);
    if params[6] > ADDR_LE_RANDOM {
        return reply(STATUS_INVALID_PARAMS);
    }
    let any = params[..6] == [0; 6];
    // Peer key shape is [address_type, bd_addr]; the wire order
    // is bdaddr then type.
    let mut peer = [0u8; 7];
    peer[0] = params[6];
    peer[1..].copy_from_slice(&params[..6]);
    {
        let mut blocked = BLOCKED.lock();
        let set = blocked.entry(index).or_default();
        if block && (any || !set.insert(peer)) {
            return reply(STATUS_FAILED);
        }
        if !block && any {
            set.clear();
        } else if !block && !set.remove(&peer) {
            return reply(STATUS_INVALID_PARAMS);
        }
    }
    let told = if block {
        EV_DEVICE_BLOCKED
    } else {
        EV_DEVICE_UNBLOCKED
    };
    publish_but(from, &frame(told, index, &params[..7]));
    cmd_complete(index, opcode, STATUS_SUCCESS, &params[..7])
}

/// An LE identity address: public, or static random (two top bits
/// set, Vol 6 Part B §1.3.2.1). Resolvable and non-resolvable
/// private addresses change, so ADD_DEVICE refuses them (Linux
/// `hci_is_identity_address`). `addr` is little-endian, as on the
/// wire.
fn is_le_identity(addr_type: u8, addr: &[u8]) -> bool {
    addr_type == ADDR_LE_PUBLIC || (addr_type == ADDR_LE_RANDOM && addr[5] & 0xC0 == 0xC0)
}

/// The pump's HCI-domain peer key for an LE mgmt address
/// (`[0 public | 1 random, bd_addr]`).
fn le_peer_key(addr_type: u8, addr: &[u8]) -> [u8; 7] {
    let mut key = [0u8; 7];
    key[0] = u8::from(addr_type == ADDR_LE_RANDOM);
    key[1..7].copy_from_slice(&addr[..6]);
    key
}

/// `mgmt_addr_info` for an HCI-domain LE peer key.
fn le_addr_info(key: &[u8; 7]) -> [u8; 7] {
    let mut info = [0u8; 7];
    info[..6].copy_from_slice(&key[1..7]);
    info[6] = if key[0] == 0 {
        ADDR_LE_PUBLIC
    } else {
        ADDR_LE_RANDOM
    };
    info
}

/// ADD_DEVICE (0x0033, Linux `add_device`): `mgmt_addr_info (7) + action
/// (1)`. LE identity addresses are stored in [`crate::autoconnect`]: the
/// pump then reports the peer when it advertises (0x00), connects to it
/// when it advertises to this side (0x01), or whenever it does (0x02).
/// Replies echo the address (`mgmt_rp_add_device`), errors
/// included. An all-zero
/// address, an unknown type or action, BR/EDR with an action other
/// than 0x01, and an LE private address are INVALID_PARAMS. BR/EDR
/// action 0x01 lets the device connect while the controller is not
/// connectable ([`accept`]); for one that is there already the write()
/// fails with EEXIST.
/// Not powered is fine: the peer is looked for once powered.
fn add_device(index: u16, from: MgmtSocket, params: &[u8]) -> Result<Vec<u8>, FsError> {
    if (index as usize) >= controller::controller_count() {
        return Ok(cmd_status(index, OP_ADD_DEVICE, STATUS_INVALID_INDEX));
    }
    if params.len() < 8 {
        return Ok(cmd_status(index, OP_ADD_DEVICE, STATUS_INVALID_PARAMS));
    }
    let addr = &params[..7];
    let (addr_type, action) = (params[6], params[7]);
    let reply = |status| Ok(cmd_complete(index, OP_ADD_DEVICE, status, addr));
    if addr_type > ADDR_LE_RANDOM
        || params[..6] == [0; 6]
        || action > crate::autoconnect::ACTION_ALWAYS
    {
        return reply(STATUS_INVALID_PARAMS);
    }
    if addr_type == ADDR_BREDR {
        if action != crate::autoconnect::ACTION_DIRECT {
            return reply(STATUS_INVALID_PARAMS);
        }
        let bd = bd_of(addr);
        if !accept::add(index, bd) {
            return Err(FsError::AlreadyExists);
        }
        accept::update_scan(index);
        tell_device_added(index, from, addr, action, 0);
        return reply(STATUS_SUCCESS);
    }
    if !is_le_identity(addr_type, &params[..6]) {
        return reply(STATUS_INVALID_PARAMS);
    }
    let peer = le_peer_key(addr_type, &params[..6]);
    crate::autoconnect::add(index as usize, peer, action);
    crate::pump::kick(index as usize);
    let flags = crate::autoconnect::flags(index as usize, &peer);
    tell_device_added(index, from, addr, action, flags);
    reply(STATUS_SUCCESS)
}

/// The BD_ADDR of a mgmt addr_info.
fn bd_of(addr: &[u8]) -> [u8; 6] {
    addr.first_chunk().copied().unwrap_or_default()
}

/// DEVICE_ADDED (0x001a) for the mgmt addr_info `addr`, and
/// DEVICE_FLAGS_CHANGED, which the socket that has added it gets as well.
fn tell_device_added(index: u16, from: MgmtSocket, addr: &[u8], action: u8, flags: u32) {
    let mut ev = [0u8; 8];
    ev[..7].copy_from_slice(addr);
    ev[7] = action;
    publish_but(from, &frame(EV_DEVICE_ADDED, index, &ev));
    let mut info = [0u8; 7];
    info.copy_from_slice(addr);
    device_flags_changed(index, MgmtSocket::NONE, &info, flags);
}

/// REMOVE_DEVICE (0x0034): one `mgmt_addr_info`, echoed in every
/// reply. A specific LE identity is forgotten with its LOAD_CONN_PARAM
/// parameters (Linux `hci_conn_params_free`); a peer that was not added is
/// INVALID_PARAMS, like Linux. The all-zero address with type 0x00
/// removes every added device, one DEVICE_REMOVED each; the zero
/// address with any other type is INVALID_PARAMS. An established
/// connection is left up: REMOVE_DEVICE only stops reconnecting.
fn remove_device(index: u16, from: MgmtSocket, params: &[u8]) -> Vec<u8> {
    if (index as usize) >= controller::controller_count() {
        return cmd_status(index, OP_REMOVE_DEVICE, STATUS_INVALID_INDEX);
    }
    if params.len() < 7 {
        return cmd_status(index, OP_REMOVE_DEVICE, STATUS_INVALID_PARAMS);
    }
    let addr = &params[..7];
    let addr_type = params[6];
    let reply = |status| cmd_complete(index, OP_REMOVE_DEVICE, status, addr);
    if params[..6] == [0; 6] {
        if addr_type != ADDR_BREDR {
            return reply(STATUS_INVALID_PARAMS);
        }
        for info in accept::remove_all(index) {
            publish_but(from, &frame(EV_DEVICE_REMOVED, index, &info));
        }
        accept::update_scan(index);
        for key in crate::autoconnect::remove_all(index as usize) {
            crate::autoconnect::forget_peer(index as usize, &key);
            publish_but(from, &frame(EV_DEVICE_REMOVED, index, &le_addr_info(&key)));
        }
        return reply(STATUS_SUCCESS);
    }
    if addr_type == ADDR_BREDR {
        if !accept::remove(index, &bd_of(addr)) {
            return reply(STATUS_INVALID_PARAMS);
        }
        accept::update_scan(index);
        publish_but(from, &frame(EV_DEVICE_REMOVED, index, addr));
        return reply(STATUS_SUCCESS);
    }
    if addr_type > ADDR_LE_RANDOM
        || !is_le_identity(addr_type, &params[..6])
        || !crate::autoconnect::remove(index as usize, &le_peer_key(addr_type, &params[..6]))
    {
        return reply(STATUS_INVALID_PARAMS);
    }
    crate::autoconnect::forget_peer(index as usize, &le_peer_key(addr_type, &params[..6]));
    crate::pump::kick(index as usize);
    publish_but(from, &frame(EV_DEVICE_REMOVED, index, addr));
    reply(STATUS_SUCCESS)
}

/// One `mgmt_conn_param` on the wire: addr info (7), min interval,
/// max interval, latency, timeout (2 each, LE).
const CONN_PARAM_SIZE: usize = 15;

/// LOAD_CONN_PARAM (0x0035): `param_count (2)` then that many
/// `mgmt_conn_param`. The length must match the count exactly
/// (INVALID_PARAMS otherwise). Entries that are not LE, or whose
/// values fail the LE Create Connection range checks, are skipped,
/// not fatal (Linux `load_conn_param`). Loading more than one entry
/// first drops the parameters of peers that are not auto-connected.
/// The parameters apply to every later LE connection the pump
/// initiates to that peer, auto-connect or not.
fn load_conn_param(index: u16, params: &[u8]) -> Vec<u8> {
    if (index as usize) >= controller::controller_count() {
        return cmd_status(index, OP_LOAD_CONN_PARAM, STATUS_INVALID_INDEX);
    }
    if params.len() < 2 {
        return cmd_status(index, OP_LOAD_CONN_PARAM, STATUS_INVALID_PARAMS);
    }
    let count = u16::from_le_bytes([params[0], params[1]]) as usize;
    if params.len() != 2 + count * CONN_PARAM_SIZE {
        return cmd_status(index, OP_LOAD_CONN_PARAM, STATUS_INVALID_PARAMS);
    }
    let le16 = |b: &[u8], at: usize| u16::from_le_bytes([b[at], b[at + 1]]);
    let entries: Vec<([u8; 7], crate::autoconnect::ConnParams)> = params[2..]
        .chunks_exact(CONN_PARAM_SIZE)
        .filter(|e| e[6] == ADDR_LE_PUBLIC || e[6] == ADDR_LE_RANDOM)
        .map(|e| {
            (
                le_peer_key(e[6], &e[..6]),
                crate::autoconnect::ConnParams {
                    min_interval: le16(e, 7),
                    max_interval: le16(e, 9),
                    latency: le16(e, 11),
                    timeout: le16(e, 13),
                },
            )
        })
        .filter(|(_, p)| p.is_valid())
        .collect();
    crate::autoconnect::load_params(index as usize, &entries, count > 1);
    cmd_complete(index, OP_LOAD_CONN_PARAM, STATUS_SUCCESS, &[])
}

/// Publish controller `index`'s Bluetooth activity to the
/// Wi-Fi/BT coexistence contract (#4065): the contract existed
/// with no publisher, so `coex::decision_for` always saw an idle
/// radio. Derived from live state after every mgmt command —
/// pump connections (BR/EDR = ACL, LE = LE_CONNECTED),
/// advertising, discovery, and a central connect in flight.
/// Unpowered controllers publish empty: a recorded advertisement
/// is not on the air. SCO/eSCO voice is not published yet: the
/// pump exposes no synchronous-link accessor, so `SCO` stays a
/// named remainder rather than a guessed bit.
pub(crate) fn publish_coex_activity(index: u16) {
    use crate::coex::BtActivity;
    let settings = current_settings(index);
    if settings & SETTING_POWERED == 0 {
        crate::coex::clear_bt_activity(index as usize);
        return;
    }
    let mut activity = BtActivity::empty();
    if let Some(conns) = crate::pump::connections(index as usize) {
        for conn in &conns {
            activity = activity
                | if conn.le {
                    BtActivity::LE_CONNECTED
                } else {
                    BtActivity::ACL
                };
        }
    }
    if advertising_active(index) {
        activity = activity | BtActivity::LE_ADVERTISING;
    }
    if DISCOVERING.lock().contains_key(&index) {
        activity = activity | BtActivity::SCANNING;
    }
    if matches!(
        crate::pump::central_phase(index as usize),
        Some(crate::gap::CentralPhase::Connecting)
    ) {
        activity = activity | BtActivity::CONNECTING;
    }
    crate::coex::publish_bt_activity(index as usize, activity);
}

/// Test-only: have privacy as SET_PRIVACY leaves it, with `irk` or off,
/// whether the controller is powered or not.
#[cfg(any(test, feature = "kernel-test"))]
pub(crate) fn __test_set_privacy(index: u16, irk: Option<[u8; 16]>) {
    match irk {
        Some(irk) => {
            PRIVACY.lock().insert(index, (0x01, irk));
            identity::start_resolving(index);
        }
        None => {
            PRIVACY.lock().remove(&index);
        }
    }
}

/// Every command [`handle_from`] answers, as READ_COMMANDS lists them.
const COMMANDS: &[u16] = &[
    OP_READ_VERSION,
    OP_READ_COMMANDS,
    OP_READ_INDEX_LIST,
    OP_READ_INFO,
    OP_SET_POWERED,
    OP_SET_DISCOVERABLE,
    OP_SET_CONNECTABLE,
    OP_SET_FAST_CONNECTABLE,
    OP_SET_BONDABLE,
    OP_SET_LINK_SECURITY,
    OP_SET_SSP,
    OP_SET_LE,
    OP_SET_DEV_CLASS,
    OP_SET_LOCAL_NAME,
    OP_LOAD_LINK_KEYS,
    OP_LOAD_LONG_TERM_KEYS,
    OP_DISCONNECT,
    OP_GET_CONNECTIONS,
    OP_PIN_CODE_REPLY,
    OP_PIN_CODE_NEG_REPLY,
    OP_SET_IO_CAPABILITY,
    OP_PAIR_DEVICE,
    OP_CANCEL_PAIR_DEVICE,
    OP_UNPAIR_DEVICE,
    OP_USER_CONFIRM_REPLY,
    OP_USER_CONFIRM_NEG_REPLY,
    OP_USER_PASSKEY_REPLY,
    OP_USER_PASSKEY_NEG_REPLY,
    OP_READ_LOCAL_OOB_DATA,
    OP_ADD_REMOTE_OOB_DATA,
    OP_REMOVE_REMOTE_OOB_DATA,
    OP_START_DISCOVERY,
    OP_START_LIMITED_DISCOVERY,
    OP_READ_EXT_INFO,
    OP_STOP_DISCOVERY,
    OP_CONFIRM_NAME,
    OP_BLOCK_DEVICE,
    OP_UNBLOCK_DEVICE,
    OP_SET_DEVICE_ID,
    OP_SET_ADVERTISING,
    OP_SET_BREDR,
    OP_SET_STATIC_ADDRESS,
    OP_SET_SCAN_PARAMS,
    OP_SET_SECURE_CONN,
    OP_SET_DEBUG_KEYS,
    OP_SET_PRIVACY,
    OP_LOAD_IRKS,
    OP_ADD_DEVICE,
    OP_REMOVE_DEVICE,
    OP_GET_CONN_INFO,
    OP_LOAD_CONN_PARAM,
    OP_READ_ADV_FEATURES,
    OP_ADD_ADVERTISING,
    OP_REMOVE_ADVERTISING,
    OP_GET_ADV_SIZE_INFO,
    OP_SET_APPEARANCE,
    OP_GET_PHY_CONFIGURATION,
    OP_SET_PHY_CONFIGURATION,
    OP_SET_BLOCKED_KEYS,
    OP_SET_WIDEBAND_SPEECH,
    OP_GET_DEVICE_FLAGS,
    OP_SET_DEVICE_FLAGS,
    OP_GET_CLOCK_INFO,
    OP_READ_UNCONF_INDEX_LIST,
    OP_READ_CONFIG_INFO,
    OP_SET_EXTERNAL_CONFIG,
    OP_SET_PUBLIC_ADDRESS,
    OP_START_SERVICE_DISCOVERY,
    OP_READ_LOCAL_OOB_EXT_DATA,
    OP_READ_EXT_INDEX_LIST,
];
/// The commands an untrusted socket may send: those whose handler Linux marks
/// `HCI_MGMT_UNTRUSTED`. They only read adapter information.
const UNTRUSTED_COMMANDS: &[u16] = &[
    OP_READ_VERSION,
    OP_READ_COMMANDS,
    OP_READ_INDEX_LIST,
    OP_READ_INFO,
    OP_READ_UNCONF_INDEX_LIST,
    OP_READ_CONFIG_INFO,
    OP_READ_EXT_INDEX_LIST,
    OP_READ_EXT_INFO,
];
/// Every event READ_COMMANDS lists.
const EVENTS: &[u16] = &[
    EV_CMD_COMPLETE,
    EV_CMD_STATUS,
    EV_INDEX_ADDED,
    EV_INDEX_REMOVED,
    EV_NEW_SETTINGS,
    EV_CLASS_OF_DEV_CHANGED,
    EV_LOCAL_NAME_CHANGED,
    EV_NEW_LINK_KEY,
    EV_NEW_LONG_TERM_KEY,
    EV_DEVICE_CONNECTED,
    EV_DEVICE_DISCONNECTED,
    EV_CONNECT_FAILED,
    EV_PIN_CODE_REQUEST,
    EV_USER_CONFIRM_REQUEST,
    EV_USER_PASSKEY_REQUEST,
    EV_AUTH_FAILED,
    EV_DEVICE_FOUND,
    EV_DISCOVERING,
    EV_DEVICE_BLOCKED,
    EV_DEVICE_UNBLOCKED,
    EV_DEVICE_UNPAIRED,
    EV_PASSKEY_NOTIFY,
    EV_NEW_IRK,
    EV_NEW_CSRK,
    EV_DEVICE_ADDED,
    EV_DEVICE_REMOVED,
    EV_ADVERTISING_ADDED,
    EV_ADVERTISING_REMOVED,
    EV_LOCAL_OOB_DATA_UPDATED,
    EV_DEVICE_FLAGS_CHANGED,
    EV_SECURITY_LEVEL_CHANGED,
];

/// [`handle_from`] for a trusted socket. A command that fails the write()
/// has no reply.
pub fn handle(command: &[u8]) -> Vec<Vec<u8>> {
    handle_from(command, true, MgmtSocket::NONE).unwrap_or_default()
}

/// Handle one mgmt command frame (as received on an `HCI_CHANNEL_CONTROL`
/// socket) and return the reply frame(s) to queue back to userspace. A
/// malformed (too-short) frame yields no reply — the socket layer rejects
/// that with -EINVAL before calling here.
///
/// `trusted` is `HCI_SOCK_TRUSTED`, set on a socket bound with
/// `CAP_NET_ADMIN`. As in `hci_mgmt_cmd`, any other socket gets
/// PERMISSION_DENIED for a command outside [`UNTRUSTED_COMMANDS`], before its
/// index or parameters are looked at.
///
/// `from` is that socket. It is not told with an event what it changes
/// itself (the `skip_sk` of Linux `mgmt_event`), and it alone gets the end of
/// a command that is not answered at once.
///
/// An error is what the write() of the command fails with, and then there is
/// no reply.
pub fn handle_from(
    command: &[u8],
    trusted: bool,
    from: MgmtSocket,
) -> Result<Vec<Vec<u8>>, FsError> {
    let reply = handle_inner(command, trusted, from);
    // Every command can move the coex inputs (power, advertising,
    // discovery, connections); republish from live state so wifi
    // never arbitrates against a stale snapshot (#4065).
    if command.len() >= MGMT_HDR_SIZE {
        let index = u16::from_le_bytes([command[2], command[3]]);
        if index != MGMT_INDEX_NONE && (index as usize) < crate::coex::MAX_CONTROLLERS {
            publish_coex_activity(index);
        }
    }
    reply
}

fn handle_inner(command: &[u8], trusted: bool, from: MgmtSocket) -> Result<Vec<Vec<u8>>, FsError> {
    if command.len() < MGMT_HDR_SIZE {
        return Ok(Vec::new());
    }
    let opcode = u16::from_le_bytes([command[0], command[1]]);
    let index = u16::from_le_bytes([command[2], command[3]]);
    let len = u16::from_le_bytes([command[4], command[5]]) as usize;
    if command.len() < MGMT_HDR_SIZE + len {
        return Ok(alloc::vec![cmd_status(
            index,
            opcode,
            STATUS_INVALID_PARAMS
        )]);
    }
    let params = &command[MGMT_HDR_SIZE..MGMT_HDR_SIZE + len];

    if !trusted && !UNTRUSTED_COMMANDS.contains(&opcode) {
        let status = if COMMANDS.contains(&opcode) {
            STATUS_PERMISSION_DENIED
        } else {
            STATUS_UNKNOWN_COMMAND
        };
        return Ok(alloc::vec![cmd_status(index, opcode, status)]);
    }

    let replies = match opcode {
        OP_READ_VERSION => {
            if index != MGMT_INDEX_NONE {
                return Ok(alloc::vec![cmd_status(index, opcode, STATUS_INVALID_INDEX)]);
            }
            let mut data = [0u8; 3];
            data[0] = MGMT_VERSION;
            data[1..3].copy_from_slice(&MGMT_REVISION.to_le_bytes());
            alloc::vec![cmd_complete(index, opcode, STATUS_SUCCESS, &data)]
        }
        OP_READ_COMMANDS => {
            if index != MGMT_INDEX_NONE {
                return Ok(alloc::vec![cmd_status(index, opcode, STATUS_INVALID_INDEX)]);
            }
            let ops: Vec<u16> = COMMANDS
                .iter()
                .copied()
                .filter(|op| trusted || UNTRUSTED_COMMANDS.contains(op))
                .collect();
            let events: Vec<u16> = EVENTS
                .iter()
                .copied()
                .filter(|ev| trusted || narf_filesystem::bluetooth::mgmt_event_untrusted(*ev))
                .collect();
            let mut data = Vec::new();
            data.extend_from_slice(&(ops.len() as u16).to_le_bytes());
            data.extend_from_slice(&(events.len() as u16).to_le_bytes());
            for op in ops {
                data.extend_from_slice(&op.to_le_bytes());
            }
            for ev in events {
                data.extend_from_slice(&ev.to_le_bytes());
            }
            alloc::vec![cmd_complete(index, opcode, STATUS_SUCCESS, &data)]
        }
        OP_READ_INDEX_LIST => {
            if index != MGMT_INDEX_NONE {
                return Ok(alloc::vec![cmd_status(index, opcode, STATUS_INVALID_INDEX)]);
            }
            // Live ordinals only: a detached controller disappears
            // from the list instead of shifting later ordinals.
            let live = controller::live_indices();
            let mut data = Vec::with_capacity(2 + 2 * live.len());
            data.extend_from_slice(&(live.len() as u16).to_le_bytes());
            for i in live {
                data.extend_from_slice(&(i as u16).to_le_bytes());
            }
            alloc::vec![cmd_complete(index, opcode, STATUS_SUCCESS, &data)]
        }
        OP_READ_INFO => match controller::get_live(index as usize) {
            Some(c) => {
                let data = read_info_rp(index, &c.info(), current_settings(index));
                alloc::vec![cmd_complete(index, opcode, STATUS_SUCCESS, &data)]
            }
            None => alloc::vec![cmd_status(index, opcode, STATUS_INVALID_INDEX)],
        },
        OP_READ_EXT_INFO => match controller::get_live(index as usize) {
            Some(c) => {
                let data = ext_info::answer(index, &c.info());
                alloc::vec![cmd_complete(index, opcode, STATUS_SUCCESS, &data)]
            }
            None => alloc::vec![cmd_status(index, opcode, STATUS_INVALID_INDEX)],
        },
        OP_SET_POWERED => {
            if params.is_empty() || params[0] > 1 {
                return Ok(alloc::vec![cmd_status(
                    index,
                    opcode,
                    STATUS_INVALID_PARAMS
                )]);
            }
            match set_powered_inner(index, from, params[0] != 0) {
                Ok(settings) => {
                    alloc::vec![cmd_complete(
                        index,
                        opcode,
                        STATUS_SUCCESS,
                        &settings.to_le_bytes()
                    )]
                }
                Err(status) => alloc::vec![cmd_status(index, opcode, status)],
            }
        }
        OP_SET_CONNECTABLE => {
            alloc::vec![set_mode(
                index,
                from,
                opcode,
                params,
                SETTING_CONNECTABLE,
                1
            )]
        }
        OP_SET_FAST_CONNECTABLE => {
            alloc::vec![set_mode(
                index,
                from,
                opcode,
                params,
                SETTING_FAST_CONNECTABLE,
                1
            )]
        }
        OP_SET_BONDABLE => alloc::vec![set_mode(index, from, opcode, params, SETTING_BONDABLE, 1)],
        OP_SET_LINK_SECURITY => {
            alloc::vec![set_mode(
                index,
                from,
                opcode,
                params,
                SETTING_LINK_SECURITY,
                1
            )]
        }
        OP_SET_SSP => alloc::vec![set_mode(index, from, opcode, params, SETTING_SSP, 1)],
        OP_SET_LE => alloc::vec![set_mode(index, from, opcode, params, SETTING_LE, 1)],
        OP_SET_SECURE_CONN => alloc::vec![secure_conn::set_secure_conn(index, from, params)],
        OP_SET_DISCOVERABLE => {
            // `val (1) + timeout (2)`: val 0x00 with a timeout, and
            // val 0x02 (limited) without one, are INVALID_PARAMS
            // (mgmt(7)); the timeout itself is accepted but never
            // enforced — see DISCOV_TIMEOUT.
            if params.len() < 3 {
                return Ok(alloc::vec![cmd_status(
                    index,
                    opcode,
                    STATUS_INVALID_PARAMS
                )]);
            }
            let timeout = u16::from_le_bytes([params[1], params[2]]);
            if (params[0] == 0 && timeout != 0) || (params[0] == 2 && timeout == 0) {
                return Ok(alloc::vec![cmd_status(
                    index,
                    opcode,
                    STATUS_INVALID_PARAMS
                )]);
            }
            alloc::vec![set_mode(
                index,
                from,
                opcode,
                params,
                SETTING_DISCOVERABLE,
                2
            )]
        }
        OP_SET_DEV_CLASS => alloc::vec![set_dev_class(index, params)],
        OP_SET_LOCAL_NAME => alloc::vec![set_local_name(index, from, params)],
        OP_SET_ADVERTISING => alloc::vec![set_advertising(index, from, params)],
        OP_SET_BREDR => alloc::vec![set_bredr(index, from, params)],
        OP_SET_STATIC_ADDRESS => alloc::vec![set_static_address(index, from, params)],
        OP_SET_DEBUG_KEYS => alloc::vec![set_debug_keys(index, from, params)],
        OP_SET_PRIVACY => alloc::vec![set_privacy(index, from, params)],
        OP_LOAD_LINK_KEYS => alloc::vec![load_link_keys(index, params)],
        OP_LOAD_LONG_TERM_KEYS => alloc::vec![load_long_term_keys(index, params)],
        OP_LOAD_IRKS => alloc::vec![load_irks(index, params)],
        OP_SET_BLOCKED_KEYS => alloc::vec![set_blocked_keys(index, params)],
        OP_SET_SCAN_PARAMS => alloc::vec![set_scan_params(index, params)],
        OP_START_DISCOVERY => {
            alloc::vec![start_discovery(index, params, OP_START_DISCOVERY, false)]
        }
        OP_START_LIMITED_DISCOVERY => alloc::vec![start_discovery(
            index,
            params,
            OP_START_LIMITED_DISCOVERY,
            true,
        )],
        OP_START_SERVICE_DISCOVERY => alloc::vec![start_service_discovery(index, params)],
        OP_STOP_DISCOVERY => alloc::vec![stop_discovery(index, params)],
        OP_CONFIRM_NAME => alloc::vec![confirm_name(index, params)],
        OP_GET_DEVICE_FLAGS => alloc::vec![get_device_flags(index, params)],
        OP_SET_DEVICE_FLAGS => alloc::vec![set_device_flags(index, from, params)],
        OP_BLOCK_DEVICE => alloc::vec![block_device(index, from, opcode, params, true)],
        OP_SET_DEVICE_ID => alloc::vec![set_device_id(index, params)],
        OP_GET_CONN_INFO => alloc::vec![get_conn_info(index, params)],
        OP_SET_WIDEBAND_SPEECH => {
            // Host policy only (no HCI command): recorded in the
            // settings bitmap; the SCO path gates transparent
            // (mSBC) voice settings on it. BR/EDR off -> the
            // setting is meaningless, NOT_SUPPORTED as Linux.
            if current_settings(index) & SETTING_BREDR == 0
                && params.first().is_some_and(|v| *v != 0)
            {
                alloc::vec![cmd_status(index, opcode, STATUS_NOT_SUPPORTED)]
            } else {
                alloc::vec![set_mode(
                    index,
                    from,
                    opcode,
                    params,
                    SETTING_WIDEBAND_SPEECH,
                    1
                )]
            }
        }
        OP_READ_ADV_FEATURES => alloc::vec![read_adv_features(index)],
        OP_ADD_ADVERTISING => alloc::vec![add_advertising(index, from, params)],
        OP_REMOVE_ADVERTISING => alloc::vec![remove_advertising(index, from, params)],
        OP_GET_ADV_SIZE_INFO => alloc::vec![get_adv_size_info(index, params)],
        OP_SET_APPEARANCE => alloc::vec![set_appearance(index, from, params)],
        OP_GET_CLOCK_INFO => alloc::vec![get_clock_info(index, params)],
        OP_READ_UNCONF_INDEX_LIST => alloc::vec![read_unconf_index_list(index)],
        OP_READ_CONFIG_INFO => alloc::vec![read_config_info(index)],
        OP_SET_EXTERNAL_CONFIG => alloc::vec![set_external_config(index, params)],
        OP_READ_EXT_INDEX_LIST => alloc::vec![read_ext_index_list(index)],
        // No public-address programming in tree:
        // refuse by name
        // (NOT_SUPPORTED) instead of UNKNOWN_COMMAND so userspace
        // can tell the op exists but the controller cannot.
        OP_SET_PUBLIC_ADDRESS => {
            alloc::vec![cmd_status(index, opcode, STATUS_NOT_SUPPORTED)]
        }
        OP_GET_PHY_CONFIGURATION => alloc::vec![get_phy_configuration(index)],
        OP_SET_PHY_CONFIGURATION => alloc::vec![set_phy_configuration(index, params)],
        OP_ADD_DEVICE => alloc::vec![add_device(index, from, params)?],
        OP_REMOVE_DEVICE => alloc::vec![remove_device(index, from, params)],
        OP_LOAD_CONN_PARAM => alloc::vec![load_conn_param(index, params)],
        OP_UNBLOCK_DEVICE => alloc::vec![block_device(index, from, opcode, params, false)],
        OP_DISCONNECT => disconnect_device(index, from, params),
        OP_GET_CONNECTIONS => alloc::vec![get_connections(index)],
        OP_PIN_CODE_REPLY => alloc::vec![pin_code_reply(index, opcode, params)],
        OP_PIN_CODE_NEG_REPLY => alloc::vec![pin_code_reply(index, opcode, params)],
        OP_SET_IO_CAPABILITY => alloc::vec![set_io_capability(index, params)],
        OP_PAIR_DEVICE => pair_device(index, from, params),
        OP_CANCEL_PAIR_DEVICE => alloc::vec![cancel_pair_device(index, params)],
        OP_UNPAIR_DEVICE => alloc::vec![unpair_device(index, from, params)],
        OP_USER_CONFIRM_REPLY => alloc::vec![user_confirm_reply(index, opcode, params)],
        OP_USER_CONFIRM_NEG_REPLY => alloc::vec![user_confirm_reply(index, opcode, params)],
        OP_USER_PASSKEY_REPLY => alloc::vec![user_passkey_reply(index, opcode, params)],
        OP_USER_PASSKEY_NEG_REPLY => alloc::vec![user_passkey_reply(index, opcode, params)],
        OP_READ_LOCAL_OOB_DATA => alloc::vec![oob::read_local_oob_data(index)],
        OP_ADD_REMOTE_OOB_DATA => alloc::vec![oob::add_remote_oob_data(index, params)],
        OP_REMOVE_REMOTE_OOB_DATA => alloc::vec![oob::remove_remote_oob_data(index, params)],
        OP_READ_LOCAL_OOB_EXT_DATA => {
            alloc::vec![oob::read_local_oob_ext_data(index, from, params)]
        }
        _ => alloc::vec![cmd_status(index, opcode, STATUS_UNKNOWN_COMMAND)],
    };
    Ok(replies)
}

/// Whether controller `index` is currently powered (mgmt POWERED setting).
/// Used by the legacy HCIGETDEVINFO ioctl to report the HCI_UP flag.
///
/// Truthful, not bitmap-only (#820): the `POWERED` setting bit is the
/// *requested* state; the controller is actually powered only when it
/// is not parked for a power reason (mgmt power-off or system
/// suspend — see `crate::pm`). A runtime (USB autosuspend) park does
/// not clear this: Linux keeps `HCI_UP` across runtime suspend.
pub fn is_powered(index: u16) -> bool {
    current_settings(index) & SETTING_POWERED != 0 && !crate::pm::parked_for_power(index as usize)
}

/// Apply the mgmt power state to the pump park flags: power-off
/// parks the controller (its pump stops touching the transport),
/// power-on clears the mgmt park. A system-suspend park is
/// independent and is not cleared here.
fn apply_powered(index: u16, on: bool) {
    if on {
        crate::pm::unpark_mgmt(index as usize);
    } else {
        crate::pm::park_mgmt(index as usize);
    }
}

/// Set controller `index`'s powered setting (the legacy HCIDEVUP/HCIDEVDOWN
/// ioctls map onto the same state as mgmt SET_POWERED). Returns
/// false for an unknown index or a failed transition — the caller
/// (HCIDEVUP) reports that as an ioctl error instead of claiming
/// the controller is up.
pub fn set_powered(index: u16, on: bool) -> bool {
    set_powered_inner(index, MgmtSocket::NONE, on).is_ok()
}

/// Forget controller `index`'s settings on detach, so a later
/// controller reusing the ordinal starts from the defaults instead
/// of inheriting the detached controller's POWERED / discoverable
/// state. Called by [`controller::unregister_controller`].
pub fn forget_settings(index: u16) {
    crate::coex::clear_bt_activity(index as usize);
    SETTINGS.lock().remove(&index);
    ADVERTISING.lock().remove(&index);
    APPEARANCE.lock().remove(&index);
    SELECTED_PHY.lock().remove(&index);
    DEVICE_ID.lock().remove(&index);
    BLOCKED.lock().remove(&index);
    STATIC_ADDR.lock().remove(&index);
    PRIVACY.lock().remove(&index);
    USE_DEBUG_KEYS.lock().remove(&index);
    identity::forget(index);
    crate::autoconnect::forget(index as usize);
    accept::forget(index);
    secure_conn::forget(index);
    facts::forget(index);
    crate::pump::forget_link_mode(Some(index as usize));
    oob::forget(index);
}

/// `MGMT_EV_INDEX_ADDED` for a newly-registered controller (no parameters).
pub fn index_added(index: u16) -> Vec<u8> {
    frame(EV_INDEX_ADDED, index, &[])
}

/// `MGMT_EV_INDEX_REMOVED` for a removed controller.
pub fn index_removed(index: u16) -> Vec<u8> {
    frame(EV_INDEX_REMOVED, index, &[])
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use crate::event::EventCode;
    use crate::hci::Event;
    use crate::transport::LoopbackTransport;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn mgmt_cmd(opcode: u16, index: u16, params: &[u8]) -> Vec<u8> {
        frame(opcode, index, params)
    }

    /// Command Complete event for `opcode` (`ret` follows the
    /// status byte, as on the wire).
    fn cc(opcode: u16, status: u8, ret: &[u8]) -> Event {
        let mut params = alloc::vec![0x01u8];
        params.extend_from_slice(&opcode.to_le_bytes());
        params.push(status);
        params.extend_from_slice(ret);
        Event {
            code: EventCode::CommandComplete as u8,
            params,
        }
    }

    /// Command Status event for `opcode` (`status`, 1 Num_HCI_
    /// Command_Packets, opcode LE) — the HCI_Disconnect (§7.1.6)
    /// response shape, built from the spec, not from impl
    /// constants.
    fn command_status_event(opcode: u16, status: u8) -> Event {
        Event {
            code: EventCode::CommandStatus as u8,
            params: alloc::vec![status, 0x01, (opcode & 0xFF) as u8, (opcode >> 8) as u8],
        }
    }

    /// Enqueue the Command Completes a power-on consumes, in order
    /// (Reset, Set Event Mask, identity, then the six setting
    /// writes). The identity is re-read (`rewrite_* = false`,
    /// `name`/`class` are what the reads return) or re-written
    /// (`rewrite_* = true`, the write's CC is enqueued instead)
    /// depending on whether userspace set it.
    fn enqueue_power_on_ccs(
        lt: &LoopbackTransport,
        name: &[u8; 248],
        class: &[u8; 3],
        rewrite_name: bool,
        rewrite_class: bool,
    ) {
        lt.enqueue_event(cc(op::HCI_RESET, 0, &[]));
        lt.enqueue_event(cc(op::HCI_SET_EVENT_MASK, 0, &[]));
        if rewrite_name {
            lt.enqueue_event(cc(op::HCI_WRITE_LOCAL_NAME, 0, &[]));
        } else {
            lt.enqueue_event(cc(op::HCI_READ_LOCAL_NAME, 0, name));
        }
        if rewrite_class {
            lt.enqueue_event(cc(op::HCI_WRITE_CLASS_OF_DEVICE, 0, &[]));
        } else {
            lt.enqueue_event(cc(op::HCI_READ_CLASS_OF_DEVICE, 0, class));
        }
        lt.enqueue_event(cc(op::HCI_WRITE_SCAN_ENABLE, 0, &[]));
        lt.enqueue_event(cc(op::HCI_WRITE_AUTHENTICATION_ENABLE, 0, &[]));
        lt.enqueue_event(cc(op::HCI_WRITE_SIMPLE_PAIRING_MODE, 0, &[]));
        lt.enqueue_event(cc(op::HCI_WRITE_LE_HOST_SUPPORT, 0, &[]));
        lt.enqueue_event(cc(op::HCI_WRITE_SECURE_CONNECTIONS_HOST_SUPPORT, 0, &[]));
        lt.enqueue_event(cc(op::HCI_WRITE_PAGE_SCAN_TYPE, 0, &[]));
    }

    /// HCI commands every power-on issues before any feature step: one
    /// per Command Complete `enqueue_power_on_ccs` queues (reset, event
    /// mask, name, class, scan enable, the five single settings).
    const POWER_ON_BASE_COMMANDS: usize = 10;

    /// Whether `cmd` has the controller go out under a resolvable private
    /// address made with `irk`.
    fn sets_private_address(cmd: &crate::hci::Command, irk: &[u8; 16]) -> bool {
        cmd.opcode == op::HCI_LE_SET_RANDOM_ADDRESS
            && cmd
                .params
                .first_chunk::<6>()
                .is_some_and(|rpa| rpa[5] & 0xC0 == 0x40 && identity::irk_matches(irk, rpa))
    }

    /// Enqueue the Command Complete a power-off consumes (the
    /// best-effort Write_Scan_Enable quiesce).
    fn enqueue_power_off_cc(lt: &LoopbackTransport) {
        lt.enqueue_event(cc(op::HCI_WRITE_SCAN_ENABLE, 0, &[]));
    }

    /// A controller that resolves private addresses itself.
    fn resolving_controller() -> controller::ControllerInfo {
        controller::ControllerInfo {
            le_features: [LE_LL_PRIVACY, 0, 0, 0, 0, 0, 0, 0],
            ..controller::ControllerInfo::default()
        }
    }

    /// Fresh controller + mgmt state for a fixture: registers `info`
    /// on a LoopbackTransport and returns the transport (for
    /// scripting CCs and reading sent commands) and the mgmt index.
    /// The pump is reset too, so the slot `register_ready_transport`
    /// creates is fresh.
    fn setup_controller(info: controller::ControllerInfo) -> (Arc<LoopbackTransport>, u16) {
        crate::transport::__test_reset();
        controller::__test_reset_controllers();
        crate::pump::__test_reset();
        __test_reset();
        CAPTURED.lock().clear();
        let lb = Arc::new(LoopbackTransport::new("mgmt-fixture"));
        let transport: Arc<dyn crate::transport::HciTransport> = lb.clone();
        crate::transport::register(transport.clone());
        // It combines whatever Core 4.2 names (LE Read Supported States).
        let info = controller::ControllerInfo {
            le_states: [0xFF, 0xFF, 0xFF, 0x1F, 0xFF, 0x03, 0, 0],
            ..info
        };
        let index = controller::register_ready_transport(transport, info) as u16;
        facts::__test_set(index, facts::Facts::default());
        (lb, index)
    }

    fn cleanup_mgmt() {
        crate::transport::__test_reset();
        controller::__test_reset_controllers();
        crate::pump::__test_reset();
        __test_reset();
        CAPTURED.lock().clear();
    }

    /// Power `index` on (enqueueing the CCs first) and check the
    /// reply is CMD_COMPLETE/SUCCESS with POWERED set.
    fn power_on(
        lt: &LoopbackTransport,
        index: u16,
        name: &[u8; 248],
        class: &[u8; 3],
        rewrite_name: bool,
        rewrite_class: bool,
    ) -> bool {
        enqueue_power_on_ccs(lt, name, class, rewrite_name, rewrite_class);
        let r = handle(&mgmt_cmd(OP_SET_POWERED, index, &[1]));
        is_cmd_complete(&r, OP_SET_POWERED, STATUS_SUCCESS)
            && u32::from_le_bytes([r[0][9], r[0][10], r[0][11], r[0][12]]) & SETTING_POWERED != 0
    }

    /// True when `reply` is a single CMD_COMPLETE for `opcode` with
    /// `status`.
    fn is_cmd_complete(reply: &[Vec<u8>], opcode: u16, status: u8) -> bool {
        reply.len() == 1
            && reply[0].len() >= 9
            && u16::from_le_bytes([reply[0][0], reply[0][1]]) == EV_CMD_COMPLETE
            && u16::from_le_bytes([reply[0][6], reply[0][7]]) == opcode
            && reply[0][8] == status
    }

    /// True when `reply` is a single CMD_STATUS for `opcode` with
    /// `status`.
    fn is_cmd_status(reply: &[Vec<u8>], opcode: u16, status: u8) -> bool {
        reply.len() == 1
            && reply[0].len() >= 9
            && u16::from_le_bytes([reply[0][0], reply[0][1]]) == EV_CMD_STATUS
            && u16::from_le_bytes([reply[0][6], reply[0][7]]) == opcode
            && reply[0][8] == status
    }

    /// LE Connection Complete (LeMeta 0x01) for `peer`, role
    /// Peripheral (we accepted) — the pump tracks it as an LE
    /// connection.
    fn le_conn_complete_event(handle: u16, peer: [u8; 6]) -> Event {
        let mut params = alloc::vec![0x01, 0x00];
        params.extend_from_slice(&handle.to_le_bytes());
        params.push(0x01); // role: Peripheral
        params.push(0x00); // peer address type: public
        params.extend_from_slice(&peer);
        params.extend_from_slice(&0x0028u16.to_le_bytes());
        params.extend_from_slice(&0u16.to_le_bytes());
        params.extend_from_slice(&0x01F4u16.to_le_bytes());
        params.push(0x00); // central clock accuracy
        Event {
            code: EventCode::LeMeta as u8,
            params,
        }
    }

    /// Disconnection Complete (§7.7.5): status, handle, reason
    /// (0x13 Remote User Terminated Connection).
    fn disconnection_complete_event(handle: u16) -> Event {
        Event {
            code: EventCode::DisconnectionComplete as u8,
            params: alloc::vec![0x00, (handle & 0xFF) as u8, (handle >> 8) as u8, 0x13],
        }
    }

    /// LE Advertising Report (LeMeta 0x02) with one ADV_IND report.
    fn le_advertising_report_event(peer: [u8; 6], data: &[u8], rssi: i8) -> Event {
        let mut params = alloc::vec![
            crate::event::LeSubevent::AdvertisingReport as u8,
            0x01, // num_reports
            0x00, // event_type: ADV_IND
            0x00, // address_type: public
        ];
        params.extend_from_slice(&peer);
        params.push(data.len() as u8);
        params.extend_from_slice(data);
        params.push(rssi as u8);
        Event {
            code: EventCode::LeMeta as u8,
            params,
        }
    }

    fn smoke_mgmt_read_version() -> TestResult {
        let replies = handle(&mgmt_cmd(OP_READ_VERSION, MGMT_INDEX_NONE, &[]));
        let r = &replies[0];
        // CMD_COMPLETE(index NONE) wrapping READ_VERSION, status 0, {ver, rev}.
        if u16::from_le_bytes([r[0], r[1]]) != EV_CMD_COMPLETE
            || u16::from_le_bytes([r[2], r[3]]) != MGMT_INDEX_NONE
            || u16::from_le_bytes([r[6], r[7]]) != OP_READ_VERSION
            || r[8] != STATUS_SUCCESS
            || r[9] != MGMT_VERSION
        {
            return TestResult::Fail("READ_VERSION reply shape mismatch");
        }
        // Wrong index on an adapter-independent command → INVALID_INDEX status.
        let bad = handle(&mgmt_cmd(OP_READ_VERSION, 0, &[]));
        if u16::from_le_bytes([bad[0][0], bad[0][1]]) != EV_CMD_STATUS
            || bad[0][8] != STATUS_INVALID_INDEX
        {
            return TestResult::Fail("READ_VERSION with an index must be INVALID_INDEX");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/mgmt", smoke_mgmt_read_version);

    fn smoke_mgmt_unknown_command_and_index_list() -> TestResult {
        // READ_INDEX_LIST: count matches the controller registry.
        let replies = handle(&mgmt_cmd(OP_READ_INDEX_LIST, MGMT_INDEX_NONE, &[]));
        let r = &replies[0];
        if u16::from_le_bytes([r[6], r[7]]) != OP_READ_INDEX_LIST || r[8] != STATUS_SUCCESS {
            return TestResult::Fail("READ_INDEX_LIST not CMD_COMPLETE/success");
        }
        let count = u16::from_le_bytes([r[9], r[10]]) as usize;
        if count != controller::controller_count() {
            return TestResult::Fail("READ_INDEX_LIST count mismatch");
        }
        // READ_INFO for a non-existent index → INVALID_INDEX.
        let info = handle(&mgmt_cmd(OP_READ_INFO, 0x00ff, &[]));
        if u16::from_le_bytes([info[0][0], info[0][1]]) != EV_CMD_STATUS
            || info[0][8] != STATUS_INVALID_INDEX
        {
            return TestResult::Fail("READ_INFO bad index must be INVALID_INDEX");
        }
        // An unknown opcode → UNKNOWN_COMMAND status.
        let unknown = handle(&mgmt_cmd(0x7fff, MGMT_INDEX_NONE, &[]));
        if u16::from_le_bytes([unknown[0][0], unknown[0][1]]) != EV_CMD_STATUS
            || unknown[0][8] != STATUS_UNKNOWN_COMMAND
        {
            return TestResult::Fail("unknown opcode must be UNKNOWN_COMMAND");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/mgmt", smoke_mgmt_unknown_command_and_index_list);

    fn smoke_mgmt_block_unblock_device() -> TestResult {
        let (_lt, index) = setup_controller(controller::ControllerInfo::default());
        // bdaddr + LE public type.
        let addr = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, ADDR_LE_PUBLIC];
        let peer = [ADDR_LE_PUBLIC, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
        if is_blocked(index, &peer) {
            return TestResult::Fail("peer blocked before BLOCK_DEVICE");
        }
        let r = handle(&mgmt_cmd(OP_BLOCK_DEVICE, index, &addr));
        if !is_cmd_complete(&r, OP_BLOCK_DEVICE, STATUS_SUCCESS) || r[0][9..16] != addr[..] {
            return TestResult::Fail("BLOCK_DEVICE reply must echo mgmt_addr_info");
        }
        if !is_blocked(index, &peer) {
            return TestResult::Fail("BLOCK_DEVICE did not record the peer");
        }
        // It is blocked once, then unblock clears it, once as well.
        let r = handle(&mgmt_cmd(OP_BLOCK_DEVICE, index, &addr));
        if !is_cmd_complete(&r, OP_BLOCK_DEVICE, STATUS_FAILED) {
            return TestResult::Fail("BLOCK_DEVICE of a blocked peer must be FAILED");
        }
        let r = handle(&mgmt_cmd(OP_UNBLOCK_DEVICE, index, &addr));
        if !is_cmd_complete(&r, OP_UNBLOCK_DEVICE, STATUS_SUCCESS) || is_blocked(index, &peer) {
            return TestResult::Fail("UNBLOCK_DEVICE did not clear the peer");
        }
        let r = handle(&mgmt_cmd(OP_UNBLOCK_DEVICE, index, &addr));
        if !is_cmd_complete(&r, OP_UNBLOCK_DEVICE, STATUS_INVALID_PARAMS) {
            return TestResult::Fail("UNBLOCK_DEVICE of any other peer must be INVALID_PARAMS");
        }
        let _ = handle(&mgmt_cmd(OP_BLOCK_DEVICE, index, &addr));
        let r = handle(&mgmt_cmd(OP_UNBLOCK_DEVICE, index, &[0; 7]));
        if !is_cmd_complete(&r, OP_UNBLOCK_DEVICE, STATUS_SUCCESS) || is_blocked(index, &peer) {
            return TestResult::Fail("UNBLOCK_DEVICE of the zero address must clear all peers");
        }
        // Bad type / zero address / short params / bad index.
        let bad_type = handle(&mgmt_cmd(OP_BLOCK_DEVICE, index, &[1, 2, 3, 4, 5, 6, 0x03]));
        let zero = handle(&mgmt_cmd(OP_BLOCK_DEVICE, index, &[0, 0, 0, 0, 0, 0, 0]));
        let short = handle(&mgmt_cmd(OP_BLOCK_DEVICE, index, &[1, 2, 3]));
        let bad_index = handle(&mgmt_cmd(OP_BLOCK_DEVICE, 0x00ff, &addr));
        if !is_cmd_complete(&bad_type, OP_BLOCK_DEVICE, STATUS_INVALID_PARAMS)
            || !is_cmd_complete(&zero, OP_BLOCK_DEVICE, STATUS_FAILED)
            || !is_cmd_status(&short, OP_BLOCK_DEVICE, STATUS_INVALID_PARAMS)
            || !is_cmd_status(&bad_index, OP_BLOCK_DEVICE, STATUS_INVALID_INDEX)
        {
            return TestResult::Fail("BLOCK_DEVICE validation wrong");
        }
        cleanup_mgmt();
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/mgmt", smoke_mgmt_block_unblock_device);

    /// BLOCK_DEVICE says who may connect from then on. A link that is up
    /// stays, and the peer is refused when it comes back (Linux
    /// `block_device`).
    fn smoke_mgmt_block_device_keeps_the_link() -> TestResult {
        let (lt, index, previous, mut ok) = bredr_fixture(false, false);
        let peer6 = [0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5];
        let ended = || {
            lt.sent_commands()
                .iter()
                .filter(|c| c.opcode == op::HCI_DISCONNECT)
                .count()
        };
        feed(&lt, index, le_conn_complete_event(0x0040, peer6));
        let block = handle(&mgmt_cmd(
            OP_BLOCK_DEVICE,
            index,
            &bd_then(&peer6, &[ADDR_LE_PUBLIC]),
        ));
        ok &= is_cmd_complete(&block, OP_BLOCK_DEVICE, STATUS_SUCCESS);
        let _ = crate::pump::pump_once(index as usize);
        let stays = ended() == 0 && crate::pump::connection_count(index as usize) == Some(1);
        feed(&lt, index, disconnection_complete_event(0x0040));
        feed(&lt, index, le_conn_complete_event(0x0041, peer6));
        let refused = ended() == 1 && crate::pump::connection_count(index as usize) == Some(0);
        bredr_teardown(previous);
        if !ok {
            return TestResult::Fail("BLOCK_DEVICE failed");
        }
        if !stays {
            return TestResult::Fail("BLOCK_DEVICE ended a link that was up");
        }
        if !refused {
            return TestResult::Fail("a blocked peer got a new link");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/mgmt", smoke_mgmt_block_device_keeps_the_link);

    fn smoke_mgmt_device_id_wideband_conn_info() -> TestResult {
        let (_lt, index) = setup_controller(controller::ControllerInfo::default());
        // SET_DEVICE_ID: SIG source stored, bad source/short refused.
        let id = [1u8, 0, 0x4C, 0, 0x02, 0, 0x01, 0];
        let r = handle(&mgmt_cmd(OP_SET_DEVICE_ID, index, &id));
        if !is_cmd_complete(&r, OP_SET_DEVICE_ID, STATUS_SUCCESS)
            || DEVICE_ID.lock().get(&index) != Some(&[1, 0x004C, 2, 1])
        {
            return TestResult::Fail("SET_DEVICE_ID not stored");
        }
        let bad = handle(&mgmt_cmd(
            OP_SET_DEVICE_ID,
            index,
            &[3, 0, 0, 0, 0, 0, 0, 0],
        ));
        let short = handle(&mgmt_cmd(OP_SET_DEVICE_ID, index, &[1, 0]));
        if !is_cmd_status(&bad, OP_SET_DEVICE_ID, STATUS_INVALID_PARAMS)
            || !is_cmd_status(&short, OP_SET_DEVICE_ID, STATUS_INVALID_PARAMS)
        {
            return TestResult::Fail("SET_DEVICE_ID validation wrong");
        }
        // Source 0 disables.
        let r = handle(&mgmt_cmd(OP_SET_DEVICE_ID, index, &[0; 8]));
        if !is_cmd_complete(&r, OP_SET_DEVICE_ID, STATUS_SUCCESS)
            || DEVICE_ID.lock().contains_key(&index)
        {
            return TestResult::Fail("SET_DEVICE_ID source 0 must clear");
        }
        // SET_WIDEBAND_SPEECH toggles bit 17 (unpowered: recorded).
        let r = handle(&mgmt_cmd(OP_SET_WIDEBAND_SPEECH, index, &[1]));
        if !is_cmd_complete(&r, OP_SET_WIDEBAND_SPEECH, STATUS_SUCCESS) || !wideband_speech(index) {
            return TestResult::Fail("SET_WIDEBAND_SPEECH(1) not recorded");
        }
        let r = handle(&mgmt_cmd(OP_SET_WIDEBAND_SPEECH, index, &[2]));
        if !is_cmd_status(&r, OP_SET_WIDEBAND_SPEECH, STATUS_INVALID_PARAMS) {
            return TestResult::Fail("SET_WIDEBAND_SPEECH(2) must be INVALID_PARAMS");
        }
        let r = handle(&mgmt_cmd(OP_SET_WIDEBAND_SPEECH, index, &[0]));
        if !is_cmd_complete(&r, OP_SET_WIDEBAND_SPEECH, STATUS_SUCCESS) || wideband_speech(index) {
            return TestResult::Fail("SET_WIDEBAND_SPEECH(0) not recorded");
        }
        // GET_CONN_INFO unpowered -> NOT_POWERED; bad type refused.
        let addr = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, ADDR_LE_PUBLIC];
        let r = handle(&mgmt_cmd(OP_GET_CONN_INFO, index, &addr));
        if !is_cmd_status(&r, OP_GET_CONN_INFO, STATUS_NOT_POWERED) {
            return TestResult::Fail("GET_CONN_INFO unpowered must be NOT_POWERED");
        }
        let bad = handle(&mgmt_cmd(
            OP_GET_CONN_INFO,
            index,
            &[1, 2, 3, 4, 5, 6, 0x03],
        ));
        if !is_cmd_status(&bad, OP_GET_CONN_INFO, STATUS_INVALID_PARAMS) {
            return TestResult::Fail("GET_CONN_INFO bad type must be INVALID_PARAMS");
        }
        cleanup_mgmt();
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/mgmt", smoke_mgmt_device_id_wideband_conn_info);

    fn smoke_mgmt_blocked_pair_refused() -> TestResult {
        let (lt, index) = setup_controller(controller::ControllerInfo::default());
        if !power_on(&lt, index, &[0u8; 248], &[0u8; 3], false, false) {
            return TestResult::Fail("power_on failed");
        }
        let addr = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, ADDR_LE_PUBLIC];
        let r = handle(&mgmt_cmd(OP_BLOCK_DEVICE, index, &addr));
        if !is_cmd_complete(&r, OP_BLOCK_DEVICE, STATUS_SUCCESS) {
            return TestResult::Fail("BLOCK_DEVICE failed");
        }
        // PAIR_DEVICE to the blocked peer: REJECTED, not NOT_CONNECTED.
        let mut pair = alloc::vec::Vec::new();
        pair.extend_from_slice(&addr[..6]);
        pair.push(ADDR_LE_PUBLIC);
        pair.push(0x03); // NoInputNoOutput
        let r = handle(&mgmt_cmd(OP_PAIR_DEVICE, index, &pair));
        if !is_cmd_complete(&r, OP_PAIR_DEVICE, STATUS_REJECTED) {
            return TestResult::Fail("PAIR_DEVICE to blocked peer must be REJECTED");
        }
        // GET_CONN_INFO powered, no link: NOT_CONNECTED + echo + 127s.
        let r = handle(&mgmt_cmd(OP_GET_CONN_INFO, index, &addr));
        if !is_cmd_complete(&r, OP_GET_CONN_INFO, STATUS_NOT_CONNECTED)
            || r[0][9..16] != addr[..]
            || r[0][16..19] != [127, 127, 127]
        {
            return TestResult::Fail("GET_CONN_INFO not-connected reply wrong");
        }
        cleanup_mgmt();
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/mgmt", smoke_mgmt_blocked_pair_refused);

    fn smoke_mgmt_set_powered_toggles_settings() -> TestResult {
        use crate::transport::LoopbackTransport;
        use alloc::sync::Arc;

        crate::transport::__test_reset();
        controller::__test_reset_controllers();
        crate::pump::__test_reset();
        __test_reset();

        let lb = Arc::new(LoopbackTransport::new("mgmt-set"));
        let transport: Arc<dyn crate::transport::HciTransport> = lb.clone();
        crate::transport::register(transport.clone());
        let index =
            controller::register_ready_transport(transport, controller::ControllerInfo::default())
                as u16;

        let cleanup = || {
            crate::transport::__test_reset();
            controller::__test_reset_controllers();
            crate::pump::__test_reset();
            __test_reset();
        };

        // SET_POWERED(1) → CMD_COMPLETE carrying the new settings with POWERED.
        // Power-on issues real HCI now (issue #815): the CCs are
        // scripted first (identity re-reads return zeros, matching
        // the default ControllerInfo).
        enqueue_power_on_ccs(&lb, &[0u8; 248], &[0u8; 3], false, false);
        let on = handle(&mgmt_cmd(OP_SET_POWERED, index, &[1]));
        let r = &on[0];
        let powered_on = u16::from_le_bytes([r[0], r[1]]) == EV_CMD_COMPLETE
            && u16::from_le_bytes([r[6], r[7]]) == OP_SET_POWERED
            && r[8] == STATUS_SUCCESS
            && u32::from_le_bytes([r[9], r[10], r[11], r[12]]) & SETTING_POWERED != 0;

        // READ_INFO current_settings (offset 22) reflects POWERED.
        let info = handle(&mgmt_cmd(OP_READ_INFO, index, &[]));
        let ib = &info[0];
        let current = u32::from_le_bytes([ib[22], ib[23], ib[24], ib[25]]);
        let info_powered = current & SETTING_POWERED != 0;

        // SET_POWERED(0) clears it.
        enqueue_power_off_cc(&lb);
        let off = handle(&mgmt_cmd(OP_SET_POWERED, index, &[0]));
        let o = &off[0];
        let powered_off = u32::from_le_bytes([o[9], o[10], o[11], o[12]]) & SETTING_POWERED == 0;

        // An out-of-range mode value is INVALID_PARAMS.
        let bad = handle(&mgmt_cmd(OP_SET_POWERED, index, &[5]));
        let bad_params = u16::from_le_bytes([bad[0][0], bad[0][1]]) == EV_CMD_STATUS
            && bad[0][8] == STATUS_INVALID_PARAMS;

        cleanup();

        if !powered_on {
            return TestResult::Fail("SET_POWERED(1) did not set POWERED in the reply");
        }
        if !info_powered {
            return TestResult::Fail("READ_INFO current_settings did not reflect POWERED");
        }
        if !powered_off {
            return TestResult::Fail("SET_POWERED(0) did not clear POWERED");
        }
        if !bad_params {
            return TestResult::Fail("SET_POWERED with a bad value was not INVALID_PARAMS");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/mgmt", smoke_mgmt_set_powered_toggles_settings);

    /// Per-controller rfkill (Linux hci_core): the controller registers
    /// one `hciN` bluetooth switch; a soft block powers it off and makes
    /// SET_POWERED answer RFKILLED; unblocking powers nothing on; an
    /// unknown switch is refused; unregistering the controller removes
    /// its switch.
    fn smoke_mgmt_rfkill_blocks_power() -> TestResult {
        static NAMES: narf_lib::sync::IrqSafeSpinLock<Vec<alloc::string::String>> =
            narf_lib::sync::IrqSafeSpinLock::new(Vec::new());
        static GONE: narf_lib::sync::IrqSafeSpinLock<Vec<usize>> =
            narf_lib::sync::IrqSafeSpinLock::new(Vec::new());
        fn register(name: &str) -> usize {
            let mut names = NAMES.lock();
            names.push(alloc::string::String::from(name));
            200 + names.len() - 1
        }
        fn unregister(handle: usize) {
            GONE.lock().push(handle);
        }
        NAMES.lock().clear();
        GONE.lock().clear();
        crate::rfkill::__test_reset();
        crate::rfkill::install(crate::rfkill::Backend {
            register,
            unregister,
        });
        let (lb, index) = setup_controller(controller::ControllerInfo::default());
        let registered = *NAMES.lock() == [alloc::format!("hci{index}")];

        enqueue_power_on_ccs(&lb, &[0u8; 248], &[0u8; 3], false, false);
        let on = handle(&mgmt_cmd(OP_SET_POWERED, index, &[1]));
        let powered = on[0][8] == STATUS_SUCCESS && current_settings(index) & SETTING_POWERED != 0;

        enqueue_power_off_cc(&lb);
        let blocked = crate::rfkill::set_soft_blocked(200, true)
            && crate::rfkill::is_blocked(index as usize)
            && current_settings(index) & SETTING_POWERED == 0;

        let sent = lb.sent_commands().len();
        let refused = handle(&mgmt_cmd(OP_SET_POWERED, index, &[1]));
        let rfkilled = u16::from_le_bytes([refused[0][0], refused[0][1]]) == EV_CMD_STATUS
            && refused[0][8] == STATUS_RFKILLED
            && lb.sent_commands().len() == sent
            && !set_powered(index, true);

        let unblocked = crate::rfkill::set_soft_blocked(200, false)
            && !crate::rfkill::is_blocked(index as usize)
            && current_settings(index) & SETTING_POWERED == 0;
        let unknown = !crate::rfkill::set_soft_blocked(7, true);

        controller::unregister_controller(index as usize);
        let removed = *GONE.lock() == [200] && !crate::rfkill::set_soft_blocked(200, true);

        crate::rfkill::__test_reset();
        cleanup_mgmt();
        if !registered {
            return TestResult::Fail("controller did not register one hciN rfkill switch");
        }
        if !powered {
            return TestResult::Fail("fixture controller did not power on");
        }
        if !blocked {
            return TestResult::Fail("soft block did not power the controller off");
        }
        if !rfkilled {
            return TestResult::Fail("power-on while blocked was not refused with RFKILLED");
        }
        if !unblocked {
            return TestResult::Fail("unblock failed or powered the controller on");
        }
        if !unknown {
            return TestResult::Fail("unknown rfkill switch accepted");
        }
        if !removed {
            return TestResult::Fail("unregistered controller kept its rfkill switch");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/mgmt", smoke_mgmt_rfkill_blocks_power);

    // #820: `is_powered` is truthful, not bitmap-only. A system
    // suspend clears the powered report even though the mgmt
    // POWERED bit stays set; a resume restores it. Mgmt
    // power-off parks the pump and clears the report; power-on
    // unparks. A runtime (autosuspend) park leaves HCI_UP alone.
    fn smoke_mgmt_powered_is_truthful_across_parks() -> TestResult {
        use crate::transport::LoopbackTransport;
        use alloc::sync::Arc;

        crate::transport::__test_reset();
        controller::__test_reset_controllers();
        __test_reset();
        crate::pm::__reset_for_test();

        // Power-on runs the real HCI sequence (reset, identity,
        // recorded settings), so each SET_POWERED(1) needs its
        // Command Completes queued, as in the other mgmt fixtures.
        let lt = Arc::new(LoopbackTransport::new("mgmt-truthful"));
        let transport: Arc<dyn crate::transport::HciTransport> = lt.clone();
        crate::transport::register(transport.clone());
        let index =
            controller::register_ready_transport(transport, controller::ControllerInfo::default())
                as u16;

        let cleanup = || {
            crate::transport::__test_reset();
            controller::__test_reset_controllers();
            __test_reset();
            crate::pm::__reset_for_test();
        };

        // Fresh controller: not powered (default settings), unparked.
        if is_powered(index) || crate::pm::is_parked(index as usize) {
            cleanup();
            return TestResult::Fail("fresh controller reads powered or parked");
        }
        // SET_POWERED(1) → powered and unparked.
        enqueue_power_on_ccs(&lt, &[0u8; 248], &[0u8; 3], false, false);
        let _ = handle(&mgmt_cmd(OP_SET_POWERED, index, &[1]));
        if !is_powered(index) || crate::pm::is_parked(index as usize) {
            cleanup();
            return TestResult::Fail("SET_POWERED(1) did not power the controller");
        }
        // System suspend: the POWERED bit stays set, but the
        // truthful report clears while the pump is parked.
        crate::pm::suspend_controller(index as usize);
        if is_powered(index) || !crate::pm::parked_for_power(index as usize) {
            cleanup();
            return TestResult::Fail("system suspend did not clear the powered report");
        }
        crate::pm::resume_controller(index as usize);
        if !is_powered(index) {
            cleanup();
            return TestResult::Fail("system resume did not restore the powered report");
        }
        // Runtime (autosuspend) park: HCI_UP stays up.
        crate::pm::park_autosuspend(index as usize);
        if !is_powered(index) || !crate::pm::is_runtime_suspended(index as usize) {
            cleanup();
            return TestResult::Fail("autosuspend park cleared HCI_UP");
        }
        crate::pm::unpark_autosuspend(index as usize);
        // SET_POWERED(0) → not powered, pump parked.
        enqueue_power_off_cc(&lt);
        let _ = handle(&mgmt_cmd(OP_SET_POWERED, index, &[0]));
        if is_powered(index) || !crate::pm::is_parked(index as usize) {
            cleanup();
            return TestResult::Fail("SET_POWERED(0) did not park the controller");
        }
        // Power back on → powered, unparked.
        enqueue_power_on_ccs(&lt, &[0u8; 248], &[0u8; 3], false, false);
        let _ = handle(&mgmt_cmd(OP_SET_POWERED, index, &[1]));
        if !is_powered(index) || crate::pm::is_parked(index as usize) {
            cleanup();
            return TestResult::Fail("SET_POWERED(1) did not unpark the controller");
        }
        cleanup();
        TestResult::Pass
    }
    kernel_test_in!(
        "bluetooth/mgmt",
        smoke_mgmt_powered_is_truthful_across_parks
    );

    static CAPTURED: narf_lib::sync::IrqSafeSpinLock<Vec<Vec<u8>>> =
        narf_lib::sync::IrqSafeSpinLock::new(Vec::new());
    fn capture_sink(event: &[u8], _audience: MgmtAudience) {
        CAPTURED.lock().push(event.to_vec());
    }

    fn smoke_mgmt_event_fanout() -> TestResult {
        use crate::transport::LoopbackTransport;
        use alloc::sync::Arc;

        crate::transport::__test_reset();
        controller::__test_reset_controllers();
        crate::pump::__test_reset();
        __test_reset();
        CAPTURED.lock().clear();
        let previous = narf_filesystem::bluetooth::install_mgmt_event_sink(capture_sink);

        // Registering a controller publishes MGMT_EV_INDEX_ADDED.
        let lb = Arc::new(LoopbackTransport::new("mgmt-ev"));
        let transport: Arc<dyn crate::transport::HciTransport> = lb.clone();
        crate::transport::register(transport.clone());
        let index =
            controller::register_ready_transport(transport, controller::ControllerInfo::default())
                as u16;
        let saw_index_added = CAPTURED.lock().iter().any(|e| {
            e.len() >= 6
                && u16::from_le_bytes([e[0], e[1]]) == EV_INDEX_ADDED
                && u16::from_le_bytes([e[2], e[3]]) == index
        });

        // SET_POWERED publishes MGMT_EV_NEW_SETTINGS with the POWERED bit.
        // (Power-on issues real HCI now: script its CCs first.)
        CAPTURED.lock().clear();
        enqueue_power_on_ccs(&lb, &[0u8; 248], &[0u8; 3], false, false);
        let _ = handle(&mgmt_cmd(OP_SET_POWERED, index, &[1]));
        let saw_new_settings = CAPTURED.lock().iter().any(|e| {
            e.len() >= 10
                && u16::from_le_bytes([e[0], e[1]]) == EV_NEW_SETTINGS
                && u16::from_le_bytes([e[2], e[3]]) == index
                && u32::from_le_bytes([e[6], e[7], e[8], e[9]]) & SETTING_POWERED != 0
        });

        // Restore the production sink and clean up.
        if let Some(prev) = previous {
            narf_filesystem::bluetooth::install_mgmt_event_sink(prev);
        }
        crate::transport::__test_reset();
        controller::__test_reset_controllers();
        crate::pump::__test_reset();
        __test_reset();

        if !saw_index_added {
            return TestResult::Fail("INDEX_ADDED was not published on controller registration");
        }
        if !saw_new_settings {
            return TestResult::Fail("NEW_SETTINGS was not published on SET_POWERED");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/mgmt", smoke_mgmt_event_fanout);

    /// #815: READ_INFO reports the controller's real identity — the
    /// dev_class and name the bring-up read (or userspace wrote),
    /// not zeros. A controller that never learned a name reports
    /// zeros: truthful, never fabricated.
    fn smoke_mgmt_read_info_real_identity() -> TestResult {
        let mut name = [0u8; 248];
        name[..9].copy_from_slice(b"narf-mgmt");
        let mut short = [0u8; 10];
        short[..4].copy_from_slice(b"narf");
        let info = controller::ControllerInfo {
            bd_addr: [0x11, 0x22, 0x33, 0x44, 0x55, 0x66],
            dev_class: [0x04, 0x0C, 0x02],
            local_name: name,
            short_name: short,
            ..controller::ControllerInfo::default()
        };
        let (_lt, index) = setup_controller(info);
        let r = handle(&mgmt_cmd(OP_READ_INFO, index, &[]));
        let f = &r[0];
        // Frame: [ev(2), index(2), len(2), opcode(2), status(1),
        // bd_addr(6), version(1), manufacturer(2), supported(4),
        // current(4), dev_class(3), name(249), short_name(11)].
        let ok = is_cmd_complete(&r, OP_READ_INFO, STATUS_SUCCESS)
            && f[9..15] == [0x11, 0x22, 0x33, 0x44, 0x55, 0x66][..]
            && f[26..29] == [0x04, 0x0C, 0x02][..]
            && f[29..38] == b"narf-mgmt"[..]
            && f[278..282] == b"narf"[..];
        // READ_EXT_INFO (0x0042): the same up to the settings, then the
        // length of the records and these: class, appearance, both names.
        let rx = handle(&mgmt_cmd(OP_READ_EXT_INFO, index, &[]));
        let x = &rx[0];
        let ext_ok = is_cmd_complete(&rx, OP_READ_EXT_INFO, STATUS_SUCCESS)
            && x[9..15] == [0x11, 0x22, 0x33, 0x44, 0x55, 0x66][..]
            && x[15..26] == f[15..26]
            && x[26..28] == [26, 0]
            && x[28..33] == [4, 0x0D, 0x04, 0x0C, 0x02]
            && x[33..37] == [3, 0x19, 0, 0]
            && x[37..48] == *b"\x0A\x09narf-mgmt"
            && x[48..] == *b"\x05\x08narf";
        if !ext_ok {
            cleanup_mgmt();
            return TestResult::Fail("READ_EXT_INFO did not report the identity as records");
        }
        let bad = handle(&mgmt_cmd(OP_READ_EXT_INFO, 0x00ff, &[]));
        if !is_cmd_status(&bad, OP_READ_EXT_INFO, STATUS_INVALID_INDEX) {
            cleanup_mgmt();
            return TestResult::Fail("READ_EXT_INFO bad index was not INVALID_INDEX");
        }
        let (_lt2, index2) = setup_controller(controller::ControllerInfo::default());
        let r2 = handle(&mgmt_cmd(OP_READ_INFO, index2, &[]));
        let g = &r2[0];
        let zero_ok = g[26..29] == [0, 0, 0][..] && g[29..278].iter().all(|b| *b == 0);
        cleanup_mgmt();
        if !ok {
            return TestResult::Fail("READ_INFO did not report the real dev_class/name");
        }
        if !zero_ok {
            return TestResult::Fail("READ_INFO on a default controller was not zeroed");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/mgmt", smoke_mgmt_read_info_real_identity);

    /// #815: set-mode ops issue their HCI commands and record the
    /// setting only once the controller accepts it; a failed HCI
    /// write leaves the bitmap unchanged. While unpowered a setting
    /// is recorded with no HCI and programmed on the next power-on.
    fn smoke_mgmt_set_mode_issues_hci() -> TestResult {
        let (lt, index) = setup_controller(controller::ControllerInfo::default());
        let powered = power_on(&lt, index, &[0u8; 248], &[0u8; 3], false, false);
        // SET_CONNECTABLE(1) → WRITE_SCAN_ENABLE [0x02] (page only).
        // The power-on seed answers exactly the ten power-on
        // commands, so each set-mode command below needs its own
        // Command Complete enqueued first — otherwise `issue`
        // waits the 5.5 s bring-up budget and fails closed.
        lt.enqueue_event(cc(op::HCI_WRITE_SCAN_ENABLE, 0, &[]));
        let r = handle(&mgmt_cmd(OP_SET_CONNECTABLE, index, &[1]));
        let conn_ok = is_cmd_complete(&r, OP_SET_CONNECTABLE, STATUS_SUCCESS);
        let scan_conn = lt
            .sent_commands()
            .last()
            .map(|c| c.opcode == op::HCI_WRITE_SCAN_ENABLE && c.params == [0x02])
            .unwrap_or(false);
        // SET_SSP(1) → WRITE_SIMPLE_PAIRING_MODE [0x01].
        lt.enqueue_event(cc(op::HCI_WRITE_SIMPLE_PAIRING_MODE, 0, &[]));
        let r = handle(&mgmt_cmd(OP_SET_SSP, index, &[1]));
        let ssp_ok = is_cmd_complete(&r, OP_SET_SSP, STATUS_SUCCESS);
        let ssp_sent = lt
            .sent_commands()
            .last()
            .map(|c| c.opcode == op::HCI_WRITE_SIMPLE_PAIRING_MODE && c.params == [0x01])
            .unwrap_or(false);
        // SET_DISCOVERABLE(1, timeout 0) → WRITE_SCAN_ENABLE [0x03].
        lt.enqueue_event(cc(op::HCI_WRITE_SCAN_ENABLE, 0, &[]));
        let r = handle(&mgmt_cmd(OP_SET_DISCOVERABLE, index, &[1, 0, 0]));
        let disc_ok = is_cmd_complete(&r, OP_SET_DISCOVERABLE, STATUS_SUCCESS);
        let scan_both = lt
            .sent_commands()
            .last()
            .map(|c| c.opcode == op::HCI_WRITE_SCAN_ENABLE && c.params == [0x03])
            .unwrap_or(false);
        // SET_CONNECTABLE(0) also switches discoverable off:
        // WRITE_SCAN_ENABLE [0x00].
        lt.enqueue_event(cc(op::HCI_WRITE_SCAN_ENABLE, 0, &[]));
        let r = handle(&mgmt_cmd(OP_SET_CONNECTABLE, index, &[0]));
        let conn_off_ok = is_cmd_complete(&r, OP_SET_CONNECTABLE, STATUS_SUCCESS);
        let scan_none = lt
            .sent_commands()
            .last()
            .map(|c| c.opcode == op::HCI_WRITE_SCAN_ENABLE && c.params == [0x00])
            .unwrap_or(false);
        // HCI failure: a refused Write_Authentication_Enable leaves
        // LINK_SECURITY clear in the bitmap.
        lt.enqueue_event(cc(op::HCI_WRITE_AUTHENTICATION_ENABLE, 0x0C, &[]));
        let bad = handle(&mgmt_cmd(OP_SET_LINK_SECURITY, index, &[1]));
        let fail_ok = is_cmd_status(&bad, OP_SET_LINK_SECURITY, STATUS_FAILED);
        let info = handle(&mgmt_cmd(OP_READ_INFO, index, &[]));
        let current = u32::from_le_bytes([info[0][22], info[0][23], info[0][24], info[0][25]]);
        let bit_unchanged = current & SETTING_LINK_SECURITY == 0;
        // Unpowered: SET_SSP is recorded with no HCI, and the
        // recorded value is programmed on the next power-on.
        enqueue_power_off_cc(&lt);
        let _ = handle(&mgmt_cmd(OP_SET_POWERED, index, &[0]));
        let sent_before = lt.sent_commands().len();
        let r = handle(&mgmt_cmd(OP_SET_SSP, index, &[1]));
        let recorded = is_cmd_complete(&r, OP_SET_SSP, STATUS_SUCCESS)
            && lt.sent_commands().len() == sent_before;
        let powered2 = power_on(&lt, index, &[0u8; 248], &[0u8; 3], false, false);
        let ssp_applied = lt.sent_commands()[sent_before..]
            .iter()
            .any(|c| c.opcode == op::HCI_WRITE_SIMPLE_PAIRING_MODE && c.params == [0x01]);
        cleanup_mgmt();
        if !powered || !powered2 {
            return TestResult::Fail("power-on failed");
        }
        if !conn_ok || !scan_conn {
            return TestResult::Fail("SET_CONNECTABLE did not issue WRITE_SCAN_ENABLE [0x02]");
        }
        if !ssp_ok || !ssp_sent {
            return TestResult::Fail("SET_SSP did not issue WRITE_SIMPLE_PAIRING_MODE [0x01]");
        }
        if !disc_ok || !scan_both {
            return TestResult::Fail("SET_DISCOVERABLE did not issue WRITE_SCAN_ENABLE [0x03]");
        }
        if !conn_off_ok || !scan_none {
            return TestResult::Fail("SET_CONNECTABLE(0) did not clear discoverable (scan [0x00])");
        }
        if !fail_ok || !bit_unchanged {
            return TestResult::Fail("failed HCI write changed the settings bitmap");
        }
        if !recorded {
            return TestResult::Fail("unpowered SET_SSP issued HCI instead of recording");
        }
        if !ssp_applied {
            return TestResult::Fail("recorded SSP was not programmed on power-on");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/mgmt", smoke_mgmt_set_mode_issues_hci);

    /// #815: settings recorded while unpowered are programmed on
    /// power-on, in order; discoverable while connectable is off
    /// is REJECTED; a power-on whose Reset is refused fails closed
    /// (POWERED stays off).
    fn smoke_mgmt_set_powered_reapplies_settings() -> TestResult {
        let (lt, index) = setup_controller(controller::ControllerInfo::default());
        let rej = handle(&mgmt_cmd(OP_SET_DISCOVERABLE, index, &[1, 0, 0]));
        let rejected = is_cmd_status(&rej, OP_SET_DISCOVERABLE, STATUS_REJECTED);
        let _ = handle(&mgmt_cmd(OP_SET_CONNECTABLE, index, &[1]));
        let _ = handle(&mgmt_cmd(OP_SET_DISCOVERABLE, index, &[1, 0, 0]));
        let _ = handle(&mgmt_cmd(OP_SET_SSP, index, &[1]));
        let _ = handle(&mgmt_cmd(OP_SET_LINK_SECURITY, index, &[1]));
        let recorded_quiet = lt.sent_commands().is_empty();
        let powered = power_on(&lt, index, &[0u8; 248], &[0u8; 3], false, false);
        let sent = lt.sent_commands();
        let want: [(u16, &[u8]); 10] = [
            (op::HCI_RESET, &[]),
            (
                op::HCI_SET_EVENT_MASK,
                &[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xDF, 0x3F, 0x3C],
            ),
            (op::HCI_READ_LOCAL_NAME, &[]),
            (op::HCI_READ_CLASS_OF_DEVICE, &[]),
            (op::HCI_WRITE_SCAN_ENABLE, &[0x03]),
            (op::HCI_WRITE_AUTHENTICATION_ENABLE, &[0x01]),
            (op::HCI_WRITE_SIMPLE_PAIRING_MODE, &[0x01]),
            (op::HCI_WRITE_LE_HOST_SUPPORT, &[0x01, 0x00]),
            (op::HCI_WRITE_SECURE_CONNECTIONS_HOST_SUPPORT, &[0x00]),
            (op::HCI_WRITE_PAGE_SCAN_TYPE, &[0x00]),
        ];
        let order_ok = sent.len() == want.len()
            && sent
                .iter()
                .zip(want.iter())
                .all(|(c, (o, p))| c.opcode == *o && c.params.as_slice() == *p);
        cleanup_mgmt();
        let (lt2, index2) = setup_controller(controller::ControllerInfo::default());
        lt2.enqueue_event(cc(op::HCI_RESET, 0x0C, &[]));
        let failed = handle(&mgmt_cmd(OP_SET_POWERED, index2, &[1]));
        let failed_closed = is_cmd_status(&failed, OP_SET_POWERED, STATUS_FAILED);
        let info = handle(&mgmt_cmd(OP_READ_INFO, index2, &[]));
        let current = u32::from_le_bytes([info[0][22], info[0][23], info[0][24], info[0][25]]);
        let still_off = current & SETTING_POWERED == 0;
        cleanup_mgmt();
        if !rejected {
            return TestResult::Fail("SET_DISCOVERABLE with connectable off was not REJECTED");
        }
        if !recorded_quiet {
            return TestResult::Fail("unpowered settings issued HCI");
        }
        if !powered || !order_ok {
            return TestResult::Fail("power-on did not program the recorded settings in order");
        }
        if !failed_closed || !still_off {
            return TestResult::Fail("refused power-on did not fail closed");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/mgmt", smoke_mgmt_set_powered_reapplies_settings);

    /// #815: SET_DEV_CLASS / SET_LOCAL_NAME write the controller
    /// while powered (announcing the change), store with no HCI
    /// while unpowered (zeroed class reply), and are re-written —
    /// not re-read — on the next power-on.
    fn smoke_mgmt_set_dev_class_and_local_name() -> TestResult {
        let mut name = [0u8; 248];
        name[..9].copy_from_slice(b"narf-mgmt");
        let info = controller::ControllerInfo {
            dev_class: [0x04, 0x0C, 0x02],
            local_name: name,
            ..controller::ControllerInfo::default()
        };
        let (lt, index) = setup_controller(info);
        let previous = narf_filesystem::bluetooth::install_mgmt_event_sink(capture_sink);
        let powered = power_on(&lt, index, &name, &[0x04, 0x0C, 0x02], false, false);
        CAPTURED.lock().clear();
        // Powered, both writes go to the controller: queue their CCs.
        lt.enqueue_event(cc(op::HCI_WRITE_CLASS_OF_DEVICE, 0, &[]));
        let r = handle(&mgmt_cmd(OP_SET_DEV_CLASS, index, &[0x0C, 0x02]));
        let class_ok = is_cmd_complete(&r, OP_SET_DEV_CLASS, STATUS_SUCCESS)
            && r[0][9..12] == [0x04, 0x0C, 0x02][..];
        let wrote_class = lt
            .sent_commands()
            .iter()
            .any(|c| c.opcode == op::HCI_WRITE_CLASS_OF_DEVICE && c.params == [0x04, 0x0C, 0x02]);
        let announced_class = CAPTURED.lock().iter().any(|e| {
            e.len() >= 9
                && u16::from_le_bytes([e[0], e[1]]) == EV_CLASS_OF_DEV_CHANGED
                && e[6..9] == [0x04, 0x0C, 0x02][..]
        });
        let mut params = [0u8; 260];
        params[..12].copy_from_slice(b"narf-renamed");
        params[249..253].copy_from_slice(b"narf");
        CAPTURED.lock().clear();
        lt.enqueue_event(cc(op::HCI_WRITE_LOCAL_NAME, 0, &[]));
        let r = handle(&mgmt_cmd(OP_SET_LOCAL_NAME, index, &params));
        let name_ok = is_cmd_complete(&r, OP_SET_LOCAL_NAME, STATUS_SUCCESS)
            && r[0][9..21] == b"narf-renamed"[..]
            && r[0][258..262] == b"narf"[..];
        let wrote_name = lt
            .sent_commands()
            .iter()
            .any(|c| c.opcode == op::HCI_WRITE_LOCAL_NAME && c.params[..12] == b"narf-renamed"[..]);
        let announced_name = CAPTURED.lock().iter().any(|e| {
            e.len() >= 6 + 249
                && u16::from_le_bytes([e[0], e[1]]) == EV_LOCAL_NAME_CHANGED
                && e[6..18] == b"narf-renamed"[..]
        });
        let mut bad_params = [0u8; 260];
        bad_params[..249].fill(b'x');
        let bad = handle(&mgmt_cmd(OP_SET_LOCAL_NAME, index, &bad_params));
        let bad_rejected = is_cmd_status(&bad, OP_SET_LOCAL_NAME, STATUS_INVALID_PARAMS);
        enqueue_power_off_cc(&lt);
        let _ = handle(&mgmt_cmd(OP_SET_POWERED, index, &[0]));
        let sent_before = lt.sent_commands().len();
        CAPTURED.lock().clear();
        let r = handle(&mgmt_cmd(OP_SET_DEV_CLASS, index, &[0x08, 0x01]));
        let unpowered_class = is_cmd_complete(&r, OP_SET_DEV_CLASS, STATUS_SUCCESS)
            && r[0][9..12] == [0, 0, 0][..]
            && lt.sent_commands().len() == sent_before
            && CAPTURED.lock().is_empty();
        let r = handle(&mgmt_cmd(OP_SET_LOCAL_NAME, index, &params));
        let unpowered_name = is_cmd_complete(&r, OP_SET_LOCAL_NAME, STATUS_SUCCESS)
            && lt.sent_commands().len() == sent_before;
        let powered2 = power_on(&lt, index, &[0u8; 248], &[0u8; 3], true, true);
        let rewrote = lt.sent_commands()[sent_before..]
            .iter()
            .any(|c| c.opcode == op::HCI_WRITE_LOCAL_NAME && c.params[..12] == b"narf-renamed"[..])
            && lt.sent_commands()[sent_before..].iter().any(|c| {
                c.opcode == op::HCI_WRITE_CLASS_OF_DEVICE && c.params == [0x04, 0x08, 0x01]
            });
        let info = handle(&mgmt_cmd(OP_READ_INFO, index, &[]));
        let read_back =
            info[0][26..29] == [0x04, 0x08, 0x01][..] && info[0][29..41] == b"narf-renamed"[..];
        if let Some(prev) = previous {
            narf_filesystem::bluetooth::install_mgmt_event_sink(prev);
        }
        cleanup_mgmt();
        if !powered || !powered2 {
            return TestResult::Fail("power-on failed");
        }
        if !class_ok || !wrote_class || !announced_class {
            return TestResult::Fail("powered SET_DEV_CLASS did not write + announce + reply");
        }
        if !name_ok || !wrote_name || !announced_name {
            return TestResult::Fail("powered SET_LOCAL_NAME did not write + announce + echo");
        }
        if !bad_rejected {
            return TestResult::Fail("unterminated SET_LOCAL_NAME was not INVALID_PARAMS");
        }
        if !unpowered_class || !unpowered_name {
            return TestResult::Fail(
                "unpowered SET_DEV_CLASS/SET_LOCAL_NAME issued HCI or an event",
            );
        }
        if !rewrote || !read_back {
            return TestResult::Fail("stored name/class were not re-written on power-on");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/mgmt", smoke_mgmt_set_dev_class_and_local_name);

    /// The other mgmt sockets are told of a new name with the short name,
    /// powered or not, once: not for the names there are, nor at the
    /// power-on that gives them to the controller (Linux `set_local_name`,
    /// `mgmt_set_local_name_complete`).
    fn smoke_mgmt_local_name_is_told_once() -> TestResult {
        let (lt, index) = setup_controller(controller::ControllerInfo::default());
        let previous = narf_filesystem::bluetooth::install_mgmt_event_sink(capture_sink);
        let mut names = [0u8; 260];
        names[..4].copy_from_slice(b"narf");
        names[249..251].copy_from_slice(b"nf");
        let set = || {
            let r = handle(&mgmt_cmd(OP_SET_LOCAL_NAME, index, &names));
            is_cmd_complete(&r, OP_SET_LOCAL_NAME, STATUS_SUCCESS) && r[0][9..] == names
        };
        let told = || {
            let captured = CAPTURED.lock();
            let changes = captured
                .iter()
                .filter(|e| e[..2] == EV_LOCAL_NAME_CHANGED.to_le_bytes());
            let bodies: Vec<bool> = changes.map(|e| e[6..] == names).collect();
            bodies
        };
        CAPTURED.lock().clear();
        let sent = lt.sent_commands().len();
        let mut ok = set();
        let unpowered = told() == [true] && lt.sent_commands().len() == sent;
        ok &= set();
        let once = told() == [true];
        ok &= power_on(&lt, index, &[0u8; 248], &[0u8; 3], true, false);
        let quiet = told() == [true];
        if let Some(prev) = previous {
            narf_filesystem::bluetooth::install_mgmt_event_sink(prev);
        }
        cleanup_mgmt();
        if !ok {
            return TestResult::Fail("SET_LOCAL_NAME or the power-on failed");
        }
        if !unpowered {
            return TestResult::Fail("a name set while unpowered was not told of");
        }
        if !once || !quiet {
            return TestResult::Fail("a name was told of that had not changed");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/mgmt", smoke_mgmt_local_name_is_told_once);

    /// A new name or appearance is told of with all that READ_EXT_INFO says,
    /// and one that is what it was is not.
    fn smoke_mgmt_ext_info_changed() -> TestResult {
        let (_lt, index) = setup_controller(controller::ControllerInfo::default());
        let previous = narf_filesystem::bluetooth::install_mgmt_event_sink(capture_sink);
        CAPTURED.lock().clear();
        let mut names = [0u8; 260];
        names[..4].copy_from_slice(b"narf");
        names[249..251].copy_from_slice(b"nf");
        let mut ok = true;
        for _ in 0..2 {
            let name = handle(&mgmt_cmd(OP_SET_LOCAL_NAME, index, &names));
            ok &= is_cmd_complete(&name, OP_SET_LOCAL_NAME, STATUS_SUCCESS);
        }
        for _ in 0..2 {
            let shown = handle(&mgmt_cmd(OP_SET_APPEARANCE, index, &[0x41, 0x03]));
            ok &= is_cmd_complete(&shown, OP_SET_APPEARANCE, STATUS_SUCCESS);
        }
        let told: Vec<Vec<u8>> = CAPTURED
            .lock()
            .iter()
            .filter(|e| e[..2] == EV_EXT_INFO_CHANGED.to_le_bytes())
            .map(|e| e[6..].to_vec())
            .collect();
        if let Some(prev) = previous {
            narf_filesystem::bluetooth::install_mgmt_event_sink(prev);
        }
        cleanup_mgmt();
        // The length, the class, the appearance, the name, the short name.
        let records = |appearance: [u8; 2]| {
            let mut body = alloc::vec![19, 0, 4, 0x0D, 0, 0, 0, 3, 0x19];
            body.extend_from_slice(&appearance);
            body.extend_from_slice(b"\x05\x09narf\x03\x08nf");
            body
        };
        if !ok {
            return TestResult::Fail("SET_LOCAL_NAME or SET_APPEARANCE failed");
        }
        if told != [records([0, 0]), records([0x41, 0x03])] {
            return TestResult::Fail("EXT_INFO_CHANGED did not tell of each change once");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/mgmt", smoke_mgmt_ext_info_changed);

    /// #815: START_DISCOVERY drives the GAP central scan
    /// (parameters → enable → reports → disable), with
    /// DISCOVERING / DEVICE_FOUND published; a stop while the scan
    /// is still starting is BUSY; reports after the stop are dropped.
    fn smoke_mgmt_discovery_start_stop() -> TestResult {
        let (lt, index) = setup_controller(controller::ControllerInfo::default());
        let previous = narf_filesystem::bluetooth::install_mgmt_event_sink(capture_sink);
        let np = handle(&mgmt_cmd(OP_START_DISCOVERY, index, &[DISCOV_TYPE_LE]));
        let not_powered = is_cmd_complete(&np, OP_START_DISCOVERY, STATUS_NOT_POWERED);
        let powered = power_on(&lt, index, &[0u8; 248], &[0u8; 3], false, false);
        let bad0 = handle(&mgmt_cmd(OP_START_DISCOVERY, index, &[0x00]));
        let bad0_ok = is_cmd_complete(&bad0, OP_START_DISCOVERY, STATUS_INVALID_PARAMS);
        // A refusal says for which type it is.
        let echoes_ok = np[0][9] == DISCOV_TYPE_LE && bad0[0][9] == 0x00;
        // One LE address type alone is no type that Linux takes.
        let half_ok = [0x02, 0x04].iter().all(|kind| {
            let r = handle(&mgmt_cmd(OP_START_DISCOVERY, index, &[*kind]));
            is_cmd_complete(&r, OP_START_DISCOVERY, STATUS_INVALID_PARAMS)
        });
        CAPTURED.lock().clear();
        let start = handle(&mgmt_cmd(OP_START_DISCOVERY, index, &[DISCOV_TYPE_LE]));
        let start_ok = is_cmd_complete(&start, OP_START_DISCOVERY, STATUS_SUCCESS)
            && start[0][9] == DISCOV_TYPE_LE;
        // Active, 0x0012/0x0012, under a random address where one can be
        // made, accept-all (ScanParameters::encode: type, interval LE,
        // window LE, own type, filter policy).
        let params_sent = lt.sent_commands().iter().any(|c| {
            c.opcode == op::HCI_LE_SET_SCAN_PARAMETERS
                && c.params.len() == 7
                && c.params[..5] == [0x01, 0x12, 0x00, 0x12, 0x00]
                && c.params[5] <= 0x01
                && c.params[6] == 0x00
        });
        let discovering_on = CAPTURED.lock().iter().any(|e| {
            e.len() >= 8
                && u16::from_le_bytes([e[0], e[1]]) == EV_DISCOVERING
                && e[6] == DISCOV_TYPE_LE
                && e[7] == 1
        });
        let phase_starting = crate::pump::central_phase(index as usize)
            == Some(crate::gap::CentralPhase::ParametersSent);
        let busy = handle(&mgmt_cmd(OP_STOP_DISCOVERY, index, &[DISCOV_TYPE_LE]));
        let busy_ok = is_cmd_complete(&busy, OP_STOP_DISCOVERY, STATUS_BUSY);
        lt.enqueue_event(cc(op::HCI_LE_SET_SCAN_PARAMETERS, 0, &[]));
        let _ = crate::pump::pump_once(index as usize);
        let phase_scanning =
            crate::pump::central_phase(index as usize) == Some(crate::gap::CentralPhase::Scanning);
        let enable_sent = lt
            .sent_commands()
            .iter()
            .any(|c| c.opcode == op::HCI_LE_SET_SCAN_ENABLE && c.params == [0x01, 0x01]);
        lt.enqueue_event(cc(op::HCI_LE_SET_SCAN_ENABLE, 0, &[]));
        let _ = crate::pump::pump_once(index as usize);
        CAPTURED.lock().clear();
        let peer = [0x66, 0x55, 0x44, 0x33, 0x22, 0x11];
        let ad = [0x02, 0x01, 0x06];
        lt.enqueue_event(le_advertising_report_event(peer, &ad, -50));
        let _ = crate::pump::pump_once(index as usize);
        // It may yet answer the scan request: it is reported when another
        // one is heard.
        let waits = CAPTURED.lock().is_empty();
        lt.enqueue_event(le_advertising_report_event([0x67; 6], &ad, -50));
        let _ = crate::pump::pump_once(index as usize);
        let found = waits
            && CAPTURED.lock().iter().any(|e| {
                e.len() >= 23
                    && u16::from_le_bytes([e[0], e[1]]) == EV_DEVICE_FOUND
                    && e[6..12] == peer[..]
                    && e[12] == 0x01
                    && e[13] == (-50i8) as u8
                    && u32::from_le_bytes([e[14], e[15], e[16], e[17]]) == 0
                    && u16::from_le_bytes([e[18], e[19]]) == 3
                    && e[20..23] == ad[..]
            });
        let stop = handle(&mgmt_cmd(OP_STOP_DISCOVERY, index, &[DISCOV_TYPE_LE]));
        let stop_ok = is_cmd_complete(&stop, OP_STOP_DISCOVERY, STATUS_SUCCESS);
        let disable_sent = lt
            .sent_commands()
            .iter()
            .any(|c| c.opcode == op::HCI_LE_SET_SCAN_ENABLE && c.params == [0x00, 0x00]);
        let discovering_off = CAPTURED.lock().iter().any(|e| {
            e.len() >= 8
                && u16::from_le_bytes([e[0], e[1]]) == EV_DISCOVERING
                && e[6] == DISCOV_TYPE_LE
                && e[7] == 0
        });
        lt.enqueue_event(cc(op::HCI_LE_SET_SCAN_ENABLE, 0, &[]));
        let _ = crate::pump::pump_once(index as usize);
        let phase_idle =
            crate::pump::central_phase(index as usize) == Some(crate::gap::CentralPhase::Idle);
        CAPTURED.lock().clear();
        lt.enqueue_event(le_advertising_report_event(peer, &ad, -50));
        let _ = crate::pump::pump_once(index as usize);
        let dropped_after_stop = !CAPTURED
            .lock()
            .iter()
            .any(|e| e.len() >= 2 && u16::from_le_bytes([e[0], e[1]]) == EV_DEVICE_FOUND);
        // An interleaved discovery scans for LE devices as well.
        let both = [DISCOV_TYPE_INTERLEAVED];
        let r = handle(&mgmt_cmd(OP_START_DISCOVERY, index, &both));
        let both_ok = is_cmd_complete(&r, OP_START_DISCOVERY, STATUS_SUCCESS)
            && crate::pump::central_phase(index as usize)
                == Some(crate::gap::CentralPhase::ParametersSent);
        if let Some(prev) = previous {
            narf_filesystem::bluetooth::install_mgmt_event_sink(prev);
        }
        cleanup_mgmt();
        if !not_powered || !powered {
            return TestResult::Fail("START_DISCOVERY power gating failed");
        }
        if !both_ok {
            return TestResult::Fail("an interleaved START_DISCOVERY did not scan");
        }
        if !bad0_ok || !echoes_ok || !half_ok {
            return TestResult::Fail("START_DISCOVERY type validation failed");
        }
        if !start_ok || !params_sent || !discovering_on || !phase_starting {
            return TestResult::Fail("START_DISCOVERY did not start the central scan");
        }
        if !busy_ok {
            return TestResult::Fail("STOP_DISCOVERY during scan-start was not BUSY");
        }
        if !phase_scanning || !enable_sent {
            return TestResult::Fail("scan did not reach Scanning on parameters complete");
        }
        if !found {
            return TestResult::Fail("DEVICE_FOUND was not published for a scan report");
        }
        if !stop_ok || !disable_sent || !discovering_off || !phase_idle {
            return TestResult::Fail("STOP_DISCOVERY did not stop the scan");
        }
        if !dropped_after_stop {
            return TestResult::Fail("DEVICE_FOUND published after discovery stopped");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/mgmt", smoke_mgmt_discovery_start_stop);

    /// #4064: START_LIMITED_DISCOVERY (0x0041) runs the same LE
    /// scan, but DEVICE_FOUND only for limited-discoverable
    /// reports; STOP_DISCOVERY ends it and clears the filter.
    /// Have the scan of a discovery that was just started go on the air.
    fn run_discovery_scan(lt: &LoopbackTransport, index: u16) {
        for opcode in [op::HCI_LE_SET_SCAN_PARAMETERS, op::HCI_LE_SET_SCAN_ENABLE] {
            lt.enqueue_event(cc(opcode, 0, &[]));
            let _ = crate::pump::pump_once(index as usize);
        }
    }

    /// The DEVICE_FOUND events that were captured: address, RSSI and data.
    fn devices_found() -> Vec<([u8; 6], i8, Vec<u8>)> {
        CAPTURED
            .lock()
            .iter()
            .filter(|e| e.len() >= 20 && u16::from_le_bytes([e[0], e[1]]) == EV_DEVICE_FOUND)
            .filter_map(|e| {
                let addr = e[6..].first_chunk::<6>()?;
                Some((*addr, e[13] as i8, e[20..].to_vec()))
            })
            .collect()
    }

    fn smoke_mgmt_service_discovery() -> TestResult {
        let (lt, index) = setup_controller(controller::ControllerInfo::default());
        let previous = narf_filesystem::bluetooth::install_mgmt_event_sink(capture_sink);
        let mut ok = power_on(&lt, index, &[0u8; 248], &[0u8; 3], false, false);
        // Heart Rate (0x180D) at -60 dBm or more.
        let mut params = alloc::vec![DISCOV_TYPE_LE, (-60i8) as u8, 0x01, 0x00];
        params.extend_from_slice(&[
            0xFB, 0x34, 0x9B, 0x5F, 0x80, 0x00, 0x00, 0x80, 0x00, 0x10, 0x00, 0x00, 0x0D, 0x18,
            0x00, 0x00,
        ]);
        let opcode = OP_START_SERVICE_DISCOVERY;
        let short = handle(&mgmt_cmd(opcode, index, &params[..19]));
        ok &=
            is_cmd_complete(&short, opcode, STATUS_INVALID_PARAMS) && short[0][9] == DISCOV_TYPE_LE;
        let start = handle(&mgmt_cmd(opcode, index, &params));
        ok &= is_cmd_complete(&start, opcode, STATUS_SUCCESS);
        run_discovery_scan(&lt, index);
        CAPTURED.lock().clear();
        let heart = [0x03, 0x03, 0x0D, 0x18];
        let other = [0x03, 0x03, 0x0F, 0x18];
        let flags = [0x02, 0x01, 0x06];
        for (peer, data, rssi) in [
            ([0x61; 6], &heart[..], -50),
            ([0x62; 6], &heart[..], -70),
            ([0x63; 6], &other[..], -50),
            ([0x64; 6], &flags[..], -50),
        ] {
            lt.enqueue_event(le_advertising_report_event(peer, data, rssi));
            let _ = crate::pump::pump_once(index as usize);
        }
        // The last one names the service in its scan response.
        let mut response = le_advertising_report_event([0x64; 6], &heart, -50);
        response.params[2] = 0x04;
        lt.enqueue_event(response);
        let _ = crate::pump::pump_once(index as usize);
        let found = devices_found();
        let mut both = flags.to_vec();
        both.extend_from_slice(&heart);
        let expected = [([0x61; 6], -50, heart.to_vec()), ([0x64; 6], -50, both)];
        if let Some(prev) = previous {
            narf_filesystem::bluetooth::install_mgmt_event_sink(prev);
        }
        cleanup_mgmt();
        if !ok {
            return TestResult::Fail("START_SERVICE_DISCOVERY did not start");
        }
        if found != expected {
            return TestResult::Fail("other devices were reported than those with the service");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/mgmt", smoke_mgmt_service_discovery);

    /// A BR/EDR discovery is an inquiry, asks for the names that userspace
    /// needs, and then ends by itself.
    fn smoke_mgmt_bredr_discovery_ends() -> TestResult {
        let (lt, index) = setup_controller(controller::ControllerInfo::default());
        let previous = narf_filesystem::bluetooth::install_mgmt_event_sink(capture_sink);
        let i = index as usize;
        let mut ok = power_on(&lt, index, &[0u8; 248], &[0u8; 3], false, false);
        let start = handle(&mgmt_cmd(OP_START_DISCOVERY, index, &[DISCOV_TYPE_BREDR]));
        ok &= is_cmd_complete(&start, OP_START_DISCOVERY, STATUS_SUCCESS);
        ok &= last_sent(&lt) == Some((op::HCI_INQUIRY, alloc::vec![0x33, 0x8B, 0x9E, 0x08, 0x00]));
        CAPTURED.lock().clear();
        let bd = [0x71, 0x72, 0x73, 0x74, 0x75, 0x76];
        let mut params = alloc::vec![0x01];
        params.extend_from_slice(&bd);
        params.extend_from_slice(&[0x01, 0x00, 0x00, 0x0C, 0x01, 0x5A, 0x34, 0x12]);
        lt.enqueue_event(Event {
            code: EventCode::InquiryResult as u8,
            params,
        });
        let _ = crate::pump::pump_once(i);
        // No RSSI, its name is asked about, legacy pairing, its class.
        let mut body = bd.to_vec();
        body.extend_from_slice(&[ADDR_BREDR, 0x00, 0x03, 0x00, 0x00, 0x00, 0x05, 0x00]);
        body.extend_from_slice(&[0x04, 0x0D, 0x0C, 0x01, 0x5A]);
        ok &= captured(EV_DEVICE_FOUND, index, &body);
        let mut confirm = bd.to_vec();
        confirm.extend_from_slice(&[ADDR_BREDR, 0x00]);
        let answer = handle(&mgmt_cmd(OP_CONFIRM_NAME, index, &confirm));
        ok &= is_cmd_complete(&answer, OP_CONFIRM_NAME, STATUS_SUCCESS);
        let again = handle(&mgmt_cmd(OP_CONFIRM_NAME, index, &confirm));
        ok &= is_cmd_complete(&again, OP_CONFIRM_NAME, STATUS_INVALID_PARAMS);
        lt.enqueue_event(Event {
            code: EventCode::InquiryComplete as u8,
            params: alloc::vec![0x00],
        });
        let _ = crate::pump::pump_once(i);
        let asked = last_sent(&lt)
            .is_some_and(|(o, p)| o == op::HCI_REMOTE_NAME_REQUEST && p[..6] == bd)
            && !captured(EV_DISCOVERING, index, &[DISCOV_TYPE_BREDR, 0]);
        let mut named = alloc::vec![0x00];
        named.extend_from_slice(&bd);
        named.extend_from_slice(b"pad");
        named.resize(7 + 248, 0);
        lt.enqueue_event(Event {
            code: EventCode::RemoteNameRequestComplete as u8,
            params: named,
        });
        let _ = crate::pump::pump_once(i);
        let mut body = bd.to_vec();
        body.extend_from_slice(&[ADDR_BREDR, 127, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00]);
        body.extend_from_slice(&[0x04, 0x09, b'p', b'a', b'd']);
        let ends = captured(EV_DEVICE_FOUND, index, &body)
            && captured(EV_DISCOVERING, index, &[DISCOV_TYPE_BREDR, 0]);
        if let Some(prev) = previous {
            narf_filesystem::bluetooth::install_mgmt_event_sink(prev);
        }
        cleanup_mgmt();
        if !ok {
            return TestResult::Fail("a BR/EDR discovery did not report what it found");
        }
        if !asked || !ends {
            return TestResult::Fail("a BR/EDR discovery did not end with the names");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/mgmt", smoke_mgmt_bredr_discovery_ends);

    fn smoke_mgmt_device_flags() -> TestResult {
        let (_lt, index) = setup_controller(resolving_controller());
        let previous = narf_filesystem::bluetooth::install_mgmt_event_sink(capture_sink);
        let addr = [0x81, 0x82, 0x83, 0x84, 0x85, 0x86, ADDR_LE_PUBLIC];
        let set = |flags: u8| {
            let mut params = addr.to_vec();
            params.extend_from_slice(&[flags, 0x00, 0x00, 0x00]);
            handle(&mgmt_cmd(OP_SET_DEVICE_FLAGS, index, &params))
        };
        let unknown = handle(&mgmt_cmd(OP_GET_DEVICE_FLAGS, index, &addr));
        let mut ok = is_cmd_complete(&unknown, OP_GET_DEVICE_FLAGS, STATUS_INVALID_PARAMS);
        ok &= is_cmd_complete(&set(0x01), OP_SET_DEVICE_FLAGS, STATUS_INVALID_PARAMS);
        let done = set(0x06);
        ok &= is_cmd_complete(&done, OP_SET_DEVICE_FLAGS, STATUS_SUCCESS) && done[0][9..] == addr;
        let mut body = addr.to_vec();
        body.extend_from_slice(&[0x06, 0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00]);
        ok &= captured(EV_DEVICE_FLAGS_CHANGED, index, &body);
        let known = handle(&mgmt_cmd(OP_GET_DEVICE_FLAGS, index, &addr));
        ok &= is_cmd_complete(&known, OP_GET_DEVICE_FLAGS, STATUS_SUCCESS) && known[0][9..] == body;
        if let Some(prev) = previous {
            narf_filesystem::bluetooth::install_mgmt_event_sink(prev);
        }
        cleanup_mgmt();
        if !ok {
            return TestResult::Fail("SET_DEVICE_FLAGS or GET_DEVICE_FLAGS answered wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/mgmt", smoke_mgmt_device_flags);

    fn smoke_mgmt_limited_discovery_filters_found() -> TestResult {
        let (lt, index) = setup_controller(controller::ControllerInfo::default());
        let previous = narf_filesystem::bluetooth::install_mgmt_event_sink(capture_sink);
        let powered = power_on(&lt, index, &[0u8; 248], &[0u8; 3], false, false);
        let start = handle(&mgmt_cmd(
            OP_START_LIMITED_DISCOVERY,
            index,
            &[DISCOV_TYPE_LE],
        ));
        let start_ok = is_cmd_complete(&start, OP_START_LIMITED_DISCOVERY, STATUS_SUCCESS)
            && start[0][9] == DISCOV_TYPE_LE;
        lt.enqueue_event(cc(op::HCI_LE_SET_SCAN_PARAMETERS, 0, &[]));
        let _ = crate::pump::pump_once(index as usize);
        lt.enqueue_event(cc(op::HCI_LE_SET_SCAN_ENABLE, 0, &[]));
        let _ = crate::pump::pump_once(index as usize);
        let other = [0x67; 6];
        let peer = [0x66, 0x55, 0x44, 0x33, 0x22, 0x11];
        CAPTURED.lock().clear();
        // General-discoverable Flags (0x06): filtered out. An advertisement
        // is looked at when the next device is heard.
        lt.enqueue_event(le_advertising_report_event(peer, &[0x02, 0x01, 0x06], -50));
        lt.enqueue_event(le_advertising_report_event(other, &[0x02, 0x01, 0x06], -50));
        let _ = crate::pump::pump_once(index as usize);
        let general_dropped = !CAPTURED
            .lock()
            .iter()
            .any(|e| e.len() >= 2 && u16::from_le_bytes([e[0], e[1]]) == EV_DEVICE_FOUND);
        // Limited-discoverable Flags (0x05): published.
        lt.enqueue_event(le_advertising_report_event(peer, &[0x02, 0x01, 0x05], -50));
        lt.enqueue_event(le_advertising_report_event(other, &[0x02, 0x01, 0x06], -50));
        let _ = crate::pump::pump_once(index as usize);
        let limited_found = CAPTURED
            .lock()
            .iter()
            .any(|e| e.len() >= 2 && u16::from_le_bytes([e[0], e[1]]) == EV_DEVICE_FOUND);
        let stop = handle(&mgmt_cmd(OP_STOP_DISCOVERY, index, &[DISCOV_TYPE_LE]));
        let stop_ok = is_cmd_complete(&stop, OP_STOP_DISCOVERY, STATUS_SUCCESS);
        if let Some(prev) = previous {
            narf_filesystem::bluetooth::install_mgmt_event_sink(prev);
        }
        cleanup_mgmt();
        if !powered || !start_ok {
            return TestResult::Fail("START_LIMITED_DISCOVERY did not start");
        }
        if !general_dropped || !limited_found {
            return TestResult::Fail("limited discovery DEVICE_FOUND filter wrong");
        }
        if !stop_ok {
            return TestResult::Fail("STOP_DISCOVERY after limited start failed");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/mgmt", smoke_mgmt_limited_discovery_filters_found);

    /// LE (Enhanced-less) Connection Complete with an explicit
    /// status (§7.7.65.1): status 0x02 is what a cancelled create
    /// completes with (§7.8.13).
    fn le_conn_complete_status(status: u8, handle: u16, peer: [u8; 6]) -> Event {
        let mut params = alloc::vec![0x01, status];
        params.extend_from_slice(&handle.to_le_bytes());
        params.push(0x00); // role: Central
        params.push(0x00); // peer address type: public
        params.extend_from_slice(&peer);
        params.extend_from_slice(&0x0028u16.to_le_bytes());
        params.extend_from_slice(&0u16.to_le_bytes());
        params.extend_from_slice(&0x01F4u16.to_le_bytes());
        params.push(0x00);
        Event {
            code: EventCode::LeMeta as u8,
            params,
        }
    }

    /// The last HCI command the fixture controller received.
    fn last_sent(lt: &LoopbackTransport) -> Option<(u16, Vec<u8>)> {
        lt.sent_commands()
            .last()
            .map(|c| (c.opcode, c.params.clone()))
    }

    /// Whether a captured mgmt event `ev` carries `body` exactly.
    fn captured(ev: u16, index: u16, body: &[u8]) -> bool {
        CAPTURED.lock().iter().any(|e| {
            e.len() == 6 + body.len()
                && u16::from_le_bytes([e[0], e[1]]) == ev
                && u16::from_le_bytes([e[2], e[3]]) == index
                && e[6..] == *body
        })
    }

    /// ADD_DEVICE / REMOVE_DEVICE validation, mirroring Linux
    /// `add_device` / `remove_device`: every reply echoes the
    /// address, and what NARF cannot do yet is NOT_SUPPORTED.
    fn smoke_mgmt_add_remove_device_validation() -> TestResult {
        let (_lt, index) = setup_controller(controller::ControllerInfo::default());
        let add = |addr: [u8; 6], t: u8, action: u8| {
            let mut p = alloc::vec![];
            p.extend_from_slice(&addr);
            p.push(t);
            p.push(action);
            handle(&mgmt_cmd(OP_ADD_DEVICE, index, &p))
        };
        let echoes = |r: &[Vec<u8>], op: u16, status: u8, addr: [u8; 6], t: u8| {
            is_cmd_complete(r, op, status)
                && r[0].len() == 16
                && r[0][9..15] == addr
                && r[0][15] == t
        };
        let peer = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
        let rpa = [0x11, 0x22, 0x33, 0x44, 0x55, 0x46]; // top bits 01: resolvable
        let mut ok = echoes(
            &add([0; 6], 1, 2),
            OP_ADD_DEVICE,
            STATUS_INVALID_PARAMS,
            [0; 6],
            1,
        );
        ok &= echoes(
            &add(peer, 3, 2),
            OP_ADD_DEVICE,
            STATUS_INVALID_PARAMS,
            peer,
            3,
        );
        ok &= echoes(
            &add(peer, 1, 3),
            OP_ADD_DEVICE,
            STATUS_INVALID_PARAMS,
            peer,
            1,
        );
        ok &= echoes(
            &add(peer, 0, 2),
            OP_ADD_DEVICE,
            STATUS_INVALID_PARAMS,
            peer,
            0,
        );
        for status in [STATUS_SUCCESS, STATUS_FAILED] {
            ok &= echoes(&add(peer, 0, 1), OP_ADD_DEVICE, status, peer, 0);
        }
        ok &= echoes(
            &add(rpa, 2, 2),
            OP_ADD_DEVICE,
            STATUS_INVALID_PARAMS,
            rpa,
            2,
        );
        ok &= echoes(&add(peer, 1, 0), OP_ADD_DEVICE, STATUS_SUCCESS, peer, 1);
        ok &= echoes(&add(peer, 1, 1), OP_ADD_DEVICE, STATUS_SUCCESS, peer, 1);
        let actions: Vec<u8> = crate::autoconnect::targets(index as usize)
            .1
            .iter()
            .map(|t| t.action)
            .collect();
        ok &= actions == [crate::autoconnect::ACTION_DIRECT];
        let mut gone = peer.to_vec();
        gone.push(1);
        ok &= is_cmd_complete(
            &handle(&mgmt_cmd(OP_REMOVE_DEVICE, index, &gone)),
            OP_REMOVE_DEVICE,
            STATUS_SUCCESS,
        );
        ok &= is_cmd_status(
            &handle(&mgmt_cmd(OP_ADD_DEVICE, index, &peer)),
            OP_ADD_DEVICE,
            STATUS_INVALID_PARAMS,
        );
        ok &= is_cmd_status(
            &handle(&mgmt_cmd(OP_ADD_DEVICE, 0x00ff, &[1, 2, 3, 4, 5, 6, 1, 2])),
            OP_ADD_DEVICE,
            STATUS_INVALID_INDEX,
        );
        ok &= crate::autoconnect::targets(index as usize).1.is_empty();
        // A static random identity (top bits 11) is accepted.
        let static_rand = [0x01, 0x02, 0x03, 0x04, 0x05, 0xC6];
        ok &= echoes(
            &add(static_rand, 2, 2),
            OP_ADD_DEVICE,
            STATUS_SUCCESS,
            static_rand,
            2,
        );
        ok &= echoes(&add(peer, 1, 2), OP_ADD_DEVICE, STATUS_SUCCESS, peer, 1);
        ok &= crate::autoconnect::targets(index as usize).1.len() == 2;

        let remove = |addr: [u8; 6], t: u8| {
            let mut p = alloc::vec![];
            p.extend_from_slice(&addr);
            p.push(t);
            handle(&mgmt_cmd(OP_REMOVE_DEVICE, index, &p))
        };
        let other = [0x99, 0x22, 0x33, 0x44, 0x55, 0x66];
        ok &= echoes(
            &remove(other, 1),
            OP_REMOVE_DEVICE,
            STATUS_INVALID_PARAMS,
            other,
            1,
        );
        ok &= echoes(
            &remove([0; 6], 1),
            OP_REMOVE_DEVICE,
            STATUS_INVALID_PARAMS,
            [0; 6],
            1,
        );
        ok &= echoes(
            &remove(peer, 0),
            OP_REMOVE_DEVICE,
            STATUS_INVALID_PARAMS,
            peer,
            0,
        );
        ok &= echoes(&remove(peer, 1), OP_REMOVE_DEVICE, STATUS_SUCCESS, peer, 1);
        ok &= echoes(
            &remove(peer, 1),
            OP_REMOVE_DEVICE,
            STATUS_INVALID_PARAMS,
            peer,
            1,
        );
        ok &= echoes(
            &remove([0; 6], 0),
            OP_REMOVE_DEVICE,
            STATUS_SUCCESS,
            [0; 6],
            0,
        );
        ok &= crate::autoconnect::targets(index as usize).1.is_empty();
        // All three opcodes and both events are advertised.
        let cmds = handle(&mgmt_cmd(OP_READ_COMMANDS, MGMT_INDEX_NONE, &[]));
        let c = &cmds[0];
        let n_ops = u16::from_le_bytes([c[9], c[10]]) as usize;
        let n_evs = u16::from_le_bytes([c[11], c[12]]) as usize;
        let word = |i: usize| u16::from_le_bytes([c[13 + 2 * i], c[14 + 2 * i]]);
        for op in [OP_ADD_DEVICE, OP_REMOVE_DEVICE, OP_LOAD_CONN_PARAM] {
            ok &= (0..n_ops).any(|i| word(i) == op);
        }
        for ev in [EV_DEVICE_ADDED, EV_DEVICE_REMOVED] {
            ok &= (n_ops..n_ops + n_evs).any(|i| word(i) == ev);
        }
        cleanup_mgmt();
        if !ok {
            return TestResult::Fail("ADD_DEVICE / REMOVE_DEVICE validation wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/mgmt", smoke_mgmt_add_remove_device_validation);

    /// ADD_DEVICE action 0x02 end to end against the fixture
    /// controller: nothing while unpowered; on power-on the filter
    /// accept list is programmed and an accept-list LE Create
    /// Connection left pending; the link comes up; a disconnect
    /// re-arms the create without touching the list; a user
    /// discovery cancels the create and runs, and the create comes
    /// back when the scan stops; REMOVE_DEVICE cancels it for good.
    fn smoke_mgmt_add_device_auto_connect() -> TestResult {
        let (lt, index) = setup_controller(controller::ControllerInfo::default());
        let previous = narf_filesystem::bluetooth::install_mgmt_event_sink(capture_sink);
        let i = index as usize;
        let peer = [0x16, 0x15, 0x14, 0x13, 0x12, 0x11];
        let mut add = peer.to_vec();
        add.extend_from_slice(&[ADDR_LE_PUBLIC, 0x02]);
        let added = is_cmd_complete(
            &handle(&mgmt_cmd(OP_ADD_DEVICE, index, &add)),
            OP_ADD_DEVICE,
            STATUS_SUCCESS,
        ) && captured(EV_DEVICE_ADDED, index, &add);
        // Unpowered: no HCI at all.
        let before = lt.sent_commands().len();
        let _ = crate::pump::pump_once(i);
        let quiet_unpowered = lt.sent_commands().len() == before;

        let powered = power_on(&lt, index, &[0u8; 248], &[0u8; 3], false, false);
        let _ = crate::pump::pump_once(i);
        let mut entry = alloc::vec![0x00];
        entry.extend_from_slice(&peer);
        let step = |event: Event| {
            lt.enqueue_event(event);
            let _ = crate::pump::pump_once(i);
        };
        // The peer goes into the accept list, and a passive scan by that
        // list looks for it.
        let listed =
            last_sent(&lt) == Some((op::HCI_LE_ADD_DEVICE_TO_FILTER_ACCEPT_LIST, entry.clone()));
        step(cc(op::HCI_LE_ADD_DEVICE_TO_FILTER_ACCEPT_LIST, 0, &[]));
        let passive = alloc::vec![0x00, 0x60, 0x00, 0x30, 0x00, 0x00, 0x01];
        let set_up = last_sent(&lt) == Some((op::HCI_LE_SET_SCAN_PARAMETERS, passive.clone()));
        step(cc(op::HCI_LE_SET_SCAN_PARAMETERS, 0, &[]));
        let enable = (op::HCI_LE_SET_SCAN_ENABLE, alloc::vec![0x01, 0x01]);
        let disable = (op::HCI_LE_SET_SCAN_ENABLE, alloc::vec![0x00, 0x00]);
        let scans = last_sent(&lt) == Some(enable.clone());
        step(cc(op::HCI_LE_SET_SCAN_ENABLE, 0, &[]));

        // The peer is heard: the scan ends and it is called.
        step(le_advertising_report_event(peer, &[], -50));
        let heard = last_sent(&lt) == Some(disable.clone());
        step(cc(op::HCI_LE_SET_SCAN_ENABLE, 0, &[]));
        // §7.8.12: 0x0060/0x0060, no accept list, the peer, own address
        // public, Linux's default connection parameters.
        let mut create = alloc::vec![0x60, 0x00, 0x60, 0x00, 0x00];
        create.extend_from_slice(&entry);
        create.extend_from_slice(&[
            0x00, 0x18, 0x00, 0x28, 0x00, 0x00, 0x00, 0x2A, 0x00, 0x00, 0x00, 0x00, 0x00,
        ]);
        let called = last_sent(&lt) == Some((op::HCI_LE_CREATE_CONNECTION, create))
            && crate::pump::central_phase(i) == Some(crate::gap::CentralPhase::Connecting);
        step(command_status_event(op::HCI_LE_CREATE_CONNECTION, 0));
        let before = lt.sent_commands().len();
        step(le_conn_complete_status(0, 0x0040, peer));
        let connected = crate::pump::central_phase(i) == Some(crate::gap::CentralPhase::Connected)
            && crate::pump::connections(i).map(|c| c.len()) == Some(1)
            && !lt.sent_commands()[before..]
                .iter()
                .any(|c| c.opcode == op::HCI_LE_SET_SCAN_ENABLE);

        // Link loss: it is looked for again. The accept list still has it.
        step(disconnection_complete_event(0x0040));
        let again = last_sent(&lt) == Some((op::HCI_LE_SET_SCAN_PARAMETERS, passive.clone()));
        step(cc(op::HCI_LE_SET_SCAN_PARAMETERS, 0, &[]));
        step(cc(op::HCI_LE_SET_SCAN_ENABLE, 0, &[]));

        // A discovery gets the scanner, and gives it back.
        let start = handle(&mgmt_cmd(OP_START_DISCOVERY, index, &[DISCOV_TYPE_LE]));
        let interrupts = is_cmd_complete(&start, OP_START_DISCOVERY, STATUS_SUCCESS)
            && last_sent(&lt) == Some(disable.clone());
        step(cc(op::HCI_LE_SET_SCAN_ENABLE, 0, &[]));
        let active = last_sent(&lt)
            .is_some_and(|(o, p)| o == op::HCI_LE_SET_SCAN_PARAMETERS && p[0] == 0x01);
        step(cc(op::HCI_LE_SET_SCAN_PARAMETERS, 0, &[]));
        step(cc(op::HCI_LE_SET_SCAN_ENABLE, 0, &[]));
        let stop = handle(&mgmt_cmd(OP_STOP_DISCOVERY, index, &[DISCOV_TYPE_LE]));
        step(cc(op::HCI_LE_SET_SCAN_ENABLE, 0, &[]));
        let back = is_cmd_complete(&stop, OP_STOP_DISCOVERY, STATUS_SUCCESS)
            && last_sent(&lt) == Some((op::HCI_LE_SET_SCAN_PARAMETERS, passive));
        step(cc(op::HCI_LE_SET_SCAN_PARAMETERS, 0, &[]));
        step(cc(op::HCI_LE_SET_SCAN_ENABLE, 0, &[]));

        // REMOVE_DEVICE: nobody is looked for any more.
        CAPTURED.lock().clear();
        let removed = is_cmd_complete(
            &handle(&mgmt_cmd(OP_REMOVE_DEVICE, index, &add[..7])),
            OP_REMOVE_DEVICE,
            STATUS_SUCCESS,
        ) && captured(EV_DEVICE_REMOVED, index, &add[..7]);
        let _ = crate::pump::pump_once(i);
        let ended = last_sent(&lt) == Some(disable);
        let before = lt.sent_commands().len();
        step(cc(op::HCI_LE_SET_SCAN_ENABLE, 0, &[]));
        let idle = crate::pump::central_phase(i) == Some(crate::gap::CentralPhase::Idle)
            && lt.sent_commands().len() == before;

        if let Some(prev) = previous {
            narf_filesystem::bluetooth::install_mgmt_event_sink(prev);
        }
        cleanup_mgmt();
        if !added || !quiet_unpowered || !powered {
            return TestResult::Fail("ADD_DEVICE while unpowered was not stored quietly");
        }
        if !listed || !set_up || !scans {
            return TestResult::Fail("power-on did not start a scan by the accept list");
        }
        if !heard || !called || !connected {
            return TestResult::Fail("the peer was not called when it was heard");
        }
        if !again {
            return TestResult::Fail("the peer was not looked for after its link was lost");
        }
        if !interrupts || !active || !back {
            return TestResult::Fail("a discovery did not get the scanner or give it back");
        }
        if !removed || !ended || !idle {
            return TestResult::Fail("REMOVE_DEVICE did not end the scan");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/mgmt", smoke_mgmt_add_device_auto_connect);

    /// LOAD_CONN_PARAM: exact-length framing, bad entries skipped,
    /// and a single auto-connect peer's create carries its loaded
    /// parameters. Power-off cancels the create; power-on (a
    /// controller reset) reprograms the accept list from scratch.
    fn smoke_mgmt_load_conn_param_and_power_cycle() -> TestResult {
        let (lt, index) = setup_controller(controller::ControllerInfo::default());
        let i = index as usize;
        let peer = [0x26, 0x25, 0x24, 0x23, 0x22, 0x21];
        let entry = |addr: [u8; 6], t: u8, min: u16, max: u16, lat: u16, to: u16| {
            let mut e = addr.to_vec();
            e.push(t);
            for v in [min, max, lat, to] {
                e.extend_from_slice(&v.to_le_bytes());
            }
            e
        };
        let mut load = 3u16.to_le_bytes().to_vec();
        // Valid: 15..30 ms interval, latency 2, 2 s timeout.
        load.extend_from_slice(&entry(peer, ADDR_LE_PUBLIC, 0x000C, 0x0018, 2, 0x00C8));
        // BR/EDR and an inverted interval range: skipped.
        load.extend_from_slice(&entry([1; 6], ADDR_BREDR, 0x000C, 0x0018, 0, 0x00C8));
        load.extend_from_slice(&entry([2; 6], ADDR_LE_PUBLIC, 0x0018, 0x000C, 0, 0x00C8));
        let short = handle(&mgmt_cmd(
            OP_LOAD_CONN_PARAM,
            index,
            &load[..load.len() - 1],
        ));
        let mut ok = is_cmd_status(&short, OP_LOAD_CONN_PARAM, STATUS_INVALID_PARAMS);
        ok &= is_cmd_complete(
            &handle(&mgmt_cmd(OP_LOAD_CONN_PARAM, index, &load)),
            OP_LOAD_CONN_PARAM,
            STATUS_SUCCESS,
        );
        let mut key = [0u8; 7];
        key[1..].copy_from_slice(&peer);
        ok &= crate::autoconnect::params(i, &key).map(|p| p.latency) == Some(2);
        let mut key2 = [0u8; 7];
        key2[1..].copy_from_slice(&[2; 6]);
        ok &= crate::autoconnect::params(i, &key2).is_none();

        let mut add = peer.to_vec();
        add.extend_from_slice(&[ADDR_LE_PUBLIC, 0x02]);
        ok &= is_cmd_complete(
            &handle(&mgmt_cmd(OP_ADD_DEVICE, index, &add)),
            OP_ADD_DEVICE,
            STATUS_SUCCESS,
        );
        ok &= power_on(&lt, index, &[0u8; 248], &[0u8; 3], false, false);
        let _ = crate::pump::pump_once(i);
        for opcode in [
            op::HCI_LE_ADD_DEVICE_TO_FILTER_ACCEPT_LIST,
            op::HCI_LE_SET_SCAN_PARAMETERS,
            op::HCI_LE_SET_SCAN_ENABLE,
        ] {
            ok &= last_sent(&lt).map(|(o, _)| o) == Some(opcode);
            lt.enqueue_event(cc(opcode, 0, &[]));
            let _ = crate::pump::pump_once(i);
        }
        lt.enqueue_event(le_advertising_report_event(peer, &[], -50));
        let _ = crate::pump::pump_once(i);
        lt.enqueue_event(cc(op::HCI_LE_SET_SCAN_ENABLE, 0, &[]));
        let _ = crate::pump::pump_once(i);
        let create = last_sent(&lt);
        ok &= create.as_ref().is_some_and(|(o, p)| {
            *o == op::HCI_LE_CREATE_CONNECTION
                && p.len() == 25
                && p[13..21] == [0x0C, 0x00, 0x18, 0x00, 0x02, 0x00, 0xC8, 0x00]
        });

        // Power-off cancels; power-on fills the accept list anew.
        enqueue_power_off_cc(&lt);
        ok &= is_cmd_complete(
            &handle(&mgmt_cmd(OP_SET_POWERED, index, &[0])),
            OP_SET_POWERED,
            STATUS_SUCCESS,
        );
        ok &= lt
            .sent_commands()
            .iter()
            .rev()
            .take(2)
            .any(|c| c.opcode == op::HCI_LE_CREATE_CONNECTION_CANCEL);
        ok &= power_on(&lt, index, &[0u8; 248], &[0u8; 3], false, false);
        let _ = crate::pump::pump_once(i);
        ok &= last_sent(&lt).map(|(o, _)| o) == Some(op::HCI_LE_ADD_DEVICE_TO_FILTER_ACCEPT_LIST);
        ok &= crate::pump::central_phase(i) == Some(crate::gap::CentralPhase::Idle);
        cleanup_mgmt();
        if !ok {
            return TestResult::Fail("LOAD_CONN_PARAM or power-cycle auto-connect wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/mgmt", smoke_mgmt_load_conn_param_and_power_cycle);

    /// #815: GET_CONNECTIONS lists live pump connections;
    /// PAIR_DEVICE is async (Command Status now, Command Complete
    /// on terminal outcome) with the Linux error map; UNPAIR_DEVICE of
    /// a peer that is not paired is NOT_PAIRED, and one of a peer that
    /// is pairing ends that, and with disconnect=1 issues HCI
    /// Disconnect (issue #1527).
    fn smoke_mgmt_pair_unpair_and_get_connections() -> TestResult {
        let (lt, index) = setup_controller(controller::ControllerInfo::default());
        let previous = narf_filesystem::bluetooth::install_mgmt_event_sink(capture_sink);
        crate::pump::test_entropy::install_stream(0x0123_4567_89AB_CDEF);
        let peer6 = [0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5];
        let mut pair_params = [0u8; 8];
        pair_params[..6].copy_from_slice(&peer6);
        pair_params[6] = 0x01; // LE public
        pair_params[7] = 0x03; // NoInputNoOutput
        let np = handle(&mgmt_cmd(OP_PAIR_DEVICE, index, &pair_params));
        let np_ok = is_cmd_complete(&np, OP_PAIR_DEVICE, STATUS_NOT_POWERED)
            && np[0][9..] == pair_params[..7];
        let powered = power_on(&lt, index, &[0u8; 248], &[0u8; 3], false, false);
        let conns = handle(&mgmt_cmd(OP_GET_CONNECTIONS, index, &[]));
        let conns_empty = is_cmd_complete(&conns, OP_GET_CONNECTIONS, STATUS_SUCCESS)
            && u16::from_le_bytes([conns[0][9], conns[0][10]]) == 0;
        let nc = handle(&mgmt_cmd(OP_PAIR_DEVICE, index, &pair_params));
        // The answer comes when the pairing has ended: the peer is looked
        // for first.
        let nc_ok = nc.is_empty()
            && last_sent(&lt).map(|(o, _)| o) == Some(op::HCI_LE_ADD_DEVICE_TO_FILTER_ACCEPT_LIST);
        let mut bredr_params = pair_params;
        bredr_params[6] = 0x00;
        bredr_params[7] = 0x05; // not an IO capability
        let br = handle(&mgmt_cmd(OP_PAIR_DEVICE, index, &bredr_params));
        let br_ok = is_cmd_complete(&br, OP_PAIR_DEVICE, STATUS_INVALID_PARAMS);
        let mut mitm_params = pair_params;
        mitm_params[7] = 0x01; // DisplayYesNo
        let mitm = handle(&mgmt_cmd(OP_PAIR_DEVICE, index, &mitm_params));
        let gone = handle(&mgmt_cmd(OP_CANCEL_PAIR_DEVICE, index, &pair_params[..7]));
        let mitm_ok = is_cmd_complete(&mitm, OP_PAIR_DEVICE, STATUS_BUSY)
            && is_cmd_complete(&gone, OP_CANCEL_PAIR_DEVICE, STATUS_SUCCESS);
        let mut unpair_params = [0u8; 8];
        unpair_params[..6].copy_from_slice(&peer6);
        unpair_params[6] = 0x01;
        unpair_params[7] = 0x00;
        let un = handle(&mgmt_cmd(OP_UNPAIR_DEVICE, index, &unpair_params));
        let un_ok = is_cmd_complete(&un, OP_UNPAIR_DEVICE, STATUS_NOT_PAIRED);
        lt.enqueue_event(le_conn_complete_event(0x0040, peer6));
        let _ = crate::pump::pump_once(index as usize);
        let connected = crate::pump::connection_count(index as usize) == Some(1);
        let conns = handle(&mgmt_cmd(OP_GET_CONNECTIONS, index, &[]));
        let conns_one = is_cmd_complete(&conns, OP_GET_CONNECTIONS, STATUS_SUCCESS)
            && u16::from_le_bytes([conns[0][9], conns[0][10]]) == 1
            && conns[0][11..17] == peer6[..]
            && conns[0][17] == 0x01;
        CAPTURED.lock().clear();
        let pair = handle(&mgmt_cmd(OP_PAIR_DEVICE, index, &pair_params));
        let pair_ok = pair.is_empty();
        let pair2 = handle(&mgmt_cmd(OP_PAIR_DEVICE, index, &pair_params));
        let pair_busy = is_cmd_complete(&pair2, OP_PAIR_DEVICE, STATUS_BUSY);
        let mut unpair_disc = unpair_params;
        unpair_disc[7] = 0x01;
        let ud = handle(&mgmt_cmd(OP_UNPAIR_DEVICE, index, &unpair_disc));
        let ud_ok = is_cmd_complete(&ud, OP_UNPAIR_DEVICE, STATUS_SUCCESS)
            && lt
                .sent_commands()
                .last()
                .map(|c| c.opcode == op::HCI_DISCONNECT && c.params == [0x40, 0x00, 0x13])
                .unwrap_or(false);
        lt.enqueue_event(disconnection_complete_event(0x0040));
        let _ = crate::pump::pump_once(index as usize);
        let ended = CAPTURED.lock().iter().any(|e| {
            e.len() >= 16
                && u16::from_le_bytes([e[0], e[1]]) == EV_CMD_COMPLETE
                && u16::from_le_bytes([e[6], e[7]]) == OP_PAIR_DEVICE
                && e[8] == STATUS_AUTH_FAILED
                && e[9..15] == peer6[..]
                && e[15] == 0x01
        });
        crate::pump::test_entropy::clear();
        if let Some(prev) = previous {
            narf_filesystem::bluetooth::install_mgmt_event_sink(prev);
        }
        cleanup_mgmt();
        if !np_ok || !powered {
            return TestResult::Fail("PAIR_DEVICE power gating failed");
        }
        if !conns_empty || !nc_ok {
            return TestResult::Fail("PAIR_DEVICE without a connection did not look for the peer");
        }
        if !br_ok || !mitm_ok {
            return TestResult::Fail(
                "PAIR_DEVICE BR/EDR bad io_cap not INVALID_PARAMS / MITM io_cap not accepted",
            );
        }
        if !un_ok {
            return TestResult::Fail("UNPAIR_DEVICE of an unknown peer was not NOT_PAIRED");
        }
        if !connected || !conns_one {
            return TestResult::Fail("GET_CONNECTIONS did not list the live connection");
        }
        if !pair_ok || !pair_busy {
            return TestResult::Fail("PAIR_DEVICE did not start / was not BUSY on a repeat");
        }
        if !ud_ok {
            return TestResult::Fail(
                "UNPAIR_DEVICE disconnect=1 on a live connection did not issue HCI Disconnect + succeed",
            );
        }
        if !ended {
            return TestResult::Fail("PAIR_DEVICE did not complete AUTH_FAILED on UNPAIR_DEVICE");
        }
        TestResult::Pass
    }
    /// #818: SET_IO_CAPABILITY stores the controller's IO
    /// capability (default NoInputNoOutput), the user-confirm /
    /// passkey replies refuse cleanly with no parked session, and
    /// the BR/EDR-only / unimplemented replies are NOT_SUPPORTED
    /// rather than UNKNOWN_COMMAND.
    fn smoke_mgmt_io_capability_and_user_replies() -> TestResult {
        let (lt, index) = setup_controller(controller::ControllerInfo::default());
        // Default capability before any SET is NoInputNoOutput.
        if io_capability(index) != crate::smp::IoCapability::NoInputNoOutput as u8 {
            cleanup_mgmt();
            return TestResult::Fail("default IO capability is not NoInputNoOutput");
        }
        let set = handle(&mgmt_cmd(OP_SET_IO_CAPABILITY, index, &[0x04]));
        let set_ok = is_cmd_complete(&set, OP_SET_IO_CAPABILITY, STATUS_SUCCESS)
            && io_capability(index) == 0x04;
        let bad = handle(&mgmt_cmd(OP_SET_IO_CAPABILITY, index, &[0x05]));
        let bad_ok = is_cmd_status(&bad, OP_SET_IO_CAPABILITY, STATUS_INVALID_PARAMS);
        let empty = handle(&mgmt_cmd(OP_SET_IO_CAPABILITY, index, &[]));
        let empty_ok = is_cmd_status(&empty, OP_SET_IO_CAPABILITY, STATUS_INVALID_PARAMS);
        let powered = power_on(&lt, index, &[0u8; 248], &[0u8; 3], false, false);
        let peer6 = [0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5];
        let mut addr_params = [0u8; 7];
        addr_params[..6].copy_from_slice(&peer6);
        addr_params[6] = 0x01; // LE public
        let confirm = handle(&mgmt_cmd(OP_USER_CONFIRM_REPLY, index, &addr_params));
        let confirm_ok = is_cmd_status(&confirm, OP_USER_CONFIRM_REPLY, STATUS_NOT_CONNECTED);
        let confirm_neg = handle(&mgmt_cmd(OP_USER_CONFIRM_NEG_REPLY, index, &addr_params));
        let confirm_neg_ok = is_cmd_status(
            &confirm_neg,
            OP_USER_CONFIRM_NEG_REPLY,
            STATUS_NOT_CONNECTED,
        );
        let mut passkey_params = [0u8; 11];
        passkey_params[..7].copy_from_slice(&addr_params);
        passkey_params[7..11].copy_from_slice(&123456u32.to_le_bytes());
        let passkey = handle(&mgmt_cmd(OP_USER_PASSKEY_REPLY, index, &passkey_params));
        let passkey_ok = is_cmd_status(&passkey, OP_USER_PASSKEY_REPLY, STATUS_NOT_CONNECTED);
        let passkey_neg = handle(&mgmt_cmd(OP_USER_PASSKEY_NEG_REPLY, index, &addr_params));
        let passkey_neg_ok = is_cmd_status(
            &passkey_neg,
            OP_USER_PASSKEY_NEG_REPLY,
            STATUS_NOT_CONNECTED,
        );
        passkey_params[7..11].copy_from_slice(&1_000_000u32.to_le_bytes());
        let too_big = handle(&mgmt_cmd(OP_USER_PASSKEY_REPLY, index, &passkey_params));
        let too_big_ok = is_cmd_status(&too_big, OP_USER_PASSKEY_REPLY, STATUS_INVALID_PARAMS);
        let short = handle(&mgmt_cmd(OP_USER_PASSKEY_REPLY, index, &addr_params));
        let short_ok = is_cmd_status(&short, OP_USER_PASSKEY_REPLY, STATUS_INVALID_PARAMS);
        let mut pin_params = [0u8; 24];
        pin_params[..7].copy_from_slice(&addr_params);
        pin_params[7] = 4;
        let pin = handle(&mgmt_cmd(OP_PIN_CODE_REPLY, index, &pin_params));
        // PIN requests are BR/EDR-only: none is ever waiting for an
        // LE peer.
        let pin_ok = is_cmd_status(&pin, OP_PIN_CODE_REPLY, STATUS_NOT_CONNECTED);
        let pin_neg = handle(&mgmt_cmd(OP_PIN_CODE_NEG_REPLY, index, &addr_params));
        let pin_neg_ok = is_cmd_status(&pin_neg, OP_PIN_CODE_NEG_REPLY, STATUS_NOT_CONNECTED);
        lt.enqueue_event(cc(op::HCI_READ_LOCAL_OOB_DATA, 0x01, &[]));
        let oob = handle(&mgmt_cmd(OP_READ_LOCAL_OOB_DATA, index, &[]));
        let oob_ok = is_cmd_status(&oob, OP_READ_LOCAL_OOB_DATA, STATUS_NOT_SUPPORTED);
        // Power off: the user replies are power-gated.
        enqueue_power_off_cc(&lt);
        let off = handle(&mgmt_cmd(OP_SET_POWERED, index, &[0]));
        let off_ok = is_cmd_complete(&off, OP_SET_POWERED, STATUS_SUCCESS);
        let gated = handle(&mgmt_cmd(OP_USER_CONFIRM_REPLY, index, &addr_params));
        let gated_ok = is_cmd_status(&gated, OP_USER_CONFIRM_REPLY, STATUS_NOT_POWERED);
        cleanup_mgmt();
        if !set_ok || !bad_ok || !empty_ok || !powered {
            return TestResult::Fail("SET_IO_CAPABILITY store/validation failed");
        }
        if !confirm_ok || !confirm_neg_ok || !passkey_ok || !passkey_neg_ok {
            return TestResult::Fail("user reply with no parked session was not NOT_CONNECTED");
        }
        if !too_big_ok || !short_ok {
            return TestResult::Fail("USER_PASSKEY_REPLY validation failed");
        }
        if !pin_ok || !pin_neg_ok || !oob_ok {
            return TestResult::Fail(
                "LE PIN replies not NOT_CONNECTED / local OOB not NOT_SUPPORTED",
            );
        }
        if !off_ok || !gated_ok {
            return TestResult::Fail("user replies were not power-gated");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/mgmt", smoke_mgmt_io_capability_and_user_replies);

    /// Power-off ends the advertising instances that have a timeout, and no
    /// others.
    fn smoke_mgmt_power_off_ends_timed_instances() -> TestResult {
        let (lt, index, previous, mut ok) = bredr_fixture(false, false);
        for (id, timeout_s) in [(1u8, 0u16), (2, 30)] {
            let inst = AdvInstance {
                id,
                flags: 0,
                adv_data: Vec::new(),
                scan_rsp: Vec::new(),
                duration_s: 0,
                timeout_s,
                elapsed_s: 0,
            };
            ADV_INSTANCE.lock().entry(index).or_default().push(inst);
        }
        enqueue_power_off_cc(&lt);
        let off = handle(&mgmt_cmd(OP_SET_POWERED, index, &[0]));
        ok &= is_cmd_complete(&off, OP_SET_POWERED, STATUS_SUCCESS);
        let left = adv_instance_ids(index);
        let told: Vec<u8> = CAPTURED
            .lock()
            .iter()
            .filter(|e| e[..2] == EV_ADVERTISING_REMOVED.to_le_bytes())
            .map(|e| e[6])
            .collect();
        bredr_teardown(previous);
        if !ok || left != [1] || told != [2] {
            return TestResult::Fail("power-off did not end the timed instance alone");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/mgmt", smoke_mgmt_power_off_ends_timed_instances);

    /// ADD_REMOTE_OOB_DATA and REMOVE_REMOTE_OOB_DATA take and refuse what
    /// Linux `add_remote_oob_data` and `remove_remote_oob_data` do, and the
    /// controller's questions are answered with the data of a BR/EDR peer.
    fn smoke_mgmt_remote_oob_data() -> TestResult {
        use crate::smp::OobData;
        let (lt, index, previous, mut ok) = bredr_fixture(true, true);
        let bd = [0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5];
        // `[0 public, bd_addr]`, as the pump asks.
        let peer = le_peer_key(ADDR_LE_PUBLIC, &bd);
        let form = |kind: u8, p192: [u8; 2], p256: [u8; 2]| {
            let mut params = bd.to_vec();
            params.push(kind);
            for fill in p192.into_iter().chain(p256) {
                params.extend_from_slice(&[fill; 16]);
            }
            params
        };
        let add = |params: &[u8], status: u8| {
            let reply = handle(&mgmt_cmd(OP_ADD_REMOTE_OOB_DATA, index, params));
            is_cmd_complete(&reply, OP_ADD_REMOTE_OOB_DATA, status) && reply[0][9..] == params[..7]
        };
        let remove = |addr: [u8; 7], status: u8| {
            let reply = handle(&mgmt_cmd(OP_REMOVE_REMOTE_OOB_DATA, index, &addr));
            is_cmd_complete(&reply, OP_REMOVE_REMOTE_OOB_DATA, status)
        };
        // LE: the long form, without values for P-192.
        let le = form(ADDR_LE_PUBLIC, [0, 0], [0xAB, 0xCD]);
        let want = OobData {
            hash: [0xAB; 16],
            randomizer: [0xCD; 16],
        };
        ok &= add(&le, STATUS_SUCCESS) && remote_oob(index, &peer) == Some(want);
        ok &= add(&le[..39], STATUS_INVALID_PARAMS)
            && add(&form(ADDR_LE_PUBLIC, [1, 0], [2, 3]), STATUS_INVALID_PARAMS)
            && add(&form(0x03, [0, 0], [2, 3]), STATUS_INVALID_PARAMS);
        let odd = handle(&mgmt_cmd(OP_ADD_REMOTE_OOB_DATA, index, &le[..70]));
        ok &= is_cmd_status(&odd, OP_ADD_REMOTE_OOB_DATA, STATUS_INVALID_PARAMS);
        // BR/EDR: both forms.
        let bredr = form(ADDR_BREDR, [0x11, 0x22], [0x33, 0x44]);
        ok &= add(&bredr[..39], STATUS_SUCCESS) && bredr_present(index, &bd) == 1;
        ok &= add(&bredr, STATUS_SUCCESS) && bredr_present(index, &bd) == 1;
        let mut le_addr = [0u8; 7];
        le_addr.copy_from_slice(&le[..7]);
        ok &= remove(le_addr, STATUS_INVALID_PARAMS);
        let ask = || {
            feed(
                &lt,
                index,
                bredr_event(EventCode::RemoteOobDataRequest, &bd),
            )
        };
        ask();
        let short = sent_last(
            &lt,
            op::HCI_REMOTE_OOB_DATA_REQUEST_REPLY,
            &bd_then(&bd, &bredr[7..39]),
        );
        __test_set_secure_conn(index, crate::smp::SecureConnections::On);
        ok &= bredr_present(index, &bd) == 3;
        ask();
        let long = sent_last(
            &lt,
            op::HCI_REMOTE_OOB_EXTENDED_DATA_REQUEST_REPLY,
            &bd_then(&bd, &bredr[7..]),
        );
        __test_set_secure_conn(index, crate::smp::SecureConnections::Only);
        ok &= bredr_present(index, &bd) == 2;
        let mut bredr_info = [ADDR_BREDR; 7];
        bredr_info[..6].copy_from_slice(&bd);
        ok &= remove(bredr_info, STATUS_SUCCESS) && remove(bredr_info, STATUS_INVALID_PARAMS);
        ask();
        let none = sent_last(
            &lt,
            op::HCI_REMOTE_OOB_DATA_REQUEST_NEGATIVE_REPLY,
            &bd_then(&bd, &[]),
        );
        // The zero address takes those of LE too.
        ok &= remove([0; 7], STATUS_SUCCESS) && remote_oob(index, &peer).is_none();
        bredr_teardown(previous);
        if !ok {
            return TestResult::Fail("a command for remote OOB data was not answered as in Linux");
        }
        if !short || !long || !none {
            return TestResult::Fail("a Remote OOB Data Request was not answered from the data");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/mgmt", smoke_mgmt_remote_oob_data);

    /// READ_LOCAL_OOB_DATA and READ_LOCAL_OOB_EXT_DATA: what the controller
    /// makes for BR/EDR, and what this side makes for LE.
    fn smoke_mgmt_local_oob_data() -> TestResult {
        use crate::smp::SecureConnections;
        let (lt, index, previous, mut ok) = bredr_fixture(false, false);
        crate::pump::test_entropy::install_stream(0x0123_4567_89AB_CDEF);
        let _ = set_setting_bit(index, SETTING_SSP, true);
        let values: Vec<u8> = (1..=4u8).flat_map(|fill| [fill; 16]).collect();
        lt.enqueue_event(cc(op::HCI_READ_LOCAL_OOB_DATA, 0, &values[..32]));
        let read = handle(&mgmt_cmd(OP_READ_LOCAL_OOB_DATA, index, &[]));
        ok &= is_cmd_complete(&read, OP_READ_LOCAL_OOB_DATA, STATUS_SUCCESS)
            && read[0][9..] == values[..32];
        __test_set_secure_conn(index, SecureConnections::On);
        let extended = |kind: u8| handle(&mgmt_cmd(OP_READ_LOCAL_OOB_EXT_DATA, index, &[kind]));
        lt.enqueue_event(cc(op::HCI_READ_LOCAL_OOB_EXTENDED_DATA, 0, &values));
        let bredr = extended(0x01);
        // Type, length, class (5), then four records of 18.
        ok &= is_cmd_complete(&bredr, OP_READ_LOCAL_OOB_EXT_DATA, STATUS_SUCCESS)
            && bredr[0][9..12] == [0x01, 77, 0]
            && bredr[0].len() == 12 + 77
            && bredr[0][17..19] == [17, 0x0e]
            && bredr[0][19..35] == values[..16];
        let le = extended(0x06);
        // Address (9), role (3), hash and randomizer (18 each), flags (3).
        ok &= is_cmd_complete(&le, OP_READ_LOCAL_OOB_EXT_DATA, STATUS_SUCCESS)
            && le[0][9..12] == [0x06, 51, 0]
            && le[0][12..14] == [8, 0x1b]
            && le[0][14..20] == BREDR_OWN
            && le[0][24..26] == [17, 0x22];
        let held = local_oob(index).map(|local| local.data(&crate::pump::NarfSmpCrypto));
        ok &= held.is_some_and(|d| le[0][26..42] == d.hash && le[0][44..60] == d.randomizer);
        let told = CAPTURED
            .lock()
            .iter()
            .filter(|e| e[..2] == EV_LOCAL_OOB_DATA_UPDATED.to_le_bytes())
            .count();
        let bad = extended(0x07);
        ok &= is_cmd_complete(&bad, OP_READ_LOCAL_OOB_EXT_DATA, STATUS_INVALID_PARAMS)
            && bad[0][9..] == [0x07, 0, 0];
        crate::pump::test_entropy::clear();
        bredr_teardown(previous);
        if !ok || told != 2 {
            return TestResult::Fail("the local OOB data was not what a peer needs");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/mgmt", smoke_mgmt_local_oob_data);

    /// #1528: CANCEL_PAIR_DEVICE aborts an in-flight mgmt
    /// pairing — the pending PAIR_DEVICE completes with
    /// CANCELLED on the event sink and the cancel itself
    /// completes with SUCCESS echoing the addr_info — and a
    /// cancel with no pending pairing for that peer is
    /// INVALID_PARAMS (Command Status), as in the kernel.
    /// Fixture layout is from BlueZ `doc/mgmt-api.txt` (opcode
    /// 0x001a, params addr(6)+type(1), return addr(6)+type(1)),
    /// not from the implementation's constants.
    fn smoke_mgmt_cancel_pair_device() -> TestResult {
        let (lt, index) = setup_controller(controller::ControllerInfo::default());
        let previous = narf_filesystem::bluetooth::install_mgmt_event_sink(capture_sink);
        crate::pump::test_entropy::install_stream(0x0123_4567_89AB_CDEF);
        let peer6 = [0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5];
        // Fixture opcodes from mgmt-api.txt, not from the impl:
        // CANCEL_PAIR_DEVICE 0x001a, params addr(6) + type(1);
        // error code 0x10 Cancelled.
        const OP_CANCEL_PAIR_DEVICE: u16 = 0x001a;
        const STATUS_CANCELLED: u8 = 0x10;
        let mut cancel_params = [0u8; 7];
        cancel_params[..6].copy_from_slice(&peer6);
        cancel_params[6] = 0x01; // LE public
        let np = handle(&mgmt_cmd(OP_CANCEL_PAIR_DEVICE, index, &cancel_params));
        let np_ok = is_cmd_status(&np, OP_CANCEL_PAIR_DEVICE, STATUS_NOT_POWERED);
        let powered = power_on(&lt, index, &[0u8; 248], &[0u8; 3], false, false);
        // No pending pairing for this peer (or any peer) yet.
        let none = handle(&mgmt_cmd(OP_CANCEL_PAIR_DEVICE, index, &cancel_params));
        let none_ok = is_cmd_status(&none, OP_CANCEL_PAIR_DEVICE, STATUS_INVALID_PARAMS);
        let short = handle(&mgmt_cmd(OP_CANCEL_PAIR_DEVICE, index, &cancel_params[..6]));
        let short_ok = is_cmd_status(&short, OP_CANCEL_PAIR_DEVICE, STATUS_INVALID_PARAMS);
        let mut bad_type = cancel_params;
        bad_type[6] = 0x03;
        let bt = handle(&mgmt_cmd(OP_CANCEL_PAIR_DEVICE, index, &bad_type));
        let bt_ok = is_cmd_status(&bt, OP_CANCEL_PAIR_DEVICE, STATUS_INVALID_PARAMS);
        let mut bredr = cancel_params;
        bredr[6] = 0x00;
        let br = handle(&mgmt_cmd(OP_CANCEL_PAIR_DEVICE, index, &bredr));
        let br_ok = is_cmd_status(&br, OP_CANCEL_PAIR_DEVICE, STATUS_INVALID_PARAMS);
        let bad_index = handle(&mgmt_cmd(OP_CANCEL_PAIR_DEVICE, 0x00ff, &cancel_params));
        let bad_index_ok = is_cmd_status(&bad_index, OP_CANCEL_PAIR_DEVICE, STATUS_INVALID_INDEX);
        // 0x001a is advertised by READ_COMMANDS. The count is read
        // from the reply: every new opcode would break a pin.
        let cmds = handle(&mgmt_cmd(OP_READ_COMMANDS, MGMT_INDEX_NONE, &[]));
        let n_cmds = cmds
            .first()
            .filter(|c| c.len() >= 11)
            .map_or(0, |c| u16::from_le_bytes([c[9], c[10]]) as usize);
        let cmds_ok = cmds.len() == 1
            && n_cmds > 0
            && cmds[0].len() >= 13 + n_cmds * 2
            && (0..n_cmds).any(|i| {
                u16::from_le_bytes([cmds[0][13 + 2 * i], cmds[0][14 + 2 * i]])
                    == OP_CANCEL_PAIR_DEVICE
            });
        // Bring the peer's connection up, then start a pairing.
        lt.enqueue_event(le_conn_complete_event(0x0040, peer6));
        let _ = crate::pump::pump_once(index as usize);
        let connected = crate::pump::connection_count(index as usize) == Some(1);
        let mut pair_params = [0u8; 8];
        pair_params[..6].copy_from_slice(&peer6);
        pair_params[6] = 0x01; // LE public
        pair_params[7] = 0x03; // NoInputNoOutput
        CAPTURED.lock().clear();
        let pair = handle(&mgmt_cmd(OP_PAIR_DEVICE, index, &pair_params));
        let pair_ok = pair.is_empty();
        let pair2 = handle(&mgmt_cmd(OP_PAIR_DEVICE, index, &pair_params));
        let pair_busy = is_cmd_complete(&pair2, OP_PAIR_DEVICE, STATUS_BUSY);
        // Cancel the in-flight pairing: Command Complete SUCCESS
        // echoing addr(6) + type(1), and the pending PAIR_DEVICE
        // completes with CANCELLED on the event sink.
        let cancel = handle(&mgmt_cmd(OP_CANCEL_PAIR_DEVICE, index, &cancel_params));
        let cancel_ok = is_cmd_complete(&cancel, OP_CANCEL_PAIR_DEVICE, STATUS_SUCCESS)
            && cancel[0].len() >= 16
            && cancel[0][9..15] == peer6[..]
            && cancel[0][15] == 0x01;
        let cancelled = CAPTURED.lock().iter().any(|e| {
            e.len() >= 16
                && u16::from_le_bytes([e[0], e[1]]) == EV_CMD_COMPLETE
                && u16::from_le_bytes([e[6], e[7]]) == OP_PAIR_DEVICE
                && e[8] == STATUS_CANCELLED
                && e[9..15] == peer6[..]
                && e[15] == 0x01
        });
        // The pairing is gone: a second cancel has nothing to
        // cancel, and a fresh PAIR_DEVICE starts again.
        let cancel2 = handle(&mgmt_cmd(OP_CANCEL_PAIR_DEVICE, index, &cancel_params));
        let cancel2_ok = is_cmd_status(&cancel2, OP_CANCEL_PAIR_DEVICE, STATUS_INVALID_PARAMS);
        let pair3 = handle(&mgmt_cmd(OP_PAIR_DEVICE, index, &pair_params));
        let pair3_ok = pair3.is_empty();
        let cancel3 = handle(&mgmt_cmd(OP_CANCEL_PAIR_DEVICE, index, &cancel_params));
        let cancel3_ok = is_cmd_complete(&cancel3, OP_CANCEL_PAIR_DEVICE, STATUS_SUCCESS);
        crate::pump::test_entropy::clear();
        if let Some(prev) = previous {
            narf_filesystem::bluetooth::install_mgmt_event_sink(prev);
        }
        cleanup_mgmt();
        if !np_ok || !powered {
            return TestResult::Fail("CANCEL_PAIR_DEVICE power gating failed");
        }
        if !none_ok || !short_ok || !bt_ok || !br_ok || !bad_index_ok {
            return TestResult::Fail("CANCEL_PAIR_DEVICE validation failed");
        }
        if !cmds_ok {
            return TestResult::Fail("READ_COMMANDS does not advertise CANCEL_PAIR_DEVICE");
        }
        if !connected || !pair_ok || !pair_busy {
            return TestResult::Fail("PAIR_DEVICE async start / BUSY failed");
        }
        if !cancel_ok || !cancelled {
            return TestResult::Fail("CANCEL_PAIR_DEVICE did not cancel the pending pairing");
        }
        if !cancel2_ok {
            return TestResult::Fail("second CANCEL_PAIR_DEVICE was not INVALID_PARAMS");
        }
        if !pair3_ok || !cancel3_ok {
            return TestResult::Fail("pairing did not restart cleanly after cancel");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/mgmt", smoke_mgmt_cancel_pair_device);

    kernel_test_in!("bluetooth/mgmt", smoke_mgmt_pair_unpair_and_get_connections);

    /// Every refusal of PAIR_DEVICE and UNPAIR_DEVICE is a Command Complete
    /// with the address it is about, and the link to the same public
    /// address over the other transport is not taken for the peer's.
    /// PAIR_DEVICE for a peer without a link calls it and pairs once the
    /// link is up.
    fn smoke_mgmt_pair_device_calls_the_peer() -> TestResult {
        let (lt, index) = setup_controller(controller::ControllerInfo::default());
        let i = index as usize;
        crate::pump::test_entropy::install_stream(0x0123_4567_89AB_CDEF);
        let mut ok = power_on(&lt, index, &[0u8; 248], &[0u8; 3], false, false);
        let peer = [0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5];
        let mut params = peer.to_vec();
        params.extend_from_slice(&[ADDR_LE_PUBLIC, 0x03]);
        ok &= handle(&mgmt_cmd(OP_PAIR_DEVICE, index, &params)).is_empty();
        let step = |event: Event| {
            lt.enqueue_event(event);
            let _ = crate::pump::pump_once(i);
        };
        step(cc(op::HCI_LE_ADD_DEVICE_TO_FILTER_ACCEPT_LIST, 0, &[]));
        step(cc(op::HCI_LE_SET_SCAN_PARAMETERS, 0, &[]));
        step(cc(op::HCI_LE_SET_SCAN_ENABLE, 0, &[]));
        step(le_advertising_report_event(peer, &[], -50));
        step(cc(op::HCI_LE_SET_SCAN_ENABLE, 0, &[]));
        ok &= last_sent(&lt)
            .is_some_and(|(o, p)| o == op::HCI_LE_CREATE_CONNECTION && p[6..12] == peer);
        step(command_status_event(op::HCI_LE_CREATE_CONNECTION, 0));
        step(le_conn_complete_status(0, 0x0040, peer));
        // Only a pairing that is under way can be cancelled over a link. The
        // keys of the peer go with it, and the link that was made for it.
        let bond = crate::bond_store::Bond {
            peer_addr: le_peer_key(ADDR_LE_PUBLIC, &peer),
            role: KeyRole::Both,
            ltk: [0x5C; 16],
            ediv: 0,
            rand: [0; 8],
            key_size: 16,
            authenticated: false,
            debug: false,
            bonding: true,
            peer_irk: None,
            peer_identity_addr: None,
            peer_csrk: None,
        };
        let key = bond.peer_addr;
        let _ = crate::pump::store_bond(i, bond);
        ok &= crate::autoconnect::is_known(i, &key);
        let cancel = handle(&mgmt_cmd(OP_CANCEL_PAIR_DEVICE, index, &params[..7]));
        let pairs = is_cmd_complete(&cancel, OP_CANCEL_PAIR_DEVICE, STATUS_SUCCESS);
        let link_ends =
            last_sent(&lt).is_some_and(|(o, p)| o == op::HCI_DISCONNECT && p == [0x40, 0x00, 0x13]);
        let keys_gone = crate::pump::has_bond(i, &key) == Some(false);
        crate::pump::test_entropy::clear();
        cleanup_mgmt();
        if !ok {
            return TestResult::Fail("PAIR_DEVICE did not call the peer");
        }
        if !pairs {
            return TestResult::Fail("PAIR_DEVICE did not pair once the link was up");
        }
        if !link_ends || !keys_gone {
            return TestResult::Fail("CANCEL_PAIR_DEVICE left the link or the keys of the peer");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/mgmt", smoke_mgmt_pair_device_calls_the_peer);

    /// UNPAIR_DEVICE leaves what is known of a peer that is linked until the
    /// link ends, or for good when the two pair again (Linux
    /// `HCI_CONN_PARAM_REMOVAL_PEND`). A PAIR_DEVICE for a blocked peer that
    /// has no link waits.
    fn smoke_mgmt_unpair_and_the_parameters() -> TestResult {
        let (lt, index) = setup_controller(controller::ControllerInfo::default());
        let i = index as usize;
        crate::pump::test_entropy::install_stream(0x0123_4567_89AB_CDEF);
        let mut ok = power_on(&lt, index, &[0u8; 248], &[0u8; 3], false, false);
        let peer = [0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5];
        let key = le_peer_key(ADDR_LE_PUBLIC, &peer);
        let with = |last: u8| {
            let mut params = peer.to_vec();
            params.extend_from_slice(&[ADDR_LE_PUBLIC, last]);
            params
        };
        for again in [false, true] {
            lt.enqueue_event(le_conn_complete_event(0x0040, peer));
            let _ = crate::pump::pump_once(i);
            ok &= handle(&mgmt_cmd(OP_PAIR_DEVICE, index, &with(0x03))).is_empty();
            let unpaired = handle(&mgmt_cmd(OP_UNPAIR_DEVICE, index, &with(0)));
            ok &= is_cmd_complete(&unpaired, OP_UNPAIR_DEVICE, STATUS_SUCCESS)
                && crate::autoconnect::is_known(i, &key);
            if again {
                ok &= handle(&mgmt_cmd(OP_PAIR_DEVICE, index, &with(0x03))).is_empty();
                let cancel = handle(&mgmt_cmd(OP_CANCEL_PAIR_DEVICE, index, &with(0)[..7]));
                ok &= is_cmd_complete(&cancel, OP_CANCEL_PAIR_DEVICE, STATUS_SUCCESS);
            }
            lt.enqueue_event(disconnection_complete_event(0x0040));
            let _ = crate::pump::pump_once(i);
            ok &= crate::autoconnect::is_known(i, &key) == again;
        }
        let blocked = handle(&mgmt_cmd(OP_BLOCK_DEVICE, index, &with(0)[..7]));
        ok &= is_cmd_complete(&blocked, OP_BLOCK_DEVICE, STATUS_SUCCESS)
            && handle(&mgmt_cmd(OP_PAIR_DEVICE, index, &with(0x03))).is_empty();
        crate::pump::test_entropy::clear();
        cleanup_mgmt();
        if !ok {
            return TestResult::Fail("UNPAIR_DEVICE did not treat the parameters as the link");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/mgmt", smoke_mgmt_unpair_and_the_parameters);

    /// Power-off ends the links and says so, and what the controller answers
    /// to that does not disturb the next power-on.
    fn smoke_mgmt_power_off_ends_links() -> TestResult {
        let (lt, index) = setup_controller(controller::ControllerInfo::default());
        let previous = narf_filesystem::bluetooth::install_mgmt_event_sink(capture_sink);
        let i = index as usize;
        let mut ok = power_on(&lt, index, &[0u8; 248], &[0u8; 3], false, false);
        let peer = [0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5];
        feed(&lt, index, le_conn_complete_status(0, 0x0040, peer));
        ok &= crate::pump::connections(i).map(|c| c.len()) == Some(1);
        CAPTURED.lock().clear();
        enqueue_power_off_cc(&lt);
        let off = handle(&mgmt_cmd(OP_SET_POWERED, index, &[0]));
        ok &= is_cmd_complete(&off, OP_SET_POWERED, STATUS_SUCCESS);
        let ended = lt
            .sent_commands()
            .iter()
            .any(|c| c.opcode == op::HCI_DISCONNECT && c.params == [0x40, 0x00, 0x15])
            && crate::pump::connections(i).map(|c| c.len()) == Some(0);
        let mut body = peer.to_vec();
        // Ended by this side.
        body.extend_from_slice(&[ADDR_LE_PUBLIC, 0x02]);
        let told = captured(EV_DEVICE_DISCONNECTED, index, &body);
        lt.enqueue_event(command_status_event(op::HCI_DISCONNECT, 0));
        lt.enqueue_event(disconnection_complete_event(0x0040));
        let again = power_on(&lt, index, &[0u8; 248], &[0u8; 3], false, false);
        if let Some(prev) = previous {
            narf_filesystem::bluetooth::install_mgmt_event_sink(prev);
        }
        cleanup_mgmt();
        if !ok {
            return TestResult::Fail("the fixture did not power on, link and power off");
        }
        if !ended || !told {
            return TestResult::Fail("a link outlived the power-off or its end was not told");
        }
        if !again {
            return TestResult::Fail("leftover events made the power-on fail");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/mgmt", smoke_mgmt_power_off_ends_links);

    fn smoke_mgmt_pair_refusals_echo_the_address() -> TestResult {
        let own = [0x0F, 0x0E, 0x0D, 0x0C, 0x0B, 0x0A];
        let (lt, index) = setup_controller(controller::ControllerInfo {
            bd_addr: own,
            ..controller::ControllerInfo::default()
        });
        let ask = |opcode, addr: [u8; 6], kind, last| {
            let mut params = addr.to_vec();
            params.extend_from_slice(&[kind, last]);
            let r = handle(&mgmt_cmd(opcode, index, &params));
            let echoed = r.len() == 1 && r[0].len() == 16 && r[0][9..] == params[..7];
            let complete = echoed && u16::from_le_bytes([r[0][0], r[0][1]]) == EV_CMD_COMPLETE;
            complete.then(|| r[0][8])
        };
        let peer = [0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5];
        let mut ok = ask(OP_UNPAIR_DEVICE, peer, 0x01, 0) == Some(STATUS_NOT_POWERED)
            && power_on(&lt, index, &[0u8; 248], &[0u8; 3], false, false);
        for opcode in [OP_PAIR_DEVICE, OP_UNPAIR_DEVICE] {
            ok &= ask(opcode, peer, 0x03, 0) == Some(STATUS_INVALID_PARAMS);
            ok &= ask(opcode, peer, 0x01, 5) == Some(STATUS_INVALID_PARAMS);
        }
        ok &= ask(OP_PAIR_DEVICE, own, ADDR_BREDR, 3) == Some(STATUS_REJECTED);
        // A BR/EDR link to the address is none over LE.
        feed(&lt, index, bredr_conn_complete(0, 0x0029, &peer));
        let looked_for = ask(OP_PAIR_DEVICE, peer, ADDR_LE_PUBLIC, 3).is_none()
            && last_sent(&lt).map(|(o, _)| o) == Some(op::HCI_LE_ADD_DEVICE_TO_FILTER_ACCEPT_LIST);
        set_setting_bit(index, SETTING_BREDR, false);
        ok &= ask(OP_PAIR_DEVICE, peer, ADDR_BREDR, 3) == Some(STATUS_REJECTED);
        cleanup_mgmt();
        if !ok {
            return TestResult::Fail("a refusal did not echo the address with its status");
        }
        if !looked_for {
            return TestResult::Fail("a BR/EDR link was taken for the LE peer's");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/mgmt", smoke_mgmt_pair_refusals_echo_the_address);

    /// #1527: mgmt DISCONNECT tears a connection down by
    /// handle. The command is async: no immediate reply, HCI
    /// Disconnect (0x0406, handle + reason 0x13) on the wire, a
    /// second DISCONNECT while one is pending is BUSY, the
    /// Command Status alone does not complete it, and the
    /// Disconnection Complete publishes the Command Complete
    /// echoing the address. A later DISCONNECT for the now-gone
    /// peer is NOT_CONNECTED.
    fn smoke_mgmt_disconnect_by_handle() -> TestResult {
        let (lt, index) = setup_controller(controller::ControllerInfo::default());
        let previous = narf_filesystem::bluetooth::install_mgmt_event_sink(capture_sink);
        let powered = power_on(&lt, index, &[0u8; 248], &[0u8; 3], false, false);
        let peer6 = [0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5];
        let mut disc_params = [0u8; 7];
        disc_params[..6].copy_from_slice(&peer6);
        disc_params[6] = 0x01; // LE public
        lt.enqueue_event(le_conn_complete_event(0x0040, peer6));
        let _ = crate::pump::pump_once(index as usize);
        let connected = crate::pump::connection_count(index as usize) == Some(1);
        CAPTURED.lock().clear();
        let reply = handle(&mgmt_cmd(OP_DISCONNECT, index, &disc_params));
        let no_immediate_reply = reply.is_empty();
        let hci_sent = lt
            .sent_commands()
            .last()
            .map(|c| c.opcode == op::HCI_DISCONNECT && c.params == [0x40, 0x00, 0x13])
            .unwrap_or(false);
        // A second DISCONNECT waits for the first.
        let sent = lt.sent_commands().len();
        let second = handle(&mgmt_cmd(OP_DISCONNECT, index, &disc_params));
        let second_waits = second.is_empty() && lt.sent_commands().len() == sent;
        // The Command Status (accepted) does not complete it.
        lt.enqueue_event(command_status_event(op::HCI_DISCONNECT, 0x00));
        let _ = crate::pump::pump_once(index as usize);
        let still_pending = !CAPTURED.lock().iter().any(|e| {
            e.len() >= 8
                && u16::from_le_bytes([e[0], e[1]]) == EV_CMD_COMPLETE
                && u16::from_le_bytes([e[6], e[7]]) == OP_DISCONNECT
        }) && crate::pump::connection_count(index as usize) == Some(1);
        // The Disconnection Complete lands the Command Complete.
        lt.enqueue_event(disconnection_complete_event(0x0040));
        let _ = crate::pump::pump_once(index as usize);
        let completed = CAPTURED.lock().iter().any(|e| {
            e.len() >= 16
                && u16::from_le_bytes([e[0], e[1]]) == EV_CMD_COMPLETE
                && u16::from_le_bytes([e[6], e[7]]) == OP_DISCONNECT
                && e[8] == STATUS_SUCCESS
                && e[9..15] == peer6[..]
                && e[15] == 0x01
        });
        // The second one found no link by then.
        let answers: Vec<u8> = CAPTURED
            .lock()
            .iter()
            .filter(|e| e.len() >= 16 && e[6..8] == OP_DISCONNECT.to_le_bytes())
            .map(|e| e[8])
            .collect();
        let second_late = answers == [STATUS_SUCCESS, STATUS_DISCONNECTED];
        let gone = crate::pump::connection_count(index as usize) == Some(0);
        let conns = handle(&mgmt_cmd(OP_GET_CONNECTIONS, index, &[]));
        let conns_empty = is_cmd_complete(&conns, OP_GET_CONNECTIONS, STATUS_SUCCESS)
            && u16::from_le_bytes([conns[0][9], conns[0][10]]) == 0;
        let again = handle(&mgmt_cmd(OP_DISCONNECT, index, &disc_params));
        let nc_ok = is_cmd_complete(&again, OP_DISCONNECT, STATUS_DISCONNECTED)
            && again[0][9..15] == peer6[..]
            && again[0][15] == 0x01;
        if let Some(prev) = previous {
            narf_filesystem::bluetooth::install_mgmt_event_sink(prev);
        }
        cleanup_mgmt();
        if !powered || !connected {
            return TestResult::Fail("fixture connection did not come up");
        }
        if !no_immediate_reply || !hci_sent {
            return TestResult::Fail("DISCONNECT did not issue HCI Disconnect with no reply");
        }
        if !second_waits || !second_late {
            return TestResult::Fail("a second DISCONNECT did not wait for the end of the first");
        }
        if !still_pending {
            return TestResult::Fail("Command Status completed the pending DISCONNECT early");
        }
        if !completed || !gone || !conns_empty {
            return TestResult::Fail("Disconnection Complete did not land the disconnect");
        }
        if !nc_ok {
            return TestResult::Fail("DISCONNECT for a gone peer was not DISCONNECTED");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/mgmt", smoke_mgmt_disconnect_by_handle);

    /// #1527: DISCONNECT rejections are Command Completes
    /// echoing the address (Linux `disconnect()`): bad address
    /// type → INVALID_PARAMS, unpowered → NOT_POWERED, no
    /// connection → DISCONNECTED. A bad index / short params
    /// stay Command Status (the general mgmt rule). DISCONNECT
    /// is advertised in READ_COMMANDS.
    fn smoke_mgmt_disconnect_rejections() -> TestResult {
        let (lt, index) = setup_controller(controller::ControllerInfo::default());
        let peer6 = [0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5];
        let mut disc_params = [0u8; 7];
        disc_params[..6].copy_from_slice(&peer6);
        disc_params[6] = 0x01; // LE public

        // The reply echoes the address + type as passed, so the
        // expected type is a parameter: the bad-type case echoes
        // 0x03, the valid cases echo 0x01.
        let echo_ok = |r: &[Vec<u8>], t: u8| r[0][9..15] == peer6[..] && r[0][15] == t;
        let bad_idx = handle(&mgmt_cmd(OP_DISCONNECT, 0x00ff, &disc_params));
        let bad_idx_ok = is_cmd_status(&bad_idx, OP_DISCONNECT, STATUS_INVALID_INDEX);
        let short = handle(&mgmt_cmd(OP_DISCONNECT, index, &[0xA0, 0xA1, 0xA2]));
        let short_ok = is_cmd_status(&short, OP_DISCONNECT, STATUS_INVALID_PARAMS);
        let mut bad_type = disc_params;
        bad_type[6] = 0x03;
        let bt = handle(&mgmt_cmd(OP_DISCONNECT, index, &bad_type));
        let bt_ok =
            is_cmd_complete(&bt, OP_DISCONNECT, STATUS_INVALID_PARAMS) && echo_ok(&bt, 0x03);
        let np = handle(&mgmt_cmd(OP_DISCONNECT, index, &disc_params));
        let np_ok = is_cmd_complete(&np, OP_DISCONNECT, STATUS_NOT_POWERED) && echo_ok(&np, 0x01);
        let powered = power_on(&lt, index, &[0u8; 248], &[0u8; 3], false, false);
        let nc = handle(&mgmt_cmd(OP_DISCONNECT, index, &disc_params));
        let nc_ok = is_cmd_complete(&nc, OP_DISCONNECT, STATUS_DISCONNECTED) && echo_ok(&nc, 0x01);
        let cmds = handle(&mgmt_cmd(OP_READ_COMMANDS, MGMT_INDEX_NONE, &[]));
        let advertised = {
            let c = &cmds[0];
            let n = u16::from_le_bytes([c[9], c[10]]) as usize;
            (0..n).any(|i| u16::from_le_bytes([c[13 + 2 * i], c[14 + 2 * i]]) == OP_DISCONNECT)
        };
        cleanup_mgmt();
        if !bad_idx_ok || !short_ok {
            return TestResult::Fail("DISCONNECT bad index / short params was not CMD_STATUS");
        }
        if !bt_ok {
            return TestResult::Fail("DISCONNECT bad address type was not INVALID_PARAMS echo");
        }
        if !np_ok || !powered {
            return TestResult::Fail("DISCONNECT power gating failed");
        }
        if !nc_ok {
            return TestResult::Fail("DISCONNECT with no connection was not DISCONNECTED");
        }
        if !advertised {
            return TestResult::Fail("READ_COMMANDS does not advertise DISCONNECT");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/mgmt", smoke_mgmt_disconnect_rejections);

    /// A controller that refuses the HCI Disconnect, or reports that it
    /// failed, no longer decides about the link: the host is done with it and
    /// answers SUCCESS. The link that the controller has refused to end may be
    /// up on the air, and is not reported as down; one that it does not know,
    /// or has failed to end, is, with the reason that was given (Linux
    /// `hci_cs_disconnect`, `hci_abort_conn_sync`).
    fn smoke_mgmt_disconnect_refused_command_status() -> TestResult {
        let (lt, index) = setup_controller(controller::ControllerInfo::default());
        let previous = narf_filesystem::bluetooth::install_mgmt_event_sink(capture_sink);
        let mut ok = power_on(&lt, index, &[0u8; 248], &[0u8; 3], false, false);
        let peer = [0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, ADDR_LE_PUBLIC];
        let refused = command_status_event(op::HCI_DISCONNECT, 0x0c);
        let unknown = command_status_event(op::HCI_DISCONNECT, 0x02);
        let mut failed = disconnection_complete_event(0x0042);
        failed.params[0] = 0x0c;
        let mut down = Vec::new();
        for (handle_nr, answer) in [(0x0040, refused), (0x0041, unknown), (0x0042, failed)] {
            let peer6 = [0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5];
            lt.enqueue_event(le_conn_complete_event(handle_nr, peer6));
            let _ = crate::pump::pump_once(index as usize);
            CAPTURED.lock().clear();
            ok &= handle(&mgmt_cmd(OP_DISCONNECT, index, &peer)).is_empty();
            lt.enqueue_event(answer);
            let _ = crate::pump::pump_once(index as usize);
            let reason = CAPTURED
                .lock()
                .iter()
                .find(|e| e[..2] == EV_DEVICE_DISCONNECTED.to_le_bytes())
                .and_then(|e| e.last().copied());
            down.push(reason);
            ok &= CAPTURED.lock().iter().any(|e| {
                e.len() == 16
                    && e[6..8] == OP_DISCONNECT.to_le_bytes()
                    && e[8] == STATUS_SUCCESS
                    && e[9..] == peer
            }) && crate::pump::connection_count(index as usize) == Some(0);
        }
        if let Some(prev) = previous {
            narf_filesystem::bluetooth::install_mgmt_event_sink(prev);
        }
        cleanup_mgmt();
        if !ok {
            return TestResult::Fail("a disconnect that the controller refused kept the link");
        }
        // 0x03: ended by the remote host, as Linux reads the reason 0x13.
        if down != [None, Some(0x03), Some(0x03)] {
            return TestResult::Fail("the end of the link was not reported as Linux does");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "bluetooth/mgmt",
        smoke_mgmt_disconnect_refused_command_status
    );

    /// #815 (remainder tranche): SET_ADVERTISING issues the legacy
    /// advertising HCI sequence (parameters, data, scan response,
    /// enable) while powered, validates the value, rejects with
    /// LE off, records while unpowered and applies on power-on,
    /// and no-ops on a repeat of the same mode. Mode 0x01 with
    /// connectable off advertises non-connectable from a fresh
    /// non-resolvable random address.
    fn smoke_mgmt_set_advertising_issues_hci() -> TestResult {
        let mut name = [0u8; 248];
        name[..9].copy_from_slice(b"narf-mgmt");
        let info = controller::ControllerInfo {
            local_name: name,
            ..controller::ControllerInfo::default()
        };
        let (lt, index) = setup_controller(info);
        // Unpowered: recorded with no HCI.
        let sent_before = lt.sent_commands().len();
        let r = handle(&mgmt_cmd(OP_SET_ADVERTISING, index, &[0x02]));
        let recorded = is_cmd_complete(&r, OP_SET_ADVERTISING, STATUS_SUCCESS)
            && lt.sent_commands().len() == sent_before;
        // Power-on applies the recorded advertisement after the
        // base sequence: params, data, scan response, enable.
        enqueue_power_on_ccs(&lt, &name, &[0u8; 3], false, false);
        lt.enqueue_event(cc(op::HCI_LE_SET_ADVERTISING_PARAMETERS, 0, &[]));
        lt.enqueue_event(cc(op::HCI_LE_SET_ADVERTISING_DATA, 0, &[]));
        lt.enqueue_event(cc(op::HCI_LE_SET_SCAN_RESPONSE_DATA, 0, &[]));
        lt.enqueue_event(cc(op::HCI_LE_SET_ADVERTISING_ENABLE, 0, &[]));
        let r = handle(&mgmt_cmd(OP_SET_POWERED, index, &[1]));
        let powered = is_cmd_complete(&r, OP_SET_POWERED, STATUS_SUCCESS);
        let sent = lt.sent_commands();
        // Last four are the advertising sequence, in order.
        // Params: interval 0x0800/0x0800, ADV_IND, public, no
        // peer, channels 0x07, filter 0x00. Data: flags [0x02,
        // 0x01, 0x00] (discoverable off, BR/EDR on) + complete
        // name "narf-mgmt"; scan response empty; enable [0x01].
        // Significant length: flags AD (3) + name AD (2 + 9) = 14.
        let mut adv_params = [0u8; 32];
        adv_params[0] = 14;
        adv_params[1..4].copy_from_slice(&[0x02, 0x01, 0x00]);
        adv_params[4] = 0x0A;
        adv_params[5] = 0x09;
        adv_params[6..15].copy_from_slice(b"narf-mgmt");
        let want: [(u16, &[u8]); 4] = [
            (
                op::HCI_LE_SET_ADVERTISING_PARAMETERS,
                &[
                    0x00, 0x08, 0x00, 0x08, 0x00, 0x00, 0x00, 0, 0, 0, 0, 0, 0, 0x07, 0x00,
                ],
            ),
            (op::HCI_LE_SET_ADVERTISING_DATA, &adv_params),
            (op::HCI_LE_SET_SCAN_RESPONSE_DATA, &[0u8; 32]),
            (op::HCI_LE_SET_ADVERTISING_ENABLE, &[0x01]),
        ];
        let applied = sent.len() >= 4
            && sent[sent.len() - 4..]
                .iter()
                .zip(want.iter())
                .all(|(c, (o, p))| c.opcode == *o && c.params.as_slice() == *p);
        // Advertising bit set in READ_INFO.
        let info = handle(&mgmt_cmd(OP_READ_INFO, index, &[]));
        let bit_set = u32::from_le_bytes([info[0][22], info[0][23], info[0][24], info[0][25]])
            & SETTING_ADVERTISING
            != 0;
        // Repeat of the same mode issues no HCI.
        let sent_len = lt.sent_commands().len();
        let again = handle(&mgmt_cmd(OP_SET_ADVERTISING, index, &[0x02]));
        let no_op = is_cmd_complete(&again, OP_SET_ADVERTISING, STATUS_SUCCESS)
            && lt.sent_commands().len() == sent_len;
        // Bad value → INVALID_PARAMS.
        let bad = handle(&mgmt_cmd(OP_SET_ADVERTISING, index, &[0x03]));
        let bad_ok = is_cmd_status(&bad, OP_SET_ADVERTISING, STATUS_INVALID_PARAMS);
        // Disable → Set Advertise Enable [0x00] only.
        lt.enqueue_event(cc(op::HCI_LE_SET_ADVERTISING_ENABLE, 0, &[]));
        let off = handle(&mgmt_cmd(OP_SET_ADVERTISING, index, &[0x00]));
        let off_ok = is_cmd_complete(&off, OP_SET_ADVERTISING, STATUS_SUCCESS)
            && lt
                .sent_commands()
                .last()
                .map(|c| c.opcode == op::HCI_LE_SET_ADVERTISING_ENABLE && c.params == [0x00])
                .unwrap_or(false);
        // LE off → REJECTED (and SET_LE(0) with advertising off
        // issues only the LE host-support write).
        lt.enqueue_event(cc(op::HCI_WRITE_LE_HOST_SUPPORT, 0, &[]));
        let le_off = handle(&mgmt_cmd(OP_SET_LE, index, &[0]));
        let le_off_ok = is_cmd_complete(&le_off, OP_SET_LE, STATUS_SUCCESS);
        let rej = handle(&mgmt_cmd(OP_SET_ADVERTISING, index, &[0x02]));
        let rej_ok = is_cmd_status(&rej, OP_SET_ADVERTISING, STATUS_REJECTED);
        // LE back on, then mode 0x01 with connectable off:
        // non-connectable from a fresh non-resolvable random.
        lt.enqueue_event(cc(op::HCI_WRITE_LE_HOST_SUPPORT, 0, &[]));
        let _ = handle(&mgmt_cmd(OP_SET_LE, index, &[1]));
        lt.enqueue_event(cc(
            op::HCI_LE_RAND,
            0,
            &[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88],
        ));
        lt.enqueue_event(cc(op::HCI_LE_SET_RANDOM_ADDRESS, 0, &[]));
        lt.enqueue_event(cc(op::HCI_LE_SET_ADVERTISING_PARAMETERS, 0, &[]));
        lt.enqueue_event(cc(op::HCI_LE_SET_ADVERTISING_DATA, 0, &[]));
        lt.enqueue_event(cc(op::HCI_LE_SET_SCAN_RESPONSE_DATA, 0, &[]));
        lt.enqueue_event(cc(op::HCI_LE_SET_ADVERTISING_ENABLE, 0, &[]));
        let sent_len = lt.sent_commands().len();
        let nr = handle(&mgmt_cmd(OP_SET_ADVERTISING, index, &[0x01]));
        let nr_ok = is_cmd_complete(&nr, OP_SET_ADVERTISING, STATUS_SUCCESS);
        let nr_sent = lt.sent_commands();
        let nr_want: [(u16, &[u8]); 6] = [
            (op::HCI_LE_RAND, &[]),
            (
                op::HCI_LE_SET_RANDOM_ADDRESS,
                &[0x11, 0x22, 0x33, 0x44, 0x55, 0x26],
            ),
            (
                op::HCI_LE_SET_ADVERTISING_PARAMETERS,
                &[
                    0xA0, 0x00, 0xF0, 0x00, 0x02, 0x01, 0x00, 0, 0, 0, 0, 0, 0, 0x07, 0x00,
                ],
            ),
            (op::HCI_LE_SET_ADVERTISING_DATA, &adv_params),
            (op::HCI_LE_SET_SCAN_RESPONSE_DATA, &[0u8; 32]),
            (op::HCI_LE_SET_ADVERTISING_ENABLE, &[0x01]),
        ];
        let nr_seq = nr_sent.len() == sent_len + 6
            && nr_sent[sent_len..]
                .iter()
                .zip(nr_want.iter())
                .all(|(c, (o, p))| c.opcode == *o && c.params.as_slice() == *p);
        cleanup_mgmt();
        if !recorded {
            return TestResult::Fail("unpowered SET_ADVERTISING issued HCI instead of recording");
        }
        if !powered || !applied {
            return TestResult::Fail("power-on did not apply the recorded advertisement");
        }
        if !bit_set {
            return TestResult::Fail("READ_INFO did not show the ADVERTISING bit");
        }
        if !no_op {
            return TestResult::Fail("repeat SET_ADVERTISING issued HCI");
        }
        if !bad_ok {
            return TestResult::Fail("SET_ADVERTISING(0x03) was not INVALID_PARAMS");
        }
        if !off_ok {
            return TestResult::Fail("SET_ADVERTISING(0x00) did not disable advertising");
        }
        if !nr_ok || !nr_seq {
            return TestResult::Fail("SET_ADVERTISING(0x01) did not advertise from a fresh non-resolvable random address");
        }
        if !le_off_ok || !rej_ok {
            return TestResult::Fail("SET_ADVERTISING with LE off was not REJECTED");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/mgmt", smoke_mgmt_set_advertising_issues_hci);

    /// #4064 slice 1: READ_ADV_FEATURES / GET_ADV_SIZE_INFO report
    /// the honest legacy caps (31-byte payloads, supported managed
    /// flags, zero instances) with `tlv_data_max_len` math, and
    /// SET_APPEARANCE is carried in the legacy scan response —
    /// recorded while unpowered, re-rendered live while
    /// advertising.
    fn smoke_mgmt_adv_features_and_appearance() -> TestResult {
        let mut name = [0u8; 248];
        name[..9].copy_from_slice(b"narf-mgmt");
        let info = controller::ControllerInfo {
            local_name: name,
            ..controller::ControllerInfo::default()
        };
        let (lt, index) = setup_controller(info);
        // LE off: both read ops are NOT_SUPPORTED.
        let _ = handle(&mgmt_cmd(OP_SET_LE, index, &[0]));
        let r = handle(&mgmt_cmd(OP_READ_ADV_FEATURES, index, &[]));
        let le_off = is_cmd_status(&r, OP_READ_ADV_FEATURES, STATUS_NOT_SUPPORTED);
        let mut size_params = alloc::vec![1u8];
        size_params.extend_from_slice(&0u32.to_le_bytes());
        let r = handle(&mgmt_cmd(OP_GET_ADV_SIZE_INFO, index, &size_params));
        let le_off = le_off && is_cmd_status(&r, OP_GET_ADV_SIZE_INFO, STATUS_NOT_SUPPORTED);
        let _ = handle(&mgmt_cmd(OP_SET_LE, index, &[1]));
        // READ_ADV_FEATURES: flags, 31/31, registry capacity, none live.
        let r = handle(&mgmt_cmd(OP_READ_ADV_FEATURES, index, &[]));
        let features = is_cmd_complete(&r, OP_READ_ADV_FEATURES, STATUS_SUCCESS)
            && u32::from_le_bytes([r[0][9], r[0][10], r[0][11], r[0][12]]) == ADV_SUPPORTED_FLAGS
            && r[0][13] == 31
            && r[0][14] == 31
            && r[0][15] == crate::adv_instances::MAX_INSTANCES as u8
            && r[0][16] == 0
            && r[0].len() == 17;
        let bad = handle(&mgmt_cmd(OP_READ_ADV_FEATURES, 0x00ff, &[]));
        let bad_index = is_cmd_status(&bad, OP_READ_ADV_FEATURES, STATUS_INVALID_INDEX);
        // GET_ADV_SIZE_INFO: no flags → 31/31; every supported flag
        // → adv 31-3 (Flags record), scan 31-11 (name record for
        // "narf-mgmt") -4 (Appearance); TX power reserves 3 more.
        let size_info = |flags: u32| {
            let mut params = alloc::vec![1u8];
            params.extend_from_slice(&flags.to_le_bytes());
            let r = handle(&mgmt_cmd(OP_GET_ADV_SIZE_INFO, index, &params));
            is_cmd_complete(&r, OP_GET_ADV_SIZE_INFO, STATUS_SUCCESS)
                .then(|| (r[0][9], r[0][14], r[0][15]))
        };
        let sizes = size_info(0) == Some((1, 31, 31))
            && size_info(ADV_SUPPORTED_FLAGS) == Some((1, 28, 16))
            && size_info(ADV_FLAG_MANAGED_FLAGS | ADV_FLAG_TX_POWER) == Some((1, 25, 31));
        let short = handle(&mgmt_cmd(OP_GET_ADV_SIZE_INFO, index, &[1, 0]));
        let short_ok = is_cmd_status(&short, OP_GET_ADV_SIZE_INFO, STATUS_INVALID_PARAMS);
        // SET_APPEARANCE while unpowered records with no HCI; a
        // short parameter is INVALID_PARAMS.
        let sent_before = lt.sent_commands().len();
        let r = handle(&mgmt_cmd(
            OP_SET_APPEARANCE,
            index,
            &0x03c1u16.to_le_bytes(),
        ));
        let recorded = is_cmd_complete(&r, OP_SET_APPEARANCE, STATUS_SUCCESS)
            && lt.sent_commands().len() == sent_before
            && appearance(index) == 0x03c1;
        let short = handle(&mgmt_cmd(OP_SET_APPEARANCE, index, &[0x01]));
        let short_ok = short_ok && is_cmd_status(&short, OP_SET_APPEARANCE, STATUS_INVALID_PARAMS);
        // Power-on with recorded advertising: the scan response
        // carries the Appearance record (keyboard, 0x03c1).
        let _ = handle(&mgmt_cmd(OP_SET_ADVERTISING, index, &[0x02]));
        enqueue_power_on_ccs(&lt, &name, &[0u8; 3], false, false);
        lt.enqueue_event(cc(op::HCI_LE_SET_ADVERTISING_PARAMETERS, 0, &[]));
        lt.enqueue_event(cc(op::HCI_LE_SET_ADVERTISING_DATA, 0, &[]));
        lt.enqueue_event(cc(op::HCI_LE_SET_SCAN_RESPONSE_DATA, 0, &[]));
        lt.enqueue_event(cc(op::HCI_LE_SET_ADVERTISING_ENABLE, 0, &[]));
        let r = handle(&mgmt_cmd(OP_SET_POWERED, index, &[1]));
        let powered = is_cmd_complete(&r, OP_SET_POWERED, STATUS_SUCCESS);
        let mut scan_params = [0u8; 32];
        scan_params[0] = 4;
        scan_params[1..5].copy_from_slice(&[0x03, 0x19, 0xc1, 0x03]);
        let applied = lt
            .sent_commands()
            .iter()
            .any(|c| c.opcode == op::HCI_LE_SET_SCAN_RESPONSE_DATA && c.params == scan_params);
        // Live change re-renders the scan response at once, with the
        // advertisement taken off the air for it.
        lt.enqueue_event(cc(op::HCI_LE_SET_ADVERTISING_ENABLE, 0, &[]));
        lt.enqueue_event(cc(op::HCI_LE_SET_ADVERTISING_PARAMETERS, 0, &[]));
        lt.enqueue_event(cc(op::HCI_LE_SET_ADVERTISING_DATA, 0, &[]));
        lt.enqueue_event(cc(op::HCI_LE_SET_SCAN_RESPONSE_DATA, 0, &[]));
        lt.enqueue_event(cc(op::HCI_LE_SET_ADVERTISING_ENABLE, 0, &[]));
        let r = handle(&mgmt_cmd(
            OP_SET_APPEARANCE,
            index,
            &0x0080u16.to_le_bytes(),
        ));
        scan_params[3..5].copy_from_slice(&[0x80, 0x00]);
        let live = is_cmd_complete(&r, OP_SET_APPEARANCE, STATUS_SUCCESS)
            && lt
                .sent_commands()
                .last()
                .is_some_and(|c| c.opcode == op::HCI_LE_SET_ADVERTISING_ENABLE)
            && lt
                .sent_commands()
                .iter()
                .any(|c| c.opcode == op::HCI_LE_SET_SCAN_RESPONSE_DATA && c.params == scan_params);
        // READ_COMMANDS advertises the three new ops.
        let r = handle(&mgmt_cmd(OP_READ_COMMANDS, MGMT_INDEX_NONE, &[]));
        let listed = [
            OP_READ_ADV_FEATURES,
            OP_GET_ADV_SIZE_INFO,
            OP_SET_APPEARANCE,
        ]
        .iter()
        .all(|op| {
            r[0][13..]
                .windows(2)
                .any(|w| u16::from_le_bytes([w[0], w[1]]) == *op)
        });
        cleanup_mgmt();
        if !le_off {
            return TestResult::Fail("adv read ops with LE off not NOT_SUPPORTED");
        }
        if !features || !bad_index {
            return TestResult::Fail("READ_ADV_FEATURES reply shape mismatch");
        }
        if !sizes || !short_ok {
            return TestResult::Fail("GET_ADV_SIZE_INFO math mismatch");
        }
        if !recorded {
            return TestResult::Fail("unpowered SET_APPEARANCE not recorded silently");
        }
        if !powered || !applied {
            return TestResult::Fail("appearance not in power-on scan response");
        }
        if !live {
            return TestResult::Fail("live SET_APPEARANCE did not re-render scan response");
        }
        if !listed {
            return TestResult::Fail("READ_COMMANDS does not list the adv ops");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/mgmt", smoke_mgmt_adv_features_and_appearance);

    /// #4065: mgmt publishes BT activity to the coex contract —
    /// empty while unpowered (a recorded advertisement is not on
    /// the air), LE_ADVERTISING once powered with advertising on,
    /// and empty again after power-off, so wifi arbitration sees
    /// the live radio instead of a permanently idle snapshot.
    fn smoke_mgmt_coex_publish() -> TestResult {
        use crate::coex::{bt_activity, BtActivity};
        let (lt, index) = setup_controller(controller::ControllerInfo::default());
        let _ = handle(&mgmt_cmd(OP_SET_ADVERTISING, index, &[0x02]));
        let unpowered = bt_activity(index as usize).is_empty();
        enqueue_power_on_ccs(&lt, &[0u8; 248], &[0u8; 3], false, false);
        lt.enqueue_event(cc(op::HCI_LE_SET_ADVERTISING_PARAMETERS, 0, &[]));
        lt.enqueue_event(cc(op::HCI_LE_SET_ADVERTISING_DATA, 0, &[]));
        lt.enqueue_event(cc(op::HCI_LE_SET_SCAN_RESPONSE_DATA, 0, &[]));
        lt.enqueue_event(cc(op::HCI_LE_SET_ADVERTISING_ENABLE, 0, &[]));
        let r = handle(&mgmt_cmd(OP_SET_POWERED, index, &[1]));
        let advertising = is_cmd_complete(&r, OP_SET_POWERED, STATUS_SUCCESS)
            && bt_activity(index as usize).contains(BtActivity::LE_ADVERTISING);
        // Wifi on the shared band + a scan request defers to the
        // advertising radio; 5 GHz wifi proceeds.
        crate::coex::publish_wifi_activity(crate::coex::WifiActivity {
            channel_mhz: 2437,
            scanning: true,
            latency_tx: false,
        });
        let defer =
            crate::coex::decision_for(index as usize) == crate::coex::CoexDecision::DeferScan;
        lt.enqueue_event(cc(op::HCI_WRITE_SCAN_ENABLE, 0, &[]));
        let r = handle(&mgmt_cmd(OP_SET_POWERED, index, &[0]));
        let off = is_cmd_complete(&r, OP_SET_POWERED, STATUS_SUCCESS)
            && bt_activity(index as usize).is_empty();
        cleanup_mgmt();
        if !unpowered {
            return TestResult::Fail("unpowered controller published coex activity");
        }
        if !advertising {
            return TestResult::Fail("powered advertising not published to coex");
        }
        if !defer {
            return TestResult::Fail("coex decision did not defer wifi scan");
        }
        if !off {
            return TestResult::Fail("power-off did not clear coex activity");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/mgmt", smoke_mgmt_coex_publish);

    /// #4064 PHY slice: GET_PHY_CONFIGURATION derives supported
    /// PHYs from the LE feature bitmap (2M + Coded here), the
    /// default selection is every supported PHY, SET records
    /// while unpowered (no HCI), rejects empty/unknown/unsupported
    /// selections, and programs HCI_LE_Set_Default_PHY live once
    /// powered — including the recorded selection on power-on.
    fn smoke_mgmt_phy_configuration() -> TestResult {
        let info = controller::ControllerInfo {
            le_features: [0, 0x09, 0, 0, 0, 0, 0, 0],
            ..controller::ControllerInfo::default()
        };
        let (lt, index) = setup_controller(info);
        let all = MGMT_PHY_LE_1M | MGMT_PHY_LE_2M | MGMT_PHY_LE_CODED;
        let masks = |r: &Vec<Vec<u8>>| {
            (
                u32::from_le_bytes([r[0][9], r[0][10], r[0][11], r[0][12]]),
                u32::from_le_bytes([r[0][13], r[0][14], r[0][15], r[0][16]]),
                u32::from_le_bytes([r[0][17], r[0][18], r[0][19], r[0][20]]),
            )
        };
        let r = handle(&mgmt_cmd(OP_GET_PHY_CONFIGURATION, index, &[]));
        let initial = is_cmd_complete(&r, OP_GET_PHY_CONFIGURATION, STATUS_SUCCESS)
            && r[0].len() == 21
            && masks(&r) == (all, all, all);
        let bad = handle(&mgmt_cmd(OP_GET_PHY_CONFIGURATION, 0x00ff, &[]));
        let bad_index = is_cmd_status(&bad, OP_GET_PHY_CONFIGURATION, STATUS_INVALID_INDEX);
        // Invalid selections: empty, unknown bit, short params.
        let empty = handle(&mgmt_cmd(
            OP_SET_PHY_CONFIGURATION,
            index,
            &0u32.to_le_bytes(),
        ));
        let unknown = handle(&mgmt_cmd(
            OP_SET_PHY_CONFIGURATION,
            index,
            &(1u32 << 9).to_le_bytes(),
        ));
        let short = handle(&mgmt_cmd(OP_SET_PHY_CONFIGURATION, index, &[1, 0]));
        let invalid = is_cmd_status(&empty, OP_SET_PHY_CONFIGURATION, STATUS_INVALID_PARAMS)
            && is_cmd_status(&unknown, OP_SET_PHY_CONFIGURATION, STATUS_INVALID_PARAMS)
            && is_cmd_status(&short, OP_SET_PHY_CONFIGURATION, STATUS_INVALID_PARAMS);
        // Record 1M|2M while unpowered: no HCI, reply shows it.
        let sent_before = lt.sent_commands().len();
        let want = MGMT_PHY_LE_1M | MGMT_PHY_LE_2M;
        let r = handle(&mgmt_cmd(
            OP_SET_PHY_CONFIGURATION,
            index,
            &want.to_le_bytes(),
        ));
        let recorded = is_cmd_complete(&r, OP_SET_PHY_CONFIGURATION, STATUS_SUCCESS)
            && masks(&r) == (all, all, want)
            && lt.sent_commands().len() == sent_before;
        // Power-on re-programs the recorded selection.
        enqueue_power_on_ccs(&lt, &[0u8; 248], &[0u8; 3], false, false);
        lt.enqueue_event(cc(op::HCI_LE_SET_DEFAULT_PHY, 0, &[]));
        let r = handle(&mgmt_cmd(OP_SET_POWERED, index, &[1]));
        let powered = is_cmd_complete(&r, OP_SET_POWERED, STATUS_SUCCESS)
            && lt.sent_commands().iter().any(|c| {
                c.opcode == op::HCI_LE_SET_DEFAULT_PHY
                    && c.params.as_slice() == [0, want as u8, want as u8]
            });
        // Live SET to 1M only programs the controller at once.
        lt.enqueue_event(cc(op::HCI_LE_SET_DEFAULT_PHY, 0, &[]));
        let r = handle(&mgmt_cmd(
            OP_SET_PHY_CONFIGURATION,
            index,
            &MGMT_PHY_LE_1M.to_le_bytes(),
        ));
        let live = is_cmd_complete(&r, OP_SET_PHY_CONFIGURATION, STATUS_SUCCESS)
            && masks(&r) == (all, all, MGMT_PHY_LE_1M)
            && lt.sent_commands().last().is_some_and(|c| {
                c.opcode == op::HCI_LE_SET_DEFAULT_PHY && c.params.as_slice() == [0, 1, 1]
            });
        // LE off: both ops NOT_SUPPORTED.
        lt.enqueue_event(cc(op::HCI_WRITE_LE_HOST_SUPPORT, 0, &[]));
        let _ = handle(&mgmt_cmd(OP_SET_LE, index, &[0]));
        let r = handle(&mgmt_cmd(OP_GET_PHY_CONFIGURATION, index, &[]));
        let le_off = is_cmd_status(&r, OP_GET_PHY_CONFIGURATION, STATUS_NOT_SUPPORTED);
        // READ_COMMANDS advertises both ops.
        let r = handle(&mgmt_cmd(OP_READ_COMMANDS, MGMT_INDEX_NONE, &[]));
        let listed = [OP_GET_PHY_CONFIGURATION, OP_SET_PHY_CONFIGURATION]
            .iter()
            .all(|op| {
                r[0][13..]
                    .windows(2)
                    .any(|w| u16::from_le_bytes([w[0], w[1]]) == *op)
            });
        cleanup_mgmt();
        if !initial || !bad_index {
            return TestResult::Fail("GET_PHY_CONFIGURATION reply shape mismatch");
        }
        if !invalid {
            return TestResult::Fail("invalid PHY selection not INVALID_PARAMS");
        }
        if !recorded {
            return TestResult::Fail("unpowered SET_PHY not recorded silently");
        }
        if !powered {
            return TestResult::Fail("power-on did not re-program recorded PHY selection");
        }
        if !live {
            return TestResult::Fail("live SET_PHY did not program LE Set Default PHY");
        }
        if !le_off || !listed {
            return TestResult::Fail("PHY ops LE-off / READ_COMMANDS listing wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/mgmt", smoke_mgmt_phy_configuration);

    /// #4064 slice 2: ADD/REMOVE_ADVERTISING over the legacy set —
    /// recorded while unpowered, carried at power-on ahead of the
    /// global mode, updated in place, a second instance BUSY,
    /// removal re-applying the global data, clear-all and unknown
    /// instance semantics, READ_ADV_FEATURES listing the live ID.
    fn smoke_mgmt_add_remove_advertising() -> TestResult {
        let mut name = [0u8; 248];
        name[..9].copy_from_slice(b"narf-mgmt");
        let info = controller::ControllerInfo {
            local_name: name,
            ..controller::ControllerInfo::default()
        };
        let (lt, index) = setup_controller(info);
        let add = |id: u8, flags: u32, adv: &[u8], scan: &[u8]| {
            let mut params = alloc::vec![id];
            params.extend_from_slice(&flags.to_le_bytes());
            params.extend_from_slice(&0u16.to_le_bytes()); // duration
            params.extend_from_slice(&0u16.to_le_bytes()); // timeout
            params.push(adv.len() as u8);
            params.push(scan.len() as u8);
            params.extend_from_slice(adv);
            params.extend_from_slice(scan);
            handle(&mgmt_cmd(OP_ADD_ADVERTISING, index, &params))
        };
        // Instance 0, unsupported flags, oversized payload and a
        // nonzero duration are refused before anything records.
        let bad = is_cmd_status(
            &add(0, 0, &[], &[]),
            OP_ADD_ADVERTISING,
            STATUS_INVALID_PARAMS,
        ) && is_cmd_status(
            &add(1, ADV_FLAG_TX_POWER, &[], &[]),
            OP_ADD_ADVERTISING,
            STATUS_INVALID_PARAMS,
        ) && is_cmd_status(
            &add(1, 0, &[0u8; 32], &[]),
            OP_ADD_ADVERTISING,
            STATUS_INVALID_PARAMS,
        );
        let mut timed = alloc::vec![1u8];
        timed.extend_from_slice(&0u32.to_le_bytes());
        timed.extend_from_slice(&5u16.to_le_bytes());
        // Timeout 0, no advertising data, no scan response: the
        // 11-byte `mgmt_cp_add_advertising` header.
        timed.extend_from_slice(&[0, 0, 0, 0]);
        // A nonzero duration records and expires on tick (#4064).
        let timed_ok = is_cmd_complete(
            &handle(&mgmt_cmd(OP_ADD_ADVERTISING, index, &timed)),
            OP_ADD_ADVERTISING,
            STATUS_SUCCESS,
        ) && tick_advertising(index, 5) == alloc::vec![1]
            && adv_instance(index).is_none();
        // Record instance 1 while unpowered: no HCI, features list it.
        let sent_before = lt.sent_commands().len();
        let user_adv = [0x02, 0x01, 0x06];
        let r = add(
            1,
            ADV_FLAG_CONNECTABLE | ADV_FLAG_MANAGED_FLAGS | ADV_FLAG_LOCAL_NAME,
            &user_adv,
            &[],
        );
        let recorded = is_cmd_complete(&r, OP_ADD_ADVERTISING, STATUS_SUCCESS)
            && r[0][9] == 1
            && lt.sent_commands().len() == sent_before
            && adv_instance(index).is_some_and(|i| i.id == 1);
        let r = handle(&mgmt_cmd(OP_READ_ADV_FEATURES, index, &[]));
        let listed = is_cmd_complete(&r, OP_READ_ADV_FEATURES, STATUS_SUCCESS)
            && r[0][15] == crate::adv_instances::MAX_INSTANCES as u8
            && r[0][16] == 1
            && r[0][17] == 1
            && r[0].len() == 18;
        // A second instance records behind the first (legacy set
        // carries instance 1; rotation on removal/expiry), then
        // is removed again while unpowered.
        let busy = is_cmd_complete(&add(2, 0, &[], &[]), OP_ADD_ADVERTISING, STATUS_SUCCESS)
            && adv_instance_ids(index) == alloc::vec![1, 2]
            && is_cmd_complete(
                &handle(&mgmt_cmd(OP_REMOVE_ADVERTISING, index, &[2])),
                OP_REMOVE_ADVERTISING,
                STATUS_SUCCESS,
            )
            && adv_instance_ids(index) == alloc::vec![1];
        // Power-on carries the instance: Flags record + user data
        // in advertising data, Local Name in the scan response,
        // connectable type.
        enqueue_power_on_ccs(&lt, &name, &[0u8; 3], false, false);
        lt.enqueue_event(cc(op::HCI_LE_SET_ADVERTISING_PARAMETERS, 0, &[]));
        lt.enqueue_event(cc(op::HCI_LE_SET_ADVERTISING_DATA, 0, &[]));
        lt.enqueue_event(cc(op::HCI_LE_SET_SCAN_RESPONSE_DATA, 0, &[]));
        lt.enqueue_event(cc(op::HCI_LE_SET_ADVERTISING_ENABLE, 0, &[]));
        let r = handle(&mgmt_cmd(OP_SET_POWERED, index, &[1]));
        let powered = is_cmd_complete(&r, OP_SET_POWERED, STATUS_SUCCESS);
        let mut adv_params = [0u8; 32];
        adv_params[0] = 6;
        // Flags (BR/EDR not supported: BREDR on by default, so 0)
        // record, then the user bytes verbatim.
        adv_params[1..7].copy_from_slice(&[0x02, 0x01, 0x00, 0x02, 0x01, 0x06]);
        let carried =
            lt.sent_commands()
                .iter()
                .any(|c| c.opcode == op::HCI_LE_SET_ADVERTISING_DATA && c.params == adv_params)
                && lt.sent_commands().iter().any(|c| {
                    c.opcode == op::HCI_LE_SET_ADVERTISING_PARAMETERS && c.params[4] == 0x00
                });
        // Live update of the same instance re-applies at once.
        for op_code in [
            op::HCI_LE_SET_ADVERTISING_ENABLE,
            op::HCI_LE_SET_ADVERTISING_PARAMETERS,
            op::HCI_LE_SET_ADVERTISING_DATA,
            op::HCI_LE_SET_SCAN_RESPONSE_DATA,
            op::HCI_LE_SET_ADVERTISING_ENABLE,
        ] {
            lt.enqueue_event(cc(op_code, 0, &[]));
        }
        let r = add(
            1,
            ADV_FLAG_CONNECTABLE | ADV_FLAG_MANAGED_FLAGS,
            &[0x02, 0xff, 0x2a],
            &[],
        );
        adv_params[0] = 6;
        adv_params[1..7].copy_from_slice(&[0x02, 0x01, 0x00, 0x02, 0xff, 0x2a]);
        let updated = is_cmd_complete(&r, OP_ADD_ADVERTISING, STATUS_SUCCESS)
            && lt
                .sent_commands()
                .iter()
                .any(|c| c.opcode == op::HCI_LE_SET_ADVERTISING_DATA && c.params == adv_params);
        // Removing an unknown instance is INVALID_PARAMS; removing
        // the live one disables advertising (global mode is off).
        let unknown = is_cmd_status(
            &handle(&mgmt_cmd(OP_REMOVE_ADVERTISING, index, &[7])),
            OP_REMOVE_ADVERTISING,
            STATUS_INVALID_PARAMS,
        );
        lt.enqueue_event(cc(op::HCI_LE_SET_ADVERTISING_ENABLE, 0, &[]));
        let r = handle(&mgmt_cmd(OP_REMOVE_ADVERTISING, index, &[1]));
        let removed = is_cmd_complete(&r, OP_REMOVE_ADVERTISING, STATUS_SUCCESS)
            && r[0][9] == 1
            && adv_instance(index).is_none()
            && lt
                .sent_commands()
                .last()
                .is_some_and(|c| c.opcode == op::HCI_LE_SET_ADVERTISING_ENABLE && c.params == [0]);
        // Clear-all with none live still succeeds.
        let clear_all = is_cmd_complete(
            &handle(&mgmt_cmd(OP_REMOVE_ADVERTISING, index, &[0])),
            OP_REMOVE_ADVERTISING,
            STATUS_SUCCESS,
        );
        cleanup_mgmt();
        if !bad || !timed_ok {
            return TestResult::Fail("ADD_ADVERTISING validation mismatch");
        }
        if !recorded || !listed || !busy {
            return TestResult::Fail("instance record/features/multi-instance mismatch");
        }
        if !powered || !carried {
            return TestResult::Fail("instance not carried at power-on");
        }
        if !updated {
            return TestResult::Fail("live instance update not applied");
        }
        if !unknown || !removed || !clear_all {
            return TestResult::Fail("REMOVE_ADVERTISING semantics mismatch");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/mgmt", smoke_mgmt_add_remove_advertising);

    /// #815 (remainder tranche): SET_STATIC_ADDRESS validates the
    /// static-random shape and is rejected while powered;
    /// SET_PRIVACY records mode + local IRK and is rejected while
    /// powered; power-on programs the RPA (privacy wins over the
    /// static address) and the resolving list, and a later
    /// power-on with privacy off programs the static address.
    fn smoke_mgmt_static_address_and_privacy() -> TestResult {
        let (lt, index) = setup_controller(resolving_controller());
        // SET_STATIC_ADDRESS validation (unpowered).
        let bad_bits = handle(&mgmt_cmd(
            OP_SET_STATIC_ADDRESS,
            index,
            &[0x11, 0x22, 0x33, 0x44, 0x55, 0x01],
        ));
        let bad_bits_ok = is_cmd_status(&bad_bits, OP_SET_STATIC_ADDRESS, STATUS_INVALID_PARAMS);
        let bad_none = handle(&mgmt_cmd(OP_SET_STATIC_ADDRESS, index, &[0xff; 6]));
        let bad_none_ok = is_cmd_status(&bad_none, OP_SET_STATIC_ADDRESS, STATUS_INVALID_PARAMS);
        let static_addr = [0x11, 0x22, 0x33, 0x44, 0x55, 0xC1];
        let ok = handle(&mgmt_cmd(OP_SET_STATIC_ADDRESS, index, &static_addr));
        let static_ok = is_cmd_complete(&ok, OP_SET_STATIC_ADDRESS, STATUS_SUCCESS)
            && u32::from_le_bytes([ok[0][9], ok[0][10], ok[0][11], ok[0][12]])
                & SETTING_STATIC_ADDRESS
                != 0;
        // SET_PRIVACY validation (unpowered).
        let bad_len = handle(&mgmt_cmd(OP_SET_PRIVACY, index, &[0x01; 16]));
        let bad_len_ok = is_cmd_status(&bad_len, OP_SET_PRIVACY, STATUS_INVALID_PARAMS);
        let mut bad_val = [0u8; 17];
        bad_val[0] = 0x03;
        let bad_val_r = handle(&mgmt_cmd(OP_SET_PRIVACY, index, &bad_val));
        let bad_val_ok = is_cmd_status(&bad_val_r, OP_SET_PRIVACY, STATUS_INVALID_PARAMS);
        let mut priv_params = [0u8; 17];
        priv_params[0] = 0x01;
        priv_params[1..17].copy_from_slice(&[0xAA; 16]);
        let priv_ok_r = handle(&mgmt_cmd(OP_SET_PRIVACY, index, &priv_params));
        let priv_ok = is_cmd_complete(&priv_ok_r, OP_SET_PRIVACY, STATUS_SUCCESS)
            && u32::from_le_bytes([
                priv_ok_r[0][9],
                priv_ok_r[0][10],
                priv_ok_r[0][11],
                priv_ok_r[0][12],
            ]) & SETTING_PRIVACY
                != 0;
        // Power-on programs the RPA (privacy wins over static),
        // then this side's identity in the resolving list.
        crate::pump::test_entropy::install_stream(0x0123_4567_89AB_CDEF);
        enqueue_power_on_ccs(&lt, &[0u8; 248], &[0u8; 3], false, false);
        lt.enqueue_event(cc(op::HCI_LE_SET_EVENT_MASK, 0, &[]));
        lt.enqueue_event(cc(op::HCI_LE_SET_RANDOM_ADDRESS, 0, &[]));
        lt.enqueue_event(cc(op::HCI_LE_ADD_DEVICE_TO_RESOLVING_LIST, 0, &[]));
        // Power-on's base sequence comes first; the checks below are
        // about what follows it.
        let sent_len = lt.sent_commands().len() + POWER_ON_BASE_COMMANDS + 1;
        let r = handle(&mgmt_cmd(OP_SET_POWERED, index, &[1]));
        let powered = is_cmd_complete(&r, OP_SET_POWERED, STATUS_SUCCESS);
        crate::pump::test_entropy::clear();
        let sent = lt.sent_commands();
        let priv_seq = sent.len() == sent_len + 2
            && sets_private_address(&sent[sent_len], &[0xAA; 16])
            && sent[sent_len + 1].opcode == op::HCI_LE_ADD_DEVICE_TO_RESOLVING_LIST
            && sent[sent_len + 1].params[7..] == [0xAA; 32];
        // READ_INFO shows both bits while powered.
        let info = handle(&mgmt_cmd(OP_READ_INFO, index, &[]));
        let bits = u32::from_le_bytes([info[0][22], info[0][23], info[0][24], info[0][25]]);
        let bits_ok = bits & SETTING_PRIVACY != 0 && bits & SETTING_STATIC_ADDRESS != 0;
        // Powered: both commands are REJECTED.
        let priv_rej = handle(&mgmt_cmd(OP_SET_PRIVACY, index, &priv_params));
        let priv_rej_ok = is_cmd_status(&priv_rej, OP_SET_PRIVACY, STATUS_REJECTED);
        let static_rej = handle(&mgmt_cmd(OP_SET_STATIC_ADDRESS, index, &static_addr));
        let static_rej_ok = is_cmd_status(&static_rej, OP_SET_STATIC_ADDRESS, STATUS_REJECTED);
        // Power off, privacy off, power on: the static address is
        // programmed (no RPA, no resolving list).
        enqueue_power_off_cc(&lt);
        let _ = handle(&mgmt_cmd(OP_SET_POWERED, index, &[0]));
        let mut priv_off = [0u8; 17];
        priv_off[0] = 0x00;
        let po = handle(&mgmt_cmd(OP_SET_PRIVACY, index, &priv_off));
        let po_ok = is_cmd_complete(&po, OP_SET_PRIVACY, STATUS_SUCCESS)
            && u32::from_le_bytes([po[0][9], po[0][10], po[0][11], po[0][12]]) & SETTING_PRIVACY
                == 0;
        enqueue_power_on_ccs(&lt, &[0u8; 248], &[0u8; 3], false, false);
        lt.enqueue_event(cc(op::HCI_LE_SET_EVENT_MASK, 0, &[]));
        lt.enqueue_event(cc(op::HCI_LE_SET_RANDOM_ADDRESS, 0, &[]));
        // Power-on's base sequence comes first; the checks below are
        // about what follows it.
        let sent_len = lt.sent_commands().len() + POWER_ON_BASE_COMMANDS + 1;
        let r = handle(&mgmt_cmd(OP_SET_POWERED, index, &[1]));
        let powered2 = is_cmd_complete(&r, OP_SET_POWERED, STATUS_SUCCESS);
        let sent = lt.sent_commands();
        let static_seq = sent.len() == sent_len + 1
            && sent[sent_len].opcode == op::HCI_LE_SET_RANDOM_ADDRESS
            && sent[sent_len].params == static_addr;
        cleanup_mgmt();
        if !bad_bits_ok || !bad_none_ok {
            return TestResult::Fail("SET_STATIC_ADDRESS validation failed");
        }
        if !static_ok {
            return TestResult::Fail("SET_STATIC_ADDRESS did not set the STATIC_ADDRESS bit");
        }
        if !bad_len_ok || !bad_val_ok {
            return TestResult::Fail("SET_PRIVACY validation failed");
        }
        if !priv_ok {
            return TestResult::Fail("SET_PRIVACY did not set the PRIVACY bit");
        }
        if !powered || !priv_seq {
            return TestResult::Fail("power-on did not program the RPA + resolving list");
        }
        if !bits_ok {
            return TestResult::Fail("READ_INFO did not show PRIVACY + STATIC_ADDRESS");
        }
        if !priv_rej_ok || !static_rej_ok {
            return TestResult::Fail("powered SET_PRIVACY / SET_STATIC_ADDRESS was not REJECTED");
        }
        if !po_ok || !powered2 {
            return TestResult::Fail("SET_PRIVACY(0x00) / power-on with privacy off failed");
        }
        if !static_seq {
            return TestResult::Fail(
                "power-on with privacy off did not program the static address",
            );
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/mgmt", smoke_mgmt_static_address_and_privacy);

    /// An advertisement under a private address goes on under a new one when
    /// that has run out. With limited privacy it shows the identity address
    /// while this side is bondable and discoverable.
    fn smoke_mgmt_advertising_privacy() -> TestResult {
        let irk = [0xAA; 16];
        let (lt, index) = setup_controller(controller::ControllerInfo::default());
        crate::pump::test_entropy::install_stream(0x0123_4567_89AB_CDEF);
        let mut privacy = alloc::vec![PRIVACY_LIMITED];
        privacy.extend_from_slice(&irk);
        let _ = handle(&mgmt_cmd(OP_SET_PRIVACY, index, &privacy));
        enqueue_power_on_ccs(&lt, &[0u8; 248], &[0u8; 3], false, false);
        // This controller resolves no addresses, and is not asked to.
        lt.enqueue_event(cc(op::HCI_LE_SET_RANDOM_ADDRESS, 0, &[]));
        let r = handle(&mgmt_cmd(OP_SET_POWERED, index, &[1]));
        let powered = is_cmd_complete(&r, OP_SET_POWERED, STATUS_SUCCESS);
        // Each command below answered, and the Own_Address_Type (§7.8.5)
        // that the advertisement then has. One that is on the air stops
        // for it.
        let own_type = |opcode: u16, scan: bool, params: &[u8]| {
            if scan {
                lt.enqueue_event(cc(op::HCI_WRITE_SCAN_ENABLE, 0, &[]));
            }
            if identity::advertised(index).is_some() {
                lt.enqueue_event(cc(op::HCI_LE_SET_ADVERTISING_ENABLE, 0, &[]));
            }
            for opcode in [
                op::HCI_LE_SET_ADVERTISING_PARAMETERS,
                op::HCI_LE_SET_ADVERTISING_DATA,
                op::HCI_LE_SET_SCAN_RESPONSE_DATA,
                op::HCI_LE_SET_ADVERTISING_ENABLE,
            ] {
                lt.enqueue_event(cc(opcode, 0, &[]));
            }
            let r = handle(&mgmt_cmd(opcode, index, params));
            let done = is_cmd_complete(&r, opcode, STATUS_SUCCESS);
            lt.sent_commands()
                .iter()
                .rfind(|c| done && c.opcode == op::HCI_LE_SET_ADVERTISING_PARAMETERS)
                .and_then(|c| c.params.get(5).copied())
        };
        let hidden = own_type(OP_SET_ADVERTISING, false, &[2]) == Some(1);

        let before = lt.sent_commands().len();
        let _ = crate::pump::pump_once(index as usize);
        let quiet = lt.sent_commands().len() == before;
        let old = identity::last_own_rpa(index).map(|(rpa, _)| rpa.to_vec());
        identity::expire_own_rpa(index);
        let _ = crate::pump::pump_once(index as usize);
        let sent = lt.sent_commands();
        let changed = match &sent[before..] {
            [off, address, on] => {
                off.opcode == op::HCI_LE_SET_ADVERTISING_ENABLE
                    && off.params == [0]
                    && sets_private_address(address, &irk)
                    && Some(&address.params) != old.as_ref()
                    && on.opcode == op::HCI_LE_SET_ADVERTISING_ENABLE
                    && on.params == [1]
            }
            _ => false,
        };

        let still = own_type(OP_SET_CONNECTABLE, true, &[1]) == Some(1)
            && own_type(OP_SET_BONDABLE, false, &[1]) == Some(1);
        let shown = own_type(OP_SET_DISCOVERABLE, true, &[1, 0, 0]) == Some(0);
        // An advertisement under the identity has nothing to change.
        let before = lt.sent_commands().len();
        identity::expire_own_rpa(index);
        let _ = crate::pump::pump_once(index as usize);
        let rests = lt.sent_commands().len() == before;
        crate::pump::test_entropy::clear();
        cleanup_mgmt();
        if !powered || !hidden {
            return TestResult::Fail("the advertisement does not go out under a private address");
        }
        if !quiet || !changed || !rests {
            return TestResult::Fail(
                "the address did not change when it had run out, and only then",
            );
        }
        if !still || !shown {
            return TestResult::Fail(
                "limited privacy hid or showed the identity at the wrong time",
            );
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/mgmt", smoke_mgmt_advertising_privacy);

    /// #815 (remainder tranche): LOAD_LONG_TERM_KEYS validates
    /// length, skips invalid entries, and stores accepted LTKs as
    /// real bonds (visible via bond_count/has_bond, removable via
    /// UNPAIR_DEVICE); LOAD_IRKS validates the whole list first,
    /// replaces it, and programs the controller resolving list
    /// when powered with privacy on.
    fn smoke_mgmt_load_keys() -> TestResult {
        let (lt, index) = setup_controller(resolving_controller());
        // LOAD_LONG_TERM_KEYS: length must match the count.
        let short = handle(&mgmt_cmd(
            OP_LOAD_LONG_TERM_KEYS,
            index,
            &[0x01, 0x00, 0xAA],
        ));
        let short_ok = is_cmd_status(&short, OP_LOAD_LONG_TERM_KEYS, STATUS_INVALID_PARAMS);
        // One entry with an invalid address type (BR/EDR) is
        // skipped: success, no bond.
        let mut bad_entry = [0u8; 2 + 36];
        bad_entry[0] = 1;
        bad_entry[2 + 6] = 0x00; // type BR/EDR
        let bad = handle(&mgmt_cmd(OP_LOAD_LONG_TERM_KEYS, index, &bad_entry));
        let bad_ok = is_cmd_complete(&bad, OP_LOAD_LONG_TERM_KEYS, STATUS_SUCCESS)
            && crate::pump::bond_count(index as usize) == Some(0);
        // One valid entry (LE public, authenticated, ediv/rand).
        let peer6 = [0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5];
        let mut entry = [0u8; 2 + 36];
        entry[0] = 1;
        entry[2..8].copy_from_slice(&peer6);
        entry[2 + 6] = 0x01; // LE public
        entry[2 + 7] = 0x01; // authenticated
        entry[2 + 8] = 0x00; // master (initiator)
        entry[2 + 9] = 16; // encryption size
        entry[2 + 10..2 + 12].copy_from_slice(&0x1234u16.to_le_bytes());
        entry[2 + 12..2 + 20].copy_from_slice(&[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]);
        entry[2 + 20..2 + 36].copy_from_slice(&[0x5A; 16]);
        let good = handle(&mgmt_cmd(OP_LOAD_LONG_TERM_KEYS, index, &entry));
        let mut peer = [0u8; 7];
        peer[0] = 0;
        peer[1..7].copy_from_slice(&peer6);
        let loaded = is_cmd_complete(&good, OP_LOAD_LONG_TERM_KEYS, STATUS_SUCCESS)
            && crate::pump::bond_count(index as usize) == Some(1)
            && crate::pump::has_bond(index as usize, &peer) == Some(true);
        // A load replaces all keys. Debug key type 0x04 is skipped
        // (kernel skips it too).
        let mut dbg = entry;
        dbg[2 + 7] = 0x04;
        let _ = handle(&mgmt_cmd(OP_LOAD_LONG_TERM_KEYS, index, &dbg));
        let dbg_skipped = crate::pump::bond_count(index as usize) == Some(0);
        // A legacy key for the other side of the link is another key.
        let mut both = entry.to_vec();
        both[0] = 2;
        both.extend_from_slice(&entry[2..]);
        both[2 + 36 + 8] = 0x01;
        let _ = handle(&mgmt_cmd(OP_LOAD_LONG_TERM_KEYS, index, &both));
        let sides = crate::pump::bond_count(index as usize) == Some(2);
        let _ = handle(&mgmt_cmd(OP_LOAD_LONG_TERM_KEYS, index, &entry));
        let replaced = sides && crate::pump::bond_count(index as usize) == Some(1);
        // The loaded bond is a real bond: UNPAIR_DEVICE forgets it
        // (UNPAIR needs power).
        enqueue_power_on_ccs(&lt, &[0u8; 248], &[0u8; 3], false, false);
        lt.enqueue_event(cc(op::HCI_LE_SET_EVENT_MASK, 0, &[]));
        let on = handle(&mgmt_cmd(OP_SET_POWERED, index, &[1]));
        let powered = is_cmd_complete(&on, OP_SET_POWERED, STATUS_SUCCESS);
        let mut unpair_params = [0u8; 8];
        unpair_params[..6].copy_from_slice(&peer6);
        unpair_params[6] = 0x01;
        unpair_params[7] = 0x00;
        let un = handle(&mgmt_cmd(OP_UNPAIR_DEVICE, index, &unpair_params));
        let unpaired = is_cmd_complete(&un, OP_UNPAIR_DEVICE, STATUS_SUCCESS)
            && crate::pump::bond_count(index as usize) == Some(0);
        // LOAD_IRKS: one invalid entry fails the whole command.
        let mut irk_bad = [0u8; 2 + 23];
        irk_bad[0] = 1;
        irk_bad[2 + 6] = 0x00; // BR/EDR type → invalid
        let ib = handle(&mgmt_cmd(OP_LOAD_IRKS, index, &irk_bad));
        let ib_ok = is_cmd_status(&ib, OP_LOAD_IRKS, STATUS_INVALID_PARAMS);
        // Two valid entries (LE public + static LE random),
        // stored while powered with privacy off: no HCI.
        let mut irks = [0u8; 2 + 2 * 23];
        irks[0] = 2;
        irks[2..8].copy_from_slice(&peer6);
        irks[2 + 6] = 0x01;
        irks[2 + 7..2 + 23].copy_from_slice(&[0x11; 16]);
        let o2 = 2 + 23;
        irks[o2..o2 + 6].copy_from_slice(&[0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5]);
        irks[o2 + 6] = 0x02; // LE random, static bits set
        irks[o2 + 7..o2 + 23].copy_from_slice(&[0x22; 16]);
        let sent_len = lt.sent_commands().len();
        let ir = handle(&mgmt_cmd(OP_LOAD_IRKS, index, &irks));
        let ir_ok = is_cmd_complete(&ir, OP_LOAD_IRKS, STATUS_SUCCESS)
            && lt.sent_commands().len() == sent_len;
        // Power off, privacy on, power on: this side's own identity goes
        // into the resolving list after the RPA (Set Random Address).
        enqueue_power_off_cc(&lt);
        let _ = handle(&mgmt_cmd(OP_SET_POWERED, index, &[0]));
        let mut priv_params = [0u8; 17];
        priv_params[0] = 0x01;
        priv_params[1..17].copy_from_slice(&[0xAA; 16]);
        let _ = handle(&mgmt_cmd(OP_SET_PRIVACY, index, &priv_params));
        crate::pump::test_entropy::install_stream(0x0123_4567_89AB_CDEF);
        enqueue_power_on_ccs(&lt, &[0u8; 248], &[0u8; 3], false, false);
        lt.enqueue_event(cc(op::HCI_LE_SET_EVENT_MASK, 0, &[]));
        lt.enqueue_event(cc(op::HCI_LE_SET_RANDOM_ADDRESS, 0, &[]));
        lt.enqueue_event(cc(op::HCI_LE_ADD_DEVICE_TO_RESOLVING_LIST, 0, &[]));
        // Power-on's base sequence comes first; the checks below are
        // about what follows it.
        let sent_len = lt.sent_commands().len() + POWER_ON_BASE_COMMANDS + 1;
        let r = handle(&mgmt_cmd(OP_SET_POWERED, index, &[1]));
        crate::pump::test_entropy::clear();
        let powered2 = is_cmd_complete(&r, OP_SET_POWERED, STATUS_SUCCESS);
        let sent = lt.sent_commands();
        // The peers' keys go in when the peers are scanned for.
        let list_seq = sent.len() == sent_len + 2
            && sets_private_address(&sent[sent_len], &[0xAA; 16])
            && sent[sent_len + 1].opcode == op::HCI_LE_ADD_DEVICE_TO_RESOLVING_LIST
            && sent[sent_len + 1].params[7..] == [0xAA; 32];
        // While powered with privacy on, a LOAD_IRKS leaves the controller
        // alone too.
        let mut one_irk = [0u8; 2 + 23];
        one_irk[0] = 1;
        one_irk[2..8].copy_from_slice(&peer6);
        one_irk[2 + 6] = 0x01;
        one_irk[2 + 7..2 + 23].copy_from_slice(&[0x33; 16]);
        let sent_len = lt.sent_commands().len();
        let one = handle(&mgmt_cmd(OP_LOAD_IRKS, index, &one_irk));
        let live_ok = is_cmd_complete(&one, OP_LOAD_IRKS, STATUS_SUCCESS)
            && lt.sent_commands().len() == sent_len;
        cleanup_mgmt();
        if !short_ok || !bad_ok {
            return TestResult::Fail("LOAD_LONG_TERM_KEYS length / entry validation failed");
        }
        if !loaded {
            return TestResult::Fail("LOAD_LONG_TERM_KEYS did not store the bond");
        }
        if !dbg_skipped || !replaced {
            return TestResult::Fail("LOAD_LONG_TERM_KEYS debug/replace handling failed");
        }
        if !powered || !unpaired {
            return TestResult::Fail("loaded LTK bond was not removable via UNPAIR_DEVICE");
        }
        if !ib_ok {
            return TestResult::Fail("LOAD_IRKS with an invalid entry was not INVALID_PARAMS");
        }
        if !ir_ok {
            return TestResult::Fail("LOAD_IRKS (privacy off) issued HCI instead of storing");
        }
        if !powered2 || !list_seq {
            return TestResult::Fail(
                "power-on did not program the resolving list with this side's identity",
            );
        }
        if !live_ok {
            return TestResult::Fail(
                "LOAD_IRKS while powered+privacy issued HCI instead of storing",
            );
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/mgmt", smoke_mgmt_load_keys);

    /// An LE link comes and goes with an event each, under its peer's
    /// identity address, and so does a connect that fails, unless it was
    /// called off.
    fn smoke_mgmt_le_link_events() -> TestResult {
        let (lt, index) = setup_controller(controller::ControllerInfo::default());
        let previous = narf_filesystem::bluetooth::install_mgmt_event_sink(capture_sink);
        // The sample of Vol 3 Part H Appendix D.7.
        let key = [
            0x9B, 0x7D, 0x39, 0x0A, 0xA6, 0x10, 0x10, 0x34, 0x05, 0xAD, 0xC8, 0x57, 0xA3, 0x34,
            0x02, 0xEC,
        ];
        let known = [0, 0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5];
        identity::add(
            index,
            Irk {
                identity: known,
                key,
                rpa: [0; 6],
            },
        );
        let mut private = le_conn_complete_event(0x0040, [0xAA, 0xFB, 0x0D, 0x94, 0x81, 0x70]);
        private.params[5] = 0x01;
        lt.enqueue_event(private);
        let _ = crate::pump::pump_once(index as usize);
        let mut body = le_addr_info(&known).to_vec();
        let came = {
            let mut body = body.clone();
            body.extend_from_slice(&[0; 6]);
            captured(EV_DEVICE_CONNECTED, index, &body)
        };
        lt.enqueue_event(disconnection_complete_event(0x0040));
        let _ = crate::pump::pump_once(index as usize);
        body.push(0x03);
        let went = captured(EV_DEVICE_DISCONNECTED, index, &body);
        // An LE link that is encrypted without a bond has a key that nobody
        // vouched for, and no security once encryption stops.
        let mut levels = [false; 2];
        lt.enqueue_event(le_conn_complete_event(
            0x0041,
            [0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5],
        ));
        for (on, level) in [(1u8, [2, 1, 0, 1, 2]), (0, [1, 1, 0, 1, 0])] {
            CAPTURED.lock().clear();
            feed(
                &lt,
                index,
                Event {
                    code: EventCode::EncryptionChange as u8,
                    params: alloc::vec![0x00, 0x41, 0x00, on],
                },
            );
            let mut body = le_addr_info(&known).to_vec();
            body.extend_from_slice(&[8, 0, 0, 1]);
            body.extend_from_slice(&level);
            levels[usize::from(on)] = captured(EV_SECURITY_LEVEL_CHANGED, index, &body);
        }
        lt.enqueue_event(disconnection_complete_event(0x0041));
        let _ = crate::pump::pump_once(index as usize);
        // Unknown Connection Identifier follows a cancel; Connection Failed
        // to be Established is a failure.
        let failed = [0x02, 0x3E].map(|status| {
            CAPTURED.lock().clear();
            let mut addr = [0u8; 6];
            addr.copy_from_slice(&known[1..]);
            let calls = crate::pump::central_connect(
                index as usize,
                crate::gap::PeerAddressType::Public,
                addr,
            );
            let mut event = le_conn_complete_event(0, [0; 6]);
            event.params[1] = status;
            feed(&lt, index, event);
            let mut body = le_addr_info(&known).to_vec();
            body.push(STATUS_CONNECT_FAILED_TEST);
            calls.is_ok() && captured(EV_CONNECT_FAILED, index, &body)
        });
        if let Some(prev) = previous {
            narf_filesystem::bluetooth::install_mgmt_event_sink(prev);
        }
        cleanup_mgmt();
        if !came || !went {
            return TestResult::Fail("an LE link was not reported under its peer's identity");
        }
        if levels != [true, true] {
            return TestResult::Fail("the security of an LE link was not reported");
        }
        if failed != [false, true] {
            return TestResult::Fail("a connect that failed, and only that, is to be reported");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/mgmt", smoke_mgmt_le_link_events);

    /// SET_BLOCKED_KEYS takes a list whose length matches its count, in
    /// place of the one before. A blocked key is neither loaded nor used.
    fn smoke_mgmt_set_blocked_keys() -> TestResult {
        let (_lt, index) = setup_controller(controller::ControllerInfo::default());
        let mut blocked = alloc::vec![2u8, 0, 0x00];
        blocked.extend_from_slice(&[0x5A; 16]);
        blocked.push(0x01);
        blocked.extend_from_slice(&[0x5B; 16]);
        let short = handle(&mgmt_cmd(OP_SET_BLOCKED_KEYS, index, &blocked[..35]));
        let refused = is_cmd_status(&short, OP_SET_BLOCKED_KEYS, STATUS_INVALID_PARAMS);
        let r = handle(&mgmt_cmd(OP_SET_BLOCKED_KEYS, index, &blocked));
        let taken = is_cmd_complete(&r, OP_SET_BLOCKED_KEYS, STATUS_SUCCESS);

        // The same value as a link key and as an LTK: each is blocked as
        // what it was listed as.
        let bd = [0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5];
        let ltk_loads = |value: u8| {
            let mut entry = [0u8; 2 + 36];
            entry[0] = 1;
            entry[2..8].copy_from_slice(&bd);
            entry[2 + 6] = ADDR_LE_PUBLIC;
            entry[2 + 7] = 0x02;
            entry[2 + 9] = 16;
            entry[2 + 20..].copy_from_slice(&[value; 16]);
            let _ = handle(&mgmt_cmd(OP_LOAD_LONG_TERM_KEYS, index, &entry));
            crate::pump::bond_count(index as usize) == Some(1)
        };
        let ltks = ltk_loads(0x5A) && !ltk_loads(0x5B);
        let key = |value: u8| crate::classic_security::LinkKey {
            bd_addr: bd,
            key_type: crate::classic_security::LK_UNAUTH_COMBINATION_P256,
            value: [value; 16],
            pin_len: 0,
        };
        let _ = store_link_key(index, key(0x5B));
        let other = link_key(index, &bd).is_some();
        let _ = store_link_key(index, key(0x5A));
        let hidden = link_key(index, &bd).is_none();
        let _ = handle(&mgmt_cmd(OP_SET_BLOCKED_KEYS, index, &[0, 0]));
        let back = link_key(index, &bd).is_some();
        cleanup_mgmt();
        if !refused || !taken {
            return TestResult::Fail("SET_BLOCKED_KEYS did not judge its length");
        }
        if !ltks || !other || !hidden {
            return TestResult::Fail("a blocked key was used, or another was not");
        }
        if !back {
            return TestResult::Fail("an empty list did not replace the one before");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/mgmt", smoke_mgmt_set_blocked_keys);

    /// NEW_LONG_TERM_KEY names the identity address a peer gave only when
    /// the peer paired from a private address. An address that is an
    /// identity itself is not exchanged for another.
    fn smoke_mgmt_new_long_term_key_address() -> TestResult {
        let named = [0x00, 0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5];
        // Address types: 0 public, 1 random. The two top bits of a random
        // one tell static (11), resolvable (01) and other private (00)
        // ones apart.
        let resolvable = [0x01, 0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0x45];
        let private = [0x01, 0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0x05];
        let fixed = [0x01, 0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5];
        let public = [0x00, 0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0x45];
        for (peer_addr, want) in [
            (resolvable, named),
            (private, named),
            (fixed, fixed),
            (public, public),
        ] {
            let mut bond = crate::bond_store::Bond {
                peer_addr,
                role: crate::bond_store::KeyRole::Both,
                ltk: [0x5C; 16],
                key_size: crate::bond_store::FULL_KEY_SIZE,
                ediv: 0,
                rand: [0; 8],
                authenticated: false,
                debug: false,
                bonding: true,
                peer_irk: Some([0x7A; 16]),
                peer_identity_addr: Some(named),
                peer_csrk: None,
            };
            let mut body = alloc::vec![1u8];
            body.extend_from_slice(&want[1..]);
            body.push(if want[0] == 0 {
                ADDR_LE_PUBLIC
            } else {
                ADDR_LE_RANDOM
            });
            body.extend_from_slice(&[0x02, 0, 16]);
            body.extend_from_slice(&[0; 10]);
            body.extend_from_slice(&[0x5C; 16]);
            CAPTURED.lock().clear();
            let previous = narf_filesystem::bluetooth::install_mgmt_event_sink(capture_sink);
            new_long_term_key(0, &bond);
            let reported = captured(EV_NEW_LONG_TERM_KEY, 0, &body);
            // NEW_IRK: store_hint, the private address if there is one,
            // then address, type and key as LOAD_IRKS takes them. A peer
            // that has an identity cannot name another.
            CAPTURED.lock().clear();
            new_irk(0, &bond);
            let mut irk = alloc::vec![1u8];
            irk.extend_from_slice(if peer_addr == resolvable {
                &resolvable[1..]
            } else {
                &[0; 6]
            });
            irk.extend_from_slice(&named[1..]);
            irk.push(ADDR_LE_PUBLIC);
            irk.extend_from_slice(&[0x7A; 16]);
            let identity = captured(EV_NEW_IRK, 0, &irk);
            let valid = bond.identity_valid();
            // There is no address type 2 in SMP.
            bond.peer_identity_addr = Some([0x02, 0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5]);
            if !identity || valid != (want == named) || bond.identity_valid() {
                if let Some(prev) = previous {
                    narf_filesystem::bluetooth::install_mgmt_event_sink(prev);
                }
                return TestResult::Fail("a peer's identity was not reported as it named it");
            }
            if let Some(prev) = previous {
                narf_filesystem::bluetooth::install_mgmt_event_sink(prev);
            }
            CAPTURED.lock().clear();
            if !reported {
                return TestResult::Fail("a new key was reported for the wrong address");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/mgmt", smoke_mgmt_new_long_term_key_address);

    /// #815 (remainder tranche): SET_BREDR disables with its
    /// couplings while unpowered, is rejected while powered, and
    /// re-enables while powered only without a static address;
    /// SET_FAST_CONNECTABLE without BR/EDR is NOT_SUPPORTED.
    fn smoke_mgmt_set_bredr_couplings() -> TestResult {
        let (lt, index) = setup_controller(controller::ControllerInfo::default());
        // Unpowered: set the coupled bits, then disable BREDR.
        let _ = handle(&mgmt_cmd(OP_SET_CONNECTABLE, index, &[1]));
        let _ = handle(&mgmt_cmd(OP_SET_SSP, index, &[1]));
        let _ = handle(&mgmt_cmd(OP_SET_LINK_SECURITY, index, &[1]));
        let _ = handle(&mgmt_cmd(OP_SET_DISCOVERABLE, index, &[1, 0, 0]));
        let r = handle(&mgmt_cmd(OP_SET_BREDR, index, &[0]));
        let settings = u32::from_le_bytes([r[0][9], r[0][10], r[0][11], r[0][12]]);
        let cleared = is_cmd_complete(&r, OP_SET_BREDR, STATUS_SUCCESS)
            && settings & SETTING_BREDR == 0
            && settings & SETTING_DISCOVERABLE == 0
            && settings & SETTING_SSP == 0
            && settings & SETTING_LINK_SECURITY == 0
            && settings & SETTING_FAST_CONNECTABLE == 0
            && settings & SETTING_CONNECTABLE != 0;
        // Bad value → INVALID_PARAMS.
        let bad = handle(&mgmt_cmd(OP_SET_BREDR, index, &[0x02]));
        let bad_ok = is_cmd_status(&bad, OP_SET_BREDR, STATUS_INVALID_PARAMS);
        // Re-enable while unpowered, then power on.
        let _ = handle(&mgmt_cmd(OP_SET_BREDR, index, &[1]));
        let powered = power_on(&lt, index, &[0u8; 248], &[0u8; 3], false, false);
        // Powered disable → REJECTED.
        let dis = handle(&mgmt_cmd(OP_SET_BREDR, index, &[0]));
        let dis_ok = is_cmd_status(&dis, OP_SET_BREDR, STATUS_REJECTED);
        // Power off, disable, power on, re-enable while powered:
        // Write_Page_Scan_Type [0x00] (fast-connectable cleared).
        enqueue_power_off_cc(&lt);
        let _ = handle(&mgmt_cmd(OP_SET_POWERED, index, &[0]));
        let _ = handle(&mgmt_cmd(OP_SET_BREDR, index, &[0]));
        let powered2 = power_on(&lt, index, &[0u8; 248], &[0u8; 3], false, false);
        lt.enqueue_event(cc(op::HCI_WRITE_PAGE_SCAN_TYPE, 0, &[]));
        let en = handle(&mgmt_cmd(OP_SET_BREDR, index, &[1]));
        let en_ok = is_cmd_complete(&en, OP_SET_BREDR, STATUS_SUCCESS)
            && u32::from_le_bytes([en[0][9], en[0][10], en[0][11], en[0][12]]) & SETTING_BREDR != 0
            && lt
                .sent_commands()
                .last()
                .map(|c| c.opcode == op::HCI_WRITE_PAGE_SCAN_TYPE && c.params == [0x00])
                .unwrap_or(false);
        // Static address blocks the powered re-enable: power off,
        // set a static address, disable, power on (static is
        // programmed), re-enable → REJECTED. Fast-connectable
        // without BR/EDR is NOT_SUPPORTED.
        enqueue_power_off_cc(&lt);
        let _ = handle(&mgmt_cmd(OP_SET_POWERED, index, &[0]));
        let static_addr = [0x11, 0x22, 0x33, 0x44, 0x55, 0xC1];
        let _ = handle(&mgmt_cmd(OP_SET_STATIC_ADDRESS, index, &static_addr));
        let _ = handle(&mgmt_cmd(OP_SET_BREDR, index, &[0]));
        enqueue_power_on_ccs(&lt, &[0u8; 248], &[0u8; 3], false, false);
        lt.enqueue_event(cc(op::HCI_LE_SET_RANDOM_ADDRESS, 0, &[]));
        let r = handle(&mgmt_cmd(OP_SET_POWERED, index, &[1]));
        let powered3 = is_cmd_complete(&r, OP_SET_POWERED, STATUS_SUCCESS);
        let en2 = handle(&mgmt_cmd(OP_SET_BREDR, index, &[1]));
        let en2_ok = is_cmd_status(&en2, OP_SET_BREDR, STATUS_REJECTED);
        let fc = handle(&mgmt_cmd(OP_SET_FAST_CONNECTABLE, index, &[1]));
        let fc_ok = is_cmd_status(&fc, OP_SET_FAST_CONNECTABLE, STATUS_NOT_SUPPORTED);
        cleanup_mgmt();
        if !cleared {
            return TestResult::Fail("unpowered SET_BREDR(0) did not clear the coupled bits");
        }
        if !bad_ok {
            return TestResult::Fail("SET_BREDR(0x02) was not INVALID_PARAMS");
        }
        if !powered || !dis_ok {
            return TestResult::Fail("powered SET_BREDR(0) was not REJECTED");
        }
        if !powered2 || !en_ok {
            return TestResult::Fail("powered SET_BREDR(1) did not re-enable BREDR");
        }
        if !powered3 || !en2_ok {
            return TestResult::Fail("powered SET_BREDR(1) with a static address was not REJECTED");
        }
        if !fc_ok {
            return TestResult::Fail("SET_FAST_CONNECTABLE without BR/EDR was not NOT_SUPPORTED");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/mgmt", smoke_mgmt_set_bredr_couplings);

    // ── BR/EDR (classic) pairing ────────────────────────────────────

    /// A Classic HCI event with raw `params`.
    fn bredr_event(code: EventCode, params: &[u8]) -> Event {
        Event {
            code: code as u8,
            params: params.to_vec(),
        }
    }

    /// `bd` followed by `rest`.
    fn bd_then(bd: &[u8; 6], rest: &[u8]) -> Vec<u8> {
        let mut v = bd.to_vec();
        v.extend_from_slice(rest);
        v
    }

    /// `status` followed by `bd` (Simple Pairing Complete).
    fn status_bd(status: u8, bd: &[u8; 6]) -> Vec<u8> {
        let mut v = alloc::vec![status];
        v.extend_from_slice(bd);
        v
    }

    /// Connection Complete (§7.7.3) for an ACL to `bd`.
    fn bredr_conn_complete(status: u8, handle: u16, bd: &[u8; 6]) -> Event {
        let mut p = alloc::vec![status, (handle & 0xFF) as u8, (handle >> 8) as u8];
        p.extend_from_slice(bd);
        p.extend_from_slice(&[0x01, 0x00]);
        bredr_event(EventCode::ConnectionComplete, &p)
    }

    /// Feed one event to the pump.
    fn feed(lt: &LoopbackTransport, index: u16, event: Event) {
        lt.enqueue_event(event);
        let _ = crate::pump::pump_once(index as usize);
    }

    /// Whether the last command sent was `opcode` with `params`.
    fn sent_last(lt: &LoopbackTransport, opcode: u16, params: &[u8]) -> bool {
        last_sent(lt).is_some_and(|(o, p)| o == opcode && p == params)
    }

    /// The address of [`bredr_fixture`]'s controller.
    const BREDR_OWN: [u8; 6] = [0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F];

    /// Powered controller with the event sink installed; CONNECTABLE
    /// and BONDABLE on when asked. Returns the previous sink.
    fn bredr_fixture(
        connectable: bool,
        bondable: bool,
    ) -> (
        Arc<LoopbackTransport>,
        u16,
        Option<narf_filesystem::bluetooth::MgmtEventSink>,
        bool,
    ) {
        let own = controller::ControllerInfo {
            bd_addr: BREDR_OWN,
            ..Default::default()
        };
        let (lt, index) = setup_controller(own);
        let previous = narf_filesystem::bluetooth::install_mgmt_event_sink(capture_sink);
        let mut ok = power_on(&lt, index, &[0u8; 248], &[0u8; 3], false, false);
        if connectable {
            lt.enqueue_event(cc(op::HCI_WRITE_SCAN_ENABLE, 0, &[]));
            let r = handle(&mgmt_cmd(OP_SET_CONNECTABLE, index, &[1]));
            ok &= is_cmd_complete(&r, OP_SET_CONNECTABLE, STATUS_SUCCESS);
        }
        if bondable {
            let r = handle(&mgmt_cmd(OP_SET_BONDABLE, index, &[1]));
            ok &= is_cmd_complete(&r, OP_SET_BONDABLE, STATUS_SUCCESS);
        }
        CAPTURED.lock().clear();
        (lt, index, previous, ok)
    }

    fn bredr_teardown(previous: Option<narf_filesystem::bluetooth::MgmtEventSink>) {
        if let Some(prev) = previous {
            narf_filesystem::bluetooth::install_mgmt_event_sink(prev);
        }
        cleanup_mgmt();
    }

    /// An inbound SSP pairing from a phone (DisplayYesNo, general
    /// bonding with MITM) to this NoInputNoOutput host: the
    /// connection is accepted as peripheral, the IO capability reply
    /// drops MITM (Linux `hci_get_auth_req`), the Just Works
    /// confirmation is accepted without asking, the new key is
    /// reported for storage and answers the next Link Key Request,
    /// and it outlives the link.
    fn smoke_mgmt_bredr_incoming_ssp_just_works() -> TestResult {
        let (lt, index, previous, ok) = bredr_fixture(true, true);
        let bd = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
        feed(
            &lt,
            index,
            bredr_event(
                EventCode::ConnectionRequest,
                &bd_then(&bd, &[0x0C, 0x02, 0x5A, 0x01]),
            ),
        );
        let accepted = sent_last(
            &lt,
            op::HCI_ACCEPT_CONNECTION_REQUEST,
            &bd_then(&bd, &[0x01]),
        );
        feed(&lt, index, bredr_conn_complete(0, 0x0011, &bd));
        feed(
            &lt,
            index,
            bredr_event(
                EventCode::IoCapabilityResponse,
                &bd_then(&bd, &[0x01, 0x00, 0x05]),
            ),
        );
        feed(&lt, index, bredr_event(EventCode::IoCapabilityRequest, &bd));
        let io_reply = sent_last(
            &lt,
            op::HCI_IO_CAPABILITY_REQUEST_REPLY,
            &bd_then(&bd, &[0x03, 0x00, 0x04]),
        );
        feed(
            &lt,
            index,
            bredr_event(
                EventCode::UserConfirmationRequest,
                &bd_then(&bd, &123_456u32.to_le_bytes()),
            ),
        );
        let auto = sent_last(&lt, op::HCI_USER_CONFIRMATION_REQUEST_REPLY, &bd);
        let not_asked = !CAPTURED
            .lock()
            .iter()
            .any(|e| u16::from_le_bytes([e[0], e[1]]) == EV_USER_CONFIRM_REQUEST);
        feed(
            &lt,
            index,
            bredr_event(EventCode::SimplePairingComplete, &status_bd(0x00, &bd)),
        );
        let key = [0xA5u8; 16];
        let mut notify = bd.to_vec();
        notify.extend_from_slice(&key);
        notify.push(0x04); // unauthenticated combination P-192
        feed(
            &lt,
            index,
            bredr_event(EventCode::LinkKeyNotification, &notify),
        );
        let mut new_key = alloc::vec![0x01];
        new_key.extend_from_slice(&bd);
        new_key.extend_from_slice(&[0x00, 0x04]);
        new_key.extend_from_slice(&key);
        new_key.push(0);
        let reported = captured(EV_NEW_LINK_KEY, index, &new_key);
        feed(&lt, index, bredr_event(EventCode::LinkKeyRequest, &bd));
        let answered = sent_last(&lt, op::HCI_LINK_KEY_REQUEST_REPLY, &bd_then(&bd, &key));
        feed(&lt, index, disconnection_complete_event(0x0011));
        let kept = link_key(index, &bd).is_some();
        bredr_teardown(previous);
        if !ok {
            return TestResult::Fail("fixture power-on / CONNECTABLE / BONDABLE failed");
        }
        if !accepted {
            return TestResult::Fail("inbound ACL request was not accepted as peripheral");
        }
        if !io_reply {
            return TestResult::Fail("IO Capability Reply was not NoIO / general bonding");
        }
        if !auto || !not_asked {
            return TestResult::Fail("Just Works confirmation was not accepted without asking");
        }
        if !reported || !answered || !kept {
            return TestResult::Fail("new link key not reported / reused / kept");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/mgmt", smoke_mgmt_bredr_incoming_ssp_just_works);

    /// Numeric comparison on a DisplayYesNo host asks userspace
    /// (USER_CONFIRM_REQUEST, hint 0) and the BR/EDR reply reaches
    /// the controller once; a failed pairing the host did not start
    /// is reported as AUTH_FAILED.
    fn smoke_mgmt_bredr_numeric_comparison() -> TestResult {
        let (lt, index, previous, ok) = bredr_fixture(true, true);
        let set = handle(&mgmt_cmd(OP_SET_IO_CAPABILITY, index, &[0x01]));
        let set_ok = is_cmd_complete(&set, OP_SET_IO_CAPABILITY, STATUS_SUCCESS);
        let bd = [0x21, 0x22, 0x23, 0x24, 0x25, 0x26];
        feed(&lt, index, bredr_conn_complete(0, 0x0012, &bd));
        feed(
            &lt,
            index,
            bredr_event(
                EventCode::IoCapabilityResponse,
                &bd_then(&bd, &[0x01, 0x00, 0x05]),
            ),
        );
        feed(&lt, index, bredr_event(EventCode::IoCapabilityRequest, &bd));
        let io_reply = sent_last(
            &lt,
            op::HCI_IO_CAPABILITY_REQUEST_REPLY,
            &bd_then(&bd, &[0x01, 0x00, 0x05]),
        );
        let value = 654_321u32;
        feed(
            &lt,
            index,
            bredr_event(
                EventCode::UserConfirmationRequest,
                &bd_then(&bd, &value.to_le_bytes()),
            ),
        );
        let mut ask = bd_then(&bd, &[0x00, 0x00]);
        ask.extend_from_slice(&value.to_le_bytes());
        let asked = captured(EV_USER_CONFIRM_REQUEST, index, &ask);
        let addr = bd_then(&bd, &[0x00]);
        let reply = handle(&mgmt_cmd(OP_USER_CONFIRM_REPLY, index, &addr));
        let reply_ok = is_cmd_complete(&reply, OP_USER_CONFIRM_REPLY, STATUS_SUCCESS)
            && reply[0][9..16] == addr[..]
            && sent_last(&lt, op::HCI_USER_CONFIRMATION_REQUEST_REPLY, &bd);
        let again = handle(&mgmt_cmd(OP_USER_CONFIRM_REPLY, index, &addr));
        let again_ok = is_cmd_status(&again, OP_USER_CONFIRM_REPLY, STATUS_NOT_CONNECTED);
        feed(
            &lt,
            index,
            bredr_event(EventCode::SimplePairingComplete, &status_bd(0x05, &bd)),
        );
        let failed = captured(EV_AUTH_FAILED, index, &bd_then(&bd, &[0x00, 0x05]));
        bredr_teardown(previous);
        if !ok || !set_ok {
            return TestResult::Fail("fixture setup failed");
        }
        if !io_reply {
            return TestResult::Fail("IO Capability Reply did not ask for MITM");
        }
        if !asked {
            return TestResult::Fail("numeric comparison did not raise USER_CONFIRM_REQUEST");
        }
        if !reply_ok || !again_ok {
            return TestResult::Fail("BR/EDR USER_CONFIRM_REPLY not answered exactly once");
        }
        if !failed {
            return TestResult::Fail("failed inbound pairing was not reported as AUTH_FAILED");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/mgmt", smoke_mgmt_bredr_numeric_comparison);

    /// Legacy PIN pairing: the PIN request goes to userspace, the
    /// PIN reply is validated and sent, the combination key is kept
    /// with its PIN length; a controller that is not bondable
    /// refuses PIN requests it did not ask for.
    fn smoke_mgmt_bredr_legacy_pin() -> TestResult {
        let (lt, index, previous, ok) = bredr_fixture(true, true);
        let bd = [0x31, 0x32, 0x33, 0x34, 0x35, 0x36];
        feed(&lt, index, bredr_conn_complete(0, 0x0013, &bd));
        feed(&lt, index, bredr_event(EventCode::PinCodeRequest, &bd));
        let asked = captured(EV_PIN_CODE_REQUEST, index, &bd_then(&bd, &[0x00, 0x00]));
        let mut pin = bd_then(&bd, &[0x00, 0x00]);
        pin.extend_from_slice(&[0u8; 16]);
        let zero = handle(&mgmt_cmd(OP_PIN_CODE_REPLY, index, &pin));
        let zero_ok = is_cmd_status(&zero, OP_PIN_CODE_REPLY, STATUS_INVALID_PARAMS);
        pin[7] = 4;
        pin[8..12].copy_from_slice(b"1234");
        let r = handle(&mgmt_cmd(OP_PIN_CODE_REPLY, index, &pin));
        let mut hci_pin = bd_then(&bd, &[4]);
        hci_pin.extend_from_slice(&pin[8..24]);
        let reply_ok = is_cmd_complete(&r, OP_PIN_CODE_REPLY, STATUS_SUCCESS)
            && sent_last(&lt, op::HCI_PIN_CODE_REQUEST_REPLY, &hci_pin);
        let key = [0x5Au8; 16];
        let mut notify = bd.to_vec();
        notify.extend_from_slice(&key);
        notify.push(0x00); // combination key
        feed(
            &lt,
            index,
            bredr_event(EventCode::LinkKeyNotification, &notify),
        );
        let mut new_key = alloc::vec![0x01];
        new_key.extend_from_slice(&bd);
        new_key.extend_from_slice(&[0x00, 0x00]);
        new_key.extend_from_slice(&key);
        new_key.push(4);
        let reported = captured(EV_NEW_LINK_KEY, index, &new_key);
        let off = handle(&mgmt_cmd(OP_SET_BONDABLE, index, &[0]));
        let off_ok = is_cmd_complete(&off, OP_SET_BONDABLE, STATUS_SUCCESS);
        let bd2 = [0x41, 0x42, 0x43, 0x44, 0x45, 0x46];
        feed(&lt, index, bredr_conn_complete(0, 0x0014, &bd2));
        feed(&lt, index, bredr_event(EventCode::PinCodeRequest, &bd2));
        let refused = sent_last(&lt, op::HCI_PIN_CODE_REQUEST_NEGATIVE_REPLY, &bd2);
        bredr_teardown(previous);
        if !ok || !asked {
            return TestResult::Fail("PIN request did not reach userspace");
        }
        if !zero_ok || !reply_ok {
            return TestResult::Fail("PIN_CODE_REPLY validation / HCI reply wrong");
        }
        if !reported {
            return TestResult::Fail("legacy combination key not reported with its PIN length");
        }
        if !off_ok || !refused {
            return TestResult::Fail("PIN request on a non-bondable controller was not refused");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/mgmt", smoke_mgmt_bredr_legacy_pin);

    /// PAIR_DEVICE for a BR/EDR peer with a link up: authentication,
    /// then encryption, then Command Complete SUCCESS; a repeat is
    /// BUSY while it runs, a peer with a key is ALREADY_PAIRED, and
    /// UNPAIR forgets the key. An authentication failure completes
    /// the pairing with AUTH_FAILED.
    fn smoke_mgmt_bredr_pair_device_connected() -> TestResult {
        let (lt, index, previous, ok) = bredr_fixture(true, true);
        let bd = [0x51, 0x52, 0x53, 0x54, 0x55, 0x56];
        feed(&lt, index, bredr_conn_complete(0, 0x0015, &bd));
        let params = bd_then(&bd, &[0x00, 0x03]);
        let r = handle(&mgmt_cmd(OP_PAIR_DEVICE, index, &params));
        let started =
            r.is_empty() && sent_last(&lt, op::HCI_AUTHENTICATION_REQUESTED, &[0x15, 0x00]);
        let r2 = handle(&mgmt_cmd(OP_PAIR_DEVICE, index, &params));
        let busy = is_cmd_complete(&r2, OP_PAIR_DEVICE, STATUS_BUSY);
        feed(
            &lt,
            index,
            bredr_event(EventCode::AuthenticationComplete, &[0x00, 0x15, 0x00]),
        );
        let encrypt = sent_last(&lt, op::HCI_SET_CONNECTION_ENCRYPTION, &[0x15, 0x00, 0x01]);
        let key = [0x77u8; 16];
        let mut notify = bd.to_vec();
        notify.extend_from_slice(&key);
        notify.push(0x04);
        feed(
            &lt,
            index,
            bredr_event(EventCode::LinkKeyNotification, &notify),
        );
        feed(
            &lt,
            index,
            bredr_event(EventCode::EncryptionChange, &[0x00, 0x15, 0x00, 0x01]),
        );
        let addr = bd_then(&bd, &[0x00]);
        let done = CAPTURED.lock().iter().any(|e| {
            u16::from_le_bytes([e[0], e[1]]) == EV_CMD_COMPLETE
                && u16::from_le_bytes([e[6], e[7]]) == OP_PAIR_DEVICE
                && e[8] == STATUS_SUCCESS
                && e[9..] == addr[..]
        });
        let r3 = handle(&mgmt_cmd(OP_PAIR_DEVICE, index, &params));
        let already = is_cmd_complete(&r3, OP_PAIR_DEVICE, STATUS_ALREADY_PAIRED);
        let un = handle(&mgmt_cmd(
            OP_UNPAIR_DEVICE,
            index,
            &bd_then(&bd, &[0x00, 0x00]),
        ));
        let unpaired = is_cmd_complete(&un, OP_UNPAIR_DEVICE, STATUS_SUCCESS)
            && link_key(index, &bd).is_none()
            && captured(EV_DEVICE_UNPAIRED, index, &addr);
        let bd2 = [0x61, 0x62, 0x63, 0x64, 0x65, 0x66];
        feed(&lt, index, bredr_conn_complete(0, 0x0016, &bd2));
        let _ = handle(&mgmt_cmd(
            OP_PAIR_DEVICE,
            index,
            &bd_then(&bd2, &[0x00, 0x01]),
        ));
        feed(
            &lt,
            index,
            bredr_event(EventCode::AuthenticationComplete, &[0x05, 0x16, 0x00]),
        );
        let addr2 = bd_then(&bd2, &[0x00]);
        let auth_failed = captured(EV_AUTH_FAILED, index, &bd_then(&bd2, &[0x00, 0x05]));
        let failed = CAPTURED.lock().iter().any(|e| {
            u16::from_le_bytes([e[0], e[1]]) == EV_CMD_COMPLETE
                && u16::from_le_bytes([e[6], e[7]]) == OP_PAIR_DEVICE
                && e[8] == STATUS_AUTH_FAILED
                && e[9..] == addr2[..]
        });
        bredr_teardown(previous);
        if !ok || !started {
            return TestResult::Fail("BR/EDR PAIR_DEVICE did not request authentication");
        }
        if !busy {
            return TestResult::Fail("repeat BR/EDR PAIR_DEVICE was not BUSY");
        }
        if !encrypt || !done {
            return TestResult::Fail("pairing did not encrypt and complete SUCCESS");
        }
        if !already || !unpaired {
            return TestResult::Fail("ALREADY_PAIRED / UNPAIR of a link key wrong");
        }
        if !auth_failed || !failed {
            return TestResult::Fail("authentication failure did not complete AUTH_FAILED");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/mgmt", smoke_mgmt_bredr_pair_device_connected);

    /// A BR/EDR link comes and goes with an event each: with the class the
    /// peer gave, and with the reason, which is the lost key if the peer had
    /// lost it. A link that does not come about is reported as failed.
    fn smoke_mgmt_bredr_link_events() -> TestResult {
        let (lt, index, previous, ok) = bredr_fixture(true, true);
        let bd = [0x81, 0x82, 0x83, 0x84, 0x85, 0x86];
        let request = bd_then(&bd, &[0x0C, 0x02, 0x5A, 0x01]);
        feed(
            &lt,
            index,
            bredr_event(EventCode::ConnectionRequest, &request),
        );
        let listed = |want: u8| {
            let r = handle(&mgmt_cmd(OP_GET_CONNECTIONS, index, &[]));
            is_cmd_complete(&r, OP_GET_CONNECTIONS, STATUS_SUCCESS) && r[0][9] == want
        };
        let features = |status: u8, handle: u8| {
            let params = [status, handle, 0, 0, 0, 0, 0, 0, 0, 0, 0];
            bredr_event(EventCode::ReadRemoteSupportedFeaturesComplete, &params)
        };
        feed(&lt, index, bredr_conn_complete(0, 0x0021, &bd));
        // The peer is asked its name before userspace hears of the link.
        feed(&lt, index, features(0, 0x21));
        let asks = sent_last(
            &lt,
            op::HCI_REMOTE_NAME_REQUEST,
            &bd_then(&bd, &[0x02, 0x00, 0x00, 0x00]),
        );
        let early = listed(0)
            && !CAPTURED
                .lock()
                .iter()
                .any(|e| u16::from_le_bytes([e[0], e[1]]) == EV_DEVICE_CONNECTED);
        let mut name = [0u8; 248];
        name[..2].copy_from_slice(b"ab");
        let mut answer = status_bd(0, &bd);
        answer.extend_from_slice(&name);
        feed(
            &lt,
            index,
            bredr_event(EventCode::RemoteNameRequestComplete, &answer),
        );
        // Address type, flags, the length, the name and the Class of Device
        // record.
        let known = [
            0x00, 0, 0, 0, 0, 9, 0, 3, 0x09, b'a', b'b', 4, 0x0D, 0x0C, 0x02, 0x5A,
        ];
        let came = captured(EV_DEVICE_CONNECTED, index, &bd_then(&bd, &known)) && listed(1);
        feed(&lt, index, disconnection_complete_event(0x0021));
        let went = captured(EV_DEVICE_DISCONNECTED, index, &bd_then(&bd, &[0x00, 0x03]))
            && captured(
                EV_SECURITY_LEVEL_CHANGED,
                index,
                &bd_then(&bd, &[0x00, 8, 0, 0, 1, 0, 1, 0, 1, 0]),
            );

        // A peer whose features cannot be read is not asked.
        CAPTURED.lock().clear();
        feed(&lt, index, bredr_conn_complete(0, 0x0022, &bd));
        feed(&lt, index, features(0x1A, 0x22));
        let nameless = [0x00, 0, 0, 0, 0, 5, 0, 4, 0x0D, 0x0C, 0x02, 0x5A];
        let bare = captured(EV_DEVICE_CONNECTED, index, &bd_then(&bd, &nameless));
        feed(
            &lt,
            index,
            bredr_event(EventCode::AuthenticationComplete, &[0x06, 0x22, 0x00]),
        );
        feed(&lt, index, disconnection_complete_event(0x0022));
        let lost = captured(EV_DEVICE_DISCONNECTED, index, &bd_then(&bd, &[0x00, 0x04]));

        // One that ends before it was reported leaves no trace.
        CAPTURED.lock().clear();
        feed(&lt, index, bredr_conn_complete(0, 0x0023, &bd));
        feed(&lt, index, disconnection_complete_event(0x0023));
        let silent = CAPTURED.lock().is_empty();

        feed(&lt, index, bredr_conn_complete(0x04, 0, &bd));
        let body = bd_then(&bd, &[0x00, STATUS_CONNECT_FAILED_TEST]);
        let failed = captured(EV_CONNECT_FAILED, index, &body);
        bredr_teardown(previous);
        if !ok {
            return TestResult::Fail("fixture power-on / CONNECTABLE / BONDABLE failed");
        }
        if !asks || !early {
            return TestResult::Fail("a BR/EDR link was reported before its peer's name was known");
        }
        if !came || !went || !bare {
            return TestResult::Fail("a BR/EDR link was not reported with its peer's name, class");
        }
        if !lost || !failed || !silent {
            return TestResult::Fail("the end of a BR/EDR link was not reported as it should");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/mgmt", smoke_mgmt_bredr_link_events);

    /// CANCEL_PAIR_DEVICE while the peer is still being paged stops the page
    /// and drops the key held for the peer (Linux `cancel_pair_device`,
    /// `hci_abort_conn`). The PAIR_DEVICE has its one answer by then, no link
    /// is told of when the controller has stopped, and the next one pages.
    fn smoke_mgmt_cancel_ends_a_bredr_page() -> TestResult {
        let (lt, index, previous, ok) = bredr_fixture(true, true);
        let bd = [0x71, 0x72, 0x73, 0x74, 0x75, 0x76];
        let pair = || {
            let params = bd_then(&bd, &[0x00, 0x03]);
            let _ = handle(&mgmt_cmd(OP_PAIR_DEVICE, index, &params));
            let [low, high] = op::HCI_CREATE_CONNECTION.to_le_bytes();
            let paged = last_sent(&lt).is_some_and(|(o, _)| o == op::HCI_CREATE_CONNECTION);
            feed(
                &lt,
                index,
                Event {
                    code: EventCode::CommandStatus as u8,
                    params: alloc::vec![0x00, 0x01, low, high],
                },
            );
            paged
        };
        let paged = pair();
        let _ = store_link_key(
            index,
            crate::classic_security::LinkKey {
                bd_addr: bd,
                key_type: crate::classic_security::LK_UNAUTH_COMBINATION_P256,
                value: [0x4B; 16],
                pin_len: 0,
            },
        );
        let addr = bd_then(&bd, &[0x00]);
        let reply = handle(&mgmt_cmd(OP_CANCEL_PAIR_DEVICE, index, &addr));
        let cancelled = is_cmd_complete(&reply, OP_CANCEL_PAIR_DEVICE, STATUS_SUCCESS)
            && sent_last(&lt, op::HCI_CREATE_CONNECTION_CANCEL, &bd)
            && link_key(index, &bd).is_none();
        // Unknown Connection Identifier: the page was stopped.
        feed(&lt, index, bredr_conn_complete(0x02, 0x0000, &bd));
        let (mut answers, mut told) = (Vec::new(), false);
        for event in CAPTURED.lock().iter() {
            let code = u16::from_le_bytes([event[0], event[1]]);
            if code == EV_CMD_COMPLETE {
                answers.push((u16::from_le_bytes([event[6], event[7]]), event[8]));
            }
            told |= matches!(
                code,
                EV_DEVICE_CONNECTED | EV_DEVICE_DISCONNECTED | EV_AUTH_FAILED
            );
        }
        let again = pair();
        bredr_teardown(previous);
        if !ok || !paged || !cancelled {
            return TestResult::Fail("CANCEL_PAIR_DEVICE did not stop the page");
        }
        if answers != [(OP_PAIR_DEVICE, STATUS_CANCELLED)] || told {
            return TestResult::Fail("the end of a cancelled page was told of again");
        }
        if !again {
            return TestResult::Fail("no page went out after the cancelled one");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/mgmt", smoke_mgmt_cancel_ends_a_bredr_page);

    /// PAIR_DEVICE for a BR/EDR peer with no link pages it; a failed
    /// page completes CONNECT_FAILED. A second PAIR_DEVICE that is
    /// cancelled completes CANCELLED.
    fn smoke_mgmt_bredr_pair_device_pages() -> TestResult {
        let (lt, index, previous, ok) = bredr_fixture(true, true);
        let bd = [0x71, 0x72, 0x73, 0x74, 0x75, 0x76];
        let r = handle(&mgmt_cmd(
            OP_PAIR_DEVICE,
            index,
            &bd_then(&bd, &[0x00, 0x03]),
        ));
        let paged = r.is_empty()
            && last_sent(&lt).is_some_and(|(o, p)| {
                o == op::HCI_CREATE_CONNECTION && p.len() >= 6 && p[..6] == bd[..]
            });
        feed(&lt, index, bredr_conn_complete(0x04, 0x0000, &bd));
        let addr = bd_then(&bd, &[0x00]);
        let connect_failed = CAPTURED.lock().iter().any(|e| {
            u16::from_le_bytes([e[0], e[1]]) == EV_CMD_COMPLETE
                && u16::from_le_bytes([e[6], e[7]]) == OP_PAIR_DEVICE
                && e[8] == STATUS_CONNECT_FAILED_TEST
                && e[9..] == addr[..]
        });
        let r2 = handle(&mgmt_cmd(
            OP_PAIR_DEVICE,
            index,
            &bd_then(&bd, &[0x00, 0x03]),
        ));
        let paged_again = r2.is_empty();
        let c = handle(&mgmt_cmd(OP_CANCEL_PAIR_DEVICE, index, &addr));
        let cancel_ok = is_cmd_complete(&c, OP_CANCEL_PAIR_DEVICE, STATUS_SUCCESS);
        let cancelled = CAPTURED.lock().iter().any(|e| {
            u16::from_le_bytes([e[0], e[1]]) == EV_CMD_COMPLETE
                && u16::from_le_bytes([e[6], e[7]]) == OP_PAIR_DEVICE
                && e[8] == STATUS_CANCELLED
                && e[9..] == addr[..]
        });
        let c2 = handle(&mgmt_cmd(OP_CANCEL_PAIR_DEVICE, index, &addr));
        let nothing = is_cmd_status(&c2, OP_CANCEL_PAIR_DEVICE, STATUS_INVALID_PARAMS);
        bredr_teardown(previous);
        if !ok || !paged {
            return TestResult::Fail("BR/EDR PAIR_DEVICE with no link did not page");
        }
        if !connect_failed {
            return TestResult::Fail("failed page did not complete CONNECT_FAILED");
        }
        if !paged_again || !cancel_ok || !cancelled || !nothing {
            return TestResult::Fail("CANCEL_PAIR_DEVICE for BR/EDR wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/mgmt", smoke_mgmt_bredr_pair_device_pages);

    /// mgmt CONNECT_FAILED (Linux `MGMT_STATUS_CONNECT_FAILED`).
    const STATUS_CONNECT_FAILED_TEST: u8 = 0x04;

    /// LOAD_LINK_KEYS replaces the key list after validating it
    /// exactly as Linux does; debug keys are skipped, and loaded keys
    /// answer Link Key Requests. Allowed while powered off.
    fn smoke_mgmt_load_link_keys() -> TestResult {
        let (lt, index) = setup_controller(controller::ControllerInfo::default());
        let bd = [0x81, 0x82, 0x83, 0x84, 0x85, 0x86];
        let dbg_bd = [0x91, 0x92, 0x93, 0x94, 0x95, 0x96];
        let entry = |bd: &[u8; 6], t: u8, key_type: u8| {
            let mut e = bd.to_vec();
            e.push(t);
            e.push(key_type);
            e.extend_from_slice(&[0x3Cu8; 16]);
            e.push(0);
            e
        };
        let list = |debug: u8, entries: &[Vec<u8>]| {
            let mut p = alloc::vec![debug];
            p.extend_from_slice(&(entries.len() as u16).to_le_bytes());
            for e in entries {
                p.extend_from_slice(e);
            }
            p
        };
        let good = list(0, &[entry(&bd, 0x00, 0x05), entry(&dbg_bd, 0x00, 0x03)]);
        let r = handle(&mgmt_cmd(OP_LOAD_LINK_KEYS, index, &good));
        let loaded = is_cmd_complete(&r, OP_LOAD_LINK_KEYS, STATUS_SUCCESS)
            && link_key(index, &bd).is_some_and(|k| k.key_type == 0x05)
            && link_key(index, &dbg_bd).is_none();
        let mut short = good.clone();
        short.pop();
        let bad = [short, list(2, &[entry(&bd, 0x00, 0x05)])];
        let rejected = bad.iter().all(|p| {
            is_cmd_status(
                &handle(&mgmt_cmd(OP_LOAD_LINK_KEYS, index, p)),
                OP_LOAD_LINK_KEYS,
                STATUS_INVALID_PARAMS,
            )
        });
        let still = link_key(index, &bd).is_some();
        // An entry with no BR/EDR address or no defined type is passed over.
        let mixed = [
            entry(&dbg_bd, 0x01, 0x05),
            entry(&dbg_bd, 0x00, 0x09),
            entry(&bd, 0x00, 0x05),
        ];
        let r = handle(&mgmt_cmd(OP_LOAD_LINK_KEYS, index, &list(0, &mixed)));
        let passed_over = is_cmd_complete(&r, OP_LOAD_LINK_KEYS, STATUS_SUCCESS)
            && link_key(index, &bd).is_some()
            && link_key(index, &dbg_bd).is_none();
        let powered = power_on(&lt, index, &[0u8; 248], &[0u8; 3], false, false);
        feed(&lt, index, bredr_event(EventCode::LinkKeyRequest, &bd));
        let answered = sent_last(
            &lt,
            op::HCI_LINK_KEY_REQUEST_REPLY,
            &bd_then(&bd, &[0x3Cu8; 16]),
        );
        feed(&lt, index, bredr_event(EventCode::LinkKeyRequest, &dbg_bd));
        let none = sent_last(&lt, op::HCI_LINK_KEY_REQUEST_NEGATIVE_REPLY, &dbg_bd);
        let cleared = handle(&mgmt_cmd(OP_LOAD_LINK_KEYS, index, &list(0, &[])));
        let empty = is_cmd_complete(&cleared, OP_LOAD_LINK_KEYS, STATUS_SUCCESS)
            && link_key(index, &bd).is_none();
        cleanup_mgmt();
        if !loaded {
            return TestResult::Fail("LOAD_LINK_KEYS did not load the key / skip the debug key");
        }
        if !rejected || !still || !passed_over {
            return TestResult::Fail("LOAD_LINK_KEYS validation wrong");
        }
        if !powered || !answered || !none {
            return TestResult::Fail("loaded key did not answer Link Key Request");
        }
        if !empty {
            return TestResult::Fail("an empty LOAD_LINK_KEYS did not clear the keys");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/mgmt", smoke_mgmt_load_link_keys);

    /// SET_DEBUG_KEYS says whether debug keys are kept, and whether this side
    /// uses the debug key pair itself, of which a powered controller is told.
    /// LOAD_LINK_KEYS says the first as well. NEW_SETTINGS follows a change
    /// only. A debug link key is reported as one not to store, and lasts as
    /// long as its link where debug keys are kept, else no time at all.
    fn smoke_mgmt_set_debug_keys() -> TestResult {
        let (lt, index, previous, ok) = bredr_fixture(true, true);
        lt.enqueue_event(cc(op::HCI_WRITE_SIMPLE_PAIRING_MODE, 0, &[]));
        let ssp = handle(&mgmt_cmd(OP_SET_SSP, index, &[1]));
        let ssp_ok = is_cmd_complete(&ssp, OP_SET_SSP, STATUS_SUCCESS);
        let told = || {
            let mut events = CAPTURED.lock();
            let any = events
                .iter()
                .any(|e| u16::from_le_bytes([e[0], e[1]]) == EV_NEW_SETTINGS);
            events.clear();
            any
        };
        // Done, a change of the settings, keeps debug keys, uses the pair.
        let set = |mode: u8| {
            let _ = told();
            let r = handle(&mgmt_cmd(OP_SET_DEBUG_KEYS, index, &[mode]));
            (
                is_cmd_complete(&r, OP_SET_DEBUG_KEYS, STATUS_SUCCESS),
                told(),
                keeps_debug_keys(index),
                uses_debug_keys(index),
            )
        };
        let mode_sent = |mode: u8| sent_last(&lt, op::HCI_WRITE_SIMPLE_PAIRING_DEBUG_MODE, &[mode]);
        let kept = set(1) == (true, true, true, false) && set(1) == (true, false, true, false);
        lt.enqueue_event(cc(op::HCI_WRITE_SIMPLE_PAIRING_DEBUG_MODE, 0, &[]));
        let used = set(2) == (true, false, true, true) && mode_sent(1);
        lt.enqueue_event(cc(op::HCI_WRITE_SIMPLE_PAIRING_DEBUG_MODE, 0, &[]));
        let off = set(0) == (true, true, false, false) && mode_sent(0);
        let bad = [&[3u8][..], &[], &[1, 0]].iter().all(|p| {
            let r = handle(&mgmt_cmd(OP_SET_DEBUG_KEYS, index, p));
            is_cmd_status(&r, OP_SET_DEBUG_KEYS, STATUS_INVALID_PARAMS)
        });
        let load = |keep: u8| {
            let r = handle(&mgmt_cmd(OP_LOAD_LINK_KEYS, index, &[keep, 0, 0]));
            is_cmd_complete(&r, OP_LOAD_LINK_KEYS, STATUS_SUCCESS)
                && told()
                && keeps_debug_keys(index) == (keep == 1)
        };
        let loaded = load(1) && load(0);

        let bd = [0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6];
        let key = [0xDBu8; 16];
        let mut notify = bd_then(&bd, &key);
        notify.push(0x03); // debug combination key
        let mut reported = alloc::vec![0x00];
        reported.extend_from_slice(&bd_then(&bd, &[0x00, 0x03]));
        reported.extend_from_slice(&key);
        reported.push(0);
        let mut lasts = true;
        for (mode, link) in [(0u8, 0x0041u16), (1, 0x0042)] {
            let _ = set(mode);
            feed(&lt, index, bredr_conn_complete(0, link, &bd));
            let event = bredr_event(EventCode::LinkKeyNotification, &notify);
            feed(&lt, index, event);
            lasts &= captured(EV_NEW_LINK_KEY, index, &reported)
                && link_key(index, &bd).is_some() == (mode == 1);
            feed(&lt, index, disconnection_complete_event(link));
            lasts &= link_key(index, &bd).is_none();
        }
        bredr_teardown(previous);
        if !ok || !ssp_ok {
            return TestResult::Fail("fixture setup failed");
        }
        if !kept || !off || !bad {
            return TestResult::Fail("SET_DEBUG_KEYS did not set whether debug keys are kept");
        }
        if !used {
            return TestResult::Fail("the controller was not told to use the debug key pair");
        }
        if !loaded {
            return TestResult::Fail("LOAD_LINK_KEYS did not set whether debug keys are kept");
        }
        if !lasts {
            return TestResult::Fail("a debug link key lasted other than userspace said");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/mgmt", smoke_mgmt_set_debug_keys);

    /// Nobody connects under this controller's own address, and an all-zero
    /// link key is none: it is neither kept nor reported and the link ends,
    /// also when the key comes before the link is up. A key for a peer with
    /// no link is ignored.
    fn smoke_mgmt_bredr_own_address_and_zero_key() -> TestResult {
        let (lt, index, previous, ok) = bredr_fixture(true, true);
        let request = bd_then(&BREDR_OWN, &[0x0C, 0x02, 0x5A, 0x01]);
        let event = bredr_event(EventCode::ConnectionRequest, &request);
        feed(&lt, index, event);
        let refused = sent_last(
            &lt,
            op::HCI_REJECT_CONNECTION_REQUEST,
            &bd_then(&BREDR_OWN, &[0x0F]),
        );
        let key_event = |bd: &[u8; 6], key: [u8; 16]| {
            let mut notify = bd_then(bd, &key);
            notify.push(0x04); // unauthenticated combination P-192
            bredr_event(EventCode::LinkKeyNotification, &notify)
        };
        let unknown = |bd: &[u8; 6]| {
            link_key(index, bd).is_none()
                && !CAPTURED
                    .lock()
                    .iter()
                    .any(|e| u16::from_le_bytes([e[0], e[1]]) == EV_NEW_LINK_KEY)
        };
        let bd = [0xE1, 0xE2, 0xE3, 0xE4, 0xE5, 0xE6];
        feed(&lt, index, bredr_conn_complete(0, 0x0051, &bd));
        feed(&lt, index, key_event(&bd, [0; 16]));
        let ended = sent_last(&lt, op::HCI_DISCONNECT, &[0x51, 0x00, 0x05]) && unknown(&bd);

        let early = [0xE7, 0xE8, 0xE9, 0xEA, 0xEB, 0xEC];
        feed(&lt, index, bredr_event(EventCode::PinCodeRequest, &early));
        feed(&lt, index, key_event(&early, [0; 16]));
        feed(&lt, index, bredr_conn_complete(0, 0x0052, &early));
        let ended_early =
            sent_last(&lt, op::HCI_DISCONNECT, &[0x52, 0x00, 0x05]) && unknown(&early);

        let nobody = [0xF1, 0xF2, 0xF3, 0xF4, 0xF5, 0xF6];
        feed(&lt, index, key_event(&nobody, [0x77; 16]));
        let ignored = unknown(&nobody);
        bredr_teardown(previous);
        if !ok {
            return TestResult::Fail("fixture setup failed");
        }
        if !refused {
            return TestResult::Fail("a connection from our own address was not refused");
        }
        if !ended || !ended_early {
            return TestResult::Fail("a link with an all-zero key was not ended");
        }
        if !ignored {
            return TestResult::Fail("a key for a peer with no link was recorded");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/mgmt", smoke_mgmt_bredr_own_address_and_zero_key);

    /// Connection Requests that are refused (Linux
    /// `hci_conn_request_evt`): a controller that is not
    /// connectable, a blocked peer, and synchronous links, each
    /// with Unacceptable BD_ADDR.
    fn smoke_mgmt_bredr_connection_request_refusals() -> TestResult {
        let (lt, index, previous, ok) = bredr_fixture(false, true);
        let bd = [0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6];
        let acl = bd_then(&bd, &[0x0C, 0x02, 0x5A, 0x01]);
        feed(&lt, index, bredr_event(EventCode::ConnectionRequest, &acl));
        let not_connectable = sent_last(
            &lt,
            op::HCI_REJECT_CONNECTION_REQUEST,
            &bd_then(&bd, &[0x0F]),
        );
        lt.enqueue_event(cc(op::HCI_WRITE_SCAN_ENABLE, 0, &[]));
        let c = handle(&mgmt_cmd(OP_SET_CONNECTABLE, index, &[1]));
        let conn_ok = is_cmd_complete(&c, OP_SET_CONNECTABLE, STATUS_SUCCESS);
        let b = handle(&mgmt_cmd(OP_BLOCK_DEVICE, index, &bd_then(&bd, &[0x00])));
        let block_ok = is_cmd_complete(&b, OP_BLOCK_DEVICE, STATUS_SUCCESS);
        feed(&lt, index, bredr_event(EventCode::ConnectionRequest, &acl));
        let blocked = sent_last(
            &lt,
            op::HCI_REJECT_CONNECTION_REQUEST,
            &bd_then(&bd, &[0x0F]),
        );
        let bd2 = [0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6];
        feed(
            &lt,
            index,
            bredr_event(
                EventCode::ConnectionRequest,
                &bd_then(&bd2, &[0x0C, 0x02, 0x5A, 0x00]),
            ),
        );
        let sco = sent_last(
            &lt,
            op::HCI_REJECT_CONNECTION_REQUEST,
            &bd_then(&bd2, &[0x0F]),
        );
        bredr_teardown(previous);
        if !ok || !conn_ok || !block_ok {
            return TestResult::Fail("fixture setup failed");
        }
        if !not_connectable || !blocked || !sco {
            return TestResult::Fail(
                "Connection Request was not refused with Unacceptable BD_ADDR",
            );
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "bluetooth/mgmt",
        smoke_mgmt_bredr_connection_request_refusals
    );

    /// A BR/EDR device that ADD_DEVICE names may connect while the
    /// controller is not connectable. The controller looks for its page
    /// until it has a link (Linux `hci_update_scan_sync`,
    /// `hci_conn_request_evt`).
    fn smoke_mgmt_add_device_bredr() -> TestResult {
        let (lt, index, previous, mut ok) = bredr_fixture(false, true);
        let bd = [0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6];
        let request = bd_then(&bd, &[0x0C, 0x02, 0x5A, 0x01]);
        let scans = || {
            let sent = lt.sent_commands();
            let scan = sent
                .iter()
                .rfind(|c| c.opcode == op::HCI_WRITE_SCAN_ENABLE)?;
            scan.params.first().copied()
        };
        lt.enqueue_event(cc(op::HCI_WRITE_SCAN_ENABLE, 0, &[]));
        let add = handle(&mgmt_cmd(
            OP_ADD_DEVICE,
            index,
            &bd_then(&bd, &[ADDR_BREDR, 1]),
        ));
        ok &= is_cmd_complete(&add, OP_ADD_DEVICE, STATUS_SUCCESS) && scans() == Some(0x02);
        // One that is there already is no command to answer.
        let again = handle_from(
            &mgmt_cmd(OP_ADD_DEVICE, index, &bd_then(&bd, &[ADDR_BREDR, 1])),
            true,
            MgmtSocket::NONE,
        );
        ok &= matches!(again, Err(FsError::AlreadyExists));
        feed(
            &lt,
            index,
            bredr_event(EventCode::ConnectionRequest, &request),
        );
        let accepted = lt
            .sent_commands()
            .iter()
            .any(|c| c.opcode == op::HCI_ACCEPT_CONNECTION_REQUEST);
        // Status, handle 0x0080, address, ACL, not encrypted.
        let mut up = alloc::vec![0x00, 0x80, 0x00];
        up.extend_from_slice(&bd_then(&bd, &[0x01, 0x00]));
        feed(&lt, index, bredr_event(EventCode::ConnectionComplete, &up));
        let quiet = scans() == Some(0x00);
        feed(&lt, index, disconnection_complete_event(0x0080));
        let resumed = scans() == Some(0x02);
        lt.enqueue_event(cc(op::HCI_WRITE_SCAN_ENABLE, 0, &[]));
        let remove = handle(&mgmt_cmd(
            OP_REMOVE_DEVICE,
            index,
            &bd_then(&bd, &[ADDR_BREDR]),
        ));
        ok &= is_cmd_complete(&remove, OP_REMOVE_DEVICE, STATUS_SUCCESS) && scans() == Some(0x00);
        feed(
            &lt,
            index,
            bredr_event(EventCode::ConnectionRequest, &request),
        );
        let refused = sent_last(
            &lt,
            op::HCI_REJECT_CONNECTION_REQUEST,
            &bd_then(&bd, &[0x0F]),
        );
        bredr_teardown(previous);
        if !ok {
            return TestResult::Fail("ADD_DEVICE or REMOVE_DEVICE of a BR/EDR device failed");
        }
        if !accepted || !refused {
            return TestResult::Fail("the accept list did not decide who may connect");
        }
        if !quiet || !resumed {
            return TestResult::Fail("the page scan did not follow the link of the device");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/mgmt", smoke_mgmt_add_device_bredr);

    /// SET_SECURE_CONN in the order of Linux `set_secure_conn`: what the
    /// controller does on BR/EDR and Simple Pairing decide first, and a
    /// controller that does Secure Connections there is told once.
    fn smoke_mgmt_set_secure_conn() -> TestResult {
        use crate::smp::SecureConnections;
        let (lt, index) = setup_controller(controller::ControllerInfo::default());
        let mut ok = power_on(&lt, index, &[0u8; 248], &[0u8; 3], false, false);
        let set = |mode: u8| handle(&mgmt_cmd(OP_SET_SECURE_CONN, index, &[mode]));
        let wrote = |on: u8| sent_last(&lt, op::HCI_WRITE_SECURE_CONNECTIONS_HOST_SUPPORT, &[on]);
        ok &= is_cmd_status(&set(1), OP_SET_SECURE_CONN, STATUS_REJECTED);
        lt.enqueue_event(cc(op::HCI_WRITE_SIMPLE_PAIRING_MODE, 0, &[]));
        let ssp = handle(&mgmt_cmd(OP_SET_SSP, index, &[1]));
        ok &= is_cmd_complete(&ssp, OP_SET_SSP, STATUS_SUCCESS)
            && is_cmd_status(&set(3), OP_SET_SECURE_CONN, STATUS_INVALID_PARAMS);
        for (mode, is, on) in [
            (2, SecureConnections::Only, 1),
            (1, SecureConnections::On, 1),
            (0, SecureConnections::Off, 0),
        ] {
            lt.enqueue_event(cc(op::HCI_WRITE_SECURE_CONNECTIONS_HOST_SUPPORT, 0, &[]));
            ok &= is_cmd_complete(&set(mode), OP_SET_SECURE_CONN, STATUS_SUCCESS)
                && wrote(on)
                && secure_connections(index) == is;
            let sent = lt.sent_commands().len();
            ok &= is_cmd_complete(&set(mode), OP_SET_SECURE_CONN, STATUS_SUCCESS)
                && lt.sent_commands().len() == sent;
        }
        // One that does them for LE alone is not told.
        __test_set_capable(index, false);
        let sent = lt.sent_commands().len();
        ok &= is_cmd_complete(&set(1), OP_SET_SECURE_CONN, STATUS_SUCCESS)
            && lt.sent_commands().len() == sent
            && secure_connections(index) == SecureConnections::On;
        lt.enqueue_event(cc(op::HCI_WRITE_LE_HOST_SUPPORT, 0, &[]));
        let le = handle(&mgmt_cmd(OP_SET_LE, index, &[0]));
        ok &= is_cmd_complete(&le, OP_SET_LE, STATUS_SUCCESS)
            && is_cmd_status(&set(0), OP_SET_SECURE_CONN, STATUS_NOT_SUPPORTED);
        cleanup_mgmt();
        if !ok {
            return TestResult::Fail("SET_SECURE_CONN did not go by what the controller does");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/mgmt", smoke_mgmt_set_secure_conn);

    /// `hci_mgmt_cmd` for a socket without `HCI_SOCK_TRUSTED`: the read-only
    /// commands are answered, every other known one is PERMISSION_DENIED and
    /// an unknown one UNKNOWN_COMMAND, before parameters and index are looked
    /// at. READ_COMMANDS lists what the socket may use.
    fn smoke_mgmt_untrusted_socket_only_reads() -> TestResult {
        // Index of no controller: nothing here reaches one.
        const NO_CONTROLLER: u16 = 0xfffe;
        let status_of = |opcode: u16, index: u16| {
            let replies = handle_from(&mgmt_cmd(opcode, index, &[]), false, MgmtSocket::NONE);
            match replies.ok()?.as_slice() {
                [reply] if reply.len() >= 9 && reply[6..8] == opcode.to_le_bytes() => {
                    Some(reply[8])
                }
                _ => None,
            }
        };
        for &opcode in COMMANDS {
            let denied = status_of(opcode, NO_CONTROLLER) == Some(STATUS_PERMISSION_DENIED);
            if denied == UNTRUSTED_COMMANDS.contains(&opcode) {
                return TestResult::Fail("an untrusted socket must be denied all but the reads");
            }
        }
        // 0x0010 (ADD_UUID) is not implemented.
        if status_of(0x0010, NO_CONTROLLER) != Some(STATUS_UNKNOWN_COMMAND) {
            return TestResult::Fail("an unknown command must stay UNKNOWN_COMMAND");
        }
        for opcode in [OP_READ_VERSION, OP_READ_COMMANDS, OP_READ_INDEX_LIST] {
            if status_of(opcode, MGMT_INDEX_NONE) != Some(STATUS_SUCCESS) {
                return TestResult::Fail("an untrusted socket must be able to read");
            }
        }
        // A trusted socket gets as far as the parameters.
        let trusted = handle(&mgmt_cmd(OP_SET_POWERED, NO_CONTROLLER, &[]));
        if trusted
            != [cmd_status(
                NO_CONTROLLER,
                OP_SET_POWERED,
                STATUS_INVALID_PARAMS,
            )]
        {
            return TestResult::Fail("a trusted socket must reach the command");
        }
        let list = handle_from(
            &mgmt_cmd(OP_READ_COMMANDS, MGMT_INDEX_NONE, &[]),
            false,
            MgmtSocket::NONE,
        )
        .unwrap_or_default();
        let body = &list[0][9..];
        let word = |i: usize| u16::from_le_bytes([body[2 * i], body[2 * i + 1]]);
        let (commands, events) = (usize::from(word(0)), usize::from(word(1)));
        let events = 2 + commands..2 + commands + events;
        if commands != UNTRUSTED_COMMANDS.len()
            || events.clone().any(|i| word(i) == EV_NEW_LINK_KEY)
            || !events.clone().any(|i| word(i) == EV_INDEX_ADDED)
        {
            return TestResult::Fail("READ_COMMANDS must list what the socket may use");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/mgmt", smoke_mgmt_untrusted_socket_only_reads);
}

/// mgmt SET_PHY selection validation (#4064 remainder; the
/// advertising-instance and appearance halves are already in
/// tree): Linux `mgmt_set_phy` takes a selected-PHYs bitmask
/// (bit 0 = LE 1M, bit 1 = LE 2M, bit 2 = LE Coded) and
/// refuses an empty selection, unknown bits, or a PHY the
/// controller does not support — silently narrowing the
/// selection would advertise a PHY set userspace did not ask
/// for. The GET/SET_PHY_CONFIGURATION handlers above consume it.
pub const MGMT_PHY_LE_1M: u32 = 1 << 0;
pub const MGMT_PHY_LE_2M: u32 = 1 << 1;
pub const MGMT_PHY_LE_CODED: u32 = 1 << 2;
pub const MGMT_PHY_KNOWN: u32 = MGMT_PHY_LE_1M | MGMT_PHY_LE_2M | MGMT_PHY_LE_CODED;

pub fn phy_selection_valid(selected: u32, supported: u32) -> bool {
    selected != 0 && selected & !MGMT_PHY_KNOWN == 0 && selected & !supported == 0
}

#[cfg(test)]
mod w2l5_set_phy_tests {
    use super::{phy_selection_valid, MGMT_PHY_LE_1M, MGMT_PHY_LE_2M, MGMT_PHY_LE_CODED};

    #[test]
    fn phy_selection_validation() {
        let supported = MGMT_PHY_LE_1M | MGMT_PHY_LE_2M;
        assert!(phy_selection_valid(MGMT_PHY_LE_1M, supported));
        assert!(phy_selection_valid(supported, supported));
        assert!(!phy_selection_valid(0, supported));
        assert!(!phy_selection_valid(MGMT_PHY_LE_CODED, supported));
        assert!(!phy_selection_valid(1 << 9, u32::MAX));
    }
}
