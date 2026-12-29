// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Classic BR/EDR pairing policy: Secure Simple Pairing (SSP),
//! legacy PIN pairing, link keys and bonding.
//!
//! The controller runs the LMP pairing itself; the host answers the
//! controller's questions (Vol 4 Part E §7.7.22..§7.7.49): which IO
//! capability and authentication requirement to advertise, whether
//! to accept a Just Works confirmation or ask the user, which link
//! key to hand back on reconnect, and whether a new link key is
//! kept. This module is that policy as plain functions over a
//! per-link [`Pairing`] record, plus the [`LinkKeyStore`] mgmt keeps
//! per controller. The pump (`crate::pump`) feeds it the HCI events
//! and sends the commands it decides on; mgmt (`crate::mgmt`) carries
//! the user's answers and the keys to and from bluetoothd.
//!
//! ## Linux reference
//!
//! `net/bluetooth/hci_event.c`: `hci_conn_request_evt`,
//! `hci_pin_code_request_evt`, `hci_link_key_request_evt`,
//! `hci_link_key_notify_evt`, `hci_io_capa_request_evt`,
//! `hci_io_capa_reply_evt`, `hci_user_confirm_request_evt`,
//! `hci_simple_pair_complete_evt`, `hci_auth_complete_evt`,
//! `hci_get_auth_req`. `net/bluetooth/hci_core.c`:
//! `hci_persistent_key`, `hci_add_link_key`. `net/bluetooth/mgmt.c`:
//! `pair_device`, `load_link_keys`, `mgmt_status`.
//!
//! Persistence follows Linux: the kernel holds the keys for the
//! controller's lifetime and reports each new one to userspace with
//! mgmt NEW_LINK_KEY (`store_hint` says whether to keep it);
//! bluetoothd writes them to disk and hands them back with
//! LOAD_LINK_KEYS at start-up.

use alloc::vec::Vec;

use narf_filesystem::bluetooth::{BT_SECURITY_LOW, BT_SECURITY_MEDIUM};

// ── IO capability / authentication requirement (§7.1.29) ───────────

/// IO capability DisplayYesNo.
pub const IO_DISPLAY_YES_NO: u8 = 0x01;
/// IO capability NoInputNoOutput.
pub const IO_NO_INPUT_OUTPUT: u8 = 0x03;
/// mgmt's KeyboardDisplay (SMP value 0x04). BR/EDR has no such IO
/// capability; it is advertised as DisplayYesNo, as Linux does.
pub const IO_KEYBOARD_DISPLAY: u8 = 0x04;

/// Authentication_Requirements: no bonding, MITM not required.
pub const AT_NO_BONDING: u8 = 0x00;
/// Authentication_Requirements: no bonding, MITM required.
pub const AT_NO_BONDING_MITM: u8 = 0x01;
/// Authentication_Requirements: dedicated bonding, MITM not required.
pub const AT_DEDICATED_BONDING: u8 = 0x02;
/// Authentication_Requirements: dedicated bonding, MITM required.
pub const AT_DEDICATED_BONDING_MITM: u8 = 0x03;
/// Authentication_Requirements: general bonding, MITM not required.
pub const AT_GENERAL_BONDING: u8 = 0x04;
/// The bit of an authentication requirement that asks for a key protected
/// against a middleman.
pub const AT_MITM: u8 = 0x01;

/// "Not known yet" for the remote IO capability / authentication
/// requirement (Linux initialises both to 0xff).
pub const UNKNOWN: u8 = 0xFF;

/// Reject reason for a pairing this host will not do
/// (HCI_ERROR_PAIRING_NOT_ALLOWED, Vol 1 Part F §2.24).
pub const ERR_PAIRING_NOT_ALLOWED: u8 = 0x18;
/// Reject reason for a connection from a blocked or unwanted address
/// (Connection Rejected due to Unacceptable BD_ADDR, Vol 1 Part F §2.15).
pub const ERR_REJ_BAD_ADDR: u8 = 0x0F;
/// Reject reason when no room is left for another link
/// (Connection Rejected due to Limited Resources, Vol 1 Part F §2.13).
pub const ERR_REJ_LIMITED_RESOURCES: u8 = 0x0D;
/// Authentication Failure (Vol 1 Part F §2.6).
pub const ERR_AUTH_FAILURE: u8 = 0x05;

// ── Link key types (§7.7.24) ────────────────────────────────────────

/// Legacy combination key.
pub const LK_COMBINATION: u8 = 0x00;
/// Legacy unit key of the controller itself.
pub const LK_LOCAL_UNIT: u8 = 0x01;
/// Legacy unit key of the peer.
pub const LK_REMOTE_UNIT: u8 = 0x02;
/// Debug combination key: SSP with the published debug key pair.
pub const LK_DEBUG_COMBINATION: u8 = 0x03;
/// Unauthenticated combination key from P-192 SSP.
pub const LK_UNAUTH_COMBINATION_P192: u8 = 0x04;
/// Authenticated combination key from P-192 SSP.
pub const LK_AUTH_COMBINATION_P192: u8 = 0x05;
/// Changed combination key (Change_Connection_Link_Key).
pub const LK_CHANGED_COMBINATION: u8 = 0x06;
/// Unauthenticated combination key from P-256 SSP.
pub const LK_UNAUTH_COMBINATION_P256: u8 = 0x07;
/// Authenticated combination key from P-256 SSP.
pub const LK_AUTH_COMBINATION_P256: u8 = 0x08;

// ── Link key store ──────────────────────────────────────────────────

/// Most link keys that one LOAD_LINK_KEYS takes (Linux `load_link_keys`,
/// `max_key_count`).
pub const MAX_LINK_KEYS: usize = (u16::MAX as usize - 3) / 25;

/// One BR/EDR link key, in the shape mgmt `mgmt_link_key_info`
/// carries it (address type is always BR/EDR).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct LinkKey {
    /// Peer address, wire order.
    pub bd_addr: [u8; 6],
    /// Key type (§7.7.24).
    pub key_type: u8,
    /// The 128-bit key, wire order.
    pub value: [u8; 16],
    /// PIN length for a legacy key (0 for SSP keys).
    pub pin_len: u8,
}

impl LinkKey {
    /// Whether the key came from an authenticated (MITM-protected)
    /// pairing: an authenticated SSP key, or a legacy key from a
    /// 16-digit PIN (Linux `hci_conn_check_link_mode` /
    /// `hci_link_key_request_evt`).
    pub fn authenticated(&self) -> bool {
        matches!(
            self.key_type,
            LK_AUTH_COMBINATION_P192 | LK_AUTH_COMBINATION_P256
        ) || (self.key_type == LK_COMBINATION && self.pin_len == 16)
    }

    /// Whether the key came from Secure Simple Pairing, which its peer
    /// does then.
    pub fn from_simple_pairing(&self) -> bool {
        matches!(
            self.key_type,
            LK_UNAUTH_COMBINATION_P192
                | LK_AUTH_COMBINATION_P192
                | LK_UNAUTH_COMBINATION_P256
                | LK_AUTH_COMBINATION_P256
        )
    }
}

/// The link keys one controller knows (Linux `hdev->link_keys`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LinkKeyStore {
    keys: Vec<LinkKey>,
}

impl LinkKeyStore {
    pub const fn new() -> Self {
        Self { keys: Vec::new() }
    }

    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    pub fn lookup(&self, bd_addr: &[u8; 6]) -> Option<&LinkKey> {
        self.keys.iter().find(|k| k.bd_addr == *bd_addr)
    }

    /// Store `key`, replacing any key for the same peer. Returns the
    /// replaced key's type. Only the keys of one load command are limited
    /// (Linux `hci_add_link_key`).
    pub fn store(&mut self, key: LinkKey) -> Option<u8> {
        let old = self
            .keys
            .iter()
            .position(|k| k.bd_addr == key.bd_addr)
            .map(|i| self.keys.remove(i).key_type);
        self.keys.push(key);
        old
    }

    /// Drop the key for `bd_addr`. True when one was held.
    pub fn forget(&mut self, bd_addr: &[u8; 6]) -> bool {
        let before = self.keys.len();
        self.keys.retain(|k| k.bd_addr != *bd_addr);
        self.keys.len() != before
    }

    pub fn clear(&mut self) {
        self.keys.clear();
    }

    pub fn iter(&self) -> impl Iterator<Item = &LinkKey> {
        self.keys.iter()
    }
}

// ── Per-link pairing state ──────────────────────────────────────────

/// Which user answer a pairing is parked on.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum UserWait {
    /// PIN Code Request (legacy pairing): PIN_CODE_REPLY / NEG_REPLY.
    PinCode,
    /// User Confirmation Request: USER_CONFIRM_REPLY / NEG_REPLY.
    Confirm,
    /// User Passkey Request: USER_PASSKEY_REPLY / NEG_REPLY.
    Passkey,
}

/// The pairing slice of one BR/EDR link (the fields of Linux's
/// `hci_conn` the pairing events read and write).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pairing {
    /// Peer address, wire order.
    pub bd_addr: [u8; 6],
    /// ACL handle once the link is up.
    pub handle: Option<u16>,
    /// IO capability this host advertises for the link.
    pub io_capability: u8,
    /// Authentication requirement this host asks for.
    pub auth_type: u8,
    /// Peer's IO capability from IO Capability Response.
    pub remote_cap: u8,
    /// Peer's authentication requirement from IO Capability Response.
    pub remote_auth: u8,
    /// This host asked for authentication (Linux `HCI_CONN_AUTH_PEND`).
    pub auth_pending: bool,
    /// Switch encryption on once authentication completes (Linux
    /// `HCI_CONN_ENCRYPT_PEND`).
    pub encrypt_pending: bool,
    /// mgmt PAIR_DEVICE owns this pairing and is owed its Command
    /// Complete.
    pub mgmt_pair: bool,
    /// The ACL was paged for this pairing (Linux
    /// `CONN_REASON_PAIR_DEVICE`): a cancel takes the link down.
    pub paged_for_pair: bool,
    /// PIN length the user gave (legacy pairing), recorded with the key.
    pub pin_len: u8,
    /// Drop the link key when the link goes down (Linux
    /// `HCI_CONN_FLUSH_KEY`): set for keys that are not to persist.
    pub flush_key: bool,
    /// The user answer the pairing is waiting for, if any.
    pub waiting: Option<UserWait>,
    /// A channel on this link needs a key protected against a middleman
    /// (Linux `pending_sec_level` above `BT_SECURITY_MEDIUM`). The MITM
    /// bit of `auth_type` only says that this host would like one.
    pub mitm_required: bool,
    /// A program on this host asked for the security of the link (Linux
    /// `HCI_CONN_AUTH_INITIATOR`).
    pub initiator: bool,
    /// The controller gave an all-zero link key before the link was up:
    /// the link ends as soon as it is.
    pub zero_key: bool,
    /// The most that programs have asked of the link, or PAIR_DEVICE for
    /// them (Linux `pending_sec_level`), since it had a key whose type
    /// says what it gives.
    pub level_asked: u8,
    /// The link's key has a type that says nothing of its level (see
    /// [`Self::set_key`]).
    pub unrated_key: bool,
}

impl Pairing {
    /// A link this host did not start pairing on (an inbound
    /// connection, or a page for something else). Linux
    /// `hci_conn_add`: general bonding, remote unknown.
    pub fn new(bd_addr: [u8; 6], io_capability: u8) -> Self {
        Self {
            bd_addr,
            handle: None,
            io_capability,
            auth_type: AT_GENERAL_BONDING,
            remote_cap: UNKNOWN,
            remote_auth: UNKNOWN,
            auth_pending: false,
            encrypt_pending: false,
            mgmt_pair: false,
            paged_for_pair: false,
            pin_len: 0,
            flush_key: false,
            waiting: None,
            mitm_required: false,
            initiator: false,
            zero_key: false,
            level_asked: BT_SECURITY_LOW,
            unrated_key: false,
        }
    }

    /// The link has a key of `key_type` from here on (Linux
    /// `conn_set_key`). A unit or a debug key says nothing of the level:
    /// the link gets [`Self::level_asked`] with it.
    pub fn set_key(&mut self, key_type: u8) {
        self.unrated_key = matches!(
            key_type,
            LK_LOCAL_UNIT | LK_REMOTE_UNIT | LK_DEBUG_COMBINATION
        );
        if !self.unrated_key {
            self.level_asked = BT_SECURITY_LOW;
        }
    }

    /// Arm the record for a mgmt PAIR_DEVICE with `io_cap` (Linux
    /// `pair_device`: dedicated bonding, MITM unless the caller is
    /// NoInputNoOutput).
    pub fn arm_pair_device(&mut self, io_cap: u8) {
        self.io_capability = io_cap;
        self.auth_type = if io_cap == IO_NO_INPUT_OUTPUT {
            AT_DEDICATED_BONDING
        } else {
            AT_DEDICATED_BONDING_MITM
        };
        self.mgmt_pair = true;
        self.initiator = true;
        self.level_asked = self.level_asked.max(BT_SECURITY_MEDIUM);
    }
}

/// Authentication requirement to answer a peer that already told us
/// its own (Linux `hci_get_auth_req`).
pub fn auth_req(p: &Pairing) -> u8 {
    // A peer that asked for no bonding is followed.
    if p.remote_auth == AT_NO_BONDING || p.remote_auth == AT_NO_BONDING_MITM {
        return p.remote_auth | (p.auth_type & 0x01);
    }
    // Both sides can do MITM: require it.
    if p.remote_cap != IO_NO_INPUT_OUTPUT && p.io_capability != IO_NO_INPUT_OUTPUT {
        return p.remote_auth | 0x01;
    }
    // No MITM is possible: drop the peer's MITM bit.
    (p.remote_auth & !0x01) | (p.auth_type & 0x01)
}

/// Answer to an IO Capability Request.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum IoCapAnswer {
    /// IO_Capability_Request_Reply with these fields.
    Reply { io_cap: u8, oob: u8, auth: u8 },
    /// IO_Capability_Request_Negative_Reply, pairing not allowed.
    Reject,
}

/// Decide the IO Capability Request answer and record the
/// requirement asked for (Linux `hci_io_capa_request_evt`).
/// `bondable` is mgmt's BONDABLE setting. Without it, only a pairing that
/// a program here asked for goes on, or one that leaves no bond.
pub fn io_capability_answer(p: &mut Pairing, bondable: bool) -> IoCapAnswer {
    if !bondable && !p.initiator && (p.remote_auth & !0x01) != AT_NO_BONDING {
        return IoCapAnswer::Reject;
    }
    let io_cap = if p.io_capability == IO_KEYBOARD_DISPLAY {
        IO_DISPLAY_YES_NO
    } else {
        p.io_capability
    };
    if p.remote_auth == UNKNOWN {
        // We start: no remote information yet. Ask for MITM when
        // our IO allows it, except for no-bonding.
        if p.io_capability != IO_NO_INPUT_OUTPUT && p.auth_type != AT_NO_BONDING {
            p.auth_type |= 0x01;
        }
    } else {
        p.auth_type = auth_req(p);
    }
    if !bondable {
        p.auth_type &= AT_NO_BONDING_MITM;
    }
    IoCapAnswer::Reply {
        io_cap,
        oob: 0,
        auth: p.auth_type,
    }
}

/// Answer to a User Confirmation Request.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ConfirmAnswer {
    /// User_Confirmation_Request_Reply without asking.
    AutoAccept,
    /// User_Confirmation_Request_Negative_Reply.
    Reject,
    /// Ask userspace (mgmt USER_CONFIRM_REQUEST). `confirm_hint` 1
    /// means "authorise this Just Works pairing" rather than
    /// "compare these numbers".
    Ask { confirm_hint: u8 },
}

/// Decide the User Confirmation Request answer (Linux
/// `hci_user_confirm_request_evt`). `have_key` is whether a link key
/// for the peer is already held.
pub fn user_confirm_answer(p: &Pairing, have_key: bool) -> ConfirmAnswer {
    let loc_mitm = p.auth_type & 0x01 != 0;
    let rem_mitm = p.remote_auth & 0x01 != 0;
    // We need MITM but the peer cannot provide it.
    if p.mitm_required && p.remote_cap == IO_NO_INPUT_OUTPUT {
        return ConfirmAnswer::Reject;
    }
    // No side requires MITM: Just Works.
    if (!loc_mitm || p.remote_cap == IO_NO_INPUT_OUTPUT)
        && (!rem_mitm || p.io_capability == IO_NO_INPUT_OUTPUT)
    {
        // Not our pairing, and the user could have been asked:
        // ask them to authorise it.
        if !p.auth_pending && p.io_capability != IO_NO_INPUT_OUTPUT && (loc_mitm || rem_mitm) {
            return ConfirmAnswer::Ask { confirm_hint: 1 };
        }
        // A key is already held: the peer may be an impostor, so the
        // user decides.
        if have_key {
            return ConfirmAnswer::Ask { confirm_hint: 1 };
        }
        return ConfirmAnswer::AutoAccept;
    }
    ConfirmAnswer::Ask { confirm_hint: 0 }
}

/// Whether a held key may answer a Link Key Request on this link
/// (Linux `hci_link_key_request_evt`): an unauthenticated key is
/// refused when MITM is required, and one from a PIN of fewer than 16
/// digits when a channel needs an authenticated key, so the controller
/// re-pairs.
pub fn key_usable(key: &LinkKey, p: Option<&Pairing>) -> bool {
    let Some(p) = p else {
        return true;
    };
    let mitm = p.auth_type != UNKNOWN && p.auth_type & 0x01 != 0;
    if mitm
        && matches!(
            key.key_type,
            LK_UNAUTH_COMBINATION_P192 | LK_UNAUTH_COMBINATION_P256
        )
    {
        return false;
    }
    !(p.mitm_required && key.key_type == LK_COMBINATION && key.pin_len < 16)
}

/// How a Link Key Notification is recorded (Linux
/// `hci_add_link_key` + `hci_persistent_key`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NewKey {
    /// Key type to store: a changed combination key keeps the type
    /// of the key it replaced.
    pub stored_type: u8,
    /// Whether the key outlives the link (mgmt NEW_LINK_KEY
    /// `store_hint`); a key that does not is dropped at disconnect.
    pub persistent: bool,
}

/// Classify a notified key of `key_type` that replaces a key of
/// `old_key_type` (if one was held).
pub fn classify_new_key(p: Option<&Pairing>, key_type: u8, old_key_type: Option<u8>) -> NewKey {
    // Some controllers send a changed combination key for legacy
    // pairing with no key before it: that is a combination key.
    let key_type = if key_type == LK_CHANGED_COMBINATION
        && old_key_type.is_none()
        && p.is_none_or(|p| p.remote_auth == UNKNOWN)
    {
        LK_COMBINATION
    } else {
        key_type
    };
    let stored_type = match (key_type, old_key_type) {
        (LK_CHANGED_COMBINATION, Some(old)) => old,
        _ => key_type,
    };
    NewKey {
        stored_type,
        persistent: persistent_key(p, key_type, old_key_type),
    }
}

/// Whether a new link key is to be kept after the link goes down
/// (Linux `hci_persistent_key`). `key_type` is the notified type,
/// `old_key_type` the type of the key it replaced, if any.
fn persistent_key(p: Option<&Pairing>, key_type: u8, old_key_type: Option<u8>) -> bool {
    // Legacy keys.
    if key_type < LK_DEBUG_COMBINATION {
        return true;
    }
    // Debug keys are not secure.
    if key_type == LK_DEBUG_COMBINATION {
        return false;
    }
    // A changed combination key with no key before it.
    if key_type == LK_CHANGED_COMBINATION && old_key_type.is_none() {
        return false;
    }
    // Security mode 3: no link record.
    let Some(p) = p else {
        return true;
    };
    // Neither side asked for no-bonding.
    if p.auth_type > AT_NO_BONDING_MITM && p.remote_auth > AT_NO_BONDING_MITM {
        return true;
    }
    // Either side asked for dedicated bonding.
    matches!(
        p.auth_type,
        AT_DEDICATED_BONDING | AT_DEDICATED_BONDING_MITM
    ) || matches!(
        p.remote_auth,
        AT_DEDICATED_BONDING | AT_DEDICATED_BONDING_MITM
    )
}

// ── mgmt status for an HCI error (Linux `mgmt_status`) ──────────────

/// mgmt status codes (BlueZ `doc/mgmt-api.txt`).
pub mod mgmt_status {
    pub const SUCCESS: u8 = 0x00;
    pub const NOT_CONNECTED: u8 = 0x02;
    pub const FAILED: u8 = 0x03;
    pub const CONNECT_FAILED: u8 = 0x04;
    pub const AUTH_FAILED: u8 = 0x05;
    pub const NOT_PAIRED: u8 = 0x06;
    pub const NO_RESOURCES: u8 = 0x07;
    pub const TIMEOUT: u8 = 0x08;
    pub const ALREADY_CONNECTED: u8 = 0x09;
    pub const BUSY: u8 = 0x0a;
    pub const REJECTED: u8 = 0x0b;
    pub const NOT_SUPPORTED: u8 = 0x0c;
    pub const INVALID_PARAMS: u8 = 0x0d;
    pub const DISCONNECTED: u8 = 0x0e;
}

/// mgmt status for an HCI error code (Linux `mgmt_status_table`); a code
/// past that table is FAILED.
pub fn mgmt_status_for(hci_status: u8) -> u8 {
    use mgmt_status::*;
    match hci_status {
        0x00 => SUCCESS,
        0x01 => 0x01, // UNKNOWN_COMMAND
        0x02 => NOT_CONNECTED,
        0x04 | 0x3e | 0x3f => CONNECT_FAILED,
        0x05 | 0x06 | 0x3d => AUTH_FAILED,
        0x07 | 0x09 | 0x0a | 0x0d | 0x14 => NO_RESOURCES,
        0x08 | 0x10 | 0x22 | 0x28 | 0x3c => TIMEOUT,
        0x0b => ALREADY_CONNECTED,
        0x0c | 0x17 | 0x32 | 0x38 | 0x3a => BUSY,
        0x0e | 0x0f | 0x18 | 0x1b..=0x1d | 0x25 | 0x2d | 0x2f | 0x39 => REJECTED,
        0x11 | 0x1a | 0x20 | 0x27 | 0x29 | 0x2e | 0x37 => NOT_SUPPORTED,
        0x12 | 0x1e | 0x2c | 0x30 | 0x36 | 0x3b => INVALID_PARAMS,
        0x13 | 0x15 | 0x16 => DISCONNECTED,
        _ => FAILED,
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn pairing(io: u8, auth: u8, remote_cap: u8, remote_auth: u8) -> Pairing {
        let mut p = Pairing::new([1, 2, 3, 4, 5, 6], io);
        p.auth_type = auth;
        p.remote_cap = remote_cap;
        p.remote_auth = remote_auth;
        p
    }

    /// `hci_get_auth_req`, `hci_io_capa_request_evt` and
    /// `hci_user_confirm_request_evt` decisions, case by case.
    fn smoke_classic_security_ssp_policy() -> TestResult {
        // Peer asked for no bonding: followed.
        let nb = auth_req(&pairing(
            IO_DISPLAY_YES_NO,
            AT_GENERAL_BONDING,
            0x01,
            AT_NO_BONDING,
        ));
        // Both can do MITM: required.
        let mitm = auth_req(&pairing(
            IO_DISPLAY_YES_NO,
            AT_GENERAL_BONDING,
            IO_DISPLAY_YES_NO,
            AT_GENERAL_BONDING,
        ));
        // We are NoIO: the peer's MITM bit is dropped.
        let jw = auth_req(&pairing(
            IO_NO_INPUT_OUTPUT,
            AT_GENERAL_BONDING,
            IO_DISPLAY_YES_NO,
            AT_GENERAL_BONDING | 1,
        ));
        if nb != AT_NO_BONDING || mitm != AT_GENERAL_BONDING | 1 || jw != AT_GENERAL_BONDING {
            return TestResult::Fail("auth_req does not match hci_get_auth_req");
        }
        // Not bondable and the peer wants bonding: refused.
        let mut p = pairing(
            IO_DISPLAY_YES_NO,
            AT_GENERAL_BONDING,
            0x01,
            AT_GENERAL_BONDING,
        );
        if io_capability_answer(&mut p, false) != IoCapAnswer::Reject {
            return TestResult::Fail("non-bondable bonding pairing was not refused");
        }
        // Unless a program here asked for the link's security.
        p.initiator = true;
        if io_capability_answer(&mut p, false) == IoCapAnswer::Reject {
            return TestResult::Fail("a pairing this host asked for was refused");
        }
        // We start: KeyboardDisplay is sent as DisplayYesNo with MITM.
        let mut p = Pairing::new([1, 2, 3, 4, 5, 6], IO_KEYBOARD_DISPLAY);
        let start = io_capability_answer(&mut p, true);
        if start
            != (IoCapAnswer::Reply {
                io_cap: IO_DISPLAY_YES_NO,
                oob: 0,
                auth: AT_GENERAL_BONDING | 1,
            })
        {
            return TestResult::Fail("initiating IO capability reply wrong");
        }
        // MITM needed but the peer is NoIO: rejected.
        let mut p = pairing(
            IO_DISPLAY_YES_NO,
            AT_DEDICATED_BONDING_MITM,
            IO_NO_INPUT_OUTPUT,
            0x02,
        );
        p.mitm_required = true;
        if user_confirm_answer(&p, false) != ConfirmAnswer::Reject {
            return TestResult::Fail("MITM pairing with a NoIO peer was not rejected");
        }
        // MITM wished for only: the pairing we started goes on as Just
        // Works, and one the peer started is for the user to authorise.
        p.mitm_required = false;
        let peers = user_confirm_answer(&p, false);
        p.auth_pending = true;
        if peers != (ConfirmAnswer::Ask { confirm_hint: 1 })
            || user_confirm_answer(&p, false) != ConfirmAnswer::AutoAccept
        {
            return TestResult::Fail("a NoIO peer could not pair without MITM");
        }
        // Just Works with a key already held: the user decides.
        let p = pairing(
            IO_NO_INPUT_OUTPUT,
            AT_GENERAL_BONDING,
            0x03,
            AT_GENERAL_BONDING,
        );
        if user_confirm_answer(&p, false) != ConfirmAnswer::AutoAccept
            || user_confirm_answer(&p, true) != (ConfirmAnswer::Ask { confirm_hint: 1 })
        {
            return TestResult::Fail("Just Works confirmation decision wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "bluetooth/classic_security",
        smoke_classic_security_ssp_policy
    );

    /// `hci_persistent_key`, the changed-combination fixups, key
    /// usability under MITM, the store's eviction and mgmt statuses.
    fn smoke_classic_security_keys() -> TestResult {
        let gb = pairing(
            IO_NO_INPUT_OUTPUT,
            AT_GENERAL_BONDING,
            0x03,
            AT_GENERAL_BONDING,
        );
        let nb = pairing(IO_NO_INPUT_OUTPUT, AT_NO_BONDING, 0x03, AT_NO_BONDING);
        let cases = [
            (
                Some(&gb),
                LK_UNAUTH_COMBINATION_P192,
                None,
                LK_UNAUTH_COMBINATION_P192,
                true,
            ),
            (
                Some(&nb),
                LK_UNAUTH_COMBINATION_P192,
                None,
                LK_UNAUTH_COMBINATION_P192,
                false,
            ),
            (Some(&nb), LK_COMBINATION, None, LK_COMBINATION, true),
            (
                None,
                LK_DEBUG_COMBINATION,
                None,
                LK_DEBUG_COMBINATION,
                false,
            ),
            (
                Some(&gb),
                LK_CHANGED_COMBINATION,
                Some(LK_AUTH_COMBINATION_P256),
                LK_AUTH_COMBINATION_P256,
                true,
            ),
        ];
        for (p, t, old, want_type, want_persist) in cases {
            let k = classify_new_key(p, t, old);
            if k.stored_type != want_type || k.persistent != want_persist {
                return TestResult::Fail("classify_new_key does not match hci_persistent_key");
            }
        }
        let unauth = LinkKey {
            bd_addr: [0; 6],
            key_type: LK_UNAUTH_COMBINATION_P256,
            value: [0; 16],
            pin_len: 0,
        };
        let mitm = pairing(IO_DISPLAY_YES_NO, AT_DEDICATED_BONDING_MITM, 0x01, 0xFF);
        if key_usable(&unauth, Some(&mitm))
            || !key_usable(&unauth, Some(&gb))
            || !key_usable(&unauth, None)
        {
            return TestResult::Fail("unauthenticated key usability wrong");
        }
        // A channel that needs an authenticated key takes one from a
        // 16-digit PIN only.
        let mut high = gb.clone();
        high.mitm_required = true;
        let from_pin = |pin_len| LinkKey {
            key_type: LK_COMBINATION,
            pin_len,
            ..unauth
        };
        if key_usable(&from_pin(4), Some(&high))
            || !key_usable(&from_pin(16), Some(&high))
            || !key_usable(&from_pin(4), Some(&gb))
        {
            return TestResult::Fail("PIN key usability wrong");
        }
        let mut store = LinkKeyStore::new();
        for i in 0..=MAX_LINK_KEYS {
            let mut k = unauth;
            k.bd_addr = [(i >> 8) as u8, i as u8, 0, 0, 0, 0];
            store.store(k);
        }
        if store.len() != MAX_LINK_KEYS + 1 || store.lookup(&[0; 6]).is_none() {
            return TestResult::Fail("a pairing cost another peer its link key");
        }
        if mgmt_status_for(0x05) != mgmt_status::AUTH_FAILED
            || mgmt_status_for(0x04) != mgmt_status::CONNECT_FAILED
            || mgmt_status_for(0x13) != mgmt_status::DISCONNECTED
            || mgmt_status_for(0x3E) != mgmt_status::CONNECT_FAILED
            || mgmt_status_for(0x1F) != mgmt_status::FAILED
        {
            return TestResult::Fail("mgmt_status_for does not match mgmt_status");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/classic_security", smoke_classic_security_keys);

    /// Every HCI error gives the status that Linux's `mgmt_status_table`
    /// has for it.
    fn smoke_classic_security_mgmt_status_table() -> TestResult {
        const TABLE: [u8; 65] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x05, 0x07, 0x08, 0x07, 0x07, 0x09, 0x0a, 0x07,
            0x0b, 0x0b, 0x08, 0x0c, 0x0d, 0x0e, 0x07, 0x0e, 0x0e, 0x0a, 0x0b, 0x03, 0x0c, 0x0b,
            0x0b, 0x0b, 0x0d, 0x03, 0x0c, 0x03, 0x08, 0x03, 0x03, 0x0b, 0x03, 0x0c, 0x08, 0x0c,
            0x03, 0x03, 0x0d, 0x0b, 0x0c, 0x0b, 0x0d, 0x03, 0x0a, 0x03, 0x03, 0x03, 0x0d, 0x0c,
            0x0a, 0x0b, 0x0a, 0x0d, 0x08, 0x05, 0x04, 0x04, 0x03,
        ];
        let mut expected = TABLE.iter().zip(0u8..);
        if expected.any(|(status, code)| mgmt_status_for(code) != *status) {
            return TestResult::Fail("an HCI error did not give its mgmt status");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "bluetooth/classic_security",
        smoke_classic_security_mgmt_status_table
    );
}
