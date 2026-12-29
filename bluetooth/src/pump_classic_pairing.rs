//! Classic BR/EDR pairing on the event pump: inbound connection
//! acceptance, Secure Simple Pairing and legacy PIN pairing, and
//! link keys.
//!
//! This is the event-handling half of Linux's BR/EDR security in
//! `net/bluetooth/hci_event.c` (`hci_conn_request_evt`,
//! `hci_link_key_request_evt`, `hci_link_key_notify_evt`,
//! `hci_pin_code_request_evt`, `hci_io_capa_request_evt`,
//! `hci_io_capa_reply_evt`, `hci_user_confirm_request_evt`,
//! `hci_user_passkey_request_evt`, `hci_user_passkey_notify_evt`,
//! `hci_remote_oob_data_request_evt`, `hci_simple_pair_complete_evt`,
//! `hci_auth_complete_evt`) and of mgmt's `pair_device` /
//! `cancel_pair_device` / `user_pairing_resp` for BR/EDR. The
//! decisions themselves (which auth requirement, whether to ask the
//! user, whether a key persists) are the pure functions of
//! [`crate::classic_security`]; this file only turns events into
//! commands and mgmt events. Link keys live in mgmt's per-controller
//! store (Linux `hdev->link_keys`), which bluetoothd fills with
//! LOAD_LINK_KEYS and learns new keys from via NEW_LINK_KEY.
//!
//! The controller does the pairing itself (LMP); the host only
//! answers its questions. A mgmt PAIR_DEVICE asks the controller to
//! authenticate the link (paging the peer first when no link is up)
//! and then to encrypt it; the pairing completes when encryption
//! is on, or fails with the HCI status the controller reports.

use alloc::vec::Vec;

use narf_filesystem::bluetooth::{BT_SECURITY_HIGH, BT_SECURITY_MEDIUM};

use super::{with_core, OutboundKind, OutboundState, PumpCore, STATUS_KEY_MISSING};
use crate::classic::{self, ClassicPhase};
use crate::classic_security::{
    self as sec, ConfirmAnswer, IoCapAnswer, LinkKey, Pairing, UserWait,
};
use crate::event::{
    parse_bd_addr_event, AuthenticationComplete, ConnectionRequest, EventCode,
    IoCapabilityResponse, LinkKeyNotification, SimplePairingComplete, UserConfirmationRequest,
    UserPasskeyNotification,
};
use crate::gap;
use crate::hci::Event;
use crate::opcode as op;

/// Most BR/EDR links (and so pairing records) one controller keeps.
/// An inbound Connection Request beyond it is refused with Limited
/// Resources rather than accepted and left without a record.
pub(crate) const MAX_CLASSIC_PAIRINGS: usize = 16;

/// ACL link type in a Connection Request (§7.7.4).
const LINK_TYPE_ACL: u8 = 0x01;

/// HCI error 0x1F, Unspecified Error.
const ERR_UNSPECIFIED: u8 = 0x1F;

/// Role byte for Accept_Connection_Request: stay peripheral (Linux
/// answers 0x01 unless the host asked to be central).
const ROLE_REMAIN_PERIPHERAL: u8 = 0x01;
/// The other one: ask for a role switch.
const ROLE_BECOME_CENTRAL: u8 = 0x00;

/// Why [`classic_pair`] could not start a pairing.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ClassicPairError {
    /// A pairing with this peer is already owned by PAIR_DEVICE, or
    /// the controller is busy paging another peer.
    Busy,
    /// The transport refused the command.
    Transport,
}

impl PumpCore {
    /// The pairing record for `bd`, if one exists.
    fn pairing(&self, bd: &[u8; 6]) -> Option<&Pairing> {
        self.classic_pairings.iter().find(|p| &p.bd_addr == bd)
    }

    /// The pairing record for `bd`, if one exists, to change.
    fn pairing_mut(&mut self, bd: &[u8; 6]) -> Option<&mut Pairing> {
        self.classic_pairings.iter_mut().find(|p| &p.bd_addr == bd)
    }

    /// The pairing record for `bd`, made on first use with mgmt's IO
    /// capability (Linux makes the record with the `hci_conn`). When
    /// the table is full the oldest record with no link is dropped;
    /// failing that, the oldest record.
    fn pairing_entry(&mut self, bd: &[u8; 6]) -> &mut Pairing {
        if let Some(i) = self.classic_pairings.iter().position(|p| &p.bd_addr == bd) {
            return &mut self.classic_pairings[i];
        }
        if self.classic_pairings.len() >= MAX_CLASSIC_PAIRINGS {
            let victim = self
                .classic_pairings
                .iter()
                .position(|p| p.handle.is_none() && !p.mgmt_pair)
                .unwrap_or(0);
            self.classic_pairings.remove(victim);
        }
        let io = crate::mgmt::io_capability(self.index as u16);
        let mut record = Pairing::new(*bd, io);
        // With its link, the record ends when that does.
        record.handle = self.bredr_handle_for(bd);
        self.classic_pairings.push(record);
        self.classic_pairings.last_mut().unwrap()
    }

    /// The live BR/EDR ACL handle to `bd`, if any.
    fn bredr_handle_for(&self, bd: &[u8; 6]) -> Option<u16> {
        self.connections
            .iter()
            .find(|c| !c.le && c.peer_addr[1..7] == bd[..])
            .map(|c| c.handle)
    }

    /// Send a Classic command, ignoring a transport refusal: the
    /// controller times the pairing step out on its side, and the
    /// failure reaches mgmt through the completion events.
    fn send_classic(&mut self, cmd: &crate::hci::Command) {
        let _ = self.send_command_obj(cmd);
    }

    /// Fail a PAIR_DEVICE-owned pairing with `bd` with mgmt `status`
    /// and clear the record's pairing state.
    fn fail_classic_pair(&mut self, bd: [u8; 6], mgmt_status: u8) {
        if let Some(p) = self.pairing_mut(&bd) {
            let owned = p.mgmt_pair;
            p.mgmt_pair = false;
            p.encrypt_pending = false;
            p.auth_pending = false;
            p.waiting = None;
            if owned {
                crate::mgmt::bredr_pairing_complete(self.index, bd, mgmt_status);
            }
        }
    }

    /// Handle one Classic security event. Returns false for events
    /// that are not ours, so the caller's fallback can carry on.
    pub(super) fn on_classic_security_event(&mut self, event: &Event) -> bool {
        let index = self.index;
        let code = event.code;
        if code == EventCode::ConnectionRequest as u8 {
            if let Some(req) = ConnectionRequest::parse(event) {
                self.on_connection_request(&req);
            }
        } else if code == EventCode::LinkKeyRequest as u8 {
            if let Some(bd) = parse_bd_addr_event(event, EventCode::LinkKeyRequest) {
                self.on_link_key_request(bd);
            }
        } else if code == EventCode::LinkKeyNotification as u8 {
            if let Some(n) = LinkKeyNotification::parse(event) {
                self.on_link_key_notification(&n);
            }
        } else if code == EventCode::PinCodeRequest as u8 {
            if let Some(bd) = parse_bd_addr_event(event, EventCode::PinCodeRequest) {
                self.on_pin_code_request(bd);
            }
        } else if code == EventCode::IoCapabilityRequest as u8 {
            if let Some(bd) = parse_bd_addr_event(event, EventCode::IoCapabilityRequest) {
                let bondable = crate::mgmt::bondable(index as u16);
                let answer = sec::io_capability_answer(self.pairing_entry(&bd), bondable);
                let cmd = match answer {
                    IoCapAnswer::Reply { io_cap, auth } => {
                        let oob = crate::mgmt::bredr_present(index as u16, &bd);
                        classic::build_io_capability_reply_raw(bd, io_cap, oob, auth)
                    }
                    IoCapAnswer::Reject => classic::build_io_capability_negative_reply(
                        bd,
                        sec::ERR_PAIRING_NOT_ALLOWED,
                    ),
                };
                self.send_classic(&cmd);
            }
        } else if code == EventCode::IoCapabilityResponse as u8 {
            if let Some(r) = IoCapabilityResponse::parse(event) {
                let p = self.pairing_entry(&r.bd_addr);
                p.remote_cap = r.io_capability;
                p.remote_auth = r.authentication_requirements;
            }
        } else if code == EventCode::UserConfirmationRequest as u8 {
            if let Some(req) = UserConfirmationRequest::parse(event) {
                self.on_user_confirm_request(req.bd_addr, req.numeric_value);
            }
        } else if code == EventCode::UserPasskeyRequest as u8 {
            if let Some(bd) = parse_bd_addr_event(event, EventCode::UserPasskeyRequest) {
                self.pairing_entry(&bd).waiting = Some(UserWait::Passkey);
                crate::mgmt::bredr_user_passkey_request(index, bd);
            }
        } else if code == EventCode::UserPasskeyNotification as u8 {
            if let Some(n) = UserPasskeyNotification::parse(event) {
                crate::mgmt::bredr_passkey_notify(index, n.bd_addr, n.passkey);
            }
        } else if code == EventCode::RemoteOobDataRequest as u8 {
            // No OOB data is ever offered (IO Capability Reply sends
            // OOB 0), so a request for it is refused.
            if let Some(bd) = parse_bd_addr_event(event, EventCode::RemoteOobDataRequest) {
                let cmd = match crate::mgmt::bredr_answer(index as u16, &bd) {
                    Some(values) => classic::build_remote_oob_data_reply(bd, &values),
                    None => classic::build_remote_oob_data_negative_reply(bd),
                };
                self.send_classic(&cmd);
            }
        } else if code == EventCode::SimplePairingComplete as u8 {
            if let Some(c) = SimplePairingComplete::parse(event) {
                self.on_simple_pairing_complete(c.status, c.bd_addr);
            }
        } else if code == EventCode::AuthenticationComplete as u8 {
            if let Some(a) = AuthenticationComplete::parse(event) {
                self.on_authentication_complete(a.status, a.handle);
                // An encrypted link may have a stronger key now.
                self.on_link_authenticated(a.status, a.handle);
            }
        } else {
            return false;
        }
        true
    }

    /// Connection Request (§7.7.4, Linux `hci_conn_request_evt`).
    /// A request under our own address, a blocked peer and one to a
    /// controller that is not connectable are refused with
    /// Unacceptable BD_ADDR; so are synchronous links, which no
    /// listener here accepts. A full link table refuses
    /// with Limited Resources. Anything else is accepted, in the role of
    /// [`Self::role_for_incoming`].
    fn on_connection_request(&mut self, req: &ConnectionRequest) {
        let index = self.index as u16;
        let mut key = [0u8; 7];
        key[0] = crate::mgmt::ADDR_BREDR;
        key[1..7].copy_from_slice(&req.bd_addr);
        let page_scan = self.classic.scan_mode & 0x02 != 0;
        let role = self.role_for_incoming();
        let refuse = if req.bd_addr == self.info.bd_addr
            || role.is_none()
            || req.link_type != LINK_TYPE_ACL
            || crate::mgmt::is_blocked(index, &key)
            || !(crate::mgmt::connectable(index)
                || page_scan
                || crate::mgmt::accepts(index, &req.bd_addr))
        {
            Some(sec::ERR_REJ_BAD_ADDR)
        } else if self.connections.iter().filter(|c| !c.le).count() >= MAX_CLASSIC_PAIRINGS {
            Some(sec::ERR_REJ_LIMITED_RESOURCES)
        } else {
            None
        };
        let cmd = match refuse {
            Some(reason) => classic::build_reject_connection(req.bd_addr, reason),
            None => {
                self.called_by = (req.bd_addr, req.class_of_device);
                let role = if role == Some(true) {
                    ROLE_BECOME_CENTRAL
                } else {
                    ROLE_REMAIN_PERIPHERAL
                };
                classic::build_accept_connection(req.bd_addr, role)
            }
        };
        self.send_classic(&cmd);
    }

    /// Link Key Request (§7.7.23): answer from the store, unless the
    /// key is unauthenticated and this pairing needs MITM — then the
    /// controller is told there is no key and pairs afresh.
    fn on_link_key_request(&mut self, bd: [u8; 6]) {
        let key = crate::mgmt::link_key(self.index as u16, &bd);
        let usable = key.filter(|k| sec::key_usable(k, self.pairing(&bd)));
        let cmd = match usable {
            Some(k) => {
                if let Some(p) = self.pairing_mut(&bd) {
                    p.pin_len = k.pin_len;
                    p.set_key(k.key_type);
                }
                classic::build_link_key_reply(bd, &k.value)
            }
            None => classic::build_link_key_negative_reply(bd),
        };
        self.send_classic(&cmd);
    }

    /// Link Key Notification (§7.7.24, Linux `hci_link_key_notify_evt`):
    /// record the key, tell userspace (NEW_LINK_KEY, with whether to keep
    /// it), and mark keys that must not outlive the link. An all-zero key is
    /// none, so the link ends and nothing is recorded. A debug key is
    /// reported, and dropped at once unless userspace has debug keys kept.
    fn on_link_key_notification(&mut self, n: &LinkKeyNotification) {
        let index = self.index as u16;
        // A pairing before the link is up has its record already.
        let handle = self.bredr_handle_for(&n.bd_addr);
        if handle.is_none() && self.pairing(&n.bd_addr).is_none() {
            return;
        }
        if n.link_key == [0; 16] {
            if let Some(handle) = handle {
                // An error means that it is already on its way down.
                let _ = self.hang_up(handle, gap::DISCONNECT_REASON_AUTH_FAILURE);
            } else if let Some(p) = self.pairing_mut(&n.bd_addr) {
                p.zero_key = true;
            }
            return;
        }
        if let Some(conn) = handle.and_then(|handle| self.connection_mut(handle)) {
            conn.cross.new_link_key = true;
        }
        let old = crate::mgmt::link_key(index, &n.bd_addr).map(|k| k.key_type);
        let (new, pin_len) = {
            let p = self.pairing(&n.bd_addr);
            (
                sec::classify_new_key(p, n.key_type, old),
                p.map_or(0, |p| p.pin_len),
            )
        };
        let key = LinkKey {
            bd_addr: n.bd_addr,
            key_type: new.stored_type,
            value: n.link_key,
            pin_len,
        };
        crate::mgmt::new_link_key(self.index, &key, new.persistent);
        let p = self.pairing_entry(&n.bd_addr);
        p.set_key(new.stored_type);
        if new.stored_type == sec::LK_DEBUG_COMBINATION && !crate::mgmt::keeps_debug_keys(index) {
            crate::mgmt::forget_link_key(index, &n.bd_addr);
            return;
        }
        p.flush_key = !new.persistent;
        crate::mgmt::store_link_key(index, key);
    }

    /// Whether the link key of `peer` goes with its link (Linux
    /// `HCI_CONN_FLUSH_KEY`).
    pub(super) fn link_key_is_temporary(&self, peer: &[u8; 7]) -> bool {
        self.classic_pairings
            .iter()
            .any(|p| p.bd_addr == peer[1..] && p.flush_key)
    }

    /// PIN Code Request (§7.7.22, legacy pairing): refused when the
    /// controller is not bondable and this host did not ask for the
    /// pairing; otherwise userspace is asked for the PIN.
    fn on_pin_code_request(&mut self, bd: [u8; 6]) {
        let bondable = crate::mgmt::bondable(self.index as u16);
        let p = self.pairing_entry(&bd);
        if !bondable && !p.initiator {
            self.send_classic(&classic::build_pin_code_negative_reply(bd));
            return;
        }
        p.waiting = Some(UserWait::PinCode);
        // An authenticated key takes a PIN of 16 digits.
        let secure = p.mitm_required;
        crate::mgmt::bredr_pin_code_request(self.index, bd, secure);
    }

    /// User Confirmation Request (§7.7.42): accept Just Works without
    /// asking where Linux would, refuse when MITM is needed but the
    /// peer cannot give it, and otherwise ask userspace.
    fn on_user_confirm_request(&mut self, bd: [u8; 6], value: u32) {
        let have_key = crate::mgmt::link_key(self.index as u16, &bd).is_some();
        let p = self.pairing_entry(&bd);
        match sec::user_confirm_answer(p, have_key) {
            ConfirmAnswer::AutoAccept => {
                self.send_classic(&classic::build_user_confirmation_reply(bd));
            }
            ConfirmAnswer::Reject => {
                self.send_classic(&classic::build_user_confirmation_negative_reply(bd));
            }
            ConfirmAnswer::Ask { confirm_hint } => {
                p.waiting = Some(UserWait::Confirm);
                crate::mgmt::bredr_user_confirm_request(self.index, bd, value, confirm_hint);
            }
        }
    }

    /// Simple Pairing Complete (§7.7.45): the SSP exchange is over.
    /// A failure on a pairing this host did not ask for is reported
    /// as AUTH_FAILED here; one it asked for is reported when
    /// Authentication Complete arrives.
    fn on_simple_pairing_complete(&mut self, status: u8, bd: [u8; 6]) {
        let Some(p) = self.pairing_mut(&bd) else {
            return;
        };
        p.remote_auth = sec::UNKNOWN;
        p.waiting = None;
        let report = !p.auth_pending && status != 0;
        if report {
            crate::mgmt::bredr_auth_failed(self.index, bd, status);
            self.fail_classic_pair(bd, sec::mgmt_status_for(status));
        }
    }

    /// Authentication Complete (§7.7.6): on success, switch
    /// encryption on if a pairing asked for it (or finish the
    /// pairing when the link is already encrypted); on failure,
    /// report AUTH_FAILED and fail the pairing.
    fn on_authentication_complete(&mut self, status: u8, handle: u16) {
        let index = self.index;
        let Some(conn) = self
            .connections
            .iter_mut()
            .find(|c| c.handle == handle && !c.le)
        else {
            return;
        };
        conn.auth_failure |= status == STATUS_KEY_MISSING;
        let encrypted = conn.encrypted;
        let mut bd = [0u8; 6];
        bd.copy_from_slice(&conn.peer_addr[1..7]);
        let Some(p) = self.pairing_mut(&bd) else {
            if status != 0 {
                crate::mgmt::bredr_auth_failed(index, bd, status);
            }
            return;
        };
        p.handle = Some(handle);
        p.auth_pending = false;
        p.waiting = None;
        if status != 0 {
            crate::mgmt::bredr_auth_failed(index, bd, status);
            self.fail_classic_pair(bd, sec::mgmt_status_for(status));
            return;
        }
        if !p.encrypt_pending {
            return;
        }
        if encrypted {
            p.encrypt_pending = false;
            if p.mgmt_pair {
                p.mgmt_pair = false;
                crate::mgmt::bredr_pairing_complete(index, bd, sec::mgmt_status::SUCCESS);
            }
            return;
        }
        if self
            .send_command_obj(&classic::build_set_connection_encryption(handle, true))
            .is_err()
        {
            self.fail_classic_pair(bd, sec::mgmt_status::FAILED);
        }
    }

    /// Ask the controller to authenticate and encrypt the link `handle`
    /// to `bd` for a channel that needs `level` (Linux `hci_conn_auth`).
    /// Below MEDIUM, a pairing that this takes is for the link alone and
    /// leaves no bond (`l2cap_get_auth_type`); above it, the key has to be
    /// protected against a middleman. `initiator` when a program here asks,
    /// and not the peer. True when that is on its way.
    pub(super) fn request_classic_security(
        &mut self,
        handle: u16,
        bd: [u8; 6],
        level: u8,
        initiator: bool,
    ) -> bool {
        let p = self.pairing_entry(&bd);
        p.handle = Some(handle);
        p.initiator |= initiator;
        p.level_asked = p.level_asked.max(level);
        let running = p.auth_pending || p.encrypt_pending;
        // What is under way becomes a pairing that is kept when a channel
        // asks for that meanwhile, but not the other way round.
        if !running || level >= BT_SECURITY_MEDIUM {
            // What the link was asked to protect against stays asked.
            let mitm = p.auth_type & sec::AT_MITM;
            p.auth_type = mitm
                | if level >= BT_SECURITY_MEDIUM {
                    sec::AT_GENERAL_BONDING
                } else {
                    sec::AT_NO_BONDING
                };
        }
        if level >= BT_SECURITY_HIGH {
            p.auth_type |= sec::AT_MITM;
            p.mitm_required = true;
        }
        p.encrypt_pending = true;
        if running {
            return true;
        }
        p.auth_pending = true;
        let sent = self
            .send_command_obj(&classic::build_authentication_requested(handle))
            .is_ok();
        if !sent {
            self.fail_classic_pair(bd, sec::mgmt_status::FAILED);
        }
        sent
    }

    /// Whether `handle` is being authenticated or encrypted.
    pub(super) fn classic_security_pending(&self, handle: u16) -> bool {
        self.classic_pairings
            .iter()
            .any(|p| p.handle == Some(handle) && (p.auth_pending || p.encrypt_pending))
    }

    /// The controller refused Authentication Requested or Set Connection
    /// Encryption outright, so the completion event those steps wait for
    /// never comes. The links at that step that this `concerns` fail, and
    /// their handles are returned.
    pub(super) fn classic_security_refused(
        &mut self,
        opcode: u16,
        status: u8,
        concerns: impl Fn(u16) -> bool,
    ) -> Vec<u16> {
        let auth = opcode == op::HCI_AUTHENTICATION_REQUESTED;
        if !auth && opcode != op::HCI_SET_CONNECTION_ENCRYPTION {
            return Vec::new();
        }
        let failed: Vec<([u8; 6], u16)> = self
            .classic_pairings
            .iter()
            .filter(|p| p.encrypt_pending && p.auth_pending == auth)
            .filter_map(|p| p.handle.map(|h| (p.bd_addr, h)))
            .filter(|(_, handle)| concerns(*handle))
            .collect();
        for (bd, _) in &failed {
            self.fail_classic_pair(*bd, sec::mgmt_status_for(status));
        }
        failed.into_iter().map(|(_, handle)| handle).collect()
    }

    /// Encryption Change on a BR/EDR link (§7.7.8): ends a pairing
    /// that was waiting on it.
    pub(super) fn classic_pairing_encryption_change(
        &mut self,
        handle: u16,
        status: u8,
        enabled: bool,
    ) {
        let Some(p) = self
            .classic_pairings
            .iter_mut()
            .find(|p| p.handle == Some(handle) && p.encrypt_pending)
        else {
            return;
        };
        p.encrypt_pending = false;
        if !p.mgmt_pair {
            return;
        }
        p.mgmt_pair = false;
        let bd = p.bd_addr;
        let mgmt_status = match (status, enabled) {
            (0, true) => sec::mgmt_status::SUCCESS,
            (0, false) => sec::mgmt_status::AUTH_FAILED,
            (s, _) => sec::mgmt_status_for(s),
        };
        crate::mgmt::bredr_pairing_complete(self.index, bd, mgmt_status);
    }

    /// Connection Complete for a BR/EDR ACL (§7.7.3): bind the
    /// pairing record to its handle, and start the authentication a
    /// PAIR_DEVICE paged for. A failed page fails that pairing.
    pub(super) fn classic_pairing_connection_complete(
        &mut self,
        status: u8,
        handle: u16,
        bd: [u8; 6],
        link_type: u8,
    ) {
        if link_type != LINK_TYPE_ACL {
            return;
        }
        let Some(p) = self.pairing_mut(&bd) else {
            return;
        };
        if status != 0 {
            let owned = p.mgmt_pair;
            self.classic_pairings.retain(|p| p.bd_addr != bd);
            if owned {
                crate::mgmt::bredr_pairing_complete(self.index, bd, sec::mgmt_status_for(status));
            }
            return;
        }
        p.handle = Some(handle);
        if p.zero_key {
            let _ = self.hang_up(handle, gap::DISCONNECT_REASON_AUTH_FAILURE);
            return;
        }
        if p.mgmt_pair && p.paged_for_pair && !p.auth_pending {
            p.auth_pending = true;
            p.encrypt_pending = true;
            if self
                .send_command_obj(&classic::build_authentication_requested(handle))
                .is_err()
            {
                self.fail_classic_pair(bd, sec::mgmt_status::FAILED);
            }
        }
    }

    /// Disconnection Complete for `handle`: a pairing still running
    /// fails as DISCONNECTED, a key that was not to persist is
    /// dropped (Linux `HCI_CONN_FLUSH_KEY`), and the record goes.
    pub(super) fn classic_pairing_disconnected(&mut self, handle: u16) {
        let Some(i) = self
            .classic_pairings
            .iter()
            .position(|p| p.handle == Some(handle))
        else {
            return;
        };
        let p = self.classic_pairings.remove(i);
        if p.flush_key {
            crate::mgmt::forget_link_key(self.index as u16, &p.bd_addr);
        }
        if p.mgmt_pair {
            crate::mgmt::bredr_pairing_complete(
                self.index,
                p.bd_addr,
                sec::mgmt_status::DISCONNECTED,
            );
        }
    }

    /// Start a mgmt PAIR_DEVICE with BR/EDR peer `bd` advertising
    /// `io_cap` (Linux `pair_device` → `hci_connect_acl` +
    /// `hci_conn_security`). With a link up the controller is asked
    /// to authenticate it; otherwise the peer is paged (with its
    /// inquiry data when known) and authentication follows the
    /// Connection Complete. The pairing completes through
    /// [`crate::mgmt::bredr_pairing_complete`].
    pub fn classic_pair(&mut self, bd: [u8; 6], io_cap: u8) -> Result<(), ClassicPairError> {
        if self
            .classic_pairings
            .iter()
            .any(|p| p.bd_addr == bd && p.mgmt_pair)
        {
            return Err(ClassicPairError::Busy);
        }
        let handle = self.bredr_handle_for(&bd);
        let existed = self.pairing_mut(&bd).is_some();
        let p = self.pairing_entry(&bd);
        p.arm_pair_device(io_cap);
        let result = match handle {
            Some(h) => {
                p.handle = Some(h);
                p.encrypt_pending = true;
                // Already asked for by a channel that needs it: this
                // pairing ends with that authentication.
                if core::mem::replace(&mut p.auth_pending, true) {
                    Ok(())
                } else {
                    self.send_command_obj(&classic::build_authentication_requested(h))
                        .map_err(|_| ClassicPairError::Transport)
                }
            }
            None => self.page_for_pair(bd),
        };
        if result.is_err() {
            if existed {
                if let Some(p) = self.pairing_mut(&bd) {
                    p.mgmt_pair = false;
                    p.auth_pending = false;
                    p.encrypt_pending = false;
                }
            } else {
                self.classic_pairings.retain(|p| p.bd_addr != bd);
            }
        }
        result
    }

    /// Page `bd` so PAIR_DEVICE can authenticate the new link. The
    /// peer's inquiry data is used when known, the defaults Linux
    /// uses otherwise (R2, no clock offset).
    fn page_for_pair(&mut self, bd: [u8; 6]) -> Result<(), ClassicPairError> {
        let page = self.page_request(bd);
        match self.classic.phase {
            ClassicPhase::Idle => self
                .issue_page(page)
                .map_err(|_| ClassicPairError::Transport)?,
            ClassicPhase::Inquiring => {
                self.send_command_obj(&classic::build_inquiry_cancel())
                    .map_err(|_| ClassicPairError::Transport)?;
                self.pending_page = Some(page);
                self.classic.note_inquiry_stopping();
            }
            // Its cancel is on the way.
            ClassicPhase::InquiryStopping if self.pending_page.is_none() => {
                self.pending_page = Some(page);
            }
            _ => return Err(ClassicPairError::Busy),
        }
        if let Some(p) = self.pairing_mut(&bd) {
            p.paged_for_pair = true;
        }
        Ok(())
    }

    /// Cancel the PAIR_DEVICE pairing with `bd` (Linux
    /// `cancel_pair_device`): the pairing stops being owned by mgmt,
    /// and a link that was paged only for it is taken down, or its page
    /// called off. False when no PAIR_DEVICE pairing with `bd` was running.
    pub fn classic_cancel_pair(&mut self, bd: [u8; 6]) -> bool {
        let Some(p) = self.pairing_mut(&bd).filter(|p| p.mgmt_pair) else {
            return false;
        };
        p.mgmt_pair = false;
        p.encrypt_pending = false;
        p.waiting = None;
        let (paged, handle) = (p.paged_for_pair, p.handle);
        match handle {
            _ if !paged => {}
            Some(handle) => {
                let _ = self.disconnect(handle);
            }
            None => self.stop_page(bd),
        }
        true
    }

    /// Call off the page of `bd`, unless a socket waits for the link too
    /// (Linux `hci_connect_cancel_sync`). The controller then reports a
    /// connection that failed.
    fn stop_page(&mut self, bd: [u8; 6]) {
        let wanted = self.outbound.iter().any(|o| {
            o.peer[1..] == bd
                && o.state == OutboundState::AclPending
                && !matches!(o.kind, OutboundKind::LeCoc { .. })
        });
        if wanted {
            return;
        }
        if self.pending_page.as_ref().is_some_and(|p| p.bd_addr == bd) {
            self.pending_page = None;
        } else if self.classic.phase == ClassicPhase::Paging {
            let _ = self.send_command(op::HCI_CREATE_CONNECTION_CANCEL, &bd);
        }
    }

    /// The inquiry has ended before its time, for a page that goes out now
    /// unless `pages` is false. No Inquiry Complete follows a cancel
    /// (§7.1.2), and the discovery that it was for is over (Linux
    /// `hci_cc_inquiry_cancel`).
    pub(super) fn inquiry_stopped(&mut self, pages: bool) {
        self.classic.note_idle();
        self.discovery_inquiry_lost();
        let Some(page) = self.pending_page.take() else {
            return;
        };
        let bd = page.bd_addr;
        if !pages || self.issue_page(page).is_err() {
            self.page_dropped(bd);
        }
    }

    /// The page of `bd` does not go out: whoever waits for it is told.
    pub(super) fn page_dropped(&mut self, bd: [u8; 6]) {
        self.fail_outbound_acl_pending(false);
        self.classic_pairing_connection_complete(ERR_UNSPECIFIED, 0, bd, LINK_TYPE_ACL);
    }

    /// Whether the PIN that `bd` waits for must have 16 digits, because
    /// a channel on the link needs an authenticated key.
    fn classic_pin_must_be_full(&self, bd: &[u8; 6]) -> bool {
        self.pairing(bd)
            .is_some_and(|p| p.mitm_required && p.waiting == Some(UserWait::PinCode))
    }

    /// Answer a PIN Code Request for `bd`: `Some((len, pin))` replies,
    /// `None` refuses. False when no PIN is being waited for.
    pub fn classic_pin_reply(&mut self, bd: [u8; 6], pin: Option<(u8, [u8; 16])>) -> bool {
        let Some(p) = self.pairing_mut(&bd) else {
            return false;
        };
        if p.waiting != Some(UserWait::PinCode) {
            return false;
        }
        p.waiting = None;
        let cmd = match pin {
            Some((len, pin)) => {
                p.pin_len = len;
                classic::build_pin_code_reply(bd, len, &pin)
            }
            None => classic::build_pin_code_negative_reply(bd),
        };
        self.send_classic(&cmd);
        true
    }

    /// Answer a User Confirmation Request for `bd`. False when no
    /// confirmation is being waited for.
    pub fn classic_user_confirm(&mut self, bd: [u8; 6], accept: bool) -> bool {
        let Some(p) = self.pairing_mut(&bd) else {
            return false;
        };
        if p.waiting != Some(UserWait::Confirm) {
            return false;
        }
        p.waiting = None;
        let cmd = if accept {
            classic::build_user_confirmation_reply(bd)
        } else {
            classic::build_user_confirmation_negative_reply(bd)
        };
        self.send_classic(&cmd);
        true
    }

    /// Answer a User Passkey Request for `bd`: `Some(passkey)`
    /// replies, `None` refuses. False when no passkey is being
    /// waited for.
    pub fn classic_user_passkey(&mut self, bd: [u8; 6], passkey: Option<u32>) -> bool {
        let Some(p) = self.pairing_mut(&bd) else {
            return false;
        };
        if p.waiting != Some(UserWait::Passkey) {
            return false;
        }
        p.waiting = None;
        let cmd = match passkey {
            Some(k) => classic::build_user_passkey_reply(bd, k),
            None => classic::build_user_passkey_negative_reply(bd),
        };
        self.send_classic(&cmd);
        true
    }

    /// Snapshot of this controller's BR/EDR pairing records.
    pub fn classic_pairings(&self) -> Vec<Pairing> {
        self.classic_pairings.clone()
    }
}

/// Start a BR/EDR PAIR_DEVICE on controller `index`. `None` when
/// there is no pump. See [`PumpCore::classic_pair`].
pub fn classic_pair(index: usize, bd: [u8; 6], io_cap: u8) -> Option<Result<(), ClassicPairError>> {
    with_core(index, |core| core.classic_pair(bd, io_cap))
}

/// Cancel a BR/EDR PAIR_DEVICE on controller `index`. See
/// [`PumpCore::classic_cancel_pair`].
pub fn classic_cancel_pair(index: usize, bd: [u8; 6]) -> Option<bool> {
    with_core(index, |core| core.classic_cancel_pair(bd))
}

/// Whether the PIN that BR/EDR peer `bd` waits for on controller `index`
/// must have 16 digits (Linux `pin_code_reply`).
pub(crate) fn classic_pin_must_be_full(index: usize, bd: [u8; 6]) -> bool {
    with_core(index, |core| core.classic_pin_must_be_full(&bd)) == Some(true)
}

/// Answer a BR/EDR PIN Code Request. See
/// [`PumpCore::classic_pin_reply`].
pub fn classic_pin_reply(index: usize, bd: [u8; 6], pin: Option<(u8, [u8; 16])>) -> Option<bool> {
    with_core(index, |core| core.classic_pin_reply(bd, pin))
}

/// Answer a BR/EDR User Confirmation Request. See
/// [`PumpCore::classic_user_confirm`].
pub fn classic_user_confirm(index: usize, bd: [u8; 6], accept: bool) -> Option<bool> {
    with_core(index, |core| core.classic_user_confirm(bd, accept))
}

/// Answer a BR/EDR User Passkey Request. See
/// [`PumpCore::classic_user_passkey`].
pub fn classic_user_passkey(index: usize, bd: [u8; 6], passkey: Option<u32>) -> Option<bool> {
    with_core(index, |core| core.classic_user_passkey(bd, passkey))
}

/// Snapshot of controller `index`'s BR/EDR pairing records. `None`
/// when there is no pump.
pub fn classic_pairings(index: usize) -> Option<Vec<Pairing>> {
    with_core(index, |core| core.classic_pairings())
}
