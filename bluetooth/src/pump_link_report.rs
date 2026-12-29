// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What userspace is told of links: that one is up, once this side knows
//! the peer's name, how well it is secured, and that it has ended (Linux
//! v7.4 `mgmt_device_connected`, `mgmt_security_level_changed`,
//! `hci_check_pending_name`).

use alloc::vec::Vec;

use narf_filesystem::bluetooth::{BT_SECURITY_LOW, BT_SECURITY_SDP};

use super::{Connection, OutboundKind, PumpCore, SmpSession, STATUS_UNKNOWN_CONNECTION_ID};
use crate::classic;
use crate::classic_security::mgmt_status_for;
use crate::gap;
use crate::hci::Command;
use crate::opcode as op;

/// The page scan repetition mode a connected peer is asked its name with
/// (Linux `hci_remote_features_evt`): R2.
const NAME_REPETITION_MODE: u8 = 0x02;

/// HCI error 0x1F, Unspecified Error.
const REASON_UNSPECIFIED: u8 = 0x1f;

/// What userspace knows of a link.
#[derive(Debug, Default)]
pub(super) struct LinkReport {
    /// It has been told that the link is up (Linux
    /// `HCI_CONN_MGMT_CONNECTED`).
    told: bool,
    /// This side made the link (Linux `hci_conn::out`).
    initiated: bool,
    /// BR/EDR: the peer's Class of Device, zero when it is not known.
    class: [u8; 3],
    /// BR/EDR: the peer has been asked its name, once.
    name_asked: bool,
    /// BR/EDR: the length of a new key is being read, after which the
    /// security of the link is reported.
    level_due: bool,
    /// LE: PAIR_DEVICE alone had the link made (Linux
    /// `CONN_REASON_PAIR_DEVICE`).
    for_pairing: bool,
    /// LE: the peer has been unpaired, and its parameters go with the link.
    unpaired: bool,
    /// The controller has refused to end it.
    refused: bool,
}

impl LinkReport {
    /// Of a BR/EDR link that has just come up.
    pub(super) fn classic(initiated: bool, class: [u8; 3]) -> Self {
        Self {
            initiated,
            class,
            ..Self::default()
        }
    }
}

/// A name request with the controller. One is refused by its Command Status
/// or ends with a Remote Name Request Complete.
#[derive(Debug)]
pub(super) struct NameRequest {
    pub(super) bd_addr: [u8; 6],
    /// The controller has taken it.
    accepted: bool,
}

impl Connection {
    /// Whether userspace has been told of the link.
    pub(super) fn is_told(&self) -> bool {
        self.report.told
    }

    /// Whether PAIR_DEVICE alone had the link made.
    pub(super) fn is_for_pairing(&self) -> bool {
        self.report.for_pairing
    }

    /// Whether what is known of the peer goes when the link ends.
    pub(super) fn forget_parameters(&mut self, forget: bool) {
        self.report.unpaired = forget;
    }

    /// The LE peer whose parameters go with the link, if they do.
    fn unwanted_peer(&self) -> Option<[u8; 7]> {
        (self.le && self.report.unpaired).then_some(self.peer_addr)
    }
}

impl PumpCore {
    /// Tell userspace that the link `conn_idx` is up, unless it knows, with
    /// what is known of the peer, `eir` (Linux `mgmt_device_connected`). One
    /// that is encrypted by then has its security reported as well.
    fn tell_link(&mut self, conn_idx: usize, eir: &[u8]) {
        let conn = &mut self.connections[conn_idx];
        if core::mem::replace(&mut conn.report.told, true) {
            return;
        }
        let (handle, encrypted) = (conn.handle, conn.encrypted);
        crate::mgmt::device_connected(
            self.index,
            conn.le,
            &conn.peer_addr,
            conn.report.initiated,
            eir,
        );
        if encrypted {
            self.report_security_level(handle);
        }
    }

    /// An LE link is up: tell userspace, with what the peer advertised when
    /// this side called it.
    pub(super) fn tell_le_link(&mut self, handle: u16, initiated: bool, advertised: &[u8]) {
        if let Some(conn_idx) = self.connections.iter().position(|c| c.handle == handle) {
            self.connections[conn_idx].report.initiated = initiated;
            self.tell_link(conn_idx, advertised);
        }
    }

    /// A BR/EDR link is up: tell userspace, with the peer's `name` when it
    /// said it, and its class.
    fn tell_classic_link(&mut self, conn_idx: usize, name: &[u8]) {
        let class = self.connections[conn_idx].report.class;
        let mut eir = Vec::with_capacity(name.len() + 7);
        if !name.is_empty() {
            gap::append_record(&mut eir, gap::AD_COMPLETE_LOCAL_NAME, name);
        }
        if class != [0; 3] {
            gap::append_record(&mut eir, gap::AD_CLASS_OF_DEVICE, &class);
        }
        self.tell_link(conn_idx, &eir);
    }

    /// The class of a BR/EDR peer that has connected or been called (Linux
    /// `hci_conn_request_evt`, `hci_acl_create_conn_sync`).
    pub(super) fn classic_class(&self, bd: &[u8; 6]) -> [u8; 3] {
        if self.called_by.0 == *bd {
            return self.called_by.1;
        }
        self.classic
            .peer(bd)
            .map(|p| p.class_of_device)
            .unwrap_or_default()
    }

    /// The features of the peer of the BR/EDR link `handle` have been read,
    /// or not (`known`): it is asked its name, with which the link is
    /// reported, or that is done at once (Linux `hci_remote_features_evt`,
    /// `hci_remote_ext_features_evt`).
    pub(super) fn name_link(&mut self, handle: u16, known: bool) {
        let Some(conn_idx) = self.connections.iter().position(|c| c.handle == handle) else {
            return;
        };
        let conn = &mut self.connections[conn_idx];
        if conn.report.told || core::mem::replace(&mut conn.report.name_asked, true) {
            return;
        }
        let mut bd_addr = [0u8; 6];
        bd_addr.copy_from_slice(&conn.peer_addr[1..]);
        let request = classic::build_remote_name_request(bd_addr, NAME_REPETITION_MODE, 0);
        if !known || !self.send_name_request(bd_addr, &request) {
            self.tell_classic_link(conn_idx, &[]);
        }
    }

    /// Send a Remote Name Request for `bd_addr`. False when it did not go
    /// out.
    pub(super) fn send_name_request(&mut self, bd_addr: [u8; 6], request: &Command) -> bool {
        let sent = self.send_command_obj(request).is_ok();
        if sent {
            self.name_requests.push(NameRequest {
                bd_addr,
                accepted: false,
            });
        }
        sent
    }

    /// The Command Status of a Remote Name Request. They come in the order
    /// of the requests; a refused one has no other end (Linux
    /// `hci_cs_remote_name_req`).
    pub(super) fn on_name_request_status(&mut self, status: u8) {
        let Some(pos) = self.name_requests.iter().position(|r| !r.accepted) else {
            return;
        };
        if status == 0 {
            self.name_requests[pos].accepted = true;
            return;
        }
        let refused = self.name_requests.remove(pos);
        self.name_request_done(refused.bd_addr, &[]);
    }

    /// Remote Name Request Complete for `bd_addr`, with the name or, when
    /// the peer did not say it, none (Linux `hci_remote_name_evt`). One that
    /// answers no request of this side is ignored.
    pub(super) fn on_remote_name(&mut self, bd_addr: [u8; 6], name: Option<&[u8]>) {
        let Some(pos) = self.name_requests.iter().position(|r| r.bd_addr == bd_addr) else {
            return;
        };
        self.name_requests.remove(pos);
        if let Some(name) = name {
            self.classic.note_remote_name(&bd_addr, name);
        }
        self.name_request_done(bd_addr, name.unwrap_or_default());
    }

    /// A request for the name of `bd_addr` has ended: a link to it that
    /// waited for that is reported (Linux `hci_check_pending_name`).
    fn name_request_done(&mut self, bd_addr: [u8; 6], name: &[u8]) {
        let waiting = self
            .connections
            .iter()
            .position(|c| !c.le && c.report.name_asked && c.peer_addr[1..] == bd_addr);
        if let Some(conn_idx) = waiting {
            self.tell_classic_link(conn_idx, name);
        }
        self.discovery_name_done(&bd_addr, name);
    }

    /// The link that PAIR_DEVICE waited for is up: pair over it (Linux
    /// `le_pairing_complete_cb` stays on the link for the end of that).
    pub(super) fn pair_on_link(&mut self, handle: u16, peer: &[u8; 7]) {
        let Some(pos) = self.pair_calls.iter().position(|(p, _)| p == peer) else {
            return;
        };
        let (_, io_cap) = self.pair_calls.remove(pos);
        let sockets = self
            .outbound
            .iter()
            .any(|o| o.peer == *peer && matches!(o.kind, OutboundKind::LeCoc { .. }));
        if let Some(conn) = self.connection_mut(handle) {
            conn.report.for_pairing = !sockets;
        }
        if self.smp_initiate_pairing_with_io(handle, io_cap).is_err() {
            crate::mgmt::pairing_complete(self.index, *peer, crate::mgmt::STATUS_FAILED);
        }
    }

    /// The link that PAIR_DEVICE waited for did not come up, for the HCI
    /// reason `status`.
    pub(super) fn pair_call_failed(&mut self, peer: &[u8; 7], status: u8) {
        let before = self.pair_calls.len();
        self.pair_calls.retain(|(p, _)| p != peer);
        if self.pair_calls.len() != before {
            crate::mgmt::pairing_complete(self.index, *peer, mgmt_status_for(status));
        }
    }

    /// The security of the link `handle`, which userspace knows of, has
    /// changed (Linux `mgmt_security_level_changed`).
    pub(super) fn report_security_level(&self, handle: u16) {
        let Some(conn) = self.connection(handle).filter(|c| c.report.told) else {
            return;
        };
        let (level, encryption) = if conn.encrypted && !conn.cipher.key_too_short() {
            // An LE link is encrypted with AES-CCM, like a BR/EDR one that
            // the controller says so of (§7.7.8).
            let ccm = conn.le || conn.cipher.uses_ccm();
            (conn.cipher.level(), if ccm { 0x02 } else { 0x01 })
        } else {
            (BT_SECURITY_LOW, 0x00)
        };
        crate::mgmt::security_level_changed(
            self.index,
            conn.le,
            &conn.peer_addr,
            level,
            encryption,
        );
    }

    /// Encryption was started on the link `conn_idx`. For a BR/EDR one the
    /// security is reported when the length of the key is known
    /// (Linux `hci_encrypt_change_evt`).
    pub(super) fn note_level_due(&mut self, conn_idx: usize) {
        let conn = &mut self.connections[conn_idx];
        conn.report.level_due = !conn.le;
    }

    /// The length of the key of the link `handle` is known, or cannot be
    /// (Linux `hci_cc_read_enc_key_size`).
    pub(super) fn report_due_level(&mut self, handle: u16) {
        let due = self
            .connection_mut(handle)
            .is_some_and(|c| core::mem::take(&mut c.report.level_due));
        if due {
            self.report_security_level(handle);
        }
    }

    /// A BR/EDR link has come up or ended: whether the controller looks for
    /// pages may depend on it (Linux `hci_update_scan`).
    pub(super) fn update_scan(&mut self) {
        let linked: Vec<[u8; 6]> = self
            .connections
            .iter()
            .filter(|c| !c.le)
            .filter_map(|c| c.peer_addr.last_chunk::<6>().copied())
            .collect();
        if let Some(scan) = crate::mgmt::scan_change(self.index as u16, &linked) {
            let _ = self.send_command(op::HCI_WRITE_SCAN_ENABLE, &[scan]);
        }
    }

    /// The controller refused to end the link `handle`, with `status`. The
    /// host is done with it all the same, and whoever has asked is answered.
    /// A link that the controller does not know has ended before. Of any
    /// other userspace is not told that it is down, as it may be up on the air
    /// (Linux `hci_cs_disconnect`).
    pub(super) fn disconnect_refused(&mut self, handle: u16, status: u8) {
        if status == STATUS_UNKNOWN_CONNECTION_ID {
            self.disconnect_failed(handle);
            return;
        }
        if let Some(conn) = self.connection_mut(handle) {
            conn.report.refused = true;
        }
        self.link_ended(handle, REASON_UNSPECIFIED);
    }

    /// The controller could not end the link `handle`. The host is done with it
    /// all the same, for the reason it gave (Linux `hci_abort_conn_sync`,
    /// `hci_conn_failed`).
    pub(super) fn disconnect_failed(&mut self, handle: u16) {
        let ending = self.disconnecting.iter().find(|(h, _)| *h == handle);
        if let Some((_, reason)) = ending.copied() {
            self.link_ended(handle, reason);
        }
    }

    /// The link `handle` has ended with the HCI `reason`: whatever waits for
    /// it or runs over it ends too.
    pub(super) fn link_ended(&mut self, handle: u16, reason: u8) {
        self.note_advertised_link_ended(handle);
        self.release_handle_claims(handle);
        // A pending outbound open on this link can never
        // complete, and a completed one lost its
        // channel (#1532).
        self.fail_outbound_for_handle(handle);
        // A mgmt-initiated pairing dies with the link:
        // complete it as DISCONNECTED before the
        // connection (and its session) is dropped
        // (issue #815). mgmt ignores it when no
        // PAIR_DEVICE started the pairing.
        let dropped_peer = self
            .connections
            .iter()
            .find(|c| c.handle == handle)
            .and_then(|c| {
                if matches!(c.smp, Some(SmpSession::Initiator(_))) {
                    Some(c.peer_addr)
                } else {
                    None
                }
            });
        // A host-initiated disconnect resolves here
        // (issue #1527): drop the in-flight record
        // wherever it sits in issue order and complete
        // the mgmt DISCONNECT. An UNPAIR-driven disconnect has no
        // pending mgmt record and completes nothing.
        let disconnecting = self
            .disconnecting
            .iter()
            .position(|(h, _)| *h == handle)
            .and_then(|i| self.disconnecting.remove(i));
        let late = self
            .connection(handle)
            .filter(|c| c.smp.as_ref().is_some_and(SmpSession::leaves_keys))
            .map(|c| c.peer_addr);
        let mut unwanted = None;
        if let Some(conn) = self.connection(handle) {
            Self::tell_link_down(self.index, conn, reason);
            unwanted = conn.unwanted_peer();
        }
        self.forget_link_packets(handle);
        self.connections.retain(|c| c.handle != handle);
        // A socket that waits on one of the link's channels
        // learns that they are gone.
        narf_filesystem::bluetooth::publish_bt_channel_event();
        // SCO links ride the ACL: a dead ACL takes its
        // SCO links with it, and a setup waiting on
        // this ACL fails with the disconnect reason.
        self.drop_sco_links_for_handle(handle);
        if self
            .pending_sco
            .as_ref()
            .is_some_and(|p| p.acl_handle == Some(handle))
        {
            self.fail_pending_sco_status(reason);
        }
        self.sysfs_track_disconnect(handle);
        if self.central.is_link(handle) {
            self.central.note_link_down(handle);
        }
        if self.classic.connected_handle == Some(handle) {
            self.classic.note_disconnected();
        }
        self.classic_pairing_disconnected(handle);
        self.update_scan();
        if let Some(peer) = dropped_peer {
            crate::mgmt::pairing_complete(self.index, peer, crate::mgmt::STATUS_DISCONNECTED);
        }
        if disconnecting.is_some() {
            crate::mgmt::disconnect_complete(self.index, handle);
        }
        if let Some(peer) = late {
            self.drop_late_keys(&peer);
        }
        if let Some(peer) = unwanted {
            crate::autoconnect::forget_peer(self.index, &peer);
        }
    }

    /// The link `conn` has ended with the HCI `reason`: tell userspace if it
    /// knew of it, and that nothing is left of its security (Linux
    /// `mgmt_device_disconnected`, `hci_conn_unlink`).
    pub(super) fn tell_link_down(index: usize, conn: &Connection, reason: u8) {
        if !conn.report.told {
            return;
        }
        let peer = &conn.peer_addr;
        if !conn.report.refused {
            crate::mgmt::device_disconnected(index, conn.le, peer, reason, conn.auth_failure);
        }
        crate::mgmt::security_level_changed(index, conn.le, peer, BT_SECURITY_SDP, 0x00);
    }
}
