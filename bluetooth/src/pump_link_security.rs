// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What a service may ask of a link before its channel opens.
//!
//! This is the pump's half of Linux's `hci_conn_security` and
//! `l2cap_security_cfm` (`net/bluetooth`): every listener and every
//! outbound open has a `BT_SECURITY_*` level, the link has the level its
//! encryption key gives it, and a channel opens only when the second
//! meets the first. SDP alone is open to a BR/EDR link without
//! encryption. After encryption starts on a BR/EDR link the length of
//! its key is read (Core Specification Vol 4 Part E §7.5.7), and a key
//! shorter than Linux's `HCI_MIN_ENC_KEY_SIZE` serves no channel.
//!
//! An open that needs more than the link has yet is held while the link
//! is authenticated and encrypted — a peer's Connection Request is
//! answered "pending", an RFCOMM SABM is not answered, an outbound open
//! is not sent — and goes on, or is refused, when that has ended.

use alloc::vec::Vec;

use narf_filesystem::bluetooth::{
    BtLinkState, BtListener, BT_SECURITY_FIPS, BT_SECURITY_HIGH, BT_SECURITY_LOW,
    BT_SECURITY_MEDIUM, BT_SECURITY_SDP,
};

use super::{
    BtRegisterStatus, Connection, OutboundKind, OutboundState, PumpCore, SmpSession, TX_QUEUE_LIMIT,
};
use crate::bond_store::FULL_KEY_SIZE;
use crate::classic_security::{LinkKey, LK_AUTH_COMBINATION_P256};
use crate::l2cap::{self, BFrame, SignallingCommand, CID_SIGNALLING};
use crate::l2cap_server::{
    BrEdrChannel, Channel, ChannelService, HeldOpen, Listener, ServerKind, ServerRegistry,
    ServiceSpace,
};
use crate::opcode as op;
use crate::rfcomm::{Frame, FRAME_SABM};
use crate::rfcomm_session::RfcommSession;
use crate::smp;

/// Shortest encryption key a channel runs over (Linux
/// `HCI_MIN_ENC_KEY_SIZE`).
const MIN_ENC_KEY_SIZE: u8 = 7;
/// Encryption_Enabled value for AES-CCM on a BR/EDR link (§7.7.8).
const ENCRYPTED_AES_CCM: u8 = 0x02;
/// HCI Unknown HCI Command: a controller without Read Encryption Key
/// Size.
const STATUS_UNKNOWN_COMMAND: u8 = 0x01;
/// Most dynamic channels one BR/EDR link has open: as many as the LE CID
/// range (0x0040..=0x007F) allows an LE link.
const MAX_LINK_CHANNELS: usize = 64;

/// The encryption of one link, as services see it.
#[derive(Debug, Default)]
pub(super) struct LinkCipher {
    /// Level the link's key gives it (`BT_SECURITY_*`).
    sec_level: u8,
    /// Encryption key length, once known.
    key_size: Option<u8>,
    /// Encryption_Enabled as the controller reported it.
    enabled: u8,
    /// LE only: this side asked for encryption, and the controller has
    /// not reported the outcome.
    pub(super) starting: bool,
}

/// A peer's SABM for a server channel that needs more security than the
/// link has yet.
#[derive(Debug)]
pub(super) struct HeldDlc {
    /// The RFCOMM mux channel it came in on (our CID).
    local_cid: u16,
    sabm: Frame,
    sec_level: u8,
    asked: bool,
}

/// How a link compares with what a service asks for.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum LinkSecurity {
    Met,
    /// Encrypted, but the key length is still being read.
    Settling,
    /// Encrypted with a key too short, which asking again does not mend.
    KeyTooShort,
    /// Not encrypted, or with a key from too weak a pairing.
    Short,
}

/// What becomes of a channel open.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(super) enum Gate {
    Open,
    Hold,
    Refuse,
}

impl Connection {
    /// The RFCOMM session on channel `local_cid`, if it is one.
    fn rfcomm_session(&self, local_cid: u16) -> Option<&RfcommSession> {
        match &self.channels[self.channel_pos(local_cid)?] {
            Channel::BrEdr(BrEdrChannel {
                service: ChannelService::Rfcomm(session),
                ..
            }) => Some(session),
            _ => None,
        }
    }

    /// [`Self::rfcomm_session`], to change.
    pub(super) fn rfcomm_session_mut(&mut self, local_cid: u16) -> Option<&mut RfcommSession> {
        let pos = self.channel_pos(local_cid)?;
        match &mut self.channels[pos] {
            Channel::BrEdr(BrEdrChannel {
                service: ChannelService::Rfcomm(session),
                ..
            }) => Some(session),
            _ => None,
        }
    }

    fn security(&self, level: u8) -> LinkSecurity {
        if level == BT_SECURITY_SDP {
            return LinkSecurity::Met;
        }
        if !self.encrypted {
            // LOW asks nothing of an LE link (Linux
            // `smp_sufficient_security`).
            return if self.le && level <= BT_SECURITY_LOW {
                LinkSecurity::Met
            } else {
                LinkSecurity::Short
            };
        }
        let Some(size) = self.cipher.key_size else {
            return LinkSecurity::Settling;
        };
        let least = if level >= BT_SECURITY_FIPS {
            FULL_KEY_SIZE
        } else {
            MIN_ENC_KEY_SIZE
        };
        if size < least {
            LinkSecurity::KeyTooShort
        } else if level > BT_SECURITY_LOW && self.cipher.sec_level < level {
            LinkSecurity::Short
        } else {
            LinkSecurity::Met
        }
    }
}

/// The level a BR/EDR link key gives an encrypted link (Linux
/// `hci_conn_security`): authenticated P-256 with AES-CCM is FIPS, any
/// other authenticated key HIGH, an unauthenticated one MEDIUM. A key
/// that was not kept (a debug key) gives no more than LOW.
fn classic_key_level(key: Option<&LinkKey>, enabled: u8) -> u8 {
    match key {
        None => BT_SECURITY_LOW,
        Some(k) if k.key_type == LK_AUTH_COMBINATION_P256 && enabled == ENCRYPTED_AES_CCM => {
            BT_SECURITY_FIPS
        }
        Some(k) if k.authenticated() => BT_SECURITY_HIGH,
        Some(_) => BT_SECURITY_MEDIUM,
    }
}

/// The registry entry for a listening socket.
fn listener_entry(listener: &BtListener) -> (ServiceSpace, Listener) {
    let space = if listener.rfcomm {
        ServiceSpace::Rfcomm
    } else if listener.le {
        ServiceSpace::Le
    } else {
        ServiceSpace::BrEdr
    };
    let entry = Listener {
        kind: ServerKind::Generic,
        sec_level: listener.sec_level,
        backlog: listener.backlog,
    };
    (space, entry)
}

impl ServerRegistry {
    /// Serve `listener`. `InUse` when an in-kernel service (SDP on
    /// 0x0001, RFCOMM on 0x0003) or an earlier listener has the number.
    pub(super) fn listen(&mut self, listener: &BtListener) -> BtRegisterStatus {
        let (space, entry) = listener_entry(listener);
        if self.lookup(space, listener.psm).is_some() {
            return BtRegisterStatus::InUse;
        }
        self.register(space, listener.psm, entry);
        BtRegisterStatus::Registered
    }

    /// Give a registered socket listener another level or backlog.
    /// In-kernel services keep theirs.
    pub(super) fn update(&mut self, listener: &BtListener) {
        let (space, entry) = listener_entry(listener);
        let current = self.lookup(space, listener.psm);
        if current.is_some_and(|l| l.kind == ServerKind::Generic) {
            self.register(space, listener.psm, entry);
        }
    }

    /// Release a socket listener. Service entries are never removed (see
    /// [`Self::unregister`]).
    pub(super) fn unlisten(&mut self, listener: &BtListener) {
        let (space, _) = listener_entry(listener);
        self.unregister(space, listener.psm);
    }
}

impl PumpCore {
    /// Whether as many channels to `number` wait for `accept`, over
    /// every link, as its listener allows. Like Linux's
    /// `sk_acceptq_is_full`, a backlog of n lets n + 1 wait.
    fn backlog_full(&self, space: ServiceSpace, number: u16, listener: &Listener) -> bool {
        let mut waiting = 0usize;
        for conn in self.connections.iter() {
            for ch in conn.channels.iter() {
                let cid = ch.local_cid();
                // A channel this side is opening is nobody's to accept.
                let taken = || {
                    self.is_claimed(conn.handle, cid, 0)
                        || self
                            .outbound
                            .iter()
                            .any(|o| o.handle == conn.handle && o.local_cid == cid)
                };
                waiting += match (space, ch) {
                    (ServiceSpace::Le, Channel::Le(c)) => {
                        usize::from(c.le_psm == number && !taken())
                    }
                    (ServiceSpace::BrEdr, Channel::BrEdr(c)) => usize::from(
                        c.psm == number
                            && matches!(c.service, ChannelService::Generic { .. })
                            && !taken(),
                    ),
                    (ServiceSpace::Rfcomm, Channel::BrEdr(c)) => match &c.service {
                        ChannelService::Rfcomm(session) => session
                            .open_dlcs()
                            .iter()
                            .filter(|d| {
                                u16::from(**d >> 1) == number
                                    && !self.is_claimed(conn.handle, cid, **d)
                            })
                            .count(),
                        _ => 0,
                    },
                    _ => 0,
                };
            }
            if space == ServiceSpace::Rfcomm {
                waiting += conn
                    .held_dlcs
                    .iter()
                    .filter(|h| u16::from(h.sabm.dlci >> 1) == number)
                    .count();
            }
        }
        waiting > listener.backlog as usize
    }

    // ── The link's state ────────────────────────────────────────────

    /// What a socket may ask of the link under its channel.
    pub fn link_state(&self, handle: u16) -> Option<BtLinkState> {
        let conn = self.connection(handle)?;
        let (sec_level, key_size) = if conn.encrypted {
            (conn.cipher.sec_level, conn.cipher.key_size.unwrap_or(0))
        } else {
            (BT_SECURITY_LOW, 0)
        };
        Some(BtLinkState {
            tx_ready: conn.tx_queued < TX_QUEUE_LIMIT,
            sec_level,
            key_size,
        })
    }

    /// The level the link's current key gives it.
    fn key_level(&self, conn_idx: usize) -> u8 {
        let conn = &self.connections[conn_idx];
        if !conn.le {
            let mut bd = [0u8; 6];
            bd.copy_from_slice(&conn.peer_addr[1..7]);
            let key = crate::mgmt::link_key(self.index as u16, &bd);
            return classic_key_level(key.as_ref(), conn.cipher.enabled);
        }
        // An LE link runs on the peer's bond, unless a pairing on it has
        // come as far as handing out keys over the encrypted link: then it
        // runs on that pairing's key. A bond with an EDIV or Rand is a
        // legacy one, whose key is not from P-256.
        let (authenticated, secure) = match conn.smp.as_ref().filter(|s| s.keys_the_link()) {
            Some(session) => (session.authenticated(), true),
            None => self
                .bonds
                .lookup(&conn.peer_addr)
                .map_or((false, false), |b| {
                    (b.authenticated, b.ediv == 0 && b.rand == [0; 8])
                }),
        };
        match (authenticated, secure) {
            (true, true) => BT_SECURITY_FIPS,
            (true, false) => BT_SECURITY_HIGH,
            (false, _) => BT_SECURITY_MEDIUM,
        }
    }

    /// Encryption Change (§7.7.8) on `handle`, after the pairing it may
    /// belong to has taken note of it.
    pub(super) fn on_link_encryption(&mut self, handle: u16, status: u8, enabled: u8) {
        let Some(conn_idx) = self.connections.iter().position(|c| c.handle == handle) else {
            return;
        };
        let conn = &mut self.connections[conn_idx];
        conn.cipher.starting = false;
        if status == 0 {
            conn.cipher.enabled = enabled;
            conn.cipher.key_size = None;
            conn.cipher.sec_level = BT_SECURITY_LOW;
            if enabled == 0 {
                self.close_secured_channels(conn_idx);
            } else {
                self.learn_key(conn_idx);
            }
        }
        self.link_security_settled(handle);
    }

    /// Authentication Complete on the BR/EDR link `handle`, after its
    /// pairing has taken note of it. A link that was already encrypted
    /// has the level of its new key from here on.
    pub(super) fn on_link_authenticated(&mut self, handle: u16) {
        if let Some(i) = self
            .connections
            .iter()
            .position(|c| c.handle == handle && !c.le && c.encrypted)
        {
            self.connections[i].cipher.sec_level = self.key_level(i);
        }
        self.link_security_settled(handle);
    }

    /// Encryption Key Refresh Complete (§7.7.39) on `handle`: a BR/EDR
    /// link got a new key, whose length is read like the first one's.
    pub(super) fn on_link_key_refresh(&mut self, handle: u16) {
        if let Some(conn) = self.connection_mut(handle) {
            conn.cipher.starting = false;
        }
        let refreshed = self
            .connections
            .iter()
            .position(|c| c.handle == handle && !c.le && c.encrypted);
        if let Some(conn_idx) = refreshed {
            self.connections[conn_idx].cipher.key_size = None;
            self.learn_key(conn_idx);
            self.link_security_settled(handle);
        }
    }

    /// Record the level of the key the link now runs on, and find out
    /// how long it is. An LE key from a pairing here is 16 bytes; one
    /// that userspace loaded comes with its length.
    fn learn_key(&mut self, conn_idx: usize) {
        let level = self.key_level(conn_idx);
        let conn = &mut self.connections[conn_idx];
        conn.cipher.sec_level = level;
        if conn.le {
            let paired_here = conn.smp.as_ref().is_some_and(SmpSession::keys_the_link);
            let bond = self.bonds.lookup(&conn.peer_addr);
            conn.cipher.key_size = Some(match bond {
                Some(b) if !paired_here => b.key_size,
                _ => FULL_KEY_SIZE,
            });
            return;
        }
        let handle = conn.handle;
        let asked = self.send_command(op::HCI_READ_ENCRYPTION_KEY_SIZE, &handle.to_le_bytes());
        if asked.is_ok() {
            self.key_size_reads.push_back(Some(handle));
        } else {
            self.connections[conn_idx].cipher.key_size = Some(0);
        }
    }

    /// Read Encryption Key Size completed (Linux
    /// `hci_cc_read_enc_key_size`). A failure counts as no key at all; a
    /// controller that does not know the command is taken to use full
    /// keys. `ret` is Status(1) Handle(2) Key_Size(1).
    pub(super) fn on_key_size_read(&mut self, opcode: u16, status: u8, ret: &[u8]) {
        if opcode != op::HCI_READ_ENCRYPTION_KEY_SIZE {
            return;
        }
        // Answers come in the order of the questions; `None` is one whose
        // link has gone.
        let Some(Some(handle)) = self.key_size_reads.pop_front() else {
            return;
        };
        let answers_for = ret
            .get(1..3)
            .map(|h| u16::from_le_bytes([h[0], h[1]]) & 0x0FFF);
        let size = match status {
            0 if answers_for == Some(handle) => ret.get(3).copied().unwrap_or(0),
            STATUS_UNKNOWN_COMMAND => FULL_KEY_SIZE,
            _ => 0,
        };
        if let Some(conn) = self.connection_mut(handle) {
            conn.cipher.key_size = Some(size);
        }
        self.link_security_settled(handle);
    }

    /// The link `handle` is gone: nothing it asked for is answered to a
    /// later link with the same handle.
    pub(super) fn forget_key_size_reads(&mut self, handle: u16) {
        for read in self.key_size_reads.iter_mut() {
            if *read == Some(handle) {
                *read = None;
            }
        }
        for (_, link) in self.security_commands.iter_mut() {
            if *link == Some(handle) {
                *link = None;
            }
        }
    }

    /// The controller was reset (§7.3.2) and answers none of the commands
    /// from before.
    pub(super) fn on_controller_reset(&mut self) {
        self.key_size_reads.clear();
        self.security_commands.clear();
    }

    /// Remember which link a command that secures one is for: its Command
    /// Status names none (§7.7.15). Linux looks at the command it sent for
    /// this too (`hci_cs_auth_requested`, `hci_cs_set_conn_encrypt`).
    pub(super) fn note_security_command(&mut self, cmd: &crate::hci::Command) {
        if !matches!(
            cmd.opcode,
            op::HCI_AUTHENTICATION_REQUESTED
                | op::HCI_SET_CONNECTION_ENCRYPTION
                | op::HCI_LE_START_ENCRYPTION
        ) {
            return;
        }
        if let [lo, hi, ..] = cmd.params[..] {
            let handle = u16::from_le_bytes([lo, hi]) & 0x0FFF;
            self.security_commands.push_back((cmd.opcode, Some(handle)));
        }
    }

    /// A Command Status came for one of the commands that secure a link.
    /// When it refuses the command, no completion event will come, and the
    /// link it was for fails. Statuses come in the order of the commands;
    /// one more than were sent here is for a raw socket's command and may
    /// be about any link at that step, so that all of those fail.
    pub(super) fn on_security_command_refused(&mut self, opcode: u16, status: u8) {
        let sent = self
            .security_commands
            .iter()
            .position(|(o, _)| *o == opcode)
            .and_then(|i| self.security_commands.remove(i));
        if status == 0 {
            return;
        }
        self.on_key_size_read(opcode, status, &[]);
        let concerns = |handle: u16| sent.is_none_or(|(_, link)| link == Some(handle));
        if opcode == op::HCI_LE_START_ENCRYPTION {
            for conn_idx in 0..self.connections.len() {
                let conn = &self.connections[conn_idx];
                if conn.cipher.starting && concerns(conn.handle) {
                    self.le_encryption_refused(conn_idx);
                }
            }
            return;
        }
        for handle in self.classic_security_refused(opcode, status, concerns) {
            self.link_security_settled(handle);
        }
    }

    /// The encryption this side asked for on an LE link does not start. A
    /// pairing that waited for it ends, like one whose encryption fails.
    pub(super) fn le_encryption_refused(&mut self, conn_idx: usize) {
        let conn = &mut self.connections[conn_idx];
        let (handle, peer) = (conn.handle, conn.peer_addr);
        conn.cipher.starting = false;
        let waited = matches!(
            &conn.smp,
            Some(SmpSession::Initiator(i)) if i.state == smp::PairingState::AuthComplete
        );
        if waited {
            conn.smp = None;
            crate::mgmt::pairing_complete(self.index, peer, crate::mgmt::STATUS_AUTH_FAILED);
        }
        self.link_security_settled(handle);
    }

    /// Have the LE link encrypted from its peer's bond. True when it is
    /// encrypted already or will be, so that the controller is asked once.
    pub(super) fn encrypt_from_bond(&mut self, conn_idx: usize) -> bool {
        let conn = &self.connections[conn_idx];
        if conn.encrypted || conn.cipher.starting {
            return true;
        }
        let handle = conn.handle;
        let started = self.smp_start_encryption(handle).is_ok();
        self.connections[conn_idx].cipher.starting = started;
        started
    }

    /// Encryption was switched off: channels that asked for a key from
    /// an authenticated pairing end (Linux `l2cap_check_encryption`).
    fn close_secured_channels(&mut self, conn_idx: usize) {
        let handle = self.connections[conn_idx].handle;
        let secured: Vec<u16> = self.connections[conn_idx]
            .channels
            .iter()
            .filter_map(|ch| match ch {
                Channel::BrEdr(c) if c.sec_level >= BT_SECURITY_HIGH => Some(c.local_cid),
                Channel::Le(c) if c.sec_level >= BT_SECURITY_HIGH => Some(c.local_cid),
                _ => None,
            })
            .collect();
        for cid in secured {
            self.disconnect_channel(handle, cid);
        }
    }

    // ── Opens ───────────────────────────────────────────────────────

    /// Whether a channel that needs `level` may open now. When the link
    /// falls short, authentication and encryption are asked for once
    /// (`asked`), and the open is held until that has ended.
    fn gate(&mut self, conn_idx: usize, level: u8, asked: &mut bool, inbound: bool) -> Gate {
        match self.connections[conn_idx].security(level) {
            LinkSecurity::Met => Gate::Open,
            LinkSecurity::Settling => Gate::Hold,
            LinkSecurity::KeyTooShort => Gate::Refuse,
            LinkSecurity::Short if *asked => {
                if self.securing(conn_idx) {
                    Gate::Hold
                } else {
                    Gate::Refuse
                }
            }
            LinkSecurity::Short => {
                *asked = true;
                if self.secure_link(conn_idx, level, inbound) {
                    Gate::Hold
                } else {
                    Gate::Refuse
                }
            }
        }
    }

    /// Whether the link is being authenticated or encrypted.
    fn securing(&self, conn_idx: usize) -> bool {
        let conn = &self.connections[conn_idx];
        if conn.le {
            conn.smp.is_some() || conn.cipher.starting
        } else {
            self.classic_security_pending(conn.handle)
        }
    }

    /// Bring the link up to `level`. False when that cannot be done.
    fn secure_link(&mut self, conn_idx: usize, level: u8, inbound: bool) -> bool {
        let conn = &self.connections[conn_idx];
        let (handle, encrypted, peer) = (conn.handle, conn.encrypted, conn.peer_addr);
        if !conn.le {
            let mut bd = [0u8; 6];
            bd.copy_from_slice(&peer[1..7]);
            // A peer that opens a service over an unencrypted link is
            // refused, as in Linux, unless the two are paired: the pairing
            // is for the peer to start.
            if inbound && !encrypted && crate::mgmt::link_key(self.index as u16, &bd).is_none() {
                return false;
            }
            return self.request_classic_security(handle, bd, level >= BT_SECURITY_HIGH);
        }
        if conn.smp.is_some() || conn.cipher.starting {
            return true;
        }
        // Only the central starts LE encryption or pairing, and a link
        // already encrypted keeps its key.
        if encrypted || !self.central.is_link(handle) {
            return false;
        }
        let bonded = self
            .bonds
            .lookup(&peer)
            .is_some_and(|b| b.authenticated || level < BT_SECURITY_HIGH);
        if bonded {
            return self.encrypt_from_bond(conn_idx);
        }
        if self.smp_initiate_pairing(handle).is_err() {
            return false;
        }
        // A program asked for a channel, not for this pairing.
        if let Some(SmpSession::Initiator(i)) = self.connections[conn_idx].smp.as_mut() {
            i.confirm_just_works = true;
        }
        true
    }

    /// Whether the outbound open at `pos` may be sent, or has to wait
    /// for the link's security. A peer that never paired is asked for a
    /// LOW channel over the link as it is; if it wants more it says so.
    pub(super) fn outbound_gate(&mut self, pos: usize, conn_idx: usize) -> Gate {
        let rec = self.outbound[pos];
        let conn = &self.connections[conn_idx];
        if matches!(rec.kind, OutboundKind::BrEdr { psm } if psm == l2cap::PSM_SDP) {
            return Gate::Open;
        }
        if !conn.le && !conn.encrypted && rec.sec_level <= BT_SECURITY_LOW {
            let mut bd = [0u8; 6];
            bd.copy_from_slice(&conn.peer_addr[1..7]);
            if crate::mgmt::link_key(self.index as u16, &bd).is_none() {
                return Gate::Open;
            }
        }
        let mut asked = rec.asked;
        let gate = self.gate(conn_idx, rec.sec_level, &mut asked, false);
        self.outbound[pos].asked = asked;
        gate
    }

    /// Go over every open that waits for the security of `handle`.
    /// Called when a step towards it has ended, well or not.
    pub(super) fn link_security_settled(&mut self, handle: u16) {
        let Some(conn_idx) = self.connections.iter().position(|c| c.handle == handle) else {
            return;
        };
        let held: Vec<(u16, HeldOpen)> = self.connections[conn_idx]
            .channels
            .iter()
            .filter_map(|ch| match ch {
                Channel::BrEdr(c) => c.held.map(|h| (c.local_cid, h)),
                Channel::Le(_) => None,
            })
            .collect();
        for (cid, mut open) in held {
            let gate = self.gate(conn_idx, open.sec_level, &mut open.asked, true);
            self.finish_held(conn_idx, cid, open, gate);
        }
        for mut dlc in core::mem::take(&mut self.connections[conn_idx].held_dlcs) {
            match self.gate(conn_idx, dlc.sec_level, &mut dlc.asked, true) {
                Gate::Hold => self.connections[conn_idx].held_dlcs.push(dlc),
                Gate::Open => self.answer_held_dlc(conn_idx, &dlc, true),
                Gate::Refuse => self.answer_held_dlc(conn_idx, &dlc, false),
            }
        }
        for pos in 0..self.outbound.len() {
            let rec = &self.outbound[pos];
            if rec.handle == handle && rec.state == OutboundState::SecurityPending {
                self.advance_outbound(pos);
                if matches!(self.outbound[pos].state, OutboundState::Refused(_)) {
                    narf_filesystem::bluetooth::publish_bt_channel_event();
                }
            }
        }
    }

    /// Answer a BR/EDR Connection Request (§4.2) from the registry. In
    /// Linux's order (`l2cap_connect`): the PSM, the link's security, the
    /// peer's CID, then room for one more channel.
    pub(super) fn answer_bredr_connect(
        &mut self,
        conn_idx: usize,
        cmd: &SignallingCommand,
        out: &mut Vec<u8>,
    ) {
        let (psm, source_cid) = Self::parse_cid_pair(&cmd.data);
        let refuse = |result: u16, out: &mut Vec<u8>| {
            l2cap::build_connection_response(
                cmd.identifier,
                0,
                source_cid,
                result,
                l2cap::CONN_STATUS_NO_INFORMATION,
            )
            .encode(out);
        };
        let listener = self.servers.lock().lookup(ServiceSpace::BrEdr, psm);
        let Some(listener) = listener else {
            return refuse(l2cap::CONN_RESULT_REFUSED_PSM_NOT_SUPPORTED, out);
        };
        let mut asked = false;
        let gate = self.gate(conn_idx, listener.sec_level, &mut asked, true);
        if gate == Gate::Refuse {
            return refuse(l2cap::CONN_RESULT_REFUSED_SECURITY_BLOCK, out);
        }
        // A peer must not reuse the source CID of an open channel; no
        // classic result code this stack sends names that case.
        let channels = &self.connections[conn_idx].channels;
        if channels.iter().any(|c| c.peer_cid() == source_cid)
            || channels.len() >= MAX_LINK_CHANNELS
            || self.backlog_full(ServiceSpace::BrEdr, psm, &listener)
        {
            return refuse(l2cap::CONN_RESULT_REFUSED_NO_RESOURCES, out);
        }
        // The BR/EDR allocator wraps and reuses CIDs without tracking the
        // open set: refuse rather than aliasing an open channel.
        let local_cid = match self.connections[conn_idx].cid_alloc.alloc_bredr() {
            Some(cid) if self.connections[conn_idx].channel_pos(cid).is_none() => cid,
            _ => return refuse(l2cap::CONN_RESULT_REFUSED_NO_RESOURCES, out),
        };
        let mut channel = BrEdrChannel::new(local_cid, source_cid, psm, listener.kind);
        channel.sec_level = listener.sec_level;
        let open = HeldOpen {
            ident: cmd.identifier,
            sec_level: listener.sec_level,
            asked,
        };
        channel.held = Some(open);
        self.connections[conn_idx]
            .channels
            .push(Channel::BrEdr(channel));
        if gate == Gate::Hold {
            l2cap::build_connection_response(
                cmd.identifier,
                local_cid,
                source_cid,
                l2cap::CONN_RESULT_PENDING,
                l2cap::CONN_STATUS_AUTHENTICATION_PENDING,
            )
            .encode(out);
            return;
        }
        // The answers so far go first, each response before what follows
        // from it.
        if !out.is_empty() {
            let answers = core::mem::take(out);
            self.queue_signalling(conn_idx, answers);
        }
        self.finish_held(conn_idx, local_cid, open, gate);
    }

    /// Give a held Connection Request its final answer. An accepted
    /// channel is configured by both sides (§4.4), so our own Configure
    /// Request follows in its own C-frame; a Generic channel wakes accept
    /// once it is open.
    fn finish_held(&mut self, conn_idx: usize, local_cid: u16, open: HeldOpen, gate: Gate) {
        let Some(pos) = self.connections[conn_idx].channel_pos(local_cid) else {
            return;
        };
        let Channel::BrEdr(channel) = &mut self.connections[conn_idx].channels[pos] else {
            return;
        };
        let peer_cid = channel.peer_cid;
        let result = match gate {
            Gate::Hold => {
                channel.held = Some(open);
                return;
            }
            Gate::Open => {
                channel.held = None;
                l2cap::CONN_RESULT_SUCCESS
            }
            Gate::Refuse => {
                self.connections[conn_idx].channels.remove(pos);
                l2cap::CONN_RESULT_REFUSED_SECURITY_BLOCK
            }
        };
        let mut answer = Vec::new();
        l2cap::build_connection_response(
            open.ident,
            local_cid,
            peer_cid,
            result,
            l2cap::CONN_STATUS_NO_INFORMATION,
        )
        .encode(&mut answer);
        self.queue_signalling(conn_idx, answer);
        if gate == Gate::Open {
            let mut request = Vec::new();
            self.bredr_config_request(conn_idx, local_cid)
                .encode(&mut request);
            self.queue_signalling(conn_idx, request);
        }
    }

    fn queue_signalling(&mut self, conn_idx: usize, commands: Vec<u8>) {
        let handle = self.connections[conn_idx].handle;
        self.queue_frame(handle, false, &BFrame::new(CID_SIGNALLING, commands));
    }

    /// Why an LE listener at `level` refuses this link (Linux
    /// `l2cap_le_connect_req`), or `None` when it does not. LE has no
    /// "pending" answer: the peer secures the link and asks again.
    pub(super) fn refuse_le_coc(
        &self,
        conn_idx: usize,
        le_psm: u16,
        listener: &Listener,
    ) -> Option<u16> {
        if self.connections[conn_idx].security(listener.sec_level) != LinkSecurity::Met {
            Some(if listener.sec_level == BT_SECURITY_MEDIUM {
                l2cap::LE_COC_RESULT_INSUFFICIENT_ENCRYPTION
            } else {
                l2cap::LE_COC_RESULT_INSUFFICIENT_AUTHENTICATION
            })
        } else if self.backlog_full(ServiceSpace::Le, le_psm, listener) {
            Some(l2cap::LE_COC_RESULT_NO_RESOURCES)
        } else {
            None
        }
    }

    /// Whether the RFCOMM session on channel `local_cid` may be fed
    /// `frame`. A SABM that would open a DLC is the peer opening a
    /// server channel (Linux `rfcomm_recv_sabm`): with no listener, or a
    /// full backlog, it is answered DM; one that waits for the link's
    /// security is kept and answered later.
    pub(super) fn admit_rfcomm(
        &mut self,
        conn_idx: usize,
        local_cid: u16,
        frame: &Frame,
        responses: &mut Vec<Frame>,
    ) -> bool {
        if frame.frame_type != FRAME_SABM || frame.dlci == 0 {
            return true;
        }
        let new = self.connections[conn_idx]
            .rfcomm_session(local_cid)
            .is_some_and(|s| s.is_mux_open() && !s.is_dlc_open(frame.dlci));
        if !new {
            // The session answers a SABM on a closed mux or an open DLC.
            return true;
        }
        self.connections[conn_idx]
            .held_dlcs
            .retain(|h| !(h.local_cid == local_cid && h.sabm.dlci == frame.dlci));
        let channel = u16::from(frame.dlci >> 1);
        let listener = self.servers.lock().lookup(ServiceSpace::Rfcomm, channel);
        let Some(listener) =
            listener.filter(|l| !self.backlog_full(ServiceSpace::Rfcomm, channel, l))
        else {
            responses.push(Frame::dm(frame.dlci, !frame.cr));
            return false;
        };
        let mut asked = false;
        match self.gate(conn_idx, listener.sec_level, &mut asked, true) {
            Gate::Open => {
                self.raise_channel_level(conn_idx, local_cid, listener.sec_level);
                true
            }
            Gate::Hold => {
                self.connections[conn_idx].held_dlcs.push(HeldDlc {
                    local_cid,
                    sabm: frame.clone(),
                    sec_level: listener.sec_level,
                    asked,
                });
                false
            }
            Gate::Refuse => {
                responses.push(Frame::dm(frame.dlci, !frame.cr));
                false
            }
        }
    }

    /// Answer a held SABM: with the session's UA when the link now
    /// suffices, with DM otherwise.
    fn answer_held_dlc(&mut self, conn_idx: usize, dlc: &HeldDlc, accept: bool) {
        if accept {
            self.raise_channel_level(conn_idx, dlc.local_cid, dlc.sec_level);
        }
        let conn = &mut self.connections[conn_idx];
        let handle = conn.handle;
        let Some(session) = conn.rfcomm_session_mut(dlc.local_cid) else {
            return;
        };
        let answers = if accept {
            session.feed(&dlc.sabm)
        } else {
            alloc::vec![Frame::dm(dlc.sabm.dlci, !dlc.sabm.cr)]
        };
        let Some(pos) = self.connections[conn_idx].channel_pos(dlc.local_cid) else {
            return;
        };
        let peer_cid = self.connections[conn_idx].channels[pos].peer_cid();
        for answer in answers {
            self.queue_frame(handle, false, &BFrame::new(peer_cid, answer.encode()));
        }
        if accept {
            narf_filesystem::bluetooth::publish_bt_channel_event();
        }
    }

    /// The BR/EDR channel `local_cid`, or a DLC on it, needs `level`.
    pub(super) fn raise_channel_level(&mut self, conn_idx: usize, local_cid: u16, level: u8) {
        let conn = &mut self.connections[conn_idx];
        if let Some(pos) = conn.channel_pos(local_cid) {
            if let Channel::BrEdr(ch) = &mut conn.channels[pos] {
                ch.sec_level = ch.sec_level.max(level);
            }
        }
    }
}
