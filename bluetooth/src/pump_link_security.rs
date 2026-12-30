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
//!
//! A connected channel may be asked for more than its link has: the link
//! is then secured again, and what the socket sends waits until it is.
//! A link whose two ends do Secure Simple Pairing ends with its
//! encryption. On one to an older peer, channels that rely on an
//! authenticated key end at once and those that rely on encryption alone
//! after [`ENCRYPTION_TIMEOUT_MS`], unless it is back by then.

use alloc::vec::Vec;

use narf_time::Deadline;

use narf_filesystem::bluetooth::{
    BtLinkState, BtListener, BT_SECURITY_FIPS, BT_SECURITY_HIGH, BT_SECURITY_LOW,
    BT_SECURITY_MEDIUM, BT_SECURITY_SDP,
};

use super::{
    BtRegisterStatus, Connection, OutboundKind, OutboundState, PumpCore, SmpSession,
    MAX_SERVICE_CHANNELS,
};
use crate::bond_store::{KeyRole, FULL_KEY_SIZE};
use crate::classic::ClassicPhase;
use crate::classic_security::{LinkKey, LK_AUTH_COMBINATION_P256};
use crate::event::RemoteFeatures;
use crate::gap::DISCONNECT_REASON_AUTH_FAILURE;
use crate::l2cap::{self, BFrame, SignallingCommand, CID_SIGNALLING, CID_SMP};
use crate::l2cap_server::{
    BrEdrChannel, Channel, ChannelService, HeldOpen, Listener, SecurityRaise, ServerKind,
    ServerRegistry, ServiceSpace,
};
use crate::opcode as op;
use crate::rfcomm::{Frame, FRAME_SABM};
use crate::rfcomm_session::RfcommSession;
use crate::smp;

/// How long a pairing may take from one PDU of ours to the next (Linux
/// `SMP_TIMEOUT`, Vol 3 Part H §3.4). The link is dropped then.
const SMP_TIMEOUT_MS: u64 = 30_000;
/// How long a MEDIUM channel stays open on a link to a peer older than
/// Bluetooth 2.1 whose encryption has stopped (Linux `L2CAP_ENC_TIMEOUT`).
const ENCRYPTION_TIMEOUT_MS: u64 = 5_000;
/// LMP features page 0, byte 7: the peer has further pages (Linux
/// `LMP_EXTFEATURES`).
const LMP_EXTENDED_FEATURES: u8 = 0x80;
/// LMP features page 1, byte 0: the peer's host does Secure Simple
/// Pairing (Linux `LMP_HOST_SSP`).
const LMP_HOST_SSP: u8 = 0x01;
/// LMP features page 1, byte 0: the peer's host does LE (Linux
/// `LMP_HOST_LE`).
const LMP_HOST_LE: u8 = 0x02;
/// Shortest encryption key a channel runs over (Linux
/// `HCI_MIN_ENC_KEY_SIZE`).
const MIN_ENC_KEY_SIZE: u8 = 7;
/// Encryption_Enabled value for AES-CCM on a BR/EDR link (§7.7.8).
const ENCRYPTED_AES_CCM: u8 = 0x02;
/// HCI Unknown HCI Command: a controller without Read Encryption Key
/// Size.
const STATUS_UNKNOWN_COMMAND: u8 = 0x01;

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
    /// LE only: the link runs on the short term key of a legacy pairing
    /// (Linux `HCI_CONN_STK_ENCRYPT`).
    on_stk: bool,
    /// BR/EDR only: whether the peer does Secure Simple Pairing (2.1 and
    /// later), once its features have been read.
    peer_ssp: Option<bool>,
    /// LE only: the level this side has asked the central for with a
    /// Security Request that is not answered yet.
    asked_central: Option<u8>,
    /// LE only: the most that either side has asked of the link since a
    /// key was last made or used for it, which the next key has to give
    /// (Linux `pending_sec_level`). A peer whose wish could not be met does
    /// not get the link for less by asking again.
    pub(super) pending_level: u8,
    /// LE only: when the pairing under way has taken too long.
    smp_deadline: Option<Deadline>,
    /// Channels left without the encryption they ask for, and when they
    /// end.
    unprotected: Option<(Deadline, Vec<u16>)>,
    /// What the RFCOMM DLCs on this link ask of it.
    dlc_levels: Vec<DlcLevel>,
}

impl LinkCipher {
    /// An SMP PDU of ours goes out: the pairing has
    /// [`SMP_TIMEOUT_MS`] from here.
    pub(super) fn note_smp_sent(&mut self) {
        self.smp_deadline = Some(Deadline::after_ms(SMP_TIMEOUT_MS));
    }

    /// How long the key is, once that is known.
    pub(super) fn key_octets(&self) -> Option<u8> {
        self.key_size
    }

    /// The LE link is asked for `level`. Returns what the next key has to
    /// give it ([`Self::pending_level`]).
    pub(super) fn ask_level(&mut self, level: u8) -> u8 {
        self.pending_level = self.pending_level.max(level);
        self.pending_level
    }

    /// The level the link's key gives it (`BT_SECURITY_*`).
    pub(super) fn level(&self) -> u8 {
        self.sec_level
    }

    /// Whether the controller says that it encrypts a BR/EDR link with
    /// AES-CCM.
    pub(super) fn uses_ccm(&self) -> bool {
        self.enabled == ENCRYPTED_AES_CCM
    }

    /// Whether the key's length is known to be too short for any channel.
    pub(super) fn key_too_short(&self) -> bool {
        self.key_size.is_some_and(|size| size < MIN_ENC_KEY_SIZE)
    }

    /// Let every timeout that is running have run out.
    #[cfg(any(test, feature = "kernel-test"))]
    pub(super) fn expire_timeouts(&mut self) {
        let now = Deadline::after_ns(0);
        self.smp_deadline = self.smp_deadline.map(|_| now);
        if let Some((at, _)) = self.unprotected.as_mut() {
            *at = now;
        }
    }
}

/// The level RFCOMM DLC `dlci` on channel `local_cid` was opened for.
#[derive(Debug)]
struct DlcLevel {
    local_cid: u16,
    dlci: u8,
    sec_level: u8,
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
    /// Encrypted with a key too short, or not as the mode of the controller
    /// asks for, which asking again does not mend.
    Barred,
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

    /// Whether a pairing is under way, or asked for, that
    /// [`LinkCipher::smp_deadline`] is about.
    fn awaits_smp(&self) -> bool {
        self.cipher.asked_central.is_some()
            || self.cross.session.is_some()
            || self.smp.as_ref().is_some_and(|s| !s.is_done())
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
            LinkSecurity::Barred
        } else if level > BT_SECURITY_LOW && self.cipher.sec_level < level {
            LinkSecurity::Short
        } else {
            LinkSecurity::Met
        }
    }
}

/// The level a BR/EDR link key gives an encrypted link (Linux
/// `hci_conn_security`): authenticated P-256 with AES-CCM is FIPS, any
/// other authenticated key HIGH, an unauthenticated one MEDIUM.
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

/// The level of a BR/EDR link whose key has a type that says nothing of it,
/// a debug or a unit key: what the link was asked for (Linux
/// `conn_set_key`, `hci_auth_complete_evt`). FIPS takes AES-CCM with any key
/// (`hci_conn_check_link_mode`).
fn unrated_key_level(asked: u8, enabled: u8) -> u8 {
    if asked >= BT_SECURITY_FIPS && enabled != ENCRYPTED_AES_CCM {
        BT_SECURITY_HIGH
    } else {
        asked.max(BT_SECURITY_LOW)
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
        central: listener.central,
        exact: listener.exact,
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
            sec_level,
            key_size,
        })
    }

    /// [`Self::link_state`] with the level of the socket's own channel
    /// `local_cid` (Linux `chan->sec_level`): what the socket asked for
    /// last, though the link may still be on its way there, or what the
    /// link has been given since, if that is more.
    pub fn channel_security(&self, handle: u16, local_cid: u16) -> Option<BtLinkState> {
        let conn = self.connection(handle)?;
        let channel = &conn.channels[conn.channel_pos(local_cid)?];
        Some(BtLinkState {
            sec_level: channel.sec_level(),
            ..self.link_state(handle)?
        })
    }

    /// The level the link's current key gives it.
    fn key_level(&self, conn_idx: usize) -> u8 {
        let conn = &self.connections[conn_idx];
        if !conn.le {
            let mut bd = [0u8; 6];
            bd.copy_from_slice(&conn.peer_addr[1..7]);
            let mut records = self.classic_pairings.iter();
            if let Some(p) = records.find(|p| p.bd_addr == bd && p.unrated_key) {
                return unrated_key_level(p.level_asked, conn.cipher.enabled);
            }
            let key = crate::mgmt::link_key(self.index as u16, &bd);
            return classic_key_level(key.as_ref(), conn.cipher.enabled);
        }
        // An LE link runs on the peer's bond, unless a pairing on it has
        // come as far as handing out keys over the encrypted link: then it
        // runs on that pairing's key, or on the short term key of a legacy
        // one, which is as good as the keys that it hands out.
        match conn.smp.as_ref().filter(|s| s.keys_the_link()) {
            Some(session) if !session.authenticated() => BT_SECURITY_MEDIUM,
            Some(session) if session.is_secure() => BT_SECURITY_FIPS,
            Some(_) => BT_SECURITY_HIGH,
            None => self
                .bond_of(conn_idx)
                .map_or(BT_SECURITY_MEDIUM, crate::bond_store::Bond::sec_level),
        }
    }

    /// Encryption Change (§7.7.8) on `handle`, or a new key on an LE link
    /// that already was encrypted, after the pairing it may belong to has
    /// taken note of it. A link that cannot be encrypted is dropped, like
    /// in Linux (`hci_encrypt_change_evt`), and so is one whose two ends do
    /// Secure Simple Pairing and that goes on without encryption
    /// (`hci_conn_check_link_mode`).
    pub(super) fn on_link_encryption(&mut self, handle: u16, status: u8, enabled: u8) {
        let Some(conn_idx) = self.connections.iter().position(|c| c.handle == handle) else {
            return;
        };
        let bare = status == 0
            && enabled == 0
            && !self.connections[conn_idx].le
            && self.simple_pairing(conn_idx) != Some(false);
        let conn = &mut self.connections[conn_idx];
        conn.cipher.starting = false;
        conn.cipher.asked_central = None;
        let mut allowed = true;
        // The level of the key an LE link that was encrypted already ran on.
        let before = (conn.le && conn.cipher.enabled != 0).then_some(conn.cipher.sec_level);
        if status == 0 {
            conn.cipher.enabled = enabled;
            conn.cipher.key_size = None;
            conn.cipher.sec_level = BT_SECURITY_LOW;
            if enabled == 0 {
                self.encryption_stopped(conn_idx);
                self.report_security_level(handle);
            } else {
                self.note_level_due(conn_idx);
                self.learn_key(conn_idx);
                allowed = self.mode_allows(conn_idx);
                let conn = &self.connections[conn_idx];
                if conn.le && before != Some(conn.cipher.sec_level) {
                    self.report_security_level(handle);
                }
                // A pairing with nothing left to hand out is over now that
                // the link has its key.
                let conn = &mut self.connections[conn_idx];
                if conn.smp.as_ref().is_some_and(SmpSession::is_done) {
                    conn.smp = None;
                }
                self.channels_secured(conn_idx);
            }
        }
        self.link_security_settled(handle);
        if status != 0 || bare || !allowed {
            // An error means that it is already on its way down.
            let _ = self.hang_up(handle, DISCONNECT_REASON_AUTH_FAILURE);
        }
    }

    /// Whether the link is encrypted as the mode of the controller asks for.
    /// Secure Connections Only takes a BR/EDR link with AES-CCM and an
    /// authenticated key from P-256 (Linux `hci_conn_check_link_mode`), and
    /// an LE one with a key from P-256.
    fn mode_allows(&self, conn_idx: usize) -> bool {
        let index = self.index as u16;
        if crate::mgmt::secure_connections(index) != smp::SecureConnections::Only {
            return true;
        }
        let conn = &self.connections[conn_idx];
        if conn.le {
            return match conn.smp.as_ref().filter(|s| s.keys_the_link()) {
                Some(session) => session.is_secure(),
                None => self
                    .bond_of(conn_idx)
                    .is_none_or(|bond| bond.role == KeyRole::Both),
            };
        }
        let mut bd = [0u8; 6];
        bd.copy_from_slice(&conn.peer_addr[1..7]);
        let key = crate::mgmt::link_key(index, &bd);
        conn.cipher.uses_ccm() && key.is_some_and(|k| k.key_type == LK_AUTH_COMBINATION_P256)
    }

    /// Authentication Complete on the BR/EDR link `handle`, after its
    /// pairing has taken note of it. A link that was already encrypted
    /// has the level of its new key from here on.
    pub(super) fn on_link_authenticated(&mut self, status: u8, handle: u16) {
        if let Some(i) = self
            .connections
            .iter()
            .position(|c| c.handle == handle && !c.le && c.encrypted)
        {
            self.connections[i].cipher.sec_level = self.key_level(i);
            if status == 0 {
                self.channels_secured(i);
            }
        }
        self.link_security_settled(handle);
    }

    /// Encryption Key Refresh Complete (§7.7.39) on `handle`: a BR/EDR
    /// link got a new key, whose length is read like the first one's.
    pub(super) fn on_link_key_refresh(&mut self, handle: u16) {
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
    /// how long it is, which for an LE key the pairing agreed on, here or
    /// before userspace loaded it.
    fn learn_key(&mut self, conn_idx: usize) {
        let level = self.key_level(conn_idx);
        let bonded_size = self.bond_of(conn_idx).map(|b| b.key_size);
        let conn = &mut self.connections[conn_idx];
        conn.cipher.sec_level = level;
        if conn.le {
            let paired = conn.smp.as_ref().filter(|s| s.keys_the_link());
            let on_stk = paired.is_some_and(|s| !s.is_secure());
            let size = paired.map(SmpSession::key_size).or(bonded_size);
            conn.cipher.on_stk = on_stk;
            conn.cipher.key_size = Some(size.unwrap_or(FULL_KEY_SIZE));
            return;
        }
        let handle = conn.handle;
        let asked = self.send_command(op::HCI_READ_ENCRYPTION_KEY_SIZE, &handle.to_le_bytes());
        if asked.is_ok() {
            self.key_size_reads.push_back(Some(handle));
        } else {
            self.connections[conn_idx].cipher.key_size = Some(0);
            self.report_due_level(handle);
        }
    }

    /// Read Encryption Key Size completed (Linux
    /// `hci_cc_read_enc_key_size`). A failure counts as no key at all; a
    /// controller that does not know the command is taken to use full
    /// keys. With a key too short for them, channels are as badly off as
    /// without encryption. `ret` is Status(1) Handle(2) Key_Size(1).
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
        if let Some(conn_idx) = self.connections.iter().position(|c| c.handle == handle) {
            let conn = &mut self.connections[conn_idx];
            conn.cipher.key_size = Some(size);
            let bare = conn.encrypted && conn.cipher.key_too_short();
            if bare && conn.cipher.unprotected.is_none() {
                self.encryption_stopped(conn_idx);
            } else {
                self.channels_secured(conn_idx);
            }
            self.report_due_level(handle);
            self.start_cross_pairing(conn_idx);
        }
        self.link_security_settled(handle);
    }

    /// Ask a new BR/EDR peer for its LMP features (Linux
    /// `hci_conn_complete_evt`), which say whether it is older than
    /// Bluetooth 2.1. Until they are there, an open that depends on it
    /// waits.
    pub(super) fn read_peer_features(&mut self, handle: u16) {
        let asked = self.send_command(
            op::HCI_READ_REMOTE_SUPPORTED_FEATURES,
            &handle.to_le_bytes(),
        );
        if asked.is_err() {
            if let Some(conn) = self.connection_mut(handle) {
                conn.cipher.peer_ssp = Some(true);
            }
            self.name_link(handle, false);
        }
    }

    /// A page of a peer's features arrived (Linux
    /// `hci_remote_features_evt`, `hci_remote_ext_features_evt`): page 0
    /// says whether there are more, and page 1 what the peer's host does.
    /// A peer whose features cannot be read counts as 2.1 or later, of
    /// which more is asked.
    pub(super) fn on_peer_features(&mut self, page: &RemoteFeatures) {
        let handle = page.handle;
        if self.connection(handle).is_none_or(|c| c.le) {
            return;
        }
        let ssp = match (page.status, page.page) {
            (0, 0) if page.features[7] & LMP_EXTENDED_FEATURES != 0 => {
                let [lo, hi] = handle.to_le_bytes();
                if self
                    .send_command(op::HCI_READ_REMOTE_EXTENDED_FEATURES, &[lo, hi, 1])
                    .is_ok()
                {
                    return;
                }
                true
            }
            (0, 0) => false,
            (0, 1) => page.features[0] & LMP_HOST_SSP != 0,
            _ => true,
        };
        if let Some(conn) = self.connection_mut(handle) {
            conn.cipher.peer_ssp = Some(ssp);
            conn.cross.le_host =
                (page.status, page.page) == (0, 1) && page.features[0] & LMP_HOST_LE != 0;
        }
        self.name_link(handle, page.status == 0);
        self.link_security_settled(handle);
    }

    /// The controller refused to read a peer's features, so no event will
    /// bring them. One that does not know the command has no Secure Simple
    /// Pairing to offer either.
    pub(super) fn on_features_refused(&mut self, opcode: u16, status: u8) {
        let ours = opcode == op::HCI_READ_REMOTE_SUPPORTED_FEATURES
            || opcode == op::HCI_READ_REMOTE_EXTENDED_FEATURES;
        if !ours || status == 0 {
            return;
        }
        let waiting: Vec<u16> = self
            .connections
            .iter()
            .filter(|c| !c.le && c.cipher.peer_ssp.is_none())
            .map(|c| c.handle)
            .collect();
        for handle in waiting {
            if let Some(conn) = self.connection_mut(handle) {
                conn.cipher.peer_ssp = Some(status != STATUS_UNKNOWN_COMMAND);
            }
            self.name_link(handle, false);
            self.link_security_settled(handle);
        }
    }

    /// Whether both ends of a BR/EDR link do Secure Simple Pairing (Linux
    /// `hci_conn_ssp_enabled`). `None` while the peer's features are still
    /// being read. A peer that has paired that way before does it still,
    /// whatever its features say now.
    fn simple_pairing(&self, conn_idx: usize) -> Option<bool> {
        let index = self.index as u16;
        if !crate::mgmt::simple_pairing(index) {
            return Some(false);
        }
        let conn = &self.connections[conn_idx];
        if conn.cipher.peer_ssp == Some(false) {
            let mut bd = [0u8; 6];
            bd.copy_from_slice(&conn.peer_addr[1..7]);
            let key = crate::mgmt::link_key(index, &bd);
            return Some(key.is_some_and(|k| k.from_simple_pairing()));
        }
        conn.cipher.peer_ssp
    }

    /// The link is encrypted with a key of known level and length: its
    /// channels count with that level from here on (Linux
    /// `l2cap_security_cfm`), and none ends for want of encryption.
    fn channels_secured(&mut self, conn_idx: usize) {
        let conn = &mut self.connections[conn_idx];
        if !conn.encrypted || conn.cipher.key_size.is_none() || conn.cipher.key_too_short() {
            return;
        }
        conn.cipher.unprotected = None;
        let level = conn.cipher.sec_level;
        for ch in conn.channels.iter_mut() {
            ch.set_sec_level(ch.sec_level().max(level));
        }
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

    /// The controller was reset (§7.3.2): it answers none of the commands
    /// from before, and a scan, a call, an inquiry or a page is over. Calls
    /// into nothing else, as the lock of the pumps may be held.
    pub(super) fn on_controller_reset(&mut self) {
        self.key_size_reads.clear();
        self.security_commands.clear();
        self.name_requests.clear();
        self.disconnecting.clear();
        self.restart_background();
        self.pending_inquiry_mode = None;
        self.classic.note_inquiry_mode(0);
        self.pending_page = None;
        if !matches!(
            self.classic.phase,
            ClassicPhase::Idle | ClassicPhase::Connected
        ) {
            self.classic.note_idle();
            self.fail_outbound_acl_pending(false);
            self.classic_pairings.retain(|p| p.handle.is_some());
        }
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
    /// pairing that waited for it ends, like one whose encryption fails,
    /// and so does the link (Linux `hci_cs_le_start_enc`).
    pub(super) fn le_encryption_refused(&mut self, conn_idx: usize) {
        let conn = &mut self.connections[conn_idx];
        let (handle, peer) = (conn.handle, conn.peer_addr);
        conn.cipher.starting = false;
        let waited = matches!(
            &conn.smp,
            Some(SmpSession::Initiator(i)) if i.state == smp::PairingState::AuthComplete
        );
        if waited {
            let late = conn.smp.take().is_some_and(|s| s.leaves_keys());
            crate::mgmt::pairing_complete(self.index, peer, crate::mgmt::STATUS_AUTH_FAILED);
            if late {
                self.drop_late_keys(&peer);
            }
        }
        self.link_security_settled(handle);
        // An error means that it is already on its way down.
        let _ = self.hang_up(handle, DISCONNECT_REASON_AUTH_FAILURE);
    }

    /// Have the LE link encrypted from its peer's bond, also when it is
    /// encrypted already. True when that is under way, so that the
    /// controller is asked once.
    pub(super) fn start_from_bond(&mut self, conn_idx: usize) -> bool {
        let conn = &self.connections[conn_idx];
        if conn.cipher.starting {
            return true;
        }
        let handle = conn.handle;
        let started = self.smp_start_encryption(handle).is_ok();
        self.connections[conn_idx].cipher.starting = started;
        started
    }

    /// Encryption was switched off (Linux `l2cap_check_encryption`):
    /// channels that asked for a key from an authenticated pairing end,
    /// and those that asked for encryption alone get
    /// [`ENCRYPTION_TIMEOUT_MS`] for it to come back. An open of ours that
    /// the peer has not answered yet, for a socket that asked for either,
    /// is refused, so that no answer over the bare link completes it.
    fn encryption_stopped(&mut self, conn_idx: usize) {
        let conn = &mut self.connections[conn_idx];
        let handle = conn.handle;
        let of = |wanted: fn(u8) -> bool| -> Vec<u16> {
            conn.channels
                .iter()
                .filter(|ch| !ch.is_held() && wanted(ch.sec_level()))
                .map(Channel::local_cid)
                .collect()
        };
        let authenticated = of(|level| level >= BT_SECURITY_HIGH);
        let encrypted = of(|level| level == BT_SECURITY_MEDIUM);
        conn.cipher.unprotected =
            (!encrypted.is_empty()).then(|| (Deadline::after_ms(ENCRYPTION_TIMEOUT_MS), encrypted));
        self.close_for_security(handle, &authenticated);
        let mut refused = false;
        for rec in self.outbound.iter_mut() {
            // An L2CAP open that is being configured has its channel, which
            // is among those above. The mux under an RFCOMM one is not its
            // own.
            let unanswered = match rec.state {
                OutboundState::RequestSent
                | OutboundState::MuxSabmSent
                | OutboundState::DlcSabmSent => true,
                OutboundState::Configuring => matches!(rec.kind, OutboundKind::Rfcomm { .. }),
                _ => false,
            };
            if unanswered && rec.handle == handle && rec.sec_level >= BT_SECURITY_MEDIUM {
                rec.state = OutboundState::Refused(l2cap::CONN_RESULT_REFUSED_SECURITY_BLOCK);
                refused = true;
            }
        }
        if refused {
            narf_filesystem::bluetooth::publish_bt_channel_event();
        }
    }

    /// Close the channels `cids` of the link `handle`, which it cannot
    /// serve any more. An open of ours that got no further than one of
    /// them is refused.
    fn close_for_security(&mut self, handle: u16, cids: &[u16]) {
        for &cid in cids {
            for rec in self.outbound.iter_mut() {
                if rec.handle == handle
                    && rec.local_cid == cid
                    && rec.state != OutboundState::Failed
                {
                    rec.state = OutboundState::Refused(l2cap::CONN_RESULT_REFUSED_SECURITY_BLOCK);
                }
            }
            self.disconnect_channel(handle, cid);
        }
        if !cids.is_empty() {
            narf_filesystem::bluetooth::publish_bt_channel_event();
        }
    }

    // ── Timeouts ────────────────────────────────────────────────────

    /// When [`Self::run_link_timeouts`] next has something to do.
    pub(super) fn next_link_timeout(&self) -> Option<Deadline> {
        self.connections
            .iter()
            .flat_map(|c| {
                [
                    c.cipher.smp_deadline.filter(|_| c.awaits_smp()),
                    c.cipher.unprotected.as_ref().map(|(at, _)| *at),
                ]
            })
            .flatten()
            .chain(self.next_address_change())
            .chain(self.connect_until)
            .chain(self.discovery.next_timeout())
            .chain(self.advertising.next_timeout())
            .chain(self.next_turn_end())
            .chain(crate::mgmt::discoverable::next_timeout(self.index as u16))
            .min()
    }

    /// Drop links whose pairing has taken too long (Linux
    /// `smp_timeout`), and close channels whose link has been without
    /// encryption for too long (`l2cap_chan_timeout`).
    pub(super) fn run_link_timeouts(&mut self) {
        self.change_address();
        self.run_connect_timeout();
        self.run_directed_timeout();
        self.run_turns();
        self.run_discoverable_timeout();
        self.run_discovery_timeouts();
        for conn_idx in 0..self.connections.len() {
            let conn = &mut self.connections[conn_idx];
            let handle = conn.handle;
            let pairing = conn.awaits_smp();
            let late = conn.cipher.smp_deadline.take_if(|at| at.expired());
            let bare = conn.cipher.unprotected.take_if(|(at, _)| at.expired());
            if late.is_some() && pairing {
                // An error means that it is already on its way down.
                let _ = self.hang_up(handle, DISCONNECT_REASON_AUTH_FAILURE);
            }
            if let Some((_, mut cids)) = bare {
                // The ID may be another channel's by now, which opened
                // without encryption.
                let conn = &self.connections[conn_idx];
                cids.retain(|cid| {
                    conn.channel_pos(*cid)
                        .is_some_and(|pos| conn.channels[pos].sec_level() >= BT_SECURITY_MEDIUM)
                });
                self.close_for_security(handle, &cids);
            }
        }
    }

    // ── Opens ───────────────────────────────────────────────────────

    /// Whether a channel that needs `level` may open now. When the link
    /// falls short, authentication and encryption are asked for once
    /// (`asked`), and the open is held until that has ended.
    fn gate(&mut self, conn_idx: usize, level: u8, asked: &mut bool, inbound: bool) -> Gate {
        match self.link_security(conn_idx, level, inbound) {
            LinkSecurity::Met => Gate::Open,
            LinkSecurity::Settling => Gate::Hold,
            LinkSecurity::Barred => Gate::Refuse,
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

    /// How the link compares with `level`. A BR/EDR link without
    /// encryption depends on its peer (Linux `hci_conn_security`): one
    /// older than Bluetooth 2.1 gives LOW without a key, any other does
    /// not. An LE link that still runs on a short term key changes to the
    /// long term key before this side opens anything, if the legacy pairing
    /// has left one (`smp_sufficient_security` with `SMP_USE_LTK`); the peer
    /// need not do that (`SMP_ALLOW_STK`). Secure Connections Only mode
    /// holds for every channel over BR/EDR but SDP's (`l2cap_connect`).
    fn link_security(&self, conn_idx: usize, level: u8, inbound: bool) -> LinkSecurity {
        let conn = &self.connections[conn_idx];
        let short_term = conn.le && conn.encrypted && conn.cipher.on_stk && conn.smp.is_none();
        let changes_key = short_term && !inbound && self.bond_of(conn_idx).is_some();
        if changes_key && level > BT_SECURITY_LOW {
            return LinkSecurity::Short;
        }
        let allowed = conn.le || level == BT_SECURITY_SDP || self.mode_allows(conn_idx);
        if !conn.le && !conn.encrypted && level > BT_SECURITY_SDP {
            match self.simple_pairing(conn_idx) {
                None => return LinkSecurity::Settling,
                Some(false) if allowed && level == BT_SECURITY_LOW => return LinkSecurity::Met,
                Some(_) => return LinkSecurity::Short,
            }
        }
        if !allowed {
            return LinkSecurity::Barred;
        }
        conn.security(level)
    }

    /// Whether the link is being authenticated or encrypted.
    fn securing(&self, conn_idx: usize) -> bool {
        let conn = &self.connections[conn_idx];
        if conn.le {
            conn.smp.is_some() || conn.cipher.starting || conn.cipher.asked_central.is_some()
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
            // is for the peer to start. One older than Bluetooth 2.1 does
            // not know that, so this side starts it.
            if inbound
                && !encrypted
                && self.simple_pairing(conn_idx) != Some(false)
                && crate::mgmt::link_key(self.index as u16, &bd).is_none()
            {
                return false;
            }
            return self.request_classic_security(handle, bd, level, !inbound);
        }
        if self.securing(conn_idx) {
            return true;
        }
        let level = self.connections[conn_idx].cipher.ask_level(level);
        // Only the central starts LE encryption or pairing.
        if !self.central.is_link(handle) {
            return self.ask_central(conn_idx, level);
        }
        // Linux `smp_conn_security`: a bond that gives the level is used,
        // also in place of a weaker key; otherwise the two pair, again if
        // need be.
        if self
            .bond_of(conn_idx)
            .is_some_and(|b| b.sec_level() >= level)
        {
            return self.start_from_bond(conn_idx);
        }
        let io = self.smp_io_capability();
        self.start_pairing(handle, io, level).is_ok()
    }

    /// Ask the central of an LE link for `level` with a Security Request
    /// (Vol 3 Part H §3.6.7). It answers by encrypting the link, by
    /// pairing, or with Pairing Failed.
    fn ask_central(&mut self, conn_idx: usize, level: u8) -> bool {
        let mitm = level >= BT_SECURITY_HIGH
            || self.smp_io_capability() != smp::IoCapability::NoInputNoOutput;
        let mut auth_req = smp::AUTH_BONDING;
        if crate::mgmt::secure_connections(self.index as u16) != smp::SecureConnections::Off {
            auth_req |= smp::AUTH_SC;
            if crate::mgmt::simple_pairing(self.index as u16) {
                auth_req |= smp::AUTH_CT2;
            }
        }
        if mitm && !crate::mgmt::leaves_out_mitm(self.index as u16) {
            auth_req |= smp::AUTH_MITM;
        }
        let request = smp::Pdu {
            code: smp::SMP_SECURITY_REQUEST,
            payload: alloc::vec![auth_req],
        };
        let conn = &mut self.connections[conn_idx];
        conn.cipher.asked_central = Some(level);
        let handle = conn.handle;
        self.queue_frame(handle, true, &BFrame::new(CID_SMP, request.encode()));
        true
    }

    /// The central has begun to pair, or will not. The level this side had
    /// asked it for, if it had.
    pub(super) fn central_answered(&mut self, conn_idx: usize) -> Option<u8> {
        self.connections[conn_idx].cipher.asked_central.take()
    }

    /// The central will not do what this side asked it for, or cannot:
    /// Pairing Failed came or went while no pairing was under way. True when
    /// it had been asked.
    pub(super) fn central_refused(&mut self, conn_idx: usize) -> bool {
        let asked = self.central_answered(conn_idx).is_some();
        if asked {
            let handle = self.connections[conn_idx].handle;
            self.link_security_settled(handle);
        }
        asked
    }

    /// The socket on channel `local_cid` of the link `handle` asks for
    /// `level` from here on (Linux `l2cap_sock_setsockopt`). With `ask`,
    /// a link that has less is secured again now, and the channel's sends
    /// wait until it is.
    pub(super) fn raise_channel(&mut self, handle: u16, local_cid: u16, level: u8, ask: bool) {
        let Some(conn_idx) = self.connections.iter().position(|c| c.handle == handle) else {
            return;
        };
        let Some(pos) = self.connections[conn_idx].channel_pos(local_cid) else {
            return;
        };
        self.connections[conn_idx].channels[pos].set_sec_level(level);
        if !ask {
            return;
        }
        // What is under way may be for a lower level: then the link is
        // asked again when that has ended.
        let running = self.securing(conn_idx);
        let mut asked = false;
        let gate = self.gate(conn_idx, level, &mut asked, false);
        let raise = (gate != Gate::Open).then_some(SecurityRaise {
            sec_level: level,
            asked: asked && !running,
        });
        if let Some(pos) = self.connections[conn_idx].channel_pos(local_cid) {
            self.connections[conn_idx].channels[pos].set_raise(raise);
        }
    }

    /// Do what sockets asked for while the core was lent out.
    pub(super) fn apply_raises(
        &mut self,
        raises: alloc::vec::Vec<super::ChannelRaise, narf_memory::SharedAlloc>,
    ) {
        for r in raises {
            self.raise_channel(r.handle, r.cid, r.sec_level, r.ask);
        }
    }

    /// Whether what a socket sends on channel `local_cid` (DLC `dlci`)
    /// has to wait: for the security it asked for, or, on a DLC that
    /// asked for encryption, for that to come back (Linux
    /// `RFCOMM_SEC_PENDING`).
    pub(super) fn sends_wait(&self, handle: u16, local_cid: u16, dlci: u8) -> bool {
        let Some(conn) = self.connection(handle) else {
            return false;
        };
        if dlci != 0 {
            return (!conn.encrypted || conn.cipher.key_too_short())
                && conn.cipher.dlc_levels.iter().any(|d| {
                    (d.local_cid, d.dlci) == (local_cid, dlci) && d.sec_level >= BT_SECURITY_MEDIUM
                });
        }
        conn.channel_pos(local_cid)
            .is_some_and(|pos| conn.channels[pos].raise().is_some())
    }

    /// Whether the outbound open at `pos` may be sent, or has to wait
    /// for the link's security. SDP is asked for over the link as it is,
    /// unless its socket wants more.
    pub(super) fn outbound_gate(&mut self, pos: usize, conn_idx: usize) -> Gate {
        let rec = self.outbound[pos];
        if matches!(rec.kind, OutboundKind::BrEdr { psm } if psm == l2cap::PSM_SDP)
            && rec.sec_level <= BT_SECURITY_LOW
        {
            return Gate::Open;
        }
        let mut asked = rec.asked;
        let gate = self.gate(conn_idx, rec.sec_level, &mut asked, false);
        self.outbound[pos].asked = asked;
        gate
    }

    /// The socket whose outbound open is at `pos` asks for `level` by now,
    /// more than when the open began: the open takes it on where it stands
    /// (Linux `l2cap_chan_check_security` reads `chan->sec_level` anew).
    pub(super) fn raise_outbound(&mut self, pos: usize, level: u8) {
        let rec = &mut self.outbound[pos];
        rec.sec_level = level;
        rec.asked = false;
        let (handle, state) = (rec.handle, rec.state);
        if !matches!(state, OutboundState::Open | OutboundState::SecurityPending) {
            // Its next step looks at the level.
            return;
        }
        // What is under way may be for the lower level: then the link is
        // asked again when that has ended.
        let running = self
            .connections
            .iter()
            .position(|c| c.handle == handle)
            .is_some_and(|conn_idx| self.securing(conn_idx));
        if state == OutboundState::Open {
            self.outbound_opened(pos);
        } else {
            self.advance_outbound(pos);
        }
        if running {
            self.outbound[pos].asked = false;
        }
    }

    /// The channel or DLC of the outbound open at `pos` is there and
    /// claimed. Its socket gets it once the link has the security that the
    /// socket asks for by now.
    pub(super) fn outbound_opened(&mut self, pos: usize) {
        let rec = self.outbound[pos];
        let conn_idx = self
            .connections
            .iter()
            .position(|c| c.handle == rec.handle && c.channel_pos(rec.local_cid).is_some());
        let Some(conn_idx) = conn_idx else {
            self.outbound[pos].state = OutboundState::Failed;
            return;
        };
        self.outbound[pos].state = match self.outbound_gate(pos, conn_idx) {
            Gate::Open => {
                if rec.dlci != 0 {
                    self.note_dlc_level(conn_idx, rec.local_cid, rec.dlci, rec.sec_level);
                } else {
                    self.raise_channel_level(conn_idx, rec.local_cid, rec.sec_level);
                }
                OutboundState::Open
            }
            Gate::Hold => OutboundState::SecurityPending,
            Gate::Refuse => {
                if rec.dlci != 0 {
                    self.close_rfcomm_dlc(rec.handle, rec.local_cid, rec.dlci);
                } else {
                    self.disconnect_channel(rec.handle, rec.local_cid);
                }
                OutboundState::Refused(l2cap::CONN_RESULT_REFUSED_SECURITY_BLOCK)
            }
        };
        narf_filesystem::bluetooth::publish_bt_channel_event();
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
        self.settle_raises(conn_idx);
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

    /// Let sockets that asked for more security send again where the link
    /// has it now. One whose link does not get there goes on waiting, as
    /// in Linux: nothing it sends goes out over less.
    fn settle_raises(&mut self, conn_idx: usize) {
        let raised: Vec<(u16, SecurityRaise)> = self.connections[conn_idx]
            .channels
            .iter()
            .filter_map(|ch| ch.raise().map(|r| (ch.local_cid(), r)))
            .collect();
        for (cid, mut raise) in raised {
            let gate = self.gate(conn_idx, raise.sec_level, &mut raise.asked, false);
            let left = (gate != Gate::Open).then_some(raise);
            if let Some(pos) = self.connections[conn_idx].channel_pos(cid) {
                self.connections[conn_idx].channels[pos].set_raise(left);
            }
            if left.is_none() {
                narf_filesystem::bluetooth::publish_bt_channel_event();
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
        let services = channels
            .iter()
            .filter(|c| match c {
                Channel::BrEdr(c) => !matches!(c.service, ChannelService::Generic { .. }),
                Channel::Le(_) => false,
            })
            .count();
        if channels.iter().any(|c| c.peer_cid() == source_cid)
            || (listener.kind != ServerKind::Generic && services >= MAX_SERVICE_CHANNELS)
            || self.backlog_full(ServiceSpace::BrEdr, psm, &listener)
        {
            return refuse(l2cap::CONN_RESULT_REFUSED_NO_RESOURCES, out);
        }
        let Some(local_cid) = self.alloc_cid(conn_idx) else {
            return refuse(l2cap::CONN_RESULT_REFUSED_NO_RESOURCES, out);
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
                self.note_dlc_level(conn_idx, local_cid, frame.dlci, listener.sec_level);
                self.role_for_dlc(conn_idx, frame.dlci);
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
            self.note_dlc_level(conn_idx, dlc.local_cid, dlc.sabm.dlci, dlc.sec_level);
            self.role_for_dlc(conn_idx, dlc.sabm.dlci);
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

    /// RFCOMM DLC `dlci` opens on channel `local_cid` for a service at
    /// `level`.
    pub(super) fn note_dlc_level(&mut self, conn_idx: usize, local_cid: u16, dlci: u8, level: u8) {
        let conn = &mut self.connections[conn_idx];
        let channels = &conn.channels;
        conn.cipher.dlc_levels.retain(|d| {
            (d.local_cid, d.dlci) != (local_cid, dlci)
                && channels.iter().any(|c| c.local_cid() == d.local_cid)
        });
        conn.cipher.dlc_levels.push(DlcLevel {
            local_cid,
            dlci,
            sec_level: level,
        });
        self.raise_channel_level(conn_idx, local_cid, level);
    }

    /// The channel `local_cid`, or a DLC on it, needs `level`.
    pub(super) fn raise_channel_level(&mut self, conn_idx: usize, local_cid: u16, level: u8) {
        let conn = &mut self.connections[conn_idx];
        if let Some(pos) = conn.channel_pos(local_cid) {
            let channel = &mut conn.channels[pos];
            channel.set_sec_level(channel.sec_level().max(level));
        }
    }
}
