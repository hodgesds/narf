// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors

//! Classic BR/EDR command builders and helpers.
//!
//! Covers Inquiry, Create_Connection, Accept/Reject_Connection,
//! and the SSP (Secure Simple Pairing) IO-capability exchange needed
//! for classic bonding. SCO setup helpers also live here.
//!
//! ## Linux reference
//!
//! `net/bluetooth/hci_core.c` — `hci_inquiry`, `hci_connect_acl`,
//! `hci_conn_security`.
//! `net/bluetooth/hci_event.c` — `hci_io_capa_request_evt`,
//! `hci_user_confirm_request_evt`.
//! `drivers/bluetooth/btusb.c` — general USB HCI command flow.

use alloc::vec::Vec;

use crate::event::{ExtendedInquiryResultEntry, InquiryResultEntry, InquiryResultWithRssiEntry};
use crate::gap;
use crate::hci::Command;
use crate::opcode as op;

// ── Inquiry ────────────────────────────────────────────────────────

/// GIAC (General Inquiry Access Code) — the universal 24-bit LAP
/// 0x9E8B33.  Always safe for a host-initiated scan.
pub const GIAC: [u8; 3] = [0x33, 0x8B, 0x9E];

/// LIAC (Limited Inquiry Access Code) — 0x9E8B00.  Only used when
/// the device is in limited-discoverable mode.
pub const LIAC: [u8; 3] = [0x00, 0x8B, 0x9E];

/// Build an `HCI_Inquiry` command (§7.1.1).
///
/// - `lap`: 3-byte LAP (use [`GIAC`] or [`LIAC`]).
/// - `inquiry_length`: units of 1.28 s (1 = 1.28 s, max 0x30 = 61.44 s).
/// - `num_responses`: max devices to return (0 = unlimited).
pub fn build_inquiry(lap: [u8; 3], inquiry_length: u8, num_responses: u8) -> Command {
    Command::with_params(
        op::HCI_INQUIRY,
        &[lap[0], lap[1], lap[2], inquiry_length, num_responses],
    )
}

/// Build an `HCI_Inquiry_Cancel` command (§7.1.2). No parameters;
/// the controller answers with Command Complete and then an
/// Inquiry Complete event (§7.7.1) ending the inquiry window.
pub fn build_inquiry_cancel() -> Command {
    Command::with_params(op::HCI_INQUIRY_CANCEL, &[])
}

/// Build an `HCI_Remote_Name_Request` command (§7.1.19).
///
/// - `bd_addr`: remote device's 6-byte BD_ADDR (wire order, LSB first).
/// - `psrm`: Page_Scan_Repetition_Mode (from an Inquiry Result).
/// - `clock_offset`: 16-bit clock offset from an Inquiry Result.
///
/// Returns Command Status first; the name arrives in a Remote Name
/// Request Complete event (§7.7.7, code 0x07). Only one Remote Name
/// Request may be outstanding at a time — the controller rejects a
/// second one (and one issued while inquiring) with Command
/// Disallowed (0x0C), so the pump serialises it.
pub fn build_remote_name_request(bd_addr: [u8; 6], psrm: u8, clock_offset: u16) -> Command {
    let mut p = [0u8; 10];
    p[0..6].copy_from_slice(&bd_addr);
    p[6] = psrm;
    p[7] = 0; // Reserved (§7.1.19).
    p[8] = (clock_offset & 0xFF) as u8;
    p[9] = (clock_offset >> 8) as u8;
    Command::with_params(op::HCI_REMOTE_NAME_REQUEST, &p)
}

// ── Inquiry mode ───────────────────────────────────────────────────

/// Inquiry mode (§7.3.45, `HCI_Write_Inquiry_Mode`): standard
/// Inquiry Result events only (0x02).
pub const INQUIRY_MODE_STANDARD: u8 = 0x00;
/// Inquiry mode (§7.3.45): Inquiry Result with RSSI events (0x22).
pub const INQUIRY_MODE_WITH_RSSI: u8 = 0x01;
/// Inquiry mode (§7.3.45): Inquiry Result with RSSI (0x22) or
/// Extended Inquiry Result (0x2F) events.
pub const INQUIRY_MODE_WITH_RSSI_OR_EIR: u8 = 0x02;

/// Build an `HCI_Write_Inquiry_Mode` command (§7.3.45).
/// `mode`: 0 = standard, 1 = with RSSI, 2 = with RSSI or EIR.
/// The controller only emits 0x22/0x2F results after mode 1/2 is
/// accepted; until then inquiry yields standard results (0x02).
pub fn build_write_inquiry_mode(mode: u8) -> Command {
    Command::with_params(op::HCI_WRITE_INQUIRY_MODE, &[mode])
}

// ── Create Connection ──────────────────────────────────────────────

/// Default packet-type bitmap for `HCI_Create_Connection` (§7.1.5).
///
/// Enables DH1, DM1, DH3, DM3, DH5, DM5 (the six ACL packet types
/// a generic host wants). Expressed as the bitmask defined in Vol 2
/// Part B §6.19, Table 6.4.
pub const ACL_PACKET_TYPES_DEFAULT: u16 = 0xCC18;

/// Build an `HCI_Create_Connection` command (§7.1.5).
///
/// - `bd_addr`: remote device's 6-byte BD_ADDR (wire order, LSB first).
/// - `packet_type`: bitmask of ACL packet types; use [`ACL_PACKET_TYPES_DEFAULT`].
/// - `psrm`: Page_Scan_Repetition_Mode (from an Inquiry Result).
/// - `clock_offset`: 16-bit clock offset from an Inquiry Result.
/// - `allow_role_switch`: 1 = allow, 0 = prohibit.
pub fn build_create_connection(
    bd_addr: [u8; 6],
    packet_type: u16,
    psrm: u8,
    clock_offset: u16,
    allow_role_switch: u8,
) -> Command {
    let mut p = [0u8; 13];
    p[0..6].copy_from_slice(&bd_addr);
    p[6] = (packet_type & 0xFF) as u8;
    p[7] = (packet_type >> 8) as u8;
    p[8] = psrm;
    p[9] = 0; // Reserved (§7.1.5).
    p[10] = (clock_offset & 0xFF) as u8;
    p[11] = (clock_offset >> 8) as u8;
    p[12] = allow_role_switch;
    Command::with_params(op::HCI_CREATE_CONNECTION, &p)
}

/// Build an `HCI_Accept_Connection_Request` command (§7.1.8).
/// `role`: 0 = request to become central; 1 = remain peripheral.
pub fn build_accept_connection(bd_addr: [u8; 6], role: u8) -> Command {
    let mut p = [0u8; 7];
    p[0..6].copy_from_slice(&bd_addr);
    p[6] = role;
    Command::with_params(op::HCI_ACCEPT_CONNECTION_REQUEST, &p)
}

/// Build an `HCI_Reject_Connection_Request` command (§7.1.9).
pub fn build_reject_connection(bd_addr: [u8; 6], reason: u8) -> Command {
    let mut p = [0u8; 7];
    p[0..6].copy_from_slice(&bd_addr);
    p[6] = reason;
    Command::with_params(op::HCI_REJECT_CONNECTION_REQUEST, &p)
}

// ── SSP — Secure Simple Pairing (classic BR/EDR) ──────────────────

/// IO Capability values for SSP (§7.1.29, Vol 3 Part C §5.2.1).
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ClassicIoCap {
    DisplayOnly = 0x00,
    DisplayYesNo = 0x01,
    KeyboardOnly = 0x02,
    NoInputNoOutput = 0x03,
}

/// Authentication_Requirements values (§7.1.29, table 7.2).
/// Used in `HCI_IO_Capability_Request_Reply`.
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AuthRequirements {
    /// No bonding, no MITM.
    NoBondingNomitm = 0x00,
    /// No bonding, MITM required.
    NoBondingMitm = 0x01,
    /// Dedicated bonding, no MITM.
    DedicatedBondingNomitm = 0x02,
    /// Dedicated bonding, MITM.
    DedicatedBondingMitm = 0x03,
    /// General bonding, no MITM.
    GeneralBondingNomitm = 0x04,
    /// General bonding, MITM.
    GeneralBondingMitm = 0x05,
}

/// Build an `HCI_IO_Capability_Request_Reply` command (§7.1.29).
///
/// Issued in response to an `HCI_IO_Capability_Request` event when
/// the host wants to proceed with SSP (Secure Simple Pairing).
pub fn build_io_capability_reply(
    bd_addr: [u8; 6],
    io_cap: ClassicIoCap,
    oob_data_present: bool,
    auth_req: AuthRequirements,
) -> Command {
    let mut p = [0u8; 9];
    p[0..6].copy_from_slice(&bd_addr);
    p[6] = io_cap as u8;
    p[7] = if oob_data_present { 0x01 } else { 0x00 };
    p[8] = auth_req as u8;
    Command::with_params(op::HCI_IO_CAPABILITY_REQUEST_REPLY, &p)
}

/// Build an `HCI_User_Confirmation_Request_Reply` command (§7.1.30).
///
/// Sent when the user (or a "Just Works" policy) accepts the numeric
/// comparison / just-works confirmation.
pub fn build_user_confirmation_reply(bd_addr: [u8; 6]) -> Command {
    Command::with_params(op::HCI_USER_CONFIRMATION_REQUEST_REPLY, &bd_addr)
}

/// Build an `HCI_User_Confirmation_Request_Negative_Reply` (§7.1.31).
/// Sent when the user rejects the numeric comparison.
pub fn build_user_confirmation_negative_reply(bd_addr: [u8; 6]) -> Command {
    Command::with_params(op::HCI_USER_CONFIRMATION_REQUEST_NEGATIVE_REPLY, &bd_addr)
}

/// `HCI_IO_Capability_Request_Reply` (§7.1.29) from raw field
/// values, as [`crate::classic_security::io_capability_answer`]
/// decides them.
pub fn build_io_capability_reply_raw(bd_addr: [u8; 6], io_cap: u8, oob: u8, auth: u8) -> Command {
    let mut p = [0u8; 9];
    p[0..6].copy_from_slice(&bd_addr);
    p[6] = io_cap;
    p[7] = oob;
    p[8] = auth;
    Command::with_params(op::HCI_IO_CAPABILITY_REQUEST_REPLY, &p)
}

/// `HCI_IO_Capability_Request_Negative_Reply` (§7.1.36).
pub fn build_io_capability_negative_reply(bd_addr: [u8; 6], reason: u8) -> Command {
    let mut p = [0u8; 7];
    p[0..6].copy_from_slice(&bd_addr);
    p[6] = reason;
    Command::with_params(op::HCI_IO_CAPABILITY_REQUEST_NEGATIVE_REPLY, &p)
}

/// `HCI_Link_Key_Request_Reply` (§7.1.10).
pub fn build_link_key_reply(bd_addr: [u8; 6], link_key: &[u8; 16]) -> Command {
    let mut p = [0u8; 22];
    p[0..6].copy_from_slice(&bd_addr);
    p[6..22].copy_from_slice(link_key);
    Command::with_params(op::HCI_LINK_KEY_REQUEST_REPLY, &p)
}

/// `HCI_Link_Key_Request_Negative_Reply` (§7.1.11).
pub fn build_link_key_negative_reply(bd_addr: [u8; 6]) -> Command {
    Command::with_params(op::HCI_LINK_KEY_REQUEST_NEGATIVE_REPLY, &bd_addr)
}

/// `HCI_PIN_Code_Request_Reply` (§7.1.12): `pin_len` (1..=16) bytes
/// of `pin` are the PIN; the rest of the 16-byte field is padding.
pub fn build_pin_code_reply(bd_addr: [u8; 6], pin_len: u8, pin: &[u8; 16]) -> Command {
    let mut p = [0u8; 23];
    p[0..6].copy_from_slice(&bd_addr);
    p[6] = pin_len;
    p[7..23].copy_from_slice(pin);
    Command::with_params(op::HCI_PIN_CODE_REQUEST_REPLY, &p)
}

/// `HCI_PIN_Code_Request_Negative_Reply` (§7.1.13).
pub fn build_pin_code_negative_reply(bd_addr: [u8; 6]) -> Command {
    Command::with_params(op::HCI_PIN_CODE_REQUEST_NEGATIVE_REPLY, &bd_addr)
}

/// `HCI_User_Passkey_Request_Reply` (§7.1.32).
pub fn build_user_passkey_reply(bd_addr: [u8; 6], passkey: u32) -> Command {
    let mut p = [0u8; 10];
    p[0..6].copy_from_slice(&bd_addr);
    p[6..10].copy_from_slice(&passkey.to_le_bytes());
    Command::with_params(op::HCI_USER_PASSKEY_REQUEST_REPLY, &p)
}

/// `HCI_User_Passkey_Request_Negative_Reply` (§7.1.33).
pub fn build_user_passkey_negative_reply(bd_addr: [u8; 6]) -> Command {
    Command::with_params(op::HCI_USER_PASSKEY_REQUEST_NEGATIVE_REPLY, &bd_addr)
}

/// `HCI_Remote_OOB_Data_Request_Reply` (§7.1.34) with hash and randomizer for
/// P-192 in `values`, or `HCI_Remote_OOB_Extended_Data_Request_Reply`
/// (§7.1.53) with those for P-256 after them.
pub fn build_remote_oob_data_reply(bd_addr: [u8; 6], values: &[u8]) -> Command {
    let opcode = if values.len() > 32 {
        op::HCI_REMOTE_OOB_EXTENDED_DATA_REQUEST_REPLY
    } else {
        op::HCI_REMOTE_OOB_DATA_REQUEST_REPLY
    };
    let mut params = bd_addr.to_vec();
    params.extend_from_slice(values);
    Command::with_params(opcode, &params)
}

/// `HCI_Remote_OOB_Data_Request_Negative_Reply` (§7.1.35).
pub fn build_remote_oob_data_negative_reply(bd_addr: [u8; 6]) -> Command {
    Command::with_params(op::HCI_REMOTE_OOB_DATA_REQUEST_NEGATIVE_REPLY, &bd_addr)
}

/// `HCI_Authentication_Requested` (§7.1.15) on an ACL `handle`.
pub fn build_authentication_requested(handle: u16) -> Command {
    Command::with_params(op::HCI_AUTHENTICATION_REQUESTED, &handle.to_le_bytes())
}

/// `HCI_Set_Connection_Encryption` (§7.1.16) on an ACL `handle`.
pub fn build_set_connection_encryption(handle: u16, enable: bool) -> Command {
    let h = handle.to_le_bytes();
    Command::with_params(
        op::HCI_SET_CONNECTION_ENCRYPTION,
        &[h[0], h[1], u8::from(enable)],
    )
}

// ── SCO / eSCO ────────────────────────────────────────────────────

/// Transmit / receive bandwidth for transparent eSCO (HFP narrow-band
/// 8 kHz, 16-bit PCM). Value is in bytes per second.
pub const SCO_BANDWIDTH_8KHZ: u32 = 8_000;
/// CVSD voice setting for HFP (Vol 3 Part B §4.3.2, vol2 part E §6.12).
/// 0x0060 = Linear PCM, 16-bit, 8 kHz.
pub const SCO_VOICE_SETTING_CVSD: u16 = 0x0060;
/// Transparent-air-coding voice setting (mSBC wideband speech,
/// HFP 1.8 §5.7): air-coding bits 0..1 = 0b11 transparent, the
/// rest linear PCM 16-bit. Only lawful when mgmt wideband
/// speech is enabled (SET_WIDEBAND_SPEECH).
pub const SCO_VOICE_SETTING_TRANSPARENT: u16 = 0x0063;

/// eSCO packet type bits for `HCI_Setup_Synchronous_Connection`.
/// 0x003F allows all SCO + eSCO packet types (EV3, EV4, EV5, 2-EV3,
/// 3-EV3, 2-EV5, 3-EV5). Mirrors Linux's `hci_setup_sync` defaults.
pub const ESCO_PACKET_TYPES_ALL: u16 = 0x003F;

/// Build an `HCI_Setup_Synchronous_Connection` command (§7.1.26).
///
/// Used to open a SCO/eSCO channel on an existing ACL `handle`.
///
/// `max_latency`: in ms. 7 ms is the minimum for narrow-band CVSD.
/// `retransmission_effort`: 0 = no effort, 1 = at least one attempt,
///   2 = minimise latency, 0xFF = don't care.
pub fn build_setup_synchronous_connection(
    handle: u16,
    transmit_bandwidth: u32,
    receive_bandwidth: u32,
    max_latency: u16,
    voice_setting: u16,
    retransmission_effort: u8,
    packet_type: u16,
) -> Command {
    let mut p = [0u8; 17];
    p[0] = (handle & 0xFF) as u8;
    p[1] = (handle >> 8) as u8;
    p[2] = (transmit_bandwidth & 0xFF) as u8;
    p[3] = ((transmit_bandwidth >> 8) & 0xFF) as u8;
    p[4] = ((transmit_bandwidth >> 16) & 0xFF) as u8;
    p[5] = ((transmit_bandwidth >> 24) & 0xFF) as u8;
    p[6] = (receive_bandwidth & 0xFF) as u8;
    p[7] = ((receive_bandwidth >> 8) & 0xFF) as u8;
    p[8] = ((receive_bandwidth >> 16) & 0xFF) as u8;
    p[9] = ((receive_bandwidth >> 24) & 0xFF) as u8;
    p[10] = (max_latency & 0xFF) as u8;
    p[11] = (max_latency >> 8) as u8;
    p[12] = (voice_setting & 0xFF) as u8;
    p[13] = (voice_setting >> 8) as u8;
    p[14] = retransmission_effort;
    p[15] = (packet_type & 0xFF) as u8;
    p[16] = (packet_type >> 8) as u8;
    Command::with_params(op::HCI_SETUP_SYNCHRONOUS_CONNECTION, &p)
}

/// Encode a USB bulk-IN ACL fragment into an `HciDispatch` payload.
/// The xHCI bulk-IN endpoint delivers raw HCI ACL packets without the
/// 0x02 indicator byte (the indicator is implicit in the endpoint
/// choice per Vol 4 Part B §2.2); we tag them here for `btusb`'s
/// event-dispatch path.
///
/// Returns the data unchanged — this is a thin wrapper to allow the
/// btusb dispatcher to call common decode helpers without touching
/// transport framing details.
pub fn acl_from_bulk_in(raw: &[u8]) -> &[u8] {
    raw
}

// ── Scan / host-configuration helpers ────────────────────────────

/// Build `HCI_Write_Simple_Pairing_Mode` to enable SSP (§7.3.59).
pub fn build_write_simple_pairing_mode(enable: bool) -> Command {
    Command::with_params(
        op::HCI_WRITE_SIMPLE_PAIRING_MODE,
        &[if enable { 0x01 } else { 0x00 }],
    )
}

/// Build `HCI_Write_Scan_Enable` (§7.3.18).
/// `mode`: 0 = off, 1 = inquiry, 2 = page, 3 = both.
pub fn build_write_scan_enable(mode: u8) -> Command {
    Command::with_params(op::HCI_WRITE_SCAN_ENABLE, &[mode])
}

/// Build `HCI_Write_Class_Of_Device` (§7.3.26).
pub fn build_write_class_of_device(cod: [u8; 3]) -> Command {
    Command::with_params(op::HCI_WRITE_CLASS_OF_DEVICE, &cod)
}

/// Build a `HCI_Write_Local_Name` command (§7.3.11).
/// The name is truncated / null-padded to 248 bytes as the spec requires.
pub fn build_write_local_name(name: &[u8]) -> Command {
    let mut p = [0u8; 248];
    let n = name.len().min(247); // leave room for NUL terminator.
    p[..n].copy_from_slice(&name[..n]);
    Command::with_params(op::HCI_WRITE_LOCAL_NAME, &p)
}

// ── Classic central initiator state machine ───────────────────────
// Issue #1315: mirrors `gap::Central` (LE, #1312) for BR/EDR. The
// pump owns command issuance; this type is transport-free
// record-keeping so the phase transitions are auditable and the
// pump fixtures can drive them through the scripted controller.

/// Phases the Classic central walks during inquiry + paging.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub enum ClassicPhase {
    /// Initial state, no inquiry or page in progress.
    #[default]
    Idle,
    /// HCI_Inquiry issued, awaiting Inquiry Complete (§7.7.1).
    Inquiring,
    /// HCI_Inquiry_Cancel issued, awaiting its Command Complete.
    InquiryStopping,
    /// HCI_Create_Connection issued, awaiting Connection Complete (§7.7.3).
    Paging,
    /// Connection complete; controller holds the ACL link.
    Connected,
}

/// A peer discovered by inquiry (§7.7.2). PSRM + clock offset are
/// the paging parameters HCI_Create_Connection needs (§7.1.5); the
/// class of device is recorded for the trigger layer (profile
/// selection lives in a later lane). RSSI and name arrive only
/// from the richer result events: RSSI from Inquiry Result with
/// RSSI (0x22) / Extended Inquiry Result (0x2F), the name from
/// an EIR Complete/Shortened Local Name record (0x2F) or a Remote
/// Name Request Complete (0x07). Both stay `None`/empty until
/// such an event lands — a standard re-report never clears them.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ClassicPeer {
    pub bd_addr: [u8; 6],
    pub page_scan_repetition_mode: u8,
    pub class_of_device: [u8; 3],
    pub clock_offset: u16,
    /// Last RSSI in dBm, if an 0x22/0x2F result ever reported it.
    pub rssi: Option<i8>,
    /// Remote name bytes (raw, not NUL-terminated); `name_len`
    /// bytes are valid, 0 when the name is still unknown.
    pub name: [u8; 248],
    pub name_len: u8,
}

impl ClassicPeer {
    /// Name bytes, empty when the name is still unknown.
    pub fn name_bytes(&self) -> &[u8] {
        &self.name[..self.name_len as usize]
    }
}

/// Parameters for one deferred page: the peer's paging parameters
/// captured at connect time, issued once inquiry ends.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PageRequest {
    pub bd_addr: [u8; 6],
    pub page_scan_repetition_mode: u8,
    pub clock_offset: u16,
}

/// Lightweight Classic central state machine. Pass inquiry results
/// in, pull phase transitions out for the pump to act on.
#[derive(Debug, Default)]
pub struct ClassicCentral {
    pub phase: ClassicPhase,
    pub peers: Vec<ClassicPeer>,
    pub connected_handle: Option<u16>,
    /// Last Write_Scan_Enable mode the controller accepted (0 = off,
    /// 1 = inquiry, 2 = page, 3 = both). 0 until one succeeds.
    pub scan_mode: u8,
    /// Last Write_Inquiry_Mode mode the controller accepted
    /// (0 = standard, 1 = with RSSI, 2 = with RSSI or EIR).
    /// 0 until one succeeds — the controller's default.
    pub inquiry_mode: u8,
}

impl ClassicCentral {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a discovered peer (or refresh its paging parameters).
    /// A re-report of the same BD_ADDR refreshes PSRM / class /
    /// clock offset in place; it never duplicates the entry, and
    /// never clears a previously learned RSSI or name — the
    /// standard result carries neither.
    pub fn report_inquiry_result(&mut self, entry: &InquiryResultEntry) {
        if let Some(p) = self.peers.iter_mut().find(|p| p.bd_addr == entry.bd_addr) {
            p.page_scan_repetition_mode = entry.page_scan_repetition_mode;
            p.class_of_device = entry.class_of_device;
            p.clock_offset = entry.clock_offset;
            return;
        }
        let peer = ClassicPeer {
            bd_addr: entry.bd_addr,
            page_scan_repetition_mode: entry.page_scan_repetition_mode,
            class_of_device: entry.class_of_device,
            clock_offset: entry.clock_offset,
            rssi: None,
            name: [0u8; 248],
            name_len: 0,
        };
        gap::remember_peer(&mut self.peers, peer);
    }

    /// Record a discovered peer from an Inquiry Result with RSSI
    /// (§7.7.33). Same refresh discipline as
    /// [`Self::report_inquiry_result`], plus the RSSI is recorded;
    /// a later standard re-report keeps the last RSSI.
    pub fn report_inquiry_result_with_rssi(&mut self, entry: &InquiryResultWithRssiEntry) {
        if let Some(p) = self.peers.iter_mut().find(|p| p.bd_addr == entry.bd_addr) {
            p.page_scan_repetition_mode = entry.page_scan_repetition_mode;
            p.class_of_device = entry.class_of_device;
            p.clock_offset = entry.clock_offset;
            p.rssi = Some(entry.rssi);
            return;
        }
        let peer = ClassicPeer {
            bd_addr: entry.bd_addr,
            page_scan_repetition_mode: entry.page_scan_repetition_mode,
            class_of_device: entry.class_of_device,
            clock_offset: entry.clock_offset,
            rssi: Some(entry.rssi),
            name: [0u8; 248],
            name_len: 0,
        };
        gap::remember_peer(&mut self.peers, peer);
    }

    /// Record a discovered peer from an Extended Inquiry Result
    /// (§7.7.38). Same refresh discipline as
    /// [`Self::report_inquiry_result_with_rssi`], plus the EIR
    /// name: a Complete Local Name record wins, else a Shortened
    /// Local Name record (same AD format / walker as LE
    /// advertising data — `gap::find`). A malformed EIR, or one
    /// with no name record, records the peer + RSSI and leaves
    /// any previously learned name untouched.
    pub fn report_extended_inquiry_result(&mut self, entry: &ExtendedInquiryResultEntry) {
        let eir_name = gap::find(&entry.eir, gap::AD_COMPLETE_LOCAL_NAME)
            .or_else(|| gap::find(&entry.eir, gap::AD_SHORTENED_LOCAL_NAME));
        if let Some(p) = self.peers.iter_mut().find(|p| p.bd_addr == entry.bd_addr) {
            p.page_scan_repetition_mode = entry.page_scan_repetition_mode;
            p.class_of_device = entry.class_of_device;
            p.clock_offset = entry.clock_offset;
            p.rssi = Some(entry.rssi);
            if let Some(name) = eir_name {
                Self::store_name(p, name);
            }
            return;
        }
        let mut peer = ClassicPeer {
            bd_addr: entry.bd_addr,
            page_scan_repetition_mode: entry.page_scan_repetition_mode,
            class_of_device: entry.class_of_device,
            clock_offset: entry.clock_offset,
            rssi: Some(entry.rssi),
            name: [0u8; 248],
            name_len: 0,
        };
        if let Some(name) = eir_name {
            Self::store_name(&mut peer, name);
        }
        gap::remember_peer(&mut self.peers, peer);
    }

    /// Store `name` bytes into a peer entry, truncating to the
    /// 248-byte Remote_Name field width. Caller supplies
    /// already-delimited bytes (EIR payload length, or the
    /// NUL-trimmed Remote_Name field).
    fn store_name(peer: &mut ClassicPeer, name: &[u8]) {
        let n = name.len().min(248);
        peer.name[..n].copy_from_slice(&name[..n]);
        peer.name[n..].fill(0);
        peer.name_len = n as u8;
    }

    /// Deliver a Remote Name Request Complete (§7.7.7) name into
    /// the peer table. Only updates a peer inquiry already
    /// discovered; an unknown address is ignored (the pump only
    /// issues name requests for discovered peers, so this is a
    /// defence-in-depth no-op, never a table insert).
    pub fn note_remote_name(&mut self, bd_addr: &[u8; 6], name: &[u8]) {
        if let Some(p) = self.peers.iter_mut().find(|p| &p.bd_addr == bd_addr) {
            Self::store_name(p, name);
        }
    }

    /// The discovered peer with this BD_ADDR, if inquiry saw it.
    pub fn peer(&self, bd_addr: &[u8; 6]) -> Option<&ClassicPeer> {
        self.peers.iter().find(|p| &p.bd_addr == bd_addr)
    }

    /// Mark phase after the host has just emitted HCI_Inquiry.
    pub fn note_inquiry_started(&mut self) {
        self.phase = ClassicPhase::Inquiring;
    }

    /// Mark phase after the host has just emitted HCI_Inquiry_Cancel
    /// to pre-empt a page.
    pub fn note_inquiry_stopping(&mut self) {
        self.phase = ClassicPhase::InquiryStopping;
    }

    /// Mark phase after the host has just emitted
    /// HCI_Create_Connection.
    pub fn note_paging(&mut self) {
        self.phase = ClassicPhase::Paging;
    }

    /// Apply a Connection Complete event — clears any in-flight
    /// page, records the connection handle, advances the state.
    pub fn note_connection_complete(&mut self, status: u8, handle: u16) {
        if status == 0x00 {
            self.connected_handle = Some(handle);
            self.phase = ClassicPhase::Connected;
        } else {
            // Failed page: drop back to Idle. The host can retry.
            self.connected_handle = None;
            self.phase = ClassicPhase::Idle;
        }
    }

    /// Apply a Disconnection Complete event — clears connection state.
    pub fn note_disconnected(&mut self) {
        self.connected_handle = None;
        // An inquiry or a page goes on.
        if self.phase == ClassicPhase::Connected {
            self.phase = ClassicPhase::Idle;
        }
    }

    /// Record a Write_Scan_Enable mode the controller accepted.
    pub fn note_scan_enable(&mut self, mode: u8) {
        self.scan_mode = mode;
    }

    /// Record a Write_Inquiry_Mode mode the controller accepted.
    pub fn note_inquiry_mode(&mut self, mode: u8) {
        self.inquiry_mode = mode;
    }

    /// Return to Idle (inquiry refused / ended, page refused).
    pub fn note_idle(&mut self) {
        self.phase = ClassicPhase::Idle;
    }
}

// ── Encoded inquiry command helpers ──────────────────────────────

/// Decode the parameters of a raw `HCI_Inquiry` command payload
/// (3 bytes of the 5-byte param block that follow the opcode byte in
/// an encoded Command packet). Used in tests to verify encoding.
///
/// Returns `(lap, inquiry_length, num_responses)` or `None`.
pub fn decode_inquiry_params(cmd: &crate::hci::Command) -> Option<([u8; 3], u8, u8)> {
    if cmd.opcode != op::HCI_INQUIRY {
        return None;
    }
    if cmd.params.len() < 5 {
        return None;
    }
    let lap = [cmd.params[0], cmd.params[1], cmd.params[2]];
    Some((lap, cmd.params[3], cmd.params[4]))
}

// ── Sync data packet helpers ──────────────────────────────────────

/// HCI Synchronous Data packet — used for SCO/eSCO audio frames.
///
/// Wire layout (Vol 4 Part E §5.4.3):
/// ```text
///   0..2: u16 LE handle (low 12) + flags (PS:2 RFU:2 in high 4)
///   2..4: u16 LE Data_Total_Length
///   4..N: data
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncData {
    pub handle: u16,
    /// Packet_Status_Flag bits[1:0] of the handle field high nibble.
    pub packet_status: u8,
    pub data: Vec<u8>,
}

impl SyncData {
    /// Encode to wire bytes (without the leading 0x03 indicator).
    pub fn encode(&self) -> Vec<u8> {
        let h = (self.handle & 0x0FFF) | (((self.packet_status & 0x3) as u16) << 12);
        let mut out = Vec::with_capacity(4 + self.data.len());
        out.push((h & 0xFF) as u8);
        out.push((h >> 8) as u8);
        let len = self.data.len() as u16;
        out.push((len & 0xFF) as u8);
        out.push((len >> 8) as u8);
        out.extend_from_slice(&self.data);
        out
    }

    /// Decode from a buffer starting at the handle field (indicator
    /// already stripped).
    pub fn decode(buf: &[u8]) -> Option<Self> {
        if buf.len() < 4 {
            return None;
        }
        let h = u16::from_le_bytes([buf[0], buf[1]]);
        let len = u16::from_le_bytes([buf[2], buf[3]]) as usize;
        if buf.len() < 4 + len {
            return None;
        }
        Some(Self {
            handle: h & 0x0FFF,
            packet_status: ((h >> 12) & 0x3) as u8,
            data: buf[4..4 + len].to_vec(),
        })
    }
}
