// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! RFCOMM responder session — one L2CAP channel's multiplexer.
//!
//! Spec sources (public-only):
//! - Bluetooth Core Specification 5.3, Vol 3 Part B (RFCOMM). §5.2
//!   frame format, §5.3 frame types, §5.4 DLCI assignment.
//! - ETSI TS 07.10 — the underlying multiplexed-serial protocol.
//!   Only the byte layout is referenced here (via `rfcomm::Frame`).
//!
//! When a DLC stops its peer, and that only a peer's own MSC commands
//! describe its port, follows Linux `net/bluetooth/rfcomm`.
//!
//! ## Behaviour contract
//!
//! - The session mirrors the peer's DLCIs: it never computes a
//!   server-channel → DLCI mapping itself (the direction-bit
//!   convention is deliberately not interpreted here), so SABM on
//!   any DLCI is answered on that same DLCI.
//! - Responses flip the incoming frame's C/R bit (command/response
//!   distinction, TS 07.10 §5.1.1). Once a DLC is open, whoever asked for
//!   it, the session sends its MSC: peers hold their data until they have
//!   seen it (Linux `RFCOMM_MSCEX_OK`).
//! - Multiplexer-control UIH commands on DLCI 0 (TS 07.10 §5.4
//!   MCCs: PN, MSC, RPN, RLS, FCon, FCOff, Test) are answered and
//!   their state recorded per DLC; an unknown MCC type gets NSC
//!   naming the unsupported type octet, and a malformed MCC
//!   (truncated / length-mismatched) is dropped with no state
//!   change. MCCs before the mux is open get DM. MCC *responses*
//!   (C/R=0 in the type octet) update the same recorded state and
//!   are never answered — except an MSC response, which repeats our
//!   own signals and changes nothing. PN is negotiated down to no credit-based
//!   flow control (CL=0, K=0) and MTU ≤ [`MAX_NEGOTIATED_MTU`]:
//!   this session never returns credits, so accepting credit flow
//!   would stall the peer once its initial grant ran out.
//! - UIH data on a closed DLC gets DM (not silent drop); SABM on a
//!   closed multiplexer gets DM; SABM re-opens a closed DLC with a cleared
//!   receive queue, and changes nothing on an open one. An empty UIH carries no data and is not staged.
//! - A DLC whose reader falls behind stops its peer with an MSC that
//!   sets FC when the bytes in its receive queue reach the socket's
//!   `SO_RCVBUF`, or its frames [`RX_CHARGE_FACTOR`] times that, and
//!   lets it go on once no more than a quarter waits. What was already on
//!   its way is still taken; a peer that keeps sending past
//!   [`RX_AFTER_STOP`] has its DLC closed.

use alloc::vec::Vec;

use crate::l2cap_server::RxQueue;
use crate::rfcomm::{Frame, FRAME_DISC, FRAME_DM, FRAME_SABM, FRAME_UA, FRAME_UIH};
use narf_filesystem::bluetooth::RFCOMM_SOCKET_BUFFER;

/// Maximum DLCs per session (DLCI 1..=61 are user channels).
const MAX_DLCS: usize = 61;

/// Largest MTU accepted in PN negotiation. 127 is the RFCOMM
/// default frame size (Core 5.3 Vol 3 Part B §5.5.3); larger peer
/// proposals are clamped to it rather than refused, so the peer
/// simply sends smaller UIH frames.
pub const MAX_NEGOTIATED_MTU: u16 = 127;

/// Linux counts only bytes against an RFCOMM socket's receive buffer. So
/// that a DLC of very short frames is bounded too, their overhead stops
/// the peer at this many times the buffer; frames of the default size
/// reach the buffer first.
const RX_CHARGE_FACTOR: usize = 8;

/// What a peer may still have on its way when it is told to stop, with
/// each frame's overhead: twice an L2CAP socket's default buffer.
const RX_AFTER_STOP: usize = 2 * 212_992;

// MCC type values (TS 07.10 §5.4): the type octet is
// `type | C/R<<1 | EA`, with the type already shifted into
// bits 2..8. C/R=1 is a command, C/R=0 a response.
const MCC_NSC: u8 = 0x04 << 2;
const MCC_TEST: u8 = 0x08 << 2;
const MCC_RLS: u8 = 0x14 << 2;
const MCC_FCOFF: u8 = 0x18 << 2;
const MCC_PN: u8 = 0x20 << 2;
const MCC_RPN: u8 = 0x24 << 2;
const MCC_FCON: u8 = 0x28 << 2;
const MCC_MSC: u8 = 0x38 << 2;

/// MSC V.24 signal bits (TS 07.10 §5.4.6.3.7): FC set means the
/// sender cannot accept more data on that DLC.
pub const MSC_FC: u8 = 0x02;
/// MSC V.24 RTC (ready to communicate / DSR equivalent).
pub const MSC_RTC: u8 = 0x04;
/// MSC V.24 RTR (ready to receive / DTR equivalent).
pub const MSC_RTR: u8 = 0x08;
/// MSC V.24 IC (incoming call / RI equivalent).
pub const MSC_IC: u8 = 0x40;
/// MSC V.24 DV (data valid / DCD equivalent).
pub const MSC_DV: u8 = 0x80;

/// Remote port settings recorded from RPN (TS 07.10 §5.4.6.3.9).
/// Defaults are the RFCOMM defaults: 115200 baud (code 7), 8N1
/// (line-settings 0x03), no flow control, XON/XOFF DC1/DC3.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PortSettings {
    pub bit_rate: u8,
    pub line_settings: u8,
    pub flow_ctrl: u8,
    pub xon: u8,
    pub xoff: u8,
    pub param_mask: u16,
}

impl Default for PortSettings {
    fn default() -> Self {
        Self {
            bit_rate: 7,
            line_settings: 0x03,
            flow_ctrl: 0,
            xon: 0x11,
            xoff: 0x13,
            param_mask: 0,
        }
    }
}

/// One data link connection inside the session.
#[derive(Debug)]
struct SessionDlc {
    dlci: u8,
    open: bool,
    /// True when WE initiated this DLC (SABM sent by us): our UIH
    /// and DISC frames then carry C/R=1 (TS 07.10 §5.1.1 — the
    /// initiator sets C/R=1, the responder 0). Responder-side DLCs
    /// (peer SABM) keep C/R=0.
    initiator: bool,
    rx: RxQueue,
    /// We told the peer to stop (MSC with FC) and not yet to go on.
    rx_stopped: bool,
    /// Last MSC V.24 signals from the peer; cleared on close so a
    /// stale DV/RTR never outlives the DLC.
    modem_signals: Option<u8>,
    /// Last RLS line-status octet from the peer; cleared on close.
    line_status: Option<u8>,
    /// MTU from the last PN exchange for this DLCI (PN precedes
    /// SABM, so this may exist on a still-closed DLC).
    negotiated_mtu: Option<u16>,
    /// Last RPN port settings for this DLCI.
    port: Option<PortSettings>,
}

impl SessionDlc {
    fn new(dlci: u8, open: bool, initiator: bool) -> Self {
        Self {
            dlci,
            open,
            initiator,
            rx: RxQueue::with_limit(RFCOMM_SOCKET_BUFFER),
            rx_stopped: false,
            modem_signals: None,
            line_status: None,
            negotiated_mtu: None,
            port: None,
        }
    }

    /// Close-side cleanup shared by DISC/DM/our-side close/mux
    /// DISC: staged data and peer signal state die with the DLC;
    /// negotiated PN/RPN parameters survive for a re-open.
    fn close(&mut self) {
        self.open = false;
        self.clear_rx();
        self.modem_signals = None;
        self.line_status = None;
    }

    /// Start with nothing staged and the peer free to send.
    fn clear_rx(&mut self) {
        self.rx = RxQueue::with_limit(RFCOMM_SOCKET_BUFFER);
        self.rx_stopped = false;
    }
}

/// Responder-side RFCOMM session for one L2CAP channel.
#[derive(Debug)]
pub struct RfcommSession {
    mux_open: bool,
    /// True when WE opened the multiplexer: our frames that are
    /// commands then carry C/R=1, the peer's 0.
    mux_initiator: bool,
    dlcs: Vec<SessionDlc>,
    /// Aggregate flow control from FCon/FCOff: false after FCOff
    /// (peer cannot accept data on any DLC) until FCon.
    aggregate_flow_on: bool,
}

impl Default for RfcommSession {
    fn default() -> Self {
        Self::new()
    }
}

impl RfcommSession {
    pub fn new() -> Self {
        Self {
            mux_open: false,
            mux_initiator: false,
            dlcs: Vec::new(),
            aggregate_flow_on: true,
        }
    }

    pub fn is_mux_open(&self) -> bool {
        self.mux_open
    }

    /// Whether `dlci` is currently open (SABM answered, no DISC
    /// since). A socket send must refuse a closed DLC instead of
    /// emitting a UIH the peer answers with DM.
    pub fn is_dlc_open(&self, dlci: u8) -> bool {
        self.dlcs.iter().any(|d| d.dlci == dlci && d.open)
    }

    /// DLCIs currently open, in open order. A socket `accept` claims
    /// the DLC whose server channel matches its listener.
    pub fn open_dlcs(&self) -> Vec<u8> {
        self.dlcs
            .iter()
            .filter(|d| d.open)
            .map(|d| d.dlci)
            .collect()
    }

    /// Whether `dlci` was opened by us (initiator) — our UIH/DISC
    /// frames on it carry C/R=1. False for responder-side DLCs and
    /// unknown DLCIs.
    pub fn is_dlc_initiator(&self, dlci: u8) -> bool {
        self.dlcs
            .iter()
            .any(|d| d.dlci == dlci && d.open && d.initiator)
    }

    /// Initiator side (#1532): record that the peer answered our
    /// SABM on DLCI 0 with UA — the multiplexer is open. The
    /// responder's `feed` ignores UA, so the initiator records it
    /// explicitly instead.
    pub fn mux_opened(&mut self) {
        self.mux_open = true;
        self.mux_initiator = true;
    }

    /// Initiator side (#1532): record that the peer answered our
    /// SABM on `dlci` with UA — the DLC is open, initiated by us
    /// (C/R=1 on our frames), with a cleared receive queue. The MSC
    /// returned is for the peer, which may wait for it.
    pub fn dlc_opened(&mut self, dlci: u8) -> Frame {
        match self.dlcs.iter_mut().find(|d| d.dlci == dlci) {
            Some(dlc) => {
                dlc.open = true;
                dlc.initiator = true;
                dlc.clear_rx();
            }
            None => {
                if self.dlcs.len() < MAX_DLCS {
                    self.dlcs.push(SessionDlc::new(dlci, true, true));
                }
            }
        }
        self.msc_command(dlci, false)
    }

    /// Close `dlci` from our side (the socket layer sends the DISC
    /// frame itself): the DLC stops staging and a later UIH on it
    /// gets DM, exactly as if the peer's DISC had arrived.
    pub fn close_dlc(&mut self, dlci: u8) {
        if let Some(dlc) = self.dlcs.iter_mut().find(|d| d.dlci == dlci) {
            dlc.close();
        }
    }

    /// Drain all staged UIH payloads for `dlci` (clears the queue).
    /// Returns an empty vec for an unknown or closed DLC. A peer that
    /// was told to stop may go on now; the frame that says so comes from
    /// [`Self::take_flow_resume`].
    pub fn drain_rx(&mut self, dlci: u8) -> Vec<Vec<u8>> {
        self.drain_rx_up_to(dlci, usize::MAX)
    }

    /// [`Self::drain_rx`] for no more than `most` payloads.
    pub fn drain_rx_up_to(&mut self, dlci: u8, most: usize) -> Vec<Vec<u8>> {
        match self.dlcs.iter_mut().find(|d| d.dlci == dlci) {
            Some(dlc) => dlc.rx.take_up_to(most),
            None => Vec::new(),
        }
    }

    /// The MSC that lets the peer of `dlci` send again, once its queue
    /// was read after the peer had been told to stop.
    pub fn take_flow_resume(&mut self, dlci: u8) -> Option<Frame> {
        let dlc = self
            .dlcs
            .iter_mut()
            .find(|d| d.dlci == dlci && d.open && d.rx_stopped)
            .filter(|d| d.rx.bytes() <= d.rx.limit() / 4)?;
        dlc.rx_stopped = false;
        Some(self.msc_command(dlci, false))
    }

    /// Hold the receive queue of `dlci` to a socket's `SO_RCVBUF`.
    pub fn set_rx_limit(&mut self, dlci: u8, limit: usize) {
        if let Some(dlc) = self.dlcs.iter_mut().find(|d| d.dlci == dlci) {
            dlc.rx.set_limit(limit);
        }
    }

    /// Our MSC command for `dlci`: ready, and with FC set when `stop`
    /// (TS 07.10 §5.4.6.3.7).
    fn msc_command(&self, dlci: u8, stop: bool) -> Frame {
        let flow = if stop { MSC_FC } else { 0 };
        let signals = 0x01 | flow | MSC_RTC | MSC_RTR | MSC_DV;
        let info = alloc::vec![MCC_MSC | 0x03, (2 << 1) | 0x01, (dlci << 2) | 0x03, signals];
        Frame::uih(0, self.mux_initiator, info)
    }

    /// Whether staged inbound data awaits on `dlci` — non-consuming
    /// peek for poll readability.
    pub fn rx_pending(&self, dlci: u8) -> bool {
        self.dlcs
            .iter()
            .any(|d| d.dlci == dlci && d.open && !d.rx.is_empty())
    }

    /// Aggregate flow state: false after the peer's FCOff, true
    /// after FCon (and initially / after mux DISC). A sender must
    /// hold UIH data on every DLC while this is false.
    pub fn aggregate_flow_on(&self) -> bool {
        self.aggregate_flow_on
    }

    /// Last MSC V.24 signals the peer sent for `dlci`
    /// (`MSC_FC`/`MSC_RTC`/`MSC_RTR`/`MSC_IC`/`MSC_DV` bits), or
    /// None if none arrived since the DLC last closed.
    pub fn dlc_modem_signals(&self, dlci: u8) -> Option<u8> {
        self.dlcs
            .iter()
            .find(|d| d.dlci == dlci)
            .and_then(|d| d.modem_signals)
    }

    /// Whether the peer's last MSC for `dlci` asserted FC (it
    /// cannot accept more data on that DLC). False when no MSC
    /// has arrived.
    pub fn dlc_flow_stopped(&self, dlci: u8) -> bool {
        self.dlc_modem_signals(dlci)
            .is_some_and(|sig| sig & MSC_FC != 0)
    }

    /// Whether the peer takes data on `dlci`: it has stopped neither that
    /// DLC nor the session.
    pub fn peer_takes_data(&self, dlci: u8) -> bool {
        self.aggregate_flow_on && !self.dlc_flow_stopped(dlci)
    }

    /// Last RLS line-status octet the peer sent for `dlci`.
    pub fn dlc_line_status(&self, dlci: u8) -> Option<u8> {
        self.dlcs
            .iter()
            .find(|d| d.dlci == dlci)
            .and_then(|d| d.line_status)
    }

    /// MTU from the last PN exchange for `dlci` (already clamped
    /// to [`MAX_NEGOTIATED_MTU`] when we answered; a peer's PN
    /// response is recorded as sent).
    pub fn dlc_negotiated_mtu(&self, dlci: u8) -> Option<u16> {
        self.dlcs
            .iter()
            .find(|d| d.dlci == dlci)
            .and_then(|d| d.negotiated_mtu)
    }

    /// Last RPN port settings for `dlci` (defaults materialised
    /// by an RPN query count as recorded).
    pub fn dlc_port_settings(&self, dlci: u8) -> Option<PortSettings> {
        self.dlcs
            .iter()
            .find(|d| d.dlci == dlci)
            .and_then(|d| d.port)
    }

    /// Feed one decoded RFCOMM frame; returns the response frames
    /// (usually zero or one). Corrupt frames never reach here —
    /// `Frame::decode` rejects them first.
    pub fn feed(&mut self, frame: &Frame) -> Vec<Frame> {
        if frame.dlci == 0 {
            return self.feed_mux(frame);
        }
        self.feed_dlc(frame)
    }

    fn feed_mux(&mut self, frame: &Frame) -> Vec<Frame> {
        match frame.frame_type {
            FRAME_SABM => {
                self.mux_open = true;
                self.mux_initiator = false;
                alloc::vec![Frame::ua(0, !frame.cr)]
            }
            FRAME_DISC => {
                self.mux_open = false;
                self.aggregate_flow_on = true;
                for dlc in self.dlcs.iter_mut() {
                    dlc.close();
                }
                alloc::vec![Frame::ua(0, !frame.cr)]
            }
            FRAME_UA | FRAME_DM => Vec::new(),
            // UIH on the mux channel carries multiplexer-control
            // commands (MCCs). Before the mux is open there is
            // nothing to control: DM, as for a DLC SABM.
            FRAME_UIH => {
                if !self.mux_open {
                    return alloc::vec![Frame::dm(0, !frame.cr)];
                }
                match self.feed_mccs(&frame.info) {
                    Some(info) if !info.is_empty() => {
                        alloc::vec![Frame::uih(0, !frame.cr, info)]
                    }
                    _ => Vec::new(),
                }
            }
            _ => Vec::new(),
        }
    }

    /// Process the MCC(s) in one mux UIH information field,
    /// returning the concatenated response MCCs (empty when every
    /// MCC was a response or malformed). One UIH may carry
    /// several MCCs back to back; each is `type, EA-length,
    /// value`. A truncated tail stops processing — MCCs already
    /// answered keep their responses, the malformed remainder
    /// changes no state.
    fn feed_mccs(&mut self, info: &[u8]) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        let mut rest = info;
        while rest.len() >= 2 {
            let type_octet = rest[0];
            // EA-coded length, same coding as the frame length
            // indicator: bit0 set = one length octet.
            let (value_len, header_len) = if rest[1] & 0x01 != 0 {
                ((rest[1] >> 1) as usize, 2usize)
            } else {
                if rest.len() < 3 {
                    break;
                }
                (
                    ((rest[1] >> 1) as usize) | ((rest[2] as usize) << 7),
                    3usize,
                )
            };
            if rest.len() < header_len + value_len {
                break;
            }
            let value = &rest[header_len..header_len + value_len];
            self.feed_mcc(type_octet, value, &mut out);
            rest = &rest[header_len + value_len..];
        }
        Some(out)
    }

    /// One MCC: record its state, and for a command append the
    /// response MCC to `out`. Responses (C/R=0) and malformed
    /// values never produce output; an unknown command type gets
    /// NSC naming its type octet.
    fn feed_mcc(&mut self, type_octet: u8, value: &[u8], out: &mut Vec<u8>) {
        let is_command = type_octet & 0x02 != 0;
        let mcc_type = type_octet & 0xFC;
        // DLCI field inside PN/MSC/RPN/RLS values uses the frame
        // address coding: EA | C/R | DLCI<<2.
        let value_dlci = value.first().map(|b| (b >> 2) & 0x3F);
        match mcc_type {
            MCC_PN => {
                // dlci, flow_ctrl, priority, ack_timer, mtu(LE),
                // max_retrans, credits.
                if value.len() != 8 {
                    return;
                }
                let mtu = u16::from_le_bytes([value[4], value[5]]);
                if is_command {
                    let negotiated = mtu.clamp(1, MAX_NEGOTIATED_MTU);
                    let mut rsp = value.to_vec();
                    // No credit-based flow control (CL=0, K=0):
                    // this session never returns credits.
                    rsp[1] = 0;
                    rsp[3] = 0; // ack timer: not used by RFCOMM
                    rsp[4..6].copy_from_slice(&negotiated.to_le_bytes());
                    rsp[6] = 0; // max retransmissions: not used
                    rsp[7] = 0; // credits granted: none, CL=0
                    if let Some(dlci) = value_dlci {
                        self.record(dlci, |d| d.negotiated_mtu = Some(negotiated));
                    }
                    push_mcc(out, MCC_PN, &rsp);
                } else if let Some(dlci) = value_dlci {
                    self.record(dlci, |d| d.negotiated_mtu = Some(mtu));
                }
            }
            MCC_MSC => {
                // dlci, v24_sig [, break signal].
                if value.len() != 2 && value.len() != 3 {
                    return;
                }
                if is_command {
                    if let Some(dlci) = value_dlci {
                        let sig = value[1];
                        self.record(dlci, |d| d.modem_signals = Some(sig));
                    }
                    push_mcc(out, MCC_MSC, value);
                }
            }
            MCC_RPN => {
                // Query form is dlci only; set/response form is
                // dlci, bit_rate, line_settings, flow_ctrl, xon,
                // xoff, param_mask(LE).
                let Some(dlci) = value_dlci else { return };
                if value.len() == 1 {
                    if is_command {
                        let settings = self.dlc_port_settings(dlci).unwrap_or_default();
                        self.record(dlci, |d| d.port = Some(settings));
                        push_mcc(out, MCC_RPN, &rpn_value(value[0], &settings));
                    }
                } else if value.len() == 8 {
                    let settings = PortSettings {
                        bit_rate: value[1],
                        line_settings: value[2],
                        flow_ctrl: value[3],
                        xon: value[4],
                        xoff: value[5],
                        param_mask: u16::from_le_bytes([value[6], value[7]]),
                    };
                    self.record(dlci, |d| d.port = Some(settings));
                    if is_command {
                        push_mcc(out, MCC_RPN, value);
                    }
                }
            }
            MCC_RLS => {
                // dlci, line status.
                if value.len() != 2 {
                    return;
                }
                if let Some(dlci) = value_dlci {
                    let status = value[1];
                    self.record(dlci, |d| d.line_status = Some(status));
                }
                if is_command {
                    push_mcc(out, MCC_RLS, value);
                }
            }
            MCC_FCON | MCC_FCOFF => {
                if !value.is_empty() {
                    return;
                }
                self.aggregate_flow_on = mcc_type == MCC_FCON;
                if is_command {
                    push_mcc(out, mcc_type, &[]);
                }
            }
            MCC_TEST => {
                // Echo the test pattern verbatim as the response.
                if is_command {
                    push_mcc(out, MCC_TEST, value);
                }
            }
            MCC_NSC => {
                // The peer refused one of our commands; we send
                // none, and NSC is itself a response: no reply,
                // no state.
            }
            _ => {
                if is_command {
                    push_mcc(out, MCC_NSC, &[type_octet]);
                }
            }
        }
    }

    /// Apply `f` to the DLC entry for `dlci`, creating a closed
    /// entry when MCC state (PN/RPN/MSC) precedes SABM. A full
    /// table drops the record; the MCC response still went out
    /// and a later SABM on that DLCI gets DM as before.
    fn record(&mut self, dlci: u8, f: impl FnOnce(&mut SessionDlc)) {
        if dlci == 0 {
            return;
        }
        match self.dlcs.iter_mut().find(|d| d.dlci == dlci) {
            Some(dlc) => f(dlc),
            None => {
                if self.dlcs.len() < MAX_DLCS {
                    let mut dlc = SessionDlc::new(dlci, false, false);
                    f(&mut dlc);
                    self.dlcs.push(dlc);
                }
            }
        }
    }

    fn feed_dlc(&mut self, frame: &Frame) -> Vec<Frame> {
        let idx = self.dlcs.iter().position(|d| d.dlci == frame.dlci);
        match frame.frame_type {
            FRAME_SABM => {
                if !self.mux_open {
                    return alloc::vec![Frame::dm(frame.dlci, !frame.cr)];
                }
                match idx {
                    // Its data and its socket's buffer size stay.
                    Some(i) if self.dlcs[i].open => {
                        return alloc::vec![Frame::ua(frame.dlci, !frame.cr)];
                    }
                    Some(i) => {
                        self.dlcs[i].open = true;
                        self.dlcs[i].initiator = false;
                        self.dlcs[i].clear_rx();
                    }
                    None => {
                        if self.dlcs.len() >= MAX_DLCS {
                            return alloc::vec![Frame::dm(frame.dlci, !frame.cr)];
                        }
                        self.dlcs.push(SessionDlc::new(frame.dlci, true, false));
                    }
                }
                alloc::vec![
                    Frame::ua(frame.dlci, !frame.cr),
                    self.msc_command(frame.dlci, false),
                ]
            }
            FRAME_DISC => match idx {
                Some(i) if self.dlcs[i].open => {
                    self.dlcs[i].close();
                    alloc::vec![Frame::ua(frame.dlci, !frame.cr)]
                }
                _ => alloc::vec![Frame::dm(frame.dlci, !frame.cr)],
            },
            FRAME_UIH => match idx {
                Some(i) if self.dlcs[i].open => self.stage_uih(i, frame),
                _ => alloc::vec![Frame::dm(frame.dlci, !frame.cr)],
            },
            FRAME_DM => {
                if let Some(i) = idx {
                    self.dlcs[i].close();
                }
                Vec::new()
            }
            // UA and anything else: we never initiate, so there is
            // nothing to acknowledge.
            _ => Vec::new(),
        }
    }

    /// Queue one UIH's data for the DLC's reader, telling the peer to
    /// stop when the queue is full.
    fn stage_uih(&mut self, idx: usize, frame: &Frame) -> Vec<Frame> {
        if frame.info.is_empty() {
            return Vec::new();
        }
        let dlc = &mut self.dlcs[idx];
        let most_charge = dlc.rx.limit().saturating_mul(RX_CHARGE_FACTOR);
        let cut_off = most_charge.saturating_add(RX_AFTER_STOP);
        if !dlc.rx.push_below(frame.info.clone(), cut_off) {
            dlc.close();
            return alloc::vec![Frame::disc(frame.dlci, !frame.cr)];
        }
        let full = dlc.rx.bytes() >= dlc.rx.limit() || dlc.rx.charge() >= most_charge;
        if dlc.rx_stopped || !full {
            return Vec::new();
        }
        dlc.rx_stopped = true;
        alloc::vec![self.msc_command(frame.dlci, true)]
    }
}

/// Append one response MCC (`type | EA`, C/R=0, EA-coded length,
/// value) to `out`.
fn push_mcc(out: &mut Vec<u8>, mcc_type: u8, value: &[u8]) {
    out.push(mcc_type | 0x01);
    if value.len() < 128 {
        out.push(((value.len() as u8) << 1) | 0x01);
    } else {
        out.push(((value.len() as u8) << 1) & 0xFE);
        out.push((value.len() >> 7) as u8);
    }
    out.extend_from_slice(value);
}

/// Encode an RPN value for `dlci_octet` (preserved verbatim from
/// the query) with `settings`.
fn rpn_value(dlci_octet: u8, settings: &PortSettings) -> [u8; 8] {
    let mask = settings.param_mask.to_le_bytes();
    [
        dlci_octet,
        settings.bit_rate,
        settings.line_settings,
        settings.flow_ctrl,
        settings.xon,
        settings.xoff,
        mask[0],
        mask[1],
    ]
}

// ── Tests ────────────────────────────────────────────────────────────

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn rfcomm_mux_then_dlc_round_trip() -> TestResult {
        let mut session = RfcommSession::new();
        // SABM on a DLC before the mux is open -> DM.
        let rsp = session.feed(&Frame::sabm(2, true));
        if rsp.len() != 1 || rsp[0].frame_type != FRAME_DM {
            return TestResult::Fail("SABM before mux open should get DM");
        }
        // Open the mux, then the DLC.
        let rsp = session.feed(&Frame::sabm(0, true));
        if rsp.len() != 1 || rsp[0].frame_type != FRAME_UA || !session.is_mux_open() {
            return TestResult::Fail("mux SABM should get UA and open");
        }
        let rsp = session.feed(&Frame::sabm(2, true));
        if rsp != [Frame::ua(2, false), our_msc(false)] {
            return TestResult::Fail("DLC SABM should get UA on the same DLCI, then MSC");
        }
        // Data stages; DISC closes; UIH after close gets DM.
        let rsp = session.feed(&Frame::uih(2, true, alloc::vec![b'h', b'i']));
        if !rsp.is_empty() {
            return TestResult::Fail("UIH data must not be answered");
        }
        if session.drain_rx(2) != alloc::vec![alloc::vec![b'h', b'i']] {
            return TestResult::Fail("staged UIH payload mismatch");
        }
        let rsp = session.feed(&Frame::disc(2, true));
        if rsp.len() != 1 || rsp[0].frame_type != FRAME_UA {
            return TestResult::Fail("DLC DISC should get UA");
        }
        let rsp = session.feed(&Frame::uih(2, true, alloc::vec![b'x']));
        if rsp.len() != 1 || rsp[0].frame_type != FRAME_DM {
            return TestResult::Fail("UIH on closed DLC should get DM");
        }
        // Mux DISC closes everything.
        let rsp = session.feed(&Frame::disc(0, true));
        if rsp.len() != 1 || rsp[0].frame_type != FRAME_UA || session.is_mux_open() {
            return TestResult::Fail("mux DISC should get UA and close");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/rfcomm-session", rfcomm_mux_then_dlc_round_trip);

    /// #814: the socket-side DLC queries — open tracking, our-side
    /// close, and the open-DLC enumeration accept uses.
    fn rfcomm_session_dlc_queries() -> TestResult {
        let mut session = RfcommSession::new();
        if session.is_dlc_open(2) || !session.open_dlcs().is_empty() {
            return TestResult::Fail("fresh session should have no open DLC");
        }
        let _ = session.feed(&Frame::sabm(0, true));
        let _ = session.feed(&Frame::sabm(2, true));
        let _ = session.feed(&Frame::sabm(4, true));
        if !session.is_dlc_open(2) || !session.is_dlc_open(4) {
            return TestResult::Fail("SABM'd DLCs should read open");
        }
        if session.open_dlcs() != alloc::vec![2, 4] {
            return TestResult::Fail("open DLC enumeration mismatch");
        }
        // Our-side close: stops staging, later UIH gets DM.
        session.close_dlc(2);
        if session.is_dlc_open(2) || session.open_dlcs() != alloc::vec![4] {
            return TestResult::Fail("close_dlc should forget the DLC");
        }
        let rsp = session.feed(&Frame::uih(2, true, alloc::vec![b'x']));
        if rsp.len() != 1 || rsp[0].frame_type != FRAME_DM {
            return TestResult::Fail("UIH on our-closed DLC should get DM");
        }
        // Peek: staged data reads pending until drained.
        let _ = session.feed(&Frame::uih(4, true, alloc::vec![b'y']));
        if !session.rx_pending(4) || session.rx_pending(2) {
            return TestResult::Fail("rx_pending should track staged data");
        }
        let _ = session.drain_rx(4);
        if session.rx_pending(4) {
            return TestResult::Fail("drained DLC should not read pending");
        }
        // Closing an unknown DLC is a no-op, not a panic.
        session.close_dlc(60);
        if session.open_dlcs() != alloc::vec![4] {
            return TestResult::Fail("closing an unknown DLC must be a no-op");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/rfcomm-session", rfcomm_session_dlc_queries);

    /// #1532: the initiator side — UA receipts open the mux/DLC
    /// with C/R=1, and a responder-opened DLC stays C/R=0.
    fn rfcomm_session_initiator_open() -> TestResult {
        let mut session = RfcommSession::new();
        if session.is_dlc_initiator(2) {
            return TestResult::Fail("unknown DLC must not read initiator");
        }
        // Our SABM on DLCI 0 answered with UA: mux opens.
        session.mux_opened();
        if !session.is_mux_open() {
            return TestResult::Fail("mux_opened should open the mux");
        }
        // Our SABM on DLCI 3 answered with UA: DLC opens, initiator.
        let msc = session.dlc_opened(3);
        if msc.dlci != 0 || !msc.cr || msc.info != [0xE3, 0x05, (3 << 2) | 0x03, 0x8D] {
            return TestResult::Fail("an open DLC's peer should be told that it may send");
        }
        if !session.is_dlc_open(3) || !session.is_dlc_initiator(3) {
            return TestResult::Fail("dlc_opened should open an initiator DLC");
        }
        // Data stages on the initiator DLC.
        let rsp = session.feed(&Frame::uih(3, false, alloc::vec![b'k']));
        if !rsp.is_empty() || session.drain_rx(3) != alloc::vec![alloc::vec![b'k']] {
            return TestResult::Fail("initiator DLC should stage UIH data");
        }
        // A peer SABM on DLCI 4 opens a responder DLC (C/R=0).
        let rsp = session.feed(&Frame::sabm(4, true));
        if rsp.len() != 2 || rsp[0].frame_type != FRAME_UA {
            return TestResult::Fail("peer SABM should get UA");
        }
        if !session.is_dlc_open(4) || session.is_dlc_initiator(4) {
            return TestResult::Fail("peer-opened DLC must read responder-side");
        }
        // Re-opening an initiator DLC via dlc_opened keeps it
        // initiator and clears staged data.
        let _ = session.feed(&Frame::uih(3, false, alloc::vec![b'z']));
        session.dlc_opened(3);
        if !session.is_dlc_initiator(3) || !session.drain_rx(3).is_empty() {
            return TestResult::Fail("dlc_opened should clear rx and keep initiator");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/rfcomm-session", rfcomm_session_initiator_open);

    /// Build one command MCC for tests: type|C/R|EA, EA length.
    fn mcc_cmd(mcc_type: u8, value: &[u8]) -> Vec<u8> {
        let mut out = alloc::vec![mcc_type | 0x03, ((value.len() as u8) << 1) | 0x01];
        out.extend_from_slice(value);
        out
    }

    fn open_mux(session: &mut RfcommSession) {
        let rsp = session.feed(&Frame::sabm(0, true));
        assert_eq!(rsp.len(), 1);
    }

    /// PN: credit-based proposal with a large MTU is negotiated
    /// down to CL=0/K=0 and the MTU clamp; the negotiated MTU is
    /// recorded before SABM and survives the DLC opening.
    fn rfcomm_mcc_pn_negotiation() -> TestResult {
        let mut session = RfcommSession::new();
        // MCC before mux open gets DM.
        let pn = mcc_cmd(MCC_PN, &[0x09, 0xE0, 7, 0, 0x00, 0x04, 0, 7]);
        let rsp = session.feed(&Frame::uih(0, true, pn.clone()));
        if rsp.len() != 1 || rsp[0].frame_type != FRAME_DM {
            return TestResult::Fail("MCC before mux open should get DM");
        }
        open_mux(&mut session);
        // DLCI 2 (octet 0x09), CL=0xE credit-based, priority 7,
        // MTU 1024, K=7.
        let rsp = session.feed(&Frame::uih(0, true, pn));
        if rsp.len() != 1 || rsp[0].frame_type != FRAME_UIH || rsp[0].cr {
            return TestResult::Fail("PN should get one UIH response, C/R flipped");
        }
        let want = alloc::vec![MCC_PN | 0x01, (8 << 1) | 0x01, 0x09, 0, 7, 0, 127, 0, 0, 0];
        if rsp[0].info != want {
            return TestResult::Fail("PN response must clamp MTU and drop credits");
        }
        if session.dlc_negotiated_mtu(2) != Some(MAX_NEGOTIATED_MTU) {
            return TestResult::Fail("negotiated MTU not recorded");
        }
        if session.is_dlc_open(2) {
            return TestResult::Fail("PN alone must not open the DLC");
        }
        let _ = session.feed(&Frame::sabm(2, true));
        if !session.is_dlc_open(2) || session.dlc_negotiated_mtu(2) != Some(127) {
            return TestResult::Fail("SABM after PN should open with MTU kept");
        }
        // A small MTU proposal is accepted as-is.
        let pn = mcc_cmd(MCC_PN, &[0x11, 0, 0, 0, 64, 0, 0, 0]);
        let rsp = session.feed(&Frame::uih(0, true, pn));
        if rsp.len() != 1 || rsp[0].info[6] != 64 || session.dlc_negotiated_mtu(4) != Some(64) {
            return TestResult::Fail("small PN MTU should pass through");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/rfcomm-session", rfcomm_mcc_pn_negotiation);

    /// MSC/RLS: echoed, recorded, FC drives flow-stopped, and
    /// close clears the signal state.
    fn rfcomm_mcc_msc_rls_state() -> TestResult {
        let mut session = RfcommSession::new();
        open_mux(&mut session);
        let _ = session.feed(&Frame::sabm(2, true));
        // MSC for DLCI 2: DV|RTR|RTC, no FC.
        let sig = MSC_DV | MSC_RTR | MSC_RTC;
        let rsp = session.feed(&Frame::uih(0, true, mcc_cmd(MCC_MSC, &[0x09, sig])));
        if rsp.len() != 1 || rsp[0].info != alloc::vec![MCC_MSC | 0x01, (2 << 1) | 0x01, 0x09, sig]
        {
            return TestResult::Fail("MSC should be echoed as a response");
        }
        if session.dlc_modem_signals(2) != Some(sig) || session.dlc_flow_stopped(2) {
            return TestResult::Fail("MSC signals not recorded");
        }
        // FC asserted: flow stopped; break-signal form accepted.
        let rsp = session.feed(&Frame::uih(
            0,
            true,
            mcc_cmd(MCC_MSC, &[0x09, sig | MSC_FC, 0x41]),
        ));
        if rsp.len() != 1 || !session.dlc_flow_stopped(2) {
            return TestResult::Fail("MSC FC should stop flow");
        }
        // RLS records line status and echoes.
        let rsp = session.feed(&Frame::uih(0, true, mcc_cmd(MCC_RLS, &[0x09, 0x05])));
        if rsp.len() != 1 || session.dlc_line_status(2) != Some(0x05) {
            return TestResult::Fail("RLS should echo and record");
        }
        // DISC clears signal state.
        let _ = session.feed(&Frame::disc(2, true));
        if session.dlc_modem_signals(2).is_some()
            || session.dlc_line_status(2).is_some()
            || session.dlc_flow_stopped(2)
        {
            return TestResult::Fail("close must clear MSC/RLS state");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/rfcomm-session", rfcomm_mcc_msc_rls_state);

    /// RPN query answers defaults, set stores + echoes, and a
    /// later query returns the stored settings.
    fn rfcomm_mcc_rpn_query_and_set() -> TestResult {
        let mut session = RfcommSession::new();
        open_mux(&mut session);
        let rsp = session.feed(&Frame::uih(0, true, mcc_cmd(MCC_RPN, &[0x09])));
        let want = alloc::vec![
            MCC_RPN | 0x01,
            (8 << 1) | 0x01,
            0x09,
            7,
            0x03,
            0,
            0x11,
            0x13,
            0,
            0
        ];
        if rsp.len() != 1 || rsp[0].info != want {
            return TestResult::Fail("RPN query should answer defaults");
        }
        // Set 9600 (code 3), 7E1-ish line settings, mask 0x0003.
        let set = [0x09, 3, 0x1A, 0, 0x11, 0x13, 0x03, 0x00];
        let rsp = session.feed(&Frame::uih(0, true, mcc_cmd(MCC_RPN, &set)));
        if rsp.len() != 1 || rsp[0].info[2..] != set {
            return TestResult::Fail("RPN set should echo");
        }
        let rsp = session.feed(&Frame::uih(0, true, mcc_cmd(MCC_RPN, &[0x09])));
        if rsp.len() != 1 || rsp[0].info[2..] != set {
            return TestResult::Fail("RPN query should return stored settings");
        }
        match session.dlc_port_settings(2) {
            Some(p) if p.bit_rate == 3 && p.param_mask == 3 => TestResult::Pass,
            _ => TestResult::Fail("RPN settings not recorded"),
        }
    }
    kernel_test_in!("bluetooth/rfcomm-session", rfcomm_mcc_rpn_query_and_set);

    /// FCon/FCOff aggregate flow, Test echo, NSC for unknown
    /// types, responses/malformed MCCs unanswered, and several
    /// MCCs concatenated in one UIH.
    fn rfcomm_mcc_flow_test_nsc_and_batch() -> TestResult {
        let mut session = RfcommSession::new();
        open_mux(&mut session);
        if !session.aggregate_flow_on() {
            return TestResult::Fail("aggregate flow should start on");
        }
        let rsp = session.feed(&Frame::uih(0, true, mcc_cmd(MCC_FCOFF, &[])));
        if rsp.len() != 1
            || rsp[0].info != alloc::vec![MCC_FCOFF | 0x01, 0x01]
            || session.aggregate_flow_on()
        {
            return TestResult::Fail("FCOff should answer and stop aggregate flow");
        }
        let rsp = session.feed(&Frame::uih(0, true, mcc_cmd(MCC_FCON, &[])));
        if rsp.len() != 1 || !session.aggregate_flow_on() {
            return TestResult::Fail("FCon should answer and restore flow");
        }
        // Test pattern echoed verbatim.
        let rsp = session.feed(&Frame::uih(0, true, mcc_cmd(MCC_TEST, b"ping")));
        if rsp.len() != 1 || rsp[0].info[2..] != *b"ping" {
            return TestResult::Fail("Test should echo its pattern");
        }
        // Unknown command type 0x30 (CLD, not used by RFCOMM): NSC
        // naming the type octet.
        let rsp = session.feed(&Frame::uih(0, true, mcc_cmd(0x30, &[])));
        if rsp.len() != 1 || rsp[0].info != alloc::vec![MCC_NSC | 0x01, (1 << 1) | 0x01, 0x33] {
            return TestResult::Fail("unknown MCC should get NSC");
        }
        // An MCC response (C/R=0) gets no reply. An MSC response
        // repeats our own signals, so it says nothing of the peer's.
        let msc_rsp = alloc::vec![MCC_MSC | 0x01, (2 << 1) | 0x01, 0x09, MSC_DV | MSC_FC];
        let rsp = session.feed(&Frame::uih(0, true, msc_rsp));
        if !rsp.is_empty() || session.dlc_modem_signals(2).is_some() {
            return TestResult::Fail("MSC response should neither reply nor record");
        }
        // Malformed: PN with a short value, and a truncated MCC
        // tail — dropped, no reply, no state.
        let rsp = session.feed(&Frame::uih(0, true, mcc_cmd(MCC_PN, &[0x09, 0])));
        if !rsp.is_empty() || session.dlc_negotiated_mtu(2).is_some() {
            return TestResult::Fail("short PN must be dropped");
        }
        let rsp = session.feed(&Frame::uih(
            0,
            true,
            alloc::vec![MCC_MSC | 0x03, 0x09, 0x09],
        ));
        if !rsp.is_empty() {
            return TestResult::Fail("truncated MCC must be dropped");
        }
        // Two MCCs in one UIH: both answered in one response UIH.
        let mut batch = mcc_cmd(MCC_FCOFF, &[]);
        batch.extend_from_slice(&mcc_cmd(MCC_TEST, b"hi"));
        let rsp = session.feed(&Frame::uih(0, true, batch));
        let mut want = alloc::vec![MCC_FCOFF | 0x01, 0x01, MCC_TEST | 0x01, (2 << 1) | 0x01];
        want.extend_from_slice(b"hi");
        if rsp.len() != 1 || rsp[0].info != want || session.aggregate_flow_on() {
            return TestResult::Fail("batched MCCs should batch their responses");
        }
        // Mux DISC resets aggregate flow.
        let _ = session.feed(&Frame::disc(0, true));
        if !session.aggregate_flow_on() {
            return TestResult::Fail("mux DISC should reset aggregate flow");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "bluetooth/rfcomm-session",
        rfcomm_mcc_flow_test_nsc_and_batch
    );

    /// The type octets are those of the wire (TS 07.10 §5.4.6.3): a peer's
    /// MSC with FC is recorded and answered, and stops what goes to it.
    fn rfcomm_mcc_types_are_the_wire_values() -> TestResult {
        let types = [
            (MCC_PN, 0x83),
            (MCC_TEST, 0x23),
            (MCC_FCON, 0xA3),
            (MCC_FCOFF, 0x63),
            (MCC_MSC, 0xE3),
            (MCC_NSC, 0x13),
            (MCC_RPN, 0x93),
            (MCC_RLS, 0x53),
        ];
        if types.iter().any(|(ours, wire)| ours | 0x03 != *wire) {
            return TestResult::Fail("a command type octet is wrong");
        }
        let mut session = RfcommSession::new();
        open_mux(&mut session);
        let _ = session.feed(&Frame::sabm(2, true));
        for (signals, takes_data) in [(0x8F, false), (0x8D, true)] {
            let rsp = session.feed(&Frame::uih(0, true, alloc::vec![0xE3, 0x05, 0x0B, signals]));
            if rsp.len() != 1 || rsp[0].info != [0xE1, 0x05, 0x0B, signals] {
                return TestResult::Fail("MSC was not answered");
            }
            if session.peer_takes_data(2) != takes_data || !session.peer_takes_data(3) {
                return TestResult::Fail("the peer's FC was not followed");
            }
        }
        let _ = session.feed(&Frame::uih(0, true, alloc::vec![0x63, 0x01]));
        if session.peer_takes_data(2) || session.peer_takes_data(3) {
            return TestResult::Fail("FCOff should stop every DLC");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "bluetooth/rfcomm-session",
        rfcomm_mcc_types_are_the_wire_values
    );

    /// The MSC command a session sends for DLCI 2.
    fn our_msc(stop: bool) -> Frame {
        let flow = if stop { MSC_FC } else { 0 };
        Frame::uih(
            0,
            false,
            alloc::vec![
                MCC_MSC | 0x03,
                (2 << 1) | 0x01,
                (2 << 2) | 0x03,
                0x01 | flow | MSC_RTC | MSC_RTR | MSC_DV,
            ],
        )
    }

    /// A DLC's peer is stopped at the socket's buffer size, counted in
    /// bytes, and one that sends single bytes before their overhead has
    /// grown without bound.
    fn rfcomm_session_stops_at_the_socket_buffer() -> TestResult {
        for (limit, len) in [
            (RFCOMM_SOCKET_BUFFER, MAX_NEGOTIATED_MTU as usize),
            (2304, 100),
            (2304, 1),
        ] {
            let mut session = RfcommSession::new();
            open_mux(&mut session);
            let _ = session.feed(&Frame::sabm(2, true));
            session.set_rx_limit(2, limit);
            // Asking again for a DLC that is open changes nothing.
            if session.feed(&Frame::sabm(2, true)) != [Frame::ua(2, false)] {
                return TestResult::Fail("a second SABM should get UA alone");
            }
            let mut sent = 0usize;
            while session
                .feed(&Frame::uih(2, true, alloc::vec![0x5A; len]))
                .is_empty()
            {
                sent += 1;
                if sent > limit {
                    return TestResult::Fail("the peer was never told to stop");
                }
            }
            sent += 1;
            let by_bytes = limit.div_ceil(len);
            if (len > 1 && sent != by_bytes) || (len == 1 && sent >= by_bytes) {
                return TestResult::Fail("the peer was stopped at the wrong size");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "bluetooth/rfcomm-session",
        rfcomm_session_stops_at_the_socket_buffer
    );

    /// A DLC nobody reads stops its peer once, lets it go on when the
    /// queue is read, and is closed when the peer does not stop. Empty
    /// UIH frames stage nothing.
    fn rfcomm_session_stops_a_peer_nobody_reads() -> TestResult {
        let mut session = RfcommSession::new();
        open_mux(&mut session);
        let _ = session.feed(&Frame::sabm(2, true));

        if !session.feed(&Frame::uih(2, true, Vec::new())).is_empty() || session.rx_pending(2) {
            return TestResult::Fail("an empty UIH should stage nothing");
        }

        let data = || Frame::uih(2, true, alloc::vec![0x5A; 1000]);
        let mut sent = 0usize;
        let stop = loop {
            let rsp = session.feed(&data());
            sent += 1;
            if !rsp.is_empty() {
                break rsp;
            }
            if sent > RFCOMM_SOCKET_BUFFER {
                return TestResult::Fail("the peer was never told to stop");
            }
        };
        if stop != [our_msc(true)] {
            return TestResult::Fail("a full queue should send MSC with FC");
        }
        if !session.feed(&data()).is_empty() || session.take_flow_resume(2).is_some() {
            return TestResult::Fail("the peer should be told once, and stay stopped");
        }
        if session.drain_rx(2).len() != sent + 1 {
            return TestResult::Fail("data already on its way was lost");
        }
        if session.take_flow_resume(2) != Some(our_msc(false))
            || session.take_flow_resume(2).is_some()
        {
            return TestResult::Fail("reading the queue should send MSC without FC once");
        }

        // A peer that ignores the stop loses the DLC.
        for _ in 0..RFCOMM_SOCKET_BUFFER {
            let rsp = session.feed(&data());
            if rsp == [Frame::disc(2, false)] {
                if session.is_dlc_open(2) || session.rx_pending(2) {
                    return TestResult::Fail("the DLC should be closed and empty");
                }
                return TestResult::Pass;
            }
        }
        TestResult::Fail("a peer that ignores the stop was never cut off")
    }
    kernel_test_in!(
        "bluetooth/rfcomm-session",
        rfcomm_session_stops_a_peer_nobody_reads
    );
}
