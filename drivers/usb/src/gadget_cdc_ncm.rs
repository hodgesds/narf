// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! CDC-NCM gadget function (issue #5682, Pixel 7 Wave B D1).
//!
//! The host half ([`super::cdc_ncm`]) already speaks NTB-16/32;
//! this is the device half a DWC3 gadget composes beside
//! CDC-ACM ([`super::gadget_cdc_acm`]) so a headless board gets
//! SSH-over-USB: control interface with interrupt endpoint, data
//! interface whose bulk pair exists only in alternate setting 1
//! (CDC-NCM 1.0 §3.1 — alt 0 is the quiesced state a host
//! selects to stop the data path without unconfiguring).
//!
//! Framing reuses the host codec exactly: device→host NTBs are
//! [`super::cdc_ncm::build_ntb16`], host→device NTBs are
//! [`super::cdc_ncm::ParsedNtb`]. NTB-16 only: `SET_NTB_FORMAT`
//! to NTB-32 is refused (stall), never silently accepted, and
//! `GET_NTB_PARAMETERS` advertises NTB-16 only. CRC mode is
//! likewise refused until a silicon lane proves a host wants it.
//!
//! This module is the pure function model: layout, control
//! requests, alt-setting state and bounded frame queues. The
//! UDC ([`super::dwc3_core::Udc`]) owns endpoint lifecycle and
//! DMA; nothing here touches hardware or allocates DMA memory.

extern crate alloc;

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use super::cdc_ncm::{
    build_ntb16, ParsedNtb, REQ_GET_CRC_MODE, REQ_GET_MAX_DATAGRAM_SIZE, REQ_GET_NTB_FORMAT,
    REQ_GET_NTB_INPUT_SIZE, REQ_GET_NTB_PARAMETERS, REQ_SET_CRC_MODE, REQ_SET_MAX_DATAGRAM_SIZE,
    REQ_SET_NTB_FORMAT, REQ_SET_NTB_INPUT_SIZE, REQ_SET_PACKET_FILTER,
};

/// Largest NTB this gadget sends or accepts, either direction.
/// 16 KiB holds a full-size Ethernet frame batch while staying
/// a small fraction of the GS201 4 MiB restricted DMA pool
/// (#5680); the host may lower the IN size with
/// `SET_NTB_INPUT_SIZE`, never raise it past this.
pub const MAX_NTB_SIZE: u32 = 16 * 1024;
/// Largest single Ethernet datagram (1518 + VLAN headroom,
/// rounded): `GET/SET_MAX_DATAGRAM_SIZE` bounds.
pub const MAX_DATAGRAM_SIZE: u16 = 2048;
/// Datagrams per device→host NTB cap (`wNtbOutMaxDatagrams`).
pub const MAX_DATAGRAMS_PER_NTB: u16 = 16;
/// Bounded frame queues, either direction. Overflow drops the
/// newest frame and counts it; the gadget never blocks a
/// producer and never grows without bound.
pub const FRAME_QUEUE_CAP: usize = 32;

/// CDC-NCM function layout: control then data interface,
/// interrupt IN, bulk IN/OUT (data alt setting 1 only).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CdcNcmLayout {
    pub control_interface: u8,
    pub data_interface: u8,
    pub interrupt_endpoint: u8,
    pub bulk_in_endpoint: u8,
    pub bulk_out_endpoint: u8,
}

impl CdcNcmLayout {
    /// Layout starting at `first_interface` / `first_endpoint`,
    /// mirroring [`super::gadget_cdc_acm::CdcAcmLayout::new`] so
    /// a composite ACM+NCM gadget allocates interfaces and
    /// endpoints without overlap by construction.
    pub fn new(first_interface: u8, first_endpoint: u8) -> Option<Self> {
        if first_interface > 253 || first_endpoint == 0 || first_endpoint > 13 {
            return None;
        }
        Some(Self {
            control_interface: first_interface,
            data_interface: first_interface + 1,
            interrupt_endpoint: 0x80 | first_endpoint,
            bulk_in_endpoint: 0x80 | (first_endpoint + 1),
            bulk_out_endpoint: first_endpoint + 2,
        })
    }
}

/// A class-specific control request outcome: bytes for the
/// data stage, or stall (`false` at the EP0 layer).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ControlOutcome {
    /// Data stage payload (possibly empty for SET requests).
    Data(Vec<u8>),
    /// Refuse: EP0 stalls. Unsupported format/CRC/size and
    /// unknown requests land here, never a silent accept.
    Stall,
}

/// The CDC-NCM gadget function model.
#[derive(Debug)]
pub struct CdcNcmFunction {
    /// Interface/endpoint layout.
    pub layout: CdcNcmLayout,
    /// Data interface alternate setting: 0 quiesced (no bulk
    /// endpoints), 1 active. Bulk data flows only in alt 1.
    pub alt_setting: u8,
    /// Host-set NTB input size (host→device cap), bounded by
    /// [`MAX_NTB_SIZE`].
    pub ntb_input_size: u32,
    /// Host-set max datagram size, bounded by
    /// [`MAX_DATAGRAM_SIZE`].
    pub max_datagram_size: u16,
    /// `SET_ETHERNET_PACKET_FILTER` bitmap as last set.
    pub packet_filter: u16,
    /// Device→host NTB sequence counter.
    tx_sequence: u16,
    /// Ethernet frames from the host awaiting the net stack.
    from_host: VecDeque<Vec<u8>>,
    /// Ethernet frames from the net stack awaiting bulk IN.
    to_host: VecDeque<Vec<u8>>,
    /// Frames dropped on queue overflow, either direction.
    pub dropped_frames: u64,
    /// Host NTBs refused (bad framing, oversize, alt 0).
    pub refused_ntbs: u64,
}

impl CdcNcmFunction {
    /// Function at `first_interface` / `first_endpoint`.
    pub fn new(first_interface: u8, first_endpoint: u8) -> Option<Self> {
        Some(Self {
            layout: CdcNcmLayout::new(first_interface, first_endpoint)?,
            alt_setting: 0,
            ntb_input_size: MAX_NTB_SIZE,
            max_datagram_size: MAX_DATAGRAM_SIZE,
            packet_filter: 0,
            tx_sequence: 0,
            from_host: VecDeque::new(),
            to_host: VecDeque::new(),
            dropped_frames: 0,
            refused_ntbs: 0,
        })
    }

    /// Whether bulk data may flow (data interface alt 1).
    pub const fn data_active(&self) -> bool {
        self.alt_setting == 1
    }

    /// Host `SET_INTERFACE` on the data interface. Only alt
    /// 0/1 exist; anything else stalls. Selecting alt 0
    /// quiesces: queued frames are dropped (counted), as a
    /// host that stops the data path expects a clean restart.
    pub fn set_alt_setting(&mut self, alt: u8) -> bool {
        match alt {
            0 => {
                self.dropped_frames += (self.from_host.len() + self.to_host.len()) as u64;
                self.from_host.clear();
                self.to_host.clear();
                self.alt_setting = 0;
                true
            }
            1 => {
                self.alt_setting = 1;
                true
            }
            _ => false,
        }
    }

    /// `GET_NTB_PARAMETERS` response (NCM 1.0 §6.2.1, 28
    /// bytes): NTB-16 only, 4-byte NDP alignment/divisor.
    pub fn ntb_parameters(&self) -> [u8; 28] {
        let mut b = [0u8; 28];
        b[0..2].copy_from_slice(&28u16.to_le_bytes());
        b[2..4].copy_from_slice(&0x0001u16.to_le_bytes()); // NTB-16 only.
        b[4..8].copy_from_slice(&MAX_NTB_SIZE.to_le_bytes());
        b[8..10].copy_from_slice(&4u16.to_le_bytes()); // wNdpInDivisor
        b[12..14].copy_from_slice(&4u16.to_le_bytes()); // wNdpInAlignment
        b[16..20].copy_from_slice(&MAX_NTB_SIZE.to_le_bytes());
        b[20..22].copy_from_slice(&4u16.to_le_bytes()); // wNdpOutDivisor
        b[24..26].copy_from_slice(&4u16.to_le_bytes()); // wNdpOutAlignment
        b[26..28].copy_from_slice(&MAX_DATAGRAMS_PER_NTB.to_le_bytes());
        b
    }

    /// One class-specific control request (`bRequest`, `wValue`,
    /// data stage for SETs with a payload). Unknown or
    /// unsupported requests stall.
    pub fn control_request(&mut self, request: u8, value: u16, data: &[u8]) -> ControlOutcome {
        match request {
            REQ_GET_NTB_PARAMETERS => ControlOutcome::Data(self.ntb_parameters().to_vec()),
            REQ_GET_NTB_INPUT_SIZE => {
                ControlOutcome::Data(self.ntb_input_size.to_le_bytes().to_vec())
            }
            REQ_SET_NTB_INPUT_SIZE => {
                let size = match data.get(..4) {
                    Some(bytes) => u32::from_le_bytes(bytes.try_into().expect("4 bytes")),
                    None => return ControlOutcome::Stall,
                };
                // A host may shrink its NTBs, never grow them past
                // the advertised cap or below one max datagram.
                if !(self.max_datagram_size as u32..=MAX_NTB_SIZE).contains(&size) {
                    return ControlOutcome::Stall;
                }
                self.ntb_input_size = size;
                ControlOutcome::Data(Vec::new())
            }
            REQ_GET_NTB_FORMAT => ControlOutcome::Data(0u16.to_le_bytes().to_vec()),
            REQ_SET_NTB_FORMAT => {
                if value == 0 {
                    ControlOutcome::Data(Vec::new())
                } else {
                    // NTB-32 not offered; refusing is the honest
                    // answer, not accepting and misframing.
                    ControlOutcome::Stall
                }
            }
            REQ_GET_MAX_DATAGRAM_SIZE => {
                ControlOutcome::Data(self.max_datagram_size.to_le_bytes().to_vec())
            }
            REQ_SET_MAX_DATAGRAM_SIZE => {
                let size = match data.get(..2) {
                    Some(bytes) => u16::from_le_bytes(bytes.try_into().expect("2 bytes")),
                    None => return ControlOutcome::Stall,
                };
                if !(64..=MAX_DATAGRAM_SIZE).contains(&size) {
                    return ControlOutcome::Stall;
                }
                self.max_datagram_size = size;
                ControlOutcome::Data(Vec::new())
            }
            REQ_SET_PACKET_FILTER => {
                self.packet_filter = value;
                ControlOutcome::Data(Vec::new())
            }
            REQ_GET_CRC_MODE => ControlOutcome::Data(0u16.to_le_bytes().to_vec()),
            REQ_SET_CRC_MODE => {
                if value == 0 {
                    ControlOutcome::Data(Vec::new())
                } else {
                    ControlOutcome::Stall
                }
            }
            _ => ControlOutcome::Stall,
        }
    }

    /// Queue one Ethernet frame toward the host. Refused
    /// (counted) while alt 0, oversize, or queue-full.
    pub fn queue_frame_to_host(&mut self, frame: &[u8]) -> bool {
        if !self.data_active()
            || frame.is_empty()
            || frame.len() > self.max_datagram_size as usize
            || self.to_host.len() >= FRAME_QUEUE_CAP
        {
            self.dropped_frames += 1;
            return false;
        }
        self.to_host.push_back(frame.to_vec());
        true
    }

    /// Build the next device→host NTB-16 from queued frames
    /// (up to [`MAX_DATAGRAMS_PER_NTB`] and [`MAX_NTB_SIZE`]).
    /// `None` when alt 0 or nothing is queued.
    pub fn next_ntb_to_host(&mut self) -> Option<Vec<u8>> {
        if !self.data_active() || self.to_host.is_empty() {
            return None;
        }
        let mut batch: Vec<Vec<u8>> = Vec::new();
        let mut bytes = 0usize;
        while batch.len() < MAX_DATAGRAMS_PER_NTB as usize {
            let Some(frame) = self.to_host.front() else {
                break;
            };
            // NTH16 + datagrams + NDP16 must fit the NTB cap.
            let projected = 12 + bytes + frame.len() + 8 + (batch.len() + 2) * 4;
            if projected > MAX_NTB_SIZE as usize && !batch.is_empty() {
                break;
            }
            bytes += frame.len();
            batch.push(self.to_host.pop_front().expect("front checked"));
        }
        let refs: Vec<&[u8]> = batch.iter().map(Vec::as_slice).collect();
        match build_ntb16(self.tx_sequence, &refs, false) {
            Ok(ntb) => {
                self.tx_sequence = self.tx_sequence.wrapping_add(1);
                Some(ntb)
            }
            Err(_) => {
                // Unreachable given the bounds above; count and
                // drop rather than wedge the bulk endpoint.
                self.dropped_frames += batch.len() as u64;
                None
            }
        }
    }

    /// Accept one host→device NTB-16 from bulk OUT: parse,
    /// bounds-check every datagram against the negotiated
    /// sizes, queue the frames. Returns frames queued; a
    /// refused NTB queues nothing (no partial delivery).
    pub fn accept_ntb_from_host(&mut self, ntb: &[u8]) -> usize {
        if !self.data_active() || ntb.len() > self.ntb_input_size as usize {
            self.refused_ntbs += 1;
            return 0;
        }
        let parsed = match ParsedNtb::parse(ntb) {
            Ok(parsed) if !parsed.uses_crc() => parsed,
            _ => {
                self.refused_ntbs += 1;
                return 0;
            }
        };
        let mut frames: Vec<Vec<u8>> = Vec::new();
        for i in 0..parsed.len() {
            let Some(frame) = parsed.datagram(i) else {
                self.refused_ntbs += 1;
                return 0;
            };
            if frame.is_empty() || frame.len() > self.max_datagram_size as usize {
                self.refused_ntbs += 1;
                return 0;
            }
            frames.push(frame.to_vec());
        }
        let mut queued = 0;
        for frame in frames {
            if self.from_host.len() >= FRAME_QUEUE_CAP {
                self.dropped_frames += 1;
            } else {
                self.from_host.push_back(frame);
                queued += 1;
            }
        }
        queued
    }

    /// Next Ethernet frame from the host, for the net stack.
    pub fn next_frame_from_host(&mut self) -> Option<Vec<u8>> {
        self.from_host.pop_front()
    }

    /// Frames queued toward the host / from the host.
    pub fn queued(&self) -> (usize, usize) {
        (self.to_host.len(), self.from_host.len())
    }

    /// Disconnect/replug reset: alt 0, queues drained,
    /// negotiated sizes back to defaults, sequence restarted.
    /// Counters keep counting (they are diagnostics, not state
    /// a replug should hide).
    pub fn reset(&mut self) {
        self.alt_setting = 0;
        self.ntb_input_size = MAX_NTB_SIZE;
        self.max_datagram_size = MAX_DATAGRAM_SIZE;
        self.packet_filter = 0;
        self.tx_sequence = 0;
        self.from_host.clear();
        self.to_host.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cdc_ncm::NtbParameters;

    fn active() -> CdcNcmFunction {
        let mut f = CdcNcmFunction::new(2, 4).expect("function");
        assert!(f.set_alt_setting(1));
        f
    }

    #[test]
    fn layout_after_acm_does_not_overlap() {
        // Composite ACM (if 0/1, eps 1..3) + NCM (if 2/3, eps 4..6).
        let ncm = CdcNcmLayout::new(2, 4).expect("layout");
        assert_eq!(ncm.control_interface, 2);
        assert_eq!(ncm.data_interface, 3);
        assert_eq!(ncm.interrupt_endpoint, 0x84);
        assert_eq!(ncm.bulk_in_endpoint, 0x85);
        assert_eq!(ncm.bulk_out_endpoint, 6);
        assert_eq!(CdcNcmLayout::new(0, 0), None);
        assert_eq!(CdcNcmLayout::new(254, 1), None);
    }

    #[test]
    fn ntb_parameters_advertise_ntb16_only() {
        let f = active();
        let params = NtbParameters::decode(&f.ntb_parameters()).expect("decode");
        assert_eq!(params.formats_supported, 1);
        assert!(!params.supports_ntb32());
        assert_eq!(params.ntb_in_max_size, MAX_NTB_SIZE);
        assert_eq!(params.ntb_out_max_size, MAX_NTB_SIZE);
        assert_eq!(params.ntb_out_max_datagrams, MAX_DATAGRAMS_PER_NTB);
    }

    #[test]
    fn control_requests_bounds_and_stalls() {
        let mut f = active();
        assert_eq!(
            f.control_request(REQ_SET_NTB_FORMAT, 1, &[]),
            ControlOutcome::Stall,
            "NTB-32 refused, not silently accepted"
        );
        assert_eq!(
            f.control_request(REQ_SET_NTB_FORMAT, 0, &[]),
            ControlOutcome::Data(Vec::new())
        );
        assert_eq!(
            f.control_request(REQ_SET_CRC_MODE, 1, &[]),
            ControlOutcome::Stall
        );
        // Input size: shrink ok, grow past cap / below datagram stalls.
        assert_eq!(
            f.control_request(REQ_SET_NTB_INPUT_SIZE, 0, &4096u32.to_le_bytes()),
            ControlOutcome::Data(Vec::new())
        );
        assert_eq!(f.ntb_input_size, 4096);
        assert_eq!(
            f.control_request(REQ_SET_NTB_INPUT_SIZE, 0, &(MAX_NTB_SIZE + 1).to_le_bytes()),
            ControlOutcome::Stall
        );
        assert_eq!(
            f.control_request(REQ_SET_NTB_INPUT_SIZE, 0, &512u32.to_le_bytes()),
            ControlOutcome::Stall
        );
        assert_eq!(f.ntb_input_size, 4096, "stall keeps the old size");
        assert_eq!(f.control_request(0x7f, 0, &[]), ControlOutcome::Stall);
        assert_eq!(
            f.control_request(REQ_SET_PACKET_FILTER, 0x1f, &[]),
            ControlOutcome::Data(Vec::new())
        );
        assert_eq!(f.packet_filter, 0x1f);
    }

    #[test]
    fn frame_round_trip_through_host_codec() {
        let mut device = active();
        let frame_a = [0xaa; 60];
        let frame_b = [0xbb; 1518];
        assert!(device.queue_frame_to_host(&frame_a));
        assert!(device.queue_frame_to_host(&frame_b));
        let ntb = device.next_ntb_to_host().expect("ntb");
        // The host codec parses what the gadget built.
        let parsed = ParsedNtb::parse(&ntb).expect("host parse");
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed.datagram(0), Some(&frame_a[..]));
        assert_eq!(parsed.datagram(1), Some(&frame_b[..]));
        assert!(device.next_ntb_to_host().is_none());

        // And the gadget accepts a host-built NTB.
        let host_ntb = build_ntb16(7, &[&frame_b, &frame_a], false).expect("host ntb");
        assert_eq!(device.accept_ntb_from_host(&host_ntb), 2);
        assert_eq!(device.next_frame_from_host().expect("a"), frame_b);
        assert_eq!(device.next_frame_from_host().expect("b"), frame_a);
        assert!(device.next_frame_from_host().is_none());
    }

    #[test]
    fn alt0_quiesces_and_refuses() {
        let mut f = CdcNcmFunction::new(2, 4).expect("function");
        assert!(!f.data_active());
        assert!(!f.queue_frame_to_host(&[1; 60]));
        let ntb = build_ntb16(0, &[&[1; 60]], false).expect("ntb");
        assert_eq!(f.accept_ntb_from_host(&ntb), 0);
        assert_eq!(f.refused_ntbs, 1);
        assert!(f.set_alt_setting(1));
        assert!(f.queue_frame_to_host(&[2; 60]));
        assert!(f.set_alt_setting(0), "alt 0 quiesces");
        assert_eq!(f.queued(), (0, 0), "quiesce drains queues");
        assert!(!f.set_alt_setting(2), "no alt 2");
    }

    #[test]
    fn oversize_and_garbage_ntbs_refused_whole() {
        let mut f = active();
        assert_eq!(f.accept_ntb_from_host(&[0xff; 64]), 0);
        let big = alloc::vec![0xcc; (MAX_DATAGRAM_SIZE + 1) as usize];
        // Host codec builds it; gadget refuses the datagram whole.
        let ntb = build_ntb16(0, &[&big], false).expect("ntb");
        assert_eq!(f.accept_ntb_from_host(&ntb), 0);
        assert_eq!(f.queued(), (0, 0), "no partial delivery");
        assert_eq!(f.refused_ntbs, 2);
        assert!(!f.queue_frame_to_host(&big));
    }

    #[test]
    fn reset_restores_defaults_for_replug() {
        let mut f = active();
        f.control_request(REQ_SET_NTB_INPUT_SIZE, 0, &4096u32.to_le_bytes());
        assert!(f.queue_frame_to_host(&[3; 60]));
        f.reset();
        assert!(!f.data_active());
        assert_eq!(f.ntb_input_size, MAX_NTB_SIZE);
        assert_eq!(f.queued(), (0, 0));
    }
}
