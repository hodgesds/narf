// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Bluetooth Mesh PB-ADV generic provisioning PDUs (#4063).
//!
//! Mesh is codecs-only and the model call (userspace daemon per
//! Linux parity vs in-kernel) is Daniel's. Either model needs
//! the provisioning bearer substrate: PB-ADV generic provisioning
//! PDUs (Mesh Profile §5.2) — link open/ack/close, transaction
//! start/ack/continuation with segmentation and reassembly.
//! This module is that codec plus the reassembly state; it does
//! not grow the mesh network/transport stack the issue gates on
//! the model call.

use alloc::vec::Vec;

/// Generic provisioning PDU type (GPCF bits 7:6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GpType {
    /// Transaction start.
    Start,
    /// Transaction acknowledgement.
    Ack,
    /// Transaction continuation.
    Continuation,
    /// Bearer control.
    BearerControl,
}

/// Bearer control opcode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BearerControl {
    /// Link open (carries device UUID).
    LinkOpen,
    /// Link acknowledgement.
    LinkAck,
    /// Link close (carries reason).
    LinkClose(u8),
}

/// A decoded generic provisioning PDU.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GpPdu {
    /// Transaction start: total length, FCS, first segment.
    Start {
        /// Total provisioning PDU length.
        total_len: u16,
        /// Frame check sequence of the whole PDU.
        fcs: u8,
        /// First segment bytes.
        segment: Vec<u8>,
    },
    /// Transaction acknowledgement.
    Ack,
    /// Continuation segment with its segment index.
    Continuation {
        /// Segment index (1-based).
        index: u8,
        /// Segment bytes.
        segment: Vec<u8>,
    },
    /// Bearer control.
    Bearer(BearerControl),
}

/// Encode the PB-ADV header: link ID (4B BE), transaction
/// number, GPCF byte.
fn header(link_id: u32, trans_num: u8, gp_type: GpType, low: u8) -> [u8; 6] {
    let id = link_id.to_be_bytes();
    let type_bits = match gp_type {
        GpType::Start => 0b00,
        GpType::Ack => 0b01,
        GpType::Continuation => 0b10,
        GpType::BearerControl => 0b11,
    };
    [
        id[0],
        id[1],
        id[2],
        id[3],
        trans_num,
        (type_bits << 6) | (low & 0x3f),
    ]
}

/// Encode a link-open bearer control PDU with the device UUID.
pub fn encode_link_open(link_id: u32, uuid: [u8; 16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(22);
    out.extend_from_slice(&header(link_id, 0, GpType::BearerControl, 0x00));
    out.extend_from_slice(&uuid);
    out
}

/// Encode a link-ack bearer control PDU.
pub fn encode_link_ack(link_id: u32) -> [u8; 6] {
    header(link_id, 0, GpType::BearerControl, 0x01)
}

/// Encode a link-close bearer control PDU with a reason.
pub fn encode_link_close(link_id: u32, reason: u8) -> [u8; 7] {
    let h = header(link_id, 0, GpType::BearerControl, 0x02);
    [h[0], h[1], h[2], h[3], h[4], h[5], reason]
}

/// Decode a generic provisioning PDU (after the AD type byte).
/// Returns link ID, transaction number, and the PDU.
pub fn decode(data: &[u8]) -> Option<(u32, u8, GpPdu)> {
    if data.len() < 6 {
        return None;
    }
    let link_id = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
    let trans_num = data[4];
    let gpcf = data[5];
    let payload = &data[6..];
    let pdu = match gpcf >> 6 {
        0b00 => {
            if payload.len() < 3 {
                return None;
            }
            GpPdu::Start {
                total_len: u16::from_be_bytes([payload[0], payload[1]]),
                fcs: payload[2],
                segment: payload[3..].to_vec(),
            }
        }
        0b01 => GpPdu::Ack,
        0b10 => GpPdu::Continuation {
            index: gpcf & 0x3f,
            segment: payload.to_vec(),
        },
        _ => match gpcf & 0x3f {
            0x00 => {
                if payload.len() != 16 {
                    return None;
                }
                GpPdu::Bearer(BearerControl::LinkOpen)
            }
            0x01 => GpPdu::Bearer(BearerControl::LinkAck),
            0x02 => {
                if payload.len() != 1 {
                    return None;
                }
                GpPdu::Bearer(BearerControl::LinkClose(payload[0]))
            }
            _ => return None,
        },
    };
    Some((link_id, trans_num, pdu))
}

/// Reassembly state for one transaction.
#[derive(Clone, Debug, Default)]
pub struct Reassembler {
    total_len: Option<usize>,
    buffer: Vec<u8>,
    next_index: u8,
}

impl Reassembler {
    /// Empty reassembler.
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed a start/continuation PDU. Returns the complete
    /// provisioning PDU once `total_len` bytes have arrived.
    /// Out-of-order segments refuse (PB-ADV is stop-and-wait).
    pub fn feed(&mut self, pdu: &GpPdu) -> Option<Vec<u8>> {
        match pdu {
            GpPdu::Start {
                total_len, segment, ..
            } => {
                self.total_len = Some(usize::from(*total_len));
                self.buffer = segment.clone();
                self.next_index = 1;
            }
            GpPdu::Continuation { index, segment } => {
                if *index != self.next_index || self.total_len.is_none() {
                    return None;
                }
                self.buffer.extend_from_slice(segment);
                self.next_index = self.next_index.saturating_add(1);
            }
            _ => return None,
        }
        match self.total_len {
            Some(total) if self.buffer.len() >= total => {
                self.total_len = None;
                Some(self.buffer[..total].to_vec())
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bearer_control_codecs() {
        let open = encode_link_open(0x1122_3344, [0x55; 16]);
        let (link, trans, pdu) = decode(&open).expect("valid");
        assert_eq!(link, 0x1122_3344);
        assert_eq!(trans, 0);
        assert_eq!(pdu, GpPdu::Bearer(BearerControl::LinkOpen));
        let (_, _, pdu) = decode(&encode_link_ack(7)).expect("valid");
        assert_eq!(pdu, GpPdu::Bearer(BearerControl::LinkAck));
        let (_, _, pdu) = decode(&encode_link_close(7, 2)).expect("valid");
        assert_eq!(pdu, GpPdu::Bearer(BearerControl::LinkClose(2)));
    }

    #[test]
    fn transaction_reassembly() {
        let mut r = Reassembler::new();
        let start = GpPdu::Start {
            total_len: 10,
            fcs: 0,
            segment: alloc::vec![1, 2, 3, 4],
        };
        assert_eq!(r.feed(&start), None);
        let cont = GpPdu::Continuation {
            index: 1,
            segment: alloc::vec![5, 6, 7, 8, 9, 10],
        };
        assert_eq!(
            r.feed(&cont),
            Some(alloc::vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10])
        );
        // Out-of-order continuation refuses.
        let mut r = Reassembler::new();
        r.feed(&start);
        let bad = GpPdu::Continuation {
            index: 3,
            segment: alloc::vec![5],
        };
        assert_eq!(r.feed(&bad), None);
    }

    #[test]
    fn malformed_refused() {
        assert_eq!(decode(&[0, 0, 0]), None);
        let mut bad = encode_link_ack(1).to_vec();
        bad[5] = 0xff; // bearer control, unknown opcode 0x3f
        assert_eq!(decode(&bad), None);
    }
}

// ── kernel smoke ─────────────────────────────────────────────────
#[cfg(any(test, feature = "kernel-test"))]
mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_mesh_provisioning() -> TestResult {
        match decode(&encode_link_ack(42)) {
            Some((42, 0, GpPdu::Bearer(BearerControl::LinkAck))) => TestResult::Pass,
            _ => TestResult::Fail("PB-ADV codec wrong"),
        }
    }
    kernel_test_in!("bluetooth/mesh", smoke_mesh_provisioning);
}
