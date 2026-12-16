// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! CDC-ACM wire codec, shared by both builds.
//!
//! Pure fixed-buffer parsing/encoding, no I/O and no
//! allocation. References (public): USB CDC PSTN 1.2
//! §3.6.2.1 (ACM functional descriptor), §6.3.10–12 (line
//! coding / control line state), §6.5.4 (SerialState); USB
//! 2.0 §9.6.4 + IAD ECN. Linux equivalent:
//! `drivers/usb/class/cdc-acm.c`. The built-in driver
//! (`narf-drivers-usb`'s `cdc_acm`) re-exports these types
//! and constants; the `.ko` (`crate::module_probe`) drives
//! the same acceptance rule.

pub const USB_CLASS_CDC_COMM: u8 = 0x02;
pub const USB_CLASS_CDC_DATA: u8 = 0x0A;
pub const CDC_SUBCLASS_ACM: u8 = 0x02;
pub const USB_DT_INTERFACE_ASSOCIATION: u8 = 0x0B;

pub const REQ_SEND_ENCAPSULATED_COMMAND: u8 = 0x00;
pub const REQ_GET_ENCAPSULATED_RESPONSE: u8 = 0x01;
pub const REQ_SET_COMM_FEATURE: u8 = 0x02;
pub const REQ_GET_COMM_FEATURE: u8 = 0x03;
pub const REQ_CLEAR_COMM_FEATURE: u8 = 0x04;
pub const REQ_SET_LINE_CODING: u8 = 0x20;
pub const REQ_GET_LINE_CODING: u8 = 0x21;
pub const REQ_SET_CONTROL_LINE_STATE: u8 = 0x22;
pub const REQ_SEND_BREAK: u8 = 0x23;

pub const NOTIFICATION_NETWORK_CONNECTION: u8 = 0x00;
pub const NOTIFICATION_RESPONSE_AVAILABLE: u8 = 0x01;
pub const NOTIFICATION_SERIAL_STATE: u8 = 0x20;

/// `bmRequestType` for ACM class requests (host-to-device,
/// class, interface recipient).
pub const RT_HOST_TO_DEV_CLASS_IFACE: u8 = 0x21;
pub const CTRL_DTR: u16 = 1 << 0;
pub const CTRL_RTS: u16 = 1 << 1;

/// ACM functional-descriptor `bmCapabilities` (PSTN §3.6.2.1).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct AcmCapabilities {
    pub comm_feature: bool,
    pub line_coding_state: bool,
    pub send_break: bool,
    pub network_connection: bool,
}

impl AcmCapabilities {
    pub fn decode(byte: u8) -> Self {
        Self {
            comm_feature: byte & 0x01 != 0,
            line_coding_state: byte & 0x02 != 0,
            send_break: byte & 0x04 != 0,
            network_connection: byte & 0x08 != 0,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum StopBits {
    One = 0,
    OnePointFive = 1,
    Two = 2,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Parity {
    None = 0,
    Odd = 1,
    Even = 2,
    Mark = 3,
    Space = 4,
}

/// The 7-byte line-coding payload (PSTN §6.3.10 Table 17).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct LineCoding {
    pub baud_rate: u32,
    pub stop_bits: StopBits,
    pub parity: Parity,
    pub data_bits: u8,
}

impl LineCoding {
    pub const N_115200_8N1: Self = Self {
        baud_rate: 115_200,
        stop_bits: StopBits::One,
        parity: Parity::None,
        data_bits: 8,
    };
    pub const N_9600_8N1: Self = Self {
        baud_rate: 9_600,
        stop_bits: StopBits::One,
        parity: Parity::None,
        data_bits: 8,
    };
    pub fn encode(&self) -> [u8; 7] {
        let b = self.baud_rate.to_le_bytes();
        [
            b[0],
            b[1],
            b[2],
            b[3],
            self.stop_bits as u8,
            self.parity as u8,
            self.data_bits,
        ]
    }
    /// `None` on a truncated or malformed payload (the
    /// built-in maps this to its `CdcError`).
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 7 {
            return None;
        }
        let stop_bits = match bytes[4] {
            0 => StopBits::One,
            1 => StopBits::OnePointFive,
            2 => StopBits::Two,
            _ => return None,
        };
        let parity = match bytes[5] {
            0 => Parity::None,
            1 => Parity::Odd,
            2 => Parity::Even,
            3 => Parity::Mark,
            4 => Parity::Space,
            _ => return None,
        };
        if !matches!(bytes[6], 5 | 6 | 7 | 8 | 16) {
            return None;
        }
        Some(Self {
            baud_rate: u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            stop_bits,
            parity,
            data_bits: bytes[6],
        })
    }
}

/// SerialState notification payload bits (PSTN §6.5.4).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct SerialState {
    pub rx_carrier: bool,
    pub tx_carrier: bool,
    pub break_received: bool,
    pub ring_signal: bool,
    pub framing_error: bool,
    pub parity_error: bool,
    pub overrun: bool,
}

impl SerialState {
    pub fn decode(payload_lo: u8) -> Self {
        Self {
            rx_carrier: payload_lo & 0x01 != 0,
            tx_carrier: payload_lo & 0x02 != 0,
            break_received: payload_lo & 0x04 != 0,
            ring_signal: payload_lo & 0x08 != 0,
            framing_error: payload_lo & 0x10 != 0,
            parity_error: payload_lo & 0x20 != 0,
            overrun: payload_lo & 0x40 != 0,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Notification {
    NetworkConnection { up: bool },
    ResponseAvailable,
    SerialState(SerialState),
    Unknown { code: u8, value: u16, index: u16 },
}

/// Decode one notification packet (8-byte header + payload).
/// `None` when truncated.
pub fn decode_notification(packet: &[u8]) -> Option<Notification> {
    if packet.len() < 8 {
        return None;
    }
    let code = packet[1];
    let value = u16::from_le_bytes([packet[2], packet[3]]);
    let index = u16::from_le_bytes([packet[4], packet[5]]);
    let length = u16::from_le_bytes([packet[6], packet[7]]) as usize;
    if packet.len() < 8 + length {
        return None;
    }
    Some(match code {
        NOTIFICATION_NETWORK_CONNECTION => Notification::NetworkConnection { up: value & 1 != 0 },
        NOTIFICATION_RESPONSE_AVAILABLE => Notification::ResponseAvailable,
        NOTIFICATION_SERIAL_STATE => {
            if length < 2 {
                return None;
            }
            Notification::SerialState(SerialState::decode(packet[8]))
        }
        other => Notification::Unknown {
            code: other,
            value,
            index,
        },
    })
}

/// One accepted ACM function from a configuration blob.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Function {
    pub config_value: u8,
    pub comm_iface: u8,
    pub data_iface: u8,
    pub bulk_in_ep: u8,
    pub bulk_out_ep: u8,
    /// Notification interrupt-IN endpoint, 0 when absent.
    pub notify_ep: u8,
    pub capabilities: AcmCapabilities,
}

/// Walk `cfg` under the built-in acceptance rule
/// (`find_acm_interfaces`): Comm 0x02/ACM 0x02 with protocol
/// != 0xFF (RNDIS presents as Comm/ACM/0xFF and belongs to
/// the rndis binder), ACM + Union functional descriptors on
/// the Comm interface, Union-authoritative Data selection
/// (fail-closed when no subordinate has a bulk pair), else
/// first Data bulk pair. An IAD declaring an ACM function
/// resets partial state (composite devices).
#[allow(unused_assignments)] // pair_len increments inside finish_data!
pub fn find_function(cfg: &[u8]) -> Option<Function> {
    let config_value = if cfg.len() >= 9 && cfg[1] == 0x02 {
        cfg[5]
    } else {
        1
    };
    let mut comm_iface: Option<u8> = None;
    let mut notify_ep = 0u8;
    let mut capabilities = AcmCapabilities::decode(0);
    let mut union_subs = [0u8; 8];
    let mut union_len = 0usize;
    let mut has_union = false;
    // Completed Data pairs: (iface, bulk_in, bulk_out).
    let mut pairs = [(0u8, 0u8, 0u8); 8];
    let mut pair_len = 0usize;
    let mut cur: Option<(u8, u8, u8)> = None;
    let mut current_iface: Option<u8> = None;
    let mut current_class = 0u8;

    macro_rules! finish_data {
        () => {
            if let Some((num, bi, bo)) = cur.take() {
                if bi != 0 && bo != 0 && pair_len < pairs.len() {
                    pairs[pair_len] = (num, bi, bo);
                    pair_len += 1;
                }
            }
        };
    }

    let mut i = 0usize;
    while i + 2 <= cfg.len() {
        let len = cfg[i] as usize;
        if len < 2 || i + len > cfg.len() {
            break;
        }
        let desc = &cfg[i..i + len];
        match desc[1] {
            USB_DT_INTERFACE_ASSOCIATION if len >= 8 => {
                if desc[4] == USB_CLASS_CDC_COMM && desc[5] == CDC_SUBCLASS_ACM && desc[6] != 0xFF {
                    finish_data!();
                    comm_iface = None;
                    notify_ep = 0;
                    capabilities = AcmCapabilities::decode(0);
                    union_len = 0;
                    has_union = false;
                    pair_len = 0;
                    current_iface = None;
                    current_class = 0;
                }
            }
            0x04 if len >= 9 => {
                finish_data!();
                let (num, cls, sub, proto) = (desc[2], desc[5], desc[6], desc[7]);
                current_iface = Some(num);
                current_class = cls;
                if cls == USB_CLASS_CDC_COMM && sub == CDC_SUBCLASS_ACM && proto != 0xFF {
                    if comm_iface.is_none() {
                        comm_iface = Some(num);
                    }
                } else if cls == USB_CLASS_CDC_DATA {
                    cur = Some((num, 0, 0));
                }
            }
            0x24 if len >= 3 && current_iface == comm_iface && comm_iface.is_some() => {
                match desc[2] {
                    // ACM functional descriptor.
                    0x02 if len >= 4 => capabilities = AcmCapabilities::decode(desc[3]),
                    // Union: control iface must be our Comm.
                    0x06 if len >= 4 && Some(desc[3]) == comm_iface => {
                        has_union = true;
                        union_len = 0;
                        for &sub in &desc[4..] {
                            if union_len < union_subs.len() {
                                union_subs[union_len] = sub;
                                union_len += 1;
                            }
                        }
                    }
                    _ => {}
                }
            }
            0x05 if len >= 7 => {
                let (ep, xfer, is_in) = (desc[2], desc[3] & 0x03, desc[2] & 0x80 != 0);
                if current_class == USB_CLASS_CDC_DATA && xfer == 2 {
                    if let Some((_, bi, bo)) = &mut cur {
                        if is_in && *bi == 0 {
                            *bi = ep;
                        } else if !is_in && *bo == 0 {
                            *bo = ep;
                        }
                    }
                } else if current_iface == comm_iface
                    && comm_iface.is_some()
                    && xfer == 3
                    && is_in
                    && notify_ep == 0
                {
                    notify_ep = ep;
                }
            }
            _ => {}
        }
        i += len;
    }
    finish_data!();
    let comm_iface = comm_iface?;
    let picked = if has_union {
        union_subs[..union_len]
            .iter()
            .find_map(|sub| pairs[..pair_len].iter().find(|p| p.0 == *sub))?
    } else {
        pairs[..pair_len].first()?
    };
    Some(Function {
        config_value,
        comm_iface,
        data_iface: picked.0,
        bulk_in_ep: picked.1,
        bulk_out_ep: picked.2,
        notify_ep,
        capabilities,
    })
}

#[cfg(test)]
mod tests {
    extern crate alloc;
    use super::*;
    use alloc::vec::Vec;

    // Comm 0 (ACM, proto 1) + ACM caps + Union{0,1} + notify
    // 0x83; Data 1 bulk 0x81/0x02. Built-in fixture shape.
    #[rustfmt::skip]
    const CFG: &[u8] = &[
        9, 2, 0, 0, 2, 1, 0, 0x80, 0x32,
        9, 4, 0, 0, 1, 0x02, 0x02, 0x01, 0,
        5, 0x24, 0x00, 0x20, 0x01,
        4, 0x24, 0x02, 0x06,
        5, 0x24, 0x06, 0, 1,
        7, 5, 0x83, 3, 16, 0, 8,
        9, 4, 1, 0, 2, 0x0A, 0, 0, 0,
        7, 5, 0x81, 2, 64, 0, 0,
        7, 5, 0x02, 2, 64, 0, 0,
    ];

    #[test]
    fn find_function_accepts_acm() {
        let f = find_function(CFG).expect("acm function");
        assert_eq!((f.comm_iface, f.data_iface), (0, 1));
        assert_eq!(
            (f.bulk_in_ep, f.bulk_out_ep, f.notify_ep),
            (0x81, 0x02, 0x83)
        );
        assert!(f.capabilities.line_coding_state && f.capabilities.send_break);
        assert!(!f.capabilities.comm_feature);
    }

    #[test]
    fn rndis_protocol_is_not_acm() {
        let mut cfg: Vec<u8> = CFG.to_vec();
        cfg[9 + 7] = 0xFF; // Comm bInterfaceProtocol -> RNDIS
        assert!(find_function(&cfg).is_none());
    }

    #[test]
    fn union_fail_closed() {
        let mut cfg: Vec<u8> = CFG.to_vec();
        // Union subordinate 1 -> 7 (no such Data interface).
        let pos = cfg
            .windows(5)
            .position(|w| w == [5, 0x24, 0x06, 0, 1])
            .unwrap();
        cfg[pos + 4] = 7;
        assert!(find_function(&cfg).is_none());
    }

    #[test]
    fn line_coding_round_trip() {
        let coding = LineCoding::N_115200_8N1;
        assert_eq!(coding.encode(), [0x00, 0xC2, 0x01, 0x00, 0, 0, 8]);
        assert_eq!(LineCoding::decode(&coding.encode()), Some(coding));
        assert_eq!(LineCoding::decode(&[0; 6]), None);
        let mut bad = coding.encode();
        bad[6] = 9;
        assert_eq!(LineCoding::decode(&bad), None);
    }

    #[test]
    fn notification_decode() {
        let pkt = [0xA1, 0x20, 0, 0, 0, 0, 2, 0, 0x03, 0x00];
        match decode_notification(&pkt) {
            Some(Notification::SerialState(s)) => {
                assert!(s.rx_carrier && s.tx_carrier && !s.ring_signal);
            }
            other => panic!("unexpected {other:?}"),
        }
        assert_eq!(decode_notification(&pkt[..9]), None);
        assert_eq!(
            decode_notification(&[0xA1, 0x00, 1, 0, 0, 0, 0, 0]),
            Some(Notification::NetworkConnection { up: true })
        );
    }
}
