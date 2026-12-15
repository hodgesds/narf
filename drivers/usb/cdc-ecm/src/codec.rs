// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! USB CDC-ECM wire codec, shared by both builds.
//!
//! Pure fixed-buffer parsing/encoding, no I/O and no allocation: the
//! built-in driver (`narf-drivers-usb`'s `cdc_ecm`) and the loadable
//! `.ko` (`crate::module_probe`) accept exactly the same functions
//! and program exactly the same values. The acceptance rule mirrors
//! the built-in bind (`try_bind_ecm_already_addressed`): a CDC-Comm
//! interface with subclass ECM (0x06), an Ethernet Networking
//! functional descriptor (it carries the iMACAddress index — ECM's
//! only station-address source; there is no `GET_NET_ADDRESS`), and
//! a CDC-Data bulk pair selected Union-authoritatively with the
//! first-complete-pair-after-Comm fallback. Within one Data
//! interface number the last alt setting wins its pair (alt 0 has
//! no endpoints, alt 1 carries the bulk pair).
//!
//! References (public): USB ECM Specification 1.2 §5.4/§6.2; USB
//! CDC 1.2 §5.2.3 (functional descriptors), §6.2.4
//! (`SET_ETHERNET_PACKET_FILTER`), §6.3 (notifications). Linux
//! equivalent: `drivers/net/usb/cdc_ether.c`.

/// CDC-Comm interface class (CDC 1.2 §4.3).
pub const USB_CLASS_CDC_COMM: u8 = 0x02;
/// CDC-Data interface class.
pub const USB_CLASS_CDC_DATA: u8 = 0x0A;
/// CDC-Comm subclass ECM (ENCM), CDC 1.2 §4.3. NCM is 0x0D and
/// must never match here.
pub const CDC_SUBCLASS_ENCM: u8 = 0x06;
/// `SET_ETHERNET_PACKET_FILTER` (CDC 1.2 §6.2.4), class request,
/// `wIndex` = Comm interface, `wValue` = filter bitmap.
pub const REQ_SET_ETHERNET_PACKET_FILTER: u8 = 0x43;
/// Packet-filter bitmap: DIRECTED (bit 2) + BROADCAST (bit 3) +
/// MULTICAST (bit 4) — the built-in `PacketFilter::NORMAL`.
pub const PACKET_FILTER_NORMAL: u16 = (1 << 2) | (1 << 3) | (1 << 4);
/// `NETWORK_CONNECTION` notification (CDC 1.2 §6.3).
pub const NOTIFICATION_NETWORK_CONNECTION: u8 = 0x00;
/// `RESPONSE_AVAILABLE` notification.
pub const NOTIFICATION_RESPONSE_AVAILABLE: u8 = 0x01;
/// `CONNECTION_SPEED_CHANGE` notification.
pub const NOTIFICATION_CONNECTION_SPEED_CHANGE: u8 = 0x0A;

/// Functional-descriptor subtype: Union (CDC 1.2 §5.2.3.2).
const SUBTYPE_UNION: u8 = 0x06;
/// Functional-descriptor subtype: Ethernet Networking (ECM 1.2 §5.4).
const SUBTYPE_ETHERNET_NETWORKING: u8 = 0x0F;

/// One accepted ECM function from a configuration descriptor blob.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Function {
    pub config_value: u8,
    pub comm_iface: u8,
    pub data_iface: u8,
    /// Endpoint-bearing alt setting of the Data interface.
    pub data_alt: u8,
    /// Notification interrupt-IN endpoint address, 0 when absent
    /// (not fatal: the datapath works without link updates).
    pub notify_ep: u8,
    pub bulk_in_ep: u8,
    pub bulk_out_ep: u8,
    /// iMACAddress string index from the Ethernet Networking
    /// descriptor.
    pub mac_string_index: u8,
    /// `wMaxSegmentSize` (0 = device reported no cap).
    pub max_segment_size: u16,
}

#[derive(Copy, Clone, Debug, Default)]
struct DataPair {
    num: u8,
    alt: u8,
    bulk_in: u8,
    bulk_out: u8,
}

/// Walk `cfg` for an ECM function under the built-in acceptance
/// rule (see module docs). `None` = not an ECM function this
/// driver binds (wrong subclass, no Ethernet Networking
/// descriptor, or no complete bulk pair).
pub fn find_function(cfg: &[u8]) -> Option<Function> {
    let config_value = if cfg.len() >= 9 && cfg[1] == 0x02 {
        cfg[5]
    } else {
        1
    };
    // Pass 1: Comm interface + its functional descriptors +
    // notification endpoint.
    let mut comm_iface: Option<u8> = None;
    let mut in_comm = false;
    let mut union_subs = [0u8; 8];
    let mut union_len = 0usize;
    let mut eth: Option<(u8, u16)> = None;
    let mut notify_ep = 0u8;
    let mut i = 0usize;
    while i + 2 <= cfg.len() {
        let len = cfg[i] as usize;
        if len < 2 || i + len > cfg.len() {
            break;
        }
        let desc = &cfg[i..i + len];
        match desc[1] {
            0x04 if len >= 9 => {
                if comm_iface.is_none()
                    && desc[5] == USB_CLASS_CDC_COMM
                    && desc[6] == CDC_SUBCLASS_ENCM
                {
                    comm_iface = Some(desc[2]);
                }
                in_comm = Some(desc[2]) == comm_iface;
            }
            0x24 if in_comm && len >= 3 => match desc[2] {
                SUBTYPE_UNION if union_len == 0 && len >= 4 => {
                    for &sub in &desc[4..] {
                        if union_len < union_subs.len() {
                            union_subs[union_len] = sub;
                            union_len += 1;
                        }
                    }
                }
                SUBTYPE_ETHERNET_NETWORKING if eth.is_none() && len >= 13 => {
                    eth = Some((desc[3], u16::from_le_bytes([desc[8], desc[9]])));
                }
                _ => {}
            },
            0x05 if in_comm && len >= 7 => {
                // Interrupt-IN: direction bit + transfer type 3.
                if desc[2] & 0x80 != 0 && desc[3] & 0x03 == 3 && notify_ep == 0 {
                    notify_ep = desc[2];
                }
            }
            _ => {}
        }
        i += len;
    }
    let comm_iface = comm_iface?;
    let (mac_string_index, max_segment_size) = eth?;

    // Pass 2: Data bulk pairs after the Comm interface; last alt
    // setting of a number wins its pair.
    let mut datas = [DataPair::default(); 8];
    let mut data_len = 0usize;
    let mut seen_comm = false;
    let mut current: Option<usize> = None;
    let mut i = 0usize;
    while i + 2 <= cfg.len() {
        let len = cfg[i] as usize;
        if len < 2 || i + len > cfg.len() {
            break;
        }
        let desc = &cfg[i..i + len];
        match desc[1] {
            0x04 if len >= 9 => {
                let num = desc[2];
                if num == comm_iface {
                    seen_comm = true;
                    current = None;
                } else if seen_comm && desc[5] == USB_CLASS_CDC_DATA {
                    match datas[..data_len].iter().position(|d| d.num == num) {
                        Some(idx) => {
                            datas[idx].alt = desc[3];
                            datas[idx].bulk_in = 0;
                            datas[idx].bulk_out = 0;
                            current = Some(idx);
                        }
                        None if data_len < datas.len() => {
                            datas[data_len] = DataPair {
                                num,
                                alt: desc[3],
                                bulk_in: 0,
                                bulk_out: 0,
                            };
                            current = Some(data_len);
                            data_len += 1;
                        }
                        None => current = None,
                    }
                } else {
                    current = None;
                }
            }
            0x05 if len >= 7 && desc[3] & 0x03 == 2 => {
                if let Some(idx) = current {
                    if desc[2] & 0x80 != 0 {
                        datas[idx].bulk_in = desc[2];
                    } else {
                        datas[idx].bulk_out = desc[2];
                    }
                }
            }
            _ => {}
        }
        i += len;
    }
    let complete = |d: &DataPair| d.bulk_in != 0 && d.bulk_out != 0;
    let picked = union_subs[..union_len]
        .iter()
        .filter_map(|sub| {
            datas[..data_len]
                .iter()
                .find(|d| d.num == *sub && complete(d))
        })
        .next()
        .or_else(|| datas[..data_len].iter().find(|d| complete(d)))?;
    Some(Function {
        config_value,
        comm_iface,
        data_iface: picked.num,
        data_alt: picked.alt,
        notify_ep,
        bulk_in_ep: picked.bulk_in,
        bulk_out_ep: picked.bulk_out,
        mac_string_index,
        max_segment_size,
    })
}

/// Decoded CDC §6.3 notification (8-byte header + payload).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Notification {
    NetworkConnection { up: bool },
    ResponseAvailable,
    ConnectionSpeedChange { downlink_bps: u32, uplink_bps: u32 },
    Unknown { code: u8, value: u16, index: u16 },
}

/// Decode one notification packet. `None` when truncated (short
/// header, or a speed-change payload shorter than 8 bytes).
pub fn decode_notification(packet: &[u8]) -> Option<Notification> {
    if packet.len() < 8 {
        return None;
    }
    let code = packet[1];
    let value = u16::from_le_bytes([packet[2], packet[3]]);
    let index = u16::from_le_bytes([packet[4], packet[5]]);
    let data_len = u16::from_le_bytes([packet[6], packet[7]]) as usize;
    if packet.len() < 8 + data_len {
        return None;
    }
    Some(match code {
        NOTIFICATION_NETWORK_CONNECTION => Notification::NetworkConnection { up: value & 1 != 0 },
        NOTIFICATION_RESPONSE_AVAILABLE => Notification::ResponseAvailable,
        NOTIFICATION_CONNECTION_SPEED_CHANGE => {
            if data_len < 8 || packet.len() < 16 {
                return None;
            }
            Notification::ConnectionSpeedChange {
                downlink_bps: u32::from_le_bytes([packet[8], packet[9], packet[10], packet[11]]),
                uplink_bps: u32::from_le_bytes([packet[12], packet[13], packet[14], packet[15]]),
            }
        }
        _ => Notification::Unknown { code, value, index },
    })
}

/// A station address is usable when neither unprogrammed
/// (all-zero / all-ones) nor multicast.
pub fn is_valid_station_address(mac: &[u8; 6]) -> bool {
    !mac.iter().all(|&b| b == 0) && !mac.iter().all(|&b| b == 0xFF) && mac[0] & 1 == 0
}

/// Decode an iMACAddress string descriptor (bLength, type 0x03,
/// UTF-16LE hex digits "001A2B3C4D5E") into a station address.
pub fn parse_mac_string_descriptor(desc: &[u8]) -> Option<[u8; 6]> {
    if desc.len() < 2 || desc[1] != 0x03 {
        return None;
    }
    let total = (desc[0] as usize).min(desc.len());
    let body = desc.get(2..total)?;
    if body.len() < 24 || !body.len().is_multiple_of(2) {
        return None;
    }
    let mut mac = [0u8; 6];
    for nib in 0..12usize {
        let lo = body[nib * 2];
        if body[nib * 2 + 1] != 0 {
            return None;
        }
        let v = match lo {
            b'0'..=b'9' => lo - b'0',
            b'a'..=b'f' => lo - b'a' + 10,
            b'A'..=b'F' => lo - b'A' + 10,
            _ => return None,
        };
        if nib % 2 == 0 {
            mac[nib / 2] = v << 4;
        } else {
            mac[nib / 2] |= v;
        }
    }
    is_valid_station_address(&mac).then_some(mac)
}

/// TX cap rule: a frame over `wMaxSegmentSize` is rejected, never
/// truncated; a zero cap means no limit. ECM frames go on the
/// wire verbatim — no framing, no FCS.
pub fn tx_frame_ok(frame_len: usize, max_segment_size: u16) -> bool {
    max_segment_size == 0 || frame_len <= max_segment_size as usize
}

/// RX buffer size for a reported cap: clamped to [1518, 65535],
/// 16 KiB when the device reported no cap.
pub fn rx_buf_len(max_segment_size: u32) -> usize {
    if max_segment_size == 0 {
        16384
    } else {
        (max_segment_size as usize).clamp(1518, 65535)
    }
}

#[cfg(test)]
mod tests {
    extern crate alloc;
    use super::*;
    use alloc::vec;

    // Modelled ECM config: Comm 0 (ECM) + Union{0,1} + Ethernet
    // Networking (iMAC 5, maxseg 1514) + notify 0x83; Data 1
    // alt 0 (none) / alt 1 (bulk 0x81/0x02). Same fixture shape
    // as the built-in cdc_ecm kernel tests.
    #[rustfmt::skip]
    const CFG: &[u8] = &[
        9, 2, 0, 0, 2, 1, 0, 0x80, 0x32,
        9, 4, 0, 0, 1, 0x02, 0x06, 0, 0,
        5, 0x24, 0x00, 0x20, 0x01,
        5, 0x24, 0x06, 0, 1,
        13, 0x24, 0x0F, 5, 0, 0, 0, 0, 0xEA, 0x05, 0, 0, 0,
        7, 5, 0x83, 3, 16, 0, 8,
        9, 4, 1, 0, 0, 0x0A, 0, 0, 0,
        9, 4, 1, 1, 2, 0x0A, 0, 0, 0,
        7, 5, 0x81, 2, 64, 0, 0,
        7, 5, 0x02, 2, 64, 0, 0,
    ];

    #[test]
    fn find_function_accepts_modelled_ecm() {
        let f = find_function(CFG).expect("ecm function");
        assert_eq!(f.config_value, 1);
        assert_eq!(f.comm_iface, 0);
        assert_eq!(f.data_iface, 1);
        assert_eq!(f.data_alt, 1);
        assert_eq!(f.notify_ep, 0x83);
        assert_eq!(f.bulk_in_ep, 0x81);
        assert_eq!(f.bulk_out_ep, 0x02);
        assert_eq!(f.mac_string_index, 5);
        assert_eq!(f.max_segment_size, 1514);
    }

    #[test]
    fn ncm_subclass_is_not_ecm() {
        let mut cfg = CFG.to_vec();
        cfg[9 + 6] = 0x0D; // Comm subclass -> NCM
        assert!(find_function(&cfg).is_none());
    }

    #[test]
    fn union_selection_beats_descriptor_order() {
        // Data 2 first in blob, Union names Data 1: 1 must win.
        #[rustfmt::skip]
        let cfg: &[u8] = &[
            9, 2, 0, 0, 3, 1, 0, 0x80, 0x32,
            9, 4, 0, 0, 0, 0x02, 0x06, 0, 0,
            5, 0x24, 0x06, 0, 1,
            13, 0x24, 0x0F, 5, 0, 0, 0, 0, 0xEA, 0x05, 0, 0, 0,
            9, 4, 2, 1, 2, 0x0A, 0, 0, 0,
            7, 5, 0x82, 2, 64, 0, 0,
            7, 5, 0x03, 2, 64, 0, 0,
            9, 4, 1, 1, 2, 0x0A, 0, 0, 0,
            7, 5, 0x81, 2, 64, 0, 0,
            7, 5, 0x02, 2, 64, 0, 0,
        ];
        let f = find_function(cfg).expect("ecm function");
        assert_eq!((f.data_iface, f.bulk_in_ep, f.bulk_out_ep), (1, 0x81, 0x02));
        // Without the Union, first complete pair after Comm wins.
        let mut no_union = cfg.to_vec();
        no_union.drain(18..23);
        let f = find_function(&no_union).expect("ecm function");
        assert_eq!((f.data_iface, f.bulk_in_ep), (2, 0x82));
    }

    #[test]
    fn missing_ethernet_descriptor_refuses() {
        // No Ethernet Networking descriptor -> no MAC source.
        let mut cfg = CFG.to_vec();
        cfg.drain(23..36);
        assert!(find_function(&cfg).is_none());
    }

    #[test]
    fn notification_decode() {
        let up = [0xA1, 0x00, 1, 0, 0, 0, 0, 0];
        assert_eq!(
            decode_notification(&up),
            Some(Notification::NetworkConnection { up: true })
        );
        let mut speed = [0u8; 16];
        speed[0] = 0xA1;
        speed[1] = 0x0A;
        speed[6] = 8;
        speed[8..12].copy_from_slice(&1_000_000_000u32.to_le_bytes());
        speed[12..16].copy_from_slice(&100_000_000u32.to_le_bytes());
        assert_eq!(
            decode_notification(&speed),
            Some(Notification::ConnectionSpeedChange {
                downlink_bps: 1_000_000_000,
                uplink_bps: 100_000_000,
            })
        );
        assert_eq!(decode_notification(&speed[..10]), None);
        assert_eq!(decode_notification(&[0xA1, 0x00]), None);
    }

    #[test]
    fn mac_string_and_frame_rules() {
        let mut desc = vec![26u8, 0x03];
        for c in "001A2B3C4D5E".bytes() {
            desc.push(c);
            desc.push(0);
        }
        assert_eq!(
            parse_mac_string_descriptor(&desc),
            Some([0x00, 0x1A, 0x2B, 0x3C, 0x4D, 0x5E])
        );
        assert!(!is_valid_station_address(&[0x01, 0, 0, 0, 0, 1]));
        assert!(tx_frame_ok(1514, 1514));
        assert!(!tx_frame_ok(1515, 1514));
        assert!(tx_frame_ok(9000, 0));
        assert_eq!(rx_buf_len(0), 16384);
        assert_eq!(rx_buf_len(1514), 1518);
        assert_eq!(PACKET_FILTER_NORMAL, 0b1_1100);
    }
}
