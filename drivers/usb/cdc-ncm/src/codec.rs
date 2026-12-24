// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! CDC-NCM wire codec, shared by the built-in driver
//! (`narf-drivers-usb::cdc_ncm`) and the loadable module.
//!
//! References (public-only): USB Network Control Model (NCM)
//! Specification 1.0 with Errata (USB-IF) §3.2 (NTB-16 framing),
//! §6.2 (class requests), §7.1 (NCM Functional Descriptor); USB CDC
//! 1.2 §5.2.3 (functional descriptors), §6.2.4
//! (`SET_ETHERNET_PACKET_FILTER`); USB ECM 1.2 §5.4 (Ethernet
//! Networking Functional Descriptor — NCM reuses its MAC-address
//! string slot). Linux `drivers/net/usb/cdc_ncm.c` is the related
//! implementation; no GPL source was copied.
//!
//! Everything here is fixed-buffer and allocation-free so the `.ko`
//! build links it unchanged: descriptor walk, NTB-parameter decode,
//! single-datagram NTB-16 build, NTB-16 datagram walk, iMACAddress
//! decode. The built-in driver's NTB-32/CRC negotiation and batched
//! TX stay in the facade; this codec is the common denominator both
//! builds must agree on byte-for-byte.

/// CDC Communications interface class.
pub const USB_CLASS_CDC_COMM: u8 = 0x02;
/// CDC Data interface class.
pub const USB_CLASS_CDC_DATA: u8 = 0x0A;
/// CDC subclass: Network Control Model.
pub const CDC_SUBCLASS_NCM: u8 = 0x0D;

// Class-specific request codes (NCM 1.0 §6.2).
pub const REQ_GET_NTB_PARAMETERS: u8 = 0x80;
pub const REQ_GET_NET_ADDRESS: u8 = 0x81;
pub const REQ_SET_NET_ADDRESS: u8 = 0x82;
pub const REQ_GET_NTB_FORMAT: u8 = 0x83;
pub const REQ_SET_NTB_FORMAT: u8 = 0x84;
pub const REQ_GET_NTB_INPUT_SIZE: u8 = 0x85;
pub const REQ_SET_NTB_INPUT_SIZE: u8 = 0x86;
pub const REQ_GET_MAX_DATAGRAM_SIZE: u8 = 0x87;
pub const REQ_SET_MAX_DATAGRAM_SIZE: u8 = 0x88;
pub const REQ_GET_CRC_MODE: u8 = 0x89;
pub const REQ_SET_CRC_MODE: u8 = 0x8A;
/// `SET_ETHERNET_PACKET_FILTER` (CDC 1.2 §6.2.4), wValue = bitmap.
pub const REQ_SET_PACKET_FILTER: u8 = 0x43;

// NTB signatures (NCM 1.0 §3.2.1 / §3.3).
/// `NTH16` signature — "NCMH" little-endian.
pub const NTH16_SIGNATURE: u32 = 0x484D_434E;
/// `NTH32` signature — "ncmh" little-endian.
pub const NTH32_SIGNATURE: u32 = 0x686D_636E;
/// `NDP16` signature — "NCM0" (no CRC).
pub const NDP16_SIGNATURE_NO_CRC: u32 = 0x304D_434E;
/// `NDP16` signature — "NCM1" (CRC).
pub const NDP16_SIGNATURE_CRC: u32 = 0x314D_434E;
/// `NDP32` signature — "ncm0" (no CRC).
pub const NDP32_SIGNATURE_NO_CRC: u32 = 0x306D_636E;
/// `NDP32` signature — "ncm1" (CRC).
pub const NDP32_SIGNATURE_CRC: u32 = 0x316D_636E;

/// Normal receive filter: DIRECTED | BROADCAST | MULTICAST
/// (CDC 1.2 §6.2.4 bits 2, 3, 4) — the built-in driver's
/// `PacketFilter::NORMAL` encoding.
pub const PACKET_FILTER_NORMAL: u16 = (1 << 2) | (1 << 3) | (1 << 4);

/// One bound NCM function's descriptor facts, in the built-in
/// acceptance rule's terms: first Comm interface with subclass NCM,
/// first CDC-Data interface carrying a complete bulk pair (last alt
/// setting wins within an interface number, the standard alt-0-empty
/// / alt-1-endpoints layout), the Comm interface's interrupt-IN
/// notification endpoint when present, and the functional
/// descriptors' negotiation inputs.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NcmFunction {
    pub config_value: u8,
    pub comm_iface: u8,
    pub data_iface: u8,
    /// Endpoint-bearing alt setting of `data_iface` (0 when the pair
    /// sits on alt 0 and no SET_INTERFACE is needed).
    pub data_alt: u8,
    pub bulk_in: u8,
    pub bulk_out: u8,
    /// Interrupt-IN notification endpoint address, 0 when absent.
    pub notif_in: u8,
    /// `bmNetworkCapabilities` (NCM 1.0 §7.1), 0 when the NCM
    /// functional descriptor is absent.
    pub capabilities: u8,
    /// iMACAddress string index, 0 when absent/none.
    pub mac_string_index: u8,
    /// `wMaxSegmentSize` from the Ethernet Networking descriptor,
    /// 0 when absent.
    pub max_segment_size: u16,
}

impl NcmFunction {
    /// Device supports `SET_ETHERNET_PACKET_FILTER` (cap bit 0).
    pub fn cap_packet_filter(&self) -> bool {
        self.capabilities & 0x01 != 0
    }
    /// Device supports `GET_NET_ADDRESS` (cap bit 1).
    pub fn cap_net_address(&self) -> bool {
        self.capabilities & 0x02 != 0
    }
}

/// Walk a configuration descriptor blob for an NCM function.
/// Returns `None` when no Comm/NCM interface or no complete bulk
/// pair exists — the module probe declines (`-ENODEV`) rather than
/// claiming a function it cannot drive.
pub fn parse_config(cfg: &[u8]) -> Option<NcmFunction> {
    let &[_, 0x02, _, _, _, config_value, ..] = cfg else {
        return None;
    };
    let mut comm_iface: Option<u8> = None;
    let mut capabilities = 0u8;
    let mut mac_string_index = 0u8;
    let mut max_segment_size = 0u16;
    let mut notif_in = 0u8;
    // Current interface context while walking.
    let mut cur_num = 0u8;
    let mut cur_alt = 0u8;
    let mut cur_class = 0u8;
    let mut in_comm = false;
    // Data-interface candidates: (num, alt, bulk_in, bulk_out).
    // Fixed table; composite devices with more data interfaces than
    // this keep the first ones, which is where the built-in rule
    // (first complete pair) looks anyway.
    let mut datas: [(u8, u8, u8, u8); 4] = [(0, 0, 0, 0); 4];
    let mut n_datas = 0usize;
    let mut cur_data: Option<usize> = None;

    let mut rest = cfg;
    while let Some(&len) = rest.first() {
        let len = usize::from(len);
        if len < 2 {
            break;
        }
        let Some((d, tail)) = rest.split_at_checked(len) else {
            break;
        };
        match d {
            [_, 0x04, num, alt, _, class, subclass, ..] if len >= 9 => {
                cur_num = *num;
                cur_alt = *alt;
                cur_class = *class;
                in_comm = false;
                cur_data = None;
                if *class == USB_CLASS_CDC_COMM && *subclass == CDC_SUBCLASS_NCM {
                    if comm_iface.is_none() {
                        comm_iface = Some(*num);
                    }
                    in_comm = comm_iface == Some(*num);
                } else if *class == USB_CLASS_CDC_DATA {
                    // Last alt setting wins: reset the pair.
                    let mut slot = None;
                    for (i, e) in datas.iter_mut().enumerate().take(n_datas) {
                        if e.0 == *num {
                            *e = (*num, *alt, 0, 0);
                            slot = Some(i);
                            break;
                        }
                    }
                    if slot.is_none() && n_datas < datas.len() {
                        datas[n_datas] = (*num, *alt, 0, 0);
                        slot = Some(n_datas);
                        n_datas += 1;
                    }
                    cur_data = slot;
                }
            }
            [_, 0x24, subtype, ..] if in_comm && len >= 3 => match subtype {
                // NCM functional descriptor (§7.1): capabilities at 5.
                0x1A if len >= 6 => capabilities = d[5],
                // Ethernet Networking (§5.4): iMAC at 3, segment at 8.
                0x0F if len >= 13 => {
                    mac_string_index = d[3];
                    max_segment_size = u16::from_le_bytes([d[8], d[9]]);
                }
                _ => {}
            },
            &[_, 0x05, address, attributes, ..] if len >= 7 => {
                if attributes & 0x03 == 2 {
                    if let Some(i) = cur_data {
                        if address & 0x80 != 0 && datas[i].2 == 0 {
                            datas[i].2 = address;
                        } else if address & 0x80 == 0 && datas[i].3 == 0 {
                            datas[i].3 = address;
                        }
                    }
                } else if attributes & 0x03 == 3
                    && address & 0x80 != 0
                    && Some(cur_num) == comm_iface
                    && cur_class == USB_CLASS_CDC_COMM
                    && notif_in == 0
                {
                    notif_in = address;
                }
                let _ = cur_alt;
            }
            _ => {}
        }
        rest = tail;
    }
    let comm_iface = comm_iface?;
    let &(data_iface, data_alt, bulk_in, bulk_out) =
        datas.iter().take(n_datas).find(|e| e.2 != 0 && e.3 != 0)?;
    Some(NcmFunction {
        config_value,
        comm_iface,
        data_iface,
        data_alt,
        bulk_in,
        bulk_out,
        notif_in,
        capabilities,
        mac_string_index,
        max_segment_size,
    })
}

/// Decoded `GET_NTB_PARAMETERS` response (NCM 1.0 §6.2.1, 28 bytes).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NtbParameters {
    pub formats_supported: u16,
    pub ntb_in_max_size: u32,
    pub ntb_out_max_size: u32,
    pub ntb_out_max_datagrams: u16,
}

impl NtbParameters {
    pub const WIRE_LEN: usize = 28;

    pub fn decode(buf: &[u8]) -> Option<Self> {
        if buf.len() < Self::WIRE_LEN {
            return None;
        }
        let wlen = u16::from_le_bytes([buf[0], buf[1]]) as usize;
        if wlen < Self::WIRE_LEN {
            return None;
        }
        Some(Self {
            formats_supported: u16::from_le_bytes([buf[2], buf[3]]),
            ntb_in_max_size: u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]),
            ntb_out_max_size: u32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]),
            ntb_out_max_datagrams: u16::from_le_bytes([buf[26], buf[27]]),
        })
    }

    /// NTB-16 is format bit 0; a device not offering it cannot be
    /// driven by the module's NTB-16 datapath.
    pub fn supports_ntb16(&self) -> bool {
        self.formats_supported & 0x01 != 0
    }
}

/// A station address is usable when it is neither unprogrammed
/// (all-zero / all-ones) nor a multicast address. Same rule as the
/// built-in driver; a module never invents an address.
pub fn is_valid_station_address(mac: &[u8; 6]) -> bool {
    !mac.iter().all(|&b| b == 0) && !mac.iter().all(|&b| b == 0xFF) && mac[0] & 1 == 0
}

/// Decode an iMACAddress string descriptor (bLength, type 0x03,
/// UTF-16LE hex digits) into a station address.
pub fn parse_mac_string_descriptor(desc: &[u8]) -> Option<[u8; 6]> {
    if desc.len() < 2 || desc[1] != 0x03 {
        return None;
    }
    let total = (desc[0] as usize).min(desc.len());
    let body = desc.get(2..total)?;
    if body.len() < 24 || body.len() % 2 != 0 {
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

/// Bytes a single-datagram NTB-16 occupies around its frame:
/// NTH16 (12) + NDP16 header (8) + one entry (4) + terminator (4).
pub const NTB16_OVERHEAD: usize = 12 + 8 + 4 + 4;

/// Build a single-datagram NTB-16 (no CRC) carrying `frame` into
/// `out`; returns the NTB length, or `None` when it does not fit.
/// Layout mirrors the built-in `build_ntb16`: datagram first, then
/// the NDP16 with one entry and the zero terminator.
pub fn build_ntb16_single(sequence: u16, frame: &[u8], out: &mut [u8]) -> Option<usize> {
    let total = NTB16_OVERHEAD.checked_add(frame.len())?;
    if total > out.len() || total > u16::MAX as usize {
        return None;
    }
    let ndp_offset = 12 + frame.len();
    out[0..4].copy_from_slice(&NTH16_SIGNATURE.to_le_bytes());
    out[4..6].copy_from_slice(&12u16.to_le_bytes());
    out[6..8].copy_from_slice(&sequence.to_le_bytes());
    out[8..10].copy_from_slice(&(total as u16).to_le_bytes());
    out[10..12].copy_from_slice(&(ndp_offset as u16).to_le_bytes());
    out[12..12 + frame.len()].copy_from_slice(frame);
    let ndp = &mut out[ndp_offset..total];
    ndp[0..4].copy_from_slice(&NDP16_SIGNATURE_NO_CRC.to_le_bytes());
    ndp[4..6].copy_from_slice(&16u16.to_le_bytes());
    ndp[6..8].copy_from_slice(&0u16.to_le_bytes()); // next NDP: none
    ndp[8..10].copy_from_slice(&12u16.to_le_bytes()); // datagram offset
    ndp[10..12].copy_from_slice(&(frame.len() as u16).to_le_bytes());
    ndp[12..16].copy_from_slice(&[0, 0, 0, 0]); // terminator
    Some(total)
}

/// Walk an NTB-16's datagrams, calling `f` per Ethernet frame.
/// Returns `(delivered, dropped)`: entries pointing outside the
/// block, empty entries past the terminator, and CRC-signed NDPs
/// (this datapath never negotiates CRC, so a CRC NDP is a device
/// speaking a format we did not agree) count as dropped, never
/// delivered. A bad NTH signature/length yields `(0, 1)`.
pub fn for_each_datagram16(ntb: &[u8], f: &mut dyn FnMut(&[u8])) -> (usize, usize) {
    if ntb.len() < 12 {
        return (0, 1);
    }
    let sig = u32::from_le_bytes([ntb[0], ntb[1], ntb[2], ntb[3]]);
    let header_len = u16::from_le_bytes([ntb[4], ntb[5]]) as usize;
    let block_len = u16::from_le_bytes([ntb[8], ntb[9]]) as usize;
    let mut ndp_offset = u16::from_le_bytes([ntb[10], ntb[11]]) as usize;
    if sig != NTH16_SIGNATURE || header_len != 12 || block_len > ntb.len() || block_len < 12 {
        return (0, 1);
    }
    let block = &ntb[..block_len];
    let (mut delivered, mut dropped) = (0usize, 0usize);
    // Bounded NDP chain walk: each NDP must strictly advance.
    let mut hops = 0usize;
    while ndp_offset != 0 {
        hops += 1;
        if hops > 16 || ndp_offset + 8 > block.len() {
            dropped += 1;
            break;
        }
        let ndp = &block[ndp_offset..];
        let ndp_sig = u32::from_le_bytes([ndp[0], ndp[1], ndp[2], ndp[3]]);
        let ndp_len = u16::from_le_bytes([ndp[4], ndp[5]]) as usize;
        let next = u16::from_le_bytes([ndp[6], ndp[7]]) as usize;
        if ndp_sig != NDP16_SIGNATURE_NO_CRC || ndp_len < 8 || ndp_offset + ndp_len > block.len() {
            dropped += 1;
            break;
        }
        let entries = (ndp_len - 8) / 4;
        for i in 0..entries {
            let e = &ndp[8 + i * 4..8 + i * 4 + 4];
            let off = u16::from_le_bytes([e[0], e[1]]) as usize;
            let len = u16::from_le_bytes([e[2], e[3]]) as usize;
            if off == 0 && len == 0 {
                break; // terminator
            }
            match block.get(off..off.saturating_add(len)) {
                Some(frame) if len >= 14 => {
                    f(frame);
                    delivered += 1;
                }
                _ => dropped += 1,
            }
        }
        if next != 0 && next <= ndp_offset {
            dropped += 1;
            break;
        }
        ndp_offset = next;
    }
    (delivered, dropped)
}

/// CDC §6.3 notification decode, the subset NCM devices send:
/// `NETWORK_CONNECTION` (0x00, wValue = link up) and
/// `CONNECTION_SPEED_CHANGE` (0x0A). Returns `(code, wValue)`.
pub fn decode_notification(packet: &[u8]) -> Option<(u8, u16)> {
    if packet.len() < 8 || packet[0] != 0xA1 {
        return None;
    }
    Some((packet[1], u16::from_le_bytes([packet[2], packet[3]])))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn modelled_cfg() -> [u8; 9 + 9 + 6 + 13 + 7 + 9 + 9 + 7 + 7] {
        let mut c = [0u8; 76];
        // Config header.
        c[0..9].copy_from_slice(&[9, 0x02, 76, 0, 2, 1, 0, 0x80, 50]);
        // Comm interface 0, class 02 subclass 0D, 1 endpoint.
        c[9..18].copy_from_slice(&[9, 0x04, 0, 0, 1, 0x02, 0x0D, 0, 0]);
        // NCM functional descriptor, caps = filter|net-address.
        c[18..24].copy_from_slice(&[6, 0x24, 0x1A, 0x00, 0x01, 0x03]);
        // Ethernet Networking: iMAC=5, wMaxSegmentSize=1514.
        c[24..37].copy_from_slice(&[13, 0x24, 0x0F, 5, 0, 0, 0, 0, 0xEA, 0x05, 0, 0, 0]);
        // Interrupt-IN notification endpoint 0x81.
        c[37..44].copy_from_slice(&[7, 0x05, 0x81, 0x03, 16, 0, 8]);
        // Data interface 1 alt 0, no endpoints.
        c[44..53].copy_from_slice(&[9, 0x04, 1, 0, 0, 0x0A, 0, 0, 0]);
        // Data interface 1 alt 1, bulk pair 0x82/0x01.
        c[53..62].copy_from_slice(&[9, 0x04, 1, 1, 2, 0x0A, 0, 0, 0]);
        c[62..69].copy_from_slice(&[7, 0x05, 0x82, 0x02, 0, 2, 0]);
        c[69..76].copy_from_slice(&[7, 0x05, 0x01, 0x02, 0, 2, 0]);
        c
    }

    #[test]
    fn parse_modelled_function() {
        let f = parse_config(&modelled_cfg()).expect("ncm function");
        assert_eq!(f.comm_iface, 0);
        assert_eq!(f.data_iface, 1);
        assert_eq!(f.data_alt, 1);
        assert_eq!((f.bulk_in, f.bulk_out, f.notif_in), (0x82, 0x01, 0x81));
        assert!(f.cap_packet_filter() && f.cap_net_address());
        assert_eq!(f.mac_string_index, 5);
        assert_eq!(f.max_segment_size, 1514);
    }

    #[test]
    fn rejects_ecm_and_acm() {
        let mut c = modelled_cfg();
        c[15] = 0x06; // ECM subclass
        assert!(parse_config(&c).is_none());
        c[15] = 0x02; // ACM subclass
        assert!(parse_config(&c).is_none());
    }

    #[test]
    fn ntb16_roundtrip() {
        let frame = [0xAAu8; 60];
        let mut buf = [0u8; 256];
        let n = build_ntb16_single(7, &frame, &mut buf).expect("fits");
        assert_eq!(n, NTB16_OVERHEAD + 60);
        let mut got = 0usize;
        let (delivered, dropped) = for_each_datagram16(&buf[..n], &mut |f| {
            assert_eq!(f, &frame);
            got += 1;
        });
        assert_eq!((delivered, dropped, got), (1, 0, 1));
    }

    #[test]
    fn ntb16_rejects_garbage() {
        let mut buf = [0u8; 64];
        assert_eq!(for_each_datagram16(&buf, &mut |_| {}), (0, 1));
        buf[0..4].copy_from_slice(&NTH16_SIGNATURE.to_le_bytes());
        buf[4..6].copy_from_slice(&12u16.to_le_bytes());
        buf[8..10].copy_from_slice(&64u16.to_le_bytes());
        buf[10..12].copy_from_slice(&12u16.to_le_bytes());
        // CRC-signed NDP: dropped, not delivered.
        buf[12..16].copy_from_slice(&NDP16_SIGNATURE_CRC.to_le_bytes());
        buf[16..18].copy_from_slice(&16u16.to_le_bytes());
        assert_eq!(for_each_datagram16(&buf, &mut |_| {}), (0, 1));
    }

    #[test]
    fn parameters_and_mac_string() {
        let mut raw = [0u8; 28];
        raw[0..2].copy_from_slice(&28u16.to_le_bytes());
        raw[2..4].copy_from_slice(&1u16.to_le_bytes());
        raw[4..8].copy_from_slice(&16384u32.to_le_bytes());
        raw[16..20].copy_from_slice(&32768u32.to_le_bytes());
        let p = NtbParameters::decode(&raw).expect("params");
        assert!(p.supports_ntb16());
        assert_eq!(p.ntb_out_max_size, 32768);

        // "001A2B3C4D5E" as a string descriptor.
        let mut desc = [0u8; 26];
        desc[0] = 26;
        desc[1] = 0x03;
        for (i, ch) in b"001A2B3C4D5E".iter().enumerate() {
            desc[2 + i * 2] = *ch;
        }
        assert_eq!(
            parse_mac_string_descriptor(&desc),
            Some([0x00, 0x1A, 0x2B, 0x3C, 0x4D, 0x5E])
        );
        assert!(!is_valid_station_address(&[0; 6]));
        assert!(!is_valid_station_address(&[0x01, 0, 0, 0, 0, 1]));
    }

    #[test]
    fn notification_decode() {
        let pkt = [0xA1, 0x00, 1, 0, 0, 0, 0, 0];
        assert_eq!(decode_notification(&pkt), Some((0x00, 1)));
        assert_eq!(decode_notification(&[0x21, 0, 0, 0]), None);
    }
}
