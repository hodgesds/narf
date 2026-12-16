// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! RNDIS wire codec, shared by the built-in driver
//! (`narf-drivers-usb::rndis`) and the loadable module.
//!
//! References (public-only): Remote NDIS Specification 1.0/1.1 and
//! [MS-RNDIS] (Microsoft) §2.2.9 (`INITIALIZE_CMPLT`, Medium MUST be
//! 802.3), §2.2.14 (multipacket messages); USB CDC 1.2 §6.2
//! (encapsulated commands), §6.3 (notifications). Linux
//! `drivers/net/usb/rndis_host.c` is the related implementation; no
//! GPL source was copied.
//!
//! Fixed-buffer and allocation-free so the `.ko` build links it
//! unchanged. The one rule that bites: every variable-length buffer
//! offset is measured from the start of the field holding it, not
//! from the message start (PACKET_MSG `DataOffset` 36 at byte 8 →
//! payload at 44).

/// CDC Communications class (classic RNDIS triple).
pub const USB_CLASS_CDC_COMM: u8 = 0x02;
/// CDC Data class.
pub const USB_CLASS_CDC_DATA: u8 = 0x0A;
/// bmRequestType: class IN to interface.
pub const RT_DEV_TO_HOST_CLASS_IFACE: u8 = 0xA1;
/// bmRequestType: class OUT to interface.
pub const RT_HOST_TO_DEV_CLASS_IFACE: u8 = 0x21;
/// `SEND_ENCAPSULATED_COMMAND` (CDC 1.2 §6.2).
pub const REQ_SEND_ENCAPSULATED_COMMAND: u8 = 0x00;
/// `GET_ENCAPSULATED_RESPONSE` (CDC 1.2 §6.2).
pub const REQ_GET_ENCAPSULATED_RESPONSE: u8 = 0x01;

pub const RNDIS_MAJOR_VERSION: u32 = 1;
pub const RNDIS_MINOR_VERSION: u32 = 0;

pub const MSG_PACKET: u32 = 0x0000_0001;
pub const MSG_INITIALIZE: u32 = 0x0000_0002;
pub const MSG_HALT: u32 = 0x0000_0003;
pub const MSG_QUERY: u32 = 0x0000_0004;
pub const MSG_SET: u32 = 0x0000_0005;
pub const MSG_RESET: u32 = 0x0000_0006;
pub const MSG_INDICATE_STATUS: u32 = 0x0000_0007;
pub const MSG_KEEPALIVE: u32 = 0x0000_0008;

pub const CMPLT_INITIALIZE: u32 = 0x8000_0002;
pub const CMPLT_QUERY: u32 = 0x8000_0004;
pub const CMPLT_SET: u32 = 0x8000_0005;
pub const CMPLT_RESET: u32 = 0x8000_0006;
pub const CMPLT_KEEPALIVE: u32 = 0x8000_0008;

pub const STATUS_SUCCESS: u32 = 0x0000_0000;
pub const STATUS_FAILURE: u32 = 0xC000_0001;
pub const STATUS_INVALID_DATA: u32 = 0xC001_0015;
pub const STATUS_NOT_SUPPORTED: u32 = 0xC000_00BB;
pub const STATUS_MEDIA_CONNECT: u32 = 0x4001_000B;
pub const STATUS_MEDIA_DISCONNECT: u32 = 0x4001_000C;

pub const DF_CONNECTIONLESS: u32 = 0x0000_0001;
pub const DF_CONNECTION_ORIENTED: u32 = 0x0000_0002;
pub const MEDIUM_802_3: u32 = 0x0000_0000;

pub const OID_GEN_SUPPORTED_LIST: u32 = 0x0001_0101;
pub const OID_GEN_MAXIMUM_FRAME_SIZE: u32 = 0x0001_0106;
pub const OID_GEN_LINK_SPEED: u32 = 0x0001_0107;
pub const OID_GEN_CURRENT_PACKET_FILTER: u32 = 0x0001_010E;
pub const OID_GEN_MEDIA_CONNECT_STATUS: u32 = 0x0001_0114;
pub const OID_GEN_VENDOR_DRIVER_VERSION: u32 = 0x0001_0116;
pub const OID_802_3_PERMANENT_ADDRESS: u32 = 0x0101_0101;
pub const OID_802_3_CURRENT_ADDRESS: u32 = 0x0101_0102;
pub const OID_802_3_MULTICAST_LIST: u32 = 0x0101_0103;
pub const OID_802_3_MAXIMUM_LIST_SIZE: u32 = 0x0101_0104;

pub const FILTER_DIRECTED: u32 = 0x0000_0001;
pub const FILTER_MULTICAST: u32 = 0x0000_0002;
pub const FILTER_ALL_MULTICAST: u32 = 0x0000_0004;
pub const FILTER_BROADCAST: u32 = 0x0000_0008;
pub const FILTER_SOURCE_ROUTING: u32 = 0x0000_0010;
pub const FILTER_PROMISCUOUS: u32 = 0x0000_0020;
pub const FILTER_SMT: u32 = 0x0000_0040;
pub const FILTER_ALL_LOCAL: u32 = 0x0000_0080;
/// Normal filter: DIRECTED | MULTICAST | BROADCAST (built-in parity).
pub const FILTER_NORMAL: u32 = FILTER_DIRECTED | FILTER_MULTICAST | FILTER_BROADCAST;

pub const RNDIS_MAXIMUM_FRAME_SIZE: u32 = 1518;
pub const RNDIS_MAX_TOTAL_SIZE: u32 = 1558;
pub const HOST_MAX_TRANSFER_SIZE: u32 = 16 * 1024;
pub const RX_BUFFER_MAX: u32 = 64 * 1024;
pub const RX_BUFFER_MIN: u32 = 2048;

/// The four RNDIS interface triples (class, subclass, protocol):
/// classic, wireless, ActiveSync, Misc-WWAN — the built-in
/// `RNDIS_VARIANTS` table. Bluetooth (E0/01/01) and plain ACM
/// (02/02/01) deliberately do not match.
pub const RNDIS_TRIPLES: [(u8, u8, u8); 4] = [
    (0x02, 0x02, 0xFF),
    (0xE0, 0x01, 0x03),
    (0xEF, 0x01, 0x01),
    (0xEF, 0x04, 0x01),
];

pub fn is_rndis_triple(class: u8, subclass: u8, protocol: u8) -> bool {
    RNDIS_TRIPLES
        .iter()
        .any(|&(c, s, p)| c == class && s == subclass && p == protocol)
}

/// One bound RNDIS function's descriptor facts, built-in acceptance
/// rule: first interface carrying an RNDIS triple is Comm; the
/// Union descriptor's subordinate Data interface with a complete
/// bulk pair wins, else the first complete Data pair after Comm;
/// last alt setting wins within an interface number.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RndisFunction {
    pub config_value: u8,
    pub comm_iface: u8,
    pub comm_class: u8,
    pub data_iface: u8,
    pub data_alt: u8,
    pub bulk_in: u8,
    pub bulk_out: u8,
    /// Interrupt-IN notification endpoint, 0 when absent.
    pub notif_in: u8,
}

pub fn parse_config(cfg: &[u8]) -> Option<RndisFunction> {
    let &[_, 0x02, _, _, _, config_value, ..] = cfg else {
        return None;
    };
    let mut comm: Option<(u8, u8)> = None; // (num, class)
    let mut union_subs = [0u8; 4];
    let mut n_subs = 0usize;
    let mut notif_in = 0u8;
    let mut cur_num = 0u8;
    let mut cur_class = 0u8;
    let mut seen_comm = false;
    let mut in_comm = false;
    // Data candidates in walk order: (num, alt, bulk_in, bulk_out).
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
            [_, 0x04, num, alt, _, class, subclass, protocol, ..] if len >= 9 => {
                cur_num = *num;
                cur_class = *class;
                in_comm = false;
                cur_data = None;
                if comm.is_none() && is_rndis_triple(*class, *subclass, *protocol) {
                    comm = Some((*num, *class));
                    seen_comm = true;
                    in_comm = true;
                } else if Some(*num) == comm.map(|c| c.0) {
                    in_comm = true;
                } else if seen_comm && *class == USB_CLASS_CDC_DATA {
                    let mut slot = None;
                    for (i, e) in datas.iter_mut().enumerate().take(n_datas) {
                        if e.0 == *num {
                            *e = (*num, *alt, 0, 0); // last alt wins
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
            // Union functional descriptor (CDC 1.2 §5.2.3.2):
            // subtype 0x06, control iface at 3, subordinates from 4.
            [_, 0x24, 0x06, ..] if in_comm && len >= 5 => {
                for &sub in d.iter().skip(4).take(len - 4) {
                    if n_subs < union_subs.len() {
                        union_subs[n_subs] = sub;
                        n_subs += 1;
                    }
                }
            }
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
                    && Some(cur_num) == comm.map(|c| c.0)
                    && Some(cur_class) == comm.map(|c| c.1)
                    && notif_in == 0
                {
                    notif_in = address;
                }
            }
            _ => {}
        }
        rest = tail;
    }
    let (comm_iface, comm_class) = comm?;
    let complete = |e: &(u8, u8, u8, u8)| e.2 != 0 && e.3 != 0;
    let chosen = union_subs
        .iter()
        .take(n_subs)
        .find_map(|sub| {
            datas
                .iter()
                .take(n_datas)
                .find(|e| e.0 == *sub && complete(e))
        })
        .or_else(|| datas.iter().take(n_datas).find(|e| complete(e)))?;
    Some(RndisFunction {
        config_value,
        comm_iface,
        comm_class,
        data_iface: chosen.0,
        data_alt: chosen.1,
        bulk_in: chosen.2,
        bulk_out: chosen.3,
        notif_in,
    })
}

fn put_u32le(out: &mut [u8], off: usize, v: u32) {
    out[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

pub fn u32le(buf: &[u8], off: usize) -> Option<u32> {
    buf.get(off..off + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// `(MessageType, MessageLength)` prefix, length validated against
/// the buffer so a device cannot alias outside its message.
pub fn message_prefix(buf: &[u8]) -> Option<(u32, usize)> {
    let msg_type = u32le(buf, 0)?;
    let len = u32le(buf, 4)? as usize;
    if len < 8 || len > buf.len() {
        return None;
    }
    Some((msg_type, len))
}

pub fn encode_initialize_msg(request_id: u32, max_transfer_size: u32) -> [u8; 24] {
    let mut out = [0u8; 24];
    put_u32le(&mut out, 0, MSG_INITIALIZE);
    put_u32le(&mut out, 4, 24);
    put_u32le(&mut out, 8, request_id);
    put_u32le(&mut out, 12, RNDIS_MAJOR_VERSION);
    put_u32le(&mut out, 16, RNDIS_MINOR_VERSION);
    put_u32le(&mut out, 20, max_transfer_size);
    out
}

/// Decoded `INITIALIZE_CMPLT` (52 bytes). Status must be SUCCESS
/// and Medium 802.3 ([MS-RNDIS] §2.2.9) or this returns `None`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct InitializeComplete {
    pub max_packets_per_transfer: u32,
    pub max_transfer_size: u32,
    pub packet_alignment_factor: u32,
}

pub fn decode_initialize_complete(
    buf: &[u8],
    expected_request_id: u32,
) -> Option<InitializeComplete> {
    let (msg_type, len) = message_prefix(buf)?;
    if msg_type != CMPLT_INITIALIZE || len < 52 {
        return None;
    }
    if u32le(buf, 8)? != expected_request_id || u32le(buf, 12)? != STATUS_SUCCESS {
        return None;
    }
    if u32le(buf, 28)? != MEDIUM_802_3 {
        return None;
    }
    Some(InitializeComplete {
        max_packets_per_transfer: u32le(buf, 32)?,
        max_transfer_size: u32le(buf, 36)?,
        packet_alignment_factor: u32le(buf, 40)?,
    })
}

/// `QUERY_MSG` with no input buffer (28 bytes) — every bring-up
/// query this driver issues.
pub fn encode_query_msg(request_id: u32, oid: u32) -> [u8; 28] {
    let mut out = [0u8; 28];
    put_u32le(&mut out, 0, MSG_QUERY);
    put_u32le(&mut out, 4, 28);
    put_u32le(&mut out, 8, request_id);
    put_u32le(&mut out, 12, oid);
    out
}

/// `QUERY_CMPLT` info buffer. Offset is measured from its own
/// field at byte 20; bounds validated against MessageLength.
pub fn decode_query_complete(buf: &[u8], expected_request_id: u32) -> Option<&[u8]> {
    let (msg_type, len) = message_prefix(buf)?;
    if msg_type != CMPLT_QUERY || len < 24 {
        return None;
    }
    if u32le(buf, 8)? != expected_request_id || u32le(buf, 12)? != STATUS_SUCCESS {
        return None;
    }
    let info_len = u32le(buf, 16)? as usize;
    let info_off = u32le(buf, 20)? as usize;
    let start = 20usize.checked_add(info_off)?;
    let end = start.checked_add(info_len)?;
    if end > len {
        return None;
    }
    buf.get(start..end)
}

/// `SET_MSG` carrying one u32 value (32 bytes).
/// InformationBufferOffset 8, measured from its field at byte 20.
pub fn encode_set_u32_msg(request_id: u32, oid: u32, value: u32) -> [u8; 32] {
    let mut out = [0u8; 32];
    put_u32le(&mut out, 0, MSG_SET);
    put_u32le(&mut out, 4, 32);
    put_u32le(&mut out, 8, request_id);
    put_u32le(&mut out, 12, oid);
    put_u32le(&mut out, 16, 4);
    put_u32le(&mut out, 20, 8);
    put_u32le(&mut out, 28, value);
    out
}

pub fn decode_set_complete(buf: &[u8], expected_request_id: u32) -> bool {
    matches!(message_prefix(buf), Some((CMPLT_SET, len)) if len >= 16)
        && u32le(buf, 8) == Some(expected_request_id)
        && u32le(buf, 12) == Some(STATUS_SUCCESS)
}

pub fn encode_reset_msg() -> [u8; 12] {
    let mut out = [0u8; 12];
    put_u32le(&mut out, 0, MSG_RESET);
    put_u32le(&mut out, 4, 12);
    out
}

pub fn encode_keepalive_msg(request_id: u32) -> [u8; 12] {
    let mut out = [0u8; 12];
    put_u32le(&mut out, 0, MSG_KEEPALIVE);
    put_u32le(&mut out, 4, 12);
    put_u32le(&mut out, 8, request_id);
    out
}

pub fn encode_halt_msg(request_id: u32) -> [u8; 12] {
    let mut out = [0u8; 12];
    put_u32le(&mut out, 0, MSG_HALT);
    put_u32le(&mut out, 4, 12);
    put_u32le(&mut out, 8, request_id);
    out
}

pub fn decode_keepalive_complete(buf: &[u8], expected_request_id: u32) -> bool {
    matches!(message_prefix(buf), Some((CMPLT_KEEPALIVE, len)) if len >= 16)
        && u32le(buf, 8) == Some(expected_request_id)
        && u32le(buf, 12) == Some(STATUS_SUCCESS)
}

/// PACKET_MSG header size; payload follows at byte 44.
pub const PACKET_HEADER_LEN: usize = 44;

/// Build one PACKET_MSG wrapping `frame` into `out`.
pub fn build_packet_msg(frame: &[u8], out: &mut [u8]) -> Option<usize> {
    let total = PACKET_HEADER_LEN.checked_add(frame.len())?;
    if total > out.len() {
        return None;
    }
    for b in out.iter_mut().take(PACKET_HEADER_LEN) {
        *b = 0;
    }
    put_u32le(out, 0, MSG_PACKET);
    put_u32le(out, 4, total as u32);
    put_u32le(out, 8, 36); // DataOffset, from byte 8 → payload at 44
    put_u32le(out, 12, frame.len() as u32);
    out[PACKET_HEADER_LEN..total].copy_from_slice(frame);
    Some(total)
}

/// Walk a (possibly multipacket) bulk-IN buffer, calling `f` per
/// Ethernet frame. Stops at the first malformed element; returns
/// `(delivered, dropped)` where a malformed tail counts once.
pub fn for_each_packet(buf: &[u8], f: &mut dyn FnMut(&[u8])) -> (usize, usize) {
    let (mut delivered, mut dropped) = (0usize, 0usize);
    let mut off = 0usize;
    while off < buf.len() {
        let rest = &buf[off..];
        let Some((msg_type, len)) = message_prefix(rest) else {
            dropped += 1;
            break;
        };
        if msg_type != MSG_PACKET || len < PACKET_HEADER_LEN {
            dropped += 1;
            break;
        }
        let data_off = u32le(rest, 8).unwrap_or(0) as usize;
        let data_len = u32le(rest, 12).unwrap_or(0) as usize;
        let start = 8usize.saturating_add(data_off);
        let end = start.saturating_add(data_len);
        match rest.get(start..end) {
            Some(frame) if end <= len && data_len >= 14 => {
                f(frame);
                delivered += 1;
            }
            _ => dropped += 1,
        }
        off += len;
    }
    (delivered, dropped)
}

/// CDC §6.3 notification: `(code, wValue)`. RNDIS sends
/// NETWORK_CONNECTION (0x00) and RESPONSE_AVAILABLE (0x01).
pub fn decode_notification(packet: &[u8]) -> Option<(u8, u16)> {
    if packet.len() < 8 || packet[0] != RT_DEV_TO_HOST_CLASS_IFACE {
        return None;
    }
    Some((packet[1], u16::from_le_bytes([packet[2], packet[3]])))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn modelled_cfg() -> [u8; 9 + 9 + 5 + 7 + 9 + 9 + 7 + 7] {
        let mut c = [0u8; 62];
        c[0..9].copy_from_slice(&[9, 0x02, 62, 0, 2, 1, 0, 0x80, 50]);
        // Comm 0: classic RNDIS triple, 1 endpoint.
        c[9..18].copy_from_slice(&[9, 0x04, 0, 0, 1, 0x02, 0x02, 0xFF, 0]);
        // Union: control 0, subordinate 1.
        c[18..23].copy_from_slice(&[5, 0x24, 0x06, 0, 1]);
        c[23..30].copy_from_slice(&[7, 0x05, 0x81, 0x03, 16, 0, 8]);
        // Data 1 alt 0 empty, alt 1 bulk pair.
        c[30..39].copy_from_slice(&[9, 0x04, 1, 0, 0, 0x0A, 0, 0, 0]);
        c[39..48].copy_from_slice(&[9, 0x04, 1, 1, 2, 0x0A, 0, 0, 0]);
        c[48..55].copy_from_slice(&[7, 0x05, 0x82, 0x02, 0, 2, 0]);
        c[55..62].copy_from_slice(&[7, 0x05, 0x01, 0x02, 0, 2, 0]);
        c
    }

    #[test]
    fn parse_modelled_and_variants() {
        let f = parse_config(&modelled_cfg()).expect("rndis");
        assert_eq!((f.comm_iface, f.data_iface, f.data_alt), (0, 1, 1));
        assert_eq!((f.bulk_in, f.bulk_out, f.notif_in), (0x82, 0x01, 0x81));
        for (class, sub, proto) in RNDIS_TRIPLES {
            let mut c = modelled_cfg();
            c[14] = class;
            c[15] = sub;
            c[16] = proto;
            assert!(
                parse_config(&c).is_some(),
                "{class:02x}/{sub:02x}/{proto:02x}"
            );
        }
        // Bluetooth and plain ACM must not match.
        assert!(!is_rndis_triple(0xE0, 0x01, 0x01));
        assert!(!is_rndis_triple(0x02, 0x02, 0x01));
    }

    #[test]
    fn initialize_roundtrip() {
        let msg = encode_initialize_msg(3, HOST_MAX_TRANSFER_SIZE);
        assert_eq!(u32le(&msg, 0), Some(MSG_INITIALIZE));
        let mut resp = [0u8; 52];
        put_u32le(&mut resp, 0, CMPLT_INITIALIZE);
        put_u32le(&mut resp, 4, 52);
        put_u32le(&mut resp, 8, 3);
        put_u32le(&mut resp, 36, 8192);
        let done = decode_initialize_complete(&resp, 3).expect("cmplt");
        assert_eq!(done.max_transfer_size, 8192);
        assert!(decode_initialize_complete(&resp, 4).is_none());
        put_u32le(&mut resp, 28, 1); // non-802.3 medium refused
        assert!(decode_initialize_complete(&resp, 3).is_none());
    }

    #[test]
    fn query_and_set() {
        let q = encode_query_msg(5, OID_802_3_CURRENT_ADDRESS);
        assert_eq!(q.len(), 28);
        let mut resp = [0u8; 30];
        put_u32le(&mut resp, 0, CMPLT_QUERY);
        put_u32le(&mut resp, 4, 30);
        put_u32le(&mut resp, 8, 5);
        put_u32le(&mut resp, 16, 6);
        put_u32le(&mut resp, 20, 4); // info at 20+4=24
        resp[24..30].copy_from_slice(&[0x02, 1, 2, 3, 4, 5]);
        assert_eq!(
            decode_query_complete(&resp, 5),
            Some(&[0x02, 1, 2, 3, 4, 5][..])
        );
        let s = encode_set_u32_msg(6, OID_GEN_CURRENT_PACKET_FILTER, FILTER_NORMAL);
        assert_eq!(u32le(&s, 20), Some(8));
        assert_eq!(u32le(&s, 28), Some(FILTER_NORMAL));
    }

    #[test]
    fn packet_multipacket_walk() {
        let frame = [0xBBu8; 60];
        let mut buf = [0u8; 512];
        let n1 = build_packet_msg(&frame, &mut buf).expect("fits");
        let n2 = build_packet_msg(&frame, &mut buf[n1..]).expect("fits");
        let mut got = 0usize;
        let (delivered, dropped) = for_each_packet(&buf[..n1 + n2], &mut |f| {
            assert_eq!(f, &frame);
            got += 1;
        });
        assert_eq!((delivered, dropped, got), (2, 0, 2));
        // Garbage tail counts once, delivers nothing more.
        let (d, x) = for_each_packet(&buf[..n1 + 4], &mut |_| {});
        assert_eq!((d, x), (1, 1));
    }
}
