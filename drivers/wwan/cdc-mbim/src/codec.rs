// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Pure CDC-MBIM wire codec shared by both builds: descriptor walk,
//! MBIM control-message builders/parsers, and NTB-16 framing.
//!
//! No allocation and no I/O, so the loadable `.ko` (which links only
//! KSYMTAB imports) and the built-in binding agree byte-for-byte.
//! Values mirror `narf-drivers-wwan-core` (`mbim.rs` / `bearer.rs`),
//! which remain the built-in session/bearer implementation; this
//! module is the fixed-buffer subset a module needs. References:
//! MBIM 1.0 §6.5/§9/§10, CDC NCM 1.0 §3, Linux `cdc_mbim.c` /
//! `include/uapi/linux/usb/cdc.h` (NDP signatures).

/// CDC Communications interface class.
pub const USB_CLASS_CDC_COMM: u8 = 0x02;
/// CDC Data interface class.
pub const USB_CLASS_CDC_DATA: u8 = 0x0A;
/// MBIM subclass of the Communications class.
pub const CDC_SUBCLASS_MBIM: u8 = 0x0E;
/// SEND_ENCAPSULATED_COMMAND (CDC 1.2 §6.2.1).
pub const REQ_SEND_ENCAPSULATED_COMMAND: u8 = 0x00;
/// GET_ENCAPSULATED_RESPONSE (CDC 1.2 §6.2.2).
pub const REQ_GET_ENCAPSULATED_RESPONSE: u8 = 0x01;
/// GET_NTB_PARAMETERS (NCM 1.0 §6.2.1; MBIM functions answer it too).
pub const REQ_GET_NTB_PARAMETERS: u8 = 0x80;
/// RESPONSE_AVAILABLE notification code (CDC 1.2 Table 40).
pub const NOTIFY_RESPONSE_AVAILABLE: u8 = 0x01;

/// MBIM message types (MBIM 1.0 §10.3).
pub const MSG_OPEN: u32 = 0x0000_0001;
/// MBIM_CLOSE_MSG.
pub const MSG_CLOSE: u32 = 0x0000_0002;
/// MBIM_COMMAND_MSG.
pub const MSG_COMMAND: u32 = 0x0000_0003;
/// MBIM_OPEN_DONE.
pub const MSG_OPEN_DONE: u32 = 0x8000_0001;
/// MBIM_CLOSE_DONE.
pub const MSG_CLOSE_DONE: u32 = 0x8000_0002;
/// MBIM_COMMAND_DONE.
pub const MSG_COMMAND_DONE: u32 = 0x8000_0003;
/// MBIM_INDICATE_STATUS_MSG.
pub const MSG_INDICATE: u32 = 0x8000_0007;
/// MBIM header length.
pub const HEADER_LEN: usize = 12;
/// Fixed bytes before a COMMAND_MSG information buffer.
pub const COMMAND_FIXED_LEN: usize = 48;
/// UUID_BASIC_CONNECT in wire (string) order; see wwan-core `mbim.rs`.
pub const UUID_BASIC_CONNECT: [u8; 16] = [
    0xA2, 0x89, 0xCC, 0x33, 0xBC, 0xBB, 0x8B, 0x4F, 0xB6, 0xB0, 0x13, 0x3E, 0xC2, 0xAA, 0xE6, 0xDF,
];
/// MBIM_CID_DEVICE_CAPS.
pub const CID_DEVICE_CAPS: u32 = 1;
/// MBIM_CID_CONNECT.
pub const CID_CONNECT: u32 = 12;
/// MBIM_CID_IP_CONFIGURATION_INFO.
pub const CID_IP_CONFIGURATION_INFO: u32 = 16;
/// MBIM_COMMAND_TYPE_QUERY.
pub const COMMAND_QUERY: u32 = 0;
/// MBIM_COMMAND_TYPE_SET.
pub const COMMAND_SET: u32 = 1;
/// MBIM_ACTIVATION_STATE_ACTIVATED.
pub const ACTIVATION_ACTIVATED: u32 = 2;
/// MBIM_ACTIVATION_STATE_ACTIVATING.
pub const ACTIVATION_ACTIVATING: u32 = 1;
/// NDP16 IPS signature base ("IPS" + session byte); Linux cdc.h.
pub const NDP16_IPS_SIGN_BASE: u32 = 0x0053_5049;
/// NTH16 signature ("NCMH"); NCM 1.0 §3.2.
pub const NTH16_SIGNATURE: u32 = 0x484D_434E;

fn rd_u16(buf: &[u8], off: usize) -> u16 {
    match buf.get(off..off + 2) {
        Some(b) => u16::from_le_bytes([b[0], b[1]]),
        None => 0,
    }
}
fn rd_u32(buf: &[u8], off: usize) -> u32 {
    match buf.get(off..off + 4) {
        Some(b) => u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
        None => 0,
    }
}
fn wr_u16(buf: &mut [u8], off: usize, v: u16) {
    if let Some(b) = buf.get_mut(off..off + 2) {
        b.copy_from_slice(&v.to_le_bytes());
    }
}
fn wr_u32(buf: &mut [u8], off: usize, v: u32) {
    if let Some(b) = buf.get_mut(off..off + 4) {
        b.copy_from_slice(&v.to_le_bytes());
    }
}

/// One MBIM function found in a configuration descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Function {
    /// bConfigurationValue.
    pub config_value: u8,
    /// Communications (control) interface number.
    pub comm_iface: u8,
    /// Data interface number.
    pub data_iface: u8,
    /// Data interface alternate setting carrying the bulk pair.
    pub data_alt: u8,
    /// wMaxControlMessage from the MBIM functional descriptor.
    pub max_control_message: u16,
    /// Interrupt-IN notification endpoint address.
    pub notify_ep: u8,
    /// Bulk-IN endpoint address.
    pub bulk_in_ep: u8,
    /// Bulk-OUT endpoint address.
    pub bulk_out_ep: u8,
}

/// Find the MBIM function in a configuration blob. Same acceptance
/// rule as the built-in `usb_mbim::find_mbim_function`: comm
/// interface (class 0x02/subclass 0x0E, alt 0) with an MBIM
/// functional descriptor (CS_INTERFACE subtype 0x1B) and an
/// interrupt-IN endpoint, plus a CDC-Data interface (Union
/// subordinate when named) whose alt setting carries a bulk pair.
pub fn find_function(cfg: &[u8]) -> Option<Function> {
    if cfg.len() < 9 || cfg.get(1) != Some(&0x02) {
        return None;
    }
    let config_value = *cfg.get(5)?;
    let (mut comm, mut max_ctrl, mut union_data, mut notify) = (None, None, None, None);
    let mut in_comm = false;
    let mut rest = cfg;
    while let Some(&len) = rest.first() {
        let len = usize::from(len);
        if len < 2 {
            break;
        }
        let (d, tail) = rest.split_at_checked(len)?;
        match *d {
            [_, 0x04, number, alt, _, class, subclass, ..] if len >= 9 => {
                in_comm = class == USB_CLASS_CDC_COMM && subclass == CDC_SUBCLASS_MBIM && alt == 0;
                if in_comm {
                    comm = Some(number);
                }
            }
            [_, 0x24, 0x1B, ..] if in_comm && len >= 12 => {
                max_ctrl = Some(rd_u16(d, 5));
            }
            [_, 0x24, 0x06, _, subordinate, ..] if in_comm && len >= 5 => {
                union_data = Some(subordinate);
            }
            [_, 0x05, addr, attrs, ..] if in_comm && len >= 7 => {
                if addr & 0x80 != 0 && attrs & 0x03 == 3 {
                    notify = Some(addr);
                }
            }
            _ => {}
        }
        rest = tail;
    }
    let comm_iface = comm?;
    let max_control_message = max_ctrl?;
    let notify_ep = notify?;

    let (mut data_iface, mut data_alt, mut bulk_in, mut bulk_out) = (None, 0u8, 0u8, 0u8);
    let (mut cur, mut alt_in, mut alt_out): (Option<(u8, u8)>, u8, u8) = (None, 0, 0);
    let mut rest = cfg;
    while let Some(&len) = rest.first() {
        let len = usize::from(len);
        if len < 2 {
            break;
        }
        let (d, tail) = rest.split_at_checked(len)?;
        match *d {
            [_, 0x04, number, alt, _, class, ..] if len >= 9 => {
                if data_iface.is_none() {
                    if let Some((n, a)) = cur {
                        if alt_in != 0 && alt_out != 0 && union_data.is_none_or(|u| u == n) {
                            data_iface = Some(n);
                            data_alt = a;
                            bulk_in = alt_in;
                            bulk_out = alt_out;
                        }
                    }
                }
                cur = (class == USB_CLASS_CDC_DATA).then_some((number, alt));
                alt_in = 0;
                alt_out = 0;
            }
            [_, 0x05, addr, attrs, ..] if len >= 7 && cur.is_some() => {
                if attrs & 0x03 == 2 {
                    if addr & 0x80 != 0 {
                        alt_in = addr;
                    } else {
                        alt_out = addr;
                    }
                }
            }
            _ => {}
        }
        rest = tail;
    }
    if data_iface.is_none() {
        if let Some((n, a)) = cur {
            if alt_in != 0 && alt_out != 0 && union_data.is_none_or(|u| u == n) {
                data_iface = Some(n);
                data_alt = a;
                bulk_in = alt_in;
                bulk_out = alt_out;
            }
        }
    }
    Some(Function {
        config_value,
        comm_iface,
        data_iface: data_iface?,
        data_alt,
        max_control_message,
        notify_ep,
        bulk_in_ep: bulk_in,
        bulk_out_ep: bulk_out,
    })
}

fn write_header(buf: &mut [u8], msg_type: u32, total: usize, tid: u32) {
    wr_u32(buf, 0, msg_type);
    wr_u32(buf, 4, total as u32);
    wr_u32(buf, 8, tid);
}

/// Build MBIM_OPEN_MSG into `buf`; returns its length (16).
pub fn build_open(buf: &mut [u8], tid: u32, max_control_transfer: u32) -> Option<usize> {
    if buf.len() < 16 {
        return None;
    }
    write_header(buf, MSG_OPEN, 16, tid);
    wr_u32(buf, 12, max_control_transfer);
    Some(16)
}

/// Build MBIM_CLOSE_MSG into `buf`; returns its length (12).
pub fn build_close(buf: &mut [u8], tid: u32) -> Option<usize> {
    if buf.len() < HEADER_LEN {
        return None;
    }
    write_header(buf, MSG_CLOSE, HEADER_LEN, tid);
    Some(HEADER_LEN)
}

/// Build a single-fragment Basic Connect COMMAND_MSG carrying `info`.
pub fn build_command(
    buf: &mut [u8],
    tid: u32,
    cid: u32,
    cmd_type: u32,
    info: &[u8],
) -> Option<usize> {
    let total = COMMAND_FIXED_LEN.checked_add(info.len())?;
    if buf.len() < total {
        return None;
    }
    write_header(buf, MSG_COMMAND, total, tid);
    wr_u32(buf, 12, 1); // TotalFragments
    wr_u32(buf, 16, 0); // CurrentFragment
    buf.get_mut(20..36)?.copy_from_slice(&UUID_BASIC_CONNECT);
    wr_u32(buf, 36, cid);
    wr_u32(buf, 40, cmd_type);
    wr_u32(buf, 44, info.len() as u32);
    buf.get_mut(COMMAND_FIXED_LEN..total)?.copy_from_slice(info);
    Some(total)
}

/// MBIM_SET_CONNECT info buffer (60 bytes): activate `session` with
/// the default provisioned context, no APN/credentials, IPv4 —
/// `ConnectSetParams::activate(session, None)` in wwan-core.
pub fn connect_set_info(session: u32) -> [u8; 60] {
    let mut info = [0u8; 60];
    wr_u32(&mut info, 0, session);
    wr_u32(&mut info, 4, 1); // ACTIVATION_COMMAND_ACTIVATE
    wr_u32(&mut info, 40, 1); // IP_TYPE_IPV4
    info
}

/// MBIM_SET_CONNECT info buffer for deactivation.
pub fn disconnect_set_info(session: u32) -> [u8; 60] {
    let mut info = [0u8; 60];
    wr_u32(&mut info, 0, session);
    info
}

/// CID_CONNECT query info buffer (MBIM_CONNECT_INFO shape, 36 bytes).
pub fn connect_query_info(session: u32) -> [u8; 36] {
    let mut info = [0u8; 36];
    wr_u32(&mut info, 0, session);
    info
}

/// A parsed control response head.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Response {
    /// Message type.
    pub msg_type: u32,
    /// Transaction id echoed by the function.
    pub tid: u32,
    /// MBIM_STATUS for *_DONE messages, when present.
    pub status: Option<u32>,
    /// CID for COMMAND_DONE / INDICATE fragment 0, else 0.
    pub cid: u32,
    /// Offset of the information buffer inside the message.
    pub info_offset: usize,
    /// Declared message length, clamped to the buffer.
    pub msg_len: usize,
}

/// Parse a control message head. Fragmented responses report only
/// fragment 0's head here; callers that need the whole information
/// buffer must bound themselves to single-fragment answers (the
/// module requests small CIDs whose answers fit one fragment at a
/// 4096-byte MaxControlTransfer, and treats a multi-fragment answer
/// as malformed rather than reassembling into unbounded state).
pub fn parse_response(msg: &[u8]) -> Option<Response> {
    if msg.len() < HEADER_LEN {
        return None;
    }
    let msg_type = rd_u32(msg, 0);
    let declared = rd_u32(msg, 4) as usize;
    if declared < HEADER_LEN {
        return None;
    }
    let msg_len = declared.min(msg.len());
    let tid = rd_u32(msg, 8);
    let (status, cid, info_offset) = match msg_type {
        MSG_OPEN_DONE | MSG_CLOSE_DONE => (Some(rd_u32(msg, 12)), 0, 16),
        MSG_COMMAND_DONE => {
            if msg_len < COMMAND_FIXED_LEN || rd_u32(msg, 16) != 0 {
                return None;
            }
            (Some(rd_u32(msg, 40)), rd_u32(msg, 36), COMMAND_FIXED_LEN)
        }
        MSG_INDICATE => {
            if msg_len < COMMAND_FIXED_LEN - 4 || rd_u32(msg, 16) != 0 {
                return None;
            }
            (None, rd_u32(msg, 36), COMMAND_FIXED_LEN - 4)
        }
        _ => (None, 0, HEADER_LEN),
    };
    Some(Response {
        msg_type,
        tid,
        status,
        cid,
        info_offset,
        msg_len,
    })
}

/// TotalFragments of a COMMAND_DONE/INDICATE message (1 = whole).
pub fn total_fragments(msg: &[u8]) -> u32 {
    rd_u32(msg, 12)
}

/// Activation state from a CID_CONNECT info buffer, if well-formed.
pub fn connect_activation_state(info: &[u8]) -> Option<u32> {
    (info.len() >= 36).then(|| rd_u32(info, 4))
}

/// IPv4 assignment decoded from MBIM_IP_CONFIGURATION_INFO.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Config {
    /// Assigned address.
    pub address: [u8; 4],
    /// Prefix length.
    pub prefix_length: u32,
    /// Gateway, when reported.
    pub gateway: Option<[u8; 4]>,
    /// MTU, when reported.
    pub mtu: Option<u32>,
}

/// Decode the first IPv4 assignment (wwan-core `IpConfigurationInfo`
/// field offsets; availability bits at info+4).
pub fn parse_ipv4_config(info: &[u8]) -> Option<Ipv4Config> {
    if info.len() < 68 {
        return None;
    }
    let available = rd_u32(info, 4);
    if available & 0x01 == 0 || rd_u32(info, 12) == 0 {
        return None;
    }
    let offset = rd_u32(info, 16) as usize;
    let element = info.get(offset..offset.checked_add(8)?)?;
    let mut address = [0u8; 4];
    address.copy_from_slice(element.get(4..8)?);
    let gateway = if available & 0x02 != 0 {
        let gw = info.get(rd_u32(info, 28) as usize..rd_u32(info, 28) as usize + 4)?;
        let mut g = [0u8; 4];
        g.copy_from_slice(gw);
        Some(g)
    } else {
        None
    };
    let mtu = if available & 0x08 != 0 && rd_u32(info, 52) > 0 {
        Some(rd_u32(info, 52))
    } else {
        None
    };
    Some(Ipv4Config {
        address,
        prefix_length: rd_u32(element, 0),
        gateway,
        mtu,
    })
}

/// NTB-16 header + single-datagram NDP16 overhead.
pub const NTB_OVERHEAD: usize = 28;

/// Build a single-datagram NTB-16 for IP session `session` carrying
/// one raw IP datagram (wwan-core `build_mbim_ntb` layout: NTH at 0,
/// NDP at 12, datagram at 28). Returns total length.
pub fn build_ntb(buf: &mut [u8], sequence: u16, session: u8, datagram: &[u8]) -> Option<usize> {
    let total = NTB_OVERHEAD.checked_add(datagram.len())?;
    if buf.len() < total || total > u16::MAX as usize {
        return None;
    }
    wr_u32(buf, 0, NTH16_SIGNATURE);
    wr_u16(buf, 4, 12);
    wr_u16(buf, 6, sequence);
    wr_u16(buf, 8, total as u16);
    wr_u16(buf, 10, 12);
    wr_u32(buf, 12, NDP16_IPS_SIGN_BASE | (u32::from(session) << 24));
    wr_u16(buf, 16, 16);
    wr_u16(buf, 18, 0);
    wr_u16(buf, 20, NTB_OVERHEAD as u16);
    wr_u16(buf, 22, datagram.len() as u16);
    wr_u16(buf, 24, 0);
    wr_u16(buf, 26, 0);
    buf.get_mut(NTB_OVERHEAD..total)?.copy_from_slice(datagram);
    Some(total)
}

/// One datagram recovered from an NTB: (session, offset, len).
/// DSS-signed NDPs and non-MBIM signatures yield no entries, exactly
/// the demux discipline of wwan-core `parse_mbim_ntb` for the IPS
/// namespace this driver publishes.
pub fn ntb_datagrams(ntb: &[u8], out: &mut [(u8, usize, usize); 8]) -> usize {
    if ntb.len() < 12 || rd_u32(ntb, 0) != NTH16_SIGNATURE {
        return 0;
    }
    let mut count = 0usize;
    let mut ndp = usize::from(rd_u16(ntb, 10));
    for _ in 0..16 {
        if ndp == 0 || ndp.checked_add(8).is_none_or(|e| e > ntb.len()) {
            break;
        }
        let signature = rd_u32(ntb, ndp);
        if signature & 0x00FF_FFFF != NDP16_IPS_SIGN_BASE {
            break;
        }
        let session = (signature >> 24) as u8;
        let ndp_len = usize::from(rd_u16(ntb, ndp + 4));
        let next = usize::from(rd_u16(ntb, ndp + 6));
        if ndp_len < 12 || ndp_len % 4 != 0 || ndp + ndp_len > ntb.len() {
            break;
        }
        let entries = ndp_len / 4 - 2;
        for i in 0..entries {
            let at = ndp + 8 + i * 4;
            let off = usize::from(rd_u16(ntb, at));
            let len = usize::from(rd_u16(ntb, at + 2));
            if off == 0 && len == 0 {
                break;
            }
            if len == 0 || off.checked_add(len).is_none_or(|e| e > ntb.len()) {
                break;
            }
            if count < out.len() {
                out[count] = (session, off, len);
                count += 1;
            }
        }
        ndp = next;
    }
    count
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config_blob() -> [u8; 83] {
        // Config(9) + comm iface(9) + MBIM func(12) + union(5) +
        // notify ep(7) + data alt0(9) + data alt1(9) + bulk in(7) +
        // bulk out(7) = 74; pad via wTotalLength honesty not needed.
        let mut c = [0u8; 83];
        let mut p = 0usize;
        let mut put = |c: &mut [u8; 83], bytes: &[u8]| {
            c[p..p + bytes.len()].copy_from_slice(bytes);
            p += bytes.len();
        };
        put(&mut c, &[9, 0x02, 74, 0, 2, 1, 0, 0x80, 50]);
        put(&mut c, &[9, 0x04, 0, 0, 1, 0x02, 0x0E, 0, 0]);
        put(
            &mut c,
            &[12, 0x24, 0x1B, 0x00, 0x01, 0x00, 0x10, 0, 0, 0x00, 0x04, 0],
        );
        put(&mut c, &[5, 0x24, 0x06, 0, 1]);
        put(&mut c, &[7, 0x05, 0x81, 0x03, 16, 0, 10]);
        put(&mut c, &[9, 0x04, 1, 0, 0, 0x0A, 0, 0, 0]);
        put(&mut c, &[9, 0x04, 1, 1, 2, 0x0A, 0, 0, 0]);
        put(&mut c, &[7, 0x05, 0x82, 0x02, 0, 2, 0]);
        put(&mut c, &[7, 0x05, 0x02, 0x02, 0, 2, 0]);
        c
    }

    #[test]
    fn finds_mbim_function() {
        let f = find_function(&config_blob()[..74]).expect("function");
        assert_eq!(
            f,
            Function {
                config_value: 1,
                comm_iface: 0,
                data_iface: 1,
                data_alt: 1,
                max_control_message: 4096,
                notify_ep: 0x81,
                bulk_in_ep: 0x82,
                bulk_out_ep: 0x02,
            }
        );
        // NCM subclass does not bind.
        let mut blob = config_blob();
        blob[9 + 6] = 0x0D;
        assert_eq!(find_function(&blob[..74]), None);
    }

    #[test]
    fn open_and_connect_wire_shape() {
        let mut buf = [0u8; 128];
        let n = build_open(&mut buf, 1, 4096).unwrap();
        assert_eq!(
            &buf[..n],
            &[1, 0, 0, 0, 16, 0, 0, 0, 1, 0, 0, 0, 0, 0x10, 0, 0]
        );
        let info = connect_set_info(0);
        let n = build_command(&mut buf, 2, CID_CONNECT, COMMAND_SET, &info).unwrap();
        assert_eq!(n, COMMAND_FIXED_LEN + 60);
        assert_eq!(rd_u32(&buf, 0), MSG_COMMAND);
        assert_eq!(&buf[20..36], &UUID_BASIC_CONNECT);
        assert_eq!(rd_u32(&buf, 36), CID_CONNECT);
        assert_eq!(rd_u32(&buf, COMMAND_FIXED_LEN + 4), 1);
    }

    #[test]
    fn response_and_ip_config_parse() {
        let mut msg = [0u8; 48 + 68 + 16];
        wr_u32(&mut msg, 0, MSG_COMMAND_DONE);
        let msg_len = msg.len() as u32;
        wr_u32(&mut msg, 4, msg_len);
        wr_u32(&mut msg, 8, 7);
        wr_u32(&mut msg, 12, 1);
        wr_u32(&mut msg, 36, CID_IP_CONFIGURATION_INFO);
        let info = COMMAND_FIXED_LEN;
        wr_u32(&mut msg, info + 4, 0x0B); // addr|gw|mtu
        wr_u32(&mut msg, info + 12, 1);
        wr_u32(&mut msg, info + 16, 68);
        wr_u32(&mut msg, info + 28, 76);
        wr_u32(&mut msg, info + 52, 1500);
        wr_u32(&mut msg, info + 68, 24);
        msg[info + 72..info + 76].copy_from_slice(&[10, 0, 0, 2]);
        msg[info + 76..info + 80].copy_from_slice(&[10, 0, 0, 1]);
        let r = parse_response(&msg).unwrap();
        assert_eq!(
            (r.tid, r.status, r.cid),
            (7, Some(0), CID_IP_CONFIGURATION_INFO)
        );
        let cfg = parse_ipv4_config(&msg[r.info_offset..r.msg_len]).unwrap();
        assert_eq!(cfg.address, [10, 0, 0, 2]);
        assert_eq!(cfg.gateway, Some([10, 0, 0, 1]));
        assert_eq!(cfg.mtu, Some(1500));
    }

    #[test]
    fn ntb_roundtrip_and_dss_rejected() {
        let mut buf = [0u8; 64];
        let ip = [0x45u8, 0, 0, 20];
        let n = build_ntb(&mut buf, 3, 0, &ip).unwrap();
        let mut out = [(0u8, 0usize, 0usize); 8];
        assert_eq!(ntb_datagrams(&buf[..n], &mut out), 1);
        assert_eq!(out[0], (0, NTB_OVERHEAD, 4));
        assert_eq!(&buf[out[0].1..out[0].1 + out[0].2], &ip);
        // DSS signature is not an IPS datagram.
        wr_u32(&mut buf, 12, 0x0053_5344);
        assert_eq!(ntb_datagrams(&buf[..n], &mut out), 0);
    }
}
