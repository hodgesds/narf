// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! BNEP: Bluetooth Network Encapsulation Protocol (PAN).
//!
//! Clean-room from the Bluetooth SIG BNEP specification v1.0, with
//! the userspace ABI and session behaviour matched to Linux's
//! `net/bluetooth/bnep` (the `BNEPCONNADD` family of ioctls that
//! BlueZ's network plugin and `bt-network` drive).
//!
//! Userspace opens a classic L2CAP channel on PSM 0x000F (BNEP),
//! runs or answers the BNEP Setup Connection exchange, then hands
//! the connected socket to the kernel with `BNEPCONNADD`. From then
//! on the channel belongs to a [`Session`]: each session is one
//! Ethernet net device (`bnep%d`) whose MAC is the local BD_ADDR.
//! Frames the stack transmits are filtered by the peer's network
//! protocol and multicast filters, header-compressed against the
//! two link addresses, queued, and sent on the channel by the
//! controller's pump ([`service`]). Frames from the peer are
//! decompressed back into Ethernet frames and delivered to the
//! net stack; BNEP control packets are answered here.
//!
//! The pump owns the L2CAP channel, so every channel operation
//! happens in [`service`] during the pump step; the net-stack
//! callbacks only queue and [`crate::pump::kick`] the pump.

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use narf_lib::sync::SharedRegistryLock;

use crate::pump::PumpCore;

/// L2CAP PSM assigned to BNEP.
pub const PSM_BNEP: u16 = 0x000F;
/// Minimum L2CAP MTU BNEP requires (BNEP §2.4).
pub const BNEP_MTU: u16 = 1691;

/// BNEP packet types (low seven bits of the first octet).
pub const BNEP_GENERAL: u8 = 0x00;
pub const BNEP_CONTROL: u8 = 0x01;
pub const BNEP_COMPRESSED: u8 = 0x02;
pub const BNEP_COMPRESSED_SRC_ONLY: u8 = 0x03;
pub const BNEP_COMPRESSED_DST_ONLY: u8 = 0x04;
/// Packet type mask and the extension-header flag.
pub const BNEP_TYPE_MASK: u8 = 0x7F;
pub const BNEP_EXT_HEADER: u8 = 0x80;
/// Extension header types.
pub const BNEP_EXT_CONTROL: u8 = 0x00;

/// Control types.
pub const BNEP_CMD_NOT_UNDERSTOOD: u8 = 0x00;
pub const BNEP_SETUP_CONN_REQ: u8 = 0x01;
pub const BNEP_SETUP_CONN_RSP: u8 = 0x02;
pub const BNEP_FILTER_NET_TYPE_SET: u8 = 0x03;
pub const BNEP_FILTER_NET_TYPE_RSP: u8 = 0x04;
pub const BNEP_FILTER_MULTI_ADDR_SET: u8 = 0x05;
pub const BNEP_FILTER_MULTI_ADDR_RSP: u8 = 0x06;

/// Setup Connection response codes.
pub const BNEP_SUCCESS: u16 = 0x0000;
pub const BNEP_CONN_NOT_ALLOWED: u16 = 0x0004;
/// Filter response codes.
pub const BNEP_FILTER_INVALID_RANGE: u16 = 0x0002;
pub const BNEP_FILTER_LIMIT_REACHED: u16 = 0x0003;

/// Most network protocol ranges a peer may set (Linux
/// `BNEP_MAX_PROTO_FILTERS`).
pub const MAX_PROTO_FILTERS: usize = 16;
/// Most multicast address ranges a peer may set (Linux
/// `BNEP_MAX_MULTICAST_FILTERS`).
pub const MAX_MULTICAST_FILTERS: usize = 20;

/// `bnep_connadd_req.flags` bit: the kernel answers the peer's
/// Setup Connection Request (Linux `BNEP_SETUP_RESPONSE`).
pub const BNEP_SETUP_RESPONSE: u32 = 0;
/// Flags `BNEPCONNADD` accepts.
pub const VALID_ADD_FLAGS: u32 = 1 << BNEP_SETUP_RESPONSE;
/// What `BNEPGETSUPPFEAT` reports.
pub const SUPPORTED_FEATURES: u32 = 1 << BNEP_SETUP_RESPONSE;

/// `bnep_conninfo.state` for a live session (`BT_CONNECTED`).
pub const BT_CONNECTED: u16 = 1;

/// PAN service UUIDs (`bnep_connadd_req.role`).
pub const BNEP_SVC_PANU: u16 = 0x1115;
pub const BNEP_SVC_NAP: u16 = 0x1116;
pub const BNEP_SVC_GN: u16 = 0x1117;

const ETH_ALEN: usize = 6;
const ETH_HLEN: usize = 14;
const ETH_P_8021Q: u16 = 0x8100;

/// Header length after the type octet, per packet type (Linux
/// `__bnep_rx_hlen`; control packets are parsed separately).
const RX_HLEN: [usize; 5] = [ETH_HLEN, 0, 2, ETH_ALEN + 2, ETH_ALEN + 2];

/// Frames queued for one session before the net device sees drops.
const TX_QUEUE_CAP: usize = 64;
/// Outbound ACL packets the pump may hold before BNEP stops feeding
/// it this step; the rest waits in the session queue.
const ACL_BACKLOG_LIMIT: usize = 32;

/// One inclusive EtherType range from a Filter Net Type Set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProtoRange {
    pub start: u16,
    pub end: u16,
}

/// One inclusive multicast address range from a Filter Multi Addr
/// Set (addresses compare as big-endian 48-bit numbers).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct McRange {
    pub start: [u8; 6],
    pub end: [u8; 6],
}

/// Linux's `bnep_set_default_proto_filter`: (IPv4..ARP),
/// (RARP..AppleTalk ARP), (IPX..IPv6).
pub fn default_proto_filter() -> Vec<ProtoRange> {
    alloc::vec![
        ProtoRange {
            start: 0x0800,
            end: 0x0806
        },
        ProtoRange {
            start: 0x8035,
            end: 0x80F3
        },
        ProtoRange {
            start: 0x8137,
            end: 0x86DD
        },
    ]
}

/// The peer's view of what it wants to receive. Filters apply to
/// frames we send (BNEP §2.7–2.8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Filters {
    /// Accepted EtherTypes. Never empty: an empty set from the peer
    /// restores the default.
    pub proto: Vec<ProtoRange>,
    /// Accepted multicast destinations; empty means no filtering.
    pub multicast: Vec<McRange>,
}

impl Default for Filters {
    fn default() -> Self {
        Self {
            proto: default_proto_filter(),
            multicast: Vec::new(),
        }
    }
}

impl Filters {
    /// Whether an Ethernet frame passes the peer's filters.
    pub fn passes(&self, frame: &[u8]) -> bool {
        if frame.len() < ETH_HLEN {
            return false;
        }
        let dst: [u8; 6] = frame[..6].try_into().unwrap_or([0; 6]);
        if dst[0] & 1 != 0 && dst != [0xFF; 6] && !self.multicast.is_empty() {
            let hit = self
                .multicast
                .iter()
                .any(|r| r.start <= dst && dst <= r.end);
            if !hit {
                return false;
            }
        }
        let mut proto = u16::from_be_bytes([frame[12], frame[13]]);
        if proto == ETH_P_8021Q && frame.len() >= ETH_HLEN + 4 {
            proto = u16::from_be_bytes([frame[16], frame[17]]);
        }
        self.proto
            .iter()
            .any(|r| r.start <= proto && proto <= r.end)
    }
}

/// Encapsulate one Ethernet frame for the peer, compressing the
/// addresses that equal the link's own (Linux `bnep_tx_frame`).
/// `local`/`remote` are the session's MAC addresses.
pub fn encapsulate(frame: &[u8], local: &[u8; 6], remote: &[u8; 6]) -> Option<Vec<u8>> {
    if frame.len() < ETH_HLEN {
        return None;
    }
    let dst = &frame[..6];
    let src = &frame[6..12];
    let mut compress = 0usize;
    if dst == remote {
        compress |= 1;
    }
    if src == local {
        compress |= 2;
    }
    let ty = [
        BNEP_GENERAL,
        BNEP_COMPRESSED_SRC_ONLY,
        BNEP_COMPRESSED_DST_ONLY,
        BNEP_COMPRESSED,
    ][compress];
    let mut out = Vec::with_capacity(frame.len() + 1);
    out.push(ty);
    match ty {
        BNEP_GENERAL => out.extend_from_slice(&frame[..12]),
        BNEP_COMPRESSED_SRC_ONLY => out.extend_from_slice(src),
        BNEP_COMPRESSED_DST_ONLY => out.extend_from_slice(dst),
        _ => {}
    }
    out.extend_from_slice(&frame[12..]);
    Some(out)
}

/// What one received BNEP packet produced.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RxResult {
    /// The rebuilt Ethernet frame, for a data packet.
    pub frame: Option<Vec<u8>>,
    /// Control messages carried by the packet (the base header of a
    /// control packet and every control extension header), each
    /// starting with its control type octet.
    pub control: Vec<Vec<u8>>,
}

/// Length of the control message at the start of `data` (type octet
/// included), or None when it is truncated. Unknown types consume
/// just their type octet.
fn control_len(data: &[u8]) -> Option<usize> {
    let ty = *data.first()?;
    let len = match ty {
        BNEP_CMD_NOT_UNDERSTOOD => 2,
        BNEP_SETUP_CONN_REQ => 2 + 2 * *data.get(1)? as usize,
        BNEP_SETUP_CONN_RSP | BNEP_FILTER_NET_TYPE_RSP | BNEP_FILTER_MULTI_ADDR_RSP => 3,
        BNEP_FILTER_NET_TYPE_SET | BNEP_FILTER_MULTI_ADDR_SET => {
            3 + u16::from_be_bytes([*data.get(1)?, *data.get(2)?]) as usize
        }
        _ => 1,
    };
    (data.len() >= len).then_some(len)
}

/// Walk the extension headers at the start of `data`. Returns the
/// offset just past them, collecting control extensions; unknown
/// extension types are skipped by their length (BNEP §2.6).
fn parse_extensions(data: &[u8], control: &mut Vec<Vec<u8>>) -> Option<usize> {
    let mut off = 0;
    loop {
        let ext = *data.get(off)?;
        let len = *data.get(off + 1)? as usize;
        let body = data.get(off + 2..off + 2 + len)?;
        if ext & BNEP_TYPE_MASK == BNEP_EXT_CONTROL && !body.is_empty() {
            control.push(body.to_vec());
        }
        off += 2 + len;
        if ext & BNEP_EXT_HEADER == 0 {
            return Some(off);
        }
    }
}

/// Parse one BNEP packet from the peer (Linux `bnep_rx_frame`).
/// `local`/`remote` fill the addresses a compressed header leaves
/// out. None for a malformed packet.
pub fn decapsulate(pkt: &[u8], local: &[u8; 6], remote: &[u8; 6]) -> Option<RxResult> {
    let ty = *pkt.first()?;
    let base = ty & BNEP_TYPE_MASK;
    let data = &pkt[1..];
    let mut res = RxResult::default();
    if base == BNEP_CONTROL {
        let len = control_len(data)?;
        res.control.push(data[..len].to_vec());
        if ty & BNEP_EXT_HEADER != 0 {
            parse_extensions(&data[len..], &mut res.control)?;
        }
        return Some(res);
    }
    let hlen = *RX_HLEN.get(base as usize)?;
    let header = data.get(..hlen)?;
    let mut proto = [header[hlen - 2], header[hlen - 1]];
    let mut off = hlen;
    if ty & BNEP_EXT_HEADER != 0 {
        off += parse_extensions(&data[off..], &mut res.control)?;
    }
    // Strip an 802.1Q tag; the device carries untagged frames.
    if u16::from_be_bytes(proto) == ETH_P_8021Q {
        let tag = data.get(off..off + 4)?;
        proto = [tag[2], tag[3]];
        off += 4;
    }
    let payload = &data[off..];
    let mut frame = Vec::with_capacity(ETH_HLEN + payload.len());
    match base {
        BNEP_GENERAL => frame.extend_from_slice(&header[..12]),
        BNEP_COMPRESSED => {
            frame.extend_from_slice(local);
            frame.extend_from_slice(remote);
        }
        BNEP_COMPRESSED_SRC_ONLY => {
            frame.extend_from_slice(local);
            frame.extend_from_slice(&header[..6]);
        }
        _ => {
            // BNEP_COMPRESSED_DST_ONLY
            frame.extend_from_slice(&header[..6]);
            frame.extend_from_slice(remote);
        }
    }
    frame.extend_from_slice(&proto);
    frame.extend_from_slice(payload);
    res.frame = Some(frame);
    Some(res)
}

/// A control-channel response packet: `[CONTROL, ctrl, code BE]`.
pub fn build_response(ctrl: u8, code: u16) -> Vec<u8> {
    let c = code.to_be_bytes();
    alloc::vec![BNEP_CONTROL, ctrl, c[0], c[1]]
}

/// Parse a Filter Net Type Set body (after the length field).
fn parse_proto_filter(body: &[u8]) -> Result<Vec<ProtoRange>, u16> {
    let n = body.len() / 4;
    if n > MAX_PROTO_FILTERS {
        return Err(BNEP_FILTER_LIMIT_REACHED);
    }
    let mut out = Vec::with_capacity(n);
    for c in body.chunks_exact(4) {
        let start = u16::from_be_bytes([c[0], c[1]]);
        let end = u16::from_be_bytes([c[2], c[3]]);
        if start > end {
            return Err(BNEP_FILTER_INVALID_RANGE);
        }
        out.push(ProtoRange { start, end });
    }
    Ok(out)
}

/// Parse a Filter Multi Addr Set body (after the length field).
fn parse_mc_filter(body: &[u8]) -> Result<Vec<McRange>, u16> {
    let n = body.len() / 12;
    if n > MAX_MULTICAST_FILTERS {
        return Err(BNEP_FILTER_LIMIT_REACHED);
    }
    let mut out = Vec::with_capacity(n);
    for c in body.chunks_exact(12) {
        let start: [u8; 6] = c[..6].try_into().unwrap_or([0; 6]);
        let end: [u8; 6] = c[6..].try_into().unwrap_or([0; 6]);
        if start > end {
            return Err(BNEP_FILTER_INVALID_RANGE);
        }
        out.push(McRange { start, end });
    }
    Ok(out)
}

/// The control-plane half of a session, separate from its channel
/// so it can be driven without a pump (tests).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ControlState {
    /// `bnep_connadd_req.flags`.
    pub flags: u32,
    /// A successful Setup Connection Response went out.
    pub setup_rsp_sent: bool,
    /// A Setup Connection Request was seen (decides whether the
    /// kernel answers one userspace already consumed).
    pub setup_req_seen: bool,
    pub filters: Filters,
}

impl ControlState {
    pub fn new(flags: u32) -> Self {
        Self {
            flags,
            ..Self::default()
        }
    }

    /// Handle one control message (Linux `bnep_rx_control`),
    /// returning the packet to send back, if any.
    pub fn handle(&mut self, msg: &[u8]) -> Option<Vec<u8>> {
        let (&ty, rest) = msg.split_first()?;
        match ty {
            BNEP_CMD_NOT_UNDERSTOOD
            | BNEP_SETUP_CONN_RSP
            | BNEP_FILTER_NET_TYPE_RSP
            | BNEP_FILTER_MULTI_ADDR_RSP => None,
            BNEP_SETUP_CONN_REQ => {
                self.setup_req_seen = true;
                // A successful response goes out once; repeats (or a
                // session userspace answers itself) are refused.
                let code = if self.flags & VALID_ADD_FLAGS != 0 && !self.setup_rsp_sent {
                    self.setup_rsp_sent = true;
                    BNEP_SUCCESS
                } else {
                    BNEP_CONN_NOT_ALLOWED
                };
                Some(build_response(BNEP_SETUP_CONN_RSP, code))
            }
            BNEP_FILTER_NET_TYPE_SET | BNEP_FILTER_MULTI_ADDR_SET => {
                let len = u16::from_be_bytes([*rest.first()?, *rest.get(1)?]) as usize;
                let body = rest.get(2..2 + len)?;
                let (rsp, code) = if ty == BNEP_FILTER_NET_TYPE_SET {
                    let code = match parse_proto_filter(body) {
                        Ok(ranges) if ranges.is_empty() => {
                            self.filters.proto = default_proto_filter();
                            BNEP_SUCCESS
                        }
                        Ok(ranges) => {
                            self.filters.proto = ranges;
                            BNEP_SUCCESS
                        }
                        Err(code) => code,
                    };
                    (BNEP_FILTER_NET_TYPE_RSP, code)
                } else {
                    let code = match parse_mc_filter(body) {
                        Ok(ranges) => {
                            self.filters.multicast = ranges;
                            BNEP_SUCCESS
                        }
                        Err(code) => code,
                    };
                    (BNEP_FILTER_MULTI_ADDR_RSP, code)
                };
                Some(build_response(rsp, code))
            }
            other => Some(alloc::vec![BNEP_CONTROL, BNEP_CMD_NOT_UNDERSTOOD, other]),
        }
    }
}

// ── Sessions ─────────────────────────────────────────────────────────

/// Connection info as `BNEPGETCONNINFO` reports it.
pub use narf_filesystem::bluetooth::BnepConnInfo as ConnInfo;

/// Why `BNEPCONNADD` / `BNEPCONNDEL` failed, as Linux reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BnepError {
    /// Unknown flags (`-EINVAL`).
    InvalidFlags,
    /// A session to that peer already exists (`-EEXIST`).
    Exists,
    /// No session to that peer (`-ENOENT`).
    NotFound,
    /// The controller has no address yet (`-EBADFD`).
    NoController,
    /// Net device registration failed with this errno.
    Netdev(i32),
}

impl BnepError {
    /// The positive Linux errno.
    pub fn errno(self) -> i32 {
        match self {
            Self::InvalidFlags => 22,
            Self::Exists => 17,
            Self::NotFound => 2,
            Self::NoController => 77,
            Self::Netdev(e) => e,
        }
    }
}

struct Session {
    id: u64,
    dev: u16,
    handle: u16,
    cid: u16,
    role: u16,
    local: [u8; 6],
    remote: [u8; 6],
    /// The kernel's own name of the net device.
    ifname: String,
    ctl: ControlState,
    /// Packets received before the session took the channel
    /// (left over in the socket), handled on the first step.
    backlog: Vec<Vec<u8>>,
    /// Whether the first pump step has run for this session.
    started: bool,
    /// Encapsulated BNEP packets waiting for the channel.
    txq: alloc::collections::VecDeque<Vec<u8>>,
    /// `BNEPCONNDEL` asked for teardown.
    closing: bool,
}

static SESSIONS: SharedRegistryLock<Vec<Session>> = SharedRegistryLock::new(Vec::new());
/// Live session count, so the pump skips the lock when idle.
static SESSION_COUNT: AtomicUsize = AtomicUsize::new(0);
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

fn mac_from_bdaddr(bdaddr: &[u8; 6]) -> [u8; 6] {
    let mut mac = *bdaddr;
    mac.reverse();
    mac
}

/// `BNEPCONNADD`: hand the open BR/EDR L2CAP channel (`handle`,
/// `cid`) on controller `dev` to a new session and its net device.
/// `peer_bdaddr` is in HCI (little-endian) order. `device` is the
/// requested interface name (empty: `bnep%d`). `pending` holds
/// packets the socket received but userspace never read. Returns
/// the kernel's own name of the interface.
#[allow(clippy::too_many_arguments)]
pub fn add_connection(
    dev: u16,
    handle: u16,
    cid: u16,
    peer_bdaddr: [u8; 6],
    role: u16,
    flags: u32,
    device: &str,
    pending: Vec<Vec<u8>>,
) -> Result<String, BnepError> {
    if flags & !VALID_ADD_FLAGS != 0 {
        return Err(BnepError::InvalidFlags);
    }
    let local_bdaddr = crate::controller::get_live(dev as usize)
        .map(|c| c.info().bd_addr)
        .ok_or(BnepError::NoController)?;
    let local = mac_from_bdaddr(&local_bdaddr);
    let remote = mac_from_bdaddr(&peer_bdaddr);
    if SESSIONS.lock().iter().any(|s| s.remote == remote) {
        return Err(BnepError::Exists);
    }
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let pattern = if device.is_empty() { "bnep%d" } else { device };
    let _setup = narf_net::iface::DriverSetup::begin();
    let ifname = narf_net::iface::try_register_with_context(0, pattern, local, id, bnep_xmit, 0)
        .map_err(BnepError::Netdev)?;
    narf_net::iface::set_driver_info(&ifname, "bnep", None, String::new());
    narf_net::iface::set_link_metadata(&ifname, true, None, None);
    {
        let mut sessions = SESSIONS.lock();
        // Lost a race with another add to the same peer.
        if sessions.iter().any(|s| s.remote == remote) {
            drop(sessions);
            narf_net::iface::unregister(&ifname);
            return Err(BnepError::Exists);
        }
        sessions.push(Session {
            id,
            dev,
            handle,
            cid,
            role,
            local,
            remote,
            ifname: ifname.clone(),
            ctl: ControlState::new(flags),
            backlog: pending,
            started: false,
            txq: alloc::collections::VecDeque::new(),
            closing: false,
        });
        SESSION_COUNT.store(sessions.len(), Ordering::Release);
    }
    crate::pump::kick(dev as usize);
    Ok(ifname)
}

/// `BNEPCONNDEL`: tear down the session to the peer MAC `dst`.
pub fn del_connection(flags: u32, dst: [u8; 6]) -> Result<(), BnepError> {
    if flags != 0 {
        return Err(BnepError::InvalidFlags);
    }
    let dev = {
        let mut sessions = SESSIONS.lock();
        let s = sessions
            .iter_mut()
            .find(|s| s.remote == dst && !s.closing)
            .ok_or(BnepError::NotFound)?;
        s.closing = true;
        s.dev
    };
    crate::pump::kick(dev as usize);
    Ok(())
}

/// `device` is still the kernel's name: [`current_name`] turns it into the
/// one in use, once the sessions are unlocked.
fn conninfo(s: &Session) -> ConnInfo {
    ConnInfo {
        flags: s.ctl.flags & VALID_ADD_FLAGS,
        role: s.role,
        state: BT_CONNECTED,
        dst: s.remote,
        device: s.ifname.clone(),
    }
}

/// `dev->name`: what programs call the interface now. Asks the interface
/// table, which has locks of its own.
fn current_name(mut info: ConnInfo) -> ConnInfo {
    info.device = String::from(&*narf_net::iface::ifname_of(&info.device));
    info
}

/// `BNEPGETCONNLIST`: every live session.
pub fn conn_list() -> Vec<ConnInfo> {
    let live: Vec<ConnInfo> = SESSIONS
        .lock()
        .iter()
        .filter(|s| !s.closing)
        .map(conninfo)
        .collect();
    live.into_iter().map(current_name).collect()
}

/// `BNEPGETCONNINFO`: the session to peer MAC `dst`.
pub fn conn_info(dst: [u8; 6]) -> Option<ConnInfo> {
    let live = SESSIONS
        .lock()
        .iter()
        .find(|s| s.remote == dst && !s.closing)
        .map(conninfo);
    live.map(current_name)
}

/// Net device transmit hook: filter, compress and queue the frame,
/// then wake the controller's pump to send it.
fn bnep_xmit(cookie: u64, frame: &[u8], _meta: narf_net::TxMeta) -> Result<(), ()> {
    let dev = {
        let mut sessions = SESSIONS.lock();
        let s = sessions
            .iter_mut()
            .find(|s| s.id == cookie && !s.closing)
            .ok_or(())?;
        if !s.ctl.filters.passes(frame) {
            // Filtered frames are dropped quietly, as Linux does.
            return Ok(());
        }
        if s.txq.len() >= TX_QUEUE_CAP {
            return Err(());
        }
        let pkt = encapsulate(frame, &s.local, &s.remote).ok_or(())?;
        s.txq.push_back(pkt);
        s.dev
    };
    crate::pump::kick(dev as usize);
    Ok(())
}

/// Controller `index` is going away: drop its sessions and their
/// net devices (the channels died with the controller).
pub fn controller_removed(index: usize) {
    let gone: Vec<String> = {
        let mut sessions = SESSIONS.lock();
        let mut gone = Vec::new();
        sessions.retain(|s| {
            let keep = s.dev as usize != index;
            if !keep {
                gone.push(s.ifname.clone());
            }
            keep
        });
        SESSION_COUNT.store(sessions.len(), Ordering::Release);
        gone
    };
    // Net-stack crossing (#4011 S4), as in `service`: session
    // state above is DRIVER_3, unregister runs nested DRIVER_0.
    let _scope =
        narf_scheduler::domain_scope::NestedDomainScope::enter(narf_lib::id::DomainId::DRIVER_0);
    for name in gone {
        narf_net::iface::unregister(&name);
    }
}

/// Handle one received packet for `s`: collect the frame to deliver
/// and the control replies to send.
fn receive(
    s: &mut Session,
    pkt: &[u8],
    replies: &mut Vec<Vec<u8>>,
    deliver: &mut Vec<(String, Vec<u8, narf_memory::SharedAlloc>)>,
) {
    let Some(res) = decapsulate(pkt, &s.local, &s.remote) else {
        return;
    };
    for msg in &res.control {
        if let Some(rsp) = s.ctl.handle(msg) {
            replies.push(rsp);
        }
    }
    if let Some(frame) = res.frame {
        // Copy into the shared seam: the frame crosses from the
        // DRIVER_3 pump to the DRIVER_0 net stack below.
        let mut shared = Vec::new_in(narf_memory::SharedAlloc);
        shared.extend_from_slice(&frame);
        deliver.push((s.ifname.clone(), shared));
    }
}

/// Send queued replies, then queued frames, while the controller's
/// outbound ACL queue has room. A session whose channel is gone is
/// marked closing.
fn flush(core: &mut PumpCore, s: &mut Session, replies: &mut Vec<Vec<u8>>) {
    for rsp in replies.drain(..) {
        if core.send_channel(s.handle, s.cid, &rsp)
            == Err(narf_filesystem::bluetooth::BtSendError::NoChannel)
        {
            s.closing = true;
        }
    }
    while core.acl_backlog() < ACL_BACKLOG_LIMIT {
        let Some(pkt) = s.txq.pop_front() else {
            break;
        };
        match core.send_channel(s.handle, s.cid, &pkt) {
            Ok(_) => {}
            Err(narf_filesystem::bluetooth::BtSendError::NoChannel) => {
                s.closing = true;
                break;
            }
            // Too big for the peer's MTU or refused: drop the frame.
            Err(_) => {}
        }
    }
}

/// Drive controller `index`'s sessions for one pump step: drain each
/// channel, answer control traffic, send what the net device queued,
/// tear down closed sessions, and deliver received frames to the
/// net stack (outside the session lock, since the stack may transmit
/// in response).
pub(crate) fn service(index: usize, core: &mut PumpCore) {
    if SESSION_COUNT.load(Ordering::Acquire) == 0 {
        return;
    }
    let mut deliver: Vec<(String, Vec<u8, narf_memory::SharedAlloc>)> = Vec::new();
    let mut gone: Vec<String> = Vec::new();
    {
        let mut sessions = SESSIONS.lock();
        for s in sessions.iter_mut().filter(|s| s.dev as usize == index) {
            if s.closing {
                continue;
            }
            let mut replies = Vec::new();
            for pkt in core::mem::take(&mut s.backlog) {
                receive(s, &pkt, &mut replies, &mut deliver);
            }
            match core.drain_channel_rx(s.handle, s.cid) {
                Some(pkts) => {
                    for pkt in pkts {
                        receive(s, &pkt, &mut replies, &mut deliver);
                    }
                }
                None => {
                    // The peer or the link closed the channel.
                    s.closing = true;
                    continue;
                }
            }
            if !s.started {
                s.started = true;
                // Userspace read the peer's Setup Connection Request
                // itself and asked the kernel to answer it: answer
                // now. When the request was still queued it has been
                // answered above, as Linux does.
                if s.ctl.flags & VALID_ADD_FLAGS != 0 && !s.ctl.setup_req_seen {
                    s.ctl.setup_rsp_sent = true;
                    replies.push(build_response(BNEP_SETUP_CONN_RSP, BNEP_SUCCESS));
                }
            }
            flush(core, s, &mut replies);
        }
        sessions.retain(|s| {
            if s.dev as usize == index && s.closing {
                core.disconnect_channel(s.handle, s.cid);
                gone.push(s.ifname.clone());
                false
            } else {
                true
            }
        });
        SESSION_COUNT.store(sessions.len(), Ordering::Release);
    }
    // Net-stack crossing (#4011 S4): unregister and frame
    // delivery run nested in DRIVER_0; frames arrive on the
    // shared seam and the stack copies what it keeps. Session
    // and channel state above stays DRIVER_3 with the pump.
    {
        let _scope = narf_scheduler::domain_scope::NestedDomainScope::enter(
            narf_lib::id::DomainId::DRIVER_0,
        );
        for name in &gone {
            narf_net::iface::unregister(name);
        }
        deliver.retain(|(name, _)| !gone.contains(name));
        for (name, mut frame) in deliver {
            narf_net::iface::on_rx_frame_from(&name, &mut frame);
        }
    }
    // Send whatever the stack answered with in this same step.
    let mut sessions = SESSIONS.lock();
    for s in sessions
        .iter_mut()
        .filter(|s| s.dev as usize == index && !s.closing)
    {
        flush(core, s, &mut Vec::new());
    }
}

// ── Broker adapters (narf_filesystem::bluetooth) ────────────────────

pub(crate) fn broker_add(
    req: narf_filesystem::bluetooth::BnepAddRequest<'_>,
) -> Result<String, i32> {
    add_connection(
        req.dev,
        req.handle,
        req.cid,
        req.peer,
        req.role,
        req.flags,
        req.device,
        req.pending,
    )
    // `strcpy(req->device, dev->name)`.
    .map(|name| String::from(&*narf_net::iface::ifname_of(&name)))
    .map_err(BnepError::errno)
}

pub(crate) fn broker_del(flags: u32, dst: [u8; 6]) -> Result<(), i32> {
    del_connection(flags, dst).map_err(BnepError::errno)
}

/// Drop every session and its net device (tests; the pump's own
/// test reset calls this).
#[doc(hidden)]
pub fn __test_reset() {
    let gone: Vec<String> = {
        let mut sessions = SESSIONS.lock();
        SESSION_COUNT.store(0, Ordering::Release);
        sessions.drain(..).map(|s| s.ifname).collect()
    };
    for name in gone {
        narf_net::iface::unregister(&name);
    }
}

#[doc(hidden)]
#[cfg(any(test, feature = "kernel-test"))]
pub fn __test_session_count() -> usize {
    SESSIONS.lock().len()
}
