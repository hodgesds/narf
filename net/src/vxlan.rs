// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! VXLAN link-kind ABI model (#4078 remainder).
//!
//! dummy/veth/macvlan link kinds landed; vxlan is the next
//! ranked kind. This module is its ABI core from Linux
//! `drivers/net/vxlan/` and `include/uapi/linux/if_link.h`: the
//! `IFLA_VXLAN_*` attribute validation (VNI range, port defaults,
//! source-port range, ageing), and the 8-byte VXLAN header codec
//! with the I-flag/VNI layout. Registering the link kind and the
//! UDP datapath/FDB remain the #4078 remainder.

/// Default VXLAN UDP destination port (IANA).
pub const DEFAULT_PORT: u16 = 4789;
/// Largest valid VNI (24-bit).
pub const MAX_VNI: u32 = 0x00ff_ffff;
/// VXLAN header length.
pub const HEADER_LEN: usize = 8;
/// Header flag: VNI present (`VXLAN_HF_VNI`).
pub const HF_VNI: u8 = 0x08;

/// Validated VXLAN link parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VxlanParams {
    /// Virtual network identifier (0..=MAX_VNI).
    pub vni: u32,
    /// UDP destination port.
    pub dst_port: u16,
    /// Source port range low (0 = kernel default).
    pub src_port_min: u16,
    /// Source port range high (0 = kernel default).
    pub src_port_max: u16,
    /// FDB learning enabled.
    pub learning: bool,
    /// ARP proxy enabled.
    pub proxy: bool,
    /// Remote checksum offload.
    pub rsc: bool,
    /// L2 miss notification.
    pub l2miss: bool,
    /// L3 miss notification.
    pub l3miss: bool,
    /// TTL for outer IP (0 = inherit).
    pub ttl: u8,
    /// TOS for outer IP (0 = inherit).
    pub tos: u8,
    /// FDB ageing seconds (0 = no ageing).
    pub ageing: u32,
    /// `IFLA_VXLAN_LIMIT`: FDB entries (0 = no limit).
    pub addrmax: u32,
}

impl Default for VxlanParams {
    fn default() -> Self {
        Self {
            vni: 0,
            dst_port: DEFAULT_PORT,
            src_port_min: 0,
            src_port_max: 0,
            learning: true,
            proxy: false,
            rsc: false,
            l2miss: false,
            l3miss: false,
            ttl: 0,
            tos: 0,
            ageing: 300,
            addrmax: 0,
        }
    }
}

/// Why parameters were refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VxlanError {
    /// VNI above the 24-bit maximum.
    BadVni,
    /// Destination port 0.
    BadPort,
    /// Source range inverted or half-specified.
    BadSrcRange,
    /// Proxy requires learning (Linux refuses proxy without it
    /// in the default configuration path).
    ProxyNeedsLearning,
}

/// Validate link parameters the way `vxlan_newlink` does.
pub fn validate(params: &VxlanParams) -> Result<(), VxlanError> {
    if params.vni > MAX_VNI {
        return Err(VxlanError::BadVni);
    }
    if params.dst_port == 0 {
        return Err(VxlanError::BadPort);
    }
    match (params.src_port_min, params.src_port_max) {
        (0, 0) => {}
        (min, max) if min > 0 && max >= min => {}
        _ => return Err(VxlanError::BadSrcRange),
    }
    if params.proxy && !params.learning {
        return Err(VxlanError::ProxyNeedsLearning);
    }
    Ok(())
}

/// Encode the VXLAN header for `vni`.
pub fn encode_header(vni: u32) -> Option<[u8; HEADER_LEN]> {
    if vni > MAX_VNI {
        return None;
    }
    let mut out = [0u8; HEADER_LEN];
    out[0] = HF_VNI;
    out[4] = u8::try_from(vni >> 16).ok()?;
    out[5] = u8::try_from((vni >> 8) & 0xff).ok()?;
    out[6] = u8::try_from(vni & 0xff).ok()?;
    Some(out)
}

/// Decode a VXLAN header, returning the VNI. Headers without the
/// I-flag or with reserved bits set refuse.
pub fn decode_header(data: &[u8]) -> Option<u32> {
    if data.len() < HEADER_LEN {
        return None;
    }
    if data[0] & HF_VNI == 0 || data[0] & !HF_VNI != 0 {
        return None;
    }
    if data[1] != 0 || data[2] != 0 || data[3] != 0 || data[7] != 0 {
        return None;
    }
    Some((u32::from(data[4]) << 16) | (u32::from(data[5]) << 8) | u32::from(data[6]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_validation() {
        let p = VxlanParams {
            vni: 100,
            ..VxlanParams::default()
        };
        assert_eq!(validate(&p), Ok(()));
        assert_eq!(p.dst_port, 4789);
        let bad = VxlanParams {
            vni: MAX_VNI + 1,
            ..VxlanParams::default()
        };
        assert_eq!(validate(&bad), Err(VxlanError::BadVni));
        let bad = VxlanParams {
            src_port_min: 5000,
            src_port_max: 4000,
            ..VxlanParams::default()
        };
        assert_eq!(validate(&bad), Err(VxlanError::BadSrcRange));
        let bad = VxlanParams {
            proxy: true,
            learning: false,
            ..VxlanParams::default()
        };
        assert_eq!(validate(&bad), Err(VxlanError::ProxyNeedsLearning));
    }

    #[test]
    fn header_codec() {
        let h = encode_header(0x01_02_03).expect("valid");
        assert_eq!(h, [HF_VNI, 0, 0, 0, 0x01, 0x02, 0x03, 0]);
        assert_eq!(decode_header(&h), Some(0x01_02_03));
        assert!(encode_header(MAX_VNI + 1).is_none());
        let mut bad = h;
        bad[0] = 0;
        assert_eq!(decode_header(&bad), None, "I-flag clear");
        let mut bad = h;
        bad[7] = 1;
        assert_eq!(decode_header(&bad), None, "reserved byte set");
    }
}

// ── kernel smoke ─────────────────────────────────────────────────
#[cfg(any(test, feature = "kernel-test"))]
mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_vxlan() -> TestResult {
        match encode_header(42).and_then(|h| decode_header(&h)) {
            Some(42) => TestResult::Pass,
            _ => TestResult::Fail("vxlan header codec wrong"),
        }
    }
    kernel_test_in!("net/vxlan", smoke_vxlan);

    const NAME: &str = "vxfdbt0";
    const NET_NS: u64 = 0;
    const PORT: u16 = 47_890;
    const VNI: u32 = 0x5f_d001;

    /// The UDP datagram of a frame from `mac(i)`.
    fn datagram(i: u8) -> Vec<u8> {
        let mut out = alloc::vec![0u8; 8];
        out[2..4].copy_from_slice(&PORT.to_be_bytes());
        out.extend_from_slice(&encode_header(VNI).unwrap_or_default());
        let mut frame = [0u8; 60];
        frame[..6].fill(0xff);
        frame[6..12].copy_from_slice(&mac(i));
        frame[12..14].copy_from_slice(&0x88b5u16.to_be_bytes());
        out.extend_from_slice(&frame);
        out
    }

    fn mac(i: u8) -> [u8; 6] {
        [0x02, 0, 0, 0xfe, 0, i]
    }

    /// `IFLA_VXLAN_LIMIT` limits what a device learns and what can be added
    /// (-ENOSPC); learned addresses leave after `IFLA_VXLAN_AGEING`.
    fn smoke_vxlan_fdb_limit_and_ageing() -> TestResult {
        let run = (|| -> Result<(), &'static str> {
            let _ = vxlan_dellink(NAME);
            let mut data = Vec::new();
            put_attr(&mut data, IFLA_VXLAN_ID, &VNI.to_ne_bytes());
            put_attr(&mut data, IFLA_VXLAN_PORT, &PORT.to_be_bytes());
            put_attr(&mut data, IFLA_VXLAN_LIMIT, &3u32.to_ne_bytes());
            let req = LinkReq {
                ifname: Some(NAME),
                ..LinkReq::default()
            };
            vxlan_newlink(&req, Some(&data)).map_err(|_| "could not create the device")?;
            iface::set_link_state(NAME, true);
            vxlan_fdb_add(NAME, mac(1), [192, 0, 2, 1]).map_err(|_| "static entry")?;
            let received = || iface::lookup(NAME).map_or(0, |d| d.stats.rx_packets);
            let before = received();
            for i in 2..=6 {
                if !encap_rcv_v4(NET_NS, [192, 0, 2, i], [192, 0, 2, 9], &datagram(i), 0) {
                    return Err("the device did not take its datagram");
                }
            }
            if received() != before + 5 {
                return Err("the inner frames were not received in the call");
            }
            if vxlan_fdb_dump(NAME).len() != 3 {
                return Err("want the static entry and two learned addresses");
            }
            if vxlan_fdb_add(NAME, mac(7), [192, 0, 2, 7]) != Err(ENOSPC) {
                return Err("adding to a full table must be -ENOSPC");
            }
            let now = l2_fdb::now_ms();
            vxlan_tick(now + 290_000);
            if vxlan_fdb_dump(NAME).len() != 3 {
                return Err("an address left before 300 seconds");
            }
            vxlan_tick(now + 301_000);
            if vxlan_fdb_dump(NAME) != [(mac(1), Gateway::from([192, 0, 2, 1]), true)] {
                return Err("want only the static entry after 300 seconds");
            }
            Ok(())
        })();
        let _ = vxlan_dellink(NAME);
        match run {
            Ok(()) => TestResult::Pass,
            Err(e) => TestResult::Fail(e),
        }
    }
    kernel_test_in!("net/vxlan", smoke_vxlan_fdb_limit_and_ageing);

    /// `vxlan_fdb_notify`: listeners hear of an address that a device learns, that is behind
    /// another host, that somebody enters, and that is gone.
    fn changes_of_the_addresses_are_told() -> TestResult {
        use crate::ipv6_conf_tests::{attr, told};
        const DEV: &str = "vxfdbt1";
        /// `RTNLGRP_NEIGH`.
        const GROUP: u32 = 1 << 2;
        const NEW: u8 = 28;
        const GONE: u8 = 29;
        const HOSTS: [[u8; 4]; 2] = [[192, 0, 2, 21], [192, 0, 2, 22]];
        let run = || -> Result<(), &'static str> {
            let mut data = Vec::new();
            put_attr(&mut data, IFLA_VXLAN_ID, &VNI.to_ne_bytes());
            put_attr(&mut data, IFLA_VXLAN_PORT, &PORT.to_be_bytes());
            let req = LinkReq {
                ifname: Some(DEV),
                ..LinkReq::default()
            };
            vxlan_newlink(&req, Some(&data)).map_err(|_| "could not create the device")?;
            iface::set_link_state(DEV, true);
            let own = iface::ifindex_of(DEV).ok_or("the device is gone")?;
            // The type, the state, the flags and the host of each message about `mac(9)`.
            let hear = |happens: &dyn Fn()| -> Vec<(u8, u8, u8, Vec<u8>)> {
                let messages = told(NET_NS, GROUP, happens);
                let of_it = messages.iter().filter(|m| {
                    attr(m, 12, 2) == Some(&mac(9)[..]) && m[20..24] == own.to_ne_bytes()
                });
                of_it
                    .map(|m| {
                        let host = attr(m, 12, 1).unwrap_or_default();
                        (m[4], m[24], m[26], host.to_vec())
                    })
                    .collect()
            };
            let comes = |host: [u8; 4]| {
                let _ = encap_rcv_v4(NET_NS, host, [192, 0, 2, 9], &datagram(9), 0);
            };
            let of =
                |kind: u8, state: u8, host: [u8; 4]| alloc::vec![(kind, state, 2, host.to_vec())];
            if hear(&|| comes(HOSTS[0])) != of(NEW, 2, HOSTS[0]) {
                return Err("listeners do not hear of an address that is learned");
            }
            if !hear(&|| comes(HOSTS[0])).is_empty() {
                return Err("an address that is seen again is told of");
            }
            if hear(&|| comes(HOSTS[1])) != of(NEW, 2, HOSTS[1]) {
                return Err("listeners do not hear of an address that has moved");
            }
            let later = l2_fdb::now_ms() + 1_000_000;
            if hear(&|| vxlan_tick(later)) != of(GONE, 4, HOSTS[1]) {
                return Err("listeners do not hear of an address that was not seen for long");
            }
            let enters = || {
                let _ = vxlan_fdb_add(DEV, mac(9), HOSTS[0]);
            };
            if hear(&enters) != of(NEW, 0x80, HOSTS[0]) || !hear(&enters).is_empty() {
                return Err("listeners do not hear once of an address that somebody enters");
            }
            let deletes = || {
                let _ = vxlan_fdb_del(DEV, mac(9));
            };
            if hear(&deletes) != of(GONE, 0x80, HOSTS[0]) {
                return Err("listeners do not hear of an address that somebody deletes");
            }
            comes(HOSTS[0]);
            let ends = || {
                let _ = vxlan_dellink(DEV);
            };
            if hear(&ends) != of(GONE, 2, HOSTS[0]) {
                return Err("listeners do not hear of the addresses of a device that ends");
            }
            Ok(())
        };
        let result = run();
        let _ = vxlan_dellink(DEV);
        match result {
            Ok(()) => TestResult::Pass,
            Err(why) => TestResult::Fail(why),
        }
    }
    kernel_test_in!("net/vxlan", changes_of_the_addresses_are_told);

    /// `vxlan_handle_lowerdev_unregister`: a device over `IFLA_VXLAN_LINK` goes when
    /// that one leaves the network namespace, and it is found by its number there.
    fn smoke_vxlan_goes_with_its_lower_device() -> TestResult {
        const DEV: &str = "vxlowt1";
        const LOWER: &str = "vxlowt0";
        const NET: u64 = 0x7678_6c00;
        fn discard(_: &[u8], _meta: crate::TxMeta) -> Result<(), ()> {
            Ok(())
        }
        crate::create_network_namespace(NET);
        let run = (|| -> Result<(), &'static str> {
            iface::register(LOWER, mac(9), discard);
            let lower = iface::ifindex_of(LOWER).ok_or("no lower device")?;
            let newlink = |net_ns_id, link: u32| {
                let mut data = Vec::new();
                put_attr(&mut data, IFLA_VXLAN_ID, &(VNI + 1).to_ne_bytes());
                put_attr(&mut data, IFLA_VXLAN_PORT, &(PORT + 1).to_be_bytes());
                put_attr(&mut data, IFLA_VXLAN_LINK, &link.to_ne_bytes());
                let req = LinkReq {
                    ifname: Some(DEV),
                    net_ns_id,
                    ..LinkReq::default()
                };
                vxlan_newlink(&req, Some(&data))
            };
            if newlink(NET, lower) != Err(ENODEV) {
                return Err("a number names a device of another namespace");
            }
            newlink(0, lower).map_err(|_| "could not create the device")?;
            let ops = link_ops::ops_of(DEV).ok_or("no kind")?;
            if (ops.get_iflink)(DEV) != Some(lower) {
                return Err("the device is not over the lower one");
            }
            iface::dev_change_net_namespace(LOWER, NET).map_err(|_| "the move failed")?;
            if iface::lookup(DEV).is_some() || iface::lookup_in(NET, LOWER).is_none() {
                return Err("the device stayed when its lower device left");
            }
            Ok(())
        })();
        let _ = vxlan_dellink(DEV);
        iface::unregister(LOWER);
        crate::release_network_namespace(NET);
        match run {
            Ok(()) => TestResult::Pass,
            Err(e) => TestResult::Fail(e),
        }
    }
    kernel_test_in!("net/vxlan", smoke_vxlan_goes_with_its_lower_device);
}

// ── link kind + datapath ─────────────────────────────────────────
//
// `vxlan_link_ops`: `ip link add vxlan0 type vxlan id 100 remote
// 10.0.0.2 dstport 4789` (or `group 239.0.0.1`). Transmit
// encapsulates the Ethernet frame in VXLAN/UDP toward the FDB
// destination for the frame's MAC, falling back to the configured
// remote/group, which `IFLA_VXLAN_LINK` is in while the device is up
// (`group`); receive (`encap_rcv_v4`, called from the UDP demux
// before the socket table, as `udp_queue_rcv_one_skb` →
// `vxlan_rcv`) decapsulates, learns the source MAC → outer IP, and
// delivers the inner frame on the vxlan device.
//
// A device with an IPv6 address of its own or of the other end
// (`LOCAL6`/`GROUP6`) sends and receives over IPv6 (`v6`,
// `encap_rcv_v6`), any other over IPv4.
// The FDB
// (`crate::l2_fdb`) ages after `IFLA_VXLAN_AGEING` (300 s), holds at
// most `IFLA_VXLAN_LIMIT` entries and is manageable via
// `vxlan_fdb_add`/`del`/`dump` (bridge-family neighbour ops).

extern crate alloc;

mod group;

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use narf_lib::tcb_arena::TcbArc;
use narf_lib::tcb_arena::TcbVec;
use narf_lib::tcb_map::TcbSet;

use narf_lib::sync::{lock_with_spare, IrqSafeSpinLock};

use crate::iface::{self, DevUid};
use crate::l2_fdb::{self, Fdb, FdbLimits};
use crate::macvlan::port::completed;
use crate::netdev_notifier::{self, NetdevNotifierInfo};
use crate::netlink_route::link_ops::{self, LinkReq, RtnlLinkOps};
use crate::netlink_route::{rtmsg_ifinfo, vxlan_fdb_notify, FdbChange, FdbDst, RTM_DELLINK};
use crate::nexthop::Gateway;

const EPERM: i32 = 1;
const EEXIST: i32 = 17;
const EINVAL: i32 = 22;
const ENOSPC: i32 = 28;
const ENODEV: i32 = 19;
const EOPNOTSUPP: i32 = 95;
const EADDRNOTAVAIL: i32 = 99;
const EAFNOSUPPORT: i32 = 97;
const ERANGE: i32 = 34;

/// `IFLA_VXLAN_*` (include/uapi/linux/if_link.h).
pub const IFLA_VXLAN_ID: u16 = 1;
pub const IFLA_VXLAN_GROUP: u16 = 2;
pub const IFLA_VXLAN_LINK: u16 = 3;
pub const IFLA_VXLAN_LOCAL: u16 = 4;
pub const IFLA_VXLAN_TTL: u16 = 5;
pub const IFLA_VXLAN_TOS: u16 = 6;
pub const IFLA_VXLAN_LEARNING: u16 = 7;
pub const IFLA_VXLAN_AGEING: u16 = 8;
pub const IFLA_VXLAN_LIMIT: u16 = 9;
pub const IFLA_VXLAN_PORT_RANGE: u16 = 10;
pub const IFLA_VXLAN_PROXY: u16 = 11;
pub const IFLA_VXLAN_RSC: u16 = 12;
pub const IFLA_VXLAN_L2MISS: u16 = 13;
pub const IFLA_VXLAN_L3MISS: u16 = 14;
pub const IFLA_VXLAN_PORT: u16 = 15;
pub const IFLA_VXLAN_GROUP6: u16 = 16;
pub const IFLA_VXLAN_LOCAL6: u16 = 17;
pub const IFLA_VXLAN_UDP_CSUM: u16 = 18;
pub const IFLA_VXLAN_UDP_ZERO_CSUM6_TX: u16 = 19;
pub const IFLA_VXLAN_UDP_ZERO_CSUM6_RX: u16 = 20;
pub const IFLA_VXLAN_REMCSUM_TX: u16 = 21;
pub const IFLA_VXLAN_REMCSUM_RX: u16 = 22;
/// `IFLA_VXLAN_COLLECT_METADATA`.
pub const IFLA_VXLAN_EXTERNAL: u16 = 25;
pub const IFLA_VXLAN_LABEL: u16 = 26;
pub const IFLA_VXLAN_VNIFILTER: u16 = 30;
pub const IFLA_VXLAN_LABEL_POLICY: u16 = 32;
/// `IFLA_VXLAN_REMOTE` is not a uapi attr; `iproute2` sends the
/// unicast remote as `IFLA_VXLAN_GROUP` with a unicast address.
const IFLA_VXLAN_REMOTE: u16 = IFLA_VXLAN_GROUP;

pub(crate) mod object;
pub(crate) mod v6;

/// Where frames to an address go.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Remote {
    /// The other end of the tunnel.
    Ip(Gateway),
    /// The other ends that a group of next hop objects has ([`object`]), with the state
    /// that the entry was given.
    Object { id: u32, state: u16 },
}

impl From<Remote> for FdbDst {
    fn from(remote: Remote) -> Self {
        match remote {
            Remote::Ip(ip) => Self::Ip(ip),
            Remote::Object { id, state } => Self::Object { id, state },
        }
    }
}

type VxlanFdb = Fdb<Remote>;

#[derive(Clone, Debug)]
struct VxlanDev {
    id: u64,
    name: narf_lib::tcb_arena::TcbString,
    net_ns_id: u64,
    params: VxlanParams,
    local: Option<[u8; 4]>,
    remote: Option<[u8; 4]>,
    /// `dst->remote_ifindex`: the device of `net_ns_id` that it sends on.
    link: DevUid,
    udp_csum: bool,
    /// `netif_running`.
    running: bool,
    /// Shared with the per-frame copies of this structure.
    fdb: TcbArc<VxlanFdb>,
    local6: Option<[u8; 16]>,
    remote6: Option<[u8; 16]>,
    vnifilter: bool,
    vni_list: TcbSet<u32>,
    /// `__be32`.
    label: u32,
    /// `VXLAN_LABEL_INHERIT`: the flow label is that of the packet in the frame.
    inherits_label: bool,
    zero_csum6: ZeroCsum6,
}

/// `VXLAN_F_UDP_ZERO_CSUM6_TX` and `_RX`: datagrams over IPv6 go out, and are taken,
/// without a checksum.
#[derive(Clone, Copy, Debug, Default)]
struct ZeroCsum6 {
    tx: bool,
    rx: bool,
}

impl VxlanDev {
    /// `VXLAN_F_IPV6`.
    fn is_v6(&self) -> bool {
        self.local6.is_some() || self.remote6.is_some()
    }

    /// `default_dst.remote_ip`.
    fn remote_end(&self) -> Option<Gateway> {
        let v6 = self.remote6.map(Gateway::V6);
        self.remote.map(Gateway::from).or(v6)
    }

    /// `vxlan_vni_in_use`: whether this device, which sends in the same namespace, gets
    /// the frames that a new one with `data` below `link` is to get.
    fn is_in_the_way_of(&self, data: &VxlanData, link: DevUid) -> bool {
        self.params.vni == data.params.vni
            && self.params.dst_port == data.params.dst_port
            && self.is_v6() == data.is_v6()
            && self.zero_csum6.rx == data.zero_csum6.rx
            && (!data.is_on_link() || self.link == link)
    }
}

static DEVS: IrqSafeSpinLock<TcbVec<VxlanDev>> = IrqSafeSpinLock::new(TcbVec::new());
static NR_DEVS: AtomicUsize = AtomicUsize::new(0);
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

fn active() -> bool {
    NR_DEVS.load(Ordering::Acquire) != 0
}

/// Whether `name` is a vxlan device.
pub fn is_vxlan(name: &str) -> bool {
    active() && DEVS.lock().iter().any(|d| d.name == name)
}

#[derive(Clone, Debug, Default)]
struct VxlanData {
    params: VxlanParams,
    has_id: bool,
    local: Option<[u8; 4]>,
    remote: Option<[u8; 4]>,
    link: u32,
    udp_csum: bool,
    local6: Option<[u8; 16]>,
    remote6: Option<[u8; 16]>,
    vnifilter: bool,
    label: u32,
    inherits_label: bool,
    zero_csum6: ZeroCsum6,
}

impl VxlanData {
    /// `VXLAN_F_IPV6`.
    fn is_v6(&self) -> bool {
        self.local6.is_some() || self.remote6.is_some()
    }

    /// `VXLAN_F_IPV6_LINKLOCAL`.
    fn is_on_link(&self) -> bool {
        self.local6.is_some_and(|ip| v6::is_link_local(&ip))
    }

    /// The addresses and the flow label in `vxlan_config_validate`.
    fn check_family(&self) -> Result<bool, &'static str> {
        let is_v6 = self.is_v6();
        if is_v6 && (self.local.is_some() || self.remote.is_some()) {
            return Err("Local and remote address must be from the same family");
        }
        if self.local.is_some_and(|ip| ip[0] & 0xf0 == 0xe0)
            || self.local6.is_some_and(|ip| ip[0] == 0xff)
        {
            return Err("Local address cannot be multicast");
        }
        let remote = self.remote6.unwrap_or_default();
        let fits = if self.is_on_link() {
            remote == [0; 16] || v6::is_link_local(&remote) || v6::is_group_on_link(&remote)
        } else {
            !v6::is_link_local(&remote)
        };
        if !fits {
            return Err("Invalid combination of local and remote address scopes");
        }
        if self.label != 0 && !is_v6 {
            return Err("Label attribute only applies to IPv6 VXLAN devices");
        }
        // It would need IFLA_VXLAN_COLLECT_METADATA, which no device here has.
        if self.vnifilter {
            return Err("vxlan vnifilter only valid in collect metadata mode");
        }
        if self.inherits_label && !is_v6 {
            return Err("Label policy only applies to IPv6 VXLAN devices");
        }
        Ok(is_v6)
    }

    /// What `vxlan_config_validate` asks of the device `lower` that it sends on.
    fn check_lower(&self, lower: Option<&iface::NetIfaceSnapshot>) -> Result<(), Refusal> {
        let Some(lower) = lower else {
            if group::is_multicast(self.remote, self.remote6) {
                let text = "Local interface required for multicast remote destination";
                return Err((EINVAL, text));
            }
            if self.is_on_link() {
                let text = "Local interface required for link-local local/remote addresses";
                return Err((EINVAL, text));
            }
            return Ok(());
        };
        if self.is_v6() && crate::ipv6::conf::is_disabled(lower.net_ns_id, &lower.name) {
            return Err((EPERM, "IPv6 support disabled by administrator"));
        }
        Ok(())
    }
}

/// An errno, and the text for the extended answer.
type Refusal = (i32, &'static str);

fn parse_data(raw: &[u8]) -> Result<VxlanData, i32> {
    let mut data = VxlanData {
        params: VxlanParams::default(),
        udp_csum: true,
        ..VxlanData::default()
    };
    let mut off = 0usize;
    while off + 4 <= raw.len() {
        let len = u16::from_ne_bytes([raw[off], raw[off + 1]]) as usize;
        let kind = u16::from_ne_bytes([raw[off + 2], raw[off + 3]]) & 0x3fff;
        if len < 4 || off + len > raw.len() {
            return Err(EINVAL);
        }
        let value = &raw[off + 4..off + len];
        let u32v = |v: &[u8]| -> Result<u32, i32> {
            let a: [u8; 4] = v.get(..4).ok_or(EINVAL)?.try_into().unwrap();
            Ok(u32::from_ne_bytes(a))
        };
        let u16v = |v: &[u8]| -> Result<u16, i32> {
            let a: [u8; 2] = v.get(..2).ok_or(EINVAL)?.try_into().unwrap();
            Ok(u16::from_ne_bytes(a))
        };
        let u8v = |v: &[u8]| -> Result<u8, i32> { v.first().copied().ok_or(EINVAL) };
        let ipv4 = |v: &[u8]| -> Result<[u8; 4], i32> {
            v.get(..4).ok_or(EINVAL)?.try_into().map_err(|_| EINVAL)
        };
        match kind {
            IFLA_VXLAN_ID => {
                data.params.vni = u32v(value)?;
                data.has_id = true;
            }
            IFLA_VXLAN_GROUP => data.remote = Some(ipv4(value)?),
            IFLA_VXLAN_LINK => data.link = u32v(value)?,
            IFLA_VXLAN_LOCAL => data.local = Some(ipv4(value)?),
            IFLA_VXLAN_TTL => data.params.ttl = u8v(value)?,
            IFLA_VXLAN_TOS => data.params.tos = u8v(value)?,
            IFLA_VXLAN_LEARNING => data.params.learning = u8v(value)? != 0,
            IFLA_VXLAN_AGEING => data.params.ageing = u32v(value)?,
            IFLA_VXLAN_PORT_RANGE => {
                // `struct ifla_vxlan_port_range { __be16 low, high }`.
                let low: [u8; 2] = value.get(..2).ok_or(EINVAL)?.try_into().unwrap();
                let high: [u8; 2] = value.get(2..4).ok_or(EINVAL)?.try_into().unwrap();
                data.params.src_port_min = u16::from_be_bytes(low);
                data.params.src_port_max = u16::from_be_bytes(high);
            }
            IFLA_VXLAN_PROXY => data.params.proxy = u8v(value)? != 0,
            IFLA_VXLAN_RSC => data.params.rsc = u8v(value)? != 0,
            IFLA_VXLAN_L2MISS => data.params.l2miss = u8v(value)? != 0,
            IFLA_VXLAN_L3MISS => data.params.l3miss = u8v(value)? != 0,
            IFLA_VXLAN_PORT => {
                // `__be16` on the wire.
                let a: [u8; 2] = value.get(..2).ok_or(EINVAL)?.try_into().unwrap();
                data.params.dst_port = u16::from_be_bytes(a);
            }
            IFLA_VXLAN_UDP_CSUM => data.udp_csum = u8v(value)? != 0,
            IFLA_VXLAN_LIMIT => data.params.addrmax = u32v(value)?,
            IFLA_VXLAN_EXTERNAL if u8v(value)? == 0 => {}
            IFLA_VXLAN_VNIFILTER => data.vnifilter = u8v(value)? != 0,
            IFLA_VXLAN_LABEL_POLICY => {
                data.inherits_label = match u32v(value)? {
                    0 => false,
                    1 => true,
                    _ => return Err(ERANGE),
                }
            }
            IFLA_VXLAN_LABEL => data.label = u32v(value)? & crate::ipv6::flowlabel::MASK.to_be(),
            IFLA_VXLAN_UDP_ZERO_CSUM6_TX => data.zero_csum6.tx = u8v(value)? != 0,
            IFLA_VXLAN_UDP_ZERO_CSUM6_RX => data.zero_csum6.rx = u8v(value)? != 0,
            IFLA_VXLAN_LOCAL6 => {
                data.local6 = Some(value.get(..16).ok_or(EINVAL)?.try_into().unwrap())
            }
            IFLA_VXLAN_GROUP6 => {
                data.remote6 = Some(value.get(..16).ok_or(EINVAL)?.try_into().unwrap())
            }
            _ => {
                link_ops::set_extack("vxlan: option not supported");
                return Err(EOPNOTSUPP);
            }
        }
        let _ = u16v;
        let _ = IFLA_VXLAN_REMOTE;
        off += (len + 3) & !3;
    }
    // `vxlan_nl2conf`: next to an IPv4 address the IPv6 one is not looked at.
    if data.remote.is_some() {
        data.remote6 = None;
    }
    if data.local.is_some() {
        data.local6 = None;
    }
    validate(&data.params).map_err(|_| {
        link_ops::set_extack("vxlan: invalid parameters");
        EINVAL
    })?;
    Ok(data)
}

fn valid_ether_addr(mac: &[u8]) -> bool {
    mac.len() == 6 && mac[0] & 1 == 0 && mac.iter().any(|b| *b != 0)
}

fn random_mac(id: u64) -> [u8; 6] {
    let mut mac = [0u8; 6];
    if narf_crypto::try_fill_random_bytes(&mut mac).is_err() {
        mac = [0x02, 0, 0, 0, (id >> 8) as u8, id as u8];
        if mac[4] == 0 && mac[5] == 0 {
            mac[5] = 1;
        }
    }
    mac[0] = (mac[0] & 0xfe) | 0x02;
    mac
}

fn vxlan_validate(req: &LinkReq<'_>, data: Option<&[u8]>) -> Result<(), i32> {
    if let Some(addr) = req.address_raw {
        if addr.len() != 6 {
            link_ops::set_extack("vxlan: Invalid link address");
            return Err(EINVAL);
        }
        if !valid_ether_addr(addr) {
            link_ops::set_extack("vxlan: Invalid link address");
            return Err(EADDRNOTAVAIL);
        }
    }
    match data {
        Some(raw) => {
            let data = parse_data(raw)?;
            if !data.has_id {
                link_ops::set_extack("vxlan: id is required");
                return Err(EINVAL);
            }
        }
        None => {
            link_ops::set_extack("vxlan: id is required");
            return Err(EINVAL);
        }
    }
    Ok(())
}

fn vxlan_newlink(req: &LinkReq<'_>, data: Option<&[u8]>) -> Result<String, i32> {
    let data = parse_data(data.ok_or(EINVAL)?)?;
    let refuse = |(errno, text): Refusal| {
        link_ops::set_extack(text);
        errno
    };
    let is_v6 = data.check_family().map_err(|text| refuse((EINVAL, text)))?;
    // `vxlan_config_validate`: `__dev_get_by_index(src_net, remote_ifindex)`.
    let lower = match data.link {
        0 => None,
        number => Some(
            iface::by_index_in(req.net_ns_id, number)
                .ok_or_else(|| refuse((ENODEV, "Invalid local interface, device not found")))?,
        ),
    };
    data.check_lower(lower.as_ref()).map_err(refuse)?;
    let link = lower.as_ref().map_or(DevUid::NONE, |lower| lower.uid);
    let is_taken = DEVS
        .lock()
        .iter()
        .any(|dev| dev.net_ns_id == req.net_ns_id && dev.is_in_the_way_of(&data, link));
    if is_taken {
        let text = "A VXLAN device with the specified VNI already exists";
        return Err(refuse((EEXIST, text)));
    }
    let pattern = req.ifname.unwrap_or("vxlan%d");
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let mac = req.address.unwrap_or_else(|| random_mac(id));
    let name = iface::try_register_with_context(
        req.dev_net(),
        pattern,
        mac,
        id,
        vxlan_xmit_ctx,
        req.ifindex,
    )?;
    iface::set_send_info(&name, id, vxlan_hard_start_xmit);
    iface::set_ndo_open_stop(&name, group::open_stop);
    // `vxlan_config_apply`: no more than the device below has room for with
    // `vxlan_headroom`. Without such a device it is 1500 less that, unless requested.
    let headroom = if is_v6 { 70 } else { 50 };
    let room = lower.map(|lower| lower.mtu.saturating_sub(headroom).max(68));
    let mtu = match req.mtu {
        Some(mtu) => room.map_or(mtu, |room| mtu.min(room)),
        None => room.unwrap_or(1500 - headroom),
    };
    if let Err(e) = iface::try_set_mtu(&name, mtu) {
        iface::unregister(&name);
        return Err(e);
    }
    iface::set_driver_info(&name, "vxlan", None, String::new());
    iface::set_offloads(&name, OFFLOADS);
    iface::set_link_metadata(&name, true, None, None);
    {
        let mut g = lock_with_spare(|| DEVS.lock(), 1);
        g.push(VxlanDev {
            id,
            name: narf_lib::tcb_arena::TcbString::copy_from_str(&name),
            net_ns_id: req.net_ns_id,
            params: data.params,
            local: data.local,
            remote: data.remote,
            link,
            udp_csum: data.udp_csum,
            running: false,
            fdb: TcbArc::new(Fdb::new()),
            local6: data.local6,
            remote6: data.remote6,
            vnifilter: data.vnifilter,
            vni_list: [data.params.vni].into_iter().collect(),
            label: data.label,
            inherits_label: data.inherits_label,
            zero_csum6: data.zero_csum6,
        });
        NR_DEVS.store(g.len(), Ordering::Release);
    }
    ensure_notifier();
    Ok(name)
}

/// `vxlan_netdevice_event`: a device that sends on one that goes away, or that
/// moves to another namespace, goes with it (`vxlan_handle_lowerdev_unregister`).
fn vxlan_netdevice_event(event: u32, info: &NetdevNotifierInfo<'_>) -> i32 {
    if event == netdev_notifier::NETDEV_UNREGISTER && active() {
        let names: Vec<String> = narf_lib::sync::snapshot_pre_reserved(
            || DEVS.lock(),
            |devs| devs.len(),
            |devs, names| {
                let on_it = devs.iter().filter(|d| d.link == info.dev.uid);
                names.extend(on_it.map(|d| String::from(d.name.as_str())));
            },
        );
        for name in names {
            if let Some(dev) = iface::lookup(&name) {
                rtmsg_ifinfo(dev.net_ns_id, &name, RTM_DELLINK);
            }
            let _ = vxlan_dellink(&name);
        }
    }
    netdev_notifier::NOTIFY_DONE
}

/// `register_netdevice_notifier(&vxlan_notifier_block)` (`vxlan_init_module`),
/// done when the first device is created.
fn ensure_notifier() {
    static NOTIFIER: netdev_notifier::NotifierBlock = netdev_notifier::NotifierBlock {
        notifier_call: vxlan_netdevice_event,
        priority: 0,
    };
    static REGISTERED: AtomicBool = AtomicBool::new(false);
    if !REGISTERED.swap(true, Ordering::AcqRel) {
        let _ = netdev_notifier::register_netdevice_notifier(&NOTIFIER);
    }
}

fn vxlan_dellink(name: &str) -> Result<(), i32> {
    let _ = group::open_stop(name, false);
    if let Some((fdb, _)) = fdb_of(name) {
        // `vxlan_flush`.
        fdb.retain(|_| false, gone_from(name));
    }
    {
        let mut g = DEVS.lock();
        let at = g.iter().position(|d| d.name == name).ok_or(ENODEV)?;
        g.remove(at);
        NR_DEVS.store(g.len(), Ordering::Release);
    }
    iface::unregister(name);
    Ok(())
}

/// `vxlan_exit_rtnl`: the devices that send in network namespace `net_ns_id`
/// go with it, wherever they are.
pub(crate) fn netns_exit(net_ns_id: u64) {
    let names: Vec<String> = narf_lib::sync::snapshot_pre_reserved(
        || DEVS.lock(),
        |devs| devs.len(),
        |devs, names| {
            let here = devs.iter().filter(|d| d.net_ns_id == net_ns_id);
            names.extend(here.map(|d| String::from(d.name.as_str())));
        },
    );
    for name in names {
        if let Some(dev) = iface::lookup(&name) {
            rtmsg_ifinfo(dev.net_ns_id, &name, RTM_DELLINK);
        }
        let _ = vxlan_dellink(&name);
    }
}

fn put_attr(out: &mut Vec<u8>, kind: u16, payload: &[u8]) {
    let len = 4 + payload.len();
    out.extend_from_slice(&(len as u16).to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(payload);
    out.resize(out.len() + ((len + 3) & !3) - len, 0);
}

/// `vxlan_fill_info`.
fn vxlan_fill_info(name: &str) -> Option<Vec<u8>> {
    let dev = DEVS.lock().iter().find(|d| d.name == name).cloned()?;
    let p = &dev.params;
    let mut out = Vec::new();
    put_attr(&mut out, IFLA_VXLAN_ID, &p.vni.to_ne_bytes());
    if let Some(remote) = dev.remote.filter(|ip| *ip != [0; 4]) {
        put_attr(&mut out, IFLA_VXLAN_GROUP, &remote);
    }
    if let Some(link) = link_ops::iflink_of(Some(dev.link)) {
        put_attr(&mut out, IFLA_VXLAN_LINK, &link.to_ne_bytes());
    }
    if let Some(local) = dev.local.filter(|ip| *ip != [0; 4]) {
        put_attr(&mut out, IFLA_VXLAN_LOCAL, &local);
    }
    put_attr(&mut out, IFLA_VXLAN_TTL, &[p.ttl]);
    put_attr(&mut out, IFLA_VXLAN_TOS, &[p.tos]);
    put_attr(&mut out, IFLA_VXLAN_LEARNING, &[u8::from(p.learning)]);
    put_attr(&mut out, IFLA_VXLAN_AGEING, &p.ageing.to_ne_bytes());
    put_attr(&mut out, IFLA_VXLAN_LIMIT, &p.addrmax.to_ne_bytes());
    let mut range = Vec::new();
    range.extend_from_slice(&p.src_port_min.to_be_bytes());
    range.extend_from_slice(&p.src_port_max.to_be_bytes());
    put_attr(&mut out, IFLA_VXLAN_PORT_RANGE, &range);
    put_attr(&mut out, IFLA_VXLAN_PROXY, &[u8::from(p.proxy)]);
    put_attr(&mut out, IFLA_VXLAN_RSC, &[u8::from(p.rsc)]);
    put_attr(&mut out, IFLA_VXLAN_L2MISS, &[u8::from(p.l2miss)]);
    put_attr(&mut out, IFLA_VXLAN_L3MISS, &[u8::from(p.l3miss)]);
    put_attr(&mut out, IFLA_VXLAN_PORT, &p.dst_port.to_be_bytes());
    put_attr(&mut out, IFLA_VXLAN_UDP_CSUM, &[u8::from(dev.udp_csum)]);
    let ZeroCsum6 { tx, rx } = dev.zero_csum6;
    put_attr(&mut out, IFLA_VXLAN_UDP_ZERO_CSUM6_TX, &[u8::from(tx)]);
    put_attr(&mut out, IFLA_VXLAN_UDP_ZERO_CSUM6_RX, &[u8::from(rx)]);
    if let Some(remote6) = dev.remote6.filter(|ip| *ip != [0; 16]) {
        put_attr(&mut out, IFLA_VXLAN_GROUP6, &remote6);
    }
    if let Some(local6) = dev.local6.filter(|ip| *ip != [0; 16]) {
        put_attr(&mut out, IFLA_VXLAN_LOCAL6, &local6);
    }
    put_attr(&mut out, IFLA_VXLAN_LABEL, &dev.label.to_ne_bytes());
    let policy = u32::from(dev.inherits_label);
    put_attr(&mut out, IFLA_VXLAN_LABEL_POLICY, &policy.to_ne_bytes());
    Some(out)
}

/// The `vxlan` rtnl link kind (`vxlan_link_ops`).
pub static VXLAN_LINK_OPS: RtnlLinkOps = RtnlLinkOps {
    kind: "vxlan",
    validate: vxlan_validate,
    newlink: vxlan_newlink,
    changelink: None,
    dellink: Some(vxlan_dellink),
    owns: is_vxlan,
    fill_info: vxlan_fill_info,
    get_iflink: |name| {
        let link = DEVS.lock().iter().find(|d| d.name == name).map(|d| d.link);
        link_ops::iflink_of(link)
    },
    get_link_net: |name| {
        let devs = DEVS.lock();
        devs.iter().find(|d| d.name == name).map(|d| d.net_ns_id)
    },
};

/// `NETIF_F_HW_CSUM` and `NETIF_F_GSO_SOFTWARE` of `vxlan_setup`: what is left
/// of a frame is done by the device under the tunnel, or before that by
/// [`vxlan_hard_start_xmit`]. The longest frame is the one that still fits an
/// IPv4 packet with the headers before it.
const OFFLOADS: crate::OffloadCapabilities = {
    let longest = (crate::ip_output::IP_MAX_MTU as usize - OUTER_LEN) as u32;
    crate::OffloadCapabilities {
        tx_checksum: true,
        tx_udp_checksum: true,
        max_tso_bytes: longest,
        max_tso6_bytes: longest,
        tso6_apart: true,
        max_uso_bytes: longest,
        ..crate::OffloadCapabilities::NONE
    }
};
/// The headers before the inner frame, from the outer IPv4 header on.
const OUTER_LEN: usize = crate::pkt::IPV4_HDR_LEN + crate::pkt_udp::UDP_HDR_LEN + HEADER_LEN;

/// `skb_gso_ok` for the encapsulated `frame`: what `egress`, which cuts the
/// packets inside, has to know. `None` if it cannot, or if what it would send
/// is longer than its MTU.
fn left_to(
    egress: &iface::NetIfaceSnapshot,
    frame: &[u8],
    meta: &crate::TxMeta,
    csum: bool,
) -> Option<crate::udp_sock::InnerSegments> {
    use crate::gso::{headers_of, Offload, Tunnel};
    let gso = Offload::of_tx(frame, meta).ok()?.gso;
    let mut gso = gso.filter(|gso| gso.tunnel.is_none())?;
    let l3 = headers_of(frame)?.l3;
    let longest = OUTER_LEN + gso.hdr_len + usize::from(gso.size);
    let outer = crate::pkt::ETH_HDR_LEN;
    gso.tunnel = Some(Tunnel {
        outer_v6: false,
        outer_l4: outer + crate::pkt::IPV4_HDR_LEN,
        inner_l3: outer + OUTER_LEN + l3,
        csum,
    });
    let cuts = egress.offloads.cuts(&gso, outer + OUTER_LEN + frame.len());
    (cuts && longest <= egress.mtu as usize).then_some(crate::udp_sock::InnerSegments {
        l3: (HEADER_LEN + l3) as u16,
        csum: meta.csum_l4.unwrap_or(crate::L4CsumKind::Tcp),
        size: gso.size,
    })
}

fn vxlan_xmit_ctx(cookie: u64, frame: &[u8], meta: crate::TxMeta) -> Result<(), ()> {
    vxlan_hard_start_xmit(cookie, frame, meta, iface::TxSkbInfo::default())
}

/// `vxlan_xmit`: encapsulate toward the FDB destination or the
/// configured remote/group.
fn vxlan_hard_start_xmit(
    cookie: u64,
    frame: &[u8],
    meta: crate::TxMeta,
    _info: iface::TxSkbInfo,
) -> Result<(), ()> {
    if !active() || frame.len() < crate::pkt::ETH_HDR_LEN {
        return Err(());
    }
    let dev = DEVS
        .lock()
        .iter()
        .find(|d| d.id == cookie)
        .cloned()
        .ok_or(())?;
    let dst_mac: [u8; 6] = frame[..6].try_into().unwrap();
    let bind_to_device = if dev.link == DevUid::NONE {
        0
    } else {
        iface::lookup_uid(dev.link).ok_or(())?.ifindex
    };
    let (end, own_port) = match object::lookup(&dev.fdb, &dst_mac) {
        Some(Remote::Object { id, .. }) => object::select(dev.net_ns_id, id, frame).ok_or(())?,
        Some(Remote::Ip(ip)) => (ip, None),
        None => (dev.remote_end().ok_or(())?, None),
    };
    let dst_port = own_port.unwrap_or(dev.params.dst_port);
    let header = encode_header(dev.params.vni).ok_or(())?;
    let encapsulated = |frame: &[u8]| {
        let mut payload = Vec::with_capacity(HEADER_LEN + frame.len());
        payload.extend_from_slice(&header);
        payload.extend_from_slice(frame);
        payload
    };
    // Source port: hash of inner MACs into the configured range
    // (default `ip_local_port_range`, `udp_flow_src_port`).
    let (lo, hi) = if dev.params.src_port_min < dev.params.src_port_max {
        (dev.params.src_port_min, dev.params.src_port_max)
    } else {
        crate::local_ports::range(dev.net_ns_id)
    };
    let hash = u32::from(frame[5]) ^ (u32::from(frame[11]) << 8);
    let src_port = lo + (hash % u32::from(hi - lo + 1)) as u16;
    let dst_ip = match end {
        // `vxlan_addr_any`.
        Gateway::V4(ip) if ip.0 == [0; 4] => return Err(()),
        Gateway::V4(ip) => ip.0,
        Gateway::V6(ip) => {
            return send_completed(frame, &meta, |frame| {
                let ports = [src_port, dst_port];
                v6::xmit(&dev, ip, ports, bind_to_device, &encapsulated(frame))
            });
        }
    };
    let options = crate::udp_sock::UdpOptions {
        broadcast: true,
        ip_ttl: dev.params.ttl,
        ip_tos: outer_tos(dev.params.tos, frame),
        bind_to_device,
        ip_src_override: dev.local,
        no_check_tx: !dev.udp_csum,
        ..crate::udp_sock::UdpOptions::default()
    };
    let remote = crate::udp_sock::SocketAddrV4::new(dst_ip, dst_port);
    let send = |frame: &[u8], options: &crate::udp_sock::UdpOptions| {
        let payload = encapsulated(frame);
        crate::udp_sock::udp_send_from(dev.net_ns_id, src_port, remote, &payload, options, None)
            .map(|_| ())
            .map_err(|_| ())
    };
    let inner = meta.tso_mss.and_then(|_| {
        let egress = crate::udp_sock::tunnel_egress(dev.net_ns_id, src_port, remote, &options)?;
        left_to(&egress, frame, &meta, dev.udp_csum)
    });
    if inner.is_some() {
        let options = crate::udp_sock::UdpOptions { inner, ..options };
        return send(frame, &options);
    }
    send_completed(frame, &meta, |frame| send(frame, &options))
}

/// `validate_xmit_skb` before the headers around `frame`: `send` gets every frame
/// complete.
fn send_completed(
    frame: &[u8],
    meta: &crate::TxMeta,
    send: impl Fn(&[u8]) -> Result<(), ()>,
) -> Result<(), ()> {
    if meta.csum_l4.is_none() && meta.tso_mss.is_none() {
        return send(frame);
    }
    let mut result = Err(());
    for (index, frame) in completed(frame, meta).iter().enumerate() {
        let sent = send(frame);
        result = if index == 0 { sent } else { result.and(sent) };
    }
    result
}

/// The type of the packet in `frame`, and the packet: behind the VLAN tags, if there are
/// some (`skb_vlan_inet_prepare`, `skb_protocol`).
fn packet_in(frame: &[u8]) -> (u16, &[u8]) {
    let mut at = crate::pkt::ETH_HDR_LEN;
    loop {
        let Some(&[high, low]) = frame.get(at - 2..at) else {
            return (0, &[]);
        };
        match u16::from_be_bytes([high, low]) {
            0x8100 | 0x88a8 => at += 4,
            protocol => return (protocol, &frame[at..]),
        }
    }
}

/// The type of service or traffic class of the packet around `frame`: that of the device,
/// or of the packet in the frame if the device has 1 (`ip_tunnel_get_dsfield`), with the
/// congestion bits of that packet (`ip_tunnel_ecn_encap`, `INET_ECN_encapsulate`).
fn outer_tos(tos: u8, frame: &[u8]) -> u8 {
    let inner = match packet_in(frame) {
        (crate::pkt::ETHERTYPE_IPV4, [_, tos, ..]) => *tos,
        (crate::pkt::ETHERTYPE_IPV6, [high, low, ..]) => (high << 4) | (low >> 4),
        _ => 0,
    };
    let outer = if tos == 1 { inner } else { tos };
    // Congestion that the inner packet met is not told again: 3 becomes 2.
    let ecn = match inner & 3 {
        3 => 2,
        ecn => ecn,
    };
    (outer & !3) | ecn
}

/// Whether a vxlan device of `net_ns_id` that sends over IPv6 if `v6`, and else over IPv4,
/// gets what comes to UDP `port` (`vn6_sock`, `vn4_sock`).
pub(crate) fn owns_udp_port(net_ns_id: u64, port: u16, v6: bool) -> bool {
    let is_its =
        |d: &VxlanDev| d.net_ns_id == net_ns_id && d.params.dst_port == port && d.is_v6() == v6;
    active() && DEVS.lock().iter().any(is_its)
}

/// `vxlan_rcv`: a UDP datagram for a vxlan port. Returns true when a
/// vxlan device claimed it (matching namespace + dst port + VNI).
pub fn encap_rcv_v4(
    net_ns_id: u64,
    src_ip: [u8; 4],
    _dst_ip: [u8; 4],
    datagram: &[u8],
    _in_ifindex: u32,
) -> bool {
    encap_rcv(net_ns_id, Gateway::from(src_ip), datagram)
}

/// `vxlan_rcv` of a datagram from `source`, for the devices of its address family, which
/// have a socket of that (`vn4_sock`, `vn6_sock`).
fn encap_rcv(net_ns_id: u64, source: Gateway, datagram: &[u8]) -> bool {
    if !active() || datagram.len() < 8 + HEADER_LEN {
        return false;
    }
    let dst_port = u16::from_be_bytes([datagram[2], datagram[3]]);
    let payload = &datagram[8..];
    let Some(vni) = decode_header(payload) else {
        return false;
    };
    let inner = &payload[HEADER_LEN..];
    if inner.len() < crate::pkt::ETH_HDR_LEN {
        return false;
    }
    let (name, fdb, params) = {
        let g = DEVS.lock();
        let Some(dev) = g.iter().find(|d| {
            d.net_ns_id == net_ns_id
                && d.params.dst_port == dst_port
                && d.is_v6() == matches!(source, Gateway::V6(_))
                && (d.params.vni == vni || (d.vnifilter && d.vni_list.contains(&vni)))
        }) else {
            return false;
        };
        (String::from(dev.name.as_str()), dev.fdb.clone(), dev.params)
    };
    if params.learning {
        // `vxlan_snoop`.
        let src_mac: [u8; 6] = inner[6..12].try_into().unwrap();
        let now = l2_fdb::now_ms();
        if matches!(fdb.lookup(&src_mac), Some(Remote::Object { .. })) {
            fdb.seen(&src_mac, now);
            // SKB_DROP_REASON_VXLAN_ENTRY_EXISTS.
            return true;
        }
        let remote = Remote::Ip(source);
        if src_mac[0] & 1 == 0 && fdb.learn(src_mac, remote, now, limits(&params)) {
            vxlan_fdb_notify(&name, src_mac, remote.into(), FdbChange::Learned);
        }
    }
    if let Some(ndev) = iface::lookup(&name).filter(|d| d.link_up) {
        // `gro_cells_receive`: after the packet around it.
        crate::softnet::netif_rx(&ndev, inner.to_vec(), crate::softnet::Entry::Frame);
    }
    true
}

fn limits(params: &VxlanParams) -> FdbLimits {
    FdbLimits {
        learned: 0,
        total: params.addrmax,
    }
}

/// Every vxlan device, for tests.
#[doc(hidden)]
pub fn __reset_for_test() {
    let names: Vec<String> = DEVS
        .lock()
        .iter()
        .map(|d| String::from(d.name.as_str()))
        .collect();
    for name in names {
        let _ = vxlan_dellink(&name);
    }
}

/// [`encap_rcv_v4`] of a datagram that came over IPv6: its source is the other end that
/// the device learns.
pub fn encap_rcv_v6(net_ns_id: u64, src_ip: [u8; 16], datagram: &[u8]) -> bool {
    encap_rcv(net_ns_id, Gateway::V6(src_ip), datagram)
}

/// The table and limits of a vxlan device.
fn fdb_of(name: &str) -> Option<(TcbArc<VxlanFdb>, FdbLimits)> {
    DEVS.lock()
        .iter()
        .find(|d| d.name == name)
        .map(|d| (d.fdb.clone(), limits(&d.params)))
}

/// FDB add (`bridge fdb add dev vxlan0 ... dst <ip>`): -EAFNOSUPPORT for an
/// address of another family than the device sends over, and -ENOSPC when the
/// table holds `IFLA_VXLAN_LIMIT` entries.
pub fn vxlan_fdb_add(name: &str, mac: [u8; 6], dst: impl Into<Gateway>) -> Result<(), i32> {
    let dst = dst.into();
    let (fdb, limits) = fdb_of(name).ok_or(ENODEV)?;
    let own = DEVS
        .lock()
        .iter()
        .find(|d| d.name == name)
        .map(VxlanDev::is_v6);
    if own != Some(matches!(dst, Gateway::V6(_))) {
        return Err(EAFNOSUPPORT);
    }
    let dst = Remote::Ip(dst);
    let old = fdb.entry(&mac).map(|old| (old.dst, old.is_static));
    if !fdb.set(mac, dst, true, limits) {
        return Err(ENOSPC);
    }
    // `vxlan_fdb_update_existing`: what is as it was is no news.
    if old != Some((dst, true)) {
        vxlan_fdb_notify(name, mac, dst.into(), FdbChange::Set { is_static: true });
    }
    Ok(())
}

/// FDB delete.
pub fn vxlan_fdb_del(name: &str, mac: [u8; 6]) -> Result<(), i32> {
    let (fdb, _) = fdb_of(name).ok_or(ENODEV)?;
    let entry = fdb.remove(&mac).ok_or(2)?;
    gone_from(name)(mac, &entry);
    Ok(())
}

/// `vxlan_fdb_destroy`: tells listeners of the entries that are gone from the table of the
/// device `name`.
fn gone_from(name: &str) -> impl FnMut([u8; 6], &l2_fdb::FdbEntry<Remote>) + '_ {
    move |mac, entry| {
        let is_static = entry.is_static;
        vxlan_fdb_notify(name, mac, entry.dst.into(), FdbChange::Gone { is_static });
    }
}

/// FDB dump: (mac, dst, static). Those of [`object::entries`] are apart.
pub fn vxlan_fdb_dump(name: &str) -> Vec<([u8; 6], Gateway, bool)> {
    let Some((fdb, _)) = fdb_of(name) else {
        return Vec::new();
    };
    fdb.dump()
        .into_iter()
        .filter_map(|(mac, e)| match e.dst {
            Remote::Ip(dst) => Some((mac, dst, e.is_static)),
            Remote::Object { .. } => None,
        })
        .collect()
}

/// Add a VNI to the vnifilter list (`bridge vni add`).
pub fn vxlan_vni_add(name: &str, vni: u32) -> Result<(), i32> {
    let mut g = DEVS.lock();
    let dev = g.iter_mut().find(|d| d.name == name).ok_or(ENODEV)?;
    dev.vni_list.insert(vni);
    Ok(())
}

/// FDB ageing (`vxlan_cleanup`), from [`crate::l2_fdb`]'s periodic work. An
/// ageing time of 0 keeps every entry.
pub fn vxlan_tick(now_ms: u64) {
    if !active() {
        return;
    }
    let tables = narf_lib::sync::snapshot_pre_reserved(
        || DEVS.lock(),
        |devs| devs.len(),
        |devs, tables| {
            let of_each = devs.iter().map(|d| {
                let name = String::from(d.name.as_str());
                (name, d.fdb.clone(), u64::from(d.params.ageing) * 1000)
            });
            tables.extend(of_each);
        },
    );
    for (name, fdb, ageing_ms) in tables {
        fdb.age(now_ms, ageing_ms, |mac, entry| {
            vxlan_fdb_notify(&name, mac, entry.dst.into(), FdbChange::Aged);
        });
    }
}
