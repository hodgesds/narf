// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! 802.1Q / 802.1ad VLAN devices: Linux `net/8021q` (`vlan.c`, `vlan_dev.c`,
//! `vlan_core.c`, `vlan_netlink.c`).
//!
//! `ip link add link eth0 name eth0.100 type vlan id 100 [protocol 802.1ad]`
//! creates a device through the rtnl link kind `vlan` ([`VLAN_LINK_OPS`] in
//! `netlink_route::link_ops`). It is an ordinary interface in the registry whose
//! transmit hook tags the frame and hands it to the real device, and whose
//! receive side is [`vlan_do_receive`] in the receive core.
//!
//! What is mirrored, in Linux's order:
//!
//! * `vlan_validate` / `vlan_newlink` / `vlan_check_real_dev` /
//!   `register_vlan_dev`: the attribute checks and their errnos, the MTU
//!   inherited from (and bounded by) the real device, the real device's
//!   address taken over when none is given (`NET_ADDR_STOLEN`), the VID
//!   registered on the real device (`vlan_vid_add`, driving its
//!   `ndo_vlan_rx_add_vid` filter), carrier copied from it
//!   (`vlan_stacked_transfer_operstate`).
//! * `vlan_changelink` / `vlan_dev_change_flags` (`REORDER_HDR`, `GVRP`,
//!   `LOOSE_BINDING`, `MVRP`, `BRIDGE_BINDING`) and the ingress / egress
//!   priority maps; `vlan_fill_info` for `ip -d link show`.
//! * `vlan_do_receive`: the device for `(real dev, proto, VID)`; a device
//!   that is down drops the frame; `PACKET_OTHERHOST` becomes
//!   `PACKET_HOST` when the destination is the VLAN device's own address;
//!   without `REORDER_HDR` the tag goes back into the frame
//!   (`vlan_insert_inner_tag`); `skb->priority` from the ingress map; the
//!   VLAN device's receive counters (bytes past the MAC header, as Linux
//!   counts `skb->len` there).
//! * `vlan_dev_hard_start_xmit` + `validate_xmit_vlan`: the TCI is the VID
//!   plus the egress map's PCP; the real device inserts it in hardware when
//!   it offers `NETIF_F_HW_VLAN_CTAG_TX` for an 802.1Q device
//!   (`OffloadCapabilities::vlan_insert`, `TxMeta::vlan_tag`), else the tag
//!   is pushed into the frame (`__vlan_hwaccel_push_inside`). A frame that
//!   already carries the tag in-band (no `REORDER_HDR`) has it popped into
//!   the hardware tag when the real device can insert it.
//! * The offloads (`vlan_dev_fix_features` over the real device's
//!   `vlan_features`, [`set_vlan_features`]); what the real device cannot do
//!   on a tagged frame `validate_xmit_skb` does in software.
//! * `vlan_dev_open` (`-ENETDOWN` while the real device is down, unless
//!   `LOOSE_BINDING`), `vlan_dev_stop`, `vlan_dev_change_mtu` (`-ERANGE`
//!   above the real MTU), `vlan_dev_set_mac_address`, the receive-mode
//!   hooks (promiscuity, allmulti and address lists follow to the real
//!   device while up).
//! * `vlan_ioctl_handler` (vconfig's `SIOCSIFVLAN` / `SIOCGIFVLAN`):
//!   `ADD_VLAN_CMD` names the device by the namespace's name type
//!   (`register_vlan_device`), and the other commands delete, query and
//!   change it.
//! * `vlanproc.c`: `/proc/net/vlan/config` (`vlan_seq_show`) and one
//!   `/proc/net/vlan/<dev>` per device (`vlandev_seq_show`), through hooks
//!   the procfs owner installs ([`install_proc_hooks`]).
//! * `vlan_ethtool_ops` and `vlan_hwtstamp_get` / `_set`: link settings,
//!   timestamping capabilities and hardware timestamping configuration are
//!   the real device's; drvinfo is "802.1Q VLAN Support" "1.8", firmware
//!   "N/A".
//! * `vlan_device_event` / `vlan_dev_work` on the real device: up/down
//!   brings non-loose VLAN devices up/down, carrier follows
//!   (`netif_stacked_transfer_operstate`), an MTU below a VLAN device's
//!   shrinks it, an address change syncs (`vlan_sync_address`), and
//!   unregistering the real device unregisters its VLAN devices.
//!
//! * GVRP / MVRP (`vlan_gvrp.c`, `vlan_mvrp.c`): the first VLAN device on
//!   a real device starts its GARP and MRP applicants ([`garp`], [`mrp`]),
//!   the last one stops them; a VLAN device with `GVRP` / `MVRP` declares
//!   its VID when it opens (and when the flag is set while it runs) and
//!   withdraws it when the flag is cleared or the device is deleted.
//!
//! * `vlan_dev_hard_header` ([`dev_hard_header`]): without `REORDER_HDR`
//!   the tag is part of the header the stack (and a `SOCK_DGRAM` packet
//!   socket) builds on the VLAN device, so the device's own taps see it.
//!
//! The egress map applies to `skb->priority` (`TxSkbInfo::priority`, the
//! device's send hook installed with `iface::set_send_info`), which with the
//! RX queue stays on the frame through the real device.

extern crate alloc;

#[cfg(any(test, feature = "kernel-test"))]
#[path = "vlan_w5_tests.rs"]
mod w5_tests;

#[path = "vlan_garp.rs"]
pub mod garp;
#[path = "vlan_mrp.rs"]
pub mod mrp;

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use narf_lib::tcb_arena::TcbVec;
use narf_lib::tcb_map::{TcbChunks, TcbSet};

use narf_lib::sync::{lock_with_spare, IrqSafeSpinLock};

use crate::iface::{self, DevUid, NetIfaceSnapshot};
use crate::netdev_notifier as nn;
use crate::netlink_route::link_ops::{self, LinkReq, RtnlLinkOps};
use crate::rtnl::rtnl_lock;
use crate::rx_core::{RxSkb, VLAN_HLEN, VLAN_VID_MASK};
use crate::rx_mode::{defer_busy, retry_busy};
use narf_lib::tcb_arena::TcbArc;

/// `enum vlan_flags` (include/uapi/linux/if_vlan.h).
pub const VLAN_FLAG_REORDER_HDR: u32 = 0x1;
pub const VLAN_FLAG_GVRP: u32 = 0x2;
pub const VLAN_FLAG_LOOSE_BINDING: u32 = 0x4;
pub const VLAN_FLAG_MVRP: u32 = 0x8;
pub const VLAN_FLAG_BRIDGE_BINDING: u32 = 0x10;
const VLAN_FLAGS_KNOWN: u32 = VLAN_FLAG_REORDER_HDR
    | VLAN_FLAG_GVRP
    | VLAN_FLAG_LOOSE_BINDING
    | VLAN_FLAG_MVRP
    | VLAN_FLAG_BRIDGE_BINDING;

/// `IFLA_VLAN_*` (include/uapi/linux/if_link.h).
pub const IFLA_VLAN_ID: u16 = 1;
pub const IFLA_VLAN_FLAGS: u16 = 2;
pub const IFLA_VLAN_EGRESS_QOS: u16 = 3;
pub const IFLA_VLAN_INGRESS_QOS: u16 = 4;
pub const IFLA_VLAN_PROTOCOL: u16 = 5;
/// `IFLA_VLAN_QOS_MAPPING`.
pub const IFLA_VLAN_QOS_MAPPING: u16 = 1;

/// `ETH_P_8021Q` / `ETH_P_8021AD`.
pub const ETH_P_8021Q: u16 = 0x8100;
pub const ETH_P_8021AD: u16 = 0x88a8;

/// `vlan_fullname` / `vlan_version`: what `ETHTOOL_GDRVINFO` reports.
pub const VLAN_DRIVER: &str = "802.1Q VLAN Support";
pub const VLAN_DRIVER_VERSION: &str = "1.8";

const EINVAL: i32 = 22;
const ENODEV: i32 = 19;
const EBUSY: i32 = 16;
const EEXIST: i32 = 17;
const ERANGE: i32 = 34;
const EOPNOTSUPP: i32 = 95;
const EPROTONOSUPPORT: i32 = 93;
const EADDRNOTAVAIL: i32 = 99;
const ENETDOWN: i32 = 100;

/// `struct vlan_dev_priv`.
#[derive(Clone, Debug)]
struct Vlan {
    /// Identity of this device; also the transmit hook's cookie.
    id: u64,
    name: narf_lib::tcb_arena::TcbString,
    real_uid: DevUid,
    proto: u16,
    vid: u16,
    flags: u32,
    /// `ingress_priority_map[PCP]` → `skb->priority`.
    ingress_priority_map: [u32; 8],
    /// `egress_priority_map`: `(skb->priority, vlan_qos)` in insertion
    /// order (Linux buckets by `priority & 0xF`, newest first).
    egress: TcbChunks<(u32, u16)>,
    /// `real_dev_addr`: the real device's address the last time it was
    /// synced (`vlan_sync_address`).
    real_dev_addr: [u8; 6],
    /// What it asks of the real device's receive mode.
    rx: narf_lib::tcb_arena::TcbArc<VlanRxMode>,
}

/// A receive mode as a VLAN device passes it on: one promiscuity and one
/// allmulti reference and one reference per address.
#[derive(Clone, Debug, Default, PartialEq)]
struct RxMode {
    promisc: bool,
    allmulti: bool,
    /// `(address, unicast)`.
    addrs: TcbSet<([u8; 6], bool)>,
}

#[derive(Debug, Default)]
struct VlanRxState {
    /// The VLAN device's own receive mode.
    want: RxMode,
    /// What the real device was given of it.
    have: RxMode,
    /// The device is open: `vlan_dev_set_rx_mode` passes the address lists on,
    /// `vlan_dev_stop` takes them back.
    open: bool,
    /// `vlan_dev_priv->uninit`: nothing is passed on any more.
    uninit: bool,
    /// A pass over `have` is on its way.
    syncing: bool,
}

/// The references of a VLAN device on its real device's receive mode. It
/// outlives the entry in [`VLANS`], so that all of them are given back.
#[derive(Debug)]
struct VlanRxMode(IrqSafeSpinLock<VlanRxState>);

impl VlanRxMode {
    fn new() -> Self {
        Self(IrqSafeSpinLock::new(VlanRxState::default()))
    }

    /// `vlan_dev_change_rx_flags` and `vlan_dev_set_rx_mode` (`dev_mc_sync`,
    /// `dev_uc_sync`): move the real device from what it has to what is wanted
    /// now. Promiscuity and allmulti are passed on whether the VLAN device is
    /// up or not, the address lists only while it is. It does not wait: with
    /// -EBUSY it is to be called again.
    fn sync(&self, real_uid: DevUid) -> Result<(), i32> {
        let (mut have, want) = {
            let mut s = self.0.lock();
            if s.syncing {
                return Err(EBUSY);
            }
            let mut want = s.want.clone();
            if !s.open {
                want.addrs.clear();
            }
            if s.have == want {
                return Ok(());
            }
            s.syncing = true;
            (s.have.clone(), want)
        };
        let result = push_rx_mode(real_uid, &mut have, &want);
        let mut s = self.0.lock();
        s.have = have;
        s.syncing = false;
        result
    }

    /// `vlan_dev_uninit`, after `vlan_dev_stop`: the real device gets
    /// everything back. Nobody is left to do it later, so a real device in the
    /// middle of another change is waited for.
    fn uninit(&self, real_uid: DevUid) {
        {
            let mut s = self.0.lock();
            s.uninit = true;
            s.want = RxMode::default();
        }
        let _ = retry_busy(|| self.sync(real_uid));
    }
}

/// Bring what the real device was given (`have`) to `want`. `have` follows
/// every step that worked. -EBUSY when an address has to wait for another
/// change of the real device.
fn push_rx_mode(real_uid: DevUid, have: &mut RxMode, want: &RxMode) -> Result<(), i32> {
    let Some(real) = iface::lookup_uid(real_uid) else {
        // The device is gone, and its receive mode with it.
        *have = RxMode::default();
        return Ok(());
    };
    let (ns, ifindex) = (real.net_ns_id, real.ifindex);
    let inc = |on: bool| if on { 1 } else { -1 };
    if have.allmulti != want.allmulti
        && iface::dev_rx_mode_ref_now(ns, ifindex, true, inc(want.allmulti)).is_ok()
    {
        have.allmulti = want.allmulti;
    }
    if have.promisc != want.promisc
        && iface::dev_rx_mode_ref_now(ns, ifindex, false, inc(want.promisc)).is_ok()
    {
        have.promisc = want.promisc;
    }
    crate::rx_mode::push_addrs(ns, ifindex, &mut have.addrs, &want.addrs)
}

static VLANS: IrqSafeSpinLock<TcbVec<Vlan>> = IrqSafeSpinLock::new(TcbVec::new());
/// Number of VLAN devices: the receive and notifier paths skip all work
/// while it is zero.
static NR_VLANS: AtomicUsize = AtomicUsize::new(0);
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

fn active() -> bool {
    NR_VLANS.load(Ordering::Acquire) != 0
}

/// `is_vlan_dev`.
pub fn is_vlan_dev(name: &str) -> bool {
    active() && VLANS.lock().iter().any(|v| v.name == name)
}

/// `vlan_dev_real_dev(dev)`, `vlan_dev_vlan_id`, `vlan_dev_vlan_proto`:
/// `(real device, VID, protocol, flags)`.
pub fn vlan_dev_info(name: &str) -> Option<(DevUid, u16, u16, u32)> {
    VLANS
        .lock()
        .iter()
        .find(|v| v.name == name)
        .map(|v| (v.real_uid, v.vid, v.proto, v.flags))
}

/// The parsed `IFLA_INFO_DATA` of a `vlan` link (`vlan_policy`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VlanData {
    pub id: Option<u16>,
    /// `struct ifla_vlan_flags { flags, mask }`.
    pub flags: Option<(u32, u32)>,
    /// `IFLA_VLAN_PROTOCOL`, host order.
    pub protocol: Option<u16>,
    /// `IFLA_VLAN_INGRESS_QOS` mappings `(from = PCP, to = skb priority)`.
    pub ingress_qos: Vec<(u32, u32)>,
    /// `IFLA_VLAN_EGRESS_QOS` mappings `(from = skb priority, to = PCP)`.
    pub egress_qos: Vec<(u32, u32)>,
}

/// Walk the attributes of `raw` (`nla_for_each_attr`).
pub(crate) fn for_each_attr(
    raw: &[u8],
    mut f: impl FnMut(u16, &[u8]) -> Result<(), i32>,
) -> Result<(), i32> {
    let mut off = 0usize;
    while off + 4 <= raw.len() {
        let len = u16::from_ne_bytes([raw[off], raw[off + 1]]) as usize;
        let kind = u16::from_ne_bytes([raw[off + 2], raw[off + 3]]) & 0x3fff;
        if len < 4 || off + len > raw.len() {
            // `nla_ok` fails: the walk stops; the deprecated parser reports
            // the leftover bytes but accepts what it read.
            break;
        }
        f(kind, &raw[off + 4..off + len])?;
        off += (len + 3) & !3;
    }
    Ok(())
}

/// The `IFLA_VLAN_QOS_MAPPING` entries of a QoS nest (`vlan_map_policy`:
/// each exactly `struct ifla_vlan_qos_mapping`, else `-ERANGE` / `-EINVAL`).
fn parse_qos(raw: &[u8]) -> Result<Vec<(u32, u32)>, i32> {
    let mut out = Vec::new();
    for_each_attr(raw, |kind, value| {
        if kind == IFLA_VLAN_QOS_MAPPING {
            if value.len() < 8 {
                return Err(ERANGE);
            }
            let from = u32::from_ne_bytes([value[0], value[1], value[2], value[3]]);
            let to = u32::from_ne_bytes([value[4], value[5], value[6], value[7]]);
            out.push((from, to));
        }
        Ok(())
    })?;
    Ok(out)
}

/// `nla_parse_nested_deprecated(..., vlan_policy)` over `IFLA_INFO_DATA`.
pub fn parse_data(raw: &[u8]) -> Result<VlanData, i32> {
    let mut data = VlanData::default();
    for_each_attr(raw, |kind, value| {
        match kind {
            IFLA_VLAN_ID => {
                let v: [u8; 2] = value.get(..2).ok_or(ERANGE)?.try_into().unwrap();
                data.id = Some(u16::from_ne_bytes(v));
            }
            IFLA_VLAN_FLAGS => {
                if value.len() < 8 {
                    return Err(ERANGE);
                }
                let flags = u32::from_ne_bytes([value[0], value[1], value[2], value[3]]);
                let mask = u32::from_ne_bytes([value[4], value[5], value[6], value[7]]);
                data.flags = Some((flags, mask));
            }
            IFLA_VLAN_PROTOCOL => {
                let v: [u8; 2] = value.get(..2).ok_or(ERANGE)?.try_into().unwrap();
                data.protocol = Some(u16::from_be_bytes(v));
            }
            IFLA_VLAN_INGRESS_QOS => data.ingress_qos = parse_qos(value)?,
            IFLA_VLAN_EGRESS_QOS => data.egress_qos = parse_qos(value)?,
            _ => {}
        }
        Ok(())
    })?;
    Ok(data)
}

/// `is_valid_ether_addr`.
fn valid_ether_addr(mac: &[u8]) -> bool {
    mac.len() == 6 && mac[0] & 1 == 0 && mac.iter().any(|b| *b != 0)
}

/// `vlan_validate`.
fn vlan_validate(req: &LinkReq<'_>, data: Option<&[u8]>) -> Result<(), i32> {
    if let Some(addr) = req.address_raw {
        if addr.len() != 6 {
            link_ops::set_extack("8021q: Invalid link address");
            return Err(EINVAL);
        }
        if !valid_ether_addr(addr) {
            link_ops::set_extack("8021q: Invalid link address");
            return Err(EADDRNOTAVAIL);
        }
    }
    let Some(raw) = data else {
        link_ops::set_extack("8021q: VLAN properties not specified");
        return Err(EINVAL);
    };
    let data = parse_data(raw)?;
    if let Some(proto) = data.protocol {
        if proto != ETH_P_8021Q && proto != ETH_P_8021AD {
            link_ops::set_extack("8021q: Invalid VLAN protocol");
            return Err(EPROTONOSUPPORT);
        }
    }
    if let Some(id) = data.id {
        if id >= VLAN_VID_MASK {
            link_ops::set_extack("8021q: Invalid VLAN id");
            return Err(ERANGE);
        }
    }
    if let Some((flags, mask)) = data.flags {
        if flags & mask & !VLAN_FLAGS_KNOWN != 0 {
            link_ops::set_extack("8021q: Invalid VLAN flags");
            return Err(EINVAL);
        }
    }
    Ok(())
}

/// `vlan_dev_set_ingress_priority`.
fn set_ingress_priority(v: &mut Vlan, skb_prio: u32, vlan_prio: u32) {
    v.ingress_priority_map[(vlan_prio & 0x7) as usize] = skb_prio;
}

/// `vlan_dev_set_egress_priority`: a zero PCP removes an existing mapping
/// and never creates one.
fn set_egress_priority(v: &mut Vlan, skb_prio: u32, vlan_prio: u32) {
    let vlan_qos = ((vlan_prio << 13) & 0xe000) as u16;
    if let Some(i) = v.egress.iter().position(|(p, _)| *p == skb_prio) {
        if vlan_qos == 0 {
            v.egress.remove(i);
        } else {
            v.egress[i].1 = vlan_qos;
        }
        return;
    }
    if vlan_qos != 0 {
        v.egress.push((skb_prio, vlan_qos));
    }
}

/// `vlan_dev_get_egress_qos_mask`.
fn egress_qos_mask(v: &Vlan, skb_prio: u32) -> u16 {
    v.egress
        .iter()
        .find(|(p, _)| *p == skb_prio)
        .map_or(0, |(_, qos)| *qos)
}

/// `vlan_changelink` applied to `v` (flags through `vlan_dev_change_flags`).
fn apply_changes(v: &mut Vlan, data: &VlanData) -> Result<(), i32> {
    if let Some((flags, mask)) = data.flags {
        if mask & !VLAN_FLAGS_KNOWN != 0 {
            return Err(EINVAL);
        }
        v.flags = (v.flags & !mask) | (flags & mask);
    }
    for (from, to) in &data.ingress_qos {
        set_ingress_priority(v, *to, *from);
    }
    for (from, to) in &data.egress_qos {
        set_egress_priority(v, *from, *to);
    }
    Ok(())
}

/// `vlan_find_dev(real_dev, proto, vid)`.
fn find_dev(real_uid: DevUid, proto: u16, vid: u16) -> Option<Vlan> {
    if !active() {
        return None;
    }
    VLANS
        .lock()
        .iter()
        .find(|v| v.real_uid == real_uid && v.proto == proto && v.vid == vid)
        .cloned()
}

/// `vlan_gvrp_request_join`: 802.1Q VLANs only.
fn gvrp_request_join(v: &Vlan) {
    if v.proto == ETH_P_8021Q {
        let _ = garp::garp_request_join(v.real_uid, &v.vid.to_be_bytes(), garp::GVRP_ATTR_VID);
    }
}
/// `vlan_gvrp_request_leave`.
fn gvrp_request_leave(v: &Vlan) {
    if v.proto == ETH_P_8021Q {
        garp::garp_request_leave(v.real_uid, &v.vid.to_be_bytes(), garp::GVRP_ATTR_VID);
    }
}
/// `vlan_mvrp_request_join`.
fn mvrp_request_join(v: &Vlan) {
    if v.proto == ETH_P_8021Q {
        let _ = mrp::mrp_request_join(v.real_uid, &v.vid.to_be_bytes(), mrp::MVRP_ATTR_VID);
    }
}
/// `vlan_mvrp_request_leave`.
fn mvrp_request_leave(v: &Vlan) {
    if v.proto == ETH_P_8021Q {
        mrp::mrp_request_leave(v.real_uid, &v.vid.to_be_bytes(), mrp::MVRP_ATTR_VID);
    }
}

/// `register_vlan_dev`'s first-device step: `vlan_gvrp_init_applicant`
/// then `vlan_mvrp_init_applicant` (the GVRP one undone if MRP fails).
fn init_applicants(real_uid: DevUid) -> Result<(), i32> {
    garp::garp_init_applicant(real_uid)?;
    if let Err(e) = mrp::mrp_init_applicant(real_uid) {
        garp::garp_uninit_applicant(real_uid);
        return Err(e);
    }
    Ok(())
}

/// `unregister_vlan_dev`'s last-device step: `vlan_mvrp_uninit_applicant`
/// then `vlan_gvrp_uninit_applicant`.
fn uninit_applicants(real_uid: DevUid) {
    mrp::mrp_uninit_applicant(real_uid);
    garp::garp_uninit_applicant(real_uid);
}

/// `unregister_vlan_dev` for `v`, which already left the VLAN list:
/// MVRP / GVRP leave, `netdev_upper_dev_unlink(real_dev, dev)`, the device
/// goes (`unregister_netdevice_queue`), the applicants with the real
/// device's last VLAN device, then the VID (`vlan_vid_del`). What the device
/// had on the real one's receive mode goes with it. `gone_dev` /
/// `gone_real` are the last snapshots of the VLAN device / the real device
/// when the registry already dropped it (`NETDEV_UNREGISTER`); a real
/// device that is gone keeps no VID to release.
fn unregister_vlan_dev(
    v: &Vlan,
    gone_dev: Option<&NetIfaceSnapshot>,
    gone_real: Option<&NetIfaceSnapshot>,
) {
    // NETDEV_UNREGISTER → `__vlan_device_event` → `vlan_proc_rem_dev`.
    proc_rem_dev(&v.name);
    if v.flags & VLAN_FLAG_MVRP != 0 {
        mvrp_request_leave(v);
    }
    if v.flags & VLAN_FLAG_GVRP != 0 {
        gvrp_request_leave(v);
    }
    let real = gone_real.cloned().or_else(|| iface::lookup_uid(v.real_uid));
    let dev = gone_dev.cloned().or_else(|| iface::lookup(&v.name));
    if let (Some(real), Some(dev)) = (real.as_ref(), dev.as_ref()) {
        crate::netdev_adj::netdev_upper_dev_unlink(real, dev);
    }
    if gone_dev.is_none() {
        iface::unregister(&v.name);
    }
    if gone_real.is_none() {
        if let (Some(real), Some(dev)) = (real.as_ref(), dev.as_ref()) {
            // A device that went without `vlan_dev_stop`.
            close_rx_mode(v, dev, real);
        }
        v.rx.uninit(v.real_uid);
    }
    if on_real(v.real_uid).is_empty() {
        uninit_applicants(v.real_uid);
    }
    if gone_real.is_none() {
        if let Some(real) = real {
            let _ = iface::vlan_vid_del(&real.name, v.proto, v.vid);
        }
    }
}

/// `vlan_newlink` + `register_vlan_dev` + `vlan_dev_init`.
fn vlan_newlink(req: &LinkReq<'_>, data: Option<&[u8]>) -> Result<String, i32> {
    let _rtnl = rtnl_lock();
    let data = data.map(parse_data).transpose()?.unwrap_or_default();
    let Some(vid) = data.id else {
        link_ops::set_extack("8021q: VLAN id not specified");
        return Err(EINVAL);
    };
    let Some(link) = req.link else {
        link_ops::set_extack("8021q: link not specified");
        return Err(EINVAL);
    };
    let Some(real) = iface::by_index_in(req.net_ns_id, link) else {
        link_ops::set_extack("8021q: link does not exist");
        return Err(ENODEV);
    };
    let proto = data.protocol.unwrap_or(ETH_P_8021Q);
    // `vlan_check_real_dev`: only Ethernet devices, one device per (proto, VID).
    if vlan_challenged(&real) {
        link_ops::set_extack("8021q: VLANs not supported on device");
        return Err(EOPNOTSUPP);
    }
    if find_dev(real.uid, proto, vid).is_some() {
        link_ops::set_extack("8021q: VLAN device already exists");
        return Err(EEXIST);
    }
    // `rtnl_create_link`: `dev_validate_mtu` against the VLAN device's own
    // bounds (0 .. ETH_MAX_MTU), then `vlan_newlink` against the real MTU,
    // less a tag on a device that `netif_reduces_vlan_mtu` (MACsec).
    let max_mtu = if crate::macsec::dev::netif_is_macsec(&real.name) {
        real.mtu.saturating_sub(VLAN_HLEN as u32)
    } else {
        real.mtu
    };
    let mtu = match req.mtu {
        None => max_mtu,
        Some(mtu) if mtu > 0xffff => return Err(EINVAL),
        Some(mtu) if mtu > max_mtu => return Err(EINVAL),
        Some(mtu) => mtu,
    };
    // `snprintf(ifname, IFNAMSIZ, "%s%%d", ops->kind)`.
    let pattern = req.ifname.unwrap_or("vlan%d");
    let name_user = req.ifname.is_some();
    register_vlan_device_common(
        &real,
        req.dev_net(),
        proto,
        vid,
        pattern,
        req.address,
        mtu,
        name_user,
        &data,
        req.ifindex,
    )
}

/// `alloc_netdev` + `register_vlan_dev` (+ `vlan_dev_init`) for both
/// creation paths: rtnetlink's `vlan_newlink` and the ioctl's
/// `register_vlan_device`. `pattern` is the name or a `%d` pattern,
/// `address` an `IFLA_ADDRESS` (else the real device's, stolen), `dev_net` the
/// new device's network namespace.
#[allow(clippy::too_many_arguments)]
fn register_vlan_device_common(
    real: &NetIfaceSnapshot,
    dev_net: u64,
    proto: u16,
    vid: u16,
    pattern: &str,
    address: Option<[u8; 6]>,
    mtu: u32,
    name_user: bool,
    data: &VlanData,
    ifindex: u32,
) -> Result<String, i32> {
    // NETDEV_REGISTER → `vlan_proc_add_dev` refuses the name "config".
    if pattern == "config" {
        return Err(EINVAL);
    }
    let mut v = Vlan {
        id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
        name: narf_lib::tcb_arena::TcbString::new(),
        real_uid: real.uid,
        proto,
        vid,
        flags: VLAN_FLAG_REORDER_HDR,
        ingress_priority_map: [0; 8],
        egress: TcbChunks::new(),
        real_dev_addr: real.mac,
        rx: narf_lib::tcb_arena::TcbArc::new(VlanRxMode::new()),
    };
    apply_changes(&mut v, data)?;
    ensure_notifier();
    // `register_vlan_dev`: the VID on the real device first, then the
    // GARP / MRP applicants when this is its first VLAN device.
    iface::vlan_vid_add(&real.name, proto, vid)?;
    if on_real(real.uid).is_empty() {
        if let Err(e) = init_applicants(real.uid) {
            let _ = iface::vlan_vid_del(&real.name, proto, vid);
            return Err(e);
        }
    }
    let (mac, stolen) = match address {
        Some(addr) => (addr, false),
        None => (real.mac, true),
    };
    // `register_netdevice` (with the requested ifindex); a failure drops the
    // applicants of a first device and the VID again (`out_uninit_mvrp`,
    // `out_uninit_gvrp`, `out_vid_del`).
    let undo = || {
        if on_real(real.uid).is_empty() {
            uninit_applicants(real.uid);
        }
        let _ = iface::vlan_vid_del(&real.name, proto, vid);
    };
    let name =
        iface::try_register_with_context(dev_net, pattern, mac, v.id, vlan_dev_xmit_ctx, ifindex)
            .inspect_err(|_| undo())?;
    // `ndo_start_xmit` with the skb's fields (`skb->priority` for the
    // egress map).
    iface::set_send_info(&name, v.id, vlan_dev_hard_start_xmit);
    // `register_vlan_dev`: `netdev_upper_dev_link(real_dev, dev)` after
    // `register_netdevice`; a failure unregisters the device
    // (`out_unregister_netdev`) and unwinds as above.
    let linked = iface::lookup(&name)
        .ok_or(ENODEV)
        .and_then(|dev| crate::netdev_adj::netdev_upper_dev_link(real, &dev));
    if let Err(e) = linked {
        iface::unregister(&name);
        undo();
        return Err(e);
    }
    v.name = narf_lib::tcb_arena::TcbString::copy_from_str(&name);
    let _ = iface::try_set_mtu(&name, mtu);
    let _ = iface::with_features(&name, |e| {
        // `NET_ADDR_STOLEN` (2) from the real device, `NET_ADDR_SET` (3)
        // from IFLA_ADDRESS; `NET_NAME_USER` (3) for a given name.
        e.addr_assign_type = if stolen { 2 } else { 3 };
        if name_user {
            e.name_assign_type = 3;
        }
        e.dev_id = real.dev_id;
        e.netdev_group = 0;
    });
    // `vlan_dev_init`.
    iface::flags::inherit(&name, real);
    // `vlan_ethtool_get_drvinfo`: driver, version, fw_version "N/A", no
    // bus info.
    iface::set_driver_info(&name, VLAN_DRIVER, Some(VLAN_DRIVER_VERSION), String::new());
    iface::set_driver_fw_version(&name, String::from("N/A"));
    iface::set_offloads(&name, vlan_offloads(real, proto));
    {
        let mut g = lock_with_spare(|| VLANS.lock(), 1);
        g.push(v);
        NR_VLANS.store(g.len(), Ordering::Release);
    }
    let _ = iface::set_device_control(&name, TcbArc::new(VlanControl { name: name.clone() }));
    iface::set_ndo_open_stop(&name, vlan_open_stop);
    // `vlan_dev_init` starts with carrier off; `register_vlan_dev` then
    // transfers the real device's operstate.
    transfer_operstate(&name, real);
    // NETDEV_REGISTER → `__vlan_device_event` → `vlan_proc_add_dev`.
    proc_add_dev(&name);
    Ok(name)
}

// ── `vlan_features` ────────────────────────────────────────────────

/// `NETIF_F_CSUM_MASK` and the TSO pair NARF's frame contract has one
/// capability for (`NETIF_F_TSO | NETIF_F_TSO6`).
pub const NETIF_F_CSUM_MASK: u64 = (1 << 1) | (1 << 3) | (1 << 4);
pub const NETIF_F_TSO_BOTH: u64 = (1 << 16) | (1 << 20);
/// `NETIF_F_TSO6`, for a driver that switches it apart, `NETIF_F_GSO_UDP_L4`,
/// `NETIF_F_GSO_UDP_TUNNEL` and `NETIF_F_GSO_UDP_TUNNEL_CSUM`.
pub(crate) const NETIF_F_TSO6: u64 = 1 << 20;
pub(crate) const NETIF_F_GSO_UDP_L4: u64 = 1 << 33;
pub(crate) const NETIF_F_GSO_UDP_TUNNEL: u64 = 1 << 26;
pub(crate) const NETIF_F_GSO_UDP_TUNNEL_CSUM: u64 = 1 << 27;

/// `dev->vlan_features` the drivers published, by device.
static VLAN_FEATURES: IrqSafeSpinLock<TcbVec<(DevUid, u64)>> = IrqSafeSpinLock::new(TcbVec::new());

/// Publish interface `name`'s `dev->vlan_features` (`NETIF_F_*_BIT`
/// numbering): the offloads its transmit path performs on a frame that
/// carries one VLAN tag, whether in [`crate::TxMeta::vlan_tag`] or in the
/// frame (`netif_skb_features` keeps `vlan_features` for any tagged skb;
/// the driver finds the network header past an in-frame tag, as Atlantic's
/// `skb_network_offset` use does). A driver that publishes none is taken to
/// offload tagged frames only when it inserts the tag itself, with the
/// offloads it has; the VLAN devices on `name` re-derive their features.
/// `false` when `name` is not registered.
pub fn set_vlan_features(name: &str, features: u64) -> bool {
    let Some(dev) = iface::lookup(name) else {
        return false;
    };
    // The notifier forgets the entry with the device.
    ensure_notifier();
    {
        let mut g = lock_with_spare(|| VLAN_FEATURES.lock(), 1);
        g.retain(|(i, _)| *i != dev.uid);
        g.push((dev.uid, features));
    }
    real_dev_features_event(name);
    true
}

/// `dev->vlan_features` of device `uid` as published, `None` when its driver
/// published none.
pub fn vlan_features(uid: DevUid) -> Option<u64> {
    VLAN_FEATURES
        .lock()
        .iter()
        .find(|(i, _)| *i == uid)
        .map(|(_, f)| *f)
}

/// The frame-contract offloads `real` performs on a frame tagged with
/// `proto`: `netif_skb_features` for a tagged skb (`features &
/// (vlan_features | NETIF_F_HW_VLAN_*_TX)`), TSO only with checksum
/// (`netdev_fix_features`). Without published `vlan_features`, the real
/// device's own offloads when it inserts the tag (802.1Q with
/// `NETIF_F_HW_VLAN_CTAG_TX`), else none.
pub(crate) fn tagged_offloads(real: &NetIfaceSnapshot, proto: u16) -> crate::OffloadCapabilities {
    let hw_tag = proto == ETH_P_8021Q && real.offloads.vlan_insert;
    let vf = match vlan_features(real.uid) {
        Some(vf) => vf,
        None if hw_tag => NETIF_F_CSUM_MASK | NETIF_F_TSO_BOTH,
        None => 0,
    };
    let csum = real.offloads.tx_checksum && vf & NETIF_F_CSUM_MASK != 0;
    // The longest frame of a kind, if tagged ones have all of `bits`.
    let longest = |bits: u64, bytes: u32| if csum && vf & bits == bits { bytes } else { 0 };
    crate::OffloadCapabilities {
        tx_checksum: csum,
        tx_udp_checksum: csum && real.offloads.tx_udp_checksum,
        rx_checksum: false,
        max_tso_bytes: longest(NETIF_F_TSO_BOTH, real.offloads.max_tso_bytes),
        max_tso6_bytes: longest(NETIF_F_TSO6, real.offloads.max_tso6_bytes),
        tso6_apart: real.offloads.tso6_apart,
        max_uso_bytes: longest(NETIF_F_GSO_UDP_L4, real.offloads.max_uso_bytes),
        tunnel_gso: real.offloads.tunnel_gso && vf & NETIF_F_GSO_UDP_TUNNEL != 0,
        tunnel_gso_csum: real.offloads.tunnel_gso_csum && vf & NETIF_F_GSO_UDP_TUNNEL_CSUM != 0,
        vlan_insert: false,
    }
}

/// The VLAN device's frame-contract offloads: `vlan_dev_init`'s
/// `hw_features` (`NETIF_F_HW_CSUM`, `NETIF_F_GSO_SOFTWARE`, ... but no
/// `NETIF_F_RXCSUM` or tag insertion) through `vlan_dev_fix_features`
/// (`netdev_intersect_features(real_dev->vlan_features | NETIF_F_RXCSUM,
/// real_dev->features)`), with `netif_inherit_tso_max`.
/// LINUX-GAP: Linux keeps `NETIF_F_GSO_SOFTWARE` on the VLAN device and
/// segments in `validate_xmit_skb` of a real device that cannot; NARF's
/// stack segments for a device without TSO, so the VLAN device has TSO
/// only when the real device does it on tagged frames.
fn vlan_offloads(real: &NetIfaceSnapshot, proto: u16) -> crate::OffloadCapabilities {
    tagged_offloads(real, proto)
}

/// `validate_xmit_skb`'s software fallbacks on the real device, for a
/// frame whose `meta` asks for an offload `allowed` lacks (the features
/// changed after the stack built it, or it was built for another device):
/// `skb_gso_segment` of a long frame, `skb_checksum_help` of a
/// checksum-offload one. The frames to send, or `None` to send `frame` as
/// it is. SCTP's CRC32c has no fallback here.
pub(crate) fn sw_fallback(
    frame: &[u8],
    meta: &crate::TxMeta,
    allowed: &crate::OffloadCapabilities,
) -> Option<Result<Vec<Vec<u8>>, ()>> {
    let long = meta.tso_mss.is_some();
    // A device that cuts frames also sums them.
    let sums = match meta.csum_l4 {
        None if !long => return None,
        Some(crate::L4CsumKind::Udp) => allowed.tx_checksum && allowed.tx_udp_checksum,
        _ => allowed.tx_checksum || (long && allowed.max_tso_bytes != 0),
    };
    if sums && !long {
        return None;
    }
    let offload = match crate::gso::Offload::of_tx(frame, meta) {
        Ok(offload) => offload,
        // Not a frame that can be cut here; the device may know better.
        Err(()) if sums => return None,
        Err(()) => return Some(Err(())),
    };
    if let Some(gso) = &offload.gso {
        if allowed.cuts(gso, frame.len()) {
            return None;
        }
        let mut out = Vec::new();
        let protocol = crate::raw_sock::tx_protocol(frame);
        let l3 = crate::pkt::ETH_HDR_LEN;
        let cut = crate::gso::segment(frame, l3, protocol, gso, &mut |segment| {
            out.push(segment);
        });
        return Some(cut.ok_or(()).map(|()| out));
    }
    let csum = offload.csum.filter(|_| !sums)?;
    let mut whole = frame.to_vec();
    crate::gso::complete_checksum(&mut whole, csum);
    Some(Ok(alloc::vec![whole]))
}

/// `netif_stacked_transfer_operstate(real, vlan)` unless `BRIDGE_BINDING`:
/// carrier (and dormant / testing) follow the real device.
fn transfer_operstate(name: &str, real: &NetIfaceSnapshot) {
    let Some((_, _, _, flags)) = vlan_dev_info(name) else {
        return;
    };
    if flags & VLAN_FLAG_BRIDGE_BINDING != 0 {
        return;
    }
    let _ = iface::with_features(name, |e| {
        e.dormant = real.dormant;
        e.testing = real.testing;
    });
    iface::set_link_metadata(name, real.carrier, real.speed_mbps, real.duplex);
}

/// `vlan_changelink`.
fn vlan_changelink(name: &str, data: Option<&[u8]>) -> Result<(), i32> {
    let data = data.map(parse_data).transpose()?.unwrap_or_default();
    let (old, new) = {
        let mut g = VLANS.lock();
        let v = g.iter_mut().find(|v| v.name == name).ok_or(ENODEV)?;
        let old = v.clone();
        apply_changes(v, &data)?;
        (old, v.clone())
    };
    flags_changed(&old, &new);
    Ok(())
}

/// The tail of `vlan_dev_change_flags`: on a running device, a `GVRP` /
/// `MVRP` flag that changed joins or leaves.
fn flags_changed(old: &Vlan, new: &Vlan) {
    if !iface::lookup(&new.name).is_some_and(|d| d.link_up) {
        return;
    }
    let changed = old.flags ^ new.flags;
    if changed & VLAN_FLAG_GVRP != 0 {
        if new.flags & VLAN_FLAG_GVRP != 0 {
            gvrp_request_join(new);
        } else {
            gvrp_request_leave(new);
        }
    }
    if changed & VLAN_FLAG_MVRP != 0 {
        if new.flags & VLAN_FLAG_MVRP != 0 {
            mvrp_request_join(new);
        } else {
            mvrp_request_leave(new);
        }
    }
}

/// `vlan_dellink` → `unregister_vlan_dev`: the device leaves the registry
/// and its VID the real device (`vlan_vid_del`).
fn vlan_dellink(name: &str) -> Result<(), i32> {
    let _rtnl = rtnl_lock();
    let v = {
        let mut g = VLANS.lock();
        let i = g.iter().position(|v| v.name == name).ok_or(ENODEV)?;
        let v = g.remove(i);
        NR_VLANS.store(g.len(), Ordering::Release);
        v
    };
    let up = iface::lookup(name).is_some_and(|d| d.link_up);
    if up {
        // `unregister_netdevice` closes it first (`vlan_dev_stop`).
        stop(&v);
    }
    unregister_vlan_dev(&v, None, None);
    Ok(())
}

fn vlan_owns(name: &str) -> bool {
    is_vlan_dev(name)
}

/// `vlan_dev_get_iflink`: the real device.
fn vlan_link(name: &str) -> Option<DevUid> {
    vlan_dev_info(name).map(|(real, _, _, _)| real)
}

/// `nla_put`.
fn put_attr(out: &mut Vec<u8>, kind: u16, payload: &[u8]) {
    let len = 4 + payload.len();
    out.extend_from_slice(&(len as u16).to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(payload);
    out.resize(out.len() + ((len + 3) & !3) - len, 0);
}

/// `vlan_fill_info`: the `IFLA_INFO_DATA` attributes.
fn vlan_fill_info(name: &str) -> Option<Vec<u8>> {
    let v = VLANS.lock().iter().find(|v| v.name == name).cloned()?;
    let mut out = Vec::new();
    put_attr(&mut out, IFLA_VLAN_PROTOCOL, &v.proto.to_be_bytes());
    put_attr(&mut out, IFLA_VLAN_ID, &v.vid.to_ne_bytes());
    if v.flags != 0 {
        let mut f = Vec::with_capacity(8);
        f.extend_from_slice(&v.flags.to_ne_bytes());
        f.extend_from_slice(&u32::MAX.to_ne_bytes());
        put_attr(&mut out, IFLA_VLAN_FLAGS, &f);
    }
    let mapping = |from: u32, to: u32| {
        let mut m = Vec::with_capacity(8);
        m.extend_from_slice(&from.to_ne_bytes());
        m.extend_from_slice(&to.to_ne_bytes());
        m
    };
    if v.ingress_priority_map.iter().any(|p| *p != 0) {
        let mut nest = Vec::new();
        for (i, prio) in v.ingress_priority_map.iter().enumerate() {
            if *prio != 0 {
                put_attr(&mut nest, IFLA_VLAN_QOS_MAPPING, &mapping(i as u32, *prio));
            }
        }
        put_attr(&mut out, IFLA_VLAN_INGRESS_QOS, &nest);
    }
    if !v.egress.is_empty() {
        // Linux walks the 16 buckets (`priority & 0xF`), newest first in
        // each.
        let mut nest = Vec::new();
        for bucket in 0..16u32 {
            for (prio, qos) in v.egress.iter().rev() {
                if prio & 0xf == bucket {
                    put_attr(
                        &mut nest,
                        IFLA_VLAN_QOS_MAPPING,
                        &mapping(*prio, u32::from((qos >> 13) & 0x7)),
                    );
                }
            }
        }
        put_attr(&mut out, IFLA_VLAN_EGRESS_QOS, &nest);
    }
    Some(out)
}

/// The `vlan` rtnl link kind (`vlan_link_ops`).
pub static VLAN_LINK_OPS: RtnlLinkOps = RtnlLinkOps {
    kind: "vlan",
    validate: vlan_validate,
    newlink: vlan_newlink,
    changelink: Some(vlan_changelink),
    dellink: Some(vlan_dellink),
    owns: vlan_owns,
    fill_info: vlan_fill_info,
    get_iflink: |name| link_ops::iflink_of(vlan_link(name)),
    get_link_net: |name| link_ops::net_of_link(vlan_link(name)),
};

/// What [`vlan_do_receive`] did with a tagged frame.
#[derive(Debug)]
pub enum VlanRx {
    /// No VLAN device for the tag: `check_vlan_id` decides.
    NotFound,
    /// The VLAN device is down: the frame is freed.
    Dropped,
    /// The frame now belongs to this VLAN device (`skb->dev`): another
    /// round of the receive core. Boxed: only a frame a VLAN device claims
    /// pays for it, the untagged and unclaimed paths return a small value.
    Steered(Box<NetIfaceSnapshot>),
}

/// `vlan_do_receive` for the tag present on `skb`, received on `dev`.
pub fn vlan_do_receive(dev: &NetIfaceSnapshot, skb: &mut RxSkb<'_>) -> VlanRx {
    let Some((tci, proto)) = skb.vlan else {
        return VlanRx::NotFound;
    };
    let Some(v) = find_dev(dev.uid, proto, tci & VLAN_VID_MASK) else {
        return VlanRx::NotFound;
    };
    let Some(vdev) = iface::lookup(&v.name) else {
        return VlanRx::NotFound;
    };
    if !vdev.link_up {
        return VlanRx::Dropped;
    }
    // "Our lower layer thinks this is not local, let's make sure. This
    // allows the VLAN to have a different MAC than the underlying device."
    if skb.pkt_type == crate::raw_sock::PACKET_OTHERHOST
        && skb.frame.get(..6) == Some(&vdev.mac[..])
    {
        skb.pkt_type = crate::raw_sock::PACKET_HOST;
    }
    if v.flags & VLAN_FLAG_REORDER_HDR == 0 {
        // `vlan_insert_inner_tag(skb, vlan_proto, vlan_tci, mac_len)`: the
        // tag goes back in front of the encapsulated type and the network
        // header stays after it.
        let at = skb.net_off - 2;
        let mut tagged = Vec::with_capacity(skb.frame.len() + VLAN_HLEN);
        tagged.extend_from_slice(&skb.frame[..at]);
        tagged.extend_from_slice(&proto.to_be_bytes());
        tagged.extend_from_slice(&tci.to_be_bytes());
        tagged.extend_from_slice(&skb.frame[at..]);
        skb.frame = alloc::borrow::Cow::Owned(tagged);
        skb.net_off += VLAN_HLEN;
    }
    skb.priority = v.ingress_priority_map[usize::from(tci >> 13)];
    skb.vlan = None;
    let bytes = skb.frame.len().saturating_sub(skb.net_off) as u64;
    iface::note_rx_frame(
        &vdev.name,
        bytes,
        skb.pkt_type == crate::raw_sock::PACKET_MULTICAST,
    );
    VlanRx::Steered(Box::new(vdev))
}

/// The 802 layer's `dev_add_pack` handlers, after the packet sockets'
/// (`deliver_ptype_list_skb`): MRP's `ETH_P_MVRP` (`mrp_rcv`) and LLC's
/// `ETH_P_802_2` (`llc_rcv` → `stp_pdu_rcv` → `garp_pdu_rcv`). Only real
/// devices with VLAN devices have applicants.
pub(crate) fn ptype_base_rcv(dev: &NetIfaceSnapshot, skb: &RxSkb<'_>) {
    if !active() {
        return;
    }
    match skb.protocol {
        mrp::ETH_P_MVRP => {
            if let Some(pdu) = skb.frame.get(skb.net_off..) {
                mrp::mrp_rcv(dev, skb.pkt_type, pdu);
            }
        }
        crate::raw_sock::ETH_P_802_2 => {
            garp::stp_llc_rcv(dev, skb.pkt_type, &skb.frame, skb.net_off)
        }
        _ => {}
    }
}

/// `vlan_dev_hard_header` (the VLAN device's `header_ops->create`) for a
/// frame the stack built on `dev` with a plain Ethernet header: a VLAN
/// device without `REORDER_HDR` puts its tag in the header (the VID and
/// the egress map's PCP for `priority`, the type after it; `skb->protocol`
/// becomes the VLAN protocol), so its own taps and qdisc see it tagged.
/// `None`: `dev` is not such a device, the frame stays as it is.
pub(crate) fn dev_hard_header(
    dev: &NetIfaceSnapshot,
    frame: &[u8],
    priority: u32,
) -> Option<Vec<u8>> {
    if !active() || frame.len() < crate::pkt::ETH_HDR_LEN {
        return None;
    }
    let (cookie, send) = dev.send_context()?;
    if send != vlan_dev_hard_start_xmit as usize {
        return None;
    }
    let v = VLANS.lock().iter().find(|v| v.id == cookie).cloned()?;
    if v.flags & VLAN_FLAG_REORDER_HDR != 0 {
        return None;
    }
    let tci = v.vid | egress_qos_mask(&v, priority);
    Some(insert_tag(frame, v.proto, tci))
}

/// `vlan_insert_tag`: a `(tpid, tci)` tag after the MAC addresses.
fn insert_tag(frame: &[u8], tpid: u16, tci: u16) -> Vec<u8> {
    let mut v = Vec::with_capacity(frame.len() + VLAN_HLEN);
    let split = frame.len().min(12);
    v.extend_from_slice(&frame[..split]);
    v.extend_from_slice(&tpid.to_be_bytes());
    v.extend_from_slice(&tci.to_be_bytes());
    v.extend_from_slice(&frame[split..]);
    v
}

/// The registration-time context hook: a send that carries no skb fields
/// (the device's [`vlan_dev_hard_start_xmit`] replaces it at once).
fn vlan_dev_xmit_ctx(cookie: u64, frame: &[u8], meta: crate::TxMeta) -> Result<(), ()> {
    vlan_dev_hard_start_xmit(cookie, frame, meta, iface::TxSkbInfo::default())
}

/// `vlan_dev_hard_start_xmit` (the device's send hook with the skb fields,
/// [`iface::set_send_info`]), then `dev_queue_xmit` on the real device with
/// `validate_xmit_vlan`; `skb->priority` and the recorded queue stay on the
/// skb.
fn vlan_dev_hard_start_xmit(
    cookie: u64,
    frame: &[u8],
    meta: crate::TxMeta,
    info: iface::TxSkbInfo,
) -> Result<(), ()> {
    let v = VLANS
        .lock()
        .iter()
        .find(|v| v.id == cookie)
        .cloned()
        .ok_or(())?;
    let real = iface::lookup_uid(v.real_uid).ok_or(())?;
    if frame.len() < crate::pkt::ETH_HDR_LEN {
        return Err(());
    }
    // `vlan_hw_offload_capable`: 802.1Q needs NETIF_F_HW_VLAN_CTAG_TX (the
    // frame-ring contract has no STAG insertion).
    let hw_capable = v.proto == ETH_P_8021Q && real.offloads.vlan_insert;
    // `netif_skb_features` of the tagged skb on the real device; what it
    // lacks `validate_xmit_skb` does in software.
    let allowed = tagged_offloads(&real, v.proto);
    let in_frame = u16::from_be_bytes([frame[12], frame[13]]);
    if v.flags & VLAN_FLAG_REORDER_HDR == 0 && in_frame == v.proto {
        // The frame carries its outer tag in-band (`vlan_dev_hard_header`
        // or the sender). "Let the real device insert it: some NICs can
        // not offload checksum or TSO for frames carrying an in-band tag."
        // A frame shorter than `VLAN_ETH_HLEN + 2`, or one already
        // carrying a hardware-style tag, goes unchanged.
        if hw_capable && meta.vlan_tag.is_none() && frame.len() >= crate::pkt::ETH_HDR_LEN + 6 {
            let tci = u16::from_be_bytes([frame[14], frame[15]]);
            let popped = pop_tag(frame);
            return xmit_tagged(&real, &popped, meta, info, Some(tci), &allowed);
        }
        return xmit_tagged(&real, frame, meta, info, None, &allowed);
    }
    // `vlan_dev_get_egress_qos_mask(dev, skb->priority)`.
    let tci = v.vid | egress_qos_mask(&v, info.priority);
    if hw_capable {
        return xmit_tagged(&real, frame, meta, info, Some(tci), &allowed);
    }
    // `validate_xmit_vlan` → `__vlan_hwaccel_push_inside`.
    let (resolved, meta) = match sw_fallback(frame, &meta, &allowed) {
        None => (alloc::vec![frame.to_vec()], meta),
        Some(r) => (
            r?,
            crate::TxMeta {
                more: meta.more,
                ..crate::TxMeta::plain()
            },
        ),
    };
    let mut result = Ok(());
    for f in &resolved {
        let tagged = insert_tag(f, v.proto, tci);
        result = result.and(real.xmit_meta_info(
            &tagged,
            crate::TxMeta {
                vlan_tag: None,
                ..meta
            },
            info,
        ));
    }
    result
}

/// `dev_queue_xmit` on the real device of a frame (untagged, the tag in
/// `hw_tag`; or tagged in-band, `hw_tag` `None`), with `validate_xmit_skb`'s
/// software fallback for the offloads `allowed` lacks.
pub(crate) fn xmit_tagged(
    real: &NetIfaceSnapshot,
    frame: &[u8],
    meta: crate::TxMeta,
    info: iface::TxSkbInfo,
    hw_tag: Option<u16>,
    allowed: &crate::OffloadCapabilities,
) -> Result<(), ()> {
    let Some(resolved) = sw_fallback(frame, &meta, allowed) else {
        return real.xmit_meta_info(
            frame,
            crate::TxMeta {
                vlan_tag: hw_tag.or(meta.vlan_tag),
                ..meta
            },
            info,
        );
    };
    let plain = crate::TxMeta {
        vlan_tag: hw_tag.or(meta.vlan_tag),
        more: meta.more,
        ..crate::TxMeta::plain()
    };
    let mut result = Ok(());
    for f in resolved? {
        result = result.and(real.xmit_meta_info(&f, plain, info));
    }
    result
}

/// `__skb_vlan_pop`: the outer in-frame tag out of `frame`.
fn pop_tag(frame: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(frame.len() - VLAN_HLEN);
    v.extend_from_slice(&frame[..12]);
    v.extend_from_slice(&frame[12 + VLAN_HLEN..]);
    v
}

/// `ndo_open` (`vlan_dev_open`, before IFF_UP is set: its `-ENETDOWN` is
/// what `ip link set up` returns) / `ndo_stop` (`vlan_dev_stop`) of a VLAN
/// device.
fn vlan_open_stop(name: &str, up: bool) -> Result<(), i32> {
    let Some(v) = VLANS.lock().iter().find(|v| v.name == name).cloned() else {
        return Ok(());
    };
    if up {
        vlan_dev_open_check(name)?;
        open(&v);
    } else {
        stop(&v);
    }
    Ok(())
}

/// `vlan_dev_open`'s first check: `-ENETDOWN` while the real device is
/// down, unless `LOOSE_BINDING`. `Ok` for anything but a VLAN device.
pub fn vlan_dev_open_check(name: &str) -> Result<(), i32> {
    if !active() {
        return Ok(());
    }
    let Some((real_uid, _, _, flags)) = vlan_dev_info(name) else {
        return Ok(());
    };
    let real_up = iface::lookup_uid(real_uid).is_some_and(|r| r.link_up);
    if !real_up && flags & VLAN_FLAG_LOOSE_BINDING == 0 {
        return Err(ENETDOWN);
    }
    Ok(())
}

/// The rest of `vlan_dev_open`: an address other than the real device's
/// joins its unicast list, the receive mode is synced (`dev_set_rx_mode`),
/// carrier follows the real device.
fn open(v: &Vlan) {
    let (Some(dev), Some(real)) = (iface::lookup(&v.name), iface::lookup_uid(v.real_uid)) else {
        return;
    };
    if dev.mac != real.mac {
        let _ = retry_busy(|| iface::dev_hw_addr_add(real.net_ns_id, real.ifindex, dev.mac, true));
    }
    set_real_dev_addr(&v.name, real.mac);
    if v.flags & VLAN_FLAG_GVRP != 0 {
        gvrp_request_join(v);
    }
    if v.flags & VLAN_FLAG_MVRP != 0 {
        mvrp_request_join(v);
    }
    // `__dev_open` → `dev_set_rx_mode` → `vlan_dev_set_rx_mode`.
    v.rx.0.lock().open = true;
    if iface::netif_rx_mode_sync(dev.uid) == Err(EBUSY) {
        defer_busy(dev.uid);
    }
    transfer_operstate(&v.name, &real);
}

/// `vlan_dev_stop`: the address lists come off the real device
/// (`dev_mc_unsync` / `dev_uc_unsync`), so does an own address, and carrier
/// goes off unless `BRIDGE_BINDING`. Promiscuity and allmulti stay.
fn stop(v: &Vlan) {
    let Some(real) = iface::lookup_uid(v.real_uid) else {
        return;
    };
    if let Some(dev) = iface::lookup(&v.name) {
        close_rx_mode(v, &dev, &real);
    }
    if v.flags & VLAN_FLAG_BRIDGE_BINDING == 0 {
        iface::set_link_metadata(&v.name, false, None, None);
    }
}

/// `vlan_dev_stop`'s part on the real device's address lists; nothing when the
/// device is not open.
fn close_rx_mode(v: &Vlan, dev: &NetIfaceSnapshot, real: &NetIfaceSnapshot) {
    if !core::mem::take(&mut v.rx.0.lock().open) {
        return;
    }
    if v.rx.sync(real.uid) == Err(EBUSY) {
        defer_busy(dev.uid);
    }
    if dev.mac != real.mac {
        let _ = retry_busy(|| iface::dev_hw_addr_del(real.net_ns_id, real.ifindex, dev.mac, true));
    }
}

fn set_real_dev_addr(name: &str, mac: [u8; 6]) {
    if let Some(v) = VLANS.lock().iter_mut().find(|v| v.name == name) {
        v.real_dev_addr = mac;
    }
}

/// The VLAN device's `ndo_change_mtu`, `ndo_set_mac_address` and
/// receive-mode hooks.
#[derive(Debug)]
struct VlanControl {
    name: String,
}

impl iface::DeviceControl for VlanControl {
    fn nic(&self) -> Option<&dyn crate::nic::NicControl> {
        Some(self)
    }
    fn unicast_filter(&self) -> bool {
        true
    }
    fn configure(&self, config: &iface::DeviceConfig) -> Result<(), i32> {
        let v = VLANS.lock().iter().find(|v| v.name == self.name).cloned();
        let v = v.ok_or(ENODEV)?;
        let real = iface::lookup_uid(v.real_uid).ok_or(ENODEV)?;
        let dev = iface::lookup(&self.name).ok_or(ENODEV)?;
        // `vlan_dev_change_mtu`.
        if config.mtu != dev.mtu && config.mtu > real.mtu {
            return Err(ERANGE);
        }
        // `vlan_dev_set_mac_address`.
        if config.mac != dev.mac {
            if !valid_ether_addr(&config.mac) {
                return Err(EADDRNOTAVAIL);
            }
            if dev.link_up {
                let (ns, ifindex) = (real.net_ns_id, real.ifindex);
                if config.mac != real.mac {
                    retry_busy(|| iface::dev_hw_addr_add(ns, ifindex, config.mac, true))?;
                }
                if dev.mac != real.mac {
                    let _ = retry_busy(|| iface::dev_hw_addr_del(ns, ifindex, dev.mac, true));
                }
            }
        }
        {
            let addrs = config.addresses.iter().map(|a| (a.addr, a.unicast));
            let want = RxMode {
                promisc: config.promiscuous,
                allmulti: config.all_multicast,
                addrs: addrs.collect(),
            };
            let mut s = v.rx.0.lock();
            if s.uninit {
                return Ok(());
            }
            s.want = want;
        }
        // Linux's two operations return nothing: what a busy real device did
        // not take is passed on later.
        if v.rx.sync(v.real_uid) == Err(EBUSY) {
            defer_busy(dev.uid);
        }
        Ok(())
    }
}

impl VlanControl {
    /// `vlan_dev_priv(dev)->real_dev`'s name.
    fn real_name(&self) -> Result<String, i32> {
        let (real_uid, _, _, _) = vlan_dev_info(&self.name).ok_or(ENODEV)?;
        Ok(iface::lookup_uid(real_uid).ok_or(ENODEV)?.name)
    }
}

/// `vlan_ethtool_ops` (`get_link_ksettings`, `get_ts_info`; `get_drvinfo`
/// is the driver info set at creation, `get_link` the core's
/// `ethtool_op_get_link`) and the `ndo_hwtstamp_get` / `_set` of
/// `vlan_netdev_ops`. Every other ethtool op is absent (-EOPNOTSUPP).
impl crate::nic::NicControl for VlanControl {
    /// `vlan_ethtool_get_link_ksettings`: `__ethtool_get_link_ksettings`
    /// of the real device.
    fn link_ksettings(&self) -> crate::nic::Result<crate::nic::LinkKsettings> {
        crate::nic::with_control(&self.real_name()?, |d| d.link_ksettings())
    }
    /// `vlan_ethtool_get_ts_info`: `ethtool_get_ts_info_by_layer` of the
    /// real device (its driver's, or `ethtool_op_get_ts_info`'s software
    /// capabilities when it has none).
    fn timestamp_info(&self) -> (u32, u32, u32) {
        let default = ((1 << 1) | (1 << 3) | (1 << 4), 1, 1);
        self.real_name()
            .and_then(|real| crate::nic::with_control(&real, |d| Ok(d.timestamp_info())))
            .unwrap_or(default)
    }
    fn clock_index(&self) -> i32 {
        self.real_name()
            .and_then(|real| crate::nic::with_control(&real, |d| Ok(d.clock_index())))
            .unwrap_or(-1)
    }
    /// `vlan_hwtstamp_get`: `generic_hwtstamp_get_lower(real_dev, cfg)`.
    fn hwtstamp_get(&self) -> crate::nic::Result<crate::nic::HwTstampConfig> {
        crate::nic::hwtstamp_get(&self.real_name()?)
    }
    /// `vlan_hwtstamp_set`: -EOPNOTSUPP across namespaces, else
    /// `generic_hwtstamp_set_lower(real_dev, cfg)`.
    fn hwtstamp_set(
        &self,
        c: crate::nic::HwTstampConfig,
    ) -> crate::nic::Result<crate::nic::HwTstampConfig> {
        let real = self.real_name()?;
        let ns = |n: &str| iface::lookup(n).map(|d| d.net_ns_id);
        if ns(&self.name) != ns(&real) {
            return Err(EOPNOTSUPP);
        }
        crate::nic::hwtstamp_set(&real, c)
    }
}

/// The VLAN devices on the real device `uid`.
fn on_real(uid: DevUid) -> Vec<Vlan> {
    if !active() {
        return Vec::new();
    }
    narf_lib::sync::snapshot_pre_reserved(
        || VLANS.lock(),
        |vlans| vlans.iter().filter(|v| v.real_uid == uid).count(),
        |vlans, on_it| on_it.extend(vlans.iter().filter(|v| v.real_uid == uid).cloned()),
    )
}

/// `vlan_device_event` NETDEV_UP / NETDEV_DOWN on the real device `name`
/// (`vlan_dev_work` VLAN_WORK_LINK_STATE): a non-loose VLAN device follows
/// it up and down; operstate transfers.
pub(crate) fn real_dev_link_event(name: &str) {
    if !active() {
        return;
    }
    let Some(real) = iface::lookup(name) else {
        return;
    };
    // `netif_change_flags`, with its link message.
    let set = |name: &str, up: bool| {
        let asked = iface::flags::LinkFlags::one(crate::netlink_route::IFF_UP, up);
        if let Some(admin) = crate::stack::kernel_admin(name) {
            let _ = iface::flags::change(&admin, asked);
        }
    };
    for v in on_real(real.uid) {
        let loose = v.flags & VLAN_FLAG_LOOSE_BINDING != 0;
        let up = iface::lookup(&v.name).is_some_and(|d| d.link_up);
        if real.link_up {
            if !up {
                if !loose {
                    set(&v.name, true);
                }
                transfer_operstate(&v.name, &real);
            }
        } else if up && !loose {
            set(&v.name, false);
            transfer_operstate(&v.name, &real);
        }
    }
}

/// `vlan_device_event` NETDEV_CHANGE: carrier (operstate) of the real
/// device `name` changed.
pub(crate) fn real_dev_carrier_event(name: &str) {
    if !active() {
        return;
    }
    let Some(real) = iface::lookup(name) else {
        return;
    };
    for v in on_real(real.uid) {
        transfer_operstate(&v.name, &real);
    }
}

/// `vlan_device_event` NETDEV_CHANGEMTU: a VLAN device above the real
/// device's new MTU shrinks to it (VLAN_WORK_MTU).
pub(crate) fn real_dev_mtu_event(name: &str) {
    if !active() {
        return;
    }
    let Some(real) = iface::lookup(name) else {
        return;
    };
    for v in on_real(real.uid) {
        if iface::lookup(&v.name).is_some_and(|d| d.mtu > real.mtu) {
            let _ = iface::try_set_mtu(&v.name, real.mtu);
        }
    }
}

/// `vlan_device_event` NETDEV_CHANGEADDR → `vlan_sync_address` for every
/// VLAN device that is up.
pub(crate) fn real_dev_addr_event(name: &str) {
    if !active() {
        return;
    }
    let Some(real) = iface::lookup(name) else {
        return;
    };
    for v in on_real(real.uid) {
        let Some(dev) = iface::lookup(&v.name) else {
            continue;
        };
        if !dev.link_up || v.real_dev_addr == real.mac {
            continue;
        }
        // `vlan_dev_inherit_address`: a stolen address follows.
        let stolen = iface::with_features(&v.name, |e| e.addr_assign_type == 2).unwrap_or(false);
        if stolen {
            let _ = iface::with_features(&v.name, |e| e.mac = real.mac);
        } else {
            if dev.mac != v.real_dev_addr && dev.mac == real.mac {
                let _ = iface::dev_hw_addr_del(real.net_ns_id, real.ifindex, dev.mac, true);
            }
            if dev.mac == v.real_dev_addr && dev.mac != real.mac {
                let _ = iface::dev_hw_addr_add(real.net_ns_id, real.ifindex, dev.mac, true);
            }
        }
        set_real_dev_addr(&v.name, real.mac);
    }
}

/// `vlan_device_event` NETDEV_UNREGISTER of the real device `real` (already
/// out of the registry): its VLAN devices are unregistered with it
/// (`unregister_vlan_dev`: unlinked from it first).
pub(crate) fn real_dev_unregister(real: &NetIfaceSnapshot) {
    for v in on_real(real.uid) {
        {
            let mut g = VLANS.lock();
            g.retain(|x| x.id != v.id);
            NR_VLANS.store(g.len(), Ordering::Release);
        }
        unregister_vlan_dev(&v, None, Some(real));
    }
}

/// A VLAN device left the registry by another path (`iface::unregister`):
/// forget it, unlink it from the real device and release its VID. `dev` is
/// its last snapshot.
pub(crate) fn dev_unregistered(dev: &NetIfaceSnapshot) {
    if !active() {
        return;
    }
    let v = {
        let mut g = VLANS.lock();
        let Some(i) = g.iter().position(|v| v.name == dev.name) else {
            return;
        };
        let v = g.remove(i);
        NR_VLANS.store(g.len(), Ordering::Release);
        v
    };
    unregister_vlan_dev(&v, Some(dev), None);
}

/// `vlan_device_event` / `vlan_dev_work` for a VLAN device's real device
/// and for VLAN devices themselves, on the netdev notifier chain.
fn vlan_device_event(event: u32, info: &nn::NetdevNotifierInfo<'_>) -> i32 {
    // NETDEV_UNREGISTER of a device still registered is a namespace move
    // (`dev->reg_state != NETREG_UNREGISTERING`).
    let moving = event == nn::NETDEV_UNREGISTER && iface::lookup_uid(info.dev.uid).is_some();
    if event == nn::NETDEV_UNREGISTER && !moving {
        VLAN_FEATURES.lock().retain(|(i, _)| *i != info.dev.uid);
    }
    if !active() {
        return nn::NOTIFY_DONE;
    }
    let name = info.dev.name.as_str();
    // `__vlan_device_event`: the file of a renamed VLAN device goes and comes back
    // (`vlan_proc_add_dev`), next to /proc/net/vlan/config.
    if event == nn::NETDEV_CHANGENAME && is_vlan_dev(name) && *info.dev.ifname == *"config" {
        return nn::notifier_from_errno(-EINVAL);
    }
    // `__vlan_device_event` of a VLAN device that moves: its
    // `/proc/net/vlan` file goes with NETDEV_UNREGISTER and comes back with
    // NETDEV_REGISTER; "twiddle thumbs on netns device moves" for the rest.
    if moving {
        if is_vlan_dev(name) {
            proc_rem_dev(name);
        }
        return nn::NOTIFY_DONE;
    }
    if event == nn::NETDEV_REGISTER && is_vlan_dev(name) {
        proc_add_dev(name);
        return nn::NOTIFY_DONE;
    }
    match event {
        nn::NETDEV_UP | nn::NETDEV_DOWN => real_dev_link_event(name),
        nn::NETDEV_CHANGE => real_dev_carrier_event(name),
        nn::NETDEV_CHANGEMTU => real_dev_mtu_event(name),
        nn::NETDEV_CHANGEADDR => real_dev_addr_event(name),
        nn::NETDEV_FEAT_CHANGE => real_dev_features_event(name),
        // "Propagate to vlan devices".
        nn::NETDEV_NOTIFY_PEERS | nn::NETDEV_BONDING_FAILOVER | nn::NETDEV_RESEND_IGMP => {
            for v in on_real(info.dev.uid) {
                if let Some(dev) = iface::lookup(&v.name) {
                    nn::call_netdevice_notifiers(event, &dev);
                }
            }
        }
        nn::NETDEV_UNREGISTER => {
            dev_unregistered(info.dev);
            real_dev_unregister(info.dev);
        }
        _ => {}
    }
    nn::NOTIFY_DONE
}

/// `vlan_notifier_block`.
static VLAN_NOTIFIER: nn::NotifierBlock = nn::NotifierBlock {
    notifier_call: vlan_device_event,
    priority: 0,
};

/// `register_netdevice_notifier(&vlan_notifier_block)` (`vlan_proto_init`),
/// done when the first VLAN device is created.
fn ensure_notifier() {
    static REGISTERED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
    if !REGISTERED.swap(true, Ordering::AcqRel) {
        let _ = nn::register_netdevice_notifier(&VLAN_NOTIFIER);
    }
}

/// `NETDEV_FEAT_CHANGE` → `vlan_transfer_features`: the VLAN devices take
/// the real device's offloads again.
fn real_dev_features_event(name: &str) {
    let Some(real) = iface::lookup(name) else {
        return;
    };
    for v in on_real(real.uid) {
        iface::set_offloads(&v.name, vlan_offloads(&real, v.proto));
    }
}

// ── vconfig ioctls (`vlan_ioctl_handler`) ──────────────────────────

/// `enum vlan_ioctl_cmds` (include/uapi/linux/if_vlan.h).
pub const ADD_VLAN_CMD: i32 = 0;
pub const DEL_VLAN_CMD: i32 = 1;
pub const SET_VLAN_INGRESS_PRIORITY_CMD: i32 = 2;
pub const SET_VLAN_EGRESS_PRIORITY_CMD: i32 = 3;
pub const GET_VLAN_INGRESS_PRIORITY_CMD: i32 = 4;
pub const GET_VLAN_EGRESS_PRIORITY_CMD: i32 = 5;
pub const SET_VLAN_NAME_TYPE_CMD: i32 = 6;
pub const SET_VLAN_FLAG_CMD: i32 = 7;
pub const GET_VLAN_REALDEV_NAME_CMD: i32 = 8;
pub const GET_VLAN_VID_CMD: i32 = 9;
/// `enum vlan_name_types`.
pub const VLAN_NAME_TYPE_PLUS_VID: u32 = 0;
pub const VLAN_NAME_TYPE_RAW_PLUS_VID: u32 = 1;
pub const VLAN_NAME_TYPE_PLUS_VID_NO_PAD: u32 = 2;
pub const VLAN_NAME_TYPE_RAW_PLUS_VID_NO_PAD: u32 = 3;
const VLAN_NAME_TYPE_HIGHEST: u32 = 4;
/// `sizeof(struct vlan_ioctl_args)`: `int cmd`, `char device1[24]`, the
/// 24-byte union (`device2`, `VID`, `skb_priority`, `name_type`,
/// `bind_type`, `flag`), `short vlan_qos`, padded to 4.
pub const VLAN_IOCTL_ARGS_LEN: usize = 56;
const IFNAMSIZ: usize = 16;
const EPERM: i32 = 1;

/// `vlan_net->name_type` per network namespace
/// (`VLAN_NAME_TYPE_RAW_PLUS_VID_NO_PAD` until set, `vlan_init_net`).
static NAME_TYPES: IrqSafeSpinLock<TcbVec<(u64, u32)>> = IrqSafeSpinLock::new(TcbVec::new());

fn name_type(net_ns_id: u64) -> u32 {
    NAME_TYPES
        .lock()
        .iter()
        .find(|(ns, _)| *ns == net_ns_id)
        .map_or(VLAN_NAME_TYPE_RAW_PLUS_VID_NO_PAD, |(_, t)| *t)
}

fn set_name_type(net_ns_id: u64, t: u32) {
    let mut g = lock_with_spare(|| NAME_TYPES.lock(), 1);
    match g.iter_mut().find(|(ns, _)| *ns == net_ns_id) {
        Some(slot) => slot.1 = t,
        None => g.push((net_ns_id, t)),
    }
}

/// `snprintf(name, IFNAMSIZ, ...)`: at most `IFNAMSIZ - 1` bytes.
fn ifnamsiz(mut name: String) -> String {
    name.truncate(IFNAMSIZ - 1);
    name
}

/// `NETIF_F_VLAN_CHALLENGED`, which ipvlan devices have, `lo`, or a device that
/// has no Ethernet frames in the stack.
fn vlan_challenged(real: &NetIfaceSnapshot) -> bool {
    real.hatype() != real.dev_type.arphrd || crate::ipvlan::is_ipvlan(&real.name)
}

/// `register_vlan_device`: an 802.1Q VLAN device on `real` named by the
/// namespace's name type, `REORDER_HDR`, the real device's MTU and
/// address (`NET_NAME_UNKNOWN`).
fn register_vlan_device(real: &NetIfaceSnapshot, vid: u16) -> Result<(), i32> {
    if vid >= VLAN_VID_MASK {
        return Err(ERANGE);
    }
    // `vlan_check_real_dev`.
    if vlan_challenged(real) {
        return Err(EOPNOTSUPP);
    }
    if find_dev(real.uid, ETH_P_8021Q, vid).is_some() {
        return Err(EEXIST);
    }
    let name = ifnamsiz(match name_type(real.net_ns_id) {
        // eth1.0005
        VLAN_NAME_TYPE_RAW_PLUS_VID => alloc::format!("{}.{:04}", real.ifname, vid),
        // vlan5
        VLAN_NAME_TYPE_PLUS_VID_NO_PAD => alloc::format!("vlan{vid}"),
        // eth0.5
        VLAN_NAME_TYPE_RAW_PLUS_VID_NO_PAD => alloc::format!("{}.{vid}", real.ifname),
        // vlan0005
        _ => alloc::format!("vlan{vid:04}"),
    });
    register_vlan_device_common(
        real,
        // `dev_net_set(new_dev, dev_net(real_dev))`.
        real.net_ns_id,
        ETH_P_8021Q,
        vid,
        &name,
        None,
        real.mtu,
        false,
        &VlanData::default(),
        0,
    )
    .map(drop)
}

/// The NUL-terminated string at `b` (`args.device1[23] = 0` first).
fn c_str(b: &[u8]) -> &str {
    let end = b.iter().position(|c| *c == 0).unwrap_or(b.len());
    core::str::from_utf8(&b[..end]).unwrap_or("")
}

/// `vlan_ioctl_handler` (`SIOCGIFVLAN` / `SIOCSIFVLAN`) on the
/// `struct vlan_ioctl_args` copied from the caller, in namespace
/// `net_ns_id`; `net_admin` is `ns_capable(net->user_ns, CAP_NET_ADMIN)`.
/// `Ok(true)`: copy `args` back (`GET_VLAN_REALDEV_NAME_CMD`,
/// `GET_VLAN_VID_CMD`). The device is looked up before the capability
/// check, as in Linux.
pub fn vlan_ioctl_handler(
    net_ns_id: u64,
    args: &mut [u8; VLAN_IOCTL_ARGS_LEN],
    net_admin: bool,
) -> Result<bool, i32> {
    // "Null terminate this sucker, just in case."
    args[4 + 23] = 0;
    args[28 + 23] = 0;
    let cmd = i32::from_ne_bytes(args[0..4].try_into().unwrap());
    let u32_at = |a: &[u8; VLAN_IOCTL_ARGS_LEN]| u32::from_ne_bytes(a[28..32].try_into().unwrap());
    let vlan_qos = i16::from_ne_bytes([args[52], args[53]]);
    let _rtnl = rtnl_lock();
    let device1 = String::from(c_str(&args[4..28]));
    let dev = match cmd {
        SET_VLAN_INGRESS_PRIORITY_CMD
        | SET_VLAN_EGRESS_PRIORITY_CMD
        | SET_VLAN_FLAG_CMD
        | ADD_VLAN_CMD
        | DEL_VLAN_CMD
        | GET_VLAN_REALDEV_NAME_CMD
        | GET_VLAN_VID_CMD => {
            let dev = iface::dev_get_by_name(net_ns_id, &device1).ok_or(ENODEV)?;
            if cmd != ADD_VLAN_CMD && !is_vlan_dev(&dev.name) {
                return Err(EINVAL);
            }
            Some(dev)
        }
        _ => None,
    };
    let admin = || if net_admin { Ok(()) } else { Err(EPERM) };
    match (cmd, dev) {
        (SET_VLAN_INGRESS_PRIORITY_CMD, Some(dev)) => {
            admin()?;
            let mut g = VLANS.lock();
            if let Some(v) = g.iter_mut().find(|v| v.name == dev.name) {
                set_ingress_priority(v, u32_at(args), vlan_qos as u16 as u32);
            }
            Ok(false)
        }
        (SET_VLAN_EGRESS_PRIORITY_CMD, Some(dev)) => {
            admin()?;
            let mut g = VLANS.lock();
            if let Some(v) = g.iter_mut().find(|v| v.name == dev.name) {
                set_egress_priority(v, u32_at(args), vlan_qos as u16 as u32);
            }
            Ok(false)
        }
        (SET_VLAN_FLAG_CMD, Some(dev)) => {
            admin()?;
            // `vlan_dev_change_flags(dev, vlan_qos ? u.flag : 0, u.flag)`.
            let flag = u32_at(args);
            let data = VlanData {
                flags: Some((if vlan_qos != 0 { flag } else { 0 }, flag)),
                ..VlanData::default()
            };
            let (old, new) = {
                let mut g = VLANS.lock();
                let v = g.iter_mut().find(|v| v.name == dev.name).ok_or(ENODEV)?;
                let old = v.clone();
                apply_changes(v, &data)?;
                (old, v.clone())
            };
            flags_changed(&old, &new);
            Ok(false)
        }
        (SET_VLAN_NAME_TYPE_CMD, _) => {
            admin()?;
            let t = u32_at(args);
            if t >= VLAN_NAME_TYPE_HIGHEST {
                return Err(EINVAL);
            }
            set_name_type(net_ns_id, t);
            Ok(false)
        }
        (ADD_VLAN_CMD, Some(dev)) => {
            admin()?;
            register_vlan_device(&dev, u32_at(args) as u16).map(|()| false)
        }
        (DEL_VLAN_CMD, Some(dev)) => {
            admin()?;
            // `unregister_vlan_dev(dev, NULL)`.
            let _ = vlan_dellink(&dev.name);
            Ok(false)
        }
        (GET_VLAN_REALDEV_NAME_CMD, Some(dev)) => {
            // `vlan_dev_get_realdev_name`: `strscpy_pad` into device2.
            let real = vlan_dev_info(&dev.name)
                .and_then(|(r, _, _, _)| iface::lookup_uid(r))
                .map(|r| String::from(&*r.ifname))
                .unwrap_or_default();
            args[28..52].fill(0);
            let n = real.len().min(23);
            args[28..28 + n].copy_from_slice(&real.as_bytes()[..n]);
            Ok(true)
        }
        (GET_VLAN_VID_CMD, Some(dev)) => {
            let vid = vlan_dev_info(&dev.name).map_or(0, |(_, vid, _, _)| vid);
            args[28..32].copy_from_slice(&i32::from(vid).to_ne_bytes());
            Ok(true)
        }
        _ => Err(EOPNOTSUPP),
    }
}

// ── /proc/net/vlan (`vlanproc.c`) ───────────────────────────────────

/// `vlan_name_type_str`.
const VLAN_NAME_TYPE_STR: [&str; 4] = [
    "VLAN_NAME_TYPE_PLUS_VID",
    "VLAN_NAME_TYPE_RAW_PLUS_VID",
    "VLAN_NAME_TYPE_PLUS_VID_NO_PAD",
    "VLAN_NAME_TYPE_RAW_PLUS_VID_NO_PAD",
];

/// The hooks that add and remove `/proc/net/vlan/<dev>`
/// (`vlan_proc_add_dev` / `vlan_proc_rem_dev`); the procfs owner installs
/// them ([`install_proc_hooks`]). They get the kernel's own name of the device,
/// and procfs shows the one that programs see.
/// `(register, unregister)` for a VLAN device's `/proc/net/vlan/<dev>` file.
type ProcHooks = (fn(&str), fn(&str));
static PROC_HOOKS: IrqSafeSpinLock<Option<ProcHooks>> = IrqSafeSpinLock::new(None);

/// Install the `/proc/net/vlan/<dev>` add / remove hooks, and add the
/// files of the VLAN devices that already exist.
pub fn install_proc_hooks(add: fn(&str), remove: fn(&str)) {
    *PROC_HOOKS.lock() = Some((add, remove));
    let names: Vec<String> = VLANS
        .lock()
        .iter()
        .map(|v| String::from(v.name.as_str()))
        .collect();
    for name in names {
        add(&name);
    }
}

fn proc_add_dev(name: &str) {
    let hooks = *PROC_HOOKS.lock();
    if let Some((add, _)) = hooks {
        add(name);
    }
}

fn proc_rem_dev(name: &str) {
    let hooks = *PROC_HOOKS.lock();
    if let Some((_, remove)) = hooks {
        remove(name);
    }
}

/// `vlan_seq_show` over `vlan_seq_ops`: `/proc/net/vlan/config` of
/// namespace `net_ns_id`, its VLAN devices by ifindex.
pub fn proc_config_show(net_ns_id: u64) -> String {
    use core::fmt::Write;
    let mut out = String::from("VLAN Dev name\t | VLAN ID\n");
    let t = name_type(net_ns_id);
    let _ = writeln!(
        out,
        "Name-Type: {}",
        VLAN_NAME_TYPE_STR
            .get(t as usize)
            .copied()
            .unwrap_or("UNKNOWN")
    );
    let vlans = narf_lib::sync::snapshot_pre_reserved(
        || VLANS.lock(),
        |vlans| vlans.len(),
        |vlans, all| {
            let vlans = vlans.iter();
            all.extend(vlans.map(|v| (String::from(v.name.as_str()), v.vid, v.real_uid)));
        },
    );
    let mut devs: Vec<(u32, Arc<str>, u16, Arc<str>)> = vlans
        .into_iter()
        .filter_map(|(name, vid, real)| {
            let dev = iface::lookup(&name).filter(|d| d.net_ns_id == net_ns_id)?;
            let real = iface::lookup_uid(real)?.ifname;
            Some((dev.ifindex, dev.ifname, vid, real))
        })
        .collect();
    devs.sort_by_key(|d| d.0);
    for (_, name, vid, real) in devs {
        let _ = writeln!(out, "{name:<15}| {vid}  | {real}");
    }
    out
}

/// `vlandev_seq_show`: `/proc/net/vlan/<dev>`. `priv_flags` is
/// `IFF_802_1Q_VLAN | IFF_UNICAST_FLT | IFF_NO_QUEUE` (`vlan_setup`,
/// which also drops `IFF_TX_SKB_SHARING` and `netif_keep_dst`'s
/// `IFF_XMIT_DST_RELEASE{,_PERM}`).
pub fn proc_dev_show(name: &str) -> String {
    use core::fmt::Write;
    let Some(v) = VLANS.lock().iter().find(|v| v.name == name).cloned() else {
        return String::new();
    };
    let Some(dev) = iface::lookup(name) else {
        return String::new();
    };
    let real = iface::lookup_uid(v.real_uid)
        .map(|r| String::from(&*r.ifname))
        .unwrap_or_default();
    const PRIV_FLAGS: u32 = 1 | (1 << 12) | (1 << 19);
    let s = &dev.stats;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{}  VID: {}\t REORDER_HDR: {}  dev->priv_flags: {:x}",
        dev.ifname,
        v.vid,
        v.flags & 1,
        PRIV_FLAGS
    );
    let row = |out: &mut String, what: &str, n: u64| {
        let _ = writeln!(out, "{what:>30} {n:>12}");
    };
    row(&mut out, "total frames received", s.rx_packets);
    row(&mut out, "total bytes received", s.rx_bytes);
    row(&mut out, "Broadcast/Multicast Rcvd", s.rx_multicast);
    out.push('\n');
    row(&mut out, "total frames transmitted", s.tx_packets);
    row(&mut out, "total bytes transmitted", s.tx_bytes);
    let _ = write!(out, "Device: {real}");
    let m = &v.ingress_priority_map;
    let _ = write!(
        out,
        "\nINGRESS priority mappings: 0:{}  1:{}  2:{}  3:{}  4:{}  5:{}  6:{} 7:{}\n",
        m[0], m[1], m[2], m[3], m[4], m[5], m[6], m[7]
    );
    out.push_str(" EGRESS priority mappings: ");
    for bucket in 0..16u32 {
        for (prio, qos) in v.egress.iter().rev() {
            if prio & 0xf == bucket {
                let _ = write!(out, "{}:{} ", prio, (qos >> 13) & 0x7);
            }
        }
    }
    out.push('\n');
    out
}

/// Every VLAN device, for tests.
#[doc(hidden)]
pub fn __reset_for_test() {
    let names: Vec<String> = VLANS
        .lock()
        .iter()
        .map(|v| String::from(v.name.as_str()))
        .collect();
    for name in names {
        let _ = vlan_dellink(&name);
    }
}
