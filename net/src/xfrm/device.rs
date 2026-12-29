// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) 2015 secunet Security Networks AG
// Copyright (C) 2016 secunet Security Networks AG
// Linux sources for portions of this file:
// - net/xfrm/xfrm_device.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/xfrm/xfrm_device.c
//   Original authors: Steffen Klassert <steffen.klassert@secunet.com>
//   xfrm_dev_state_add, xfrm_dev_policy_add, xfrm_dev_offload_ok,
//   validate_xmit_xfrm, xfrm_api_check, xfrm_dev_down / xfrm_dev_unregister.
// - net/ipv4/esp4_offload.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/ipv4/esp4_offload.c
//   Original authors: Steffen Klassert <steffen.klassert@secunet.com>
//   esp_xmit's split between the device and the software fallback.
// - net/xfrm/xfrm_state.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/xfrm/xfrm_state.c
//   Original authors: Mitsuru KANDA (USAGI), Kazunori MIYAZAWA (USAGI), Kunihiro Ishiguro, YOSHIFUJI Hideaki (USAGI), Derek Atkins
//   xfrm_dev_state_flush, xfrm_state_update_stats.
// - include/net/xfrm.h (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/include/net/xfrm.h
//   Original authors: none named in the Linux source file header at v7.3-rc4 — see history: https://github.com/torvalds/linux/commits/v7.3-rc4/include/net/xfrm.h
//   struct xfrm_dev_offload, the CRYPTO_* offload flags and status bits,
//   xfrm_dev_state_delete / _free / _update_stats / _advance_esn,
//   xfrm_dev_policy_delete / _free, __xfrm_policy_check2's packet-offload
//   shortcut.
// - include/linux/netdevice.h (GPL-2.0-or-later)
//   struct xfrmdev_ops.
// - include/uapi/linux/xfrm.h (GPL-2.0 WITH Linux-syscall-note)
//   struct xfrm_user_offload and the XFRM_OFFLOAD_* flags.
// Modified for NARF (Rust rewrite). Attribution updated 2026-12-17.
// License texts are in the repository LICENSES directory.
// Linux kernel credits: see LICENSES.md.

//! IPsec device offload (`xfrm_device.c`): a NIC that registers
//! [`XfrmDevOps`] ([`set_xfrmdev_ops`]) and advertises [`NETIF_F_HW_ESP`]
//! takes over the ESP work of the SAs (and, for packet offload, the
//! policies) bound to it with `XFRMA_OFFLOAD_DEV`.
//!
//! - **Crypto offload** (`XFRM_DEV_OFFLOAD_CRYPTO`). The stack still runs
//!   the policy, the SA lookup, sequence numbers, replay and lifetimes.
//!   On transmit it builds the ESP packet with the payload in the clear,
//!   the trailer written and room for the ICV, and hands it to the device
//!   with an [`XfrmTxOffload`] in [`crate::TxMeta::xfrm`]; the device
//!   encrypts. The packet leaves through that device only:
//!   [`validate_xmit`] (`validate_xmit_xfrm`) encrypts it in software
//!   when it reaches another device or one whose `esp-hw-offload` is off.
//!   On receive the driver decrypts in place and delivers the frame inside
//!   [`netif_receive_xfrm`] with the SA and its verdict (`CRYPTO_DONE`);
//!   `xfrm_input` then skips the AEAD and only strips the ESP framing.
//! - **Packet offload** (`XFRM_DEV_OFFLOAD_PACKET`). The device does the
//!   whole transform and keeps the counters ([`XfrmDevOps::state_update_stats`]).
//!   Policies with packet offload are matched ahead of software ones and
//!   only lead to packet-offload SAs on the same device; their packets go
//!   to the device in the clear and come back decapsulated, and the
//!   inbound policy check accepts what the device vouched for.
//! - **Teardown.** `NETDEV_UNREGISTER`, and `NETDEV_DOWN` of a device with
//!   `NETIF_F_HW_ESP`, delete every SA and policy bound to the device
//!   (`xfrm_dev_state_flush` / `xfrm_dev_policy_flush`), without
//!   notifications, as Linux does.
//!
//! Differences from Linux, each forced by NARF's frame-based transmit and
//! receive paths:
//! - The IV of a crypto-offloaded packet is written by the stack: the
//!   64-bit sequence number, big-endian (RFC 4106 §3.1 allows a counter;
//!   mlx5 writes the same). Linux leaves the IV to the driver.
//! - There is no ESP GSO: the xfrm output path segments TCP before ESP,
//!   so `NETIF_F_GSO_ESP` is accepted and reported but never used.
//! - The receive verdict travels beside the frame on the receiving CPU for
//!   the synchronous delivery (like [`super::input`]'s security path).
//!   LINUX-GAP: a frame RPS defers to another CPU loses it and is then
//!   treated as still encrypted: its ICV check fails and it is dropped.
//! - An SA that asked for crypto offload but stayed in software (no
//!   device ops, or `-EOPNOTSUPP` from the driver) is plain software ESP:
//!   Linux runs such packets through the offload code path and falls back
//!   to the same software ESP at transmit.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::num::NonZeroU32;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicPtr, Ordering};
use narf_lib::tcb_arena::TcbVec;

use narf_lib::percpu::{current_cpu, MAX_CPUS};
use narf_lib::sync::IrqSafeSpinLock;

use super::output::Way;
use super::policy::XfrmPolicy;
use super::selector::addr_equal;
use super::state::{XfrmState, EINVAL, EOPNOTSUPP, KM_ACQ};
use super::uapi::*;
use super::{Mib, NetXfrm};
use crate::iface::{DevUid, NetIfaceSnapshot};
use crate::netdev_notifier as nn;

/// `NETIF_F_GSO_ESP_BIT` (ethtool `tx-esp-segmentation`).
pub const NETIF_F_GSO_ESP_BIT: u32 = 31;
/// `NETIF_F_HW_ESP_BIT` (ethtool `esp-hw-offload`).
pub const NETIF_F_HW_ESP_BIT: u32 = 50;
/// `NETIF_F_HW_ESP_TX_CSUM_BIT` (ethtool `esp-tx-csum-hw-offload`).
pub const NETIF_F_HW_ESP_TX_CSUM_BIT: u32 = 51;
/// `NETIF_F_GSO_ESP`.
pub const NETIF_F_GSO_ESP: u64 = 1 << NETIF_F_GSO_ESP_BIT;
/// `NETIF_F_HW_ESP`.
pub const NETIF_F_HW_ESP: u64 = 1 << NETIF_F_HW_ESP_BIT;
/// `NETIF_F_HW_ESP_TX_CSUM`.
pub const NETIF_F_HW_ESP_TX_CSUM: u64 = 1 << NETIF_F_HW_ESP_TX_CSUM_BIT;

/// `XFRM_OFFLOAD_IPV6` (accepted, ignored: "exposed without any kernel
/// code that supports it").
pub const XFRM_OFFLOAD_IPV6: u8 = 1;
/// `XFRM_OFFLOAD_INBOUND`.
pub const XFRM_OFFLOAD_INBOUND: u8 = 2;

/// `enum xfrm_dev_offload_dir` (`xso.dir`): 0 when unset.
pub const XFRM_DEV_OFFLOAD_IN: u8 = 1;
pub const XFRM_DEV_OFFLOAD_OUT: u8 = 2;
pub const XFRM_DEV_OFFLOAD_FWD: u8 = 3;
/// `enum xfrm_dev_offload_type` (`xso.type`).
pub const XFRM_DEV_OFFLOAD_UNSPECIFIED: u8 = 0;
pub const XFRM_DEV_OFFLOAD_CRYPTO: u8 = 1;
pub const XFRM_DEV_OFFLOAD_PACKET: u8 = 2;
/// `enum xfrm_dev_offload_flags`: a packet-offload larval state made for
/// an ACQUIRE (the device installs a drop rule until the key manager
/// answers).
pub const XFRM_DEV_OFFLOAD_FLAG_ACQ: u8 = 1;

/// `xo->status` bits a driver reports for a frame it decrypted.
pub const CRYPTO_SUCCESS: u32 = 1;
pub const CRYPTO_GENERIC_ERROR: u32 = 2;
pub const CRYPTO_TRANSPORT_AH_AUTH_FAILED: u32 = 4;
pub const CRYPTO_TRANSPORT_ESP_AUTH_FAILED: u32 = 8;
pub const CRYPTO_TUNNEL_AH_AUTH_FAILED: u32 = 16;
pub const CRYPTO_TUNNEL_ESP_AUTH_FAILED: u32 = 32;
pub const CRYPTO_INVALID_PACKET_SYNTAX: u32 = 64;
pub const CRYPTO_INVALID_PROTOCOL: u32 = 128;
const CRYPTO_AUTH_FAILED: u32 = CRYPTO_TRANSPORT_AH_AUTH_FAILED
    | CRYPTO_TRANSPORT_ESP_AUTH_FAILED
    | CRYPTO_TUNNEL_AH_AUTH_FAILED
    | CRYPTO_TUNNEL_ESP_AUTH_FAILED;

/// `struct xfrm_user_offload` (`XFRMA_OFFLOAD_DEV`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct UserOffload {
    pub ifindex: i32,
    pub flags: u8,
}

impl UserOffload {
    /// From the attribute (the netlink layer checked its length).
    pub fn parse(d: &[u8]) -> Self {
        Self {
            ifindex: i32::from_ne_bytes([d[0], d[1], d[2], d[3]]),
            flags: d[4],
        }
    }

    /// The attribute payload (padding zeroed).
    pub fn to_bytes(self) -> [u8; USER_OFFLOAD_LEN] {
        let mut b = [0u8; USER_OFFLOAD_LEN];
        b[..4].copy_from_slice(&self.ifindex.to_ne_bytes());
        b[4] = self.flags;
        b
    }
}

/// `struct xfrm_dev_offload`: an SA's (`x->xso`) or a policy's
/// (`xp->xdo`) binding to a device.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DevOffload {
    /// `xso->dev`.
    pub dev: DevUid,
    /// The device's namespace when the binding was made.
    pub net_ns_id: u64,
    /// `XFRM_DEV_OFFLOAD_IN` / `_OUT` / `_FWD`.
    pub dir: u8,
    /// `XFRM_DEV_OFFLOAD_CRYPTO` / `_PACKET`.
    pub ty: u8,
    /// `XFRM_DEV_OFFLOAD_FLAG_ACQ`.
    pub flags: u8,
    /// `offload_handle`: what the driver's add returned (its table index
    /// or object id).
    pub handle: u32,
}

impl DevOffload {
    /// `xso_to_xuo`: the `XFRMA_OFFLOAD_DEV` a dump reports.
    pub fn to_user(&self) -> UserOffload {
        let mut flags = 0;
        if self.dir == XFRM_DEV_OFFLOAD_IN {
            flags |= XFRM_OFFLOAD_INBOUND;
        }
        if self.ty == XFRM_DEV_OFFLOAD_PACKET {
            flags |= XFRM_OFFLOAD_PACKET;
        }
        let dev = crate::iface::lookup_uid(self.dev);
        UserOffload {
            ifindex: dev.map_or(0, |dev| dev.ifindex as i32),
            flags,
        }
    }

    pub fn is_packet(&self) -> bool {
        self.ty == XFRM_DEV_OFFLOAD_PACKET
    }
}

/// `struct xfrmdev_ops`: what a NIC driver implements for IPsec offload.
/// Every call runs with no xfrm lock held and must not block. A driver
/// copies the key material it needs in [`Self::state_add`] and scrubs its
/// copies in [`Self::state_delete`] / [`Self::state_free`].
pub trait XfrmDevOps: Send + Sync {
    /// `xdo_dev_state_add`: program SA `x` for `xso` (direction, type,
    /// flags; `xso.flags` has [`XFRM_DEV_OFFLOAD_FLAG_ACQ`] for a larval
    /// packet-offload state). Returns the `offload_handle` the device
    /// knows the SA by, or a positive errno: `EOPNOTSUPP` leaves a crypto
    /// offload request in software, any other error fails it.
    fn state_add(&self, x: &Arc<XfrmState>, xso: &DevOffload) -> Result<u32, i32>;
    /// `xdo_dev_state_delete`: stop using the SA. The stack calls
    /// [`Self::state_free`] right after.
    fn state_delete(&self, x: &XfrmState, xso: &DevOffload);
    /// `xdo_dev_state_free`.
    fn state_free(&self, _x: &XfrmState, _xso: &DevOffload) {}
    /// `xdo_dev_offload_ok`: whether the device can take this packet
    /// (`pkt` is the IP packet before the transform).
    fn offload_ok(&self, _x: &XfrmState, _xso: &DevOffload, _pkt: &[u8]) -> bool {
        true
    }
    /// Whether the driver has `xdo_dev_state_advance_esn` (crypto offload
    /// of an ESN SA needs it).
    fn has_advance_esn(&self) -> bool {
        false
    }
    /// `xdo_dev_state_advance_esn`: the SA's sequence numbers moved.
    fn state_advance_esn(&self, _x: &XfrmState, _xso: &DevOffload) {}
    /// `xdo_dev_state_update_stats`: copy the device's counters of a
    /// packet-offload SA into `x.dynm` (`curlft`, replay state).
    fn state_update_stats(&self, _x: &XfrmState, _xso: &DevOffload) {}
    /// Whether the driver has `xdo_dev_policy_add`.
    fn has_policy_ops(&self) -> bool {
        false
    }
    /// `xdo_dev_policy_add`: returns the policy's device handle.
    fn policy_add(&self, _p: &XfrmPolicy, _xdo: &DevOffload) -> Result<u32, i32> {
        Err(EOPNOTSUPP)
    }
    /// `xdo_dev_policy_delete`.
    fn policy_delete(&self, _p: &XfrmPolicy, _xdo: &DevOffload) {}
    /// `xdo_dev_policy_free`.
    fn policy_free(&self, _p: &XfrmPolicy, _xdo: &DevOffload) {}
}

struct OpsEntry {
    dev: DevUid,
    ops: Arc<dyn XfrmDevOps>,
}

static OPS: IrqSafeSpinLock<TcbVec<OpsEntry>> = IrqSafeSpinLock::new(TcbVec::new());

/// `netdev->xfrmdev_ops = ops` for interface `name`. Call before
/// advertising [`NETIF_F_HW_ESP`] ([`crate::iface::set_hw_features`]):
/// the feature without ops is refused at registration (`xfrm_api_check`).
/// Returns `false` when `name` is not registered. The entry goes with the
/// interface.
pub fn set_xfrmdev_ops(name: &str, ops: Arc<dyn XfrmDevOps>) -> bool {
    let _stack = crate::crossing::into_stack();
    narf_memory::debug_assert_shared(&*ops);
    let Some(dev) = crate::iface::lookup(name) else {
        return false;
    };
    ensure_notifier();
    let mut g = OPS.lock();
    g.retain(|e| e.dev != dev.uid);
    g.push(OpsEntry { dev: dev.uid, ops });
    true
}

/// Remove interface `name`'s ops after deleting every SA and policy bound
/// to it (a driver detaching its IPsec engine).
pub fn clear_xfrmdev_ops(name: &str) {
    let Some(dev) = crate::iface::lookup(name) else {
        return;
    };
    dev_flush(&dev);
    OPS.lock().retain(|e| e.dev != dev.uid);
}

/// `dev->xfrmdev_ops`.
pub fn xfrmdev_ops(dev: DevUid) -> Option<Arc<dyn XfrmDevOps>> {
    OPS.lock()
        .iter()
        .find(|e| e.dev == dev)
        .map(|e| e.ops.clone())
}

/// `dev_get_by_index(net, ifindex)`.
fn dev_by_index(net_ns_id: u64, ifindex: i32) -> Option<NetIfaceSnapshot> {
    if ifindex <= 0 {
        return None;
    }
    crate::iface::by_index_in(net_ns_id, ifindex as u32)
}

/// `__xfrm_dst_lookup(...)->dev`: the device of the route to `daddr`, looked up by
/// `way`.
fn route_dev(net_ns_id: u64, family: u16, daddr: &XAddr, way: &Way) -> Option<NetIfaceSnapshot> {
    if family == AF_INET {
        let d = [daddr[0], daddr[1], daddr[2], daddr[3]];
        if crate::iface::is_local_addr_in(net_ns_id, d) {
            return crate::iface::lookup_in(net_ns_id, "lo");
        }
        let r = crate::route::route_output(&way.flow4(net_ns_id, d)).ok()?;
        return crate::iface::lookup_in(net_ns_id, &r.iface);
    }
    if crate::ipv6::addrs::is_local_in(net_ns_id, daddr) {
        return crate::iface::lookup_in(net_ns_id, "lo");
    }
    way.egress6(net_ns_id, daddr).map(|(dev, _)| dev)
}

// ── SAs ────────────────────────────────────────────────────────────────

/// `xfrm_dev_state_add`: bind SA `x` (not yet in the SAD) to the device
/// `xuo` names, or to the device of the route to its peer when the
/// interface index names none. `Ok` with no binding is the software
/// fallback Linux takes for crypto offload; packet offload has none.
/// Errors are positive errnos.
pub fn state_add(n: &NetXfrm, x: &Arc<XfrmState>, xuo: &UserOffload) -> Result<(), i32> {
    if xuo.flags & !(XFRM_OFFLOAD_IPV6 | XFRM_OFFLOAD_INBOUND | XFRM_OFFLOAD_PACKET) != 0 {
        return Err(EINVAL);
    }
    let inbound = xuo.flags & XFRM_OFFLOAD_INBOUND != 0;
    if (inbound && x.dir() == XFRM_SA_DIR_OUT) || (!inbound && x.dir() == XFRM_SA_DIR_IN) {
        return Err(EINVAL);
    }
    if inbound && x.if_id() != 0 {
        return Err(EINVAL);
    }
    let packet = xuo.flags & XFRM_OFFLOAD_PACKET != 0;
    if x.tfcpad != 0 {
        return Err(EINVAL);
    }
    let dev = match dev_by_index(n.net_ns_id, xuo.ifindex) {
        Some(d) => d,
        None => {
            let (saddr, daddr) = if inbound {
                (&x.daddr, &x.saddr)
            } else {
                (&x.saddr, &x.daddr)
            };
            let way = Way {
                src: *saddr,
                mark: Way::default().through(x).mark,
                ..Way::default()
            };
            match route_dev(n.net_ns_id, x.family, daddr, &way) {
                Some(d) => d,
                None => return if packet { Err(EINVAL) } else { Ok(()) },
            }
        }
    };
    let Some(ops) = xfrmdev_ops(dev.uid) else {
        return if packet { Err(EINVAL) } else { Ok(()) };
    };
    if !packet && x.esn() && !ops.has_advance_esn() {
        return Err(EINVAL);
    }
    // `x->type_offload`: ESP only (esp4_offload / esp6_offload).
    if x.proto != IPPROTO_ESP {
        return Err(EINVAL);
    }
    ensure_notifier();
    let mut xso = DevOffload {
        dev: dev.uid,
        net_ns_id: dev.net_ns_id,
        dir: if inbound {
            XFRM_DEV_OFFLOAD_IN
        } else {
            XFRM_DEV_OFFLOAD_OUT
        },
        ty: if packet {
            XFRM_DEV_OFFLOAD_PACKET
        } else {
            XFRM_DEV_OFFLOAD_CRYPTO
        },
        flags: 0,
        handle: 0,
    };
    match ops.state_add(x, &xso) {
        Ok(h) => {
            xso.handle = h;
            *x.xso.lock() = Some(xso);
            Ok(())
        }
        // "Be civil to users": a packet-offload request fails; a crypto one
        // the device does not support stays in software.
        Err(EOPNOTSUPP) if !packet => Ok(()),
        Err(e) => Err(e),
    }
}

/// `xfrm_state_find` for a packet-offload policy with no SA: the larval
/// state goes to the policy's device with `XFRM_DEV_OFFLOAD_FLAG_ACQ`.
pub(crate) fn state_add_acquire(x: &Arc<XfrmState>, xdo: &DevOffload) -> Result<(), i32> {
    let ops = xfrmdev_ops(xdo.dev).ok_or(EINVAL)?;
    let mut xso = DevOffload {
        ty: XFRM_DEV_OFFLOAD_PACKET,
        flags: XFRM_DEV_OFFLOAD_FLAG_ACQ,
        handle: 0,
        ..*xdo
    };
    xso.handle = ops.state_add(x, &xso)?;
    *x.xso.lock() = Some(xso);
    Ok(())
}

/// `xfrm_dev_state_delete` + `xfrm_dev_state_free`: the SA leaves the
/// device. Idempotent; never under the SAD lock.
pub fn state_release(x: &XfrmState) {
    let Some(xso) = x.xso.lock().take() else {
        return;
    };
    if let Some(ops) = xfrmdev_ops(xso.dev) {
        ops.state_delete(x, &xso);
        ops.state_free(x, &xso);
    }
}

/// `xfrm_dev_state_update_stats`.
pub fn state_update_stats(x: &XfrmState) {
    let Some(xso) = x.offload() else {
        return;
    };
    if let Some(ops) = xfrmdev_ops(xso.dev) {
        ops.state_update_stats(x, &xso);
    }
}

/// `xfrm_dev_state_advance_esn`.
pub(crate) fn state_advance_esn(x: &XfrmState) {
    if !x.esn() {
        return;
    }
    let Some(xso) = x.offload() else {
        return;
    };
    if let Some(ops) = xfrmdev_ops(xso.dev) {
        ops.state_advance_esn(x, &xso);
    }
}

/// `xfrm_state_update_stats` (`/proc/net/xfrm_stat`).
pub(crate) fn update_net_stats(n: &NetXfrm) {
    for x in n.states() {
        state_update_stats(&x);
    }
}

// ── policies ───────────────────────────────────────────────────────────

/// `xfrm_dev_policy_add`: packet offload of policy `pol` (direction
/// `dir`) on the device `xuo` names.
pub fn policy_add(n: &NetXfrm, pol: &XfrmPolicy, xuo: &UserOffload, dir: u8) -> Result<(), i32> {
    if xuo.flags == 0 || xuo.flags & !XFRM_OFFLOAD_PACKET != 0 {
        return Err(EINVAL);
    }
    let dev = dev_by_index(n.net_ns_id, xuo.ifindex).ok_or(EINVAL)?;
    let ops = xfrmdev_ops(dev.uid)
        .filter(|o| o.has_policy_ops())
        .ok_or(EINVAL)?;
    let dir = match dir {
        XFRM_POLICY_IN => XFRM_DEV_OFFLOAD_IN,
        XFRM_POLICY_OUT => XFRM_DEV_OFFLOAD_OUT,
        XFRM_POLICY_FWD => XFRM_DEV_OFFLOAD_FWD,
        _ => return Err(EINVAL),
    };
    ensure_notifier();
    let mut xdo = DevOffload {
        dev: dev.uid,
        net_ns_id: dev.net_ns_id,
        dir,
        ty: XFRM_DEV_OFFLOAD_PACKET,
        flags: 0,
        handle: 0,
    };
    xdo.handle = ops.policy_add(pol, &xdo)?;
    *pol.xdo.lock() = Some(xdo);
    Ok(())
}

/// `xfrm_dev_policy_delete` + `xfrm_dev_policy_free`. Idempotent.
pub fn policy_release(pol: &XfrmPolicy) {
    let Some(xdo) = pol.xdo.lock().take() else {
        return;
    };
    if let Some(ops) = xfrmdev_ops(xdo.dev) {
        ops.policy_delete(pol, &xdo);
        ops.policy_free(pol, &xdo);
    }
}

// ── transmit ───────────────────────────────────────────────────────────

/// The `xfrm_offload` of a transmitted packet ([`crate::TxMeta::xfrm`]):
/// which SA the device works for and where the ESP header is. Kept to 12
/// bytes (`Option` of it too): every [`crate::TxMeta`] carries one. The
/// SA is the one bound to `dev` with `handle`; its IV and ICV lengths
/// are in the driver's own table, and `xo->seq` is in the packet
/// ([`Self::seq`]).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct XfrmTxOffload {
    /// `xso.dev` ([`DevUid::raw`]): the only device that may take the packet.
    pub dev: NonZeroU32,
    /// `xso.offload_handle`.
    pub handle: u32,
    /// Crypto offload: offset of the ESP header from the network (IP)
    /// header, past the link header and any VLAN tags ([`l2_len`]).
    pub esp_offset: u16,
    /// `xo->proto`: the protocol the ESP trailer names.
    pub proto: u8,
    /// `XFRM_DEV_OFFLOAD_CRYPTO` / `_PACKET`.
    pub ty: u8,
}

impl XfrmTxOffload {
    /// Crypto offload: the ESP header's offset in Ethernet frame `frame`.
    pub fn esp_at(&self, frame: &[u8]) -> usize {
        l2_len(frame) + usize::from(self.esp_offset)
    }

    /// Crypto offload: `xo->seq`, the 64-bit sequence number (the high
    /// half is zero without ESN), which the stack writes as the 8-byte
    /// IV after the ESP header (the IV of every offloadable AEAD).
    pub fn seq(&self, frame: &[u8]) -> Option<u64> {
        let iv = self.esp_at(frame) + super::esp::ESP_HDR_LEN;
        let b = frame.get(iv..iv + 8)?;
        Some(u64::from_be_bytes(b.try_into().ok()?))
    }
}

/// What [`validate_xmit`] decided for a frame.
pub(crate) enum Validated {
    /// The device takes it as it is.
    Hw,
    /// Encrypted in software: send this instead, with no offload.
    Sw(Vec<u8>),
    /// Dropped (`tx_dropped`).
    Drop,
}

/// `validate_xmit_xfrm` for a frame carrying `xo` about to reach device
/// `dev`: a crypto-offloaded packet goes to the device it was built for
/// while that device has `esp-hw-offload` on; anywhere else it is
/// encrypted in software (`CRYPTO_FALLBACK`, `esp_output_tail`). A
/// packet-offload packet on the wrong device is dropped: it would leave
/// in the clear.
pub(crate) fn validate_xmit(dev: &NetIfaceSnapshot, frame: &[u8], xo: &XfrmTxOffload) -> Validated {
    let bound = DevUid::from_raw(xo.dev.get());
    let same = dev.uid == bound;
    if xo.ty == XFRM_DEV_OFFLOAD_PACKET {
        return if same { Validated::Hw } else { Validated::Drop };
    }
    if same && dev.driver_features & NETIF_F_HW_ESP != 0 && xfrmdev_ops(dev.uid).is_some() {
        return Validated::Hw;
    }
    // The SA lives in the namespace of the device it is bound to.
    let owner = crate::iface::lookup_uid(bound).map_or(dev.net_ns_id, |d| d.net_ns_id);
    let x = super::net_if_exists(owner).and_then(|n| n.state_find_offloaded(bound, xo.handle));
    match x.and_then(|x| sw_fallback(&x, frame, xo)) {
        Some(f) => Validated::Sw(f),
        None => {
            if let Some(n) = super::net_if_exists(dev.net_ns_id) {
                n.inc(Mib::OutStateProtoError);
            }
            Validated::Drop
        }
    }
}

/// `esp_xmit` with `CRYPTO_FALLBACK`: encrypt the clear payload and
/// trailer of a frame built for the device, in place of its IV, payload
/// and ICV room.
fn sw_fallback(x: &XfrmState, frame: &[u8], xo: &XfrmTxOffload) -> Option<Vec<u8>> {
    let esp = x.esp.as_ref()?;
    let off = xo.esp_at(frame) + super::esp::ESP_HDR_LEN;
    let (iv, icv) = (esp.iv_len, esp.icv_len);
    if iv != 8 || frame.len() < off + iv + icv {
        return None;
    }
    let seq = xo.seq(frame)?;
    // The ESP header's sequence number is the IV's low half.
    if frame[off - 4..off] != (seq as u32).to_be_bytes() {
        return None;
    }
    let plain = &frame[off + iv..frame.len() - icv];
    let body = esp
        .seal(
            x.spi(),
            seq as u32,
            x.esn().then_some((seq >> 32) as u32),
            plain,
        )
        .ok()?;
    if body.len() != frame.len() - off {
        return None;
    }
    let mut out = Vec::with_capacity(frame.len());
    out.extend_from_slice(&frame[..off]);
    out.extend_from_slice(&body);
    Some(out)
}

/// The Ethernet header of `frame` with its 802.1Q / 802.1ad tags: where
/// the network header starts.
pub fn l2_len(frame: &[u8]) -> usize {
    let mut off = 12;
    while frame.len() >= off + 2
        && matches!(
            u16::from_be_bytes([frame[off], frame[off + 1]]),
            0x8100 | 0x88a8
        )
    {
        off += 4;
    }
    off + 2
}

/// `xfrm_dev_offload_ok` for SA `x` alone in the bundle of the IP packet
/// `pkt`, whose outer route leaves through `route_dev` with MTU `mtu`.
pub(crate) fn offload_ok(
    x: &XfrmState,
    xso: &DevOffload,
    pkt: &[u8],
    route_dev: &NetIfaceSnapshot,
    mtu: u32,
) -> bool {
    if x.proto != IPPROTO_ESP || route_dev.uid != xso.dev {
        return false;
    }
    // ESP-in-TCP leaves through a TCP connection, not the device; the
    // UDP checksum of IPv6 ESP-in-UDP covers the ciphertext, which the
    // stack does not have.
    let encap = x.dynm.lock().encap.map(|e| e.encap_type);
    if encap == Some(TCP_ENCAP_ESPINTCP) || (encap.is_some() && x.family == AF_INET6) {
        return false;
    }
    if pkt.len() > super::dev::state_mtu(x, mtu) as usize {
        return false;
    }
    // Crypto offload hands the device the sequence number as an 8-byte IV
    // (`XfrmTxOffload::seq`), the IV of every offloadable AEAD.
    if !xso.is_packet() && x.esp.as_ref().is_none_or(|e| e.iv_len != 8) {
        return false;
    }
    match pkt.first().map(|b| b >> 4) {
        // IPv4 options.
        Some(4) if pkt[0] & 0x0f != 5 => return false,
        // IPv6 extension headers.
        Some(6) if pkt.len() < 40 || is_ipv6_ext(pkt[6]) => return false,
        Some(4 | 6) => {}
        _ => return false,
    }
    match xfrmdev_ops(xso.dev) {
        Some(ops) => ops.offload_ok(x, xso, pkt),
        None => false,
    }
}

/// `ipv6_ext_hdr`.
fn is_ipv6_ext(nexthdr: u8) -> bool {
    matches!(
        nexthdr,
        IPPROTO_HOPOPTS | IPPROTO_ROUTING | IPPROTO_FRAGMENT | 51 | 59 | IPPROTO_DSTOPTS | 135
    )
}

// ── receive ────────────────────────────────────────────────────────────

/// What a driver reports with a frame it processed (`sp->xvec[]` plus
/// `xo->flags = CRYPTO_DONE` and `xo->status`).
#[derive(Clone, Debug)]
pub struct XfrmRxOffload {
    /// The SA the device matched (the one it was given in
    /// [`XfrmDevOps::state_add`]).
    pub state: Arc<XfrmState>,
    /// `CRYPTO_SUCCESS` or the failure bits.
    pub status: u32,
}

static RX: [AtomicPtr<Option<XfrmRxOffload>>; MAX_CPUS] =
    [const { AtomicPtr::new(ptr::null_mut()) }; MAX_CPUS];

/// Deliver one frame the device decrypted (crypto offload: still in its
/// ESP framing) or decapsulated (packet offload: the inner packet):
/// `receive` hands it to the stack, which reads `mark` on this CPU during
/// the call. The mark is consumed by the frame's ESP header with the SA's
/// SPI and destination (crypto offload) or by its inbound policy check
/// (packet offload); a frame that reaches neither leaves it unused.
pub fn netif_receive_xfrm<R>(mark: XfrmRxOffload, receive: impl FnOnce() -> R) -> R {
    let cpu = current_cpu().min(MAX_CPUS - 1);
    let mut slot = Some(mark);
    let prev = RX[cpu].swap(&mut slot, Ordering::AcqRel);
    let r = receive();
    RX[cpu].store(prev, Ordering::Release);
    drop(slot);
    r
}

/// This CPU's receive slot, if a [`netif_receive_xfrm`] is running.
fn with_rx_slot<R>(f: impl FnOnce(&mut Option<XfrmRxOffload>) -> Option<R>) -> Option<R> {
    let cpu = current_cpu().min(MAX_CPUS - 1);
    let p = RX[cpu].load(Ordering::Acquire);
    if p.is_null() {
        return None;
    }
    // SAFETY: the pointer is set only by a live `netif_receive_xfrm` on
    // this CPU, whose slot outlives the synchronous delivery, and only
    // this CPU's delivery touches it.
    f(unsafe { &mut *p })
}

/// Whether a driver's verdict is waiting on this CPU.
pub(crate) fn rx_pending() -> bool {
    with_rx_slot(|slot| slot.is_some().then_some(())).is_some()
}

/// Whether interface `iface` of namespace `ns` is the device of `xso`.
fn received_on(ns: u64, iface: &str, xso: &DevOffload) -> bool {
    crate::iface::lookup_in(ns, iface).is_some_and(|d| d.uid == xso.dev)
}

/// The crypto-offload mark for the ESP packet with SPI `spi` to `daddr`
/// that arrived in `n` on interface `iface`: the SA's device must be the
/// receiving one, unless the SA is dead. A crypto mark that does not fit is discarded (the
/// packet is then decrypted in software, which fails its ICV check); a
/// packet-offload mark is left for the policy check.
pub(crate) fn rx_take_crypto(
    n: &NetXfrm,
    iface: &str,
    daddr: &XAddr,
    spi: u32,
    family: u16,
) -> Option<XfrmRxOffload> {
    with_rx_slot(|slot| {
        if slot.as_ref()?.state.packet_offload() {
            return None;
        }
        let m = slot.take()?;
        let x = &m.state;
        let fits = x.net_ns_id == n.net_ns_id
            && x.proto == IPPROTO_ESP
            && x.family == family
            && x.spi() == spi
            && addr_equal(&x.daddr, daddr, family)
            // An SA deleted since the device decrypted the packet has lost
            // its binding: `xfrm_input` drops it as XfrmInStateInvalid.
            && (!x.is_valid()
                || x.offload().is_some_and(|o| {
                o.ty == XFRM_DEV_OFFLOAD_CRYPTO
                    && o.dir == XFRM_DEV_OFFLOAD_IN
                    && received_on(n.net_ns_id, iface, &o)
                }));
        fits.then_some(m)
    })
}

/// `__xfrm_policy_check2` for a packet-offload frame received on
/// `iface`: `Some(accept)` when the device handled the packet
/// (`CRYPTO_DONE` with `CRYPTO_SUCCESS` accepts it without a policy
/// lookup; the mark is consumed), `None` for any other packet.
pub(crate) fn rx_take_packet(net_ns_id: u64, iface: &str) -> Option<bool> {
    with_rx_slot(|slot| {
        let accepted = packet_accepted(slot.as_ref()?, net_ns_id, iface)?;
        *slot = None;
        Some(accepted)
    })
}

/// [`rx_take_packet`] for a raw socket, which has a copy of the packet: the mark stays for
/// the check that follows.
pub(super) fn rx_packet_accepted(net_ns_id: u64, iface: &str) -> Option<bool> {
    with_rx_slot(|slot| packet_accepted(slot.as_ref()?, net_ns_id, iface))
}

/// What the device says with `m` of a packet that it handled whole.
fn packet_accepted(m: &XfrmRxOffload, net_ns_id: u64, iface: &str) -> Option<bool> {
    let whole = m.state.net_ns_id == net_ns_id
        && m.state.offload().is_some_and(|o| {
            o.is_packet() && o.dir == XFRM_DEV_OFFLOAD_IN && received_on(net_ns_id, iface, &o)
        });
    whole.then_some(m.status & CRYPTO_SUCCESS != 0)
}

/// `xfrm_input` with `CRYPTO_DONE`: the verdict on the driver's status,
/// before the ESP framing is stripped. `Err` names the counter.
pub(crate) fn rx_status(m: &XfrmRxOffload) -> Result<(), Mib> {
    let x = &m.state;
    if !x.is_valid() {
        return Err(if x.km_state() == KM_ACQ {
            Mib::AcquireError
        } else {
            Mib::InStateInvalid
        });
    }
    if m.status & CRYPTO_SUCCESS != 0 {
        return Ok(());
    }
    if m.status & CRYPTO_AUTH_FAILED != 0 {
        let mut d = x.dynm.lock();
        d.stats.integrity_failed = d.stats.integrity_failed.wrapping_add(1);
        return Err(Mib::InStateProtoError);
    }
    if m.status & CRYPTO_INVALID_PROTOCOL != 0 {
        return Err(Mib::InStateProtoError);
    }
    Err(Mib::InBufferError)
}

// ── device events ──────────────────────────────────────────────────────

/// `xfrm_dev_state_flush` + `xfrm_dev_policy_flush` for `dev`.
fn dev_flush(dev: &NetIfaceSnapshot) {
    let Some(n) = super::net_if_exists(dev.net_ns_id) else {
        return;
    };
    let on_dev = |o: Option<DevOffload>| o.is_some_and(|o| o.dev == dev.uid);
    for x in n.states() {
        if !x.kern() && on_dev(x.offload()) {
            n.state_delete(&x);
            // A state the SAD no longer held (a concurrent delete) still
            // leaves the device.
            state_release(&x);
        }
    }
    for (dir, p) in n.policies() {
        if on_dev(*p.xdo.lock()) {
            n.policy_delete(dir, &p);
            policy_release(&p);
        }
    }
}

/// `xfrm_api_check`.
fn api_check(dev: &NetIfaceSnapshot) -> i32 {
    let f = dev.driver_features;
    if f & NETIF_F_HW_ESP_TX_CSUM != 0 && f & NETIF_F_HW_ESP == 0 {
        return nn::NOTIFY_BAD;
    }
    if f & NETIF_F_HW_ESP != 0 && xfrmdev_ops(dev.uid).is_none() {
        return nn::NOTIFY_BAD;
    }
    nn::NOTIFY_DONE
}

/// `xfrm_dev_event`.
fn xfrm_dev_event(event: u32, info: &nn::NetdevNotifierInfo<'_>) -> i32 {
    let dev = info.dev;
    match event {
        nn::NETDEV_REGISTER | nn::NETDEV_FEAT_CHANGE => api_check(dev),
        nn::NETDEV_DOWN => {
            if dev.driver_features & NETIF_F_HW_ESP != 0 {
                dev_flush(dev);
            }
            nn::NOTIFY_DONE
        }
        nn::NETDEV_UNREGISTER => {
            dev_flush(dev);
            // The device itself went (not a namespace move): its ops too.
            if crate::iface::lookup_uid(dev.uid).is_none() {
                OPS.lock().retain(|e| e.dev != dev.uid);
            }
            nn::NOTIFY_DONE
        }
        _ => nn::NOTIFY_DONE,
    }
}

static NOTIFIER: nn::NotifierBlock = nn::NotifierBlock {
    notifier_call: xfrm_dev_event,
    priority: 0,
};

/// `xfrm_dev_init`'s `register_netdevice_notifier`, on first use. The
/// replayed `NETDEV_REGISTER` refuses the block while some device claims
/// `NETIF_F_HW_ESP` without ops; the next use tries again.
fn ensure_notifier() {
    static DONE: AtomicBool = AtomicBool::new(false);
    if !DONE.swap(true, Ordering::AcqRel) && nn::register_netdevice_notifier(&NOTIFIER).is_err() {
        DONE.store(false, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_offload_round_trip() {
        let u = UserOffload {
            ifindex: 7,
            flags: XFRM_OFFLOAD_INBOUND | XFRM_OFFLOAD_PACKET,
        };
        assert_eq!(UserOffload::parse(&u.to_bytes()), u);
        // No device is `dev`, so it has no number.
        let xso = DevOffload {
            dev: DevUid::NONE,
            net_ns_id: 0,
            dir: XFRM_DEV_OFFLOAD_IN,
            ty: XFRM_DEV_OFFLOAD_PACKET,
            flags: 0,
            handle: 3,
        };
        assert_eq!(xso.to_user(), UserOffload { ifindex: 0, ..u });
        let out = DevOffload {
            dir: XFRM_DEV_OFFLOAD_OUT,
            ty: XFRM_DEV_OFFLOAD_CRYPTO,
            ..xso
        };
        assert_eq!(out.to_user().flags, 0);
    }
}
