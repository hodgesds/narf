// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Dummy devices: Linux `drivers/net/dummy.c`, the `dummy` rtnl
//! link kind.
//!
//! `ip link add dummy0 type dummy` creates an Ethernet-shaped
//! device that discards everything transmitted to it
//! (`dummy_xmit`: count it, free it, `NETDEV_TX_OK`) — a device to
//! point a route through, not to actually transmit packets. The
//! default name is `dummy%d`; with no `IFLA_ADDRESS` the address is
//! a random locally administered unicast address
//! (`eth_hw_addr_random` in `dummy_setup`, `NET_ADDR_RANDOM`), and
//! carrier is on from creation (nothing in `dummy_setup` turns it
//! off; `dummy_change_carrier` exists for `IFLA_CARRIER`).
//!
//! Not here: `IFF_NOARP` / clearing `IFF_MULTICAST` (the interface
//! registry has no per-device flags word yet, so dumps still report
//! broadcast/multicast and ARP is not suppressed), `IFLA_CARRIER`
//! changes (no `ndo_change_carrier` hook in the registry), the
//! `numdummies` module parameter (no dummy exists until userspace
//! creates one), and ethtool beyond the registry's driver name.

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use narf_lib::sync::IrqSafeSpinLock;

use crate::iface;
use crate::netlink_route::link_ops::{self, LinkReq, RtnlLinkOps};

const EINVAL: i32 = 22;
const ENODEV: i32 = 19;
const EEXIST: i32 = 17;
const EADDRNOTAVAIL: i32 = 99;

/// One dummy device (`struct dummy_priv` is empty in Linux; the
/// identity is all the transmit hook needs).
#[derive(Clone, Debug)]
struct Dummy {
    id: u64,
    name: String,
}

static DUMMIES: IrqSafeSpinLock<Vec<Dummy>> = IrqSafeSpinLock::new(Vec::new());
static NR_DUMMIES: AtomicUsize = AtomicUsize::new(0);
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

fn active() -> bool {
    NR_DUMMIES.load(Ordering::Acquire) != 0
}

/// Whether `name` is a dummy device.
pub fn is_dummy(name: &str) -> bool {
    active() && DUMMIES.lock().iter().any(|d| d.name == name)
}

fn valid_ether_addr(mac: &[u8]) -> bool {
    mac.len() == 6 && mac[0] & 1 == 0 && mac.iter().any(|b| *b != 0)
}

fn dev_valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() < 16
        && name != "."
        && name != ".."
        && !name
            .bytes()
            .any(|b| b == b'/' || b == b':' || b.is_ascii_whitespace())
}

/// `eth_hw_addr_random`: a locally administered unicast address.
/// Entropy comes from the kernel DRBG; before it is seeded (early
/// boot, host tests) the device counter stands in, so the address
/// is still unique per device and never multicast or zero.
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

/// Address validation for a create request: `eth_validate_addr`
/// (the dummy ops' `ndo_validate_addr`) over `IFLA_ADDRESS`.
fn dummy_validate(req: &LinkReq<'_>, _data: Option<&[u8]>) -> Result<(), i32> {
    if let Some(addr) = req.address_raw {
        if addr.len() != 6 {
            link_ops::set_extack("dummy: Invalid link address");
            return Err(EINVAL);
        }
        if !valid_ether_addr(addr) {
            link_ops::set_extack("dummy: Invalid link address");
            return Err(EADDRNOTAVAIL);
        }
    }
    Ok(())
}

/// `dummy_setup` + `register_netdevice`. `IFLA_INFO_DATA` is
/// ignored, as the generic `rtnl_newlink` create does for a kind
/// with no `validate`/`newlink` of its own.
fn dummy_newlink(req: &LinkReq<'_>, _data: Option<&[u8]>) -> Result<String, i32> {
    let pattern = match req.ifname {
        Some(name) => {
            if !dev_valid_name(name) {
                return Err(EINVAL);
            }
            String::from(name)
        }
        None => String::from("dummy%d"),
    };
    if !pattern.contains('%') && iface::lookup(&pattern).is_some() {
        return Err(EEXIST);
    }
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let mac = req.address.unwrap_or_else(|| random_mac(id));
    let name = iface::try_register_with_context(&pattern, mac, id, dummy_xmit_ctx, req.ifindex)?;
    iface::set_send_info(&name, id, dummy_hard_start_xmit);
    if req.net_ns_id != 0 {
        if let Err(e) = iface::dev_change_net_namespace(&name, req.net_ns_id) {
            iface::unregister(&name);
            return Err(e);
        }
    }
    if let Some(mtu) = req.mtu {
        if let Err(e) = iface::try_set_mtu(&name, mtu) {
            iface::unregister(&name);
            return Err(e);
        }
    }
    let _ = iface::with_features(&name, |e| {
        // NET_ADDR_SET for an explicit address, NET_ADDR_RANDOM for
        // the generated one; NET_NAME_USER for an explicit name.
        e.addr_assign_type = if req.address.is_some() { 3 } else { 1 };
        if req.ifname.is_some() {
            e.name_assign_type = 3;
        }
        e.netdev_group = 0;
    });
    iface::set_driver_info(&name, "dummy", None, String::new());
    iface::set_offloads(&name, crate::OffloadCapabilities::default());
    {
        let mut g = DUMMIES.lock();
        g.push(Dummy {
            id,
            name: name.clone(),
        });
        NR_DUMMIES.store(g.len(), Ordering::Release);
    }
    // Carrier on from creation (`dummy_setup` never turns it off).
    iface::set_link_metadata(&name, true, None, None);
    Ok(name)
}

/// `dummy_xmit` through the context transmit hook.
fn dummy_xmit_ctx(cookie: u64, frame: &[u8], meta: crate::TxMeta) -> Result<(), ()> {
    dummy_hard_start_xmit(cookie, frame, meta, iface::TxSkbInfo::default())
}

/// `dummy_xmit`: discard the frame and report success. The
/// registry's transmit accounting counts the packet and its bytes
/// (`dev_lstats_add`); nothing is received, ever.
fn dummy_hard_start_xmit(
    cookie: u64,
    _frame: &[u8],
    _meta: crate::TxMeta,
    _info: iface::TxSkbInfo,
) -> Result<(), ()> {
    if active() && DUMMIES.lock().iter().any(|d| d.id == cookie) {
        Ok(())
    } else {
        Err(())
    }
}

/// `rtnl_delete_link` for a dummy: unregister the device.
fn dummy_dellink(name: &str) -> Result<(), i32> {
    {
        let mut g = DUMMIES.lock();
        let at = g.iter().position(|d| d.name == name).ok_or(ENODEV)?;
        g.remove(at);
        NR_DUMMIES.store(g.len(), Ordering::Release);
    }
    iface::unregister(name);
    Ok(())
}

fn dummy_owns(name: &str) -> bool {
    is_dummy(name)
}

/// The `dummy` rtnl link kind (`dummy_link_ops`): no
/// `IFLA_INFO_DATA` (`fill_info` is empty), no `changelink`.
pub static DUMMY_LINK_OPS: RtnlLinkOps = RtnlLinkOps {
    kind: "dummy",
    validate: dummy_validate,
    newlink: dummy_newlink,
    changelink: None,
    dellink: Some(dummy_dellink),
    owns: dummy_owns,
    fill_info: |_| None,
    get_iflink: |_| None,
};

/// Every dummy device, for tests.
#[doc(hidden)]
pub fn __reset_for_test() {
    let names: Vec<String> = DUMMIES.lock().iter().map(|d| d.name.clone()).collect();
    for name in names {
        let _ = dummy_dellink(&name);
    }
}

/// `IFF_*` bits (include/uapi/linux/if.h) a dummy device carries.
pub const IFF_BROADCAST: u32 = 0x2;
pub const IFF_NOARP: u32 = 0x80;
pub const IFF_MULTICAST: u32 = 0x1000;

/// Flags `dummy_setup` leaves on the device: Ethernet defaults
/// (broadcast + multicast) with `IFF_NOARP` set and
/// `IFF_MULTICAST` cleared, so ARP is not run over a sink and
/// multicast membership is not advertised. The interface
/// registry has no per-device flags word yet (#4078 remainder);
/// this is the decision that word will store, kept pure so the
/// dump path and the ARP path agree when it lands.
pub fn dummy_if_flags(ethernet_defaults: u32) -> u32 {
    (ethernet_defaults | IFF_NOARP) & !IFF_MULTICAST
}

/// Whether ARP should run over a device with `flags`
/// (`IFF_NOARP` suppresses it, Linux `arp.c`).
pub fn arp_allowed(flags: u32) -> bool {
    flags & IFF_NOARP == 0
}

#[cfg(test)]
mod lanef_dummy_flags_tests {
    use super::*;

    #[test]
    fn dummy_flags_noarp_no_multicast() {
        let flags = dummy_if_flags(IFF_BROADCAST | IFF_MULTICAST);
        assert_eq!(flags, IFF_BROADCAST | IFF_NOARP);
        assert!(!arp_allowed(flags));
        assert!(arp_allowed(IFF_BROADCAST | IFF_MULTICAST));
    }
}
