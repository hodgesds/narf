// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! tun/tap device (#4092): Linux `drivers/net/tun.c` and
//! `include/uapi/linux/if_tun.h`.
//!
//! `TUNSETIFF` flag validation, interface-name rules (including
//! the `%d` template), the packet-information header codec, and
//! multi-queue attach rules, plus the device itself: netdev
//! registration, the transmit queue the chardev reads, and
//! packet injection on chardev write. `TUNSETIFF`'s permission rules
//! are here too; the `/dev/net/tun` chardev says who asks ([`TunCaller`]).

use alloc::string::String;
use narf_lib::tcb_arena::TcbVec;

/// `IFF_TUN`: IP packet device.
pub const IFF_TUN: u16 = 0x0001;
/// `IFF_TAP`: Ethernet frame device.
pub const IFF_TAP: u16 = 0x0002;
/// `IFF_NO_PI`: no packet-information header.
pub const IFF_NO_PI: u16 = 0x1000;
/// `IFF_ONE_QUEUE`: single queue (legacy).
pub const IFF_ONE_QUEUE: u16 = 0x2000;
/// `IFF_VNET_HDR`: virtio-net header present.
pub const IFF_VNET_HDR: u16 = 0x4000;
/// `IFF_TUN_EXCL`: exclusive device creation.
pub const IFF_TUN_EXCL: u16 = 0x8000;
/// `IFF_MULTI_QUEUE`: multi-queue device.
pub const IFF_MULTI_QUEUE: u16 = 0x0100;
/// `IFF_ATTACH_QUEUE`: attach to an existing queue.
pub const IFF_ATTACH_QUEUE: u16 = 0x0200;
/// `IFF_DETACH_QUEUE`: detach from a queue.
pub const IFF_DETACH_QUEUE: u16 = 0x0400;

const KNOWN_FLAGS: u16 = IFF_TUN
    | IFF_TAP
    | IFF_NO_PI
    | IFF_ONE_QUEUE
    | IFF_VNET_HDR
    | IFF_TUN_EXCL
    | IFF_MULTI_QUEUE
    | IFF_ATTACH_QUEUE
    | IFF_DETACH_QUEUE;

/// Device kind from `TUNSETIFF` flags.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TunKind {
    /// Layer-3 IP device.
    Tun,
    /// Layer-2 Ethernet device.
    Tap,
}

/// Why a `TUNSETIFF` request was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TunError {
    /// Neither or both of IFF_TUN/IFF_TAP.
    BadKind,
    /// Unknown flag bits.
    UnknownFlags,
    /// Attach and detach in one request.
    AttachDetach,
    /// Multi-queue flags without IFF_MULTI_QUEUE.
    QueueFlagsWithoutMulti,
}

/// Validate `TUNSETIFF` flags, returning the device kind.
pub fn validate_flags(flags: u16) -> Result<TunKind, TunError> {
    if flags & !KNOWN_FLAGS != 0 {
        return Err(TunError::UnknownFlags);
    }
    let kind = match (flags & IFF_TUN != 0, flags & IFF_TAP != 0) {
        (true, false) => TunKind::Tun,
        (false, true) => TunKind::Tap,
        _ => return Err(TunError::BadKind),
    };
    if flags & IFF_ATTACH_QUEUE != 0 && flags & IFF_DETACH_QUEUE != 0 {
        return Err(TunError::AttachDetach);
    }
    if flags & (IFF_ATTACH_QUEUE | IFF_DETACH_QUEUE) != 0 && flags & IFF_MULTI_QUEUE == 0 {
        return Err(TunError::QueueFlagsWithoutMulti);
    }
    Ok(kind)
}

/// Expand a `%d` name template with the allocated unit number.
pub fn expand_name(template: &str, unit: u32) -> String {
    match template.split_once("%d") {
        Some((before, after)) => alloc::format!("{before}{unit}{after}"),
        None => String::from(template),
    }
}

/// Packet-information header (`struct tun_pi`): flags + protocol,
/// both big-endian on the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PacketInfo {
    /// `TUN_PKT_STRIP` and friends.
    pub flags: u16,
    /// EtherType of the payload (e.g. 0x0800 IPv4, 0x86dd IPv6).
    pub proto: u16,
}

impl PacketInfo {
    /// Encode the 4-byte header.
    pub fn encode(self) -> [u8; 4] {
        let f = self.flags.to_be_bytes();
        let p = self.proto.to_be_bytes();
        [f[0], f[1], p[0], p[1]]
    }

    /// Decode a header from the front of a packet.
    pub fn decode(data: &[u8]) -> Option<PacketInfo> {
        if data.len() < 4 {
            return None;
        }
        Some(PacketInfo {
            flags: u16::from_be_bytes([data[0], data[1]]),
            proto: u16::from_be_bytes([data[2], data[3]]),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flag_validation() {
        assert_eq!(validate_flags(IFF_TUN | IFF_NO_PI), Ok(TunKind::Tun));
        assert_eq!(validate_flags(IFF_TAP), Ok(TunKind::Tap));
        assert_eq!(validate_flags(IFF_TUN | IFF_TAP), Err(TunError::BadKind));
        assert_eq!(validate_flags(0), Err(TunError::BadKind));
        assert_eq!(
            validate_flags(IFF_TUN | 0x0004),
            Err(TunError::UnknownFlags)
        );
        assert_eq!(
            validate_flags(IFF_TUN | IFF_ATTACH_QUEUE),
            Err(TunError::QueueFlagsWithoutMulti)
        );
        assert!(validate_flags(IFF_TUN | IFF_MULTI_QUEUE | IFF_ATTACH_QUEUE).is_ok());
    }

    #[test]
    fn name_templates() {
        assert_eq!(expand_name("tun%d", 3), "tun3");
        assert_eq!(expand_name("wg0", 3), "wg0");
    }

    #[test]
    fn pi_header_codec() {
        let pi = PacketInfo {
            flags: 0,
            proto: 0x86dd,
        };
        assert_eq!(pi.encode(), [0, 0, 0x86, 0xdd]);
        assert_eq!(PacketInfo::decode(&pi.encode()), Some(pi));
        assert_eq!(PacketInfo::decode(&[0, 0]), None);
    }
}

// ── kernel smoke ─────────────────────────────────────────────────
#[cfg(any(test, feature = "kernel-test"))]
mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_tun_pi() -> TestResult {
        if validate_flags(IFF_TUN | IFF_NO_PI) != Ok(TunKind::Tun) {
            return TestResult::Fail("tun ABI validation wrong");
        }
        for name in [
            ".", "..", "a/b", "a:b", "a b", "a\tb", "tun%d%d", "tun%s", "all",
        ] {
            if tun_set_iff(name, IFF_TUN, &admin()) != Err(EINVAL) {
                return TestResult::Fail("a name that no device may have was taken");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("net/tun", smoke_tun_pi);

    /// `dev_valid_name`: a template that `TUNSETIFF` or rtnetlink passes on is a
    /// name of at most `IFNAMSIZ - 1` bytes itself.
    fn smoke_tun_template_names_fit_ifnamsiz() -> TestResult {
        fn accept(_: &[u8], _: crate::TxMeta) -> Result<(), ()> {
            Ok(())
        }
        let fits = iface::try_register("tuntemplate-7%d", [2, 0, 0, 0, 0x74, 1], accept, 0);
        let long = iface::try_register("tuntemplate-07%d", [2, 0, 0, 0, 0x74, 2], accept, 0);
        iface::unregister("tuntemplate-70");
        let made = iface::unregister("tuntemplate-070");
        if fits.as_deref() != Ok("tuntemplate-70") {
            return TestResult::Fail("a 15-byte template did not name a device");
        }
        if long != Err(EINVAL) || made {
            return TestResult::Fail("a 16-byte template was not refused with EINVAL");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/tun", smoke_tun_template_names_fit_ifnamsiz);

    fn admin() -> TunCaller<'static> {
        fn no_group(_gid: u32) -> bool {
            false
        }
        TunCaller {
            net_ns_id: 0,
            net_admin: true,
            euid: 0,
            in_egroup: &no_group,
        }
    }

    /// `NETDEV_UNREGISTER` as `br_device_event`, `inetdev_event` and
    /// `addrconf_notify` take it: a device's bridge port, addresses, routes
    /// and neighbours go with it, and a later one of its name has none.
    fn smoke_tun_detach_leaves_nothing_under_the_name() -> TestResult {
        use crate::ipv6::addrs::{AddrScope, AddrState, Ipv6IfAddr};
        use crate::ipv6::ndp::{Neigh, NeighState};
        use crate::netlink_route::link_ops::LinkReq;
        const BRIDGE: &str = "tunbr-gone0";
        const TAP: &str = "tuntap-gone0";
        const V6: [u8; 16] = [0x20, 1, 0x0d, 0xb8, 0x74, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

        let state = || {
            [
                crate::bridge::bridge_of_port(TAP).is_some(),
                iface::netdev_rx_handler(TAP).is_some(),
                !crate::ifaddr::iface_addrs(TAP).is_empty(),
                crate::route::route_list().iter().any(|r| r.iface == TAP),
                !crate::ipv6::addrs::list_iface_in(0, TAP).is_empty(),
                crate::ipv6::route::list_all()
                    .iter()
                    .any(|r| r.iface == TAP),
                crate::ipv6::ndp::neigh_list()
                    .iter()
                    .any(|n| n.iface == TAP),
            ]
        };
        let run = || -> Result<(), &'static str> {
            let bridge = LinkReq {
                ifname: Some(BRIDGE),
                ..LinkReq::default()
            };
            (crate::bridge::BRIDGE_LINK_OPS.newlink)(&bridge, None).map_err(|_| "no bridge")?;
            let (id, _) =
                tun_set_iff(TAP, IFF_TAP | IFF_NO_PI, &admin()).map_err(|_| "no tap device")?;
            crate::bridge::add_port(BRIDGE, TAP).map_err(|_| "the tap is not a port")?;
            iface::add_addr(TAP, [198, 51, 100, 9], 24);
            crate::ipv6::addrs::add_in(
                0,
                Ipv6IfAddr {
                    iface: String::from(TAP),
                    addr: V6,
                    prefix_len: 64,
                    state: AddrState::Preferred,
                    scope: AddrScope::Global,
                    preferred_deadline_ns: u64::MAX,
                    valid_deadline_ns: u64::MAX,
                    temporary: false,
                },
            );
            crate::ipv6::route::add_in(
                0,
                crate::ipv6::route::Route {
                    prefix: V6,
                    prefix_len: 128,
                    gateway: None,
                    iface: String::from(TAP),
                    metric: 1,
                    valid_deadline_ns: 0,
                    protocol: crate::ipv6::route::RTPROT_KERNEL,
                    pref: crate::ipv6::route::PREF_MEDIUM,
                },
            );
            crate::ipv6::ndp::neigh_upsert_in(
                0,
                Neigh {
                    iface: String::from(TAP),
                    ip: V6,
                    mac: Some([2, 0, 0, 0, 0x74, 3]),
                    state: NeighState::Reachable,
                    is_router: false,
                    deadline_ns: 0,
                },
            );
            if state() != [true; 7] {
                return Err("the device was not set up");
            }
            tun_detach(id);
            if iface::lookup(TAP).is_some() {
                return Err("the device outlived its last file");
            }
            if state() != [false; 7] {
                return Err("a removed device left state under its name");
            }
            tun_set_iff(TAP, IFF_TAP | IFF_NO_PI, &admin()).map_err(|_| "no second device")?;
            if state() != [false; 7] {
                return Err("a new device took over the state of a removed one");
            }
            Ok(())
        };
        let result = run();
        let _ = tun_delete(TAP);
        if let Some(dellink) = crate::bridge::BRIDGE_LINK_OPS.dellink {
            let _ = dellink(BRIDGE);
        }
        match result {
            Ok(()) => TestResult::Pass,
            Err(e) => TestResult::Fail(e),
        }
    }
    kernel_test_in!("net/tun", smoke_tun_detach_leaves_nothing_under_the_name);

    /// A bridge or a route hands a tap frames from a driver's receive path,
    /// and the reader of `/dev/net/tun` runs in a domain of its own: neither
    /// the device nor a queued packet may belong to one of them.
    fn smoke_tun_queue_is_shared_across_domains() -> TestResult {
        use narf_lib::id::DomainId;
        use narf_scheduler::domain_scope::NestedDomainScope;
        const TAP: &str = "tunxdom0";
        let run = || -> Result<(), &'static str> {
            let id = {
                let _ioctl = NestedDomainScope::enter(DomainId::DRIVER_0);
                tun_set_iff(TAP, IFF_TAP | IFF_NO_PI, &admin())
                    .map_err(|_| "no tap device")?
                    .0
            };
            {
                let _receive = NestedDomainScope::enter(DomainId::DRIVER_1);
                for _ in 0..4 {
                    tun_hard_start_xmit(
                        id,
                        &[0x5a; 60],
                        crate::TxMeta::default(),
                        iface::TxSkbInfo::default(),
                    )
                    .map_err(|_| "the frame was not queued")?;
                }
            }
            let shared = DEVS.lock().iter().find(|d| d.id == id).map(|d| {
                d.queue.len() == 4
                    && d.queue
                        .iter()
                        .all(|packet| narf_memory::is_shared(packet.as_slice()))
            });
            if shared != Some(true) {
                return Err("a queued packet belongs to the domain that sent it");
            }
            let mut buf = [0u8; 128];
            let _reader = NestedDomainScope::enter(DomainId::DRIVER_0);
            match tun_read(id, &mut buf) {
                Ok(60) if buf[..60] == [0x5a; 60] => Ok(()),
                _ => Err("the reader got another packet"),
            }
        };
        let result = run();
        let _ = tun_delete(TAP);
        match result {
            Ok(()) => TestResult::Pass,
            Err(e) => TestResult::Fail(e),
        }
    }
    kernel_test_in!("net/tun", smoke_tun_queue_is_shared_across_domains);

    /// `register_netdevice` and `unregister_netdevice` tell `RTNLGRP_LINK`.
    /// A persistent device has its carrier only while a file is attached
    /// (`tun_set_iff`, `__tun_detach`).
    fn smoke_tun_link_messages_and_carrier() -> TestResult {
        use crate::netlink_route::{RTM_DELLINK, RTM_NEWLINK};
        const NAME: &str = "tunlink-msg0";
        static SEEN: narf_lib::sync::IrqSafeSpinLock<Vec<(u64, u16)>> =
            narf_lib::sync::IrqSafeSpinLock::new(Vec::new());
        fn sink(net_ns_id: u64, _group_mask: u32, message: &[u8]) {
            // Only this device's messages.
            if message.windows(NAME.len()).any(|w| w == NAME.as_bytes()) {
                let kind = u16::from_ne_bytes([message[4], message[5]]);
                SEEN.lock().push((net_ns_id, kind));
            }
        }
        let seen = || core::mem::take(&mut *SEEN.lock());
        let carrier = || iface::lookup(NAME).map(|d| d.carrier);
        let run = || -> Result<(), &'static str> {
            let flags = IFF_TUN | IFF_NO_PI;
            let (id, _) = tun_set_iff(NAME, flags, &admin()).map_err(|_| "no tun device")?;
            if seen() != [(0, RTM_NEWLINK)] || carrier() != Some(true) {
                return Err("creation: not one RTM_NEWLINK, or no carrier");
            }
            if tun_set_persist(id, true).is_err() || !iface::set_link_state(NAME, true) {
                return Err("the device could not be kept and opened");
            }
            let _ = seen();
            tun_detach(id);
            if carrier() != Some(false) || seen() != [(0, RTM_NEWLINK)] {
                return Err("a persistent device without a file kept its carrier");
            }
            let (again, _) = tun_set_iff(NAME, flags, &admin()).map_err(|_| "no attach")?;
            if again != id || carrier() != Some(true) || seen() != [(0, RTM_NEWLINK)] {
                return Err("attaching did not bring the carrier back");
            }
            tun_set_persist(id, false).map_err(|_| "TUNSETPERSIST(0)")?;
            tun_detach(id);
            if carrier().is_some() || seen() != [(0, RTM_DELLINK)] {
                return Err("removal: not one RTM_DELLINK");
            }
            Ok(())
        };
        SEEN.lock().clear();
        let prior = netlink_route::install_event_sink(sink);
        let result = run();
        let _ = tun_delete(NAME);
        match prior {
            Some(prior) => {
                netlink_route::install_event_sink(prior);
            }
            None => netlink_route::clear_event_sink(),
        }
        SEEN.lock().clear();
        match result {
            Ok(()) => TestResult::Pass,
            Err(e) => TestResult::Fail(e),
        }
    }
    kernel_test_in!("net/tun", smoke_tun_link_messages_and_carrier);
}

// ── device + datapath ────────────────────────────────────────────
//
// `tun_create_device` / `tun_net_xmit` / `tun_get_user`: a tun/tap
// device is an ordinary interface in the registry. Frames the stack
// transmits on it are queued for the chardev reader
// (`tun_queue_packet`); packets the chardev writes are injected as
// received frames (`netif_rx` on the device). TAP carries whole
// Ethernet frames; TUN carries IP packets, wrapped in a synthetic
// Ethernet header on injection and stripped on queueing, with the
// `tun_pi` protocol field naming the EtherType unless `IFF_NO_PI`.
//
// `/dev/net/tun` (`devfs_misc::DevTun` in the filesystem crate) binds to
// this API through hooks. An open file holds a device by its id from
// `tun_set_iff` until `tun_detach`.

extern crate alloc;

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use narf_lib::sync::SharedRegistryLock;

use crate::{iface, netlink_route};

const EINVAL: i32 = 22;
const ENODEV: i32 = 19;
const EOPNOTSUPP: i32 = 95;
const EPERM: i32 = 1;
const E2BIG: i32 = 7;
const EBUSY: i32 = 16;
const EMSGSIZE: i32 = 90;
const EAGAIN: i32 = 11;

/// `TUNSETIFF` ioctl number.
pub const TUNSETIFF: u64 = 0x4004_54ca;
/// `TUNGETIFF`.
pub const TUNGETIFF: u64 = 0x8004_54d2;
/// `TUNSETPERSIST`.
pub const TUNSETPERSIST: u64 = 0x4004_54cb;
/// `TUNSETOWNER`.
pub const TUNSETOWNER: u64 = 0x4004_54cc;
/// `TUNSETGROUP`.
pub const TUNSETGROUP: u64 = 0x4004_54ce;
/// `TUNGETFEATURES`.
pub const TUNGETFEATURES: u64 = 0x8004_54cf;
/// `TUNSETOFFLOAD`.
pub const TUNSETOFFLOAD: u64 = 0x4004_54d0;
/// `TUNSETTXFILTER`.
pub const TUNSETTXFILTER: u64 = 0x4004_54d1;
/// `TUNSETVNETHDRSZ`.
pub const TUNSETVNETHDRSZ: u64 = 0x4004_54d8;
/// `TUNGETVNETHDRSZ`.
pub const TUNGETVNETHDRSZ: u64 = 0x8004_54d9;
/// `TUNSETQUEUE`.
pub const TUNSETQUEUE: u64 = 0x4004_54d9 + 1;
/// `TUNSETIFINDEX`.
pub const TUNSETIFINDEX: u64 = 0x4004_54da;
/// `TUNGETFILTER`.
pub const TUNGETFILTER: u64 = 0x8004_54db;
/// `TUNSETVNETLE`.
pub const TUNSETVNETLE: u64 = 0x4004_54dc;
/// `TUNGETVNETLE`.
pub const TUNGETVNETLE: u64 = 0x8004_54dd;
/// `TUNSETVNETBE`.
pub const TUNSETVNETBE: u64 = 0x4004_54de;
/// `TUNGETVNETBE`.
pub const TUNGETVNETBE: u64 = 0x8004_54df;
/// `TUNSETCARRIER`.
pub const TUNSETCARRIER: u64 = 0x4004_54e5;

const QUEUE_MAX: usize = 256;
/// `MAX_TAP_QUEUES`: files one multi-queue device can have attached.
const MAX_TAP_QUEUES: u32 = 256;
/// `INVALID_UID` / `INVALID_GID`: the device was given to nobody.
const INVALID_ID: u32 = u32::MAX;

#[derive(Clone, Debug)]
struct TunDev {
    id: u64,
    name: narf_lib::tcb_arena::TcbString,
    kind: TunKind,
    flags: u16,
    persist: bool,
    owner: u32,
    group: u32,
    /// `tun->numqueues`: the files attached.
    numqueues: u32,
    queue: TcbVec<Vec<u8>>,
}

/// Shared memory: `/dev/net/tun` runs in the net drivers' domain, and the
/// stack queues packets here from whichever domain transmits.
static DEVS: SharedRegistryLock<TcbVec<TunDev>> = SharedRegistryLock::new(TcbVec::new());
static NR_DEVS: AtomicUsize = AtomicUsize::new(0);
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

fn active() -> bool {
    NR_DEVS.load(Ordering::Acquire) != 0
}

/// Whether `name` is a tun/tap device.
pub fn is_tun(name: &str) -> bool {
    active() && DEVS.lock().iter().any(|d| d.name == name)
}

/// `IFF_NOARP` for the neighbour layers (`tun_net_initialize`): if `name` is a
/// tun device proper, what stands for a neighbour's address in the Ethernet
/// header that [`tun_hard_start_xmit`] takes off again.
pub(crate) fn noarp_ha(name: &str) -> Option<[u8; 6]> {
    // Not zero, which is an address that is not known yet.
    const PEER: [u8; 6] = [0x02, 0, 0, 0, 0, 0];
    let tun = active()
        && DEVS
            .lock()
            .iter()
            .any(|d| d.name == name && d.kind == TunKind::Tun);
    tun.then_some(PEER)
}

/// Who issues a `TUNSETIFF`, as `tun_set_iff` and `tun_not_capable` ask.
pub struct TunCaller<'a> {
    /// Network namespace the tun file was opened in (`sock_net(&tfile->sk)`).
    pub net_ns_id: u64,
    /// `ns_capable(net->user_ns, CAP_NET_ADMIN)` for that namespace.
    pub net_admin: bool,
    /// `cred->euid`.
    pub euid: u32,
    /// `in_egroup_p`.
    pub in_egroup: &'a dyn Fn(u32) -> bool,
}

impl core::fmt::Debug for TunCaller<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TunCaller")
            .field("net_ns_id", &self.net_ns_id)
            .field("net_admin", &self.net_admin)
            .field("euid", &self.euid)
            .finish_non_exhaustive()
    }
}

/// `tun_not_capable`: a device given to a user or a group is for them and
/// for CAP_NET_ADMIN; one given to nobody has no such limit.
fn tun_not_capable(owner: u32, group: u32, caller: &TunCaller<'_>) -> bool {
    ((owner != INVALID_ID && caller.euid != owner)
        || (group != INVALID_ID && !(caller.in_egroup)(group)))
        && !caller.net_admin
}

/// `tun_set_iff`: create (or attach to) the device named by the template in
/// the caller's network namespace. Returns the id the attached file uses the
/// device by, and the concrete name; the file gives the device up with
/// [`tun_detach`]. A device that exists there is attached to: -EBUSY with
/// `IFF_TUN_EXCL`, -EINVAL when it is not a tun/tap of the same kind and
/// `IFF_MULTI_QUEUE`, -EPERM for a caller it was not given to, -EBUSY when
/// its one queue is taken. Creating needs CAP_NET_ADMIN (-EPERM).
pub fn tun_set_iff(
    name_template: &str,
    flags: u16,
    caller: &TunCaller<'_>,
) -> Result<(u64, String), i32> {
    let _rtnl = crate::rtnl::rtnl_lock();
    if let Some(dev) = iface::dev_get_by_name(caller.net_ns_id, name_template) {
        return tun_attach(&dev.name, flags, caller);
    }
    if !caller.net_admin {
        return Err(EPERM);
    }
    let kind = validate_flags(flags).map_err(|_| EINVAL)?;
    if flags & IFF_VNET_HDR != 0 {
        // No virtio-net header datapath yet; refuse rather than
        // silently misframe.
        return Err(EOPNOTSUPP);
    }
    let template = if name_template.is_empty() {
        match kind {
            TunKind::Tun => "tun%d",
            TunKind::Tap => "tap%d",
        }
    } else {
        name_template
    };
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let mac = match kind {
        TunKind::Tap => {
            let mut mac = [0u8; 6];
            if narf_crypto::try_fill_random_bytes(&mut mac).is_err() {
                mac = [0x02, 0, 0, 0, (id >> 8) as u8, id as u8];
            }
            mac[0] = (mac[0] & 0xfe) | 0x02;
            mac
        }
        // TUN devices have no Ethernet address (ARPHRD_NONE in
        // Linux); the registry carries the zero address.
        TunKind::Tun => [0; 6],
    };
    // `dev_get_valid_name`.
    let name =
        iface::try_register_with_context(caller.net_ns_id, template, mac, id, tun_xmit_ctx, 0)?;
    iface::set_send_info(&name, id, tun_hard_start_xmit);
    iface::set_driver_info(
        &name,
        match kind {
            TunKind::Tun => "tun",
            TunKind::Tap => "tap",
        },
        None,
        String::new(),
    );
    iface::set_offloads(&name, crate::OffloadCapabilities::default());
    iface::set_link_metadata(&name, true, None, None);
    {
        let mut g = DEVS.lock();
        g.push(TunDev {
            id,
            name: narf_lib::tcb_arena::TcbString::copy_from_str(&name),
            kind,
            flags,
            persist: false,
            owner: INVALID_ID,
            group: INVALID_ID,
            numqueues: 1,
            queue: TcbVec::new(),
        });
        NR_DEVS.store(g.len(), Ordering::Release);
    }
    // `register_netdevice`: the device as it is once set up.
    netlink_route::rtmsg_ifinfo(caller.net_ns_id, &name, netlink_route::RTM_NEWLINK);
    Ok((id, String::from(&*iface::ifname_of(&name))))
}

/// The half of `tun_set_iff` for a device that exists, with `tun_attach`.
fn tun_attach(name: &str, flags: u16, caller: &TunCaller<'_>) -> Result<(u64, String), i32> {
    if flags & IFF_TUN_EXCL != 0 {
        return Err(EBUSY);
    }
    let kind = validate_flags(flags).map_err(|_| EINVAL)?;
    let (id, owner, group) = DEVS
        .lock()
        .iter()
        .find(|d| d.name == name && d.kind == kind)
        .filter(|d| d.flags & IFF_MULTI_QUEUE == flags & IFF_MULTI_QUEUE)
        .map(|d| (d.id, d.owner, d.group))
        .ok_or(EINVAL)?;
    if tun_not_capable(owner, group, caller) {
        return Err(EPERM);
    }
    if flags & IFF_VNET_HDR != 0 {
        return Err(EOPNOTSUPP);
    }
    let mut g = DEVS.lock();
    let dev = g.iter_mut().find(|d| d.id == id).ok_or(EINVAL)?;
    if flags & IFF_MULTI_QUEUE == 0 && dev.numqueues != 0 {
        return Err(EBUSY);
    }
    if dev.numqueues >= MAX_TAP_QUEUES {
        return Err(E2BIG);
    }
    if dev.numqueues == 0 {
        // The first queue says how the device's packets are framed.
        dev.flags = flags;
    }
    dev.numqueues += 1;
    let name = String::from(dev.name.as_str());
    drop(g);
    update_carrier(id);
    Ok((id, String::from(&*iface::ifname_of(&name))))
}

/// The name that programs see of the device `id` (`TUNGETIFF`).
pub fn tun_name(id: u64) -> Option<String> {
    let name = String::from(DEVS.lock().iter().find(|d| d.id == id)?.name.as_str());
    Some(String::from(&*iface::ifname_of(&name)))
}

/// `netif_carrier_on` for a device with a file attached, `netif_carrier_off`
/// for one without. `DEVS` is not held while the change is announced, so it is
/// made again when files came or went meanwhile: the last change matches.
fn update_carrier(id: u64) {
    let attached = || {
        DEVS.lock()
            .iter()
            .find(|d| d.id == id)
            .map(|d| (String::from(d.name.as_str()), d.numqueues != 0))
    };
    while let Some((name, carrier)) = attached() {
        iface::set_link_metadata(&name, carrier, None, None);
        if attached().is_none_or(|(_, now)| now == carrier) {
            return;
        }
    }
}

/// `unregister_netdevice`, with the `RTM_DELLINK` it sends.
fn unregister_device(name: &str) {
    if let Some(dev) = iface::lookup(name) {
        netlink_route::rtmsg_ifinfo(dev.net_ns_id, name, netlink_route::RTM_DELLINK);
    }
    iface::unregister(name);
}

/// `tun_detach` for a file that attached with [`tun_set_iff`] and is closed:
/// its queue goes, and with the last one the device, or the carrier of a
/// persistent one.
pub fn tun_detach(id: u64) {
    let gone = {
        let mut g = DEVS.lock();
        let Some(at) = g.iter().position(|d| d.id == id) else {
            return;
        };
        let dev = &mut g[at];
        dev.numqueues = dev.numqueues.saturating_sub(1);
        if dev.numqueues != 0 {
            return;
        }
        if dev.persist {
            // `tun_queue_purge`: the next file starts with an empty queue.
            dev.queue.clear();
            None
        } else {
            let dev = g.remove(at);
            NR_DEVS.store(g.len(), Ordering::Release);
            Some(dev.name)
        }
    };
    match gone {
        Some(name) => unregister_device(&name),
        None => update_carrier(id),
    }
}

/// `default_device_exit_batch`: the tun/tap devices of a network namespace
/// go with it. A file holds the namespace it was opened in, so one can still
/// be attached only to a device that was moved here from another namespace; it
/// is left without a device.
pub(crate) fn remove_namespace(net_ns_id: u64) {
    if !active() {
        return;
    }
    let names: Vec<String> = DEVS
        .lock()
        .iter()
        .map(|d| String::from(d.name.as_str()))
        .collect();
    for name in names {
        if iface::lookup_in(net_ns_id, &name).is_some() {
            let _ = tun_delete(&name);
        }
    }
}

/// Delete a tun/tap device (`tun_free_netdev` / dellink).
pub fn tun_delete(name: &str) -> Result<(), i32> {
    {
        let mut g = DEVS.lock();
        let at = g.iter().position(|d| d.name == name).ok_or(ENODEV)?;
        g.remove(at);
        NR_DEVS.store(g.len(), Ordering::Release);
    }
    unregister_device(name);
    Ok(())
}

/// `TUNSETPERSIST` / `TUNSETOWNER` / `TUNSETGROUP` state, for a file
/// attached as `id`.
pub fn tun_set_persist(id: u64, persist: bool) -> Result<(), i32> {
    let mut g = DEVS.lock();
    let dev = g.iter_mut().find(|d| d.id == id).ok_or(ENODEV)?;
    dev.persist = persist;
    Ok(())
}

/// `owner` and `group` are ids of the initial user namespace.
pub fn tun_set_owner_group(id: u64, owner: Option<u32>, group: Option<u32>) -> Result<(), i32> {
    let mut g = DEVS.lock();
    let dev = g.iter_mut().find(|d| d.id == id).ok_or(ENODEV)?;
    if let Some(owner) = owner {
        dev.owner = owner;
    }
    if let Some(group) = group {
        dev.group = group;
    }
    Ok(())
}

/// `(kind, flags, persist)` for `TUNGETIFF`.
pub fn tun_get_iff(name: &str) -> Option<(TunKind, u16, bool)> {
    DEVS.lock()
        .iter()
        .find(|d| d.name == name)
        .map(|d| (d.kind, d.flags, d.persist))
}

fn tun_xmit_ctx(cookie: u64, frame: &[u8], meta: crate::TxMeta) -> Result<(), ()> {
    tun_hard_start_xmit(cookie, frame, meta, iface::TxSkbInfo::default())
}

/// `tun_net_xmit`: queue the frame for the chardev reader.
fn tun_hard_start_xmit(
    cookie: u64,
    frame: &[u8],
    _meta: crate::TxMeta,
    _info: iface::TxSkbInfo,
) -> Result<(), ()> {
    if !active() {
        return Err(());
    }
    let mut g = DEVS.lock();
    let Some(dev) = g.iter_mut().find(|d| d.id == cookie) else {
        return Err(());
    };
    // `tun_net_xmit`: dropped with no queue attached to take it.
    if dev.numqueues == 0 || dev.queue.len() >= QUEUE_MAX {
        return Err(());
    }
    let packet = match dev.kind {
        TunKind::Tap => frame.to_vec(),
        TunKind::Tun => {
            if frame.len() < crate::pkt::ETH_HDR_LEN {
                return Err(());
            }
            let proto = u16::from_be_bytes([frame[12], frame[13]]);
            let ip = &frame[crate::pkt::ETH_HDR_LEN..];
            if dev.flags & IFF_NO_PI != 0 {
                ip.to_vec()
            } else {
                let mut out = Vec::with_capacity(4 + ip.len());
                out.extend_from_slice(&PacketInfo { flags: 0, proto }.encode());
                out.extend_from_slice(ip);
                out
            }
        }
    };
    dev.queue.push(packet);
    Ok(())
}

/// Chardev read: one queued packet (`tun_do_read`), -EAGAIN when
/// empty. A packet larger than `buf` is truncated as Linux does
/// (the rest is dropped).
pub fn tun_read(id: u64, buf: &mut [u8]) -> Result<usize, i32> {
    let mut g = DEVS.lock();
    let dev = g.iter_mut().find(|d| d.id == id).ok_or(ENODEV)?;
    if dev.queue.is_empty() {
        return Err(EAGAIN);
    }
    let packet = dev.queue.remove(0);
    let n = packet.len().min(buf.len());
    buf[..n].copy_from_slice(&packet[..n]);
    Ok(n)
}

/// Packets queued for the chardev reader (poll readiness).
pub fn tun_readable(id: u64) -> bool {
    active()
        && DEVS
            .lock()
            .iter()
            .any(|d| d.id == id && !d.queue.is_empty())
}

/// Chardev write: inject one packet as a received frame
/// (`tun_get_user` → `netif_rx`).
pub fn tun_write(id: u64, packet: &[u8]) -> Result<usize, i32> {
    let (name, kind, flags) = DEVS
        .lock()
        .iter()
        .find(|d| d.id == id)
        .map(|d| (d.name.clone(), d.kind, d.flags))
        .ok_or(ENODEV)?;
    let name = name.as_str();
    let frame: Vec<u8> = match kind {
        TunKind::Tap => {
            if packet.len() < crate::pkt::ETH_HDR_LEN {
                return Err(EINVAL);
            }
            packet.to_vec()
        }
        TunKind::Tun => {
            let (proto, ip) = if flags & IFF_NO_PI != 0 {
                if packet.is_empty() {
                    return Err(EINVAL);
                }
                let proto = match packet[0] >> 4 {
                    4 => 0x0800,
                    6 => 0x86dd,
                    _ => return Err(EINVAL),
                };
                (proto, packet)
            } else {
                let pi = PacketInfo::decode(packet).ok_or(EINVAL)?;
                (pi.proto, &packet[4..])
            };
            if ip.len() > 65535 {
                return Err(EMSGSIZE);
            }
            let mac = iface::lookup(name).map_or([0; 6], |d| d.mac);
            let mut frame = Vec::with_capacity(crate::pkt::ETH_HDR_LEN + ip.len());
            frame.extend_from_slice(&mac);
            frame.extend_from_slice(&[0x02, 0, 0, 0, 0, 1]);
            frame.extend_from_slice(&proto.to_be_bytes());
            frame.extend_from_slice(ip);
            frame
        }
    };
    if iface::lookup(name).is_some_and(|d| d.link_up) {
        let mut buf = frame;
        iface::on_native_rx_frame(name, &mut buf);
    }
    Ok(packet.len())
}

/// Every tun/tap device, for tests.
#[doc(hidden)]
pub fn __reset_for_test() {
    let names: Vec<String> = DEVS
        .lock()
        .iter()
        .map(|d| String::from(d.name.as_str()))
        .collect();
    for name in names {
        let _ = tun_delete(&name);
    }
}
