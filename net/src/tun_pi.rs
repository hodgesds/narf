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
//! packet injection on chardev write, both with the header of
//! `IFF_VNET_HDR` ([`crate::vnet_hdr`]) if the device has it. `TUNSETIFF`'s
//! permission rules
//! are here too; the `/dev/net/tun` chardev says who asks ([`TunCaller`]).

use alloc::string::String;
use alloc::sync::Arc;
use narf_lib::tcb_arena::{TcbArc, TcbVec};
use narf_lib::tcb_map::TcbQueue;

/// `IFF_TUN`: IP packet device.
pub const IFF_TUN: u16 = 0x0001;
/// `IFF_TAP`: Ethernet frame device.
pub const IFF_TAP: u16 = 0x0002;
/// `IFF_NAPI`: what the file writes goes through GRO.
pub const IFF_NAPI: u16 = 0x0010;
/// `IFF_NAPI_FRAGS`: with `IFF_NAPI`, each buffer of a `writev` is a fragment
/// of the frame.
pub const IFF_NAPI_FRAGS: u16 = 0x0020;
/// `IFF_NO_CARRIER`: the device has no carrier until `TUNSETCARRIER`.
pub const IFF_NO_CARRIER: u16 = 0x0040;
/// `IFF_BACKPRESSURE`: a full ring stops the device's queue, so that frames
/// wait in its qdisc, instead of losing them.
pub const IFF_BACKPRESSURE: u16 = 0x0080;
/// `IFF_PERSIST`, which `TUNGETIFF` reports.
pub const IFF_PERSIST: u16 = 0x0800;
/// `IFF_NOFILTER`, the same bit as `IFF_NO_PI`: a file that attaches with it
/// gets its packets without `TUNATTACHFILTER`'s program.
pub const IFF_NOFILTER: u16 = 0x1000;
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

/// `TUN_FEATURES`: the flags that a device keeps.
const TUN_FEATURES: u16 = IFF_NO_PI
    | IFF_ONE_QUEUE
    | IFF_VNET_HDR
    | IFF_MULTI_QUEUE
    | IFF_NAPI
    | IFF_NAPI_FRAGS
    | IFF_BACKPRESSURE;
/// `TUN_TYPE_MASK`.
const TUN_TYPE_MASK: u16 = 0x000f;
/// What `TUNGETFEATURES` answers.
pub const TUN_GET_FEATURES: u32 = (IFF_TUN | IFF_TAP | IFF_NO_CARRIER | TUN_FEATURES) as u32;

/// Device kind from `TUNSETIFF` flags.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TunKind {
    /// Layer-3 IP device.
    Tun,
    /// Layer-2 Ethernet device.
    Tap,
}

/// The kind of device that `TUNSETIFF` makes with `flags`: a tun device if they
/// name both kinds, `None` if neither. Linux never checked for flags that mean
/// nothing, so they are no error.
pub fn requested_kind(flags: u16) -> Option<TunKind> {
    if flags & IFF_TUN != 0 {
        Some(TunKind::Tun)
    } else if flags & IFF_TAP != 0 {
        Some(TunKind::Tap)
    } else {
        None
    }
}

/// Expand a `%d` name template with the allocated unit number.
pub fn expand_name(template: &str, unit: u32) -> String {
    match template.split_once("%d") {
        Some((before, after)) => alloc::format!("{before}{unit}{after}"),
        None => String::from(template),
    }
}

/// `TUN_PKT_STRIP`: the reader's buffer was too short for the packet.
pub const TUN_PKT_STRIP: u16 = 0x0001;

/// Packet-information header (`struct tun_pi`): the flags in the machine's
/// byte order, and the protocol big-endian.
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
        let f = self.flags.to_ne_bytes();
        let p = self.proto.to_be_bytes();
        [f[0], f[1], p[0], p[1]]
    }

    /// Decode a header from the front of a packet.
    pub fn decode(data: &[u8]) -> Option<PacketInfo> {
        if data.len() < 4 {
            return None;
        }
        Some(PacketInfo {
            flags: u16::from_ne_bytes([data[0], data[1]]),
            proto: u16::from_be_bytes([data[2], data[3]]),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flag_validation() {
        assert_eq!(requested_kind(IFF_TUN | IFF_NO_PI), Some(TunKind::Tun));
        assert_eq!(requested_kind(IFF_TAP | 0x000c), Some(TunKind::Tap));
        assert_eq!(requested_kind(IFF_TUN | IFF_TAP), Some(TunKind::Tun));
        assert_eq!(requested_kind(IFF_NO_PI | IFF_ATTACH_QUEUE), None);
    }

    #[test]
    fn name_templates() {
        assert_eq!(expand_name("tun%d", 3), "tun3");
        assert_eq!(expand_name("wg0", 3), "wg0");
    }

    #[test]
    fn multicast_filter_hash() {
        assert_eq!(ether_crc(&[0x33, 0x33, 0, 0, 0, 1]), 0xf99b_aaba);
        assert_eq!(ether_crc(&[0x01, 0, 0x5e, 0, 0, 0xfb]), 0x3f7b_3b21);
    }

    #[test]
    fn pi_header_codec() {
        let pi = PacketInfo {
            flags: 0,
            proto: 0x86dd,
        };
        assert_eq!(pi.encode(), [0, 0, 0x86, 0xdd]);
        assert_eq!(PacketInfo::decode(&pi.encode()), Some(pi));
        let strip = PacketInfo {
            flags: TUN_PKT_STRIP,
            ..pi
        };
        assert_eq!(strip.encode()[..2], TUN_PKT_STRIP.to_ne_bytes());
        assert_eq!(PacketInfo::decode(&strip.encode()), Some(strip));
        assert_eq!(PacketInfo::decode(&[0, 0]), None);
    }
}

// ── kernel smoke ─────────────────────────────────────────────────
#[cfg(any(test, feature = "kernel-test"))]
mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_tun_pi() -> TestResult {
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
            init_net_admin: true,
            euid: 0,
            in_egroup: &no_group,
            ifindex: 0,
            fasync: None,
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
            let file = {
                let _ioctl = NestedDomainScope::enter(DomainId::DRIVER_0);
                tun_set_iff(TAP, IFF_TAP | IFF_NO_PI, &admin())
                    .map_err(|_| "no tap device")?
                    .0
            };
            {
                let _receive = NestedDomainScope::enter(DomainId::DRIVER_1);
                for _ in 0..4 {
                    tun_hard_start_xmit(
                        cookie(TAP),
                        &[0x5a; 60],
                        crate::TxMeta::default(),
                        iface::TxSkbInfo::default(),
                    )
                    .map_err(|_| "the frame was not queued")?;
                }
            }
            let shared = DEVS.lock().iter().find(|d| d.name == TAP).map(|d| {
                d.files[0].ring.len() == 4
                    && d.files[0]
                        .ring
                        .iter()
                        .all(|packet| narf_memory::is_shared(packet.data.as_slice()))
            });
            if shared != Some(true) {
                return Err("a queued packet belongs to the domain that sent it");
            }
            let mut buf = [0u8; 128];
            let _reader = NestedDomainScope::enter(DomainId::DRIVER_0);
            match tun_read(file, &mut buf) {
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

    /// `register_netdevice` and `unregister_netdevice` tell `RTNLGRP_LINK`, and
    /// of a device that is up `netdev_state_change`, for the change and for the
    /// carrier that comes of it.
    /// A persistent device has its carrier only while a file is attached
    /// (`tun_set_iff`, `__tun_detach`).
    fn smoke_tun_link_messages_and_carrier() -> TestResult {
        use crate::netlink_route::{RTM_DELLINK, RTM_NEWLINK};
        const NAME: &str = "tunlink-msg0";
        static SEEN: SharedRegistryLock<Vec<(u64, u16)>> = SharedRegistryLock::new(Vec::new());
        fn sink(net_ns_id: u64, group_mask: u32, message: &[u8]) {
            // Only this device's messages.
            if group_mask == 1 && message.windows(NAME.len()).any(|w| w == NAME.as_bytes()) {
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
            // `tun_net_initialize`: no Ethernet device, and nobody to ask.
            let has = iface::lookup(NAME).map(|d| d.flags());
            let neighbour = crate::arp_cache::lookup(NAME, [192, 0, 2, 1]);
            if has != Some(iface::DevType::POINT_TO_POINT.flags) || neighbour.is_none() {
                return Err("a tun device has the flags of an Ethernet device");
            }
            if tun_set_persist(id, true).is_err() || !iface::set_link_state(NAME, true) {
                return Err("the device could not be kept and opened");
            }
            let _ = seen();
            tun_detach(id);
            if carrier() != Some(false) {
                return Err("a persistent device without a file kept its carrier");
            }
            // Linkwatch may defer the loss. Flush this device as RTM_GETLINK does.
            iface::linkwatch_sync_dev(NAME);
            // One for the carrier and one of `netdev_state_change`, here and below.
            if seen() != [(0, RTM_NEWLINK); 2] {
                return Err("the carrier loss and detach were not both reported");
            }
            let (again, _) = tun_set_iff(NAME, flags, &admin()).map_err(|_| "no attach")?;
            if carrier() != Some(true) || seen() != [(0, RTM_NEWLINK); 2] {
                return Err("attaching did not bring the carrier back");
            }
            tun_set_persist(again, false).map_err(|_| "TUNSETPERSIST(0)")?;
            if seen() != [(0, RTM_NEWLINK)] || tun_set_persist(again, false).is_err() {
                return Err("TUNSETPERSIST did not tell of the change");
            }
            tun_detach(again);
            // The device was up, and is closed first.
            if carrier().is_some() || seen() != [(0, RTM_NEWLINK), (0, RTM_DELLINK)] {
                return Err("removal: not one message for the close and one for the end");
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

    fn cookie(name: &str) -> u64 {
        DEVS.lock()
            .iter()
            .find(|d| d.name == name)
            .map_or(0, |d| d.cookie)
    }

    /// A frame for `dest` whose payload starts with `tag`.
    fn frame(dest: [u8; 6], tag: u8) -> [u8; 60] {
        let mut frame = [0u8; 60];
        frame[..6].copy_from_slice(&dest);
        frame[6..12].copy_from_slice(&[2, 0, 0, 0, 0x74, 9]);
        frame[12] = 0x88;
        frame[13] = 0xb5;
        frame[14] = tag;
        frame
    }

    /// The tags of the frames that wait for the file.
    fn tags(file: u64) -> Vec<u8> {
        let mut buf = [0u8; 128];
        let mut tags = Vec::new();
        while let Ok(len) = tun_read(file, &mut buf) {
            tags.push(if len > 14 { buf[14] } else { 0xff });
        }
        tags
    }

    /// Run a case on tap devices that are up, and take them away.
    fn with_taps(names: &[&str], case: impl FnOnce() -> Result<(), &'static str>) -> TestResult {
        let result = case();
        for name in names {
            let _ = tun_delete(name);
        }
        match result {
            Ok(()) => TestResult::Pass,
            Err(e) => TestResult::Fail(e),
        }
    }

    const TO_ALL: [u8; 6] = [0xff; 6];

    /// `tun_setup` and `tun_queue_resize`: `tx_queue_len` packets wait for a
    /// file, 500 if nobody says otherwise, and the oldest stay when it shrinks.
    fn smoke_tun_ring_follows_tx_queue_len() -> TestResult {
        const TAP: &str = "tunqlen0";
        with_taps(&[TAP], || {
            let (file, _) =
                tun_set_iff(TAP, IFF_TAP | IFF_NO_PI, &admin()).map_err(|_| "no tap device")?;
            if iface::lookup(TAP).map(|d| d.tx_queue_len) != Some(500) {
                return Err("tx_queue_len is not TUN_READQ_SIZE");
            }
            let send = |tag: usize| {
                let frame = frame(TO_ALL, tag as u8);
                tun_xmit_ctx(cookie(TAP), &frame, crate::TxMeta::default()).is_ok()
            };
            if (0..501).filter(|n| send(*n)).count() != 500 {
                return Err("another number than 500 of packets fits");
            }
            iface::change_tx_queue_len(TAP, 3).map_err(|_| "tx_queue_len 3")?;
            if tags(file) != [0, 1, 2] {
                return Err("a shorter queue did not keep its oldest packets");
            }
            iface::change_tx_queue_len(TAP, 4).map_err(|_| "tx_queue_len 4")?;
            if (0..6).filter(|n| send(*n)).count() != 4 || tags(file) != [0, 1, 2, 3] {
                return Err("the ring did not follow tx_queue_len");
            }
            Ok(())
        })
    }
    kernel_test_in!("net/tun", smoke_tun_ring_follows_tx_queue_len);

    /// `IFF_BACKPRESSURE`: with a full ring frames wait in the qdisc and none
    /// is lost; without the flag the ring drops them.
    fn smoke_tun_backpressure_holds_frames_in_the_qdisc() -> TestResult {
        const HOLDS: &str = "tunhold0";
        const DROPS: &str = "tundrop0";
        with_taps(&[HOLDS, DROPS], || {
            let sent: Vec<u8> = (0..12).collect();
            for (name, flag) in [(HOLDS, IFF_BACKPRESSURE), (DROPS, 0)] {
                let (file, _) = tun_set_iff(name, IFF_TAP | IFF_NO_PI | flag, &admin())
                    .map_err(|_| "no tap device")?;
                iface::change_tx_queue_len(name, 8).map_err(|_| "tx_queue_len")?;
                if !iface::set_link_state(name, true) {
                    return Err("the device did not come up");
                }
                let dev = iface::lookup(name).ok_or("the device is not registered")?;
                let accepted = sent
                    .iter()
                    .filter(|tag| dev.xmit(&frame(TO_ALL, **tag)).is_ok())
                    .count();
                let stopped = DEVS
                    .lock()
                    .iter()
                    .any(|d| d.name == name && d.txqs[0].is_stopped());
                if stopped != (flag != 0) {
                    return Err("a full ring stops a queue with IFF_BACKPRESSURE and no other");
                }
                // The reader wakes the queue, and a task may run the qdisc.
                let end = narf_scheduler::narf_time::Deadline::after_ms(2_000);
                let mut got = tags(file);
                while flag != 0 && got.len() < sent.len() && !end.expired() {
                    let _ = narf_scheduler::poll_one_round();
                    got.extend(tags(file));
                }
                let want = if flag != 0 { &sent[..] } else { &sent[..8] };
                if accepted != want.len() || got != want {
                    return Err("frames were lost, or came in another order");
                }
                tun_detach(file);
            }
            Ok(())
        })
    }
    kernel_test_in!("net/tun", smoke_tun_backpressure_holds_frames_in_the_qdisc);

    /// A program that keeps as many bytes as the frame's tag says.
    #[derive(Debug)]
    struct ByTag;
    impl SkFilterProg for ByTag {
        fn run(&self, skb: &SkFilterSkb<'_>) -> u32 {
            u32::from(skb.data[14])
        }
    }

    /// `tun_net_xmit`'s filters: the addresses of `TUNSETTXFILTER`, the classic
    /// program of `TUNATTACHFILTER`, which a file may have attached without,
    /// and the eBPF program of `TUNSETFILTEREBPF`.
    fn smoke_tun_transmit_filters() -> TestResult {
        const TAP: &str = "tunfilt0";
        const TUN: &str = "tunfilt1";
        const PLAIN: &str = "tunfilt2";
        with_taps(&[TAP, TUN, PLAIN], || {
            let framed = IFF_TAP | IFF_NO_PI;
            let (file, _) = tun_set_iff(TAP, framed, &admin()).map_err(|_| "no tap device")?;
            let send = |dest: [u8; 6], tag: u8| {
                let _ = tun_xmit_ctx(cookie(TAP), &frame(dest, tag), crate::TxMeta::default());
            };
            // `count` unicast addresses, and what follows.
            let list = |count: u8, more: &[[u8; 6]]| {
                let unicast = (0..count).map(|n| [2, 0, 0, 0, 0, n]);
                let mut list: Vec<u8> = unicast.flatten().collect();
                list.extend(more.iter().flatten());
                list
            };
            let group = [1, 0, 0x5e, 0, 0, 0xfb];
            let all = || {
                send([2, 0, 0, 0, 0, 1], 1);
                send([2, 0, 0, 0, 0, 0x40], 2);
                send(group, 3);
                send([0x33, 0x33, 0, 0, 0, 1], 4);
                tags(file)
            };
            if tun_set_tx_filter(file, 0, &list(2, &[])) != Ok(2) || all() != [1] {
                return Err("an address filter");
            }
            if tun_set_tx_filter(file, 0, &list(8, &[group])) != Ok(8) || all() != [1, 3] {
                return Err("a multicast address past the eighth");
            }
            if tun_set_tx_filter(file, 0, &list(9, &[])) != Ok(0) || all() != [1, 2, 3, 4] {
                return Err("a ninth unicast address must turn the filter off");
            }
            if tun_set_tx_filter(file, TUN_FLT_ALLMULTI, &list(2, &[])) != Ok(2)
                || all() != [1, 3, 4]
                || tun_set_tx_filter(file, 0, &[]) != Ok(0)
                || all() != [1, 2, 3, 4]
            {
                return Err("TUN_FLT_ALLMULTI, or a filter without addresses");
            }

            // ld [14]:1; jeq #3, keep 20, drop.
            let insns = |code: u16, jt: u8, jf: u8, k: u32| {
                let mut insn = [0u8; 8];
                insn[..2].copy_from_slice(&code.to_ne_bytes());
                (insn[2], insn[3]) = (jt, jf);
                insn[4..].copy_from_slice(&k.to_ne_bytes());
                insn
            };
            let only_three = [
                insns(0x30, 0, 0, 14),
                insns(0x15, 0, 1, 3),
                insns(0x06, 0, 0, 20),
                insns(0x06, 0, 0, 0),
            ]
            .concat();
            let header = [4u8; 16];
            let nofilter = |file| tun_flags(file).map(|flags| flags & IFF_NOFILTER != 0);
            if tun_attach_filter(file, header, &[0xff; 8]) != Err(EINVAL)
                || tun_attach_filter(file, header, &only_three) != Ok(())
                || tun_get_filter(file) != Ok(header)
            {
                return Err("TUNATTACHFILTER or TUNGETFILTER");
            }
            // The flags of a device with IFF_NO_PI have the bit whatever its files run, and
            // those of any other have it while its file runs no program.
            let (plain, _) = tun_set_iff(PLAIN, IFF_TAP, &admin()).map_err(|_| "no tap device")?;
            let before = nofilter(plain);
            tun_attach_filter(plain, header, &only_three).map_err(|_| "TUNATTACHFILTER")?;
            let runs = nofilter(plain);
            tun_detach_filter(plain).map_err(|_| "TUNDETACHFILTER")?;
            if [nofilter(file), before, runs, nofilter(plain)]
                != [Some(true), Some(true), Some(false), Some(true)]
            {
                return Err("IFF_NOFILTER of TUNGETIFF");
            }
            let mut buf = [0u8; 128];
            send(TO_ALL, 2);
            send(TO_ALL, 3);
            if tun_read(file, &mut buf) != Ok(20) || buf[14] != 3 || !tags(file).is_empty() {
                return Err("the classic program did not drop one frame and cut the other");
            }
            // IFF_NOFILTER is IFF_NO_PI: the next file takes everything.
            tun_set_persist(file, true).map_err(|_| "TUNSETPERSIST")?;
            tun_detach(file);
            let (file, _) = tun_set_iff(TAP, framed, &admin()).map_err(|_| "no attach")?;
            send(TO_ALL, 2);
            if tags(file) != [2] || tun_detach_filter(file) != Ok(()) {
                return Err("a file attached with IFF_NOFILTER ran the program");
            }

            tun_set_ebpf(file, false, Some(shared_arc(ByTag))).map_err(|_| "TUNSETFILTEREBPF")?;
            send(TO_ALL, 0);
            send(TO_ALL, 30);
            send(TO_ALL, 200);
            if tun_read(file, &mut buf) != Ok(30)
                || tun_read(file, &mut buf) != Ok(60)
                || tun_read(file, &mut buf) != Err(EAGAIN)
            {
                return Err("the eBPF program's result is not the length kept");
            }

            let (tun, _) =
                tun_set_iff(TUN, IFF_TUN | IFF_NO_PI, &admin()).map_err(|_| "no tun device")?;
            if tun_set_tx_filter(tun, 0, &[]) != Err(EINVAL)
                || tun_attach_filter(tun, header, &only_three) != Err(EINVAL)
                || tun_get_filter(tun) != Err(EINVAL)
            {
                return Err("a filter for taps was taken for a tun device");
            }
            Ok(())
        })
    }
    kernel_test_in!("net/tun", smoke_tun_transmit_filters);

    /// Each file is a queue of its own: a program or the flow chooses it, a
    /// flow goes to the file that wrote it, and the last file takes over the
    /// queue of one that leaves.
    fn smoke_tun_files_are_queues() -> TestResult {
        const TAP: &str = "tunmq0";
        with_taps(&[TAP], || {
            let flags = IFF_TAP | IFF_NO_PI | IFF_MULTI_QUEUE;
            let attach = || tun_set_iff(TAP, flags, &admin()).map(|(file, _)| file);
            let first = attach().map_err(|_| "no tap device")?;
            let second = attach().map_err(|_| "no second file")?;
            let third = attach().map_err(|_| "no third file")?;
            let send = |tag: u8| {
                let _ = tun_xmit_ctx(cookie(TAP), &frame(TO_ALL, tag), crate::TxMeta::default());
            };
            tun_set_ebpf(first, true, Some(shared_arc(ByTag))).map_err(|_| "TUNSETSTEERINGEBPF")?;
            for tag in 0..6 {
                send(tag);
            }
            if tags(first) != [0, 3] || tags(second) != [1, 4] {
                return Err("the program did not choose the queue");
            }
            // The third file has 2 and 5 waiting, and becomes queue 0.
            tun_detach(first);
            send(6);
            send(7);
            if tags(third) != [2, 5, 6] || tags(second) != [7] {
                return Err("the last file did not take over the queue");
            }
            tun_set_ebpf(second, true, None).map_err(|_| "no program")?;
            if !iface::set_link_state(TAP, true) {
                return Err("the device did not come up");
            }
            for file in [second, third, second] {
                // What a file writes and its answer are one flow.
                let _ = tun_write(file, &frame(TO_ALL, 9));
                send(9);
                let other = if file == second { third } else { second };
                if tags(file) != [9] || !tags(other).is_empty() {
                    return Err("a flow did not follow the file that wrote it");
                }
            }
            Ok(())
        })
    }
    kernel_test_in!("net/tun", smoke_tun_files_are_queues);

    /// `sock_alloc_send_pskb` and `tun_sock_writeable`: a file writes while the
    /// packets it wrote before, and which the stack still has, take less than its
    /// send buffer. `poll` waits for half of it, and is told when a packet goes.
    fn smoke_tun_send_buffer() -> TestResult {
        const TAP: &str = "tunsndbuf0";
        with_taps(&[TAP], || {
            let signals = shared_arc(Readiness::new(0));
            let waker = core::task::Waker::noop();
            signals.arm_persistent(1, POLL_IN | POLL_OUT, waker);
            let caller = TunCaller {
                fasync: Some(&signals),
                ..admin()
            };
            let (file, _) =
                tun_set_iff(TAP, IFF_TAP | IFF_NO_PI, &caller).map_err(|_| "no tap device")?;
            if tun_get_sndbuf(file) != Ok(i32::MAX)
                || tun_set_sndbuf(file, 0) != Err(EINVAL)
                || tun_set_sndbuf(file, -1) != Err(EINVAL)
            {
                return Err("the send buffer of a new file, or one of no bytes");
            }
            if !iface::set_link_state(TAP, true) {
                return Err("the device did not come up");
            }
            let packet = frame(TO_ALL, 1);
            let sock = by_file(&mut DEVS.lock(), file).map(|(dev, _)| dev.files[0].sock.clone());
            let sock = sock.ok_or("no file")?;
            let on_its_way = WriteCharge::new(sock.clone(), packet.len());
            let taken = on_its_way.bytes as i32;
            // The size of the buffer, whether a write fits and what `poll` says.
            for (sndbuf, fits, writable) in [
                (taken, false, false),
                (taken + 1, true, false),
                (2 * taken + 2, true, false),
                (2 * taken + 4, true, true),
            ] {
                tun_set_sndbuf(file, sndbuf).map_err(|_| "TUNSETSNDBUF")?;
                let want = if fits { Ok(packet.len()) } else { Err(EAGAIN) };
                if tun_get_sndbuf(file) != Ok(sndbuf)
                    || tun_write(file, &packet) != want
                    || tun_poll(file).map(|(_, writable)| writable) != Some(writable)
                {
                    return Err("a send buffer that is partly in use");
                }
            }
            // What was written meanwhile is not in it any more.
            if sock.wmem.load(Ordering::SeqCst) != on_its_way.bytes {
                return Err("a packet that the stack is done with is still counted");
            }
            tun_set_sndbuf(file, taken).map_err(|_| "TUNSETSNDBUF")?;
            // Only who was told that there is no room is told of it.
            if tun_poll(file).map(|(_, writable)| writable) != Some(false) {
                return Err("a full send buffer has room");
            }
            let before = (crate::readiness::generation(), signals.seq());
            drop(on_its_way);
            let after = (crate::readiness::generation(), signals.seq());
            if after.0 == before.0 || after.1 == before.1 || tun_write(file, &packet) != Ok(60) {
                return Err("room for a packet woke nobody, or was not there");
            }
            Ok(())
        })
    }
    kernel_test_in!("net/tun", smoke_tun_send_buffer);
}

// ── device + datapath ────────────────────────────────────────────
//
// `tun_create_device` / `tun_net_xmit` / `tun_get_user`: a tun/tap
// device is an ordinary interface in the registry. Frames the stack
// transmits on it pass the device's filters and are queued for the reader
// of one of its files (`tun_net_xmit`), at most `tx_queue_len` for each.
// Packets the chardev writes are injected as received frames (`netif_rx`
// on the device). TAP carries whole Ethernet frames; TUN carries IP
// packets, wrapped in a synthetic Ethernet header on injection and stripped
// on queueing, with the `tun_pi` protocol field naming the EtherType unless
// `IFF_NO_PI`.
//
// With `IFF_VNET_HDR` a packet has a `struct virtio_net_hdr` in either
// direction. A reader gets a packet whose checksum or segmentation is still to
// be done if it said so with `TUNSETOFFLOAD`; for any other the work is done
// here. What a writer leaves to be done is done on the way in, because the
// stack's receive side has no frame that is still to be cut or summed.
//
// `/dev/net/tun` (`devfs_misc::DevTun` in the filesystem crate) binds to
// this API through hooks. An open file is a queue of its device, by the id
// from `tun_set_iff`, until `tun_detach`.

extern crate alloc;

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, AtomicUsize, Ordering};

use narf_lib::readiness::Readiness;
use narf_lib::sync::{lock_with_spare, shared_arc, with_shared_alloc, SharedRegistryLock};

use crate::gso::{self, Gso, Offload};
use crate::iface::netdev_state_change;
use crate::netdev_notifier as nn;
use crate::raw_sock::{SkFilterProg, SkFilterSkb, TxTstamp, POLL_IN, POLL_OUT};
use crate::tcb_map::TcbMap;
use crate::txq::{TxBackpressure, TxCharge, TxQueue, TxQueueGeometry, TxRefusal};
use crate::vnet_hdr::{self, VnetHdr};
use crate::{cbpf, iface, netlink_route};

#[path = "tun_dev.rs"]
mod dev;
pub use dev::*;

/// `DRV_NAME`.
const DRV_NAME: &str = "tun";

const EINVAL: i32 = 22;
const ENODEV: i32 = 19;
const EIO: i32 = 5;
const EBADFD: i32 = 77;
const EPERM: i32 = 1;
const E2BIG: i32 = 7;
const EBUSY: i32 = 16;
const EMSGSIZE: i32 = 90;
const EFAULT: i32 = 14;
/// The answer to a write that was laid out for another header
/// ([`tun_write_layout`]).
pub const ESTALE: i32 = 116;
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
/// `TUNATTACHFILTER`.
pub const TUNATTACHFILTER: u64 = 0x4010_54d5;
/// `TUNDETACHFILTER`.
pub const TUNDETACHFILTER: u64 = 0x4010_54d6;
/// `TUNSETVNETHDRSZ`.
pub const TUNSETVNETHDRSZ: u64 = 0x4004_54d8;
/// `TUNGETVNETHDRSZ`.
pub const TUNGETVNETHDRSZ: u64 = 0x8004_54d7;
/// `TUNSETQUEUE`.
pub const TUNSETQUEUE: u64 = 0x4004_54d9;
/// `TUNSETIFINDEX`.
pub const TUNSETIFINDEX: u64 = 0x4004_54da;
/// `TUNGETFILTER`.
pub const TUNGETFILTER: u64 = 0x8010_54db;
/// `TUNSETVNETLE`.
pub const TUNSETVNETLE: u64 = 0x4004_54dc;
/// `TUNGETVNETLE`.
pub const TUNGETVNETLE: u64 = 0x8004_54dd;
/// `TUNSETVNETBE`.
pub const TUNSETVNETBE: u64 = 0x4004_54de;
/// `TUNGETVNETBE`.
pub const TUNGETVNETBE: u64 = 0x8004_54df;
/// `TUNSETSTEERINGEBPF`.
pub const TUNSETSTEERINGEBPF: u64 = 0x8004_54e0;
/// `TUNSETFILTEREBPF`.
pub const TUNSETFILTEREBPF: u64 = 0x8004_54e1;
/// `TUNSETCARRIER`.
pub const TUNSETCARRIER: u64 = 0x4004_54e2;

/// `TUN_F_*`, which `TUNSETOFFLOAD` takes.
pub const TUN_F_CSUM: u64 = 0x01;
/// `TUN_F_TSO4`.
pub const TUN_F_TSO4: u64 = 0x02;
/// `TUN_F_TSO6`.
pub const TUN_F_TSO6: u64 = 0x04;
/// `TUN_F_TSO_ECN`.
pub const TUN_F_TSO_ECN: u64 = 0x08;
/// `TUN_F_UFO`, which means nothing any more.
pub const TUN_F_UFO: u64 = 0x10;
/// `TUN_F_USO4`.
pub const TUN_F_USO4: u64 = 0x20;
/// `TUN_F_USO6`.
pub const TUN_F_USO6: u64 = 0x40;
/// `TUN_F_UDP_TUNNEL_GSO`.
pub const TUN_F_UDP_TUNNEL_GSO: u64 = 0x80;
/// `TUN_F_UDP_TUNNEL_GSO_CSUM`.
pub const TUN_F_UDP_TUNNEL_GSO_CSUM: u64 = 0x100;

/// The longest IP packet, and with it `MAX_MTU` of a device.
const MAX_PACKET: usize = 65_535;
/// The longest write that can be a packet, without the part of the virtio header
/// that means nothing: a frame with two VLAN tags and everything before it.
pub const TUN_MAX_WRITE: usize =
    4 + vnet_hdr::TUNNEL_HDR_LEN + crate::pkt::ETH_HDR_LEN + 8 + MAX_PACKET;
/// `ETH_MAX_MTU - NET_SKB_PAD - NET_IP_ALIGN` of `tun_napi_alloc_frags`, its
/// `MAX_SKB_FRAGS + 1` buffers and the longest fragment.
const MAX_FRAGS_LEN: usize = 65_535 - 64;
const MAX_FRAGS_PARTS: usize = 18;
const MAX_FRAG: usize = 4096;

/// `TUN_READQ_SIZE`: `dev->tx_queue_len` of a new device, and with it the
/// packets that wait for one file.
pub const TUN_READQ_SIZE: u32 = 500;
/// `FLT_EXACT_COUNT`.
const FLT_EXACT_COUNT: usize = 8;
/// `TUN_FLT_ALLMULTI`.
const TUN_FLT_ALLMULTI: u16 = 0x0001;
/// `MAX_TAP_FLOWS`.
const MAX_TAP_FLOWS: usize = 4096;
/// `TUN_FLOW_EXPIRE`.
const TUN_FLOW_EXPIRE_NS: u64 = 3_000_000_000;
/// `MAX_TAP_QUEUES`: files one multi-queue device can have attached.
const MAX_TAP_QUEUES: usize = 256;
/// `INVALID_UID` / `INVALID_GID`: the device was given to nobody.
const INVALID_ID: u32 = u32::MAX;

/// `ether_crc(ETH_ALEN, addr)`.
fn ether_crc(addr: &[u8; 6]) -> u32 {
    let mut crc = !0u32;
    for byte in addr {
        for bit in 0..8 {
            let carry = (crc >> 31) ^ u32::from((byte >> bit) & 1);
            crc <<= 1;
            if carry != 0 {
                crc ^= 0x04c1_1db7;
            }
        }
    }
    crc
}

/// `struct tap_filter`: the destinations whose frames a tap's reader wants.
#[derive(Clone, Copy, Debug, Default)]
struct TapFilter {
    /// How many of `addr` count; 0 lets every frame through.
    count: usize,
    addr: [[u8; 6]; FLT_EXACT_COUNT],
    /// The multicast addresses past them, by the top bits of their CRC.
    mask: u64,
}

impl TapFilter {
    /// `update_filter`, without the disabled state of its start: the filter is
    /// replaced as a whole.
    fn new(flags: u16, addrs: &[[u8; 6]]) -> Self {
        let mut filter = Self::default();
        let exact = addrs.len().min(FLT_EXACT_COUNT);
        filter.addr[..exact].copy_from_slice(&addrs[..exact]);
        for addr in &addrs[exact..] {
            if addr[0] & 1 == 0 {
                // A unicast address that has no room: no filter.
                return Self::default();
            }
            filter.mask |= 1 << (ether_crc(addr) >> 26);
        }
        if flags & TUN_FLT_ALLMULTI != 0 {
            filter.mask = !0;
        }
        filter.count = exact;
        filter
    }

    /// `check_filter`.
    fn accepts(&self, frame: &[u8]) -> bool {
        if self.count == 0 {
            return true;
        }
        let Some(dest) = frame.first_chunk::<6>() else {
            return false;
        };
        self.addr[..self.count].contains(dest)
            || (dest[0] & 1 != 0 && (self.mask >> (ether_crc(dest) >> 26)) & 1 != 0)
    }
}

/// A packet that waits for its reader.
struct TunPacket {
    /// `skb->protocol`.
    protocol: u16,
    data: Vec<u8>,
    /// What the reader is left to do, which it said that it can.
    offload: Offload,
}

/// What a file's packets and its waiters need of it once the device is unlocked
/// (`struct sock`).
#[derive(Debug)]
struct FileSock {
    /// `sk->sk_wmem_alloc`: what the packets take that the file wrote and the
    /// stack is not done with.
    wmem: AtomicUsize,
    /// `sk->sk_sndbuf`.
    sndbuf: AtomicI32,
    /// `SOCKWQ_ASYNC_NOSPACE`: a program was told that there is no room.
    nospace: AtomicBool,
    /// `tfile->fasync`.
    fasync: Option<Arc<Readiness>>,
}

impl FileSock {
    fn sndbuf(&self) -> i32 {
        self.sndbuf.load(Ordering::Acquire)
    }

    /// `sock_alloc_send_pskb`: whether another packet may be written.
    fn has_room(&self) -> bool {
        (self.wmem.load(Ordering::SeqCst) as u64) < self.sndbuf() as u64
    }

    /// `sock_writeable`, by which `poll` goes: half of the buffer is free. The
    /// count starts at one (`sk_alloc`).
    fn is_writeable(&self) -> bool {
        (self.wmem.load(Ordering::SeqCst) as u64) + 1 < (self.sndbuf() >> 1) as u64
    }

    /// `tun_sock_write_space`: tell whoever was told that there is no room.
    fn write_space(&self) {
        if self.is_writeable() && self.nospace.swap(false, Ordering::SeqCst) {
            crate::readiness::notify(0);
            self.signal(POLL_OUT);
        }
    }

    /// `kill_fasync(&tfile->fasync, SIGIO, band)`.
    fn signal(&self, band: u32) {
        if let Some(fasync) = self.fasync.as_ref().filter(|list| list.has_waiters()) {
            fasync.notify(band);
        }
    }
}

/// `skb_set_owner_w`: a packet that a file wrote. The end of it is `sock_wfree`.
#[derive(Debug)]
pub(crate) struct WriteCharge {
    sock: Arc<FileSock>,
    bytes: usize,
}

impl WriteCharge {
    fn new(sock: Arc<FileSock>, len: usize) -> Self {
        let bytes = len + crate::raw_sock::SKB_TRUESIZE_OVERHEAD;
        sock.wmem.fetch_add(bytes, Ordering::SeqCst);
        Self { sock, bytes }
    }
}

impl Drop for WriteCharge {
    fn drop(&mut self) {
        self.sock.wmem.fetch_sub(self.bytes, Ordering::SeqCst);
        self.sock.write_space();
    }
}

/// An attached file (`struct tun_file`), which is one queue of its device.
struct TunFile {
    id: u64,
    sock: Arc<FileSock>,
    /// `tfile->tx_ring`, of at most `dev->tx_queue_len` packets.
    ring: TcbQueue<TunPacket>,
    /// Packets read since the queue was stopped.
    cons_cnt: usize,
    nofilter: bool,
    /// `napi_enabled` and `napi_frags_enabled`.
    napi: bool,
    napi_frags: bool,
}

impl TunFile {
    fn new(id: u64, flags: u16, nofilter: bool, fasync: Option<&Arc<Readiness>>) -> Self {
        let napi = flags & IFF_NAPI != 0;
        Self {
            id,
            sock: shared_arc(FileSock {
                wmem: AtomicUsize::new(0),
                sndbuf: AtomicI32::new(i32::MAX),
                nospace: AtomicBool::new(false),
                fasync: fasync.cloned(),
            }),
            ring: TcbQueue::new(),
            cons_cnt: 0,
            nofilter,
            napi,
            napi_frags: napi && flags & IFF_NAPI_FRAGS != 0,
        }
    }
}

/// `tun->set_features`: the work that the readers said they can do.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct TunOffloads {
    csum: bool,
    tso4: bool,
    tso6: bool,
    ecn: bool,
    uso: bool,
    /// `NETIF_F_GSO_UDP_TUNNEL` and `NETIF_F_GSO_UDP_TUNNEL_CSUM`.
    tunnel: bool,
    tunnel_csum: bool,
}

impl TunOffloads {
    /// `set_offload`. A bit that is unknown, or that needs another one, is
    /// -EINVAL, so that a program can find out what there is.
    fn new(mut arg: u64) -> Result<Self, i32> {
        let mut offloads = Self::default();
        if arg & TUN_F_CSUM != 0 {
            offloads.csum = true;
            arg &= !TUN_F_CSUM;
            if arg & (TUN_F_TSO4 | TUN_F_TSO6) != 0 {
                offloads.ecn = arg & TUN_F_TSO_ECN != 0;
                offloads.tso4 = arg & TUN_F_TSO4 != 0;
                offloads.tso6 = arg & TUN_F_TSO6 != 0;
                arg &= !(TUN_F_TSO_ECN | TUN_F_TSO4 | TUN_F_TSO6);
            }
            arg &= !TUN_F_UFO;
            if arg & TUN_F_USO4 != 0 && arg & TUN_F_USO6 != 0 {
                offloads.uso = true;
                arg &= !(TUN_F_USO4 | TUN_F_USO6);
            }
            if (offloads.tso4 || offloads.tso6 || offloads.uso) && arg & TUN_F_UDP_TUNNEL_GSO != 0 {
                offloads.tunnel = true;
                offloads.tunnel_csum = arg & TUN_F_UDP_TUNNEL_GSO_CSUM != 0;
                arg &= !(TUN_F_UDP_TUNNEL_GSO | TUN_F_UDP_TUNNEL_GSO_CSUM);
            }
        }
        if arg != 0 {
            return Err(EINVAL);
        }
        Ok(offloads)
    }

    /// `skb_gso_ok`: whether a reader can be given a frame of `len` bytes to
    /// cut.
    fn takes(&self, gso: &Gso, len: usize) -> bool {
        self.capabilities().cuts(gso, len) && (self.ecn || !gso.ecn)
    }

    /// The same as `dev->features`, but for ECN, which the stack has no switch
    /// for.
    fn capabilities(&self) -> crate::OffloadCapabilities {
        let longest = |on: bool| {
            if on {
                (crate::pkt::ETH_HDR_LEN + MAX_PACKET) as u32
            } else {
                0
            }
        };
        crate::OffloadCapabilities {
            tx_checksum: self.csum,
            tx_udp_checksum: self.csum,
            max_tso_bytes: longest(self.tso4),
            max_tso6_bytes: longest(self.tso6),
            tso6_apart: self.tso4 || self.tso6,
            max_uso_bytes: longest(self.uso),
            tunnel_gso: self.tunnel,
            tunnel_gso_csum: self.tunnel_csum,
            ..crate::OffloadCapabilities::NONE
        }
    }
}

/// What stands before each packet of a device.
#[derive(Clone, Copy, Debug)]
struct Framing {
    /// `struct tun_pi`.
    pi: bool,
    /// `tun->vnet_hdr_sz`, and whether its words are little-endian.
    vnet: Option<(usize, bool)>,
}

impl Framing {
    /// `tun_vnet_parse_size` of what a file writes: the part of the virtio
    /// header that means something.
    fn written_header(&self) -> usize {
        match self.vnet {
            None => 0,
            Some((size, _)) if size >= vnet_hdr::TUNNEL_HDR_LEN => vnet_hdr::TUNNEL_HDR_LEN,
            Some(_) => vnet_hdr::HDR_LEN,
        }
    }

    /// Where the bytes start that mean nothing, and how many there are.
    fn written_gap(&self) -> (usize, usize) {
        let known = self.written_header();
        let size = self.vnet.map_or(0, |(size, _)| size);
        let pi = if self.pi { 4 } else { 0 };
        (pi + known, size - known)
    }
}

struct TunDev {
    /// What the network stack calls the device by.
    cookie: u64,
    name: narf_lib::tcb_arena::TcbString,
    kind: TunKind,
    flags: u16,
    persist: bool,
    owner: u32,
    group: u32,
    /// `tun->tfiles`: the files attached, by the number of their queue.
    files: TcbVec<TunFile>,
    /// `tun->disabled`: files that gave their queue up with `TUNSETQUEUE`.
    disabled: TcbVec<TunFile>,
    /// `tun->msg_enable`, `tun->rx_batched` and `tun->link_ksettings`.
    msg_enable: u32,
    rx_batched: u32,
    ksettings: crate::nic::LinkKsettingsSet,
    /// What `IFF_NO_CARRIER` and `TUNSETCARRIER` made of `netif_carrier_ok`.
    carrier: bool,
    /// `tun->vnet_hdr_sz`, `TUN_VNET_LE` and `TUN_VNET_BE`.
    vnet_hdr_sz: usize,
    vnet_le: bool,
    vnet_be: bool,
    offloads: TunOffloads,
    /// `dev->tx_queue_len`.
    ring_size: usize,
    /// The device's `struct netdev_queue`s. As many as there were files at a
    /// time, and one.
    txqs: TcbVec<TcbArc<TxQueue>>,
    /// The transmit-queue contract, from the first file with
    /// `IFF_BACKPRESSURE` on. Without that flag a queue never stops, and what
    /// a full ring does not take is lost with or without a qdisc before it.
    tx: Option<TcbArc<TunTx>>,
    txflt: TapFilter,
    /// `tun->cbpf_prog` and `tun->fprog`.
    cbpf_prog: Option<Arc<cbpf::Program>>,
    fprog: [u8; 16],
    filter_prog: Option<Arc<dyn SkFilterProg>>,
    steering_prog: Option<Arc<dyn SkFilterProg>>,
    /// `tun->flows`: the queue of the file that wrote a flow's last packet,
    /// by the flow's hash, and when that was.
    flows: TcbMap<u32, (u16, u64)>,
}

impl TunDev {
    /// `tun_flags`.
    fn tun_flags(&self) -> u16 {
        let kind = match self.kind {
            TunKind::Tun => IFF_TUN,
            TunKind::Tap => IFF_TAP,
        };
        self.flags | kind | if self.persist { IFF_PERSIST } else { 0 }
    }

    fn framing(&self) -> Framing {
        // `tun_vnet_is_little_endian`: without either flag it is the machine's
        // byte order, which is little-endian.
        let little = self.vnet_le || !self.vnet_be;
        Framing {
            pi: self.flags & IFF_NO_PI == 0,
            vnet: (self.flags & IFF_VNET_HDR != 0).then_some((self.vnet_hdr_sz, little)),
        }
    }

    /// Whether the device ends now that a file left it, or loses its carrier.
    fn left(&mut self) -> bool {
        let unused = self.files.is_empty() && self.disabled.is_empty();
        self.carrier &= !unused;
        unused && !self.persist
    }

    /// `__tun_detach`: the last file takes over the queue, with what waits for
    /// it. The packets of the file that leaves go. The caller runs the wake
    /// passes once `DEVS` is unlocked, and drops the file.
    fn vacate(&mut self, queue: usize) -> (TunFile, [Option<TcbArc<TxQueue>>; 2]) {
        let file = self.files.swap_remove(queue);
        let last = self.files.len();
        self.flows.retain(|_, (at, _)| usize::from(*at) != last);
        if let Some(file) = self.files.get_mut(queue) {
            file.cons_cnt = 0;
        }
        // The queue goes on if its new file has nothing to read, and the queue
        // that is no more gets rid of what its qdisc holds.
        let goes_on = self
            .files
            .get(queue)
            .is_none_or(|file| file.ring.is_empty());
        let woken = [
            goes_on.then(|| self.force_wake(queue)).flatten(),
            self.force_wake(last),
        ];
        (file, woken)
    }

    /// `tun_attach`: `file` is the next queue. `txq` is for a device that never
    /// had so many.
    fn occupy(&mut self, file: TunFile, txq: TcbArc<TxQueue>) -> Option<TcbArc<TxQueue>> {
        let queue = self.files.len();
        self.files.push(file);
        if self.txqs.len() == queue {
            self.txqs.push(txq);
        }
        self.force_wake(queue)
    }

    /// `netdev_get_tx_queue` of a queue that backpressure may stop: the device
    /// asks for it, runs, and has a qdisc that keeps the frames.
    fn stoppable(&self, queue: usize) -> Option<&TcbArc<TxQueue>> {
        let txq = self.txqs.get(queue)?;
        let keeps = txq.is_active() && txq.qdisc_kind() != crate::txq::QdiscKind::Noqueue;
        (self.tx.is_some() && self.flags & IFF_BACKPRESSURE != 0 && keeps).then_some(txq)
    }

    /// `tun_force_wake_queue`. The caller runs the queue's wake pass
    /// ([`TxQueue::run_wakeups`]) once `DEVS` is unlocked.
    fn force_wake(&mut self, queue: usize) -> Option<TcbArc<TxQueue>> {
        if let Some(file) = self.files.get_mut(queue) {
            file.cons_cnt = 0;
        }
        self.txqs.get(queue).filter(|txq| txq.wake()).cloned()
    }

    /// `__tun_wake_queue` after one packet was read: a stopped queue goes on
    /// when half of its ring, or all of it, has been read.
    fn consumed(&mut self, queue: usize) -> Option<TcbArc<TxQueue>> {
        let txq = self.txqs.get(queue).filter(|txq| txq.is_stopped())?.clone();
        let half = self.ring_size / 2;
        let file = self.files.get_mut(queue)?;
        file.cons_cnt += 1;
        if file.cons_cnt < half && !file.ring.is_empty() {
            return None;
        }
        file.cons_cnt = 0;
        txq.wake().then_some(txq)
    }

    /// `tun_flow_update`.
    fn flow_update(&mut self, hash: u32, queue: usize) {
        let now = narf_scheduler::narf_time::monotonic_ns();
        let flow = (queue as u16, now);
        if let Some(known) = self.flows.get_mut(&hash) {
            *known = flow;
            return;
        }
        if self.flows.len() >= MAX_TAP_FLOWS {
            // `tun_flow_cleanup`.
            self.flows
                .retain(|_, (_, at)| now.saturating_sub(*at) < TUN_FLOW_EXPIRE_NS);
        }
        if self.flows.len() < MAX_TAP_FLOWS {
            self.flows.insert(hash, flow);
        }
    }

    /// `tun_automq_select_queue`: the queue of the file that wrote the flow's
    /// last packet, else one by its hash.
    fn flow_queue(&self, hash: u32) -> u16 {
        let now = narf_scheduler::narf_time::monotonic_ns();
        let known = self.flows.get(&hash).filter(|(queue, at)| {
            usize::from(*queue) < self.files.len() && now.saturating_sub(*at) < TUN_FLOW_EXPIRE_NS
        });
        match known {
            Some((queue, _)) => *queue,
            None => crate::rps::reciprocal_scale(hash, self.files.len() as u32) as u16,
        }
    }
}

/// The device of a file, and the number of the file's queue. A file that gave
/// its queue up is still of its device.
fn by_file(devs: &mut TcbVec<TunDev>, id: u64) -> Option<(&mut TunDev, Option<usize>)> {
    devs.iter_mut().find_map(|dev| {
        let queue = dev.files.iter().position(|file| file.id == id);
        let known = queue.is_some() || dev.disabled.iter().any(|file| file.id == id);
        known.then_some((dev, queue))
    })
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
    /// `capable(CAP_NET_ADMIN)`, which `IFF_NAPI_FRAGS` takes.
    pub init_net_admin: bool,
    /// `cred->euid`.
    pub euid: u32,
    /// `in_egroup_p`.
    pub in_egroup: &'a dyn Fn(u32) -> bool,
    /// The number that `TUNSETIFINDEX` asked for a new device, 0 for any.
    pub ifindex: u32,
    /// Who gets a signal for the file (`tfile->fasync`), in shared memory.
    pub fasync: Option<&'a Arc<Readiness>>,
}

impl core::fmt::Debug for TunCaller<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TunCaller")
            .field("net_ns_id", &self.net_ns_id)
            .field("net_admin", &self.net_admin)
            .field("init_net_admin", &self.init_net_admin)
            .field("euid", &self.euid)
            .field("ifindex", &self.ifindex)
            .finish_non_exhaustive()
    }
}

/// `tun_permitted`: a device given to a user or a group, or to a user of a
/// group, is for them and for CAP_NET_ADMIN; one given to nobody is for
/// CAP_NET_ADMIN alone.
fn tun_permitted(owner: u32, group: u32, caller: &TunCaller<'_>) -> bool {
    let given = owner != INVALID_ID || group != INVALID_ID;
    let to_caller = given
        && (owner == INVALID_ID || caller.euid == owner)
        && (group == INVALID_ID || (caller.in_egroup)(group));
    to_caller || caller.net_admin
}

/// `tun_set_iff`: create (or attach to) the device named by the template in
/// the caller's network namespace. Returns the id the attached file uses the
/// device by, and the concrete name; the file gives the device up with
/// [`tun_detach`]. A device that exists there is attached to: -EBUSY with
/// `IFF_TUN_EXCL`, -EINVAL when it is not a tun/tap of the same kind and
/// `IFF_MULTI_QUEUE`, -EPERM for a caller it was not given to, -EBUSY when
/// its one queue is taken. Creating needs CAP_NET_ADMIN (-EPERM).
/// The id is that of the file's own queue.
pub fn tun_set_iff(
    name_template: &str,
    flags: u16,
    caller: &TunCaller<'_>,
) -> Result<(u64, String), i32> {
    if flags & IFF_NAPI_FRAGS != 0 {
        if !caller.init_net_admin {
            return Err(EPERM);
        }
        if flags & IFF_NAPI == 0 || flags & TUN_TYPE_MASK != IFF_TAP {
            return Err(EINVAL);
        }
    }
    let _rtnl = crate::rtnl::rtnl_lock();
    if let Some(dev) = iface::dev_get_by_name(caller.net_ns_id, name_template) {
        return tun_attach(&dev.name, flags, caller);
    }
    if !caller.net_admin {
        return Err(EPERM);
    }
    let kind = requested_kind(flags).ok_or(EINVAL)?;
    let template = if name_template.is_empty() {
        match kind {
            TunKind::Tun => "tun%d",
            TunKind::Tap => "tap%d",
        }
    } else {
        name_template
    };
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let file = NEXT_ID.fetch_add(1, Ordering::Relaxed);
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
    let _setup = iface::flags::Setup::begin();
    // `dev_get_valid_name`.
    let name = iface::try_register_with_context(
        caller.net_ns_id,
        template,
        mac,
        id,
        tun_xmit_ctx,
        caller.ifindex,
    )?;
    // `tun_net_initialize`.
    if kind == TunKind::Tun {
        iface::set_dev_type(&name, iface::DevType::POINT_TO_POINT);
    }
    iface::set_send_info(&name, id, tun_hard_start_xmit);
    iface::set_owned_send_context(&name, id, tun_xmit_frame);
    iface::set_change_carrier(&name, id, tun_net_change_carrier);
    // `tun_get_drvinfo`.
    iface::set_driver_info(
        &name,
        DRV_NAME,
        Some("1.6"),
        String::from(match kind {
            TunKind::Tun => "tun",
            TunKind::Tap => "tap",
        }),
    );
    // `tun_net_init`: a tagged frame has the same offloads as any other.
    iface::set_offloads(&name, crate::OffloadCapabilities::default());
    crate::vlan::set_vlan_features(
        &name,
        crate::vlan::NETIF_F_CSUM_MASK
            | crate::vlan::NETIF_F_TSO_BOTH
            | crate::vlan::NETIF_F_GSO_UDP_L4
            | crate::vlan::NETIF_F_GSO_UDP_TUNNEL
            | crate::vlan::NETIF_F_GSO_UDP_TUNNEL_CSUM,
    );
    // What a file with `IFF_NAPI` writes goes through it.
    let _ = iface::set_software_gro(&name, true);
    // `tun_setup`: "We prefer our own queue length".
    let _ = iface::change_tx_queue_len(&name, TUN_READQ_SIZE);
    let carrier = flags & IFF_NO_CARRIER == 0;
    iface::starts_with_carrier(&name);
    set_carrier(&name, carrier);
    dev::set_control(&name, id);
    let txq = new_txq();
    {
        let mut g = lock_with_spare(|| DEVS.lock(), 1);
        let mut dev = TunDev {
            cookie: id,
            name: narf_lib::tcb_arena::TcbString::copy_from_str(&name),
            kind,
            flags: flags & TUN_FEATURES,
            persist: false,
            owner: INVALID_ID,
            group: INVALID_ID,
            files: TcbVec::new(),
            disabled: TcbVec::new(),
            msg_enable: 0,
            rx_batched: 0,
            ksettings: dev::default_link_ksettings(),
            carrier,
            vnet_hdr_sz: vnet_hdr::HDR_LEN,
            vnet_le: false,
            vnet_be: false,
            offloads: TunOffloads::default(),
            ring_size: TUN_READQ_SIZE as usize,
            txqs: TcbVec::new(),
            tx: None,
            txflt: TapFilter::default(),
            cbpf_prog: None,
            fprog: [0; 16],
            filter_prog: None,
            steering_prog: None,
            flows: TcbMap::new(),
        };
        dev.files
            .push(TunFile::new(file, flags, false, caller.fasync));
        dev.txqs.push(txq);
        g.push(dev);
        NR_DEVS.store(g.len(), Ordering::Release);
    }
    ensure_notifier();
    publish_queues(id);
    // `register_netdevice`: the device as it is once set up.
    netlink_route::rtmsg_ifinfo(caller.net_ns_id, &name, netlink_route::RTM_NEWLINK);
    Ok((file, String::from(&*iface::ifname_of(&name))))
}

/// A `struct netdev_queue`. The device tells it when to stop, so the numbers
/// that a ring of descriptors has mean nothing.
fn new_txq() -> TcbArc<TxQueue> {
    TxQueue::new(TxQueueGeometry {
        ring_len: TUN_READQ_SIZE,
        max_frame_descs: 1,
    })
}

/// `netif_set_real_num_tx_queues`, and the contract itself for a device whose
/// files ask for `IFF_BACKPRESSURE`.
fn publish_queues(cookie: u64) {
    let contract = {
        let mut g = DEVS.lock();
        let Some(dev) = g.iter_mut().find(|d| d.cookie == cookie) else {
            return;
        };
        if dev.tx.is_none() && dev.flags & IFF_BACKPRESSURE != 0 {
            dev.tx = Some(TcbArc::new(TunTx { cookie }));
        }
        dev.tx
            .clone()
            .map(|tx| (String::from(dev.name.as_str()), tx))
    };
    if let Some((name, tx)) = contract {
        iface::set_tx_backpressure(&name, tx);
    }
}

/// The half of `tun_set_iff` for a device that exists, with `tun_attach`.
fn tun_attach(name: &str, flags: u16, caller: &TunCaller<'_>) -> Result<(u64, String), i32> {
    if flags & IFF_TUN_EXCL != 0 {
        return Err(EBUSY);
    }
    // Either kind will do for a request that names both.
    let named = |kind| match kind {
        TunKind::Tun => flags & IFF_TUN != 0,
        TunKind::Tap => flags & IFF_TAP != 0,
    };
    let (cookie, owner, group) = DEVS
        .lock()
        .iter()
        .find(|d| d.name == name && named(d.kind))
        .filter(|d| d.flags & IFF_MULTI_QUEUE == flags & IFF_MULTI_QUEUE)
        .map(|d| (d.cookie, d.owner, d.group))
        .ok_or(EINVAL)?;
    if !tun_permitted(owner, group, caller) {
        return Err(EPERM);
    }
    let file = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let txq = new_txq();
    let (woken, first) = {
        let mut g = DEVS.lock();
        let dev = g.iter_mut().find(|d| d.cookie == cookie).ok_or(EINVAL)?;
        if flags & IFF_MULTI_QUEUE == 0 && !dev.files.is_empty() {
            return Err(EBUSY);
        }
        if dev.files.len() + dev.disabled.len() >= MAX_TAP_QUEUES {
            return Err(E2BIG);
        }
        let first = dev.files.is_empty() && dev.disabled.is_empty();
        if first {
            // The first queue says how the device's packets are framed, and
            // whether it has a carrier.
            dev.flags = flags & TUN_FEATURES;
            dev.carrier = flags & IFF_NO_CARRIER == 0;
        }
        let file = TunFile::new(file, flags, flags & IFF_NOFILTER != 0, caller.fasync);
        (dev.occupy(file, txq), first)
    };
    publish_queues(cookie);
    if let Some(txq) = woken {
        txq.run_wakeups();
    }
    netdev_state_change(name);
    if first {
        update_carrier(cookie);
    }
    Ok((file, String::from(&*iface::ifname_of(name))))
}

/// The name that programs see of the device that the file `id` is attached to
/// (`TUNGETIFF`).
pub fn tun_name(id: u64) -> Option<String> {
    let name = String::from(by_file(&mut DEVS.lock(), id)?.0.name.as_str());
    Some(String::from(&*iface::ifname_of(&name)))
}

/// `tun_flags` and `IFF_NOFILTER`, as `TUNGETIFF` reports them to the file
/// `id`.
pub fn tun_flags(id: u64) -> Option<u16> {
    let mut g = DEVS.lock();
    let (dev, queue) = by_file(&mut g, id)?;
    let mut flags = dev.tun_flags();
    if queue.is_none() {
        flags |= IFF_DETACH_QUEUE;
    }
    let mut files = dev.files.iter().chain(dev.disabled.iter());
    if dev.cbpf_prog.is_none() || files.any(|file| file.id == id && file.nofilter) {
        flags |= IFF_NOFILTER;
    }
    Some(flags)
}

/// `netif_carrier_on` and `netif_carrier_off`.
fn set_carrier(name: &str, carrier: bool) {
    let duplex = Some(iface::LinkDuplex::Full);
    iface::set_link_metadata(name, carrier, Some(dev::SPEED_MBPS), duplex);
}

/// Bring the carrier in line with the device's own. `DEVS` is not held while the
/// change is announced, so it is made again when another came meanwhile: the
/// last one matches.
fn update_carrier(cookie: u64) {
    let wanted = || {
        DEVS.lock()
            .iter()
            .find(|d| d.cookie == cookie)
            .map(|d| (String::from(d.name.as_str()), d.carrier))
    };
    while let Some((name, carrier)) = wanted() {
        set_carrier(&name, carrier);
        if wanted().is_none_or(|(_, now)| now == carrier) {
            return;
        }
    }
}

/// `tun_detach` for a file that attached with [`tun_set_iff`] and is closed:
/// its queue goes, and with the last one the device, or the carrier of a
/// persistent one.
pub fn tun_detach(id: u64) {
    let (cookie, name, file, woken, gone) = {
        let mut g = DEVS.lock();
        let Some((dev, queue)) = by_file(&mut g, id) else {
            return;
        };
        let (cookie, name) = (dev.cookie, dev.name.clone());
        let (file, woken) = match queue {
            Some(queue) => {
                let (file, woken) = dev.vacate(queue);
                (Some(file), woken)
            }
            None => {
                let at = dev.disabled.iter().position(|file| file.id == id);
                (at.map(|at| dev.disabled.swap_remove(at)), [None, None])
            }
        };
        let gone = dev
            .left()
            .then(|| g.iter().position(|d| d.cookie == cookie))
            .flatten()
            .map(|at| g.remove(at));
        NR_DEVS.store(g.len(), Ordering::Release);
        (cookie, name, file, woken, gone)
    };
    drop(file);
    for txq in woken.iter().flatten() {
        txq.run_wakeups();
    }
    match gone {
        Some(dev) => {
            iface::unregister(&dev.name);
        }
        None => {
            publish_queues(cookie);
            update_carrier(cookie);
            netdev_state_change(&name);
        }
    }
}

/// `TUNSETQUEUE`: with `IFF_DETACH_QUEUE` the file `id` gives its queue up and
/// stays with its device, with `IFF_ATTACH_QUEUE` it gets one again. Only a
/// file of a multi-queue device can; -EINVAL when there is nothing to change.
pub fn tun_set_queue(id: u64, flags: u16) -> Result<(), i32> {
    let _rtnl = crate::rtnl::rtnl_lock();
    let txq = new_txq();
    let (cookie, name, woken) = {
        let mut g = DEVS.lock();
        let (dev, queue) = by_file(&mut g, id).ok_or(EINVAL)?;
        let woken = if flags & IFF_ATTACH_QUEUE != 0 {
            let at = dev.disabled.iter().position(|file| file.id == id);
            let mut file = dev.disabled.swap_remove(at.ok_or(EINVAL)?);
            file.nofilter = false;
            [dev.occupy(file, txq), None]
        } else {
            let may = flags & IFF_DETACH_QUEUE != 0 && dev.flags & IFF_MULTI_QUEUE != 0;
            let queue = queue.filter(|_| may).ok_or(EINVAL)?;
            let (mut file, woken) = dev.vacate(queue);
            // `tun_queue_purge`.
            while file.ring.pop_front().is_some() {}
            dev.disabled.push(file);
            woken
        };
        (dev.cookie, String::from(dev.name.as_str()), woken)
    };
    publish_queues(cookie);
    for txq in woken.iter().flatten() {
        txq.run_wakeups();
    }
    netdev_state_change(&name);
    Ok(())
}

/// `TUNSETCARRIER`.
pub fn tun_set_carrier(id: u64, carrier: bool) -> Result<(), i32> {
    let _rtnl = crate::rtnl::rtnl_lock();
    let cookie = by_file(&mut DEVS.lock(), id).ok_or(EBADFD)?.0.cookie;
    tun_net_change_carrier(cookie, carrier)
}

/// A device none of whose files has a queue gets no carrier (-EPERM).
fn tun_net_change_carrier(cookie: u64, carrier: bool) -> Result<(), i32> {
    {
        let mut g = DEVS.lock();
        let dev = g.iter_mut().find(|d| d.cookie == cookie).ok_or(ENODEV)?;
        if carrier && dev.files.is_empty() {
            return Err(EPERM);
        }
        dev.carrier = carrier;
    }
    update_carrier(cookie);
    Ok(())
}

/// `TUNSETOFFLOAD`: what the readers of the device can do themselves, as
/// `TUN_F_*`.
pub fn tun_set_offload(id: u64, arg: u64) -> Result<(), i32> {
    let _rtnl = crate::rtnl::rtnl_lock();
    let (name, offloads) = {
        let mut g = DEVS.lock();
        let (dev, _) = by_file(&mut g, id).ok_or(EBADFD)?;
        let offloads = TunOffloads::new(arg)?;
        dev.offloads = offloads;
        (String::from(dev.name.as_str()), offloads)
    };
    // `netdev_update_features`.
    iface::set_offloads(&name, offloads.capabilities());
    Ok(())
}

/// The half of `tun_vnet_ioctl` that answers: `TUNGETVNETHDRSZ`,
/// `TUNGETVNETLE` and `TUNGETVNETBE`. Any other `cmd` is -EINVAL.
pub fn tun_get_vnet(id: u64, cmd: u64) -> Result<i32, i32> {
    let mut g = DEVS.lock();
    let (dev, _) = by_file(&mut g, id).ok_or(EBADFD)?;
    match cmd {
        TUNGETVNETHDRSZ => Ok(dev.vnet_hdr_sz as i32),
        TUNGETVNETLE => Ok(i32::from(dev.vnet_le)),
        TUNGETVNETBE => Ok(i32::from(dev.vnet_be)),
        _ => Err(EINVAL),
    }
}

/// The other half: `TUNSETVNETHDRSZ`, which takes no length that a
/// `struct virtio_net_hdr` does not fit in, `TUNSETVNETLE` and `TUNSETVNETBE`.
pub fn tun_set_vnet(id: u64, cmd: u64, value: i32) -> Result<(), i32> {
    let mut g = DEVS.lock();
    let (dev, _) = by_file(&mut g, id).ok_or(EBADFD)?;
    match cmd {
        TUNSETVNETHDRSZ => {
            dev.vnet_hdr_sz = usize::try_from(value)
                .ok()
                .filter(|size| *size >= vnet_hdr::HDR_LEN)
                .ok_or(EINVAL)?;
        }
        TUNSETVNETLE => dev.vnet_le = value != 0,
        TUNSETVNETBE => dev.vnet_be = value != 0,
        _ => return Err(EINVAL),
    }
    Ok(())
}

/// `default_device_exit_batch`: the tun/tap devices of a network namespace
/// go with it. A file holds the namespace it was opened in, so one can still
/// be attached only to a device that was moved here from another namespace; it
/// is left without a device.
pub(crate) fn remove_namespace(net_ns_id: u64) {
    if !active() {
        return;
    }
    let names: Vec<String> = narf_lib::sync::snapshot_pre_reserved(
        || DEVS.lock(),
        |devs| devs.len(),
        |devs, names| names.extend(devs.iter().map(|d| String::from(d.name.as_str()))),
    );
    for name in names {
        if iface::lookup_in(net_ns_id, &name).is_some() {
            let _ = tun_delete(&name);
        }
    }
}

/// `tun_free_netdev`: forget the device `name`. Its files are left without one.
fn forget(name: &str) -> Result<(), i32> {
    let mut g = DEVS.lock();
    let at = g.iter().position(|d| d.name == name).ok_or(ENODEV)?;
    let dev = g.remove(at);
    NR_DEVS.store(g.len(), Ordering::Release);
    // Its programs and queues go with the list unlocked.
    drop(g);
    drop(dev);
    // `tun_net_uninit`: whoever waits for a packet or for room is told.
    crate::readiness::notify(0);
    Ok(())
}

/// Delete a tun/tap device.
pub fn tun_delete(name: &str) -> Result<(), i32> {
    forget(name)?;
    iface::unregister(name);
    Ok(())
}

/// `TUNSETPERSIST` for a file attached as `id`.
pub fn tun_set_persist(id: u64, persist: bool) -> Result<(), i32> {
    let _rtnl = crate::rtnl::rtnl_lock();
    let (name, before) = {
        let mut g = DEVS.lock();
        let (dev, _) = by_file(&mut g, id).ok_or(EBADFD)?;
        let before = core::mem::replace(&mut dev.persist, persist);
        (dev.name.clone(), before)
    };
    if before != persist {
        netdev_state_change(&name);
    }
    Ok(())
}

/// `TUNSETOWNER` and `TUNSETGROUP`: `owner` and `group` are ids of the initial
/// user namespace.
pub fn tun_set_owner_group(id: u64, owner: Option<u32>, group: Option<u32>) -> Result<(), i32> {
    let _rtnl = crate::rtnl::rtnl_lock();
    let name = {
        let mut g = DEVS.lock();
        let (dev, _) = by_file(&mut g, id).ok_or(EBADFD)?;
        dev.owner = owner.unwrap_or(dev.owner);
        dev.group = group.unwrap_or(dev.group);
        dev.name.clone()
    };
    netdev_state_change(&name);
    Ok(())
}

fn tun_xmit_ctx(cookie: u64, frame: &[u8], meta: crate::TxMeta) -> Result<(), ()> {
    tun_hard_start_xmit(cookie, frame, meta, iface::TxSkbInfo::default())
}

/// `dev_hard_start_xmit` for a frame without a qdisc before the device.
fn tun_hard_start_xmit(
    cookie: u64,
    frame: &[u8],
    meta: crate::TxMeta,
    _info: iface::TxSkbInfo,
) -> Result<(), ()> {
    let queue = tun_select_queue(cookie, frame);
    tun_net_xmit(cookie, queue, frame, &meta, None)
}

/// The same for a frame of its own, which can ask for a time stamp.
fn tun_xmit_frame(cookie: u64, frame: crate::Frame, meta: crate::TxMeta) -> Result<(), ()> {
    let queue = tun_select_queue(cookie, frame.payload());
    tun_net_xmit(cookie, queue, frame.payload(), &meta, frame.tx_tstamp())
}

/// `__skb_get_hash_symmetric` of a frame with its Ethernet header.
fn flow_hash(frame: &[u8]) -> u32 {
    let protocol = crate::raw_sock::tx_protocol(frame);
    crate::rps::skb_get_hash_symmetric(frame, crate::pkt::ETH_HDR_LEN, protocol)
}

/// What a program sees of `frame`: a tap's from its Ethernet header, a tun
/// device's from the IP header.
fn run_ebpf(prog: &Arc<dyn SkFilterProg>, kind: TunKind, name: &str, frame: &[u8]) -> u32 {
    let start = match kind {
        TunKind::Tap => 0,
        TunKind::Tun => crate::pkt::ETH_HDR_LEN,
    };
    prog.run(&SkFilterSkb {
        data: &frame[start..],
        protocol: crate::raw_sock::tx_protocol(frame),
        pkt_type: 0, // PACKET_HOST
        ifindex: iface::lookup(name).map_or(0, |dev| dev.ifindex),
    })
}

/// `tun_select_queue`.
fn tun_select_queue(cookie: u64, frame: &[u8]) -> u16 {
    if frame.len() < crate::pkt::ETH_HDR_LEN {
        return 0;
    }
    let (steering, count) = {
        let g = DEVS.lock();
        let Some(dev) = g.iter().find(|d| d.cookie == cookie) else {
            return 0;
        };
        let steering = dev.steering_prog.clone();
        (
            steering.map(|prog| (prog, dev.kind, dev.name.clone())),
            dev.files.len(),
        )
    };
    if count < 2 {
        return 0;
    }
    if let Some((prog, kind, name)) = steering {
        // `tun_ebpf_select_queue`.
        return (usize::from(run_ebpf(&prog, kind, &name, frame) as u16) % count) as u16;
    }
    let hash = flow_hash(frame);
    let g = DEVS.lock();
    g.iter()
        .find(|d| d.cookie == cookie)
        .map_or(0, |dev| dev.flow_queue(hash))
}

/// `validate_xmit_skb` and then `tun_net_xmit`: what `meta` leaves to the
/// device and the readers of this one cannot do is done first. `Err` when the
/// frame, or a segment of it, is dropped.
fn tun_net_xmit(
    cookie: u64,
    queue: u16,
    frame: &[u8],
    meta: &crate::TxMeta,
    stamp: Option<&Arc<TxTstamp>>,
) -> Result<(), ()> {
    if !active() || frame.len() < crate::pkt::ETH_HDR_LEN {
        return Err(());
    }
    let _stack = crate::crossing::into_stack();
    let tagged = meta.vlan_tag.map(|tci| crate::vlan_reinsert(frame, tci));
    let frame = tagged.as_deref().unwrap_or(frame);
    let offload = Offload::of_tx(frame, meta)?;
    let can = {
        let g = DEVS.lock();
        g.iter().find(|d| d.cookie == cookie).ok_or(())?.offloads
    };
    if let Some(gso) = offload.gso.filter(|gso| !can.takes(gso, frame.len())) {
        let mut result = Ok(());
        let protocol = crate::raw_sock::tx_protocol(frame);
        let l3 = crate::pkt::ETH_HDR_LEN;
        gso::segment(frame, l3, protocol, &gso, &mut |segment| {
            let queued = tun_queue_frame(cookie, queue, &segment, Offload::default(), stamp);
            result = result.and(queued);
        })
        .ok_or(())?;
        return result;
    }
    if let Some(csum) = offload.csum.filter(|_| !can.csum) {
        let mut whole = frame.to_vec();
        gso::complete_checksum(&mut whole, csum);
        return tun_queue_frame(cookie, queue, &whole, Offload::default(), stamp);
    }
    tun_queue_frame(cookie, queue, frame, offload, stamp)
}

/// `tun_net_xmit`: run the filters, and queue what they leave of the frame for
/// the reader of `queue`. `Err` when the frame is dropped.
fn tun_queue_frame(
    cookie: u64,
    queue: u16,
    frame: &[u8],
    offload: Offload,
    stamp: Option<&Arc<TxTstamp>>,
) -> Result<(), ()> {
    let queue = usize::from(queue);
    let (kind, name, txflt, classic, ebpf) = {
        let g = DEVS.lock();
        let dev = g.iter().find(|d| d.cookie == cookie).ok_or(())?;
        // Dropped with no file attached to take it.
        let file = dev.files.get(queue).ok_or(())?;
        let classic = dev.cbpf_prog.clone().filter(|_| !file.nofilter);
        (
            dev.kind,
            dev.name.clone(),
            dev.txflt,
            classic,
            dev.filter_prog.clone(),
        )
    };
    if !txflt.accepts(frame) {
        return Err(());
    }
    // `skb->len`, which each program may shorten; 0 drops the frame.
    let start = match kind {
        TunKind::Tap => 0,
        TunKind::Tun => crate::pkt::ETH_HDR_LEN,
    };
    let mut data = &frame[start..];
    let protocol = crate::raw_sock::tx_protocol(frame);
    if let Some(prog) = classic {
        let dev = iface::lookup(&name).ok_or(())?;
        let keep = cbpf::run(
            &prog,
            &cbpf::SkbView {
                frame,
                data_off: start,
                len: data.len(),
                mac_off: 0,
                net_off: crate::pkt::ETH_HDR_LEN,
                protocol,
                pkt_type: 0, // PACKET_HOST
                ifindex: dev.ifindex,
                hatype: dev.hatype(),
                vlan: None,
                queue_mapping: queue as u16,
                hash: 0,
            },
        );
        if keep == 0 {
            return Err(());
        }
        data = &data[..data.len().min(keep as usize)];
    }
    if let Some(prog) = ebpf {
        let keep = run_ebpf(&prog, kind, &name, &frame[..start + data.len()]);
        if keep == 0 {
            return Err(());
        }
        data = &data[..data.len().min(keep as usize)];
    }
    // Dropped where there is no memory for a copy.
    let mut copy = Vec::new();
    with_shared_alloc(|| copy.try_reserve_exact(data.len())).map_err(|_| ())?;
    copy.extend_from_slice(data);
    let packet = TunPacket {
        protocol,
        data: copy,
        offload: offload.moved(-(start as isize)).cut_to(data.len()),
    };
    // `skb_tx_timestamp`, whether there is room or not.
    if let Some(stamp) = stamp {
        stamp.tx_handed_off();
    }
    let mut g = DEVS.lock();
    let dev = g.iter_mut().find(|d| d.cookie == cookie).ok_or(())?;
    let size = dev.ring_size;
    let file = dev.files.get_mut(queue).ok_or(())?;
    let fasync = file.sock.fasync.as_ref();
    let fasync = fasync.filter(|list| list.has_waiters()).cloned();
    let room = file.ring.len() < size && file.ring.try_reserve_one().is_ok();
    let was_empty = file.ring.is_empty();
    if room {
        file.ring.push_back(packet);
    }
    if file.ring.len() >= size {
        // The reader wakes it, with `DEVS` locked too, so that it cannot have
        // made room meanwhile.
        if let Some(txq) = dev.stoppable(queue) {
            txq.stop();
        }
    }
    drop(g);
    if !room {
        return Err(());
    }
    if let Some(fasync) = fasync {
        fasync.notify(POLL_IN);
    }
    // `sk_data_ready`: a reader sleeps only while its ring is empty.
    if was_empty {
        crate::readiness::notify(0);
    }
    Ok(())
}

/// The transmit side of a device with `IFF_BACKPRESSURE`, with a qdisc before
/// each queue.
#[derive(Debug)]
struct TunTx {
    cookie: u64,
}

impl TxBackpressure for TunTx {
    /// `dev->real_num_tx_queues`.
    fn tx_queue_count(&self) -> u16 {
        let g = DEVS.lock();
        g.iter()
            .find(|d| d.cookie == self.cookie)
            .map_or(0, |d| d.files.len().max(1) as u16)
    }

    fn tx_queue(&self, q: u16) -> Option<TcbArc<TxQueue>> {
        let g = DEVS.lock();
        let dev = g.iter().find(|d| d.cookie == self.cookie)?;
        if usize::from(q) >= dev.files.len().max(1) {
            return None;
        }
        dev.txqs.get(usize::from(q)).cloned()
    }

    fn tx_select_queue(&self, frame: &[u8]) -> u16 {
        tun_select_queue(self.cookie, frame)
    }

    fn tx_link_speed_mbps(&self) -> u32 {
        // `tun_default_link_ksettings`.
        10_000
    }

    fn try_xmit(&self, q: u16, frame: crate::Frame, meta: crate::TxMeta) -> Result<(), TxRefusal> {
        self.try_xmit_requeue(q, frame, meta).map_err(|(e, _)| e)
    }

    fn try_xmit_requeue(
        &self,
        q: u16,
        frame: crate::Frame,
        meta: crate::TxMeta,
    ) -> Result<(), (TxRefusal, Option<crate::Frame>)> {
        if self.tx_queue(q).is_some_and(|txq| txq.is_stopped()) {
            return Err((TxRefusal::Busy, Some(frame)));
        }
        // `skb_orphan`: the frame, and the sender's charge with it, goes when
        // the packet is copied.
        tun_net_xmit(self.cookie, q, frame.payload(), &meta, frame.tx_tstamp())
            .map_err(|()| (TxRefusal::Dropped, None))
    }

    fn try_xmit_copy(
        &self,
        q: u16,
        frame: &[u8],
        meta: crate::TxMeta,
        _charge: Option<TxCharge>,
    ) -> Result<(), TxRefusal> {
        if self.tx_queue(q).is_some_and(|txq| txq.is_stopped()) {
            return Err(TxRefusal::Busy);
        }
        tun_net_xmit(self.cookie, q, frame, &meta, None).map_err(|()| TxRefusal::Dropped)
    }

    fn tx_uses_picked_queue(&self) -> bool {
        true
    }
}

/// `tun_device_event`: the rings follow `dev->tx_queue_len`. What no longer
/// fits is dropped, the oldest packets stay (`ptr_ring_resize_multiple_bh`).
fn tun_device_event(event: u32, info: &nn::NetdevNotifierInfo<'_>) -> i32 {
    if event == nn::NETDEV_UP && active() {
        // A file can write now.
        let mut socks = Vec::new();
        if let Some(dev) = DEVS
            .lock()
            .iter()
            .find(|d| d.name == info.dev.name.as_str())
        {
            socks.extend(dev.files.iter().map(|file| file.sock.clone()));
        }
        for sock in socks {
            sock.write_space();
        }
    }
    if event != nn::NETDEV_CHANGE_TX_QUEUE_LEN || !active() {
        return nn::NOTIFY_DONE;
    }
    let mut woken = Vec::new();
    {
        let mut g = DEVS.lock();
        let Some(dev) = g.iter_mut().find(|d| d.name == info.dev.name.as_str()) else {
            return nn::NOTIFY_DONE;
        };
        dev.ring_size = info.dev.tx_queue_len as usize;
        for queue in 0..dev.files.len() {
            while dev.files[queue].ring.len() > dev.ring_size {
                drop(dev.files[queue].ring.pop_back());
            }
            woken.extend(dev.force_wake(queue));
        }
    }
    for txq in woken {
        txq.run_wakeups();
    }
    nn::NOTIFY_DONE
}

static TUN_NOTIFIER: nn::NotifierBlock = nn::NotifierBlock {
    notifier_call: tun_device_event,
    priority: 0,
};

/// `register_netdevice_notifier(&tun_notifier_block)`, with the first device.
fn ensure_notifier() {
    static REGISTERED: AtomicBool = AtomicBool::new(false);
    if !REGISTERED.swap(true, Ordering::AcqRel) {
        let _ = nn::register_netdevice_notifier(&TUN_NOTIFIER);
    }
}

/// The tap that the file `id` is attached to: the filters by address and by
/// classic program are for taps only (-EINVAL).
fn tap_by_file(devs: &mut TcbVec<TunDev>, id: u64) -> Result<&mut TunDev, i32> {
    let (dev, _) = by_file(devs, id).ok_or(EBADFD)?;
    if dev.kind != TunKind::Tap {
        return Err(EINVAL);
    }
    Ok(dev)
}

/// `TUNSETTXFILTER`: let through the frames for `addrs` only, 6 bytes each;
/// none turns the filter off. Returns how many addresses are compared as they
/// are. More than eight need multicast addresses past those, and the filter is
/// off (0) if one is not.
pub fn tun_set_tx_filter(id: u64, flags: u16, addrs: &[u8]) -> Result<u64, i32> {
    let addrs: Vec<[u8; 6]> = addrs
        .chunks_exact(6)
        .filter_map(|addr| addr.first_chunk().copied())
        .collect();
    let filter = TapFilter::new(flags, &addrs);
    tap_by_file(&mut DEVS.lock(), id)?.txflt = filter;
    Ok(filter.count as u64)
}

/// `TUNATTACHFILTER`: `insns` is the image of the classic program that `fprog`,
/// a `struct sock_fprog`, names. Every file attached now has its packets
/// filtered.
pub fn tun_attach_filter(id: u64, fprog: [u8; 16], insns: &[u8]) -> Result<(), i32> {
    let prog =
        with_shared_alloc(|| cbpf::Program::from_bytes(insns).map(Arc::new)).ok_or(EINVAL)?;
    let old = {
        let mut g = DEVS.lock();
        let dev = tap_by_file(&mut g, id)?;
        for file in dev.files.iter_mut() {
            file.nofilter = false;
        }
        dev.fprog = fprog;
        dev.cbpf_prog.replace(prog)
    };
    drop(old);
    Ok(())
}

/// `TUNDETACHFILTER`.
pub fn tun_detach_filter(id: u64) -> Result<(), i32> {
    let old = tap_by_file(&mut DEVS.lock(), id)?.cbpf_prog.take();
    drop(old);
    Ok(())
}

/// `TUNGETFILTER`: the `struct sock_fprog` of the last `TUNATTACHFILTER`.
pub fn tun_get_filter(id: u64) -> Result<[u8; 16], i32> {
    Ok(tap_by_file(&mut DEVS.lock(), id)?.fprog)
}

/// `TUNSETSTEERINGEBPF` (`steering`) and `TUNSETFILTEREBPF`: the program that
/// chooses the queue of a frame, and the one that says how much of it is kept.
/// `None` takes the program away.
pub fn tun_set_ebpf(
    id: u64,
    steering: bool,
    prog: Option<Arc<dyn SkFilterProg>>,
) -> Result<(), i32> {
    let old = {
        let mut g = DEVS.lock();
        let (dev, _) = by_file(&mut g, id).ok_or(EBADFD)?;
        let slot = if steering {
            &mut dev.steering_prog
        } else {
            &mut dev.filter_prog
        };
        core::mem::replace(slot, prog)
    };
    drop(old);
    Ok(())
}

/// A packet as its reader gets it: `zeros` bytes of a long virtio header stand
/// after the first `at` of `bytes`.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct TunRead {
    pub bytes: Vec<u8>,
    pub at: usize,
    pub zeros: usize,
}

impl TunRead {
    /// How long the packet is.
    #[must_use]
    pub fn total(&self) -> usize {
        self.bytes.len() + self.zeros
    }
}

/// Chardev read: one queued packet (`tun_do_read`), with what stands before it,
/// for a buffer of `max` bytes; -EAGAIN when there is none. The end of a packet
/// that does not fit is lost, as in Linux, and the whole packet if the buffer
/// is too short even for the headers (-EINVAL).
pub fn tun_recv(id: u64, max: usize) -> Result<TunRead, i32> {
    let (packet, framing, tunnels, woken) = {
        let mut g = DEVS.lock();
        let (dev, queue) = by_file(&mut g, id).ok_or(EBADFD)?;
        if max == 0 {
            return Ok(TunRead::default());
        }
        // Nothing comes for a file without a queue.
        let queue = queue.ok_or(EAGAIN)?;
        let packet = dev.files[queue].ring.pop_front().ok_or(EAGAIN)?;
        let tunnels = dev.offloads.tunnel;
        (packet, dev.framing(), tunnels, dev.consumed(queue))
    };
    if let Some(txq) = woken {
        txq.run_wakeups();
    }
    with_shared_alloc(|| put_user(&packet, framing, tunnels, max))
}

/// [`tun_recv`] into `buf`.
pub fn tun_read(id: u64, buf: &mut [u8]) -> Result<usize, i32> {
    let read = tun_recv(id, buf.len())?;
    let (head, rest) = read.bytes.split_at(read.at);
    buf[..read.at].copy_from_slice(head);
    buf[read.at..read.at + read.zeros].fill(0);
    buf[read.at + read.zeros..read.total()].copy_from_slice(rest);
    Ok(read.total())
}

/// `tun_put_user`. With `tunnels` the reader's virtio header has a tunnel's
/// offsets too.
fn put_user(
    packet: &TunPacket,
    framing: Framing,
    tunnels: bool,
    max: usize,
) -> Result<TunRead, i32> {
    let vnet = framing.vnet.map_or(0, |(size, _)| size);
    let pi = if framing.pi { 4 } else { 0 };
    let total = packet.data.len() + vnet + pi;
    let mut bytes = Vec::with_capacity((total - vnet).min(max) + vnet_hdr::TUNNEL_HDR_LEN);
    if framing.pi {
        if max < pi {
            return Err(EINVAL);
        }
        let pi = PacketInfo {
            flags: if max < total { TUN_PKT_STRIP } else { 0 },
            proto: packet.protocol,
        };
        bytes.extend_from_slice(&pi.encode());
    }
    let mut zeros = 0;
    if let Some((size, little)) = framing.vnet {
        let hdr = VnetHdr::of(&packet.offload, tunnels).ok_or(EINVAL)?;
        if max - pi < size {
            return Err(EINVAL);
        }
        if tunnels {
            // Room for less than the offloads need loses the packet.
            zeros = size.checked_sub(vnet_hdr::TUNNEL_HDR_LEN).ok_or(EFAULT)?;
            bytes.extend_from_slice(&hdr.encode_tunnel(little));
        } else {
            zeros = size - vnet_hdr::HDR_LEN;
            bytes.extend_from_slice(&hdr.encode(little));
        }
    }
    let at = bytes.len();
    let room = max - at - zeros;
    bytes.extend_from_slice(&packet.data[..packet.data.len().min(room)]);
    Ok(TunRead { bytes, at, zeros })
}

/// `tun_chr_poll`: whether a packet waits for the file `id`, and whether one
/// that it writes would be taken, which takes a device that is up and half of
/// the send buffer (`tun_sock_writeable`). `None` once the device is gone
/// (`EPOLLERR`).
pub fn tun_poll(id: u64) -> Option<(bool, bool)> {
    let (name, readable, sock) = {
        let mut g = DEVS.lock();
        let (dev, queue) = by_file(&mut g, id)?;
        let readable = queue.is_some_and(|queue| !dev.files[queue].ring.is_empty());
        let mut files = dev.files.iter().chain(dev.disabled.iter());
        let sock = files.find(|file| file.id == id)?.sock.clone();
        (dev.name.clone(), readable, sock)
    };
    let writeable = || sock.is_writeable() && iface::lookup(&name).is_some_and(|dev| dev.link_up);
    // Whoever sleeps for room has said so before the last look.
    let room = writeable() || (!sock.nospace.swap(true, Ordering::SeqCst) && writeable());
    Some((readable, room))
}

/// Chardev write: inject one packet as a received frame
/// (`tun_get_user` → `netif_receive_skb`).
pub fn tun_write(id: u64, packet: &[u8]) -> Result<usize, i32> {
    let layout = tun_write_layout(id)?;
    // A write that ends before the gap has nothing to leave out.
    let at = layout.0.min(packet.len());
    let end = at.saturating_add(layout.1).min(packet.len());
    let known = [&packet[..at], &packet[end..]].concat();
    tun_write_parts(id, layout, &known, &[packet.len()])
}

/// Where in what the file `id` writes the bytes start that mean nothing, the end
/// of a long virtio header, and how many there are. [`tun_write_parts`] takes
/// the packet without them.
pub fn tun_write_layout(id: u64) -> Result<(usize, usize), i32> {
    let mut g = DEVS.lock();
    let (dev, _) = by_file(&mut g, id).ok_or(EBADFD)?;
    Ok(dev.framing().written_gap())
}

/// `tun_napi_alloc_frags`: whether the buffers `parts` of a write, of which the
/// first `skip` bytes are no part of the frame, can be the fragments of one.
fn check_fragments(parts: &[usize], mut skip: usize) -> Result<(), i32> {
    let mut frags = parts.iter().copied().skip_while(|part| {
        let before = *part <= skip && skip != 0;
        if before {
            skip -= *part;
        }
        before
    });
    // The first one is the linear part, however long.
    let Some(first) = frags.next() else {
        return Ok(());
    };
    let rest: Vec<usize> = frags.collect();
    let len = first - skip + rest.iter().sum::<usize>();
    if rest.len() >= MAX_FRAGS_PARTS || len > MAX_FRAGS_LEN {
        return Err(EMSGSIZE);
    }
    if rest.iter().any(|part| *part == 0 || *part > MAX_FRAG) {
        return Err(EINVAL);
    }
    Ok(())
}

/// [`tun_write`] of a packet that came in buffers of the lengths `parts`, from
/// which the bytes that `gap` names are left out. -ESTALE if they are others by
/// now; -EAGAIN while the send buffer is full.
pub fn tun_write_parts(
    id: u64,
    gap: (usize, usize),
    packet: &[u8],
    parts: &[usize],
) -> Result<usize, i32> {
    let _stack = crate::crossing::into_stack();
    let written: usize = parts.iter().sum();
    let (name, kind, framing, queue, napi, frags, learn, sock) = {
        let mut g = DEVS.lock();
        let (dev, queue) = by_file(&mut g, id).ok_or(EBADFD)?;
        let mut files = dev.files.iter().chain(dev.disabled.iter());
        let file = files.find(|file| file.id == id).ok_or(EBADFD)?;
        // Which file a flow belongs to matters with more than one, and unless
        // a program chooses it.
        let learn = dev.files.len() > 1 && dev.steering_prog.is_none() && queue.is_some();
        (
            dev.name.clone(),
            dev.kind,
            dev.framing(),
            queue,
            file.napi,
            file.napi_frags,
            learn,
            file.sock.clone(),
        )
    };
    if framing.written_gap() != gap {
        return Err(ESTALE);
    }
    let name = name.as_str();
    let mut data = packet;
    let mut protocol = None;
    if framing.pi {
        protocol = Some(PacketInfo::decode(data).ok_or(EINVAL)?.proto);
        data = &data[4..];
    }
    let mut hdr = VnetHdr::default();
    let mut tunnels = false;
    if let Some((_, little)) = framing.vnet {
        let known = framing.written_header();
        if written < gap.0 + gap.1 {
            return Err(EINVAL);
        }
        let (raw, rest) = data.split_at_checked(known).ok_or(EINVAL)?;
        // `tun_vnet_hdr_guest_features`.
        tunnels = known == vnet_hdr::TUNNEL_HDR_LEN;
        let mut whole = [0u8; vnet_hdr::TUNNEL_HDR_LEN];
        whole[..known].copy_from_slice(raw);
        hdr = VnetHdr::parse(&whole, little);
        data = rest;
        if hdr.header_len() > data.len() {
            return Err(EINVAL);
        }
    }
    let l2 = crate::pkt::ETH_HDR_LEN;
    if kind == TunKind::Tap && (data.len() < l2 || (1..l2).contains(&hdr.header_len())) {
        return Err(EINVAL);
    }

    let dropped = |errno: i32| {
        iface::note_rx_drop(name, 1);
        errno
    };
    if frags {
        check_fragments(parts, written - data.len()).map_err(dropped)?;
    }
    let longest = match kind {
        TunKind::Tap => l2 + 8 + MAX_PACKET,
        TunKind::Tun => MAX_PACKET,
    };
    if data.len() > longest {
        return Err(dropped(EMSGSIZE));
    }
    // `sock_alloc_send_pskb`, which fragments do not go through.
    if !frags && !sock.has_room() {
        sock.nospace.store(true, Ordering::SeqCst);
        return Err(EAGAIN);
    }
    let charge = (!frags).then(|| WriteCharge::new(sock, data.len()));
    let protocol = match (kind, protocol) {
        (TunKind::Tap, _) => None,
        (TunKind::Tun, Some(protocol)) => Some(protocol),
        (TunKind::Tun, None) => Some(vnet_hdr::ip_ethertype(data).ok_or_else(|| dropped(EINVAL))?),
    };
    let Some(offload) = hdr.offload(data, protocol, tunnels) else {
        iface::note_rx_frame_errors(name, 1);
        return Err(EINVAL);
    };
    let Some(mut dev) = iface::lookup(name).filter(|dev| dev.link_up) else {
        return Err(dropped(EIO));
    };
    if napi && queue.is_none() {
        return Err(EBUSY);
    }

    let (mut frame, offload) = match protocol {
        None => (data.to_vec(), offload),
        Some(protocol) => {
            let mut frame = Vec::with_capacity(l2 + data.len());
            frame.extend_from_slice(&dev.mac);
            frame.extend_from_slice(&[0x02, 0, 0, 0, 0, 1]);
            frame.extend_from_slice(&protocol.to_be_bytes());
            frame.extend_from_slice(data);
            (frame, offload.moved(l2 as isize))
        }
    };
    let hash = if learn { flow_hash(&frame) } else { 0 };
    let queue = queue.map(|queue| queue as u16);
    let multicast = kind == TunKind::Tap && frame[0] & 1 != 0 && !frame.starts_with(&[0xff; 6]);
    if napi {
        // `napi_schedule`: the round that is going on takes the packet, or one
        // that starts here. A full queue has counted the drop.
        let entry = crate::softnet::Entry::Napi { offload, queue };
        if !crate::softnet::netif_rx_charged(&dev, frame, entry, charge) {
            return Ok(written);
        }
    } else {
        dev.software_gro = false;
        receive(&dev, &mut frame, &offload, queue);
        drop(charge);
    }
    iface::note_rx_frame(name, data.len() as u64, multicast);
    if hash != 0 {
        let mut g = DEVS.lock();
        if let Some((dev, Some(queue))) = by_file(&mut g, id) {
            dev.flow_update(hash, queue);
        }
    }
    Ok(written)
}

/// `tun_napi_poll` for one packet: GRO merges the segments it is cut into, and
/// what it holds at the end goes to the stack.
pub(crate) fn napi_receive(
    dev: &iface::NetIfaceSnapshot,
    frame: &mut [u8],
    offload: &Offload,
    queue: Option<u16>,
) {
    receive(dev, frame, offload, queue);
    if dev.software_gro {
        crate::tcp_stack::gro_flush();
    }
}

/// `netif_receive_skb` of a frame that `offload` was left to be done for. The
/// stack has its frames whole, so it is done here. The checksum is not looked
/// at again (`CHECKSUM_PARTIAL` is as good as verified).
fn receive(dev: &iface::NetIfaceSnapshot, frame: &mut [u8], offload: &Offload, queue: Option<u16>) {
    let enter = |frame: &mut [u8], csum_l4: bool| {
        let meta = crate::RxMeta {
            csum_l4,
            ..crate::RxMeta::default()
        };
        crate::tcp_stack::rx_handler_meta(Some(dev), &dev.name, frame, &meta, queue, false);
    };
    let Some(gso) = &offload.gso else {
        if let Some(csum) = offload.csum {
            gso::complete_checksum(frame, csum);
        }
        return enter(frame, offload.csum.is_some());
    };
    // Each segment has a new IP header checksum, so that a wrong one has to be
    // found before (`ip_rcv_core`).
    let sound = gso::headers_of(frame)
        .is_some_and(|at| at.v6 || crate::pkt::ip_checksum(&frame[at.l3..at.l4]) == 0);
    let protocol = crate::raw_sock::tx_protocol(frame);
    let l3 = crate::pkt::ETH_HDR_LEN;
    let cut = || {
        gso::segment(frame, l3, protocol, gso, &mut |mut segment| {
            enter(&mut segment, true);
        })
    };
    if !sound || cut().is_none() {
        iface::note_rx_drop(&dev.name, 1);
    }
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
