// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Router advertisements (`ndisc_router_discovery`, net/ipv6/ndisc.c, and
//! `addrconf_prefix_rcv`, net/ipv6/addrconf.c of v7.4): what a device takes from them,
//! as its `accept_ra_*` say. Programs hear of the options that are for them
//! ([`nduseropt`]).

use alloc::string::String;
use alloc::vec::Vec;

use narf_lib::sysctl::ipv6::{self as sysctl, device_in, Key};

use super::route::{self, Route};
use super::slaac::SlaacConfig;
use super::{addrs, conf, ndp};
use crate::netlink_route::{inet6_link, nduseropt, Told6};
use crate::pkt_ipv6::{
    self, iter_nd_options, ICMPV6_ROUTER_ADVERTISEMENT, ND_OPT_PREFIX_INFORMATION,
    ND_OPT_SOURCE_LINK_LAYER_ADDR,
};

mod route_info;

const SECOND_NS: u64 = 1_000_000_000;

/// Result of RA dispatch: lifetimes + RDNSS list parsed out of the
/// message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RaInfo {
    pub router_lifetime_s: u16,
    pub managed_flag: bool,
    pub other_flag: bool,
    pub prefixes: Vec<RaPrefix>,
    pub rdnss: Vec<[u8; 16]>,
    pub mtu: Option<u32>,
    /// It said the hardware address of the router, without which an optimistic address
    /// (RFC 4429) could reach nobody.
    pub sllao: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RaPrefix {
    pub prefix: [u8; 16],
    pub prefix_len: u8,
    pub on_link: bool,
    pub autonomous: bool,
    pub valid_lifetime_s: u32,
    pub preferred_lifetime_s: u32,
}

impl RaPrefix {
    /// `addrconf_prefix_rcv`'s checks: neither a link-local nor a multicast
    /// prefix, and not preferred for longer than it is valid.
    pub(super) fn usable(&self) -> bool {
        self.prefix_len <= 128
            && self.prefix[0] != 0xFF
            && !ndp::is_link_local(&self.prefix)
            && self.preferred_lifetime_s <= self.valid_lifetime_s
    }

    /// A Prefix Information Option (RFC 4861 §4.6.2) without its header.
    fn parse(data: &[u8]) -> Option<(Self, u8)> {
        let flags = *data.get(1)?;
        Some((
            Self {
                prefix: data.get(14..30)?.try_into().ok()?,
                prefix_len: data[0],
                on_link: flags & 0x80 != 0,
                autonomous: flags & 0x40 != 0,
                valid_lifetime_s: word(data, 2)?,
                preferred_lifetime_s: word(data, 6)?,
            },
            flags,
        ))
    }
}

fn word(data: &[u8], at: usize) -> Option<u32> {
    let bytes = data.get(at..at + 4)?.try_into().ok()?;
    Some(u32::from_be_bytes(bytes))
}

/// Process an inbound Router Advertisement. Updates the default-router
/// list and the prefix list; returns the parsed info so SLAAC can
/// run against it.
pub fn on_ra(iface: &str, src_addr: [u8; 16], body: &[u8], now_ns: u64) -> Option<RaInfo> {
    on_ra_in(addrs::iface_namespace(iface), iface, src_addr, body, now_ns)
}

/// [`on_ra`] on a device of namespace `net_ns_id`. A device that does not listen to
/// routers (`ipv6_accept_ra`) remembers its neighbour and takes nothing.
pub fn on_ra_in(
    net_ns_id: u64,
    iface: &str,
    src_addr: [u8; 16],
    body: &[u8],
    now_ns: u64,
) -> Option<RaInfo> {
    take(net_ns_id, iface, src_addr, body, now_ns, false)
}

/// [`on_ra_in`], and with `slaac` the addresses that the device makes from the prefixes.
pub(crate) fn take(
    net_ns_id: u64,
    iface: &str,
    src_addr: [u8; 16],
    body: &[u8],
    now_ns: u64,
    slaac: bool,
) -> Option<RaInfo> {
    // RFC 4861 §6.1.2: ICMP Code must be 0, and the source must be a
    // link-local address — routers are identified by their link-local
    // address, and anything else is either off-link or forged.
    if body.len() < 16 || body[0] != ICMPV6_ROUTER_ADVERTISEMENT || body[1] != 0 {
        return None;
    }
    if !ndp::is_link_local(&src_addr) {
        return None;
    }
    // `ndisc_parse_options`: a message with an option that does not end within it, or has
    // the length 0, says nothing.
    let whole: usize = iter_nd_options(&body[16..])
        .map(|opt| opt.data.len() + 2)
        .sum();
    if whole != body.len() - 16 {
        return None;
    }
    let sll = ndp::lladdr_option(&body[16..], ND_OPT_SOURCE_LINK_LAYER_ADDR).ok()?;
    let listens = sysctl::accept_ra(iface);
    let mut changed = false;
    if listens {
        changed = conf::heard_router(net_ns_id, iface, body[5] & 0xc0);
        default_router(net_ns_id, iface, src_addr, body, now_ns);
        let (reachable, retrans) = (word(body, 8)?, word(body, 12)?);
        changed |= conf::set_neighbour_times(net_ns_id, iface, reachable, retrans);
    }
    if let Some(lladdr) = sll {
        ndp::heard_router(net_ns_id, iface, src_addr, lladdr);
    }
    if !listens {
        return None;
    }
    let mut info = RaInfo {
        router_lifetime_s: u16::from_be_bytes([body[6], body[7]]),
        managed_flag: body[5] & pkt_ipv6::RA_FLAG_MANAGED != 0,
        other_flag: body[5] & pkt_ipv6::RA_FLAG_OTHER_CONFIG != 0,
        prefixes: Vec::new(),
        rdnss: Vec::new(),
        mtu: None,
        sllao: sll.is_some(),
    };
    if route_info::takes_any(net_ns_id, iface, &src_addr) {
        for opt in iter_nd_options(&body[16..]) {
            if opt.typ == route_info::ND_OPT_ROUTE_INFO {
                let _ = route_info::received(net_ns_id, iface, src_addr, opt.data, now_ns);
            }
        }
    }
    let takes_prefixes = device_in(net_ns_id, iface, Key::AcceptRaPinfo) != 0;
    let slaac = (slaac && device_in(net_ns_id, iface, Key::Autoconf) != 0).then(|| {
        let mac = crate::iface::lookup_in(net_ns_id, iface).map_or([0; 6], |dev| dev.mac);
        let optimistic = info.sllao && addrs::optimistic_flag(net_ns_id, iface) != 0;
        (mac, SlaacConfig { optimistic })
    });
    for opt in iter_nd_options(&body[16..]) {
        match opt.typ {
            ND_OPT_PREFIX_INFORMATION if takes_prefixes => {
                info.prefixes
                    .extend(prefix(net_ns_id, iface, opt.data, now_ns, slaac));
            }
            // RFC 4861 §4.6.4.
            pkt_ipv6::ND_OPT_MTU => info.mtu = info.mtu.or(word(opt.data, 2)),
            // RDNSS option (RFC 8106 §5.1, IANA type 25). Body:
            // 2 bytes reserved, 4 bytes lifetime, then N×16-byte
            // addresses.
            25 if opt.data.len() >= 6 => {
                let servers = opt.data[6..].chunks_exact(16);
                info.rdnss
                    .extend(servers.filter_map(|server| server.first_chunk::<16>()));
            }
            _ => {}
        }
    }
    if let Some(mtu) = info.mtu {
        if device_in(net_ns_id, iface, Key::AcceptRaMtu) != 0 {
            changed |= conf::set_router_mtu(net_ns_id, iface, src_addr, mtu);
        }
    }
    for opt in iter_nd_options(&body[16..]) {
        nduseropt::notify(net_ns_id, iface, &src_addr, &opt);
    }
    if changed {
        inet6_link::notify(net_ns_id, iface);
    }
    Some(info)
}

/// The default route through the sender, and the hop limit that packets start with.
fn default_router(net_ns_id: u64, iface: &str, router: [u8; 16], body: &[u8], now_ns: u64) {
    let conf = |key| device_in(net_ns_id, iface, key);
    let lifetime_s = u16::from_be_bytes([body[6], body[7]]);
    if conf(Key::AcceptRaDefrtr) == 0
        || (lifetime_s != 0 && i32::from(lifetime_s) < conf(Key::AcceptRaMinLft))
    {
        return;
    }
    // "Do not accept RA with source-addr found on local machine unless
    // accept_ra_from_local is set to true."
    if conf(Key::AcceptRaFromLocal) == 0 && addrs::has_in_use(net_ns_id, iface, &router) {
        return;
    }
    if lifetime_s > 0 {
        // The reserved value 10 is medium (`ICMPV6_ROUTER_PREF_INVALID`).
        let pref = match (body[5] >> 3) & 3 {
            2 => route::PREF_MEDIUM,
            _ if conf(Key::AcceptRaRtrPref) == 0 => route::PREF_MEDIUM,
            pref => pref,
        };
        let deadline_ns = now_ns.saturating_add(u64::from(lifetime_s) * SECOND_NS);
        let learned = route::learn_in(
            net_ns_id,
            Route {
                prefix: [0u8; 16],
                prefix_len: 0,
                gateway: Some(router),
                iface: String::from(iface),
                metric: conf(Key::RaDefrtrMetric) as u32,
                valid_deadline_ns: deadline_ns,
                // `rt6_add_dflt_router`: RTPROT_RA, RTF_PREF(pref).
                protocol: route::RTPROT_RA,
                pref,
            },
        );
        if !learned {
            return;
        }
        route::has_default_router(net_ns_id);
        ndp::router_upsert_in(
            net_ns_id,
            ndp::DefaultRouter {
                iface: String::from(iface),
                addr: router,
                deadline_ns,
            },
        );
    } else {
        // RFC 4861 §6.3.4: it is a default router no longer.
        ndp::router_remove_in(net_ns_id, iface, &router);
        route::forget_learned_in(
            net_ns_id,
            &[0u8; 16],
            0,
            iface,
            Some(router),
            Told6::withdrawn(),
        );
    }
    let hops = i32::from(body[4]);
    let least = conf(Key::AcceptRaMinHopLimit);
    if hops != 0 && least < 256 && least <= hops {
        sysctl::set_device_in(net_ns_id, iface, Key::HopLimit, hops);
    }
}

/// `addrconf_prefix_rcv` for the option `data`: the prefix is on the link for as long as
/// it is valid, and with `slaac` the device, whose hardware address that has, takes an
/// address in it. The listeners are told of the prefix after that, unless the device can
/// have no such address. Returns it for the addresses that the device makes from it.
fn prefix(
    net_ns_id: u64,
    iface: &str,
    data: &[u8],
    now_ns: u64,
    slaac: Option<([u8; 6], SlaacConfig)>,
) -> Option<RaPrefix> {
    /// RFC 9762: each host is to ask for a prefix of its own.
    const PREFERS_PD: u8 = 0x10;
    let (mut pio, flags) = RaPrefix::parse(data)?;
    let valid_s = pio.valid_lifetime_s;
    let least = device_in(net_ns_id, iface, Key::AcceptRaMinLft);
    if valid_s != 0 && i64::from(valid_s) < i64::from(least) {
        return None;
    }
    if !pio.usable() {
        return Some(pio);
    }
    if pio.on_link && valid_s > 0 {
        route::learn_in(
            net_ns_id,
            Route {
                prefix: pio.prefix,
                prefix_len: pio.prefix_len,
                gateway: None,
                iface: String::from(iface),
                metric: 256,
                valid_deadline_ns: match valid_s {
                    // For ever.
                    u32::MAX => 0,
                    s => now_ns.saturating_add(u64::from(s) * SECOND_NS),
                },
                // `addrconf_prefix_route`: RTPROT_KERNEL.
                protocol: route::RTPROT_KERNEL,
                pref: route::PREF_MEDIUM,
            },
        );
    } else if pio.on_link {
        route::forget_learned_in(
            net_ns_id,
            &pio.prefix,
            pio.prefix_len,
            iface,
            None,
            Told6::withdrawn(),
        );
    }
    let told = pio.clone();
    if flags & PREFERS_PD != 0 && device_in(net_ns_id, iface, Key::RaHonorPioPflag) != 0 {
        pio.autonomous = false;
    }
    if let Some((mac, cfg)) = slaac.filter(|_| pio.autonomous) {
        if super::slaac::take_prefix(net_ns_id, iface, mac, &pio, cfg, now_ns).is_err() {
            return Some(pio);
        }
    }
    inet6_link::notify_prefix(net_ns_id, iface, &told);
    Some(pio)
}
