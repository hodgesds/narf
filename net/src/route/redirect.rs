// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md (`net/ipv4/route.c`).

//! What a gateway says of a better one for a destination (ICMP Redirect;
//! `__ip_do_redirect`, `update_or_create_fnhe` and `find_exception`, net/ipv4/route.c of
//! Linux v7.4): a packet to that destination that a route sends to the first gateway goes to
//! the other one, until `ip_rt_gc_timeout`, or until the route goes. Whoever reads the
//! message has found the socket whose packet it is about.

use core::sync::atomic::{AtomicUsize, Ordering};

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::sysctl::ipv4_conf::{self as conf, Key};
use narf_lib::sysctl::route4;
use narf_lib::tcb_arena::TcbString;
use narf_scheduler::narf_time::monotonic_ns;

use super::{Flow4, Gateway};
use crate::arp_cache::{self, ArpState};
use crate::iface;
use crate::ifaddr::{iface_addrs, IfaceAddr};
use crate::ipv4::Ipv4Addr;
use crate::ipv6::exception::ExceptionTable;
use crate::nexthop::Gone;

/// `net.ipv4.route.gc_timeout`.
fn lasts_ns() -> u64 {
    let ms = route4::get(route4::Key::GcTimeout);
    u64::try_from(ms).unwrap_or(0) * 1_000_000
}

/// `ipv4_sysctl_rtcache_flush`, which `net.ipv4.route.flush` asks for.
pub(crate) fn flush(net_ns_id: u64) {
    forget(Some(net_ns_id), None, None);
    super::cache_flush(net_ns_id);
}

/// `struct fib_nh_exception`, with the next hop that it belongs to.
#[derive(Debug)]
struct Learned {
    iface: TcbString,
    /// The gateway of the route.
    via: [u8; 4],
    /// The one that is taken instead.
    gateway: [u8; 4],
    until_ns: u64,
}

/// By the destination, as an IPv4-mapped address. A namespace has room for a fixed number,
/// and a new one takes the place of the oldest.
static LEARNED: IrqSafeSpinLock<ExceptionTable<Learned>> =
    IrqSafeSpinLock::new(ExceptionTable::new());

/// How many [`LEARNED`] has: a packet asks for nothing while there is none.
static HELD: AtomicUsize = AtomicUsize::new(0);

fn place(net_ns_id: u64, dst: Ipv4Addr) -> (u64, [u8; 16]) {
    let [a, b, c, d] = dst.0;
    let mapped = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, a, b, c, d];
    (net_ns_id, mapped)
}

/// Change the table and count what it has.
fn change<T>(f: impl FnOnce(&mut ExceptionTable<Learned>) -> T) -> T {
    let mut table = LEARNED.lock();
    let answer = f(&mut table);
    HELD.store(table.len(), Ordering::Release);
    answer
}

/// `find_exception`: the gateway for `dst` in place of `via`, the next hop out of `iface`.
pub(super) fn instead_of(
    net_ns_id: u64,
    dst: Ipv4Addr,
    iface: &str,
    via: Ipv4Addr,
) -> Option<Ipv4Addr> {
    if HELD.load(Ordering::Acquire) == 0 {
        return None;
    }
    let key = place(net_ns_id, dst);
    {
        let mut table = LEARNED.lock();
        let known = table.get_mut(&key)?;
        if known.until_ns > monotonic_ns() {
            let is_it = known.iface.as_str() == iface && known.via == via.0;
            return is_it.then_some(Ipv4Addr(known.gateway));
        }
    }
    change(|table| table.remove(&key));
    // `ip_del_fnhe`: whoever still goes by it looks again.
    super::cache_flush(net_ns_id);
    None
}

/// The routes of `net_ns_id` out of `iface` through `via`, or through any gateway, are gone,
/// and what is known of their next hop with them.
pub(super) fn forget(net_ns_id: Option<u64>, iface: Option<&str>, via: Option<Gateway>) {
    if HELD.load(Ordering::Acquire) == 0 {
        return;
    }
    change(|table| {
        table.retain(|(ns, _), known| {
            net_ns_id.is_some_and(|gone| gone != *ns)
                || iface.is_some_and(|gone| gone != known.iface.as_str())
                || via.is_some_and(|gone| gone.v4() != Some(known.via))
        });
    });
}

/// [`forget`] for the next hops in `gone`, which some objects of `net_ns_id` had.
pub(crate) fn forget_ways(net_ns_id: u64, gone: &Gone) {
    if HELD.load(Ordering::Acquire) == 0 {
        return;
    }
    change(|table| {
        table.retain(|(ns, _), known| *ns != net_ns_id || !gone.has(&known.iface, &known.via));
    });
}

/// A Redirect that has come in.
#[derive(Clone, Copy, Debug)]
pub struct Redirect<'a> {
    /// The device that it came to.
    pub dev: &'a str,
    pub code: u8,
    /// Who says it.
    pub from: [u8; 4],
    /// The gateway to take.
    pub gateway: [u8; 4],
}

/// `IN_DEV_RX_REDIRECTS`: a host takes redirects where one of the settings is on, a router
/// where both are.
fn takes_redirects(dev: &str) -> bool {
    if narf_lib::sysctl::ipv4::device_forwarding(dev) {
        conf::everywhere(dev, Key::AcceptRedirects)
    } else {
        conf::either(dev, Key::AcceptRedirects)
    }
}

/// `ip_fib_check_default`: whether a route out of `dev` goes by `gateway`.
fn is_a_gateway(net_ns_id: u64, dev: &str, gateway: [u8; 4]) -> bool {
    let routes = super::route_list_in(net_ns_id);
    let mut out = routes.iter().filter(|route| route.iface == dev);
    out.any(|route| route.gateway == Some(gateway.into()))
}

/// Whether the gateway of `said` is one that a node on the link of its device may name.
fn is_acceptable(net_ns_id: u64, said: &Redirect<'_>) -> bool {
    let (dev, new, old) = (said.dev, said.gateway, said.from);
    if new == old
        || !takes_redirects(dev)
        || new[0] & 0xf0 == 0xe0
        || new == [0xff; 4]
        || new[0] == 0
    {
        return false;
    }
    if conf::either(dev, Key::SharedMedia) {
        // `inet_addr_type` is RTN_UNICAST.
        return !iface::is_local_addr_in(net_ns_id, new) && !iface::is_broadcast_in(net_ns_id, new);
    }
    // `inet_addr_onlink`.
    let both = |a: &IfaceAddr| a.covers(Ipv4Addr(new)) && a.covers(Ipv4Addr(old));
    iface_addrs(dev).iter().any(both)
        && (!conf::either(dev, Key::SecureRedirects) || is_a_gateway(net_ns_id, dev, new))
}

/// `__ip_do_redirect` for the packets of `flow`, one of which has made a gateway say `said`.
/// Returns the gateway that they go by from now on if that is another one.
pub(crate) fn heard(flow: &Flow4<'_>, said: &Redirect<'_>) -> Option<[u8; 4]> {
    // ICMP_REDIR_NET to ICMP_REDIR_HOSTTOS.
    if said.code & 7 > 3 {
        return None;
    }
    let net_ns_id = flow.net_ns_id;
    let route = super::fib_lookup(flow).ok()?.route;
    let (iface, via) = (route.iface, route.gateway?.v4()?);
    // The gateway that packets go to may be one that was learned before.
    let better = instead_of(net_ns_id, flow.dst, &iface, Ipv4Addr(via));
    if better.map_or(via, |ip| ip.0) != said.from {
        return None;
    }
    if !is_acceptable(net_ns_id, said) {
        crate::ip_local::redirect_ignored(said, flow.src.0, flow.dst.0);
        return None;
    }
    let state = arp_cache::entry_state(&iface, said.gateway);
    let answers = matches!(
        state,
        Some(ArpState::Reachable | ArpState::Stale | ArpState::Delay | ArpState::Probe)
    );
    if !answers {
        // It has to be there first. The next message finds it.
        let _ = crate::tcp_stack::neigh_start_on(net_ns_id, &iface, said.gateway);
        return None;
    }
    let learned = Learned {
        iface: TcbString::from(iface.as_str()),
        via,
        gateway: said.gateway,
        until_ns: monotonic_ns().saturating_add(lasts_ns()),
    };
    let key = place(net_ns_id, flow.dst);
    change(|table| table.insert(key, learned));
    // `update_or_create_fnhe`: every connection to the destination goes by it.
    super::cache_flush(net_ns_id);
    Some(said.gateway)
}

/// `ipv4_redirect`, `ipv4_sk_redirect`: the same for the datagram whose header `quoted`
/// begins with, which a socket of this host has sent.
pub(crate) fn heard_of_datagram(net_ns_id: u64, quoted: &[u8], said: &Redirect<'_>) {
    let address =
        |at: usize| Ipv4Addr([quoted[at], quoted[at + 1], quoted[at + 2], quoted[at + 3]]);
    let src = address(12);
    // `__ip_route_output_key`: this host sends from its own addresses alone.
    if !iface::is_local_addr_in(net_ns_id, src.0) {
        return;
    }
    let flow = Flow4 {
        src,
        tos: quoted[1],
        proto: quoted[9],
        ..Flow4::to(net_ns_id, address(16))
    };
    let _ = heard(&flow, said);
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use alloc::vec::Vec;

    use narf_kernel_test::{kernel_test_in, TestResult};
    use narf_lib::sysctl::ipv4_conf::{set_device, Key};

    use narf_lib::sysctl::route4;

    use super::{forget, heard, Flow4, Ipv4Addr, Redirect};
    use crate::route::route_output;
    use crate::{arp_cache, iface};

    const NET: u64 = 0x7636_00d1;
    const DEV: &str = "redir4-a";
    const HOST: [u8; 4] = [10, 81, 0, 1];
    const OLD: [u8; 4] = [10, 81, 0, 254];
    const NEW: [u8; 4] = [10, 81, 0, 253];
    const DST: [u8; 4] = [203, 0, 113, 7];
    const BESIDE: [u8; 4] = [203, 0, 113, 8];
    const MAC: [u8; 6] = [2, 0, 0, 0, 0x81, 1];

    fn flow(dst: [u8; 4]) -> Flow4<'static> {
        Flow4 {
            src: Ipv4Addr(HOST),
            ..Flow4::to(NET, Ipv4Addr(dst))
        }
    }

    fn gateway_of(dst: [u8; 4]) -> Option<[u8; 4]> {
        route_output(&flow(dst)).ok()?.gateway?.v4()
    }

    fn says(from: [u8; 4], gateway: [u8; 4]) -> bool {
        let said = Redirect {
            dev: DEV,
            code: 1,
            from,
            gateway,
        };
        heard(&flow(DST), &said).is_some()
    }

    fn run() -> Result<(), &'static str> {
        let set = |key, v| set_device(DEV, key, v);
        if says(OLD, NEW) || gateway_of(DST) != Some(OLD) {
            return Err("a gateway that has not answered yet is taken");
        }
        arp_cache::insert(DEV, NEW, [2, 0, 0, 0, 0x81, 9]);
        if says(NEW, OLD) || says(OLD, HOST) || says(OLD, [224, 0, 0, 1]) || says(OLD, OLD) {
            return Err("a redirect of who is not the gateway, or to no host, is taken");
        }
        let _ = narf_lib::sysctl::ipv4_conf::write(
            NET,
            narf_lib::sysctl::ipv4_conf::Target::All,
            Key::AcceptRedirects,
            0,
        );
        set(Key::Forwarding, 0);
        set(Key::AcceptRedirects, 0);
        if says(OLD, NEW) {
            return Err("accept_redirects has no effect");
        }
        set(Key::AcceptRedirects, 1);
        set(Key::Forwarding, 1);
        if says(OLD, NEW) {
            return Err("a router takes a redirect that is not allowed for all");
        }
        set(Key::Forwarding, 0);
        let _ = narf_lib::sysctl::ipv4_conf::write(
            NET,
            narf_lib::sysctl::ipv4_conf::Target::All,
            Key::SharedMedia,
            0,
        );
        set(Key::SharedMedia, 0);
        if says(OLD, NEW) {
            return Err("secure_redirects has no effect");
        }
        set(Key::SharedMedia, 1);
        if !says(OLD, NEW) || gateway_of(DST) != Some(NEW) || gateway_of(BESIDE) != Some(OLD) {
            return Err("the redirect is not for its destination alone");
        }
        forget(Some(NET), Some(DEV), Some(OLD.into()));
        if gateway_of(DST) != Some(OLD) {
            return Err("what was learned outlives the route");
        }
        let learned = says(OLD, NEW) && gateway_of(DST) == Some(NEW);
        route4::flush(NET);
        if !learned || gateway_of(DST) != Some(OLD) {
            return Err("net.ipv4.route.flush leaves what was learned");
        }
        route4::set(route4::Key::GcTimeout, 0);
        let taken = says(OLD, NEW);
        let ended = gateway_of(DST) == Some(OLD);
        route4::__reset_for_test();
        if !taken || !ended {
            return Err("a learned gateway outlasts gc_timeout");
        }
        Ok(())
    }

    fn redirects_are_for_one_destination() -> TestResult {
        crate::create_network_namespace(NET);
        let sent: fn(&[u8], crate::TxMeta) -> Result<(), ()> = |_, _| Ok(());
        iface::register(DEV, MAC, sent);
        iface::set_net_ns(DEV, NET);
        iface::set_link_state(DEV, true);
        iface::add_addr(DEV, HOST, 24);
        iface::set_gateway(DEV, OLD);
        let outcome = run();
        iface::unregister(DEV);
        crate::release_network_namespace(NET);
        match outcome {
            Ok(()) => TestResult::Pass,
            Err(why) => TestResult::Fail(why),
        }
    }
    kernel_test_in!("net/route", redirects_are_for_one_destination);

    /// `icmp_redirect`: the message has to be about a datagram that a socket has sent.
    fn a_redirect_is_about_a_datagram_of_a_socket() -> TestResult {
        use crate::udp_sock::{udp_bind, udp_close, SocketAddrV4, UdpOptions};
        const DEV0: &str = "redir4-b";
        const SRC: [u8; 4] = [10, 82, 0, 1];
        const GW: [u8; 4] = [10, 82, 0, 254];
        const BETTER: [u8; 4] = [10, 82, 0, 253];
        const PORT: u16 = 38_201;
        let sent: fn(&[u8], crate::TxMeta) -> Result<(), ()> = |_, _| Ok(());
        iface::register(DEV0, MAC, sent);
        iface::set_link_state(DEV0, true);
        iface::add_addr(DEV0, SRC, 24);
        set_device(DEV0, Key::Forwarding, 0);
        set_device(DEV0, Key::AcceptRedirects, 1);
        set_device(DEV0, Key::SharedMedia, 1);
        let dst = Ipv4Addr([198, 51, 100, 77]);
        crate::route::route_add(crate::route::Route {
            net_ns_id: 0,
            dst: crate::route::Ipv4Net {
                addr: dst,
                prefix_len: 32,
            },
            gateway: Some(GW.into()),
            iface: DEV0.into(),
            src_hint: None,
            metric: 0,
            scope: crate::route::Scope::Universe,
            table: crate::route::TABLE_MAIN,
            protocol: 4,
        });
        arp_cache::insert(DEV0, BETTER, [2, 0, 0, 0, 0x82, 9]);
        let mut message: Vec<u8> = alloc::vec![5, 1, 0, 0];
        message.extend_from_slice(&BETTER);
        let mut quoted = [0u8; 28];
        quoted[0] = 0x45;
        quoted[3] = 28;
        quoted[8] = 64;
        quoted[9] = 17;
        quoted[12..16].copy_from_slice(&SRC);
        quoted[16..20].copy_from_slice(&dst.0);
        quoted[20..22].copy_from_slice(&PORT.to_be_bytes());
        quoted[22..24].copy_from_slice(&9u16.to_be_bytes());
        message.extend_from_slice(&quoted);
        let ifindex = iface::ifindex_of(DEV0).unwrap_or(0);
        let hear = || {
            crate::icmp_sock::deliver_error_in(0, ifindex, GW, 5, 1, &message);
            let way = route_output(&Flow4::to(0, dst)).ok();
            way.and_then(|way| way.gateway?.v4())
        };
        let nobody = hear();
        let sock = udp_bind(SocketAddrV4::new([0; 4], PORT), UdpOptions::default());
        let somebody = hear();
        if let Ok(sock) = &sock {
            udp_close(sock);
        }
        iface::unregister(DEV0);
        if nobody != Some(GW) {
            return TestResult::Fail("a redirect about no socket is taken");
        }
        if sock.is_err() || somebody != Some(BETTER) {
            return TestResult::Fail("a redirect about a socket's datagram is not taken");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/route", a_redirect_is_about_a_datagram_of_a_socket);
}
