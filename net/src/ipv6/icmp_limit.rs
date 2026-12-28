// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What `net.ipv6.icmp.*` says of the messages that this host sends (`icmpv6_xrlim_allow`,
//! `icmpv6_echo_reply`, net/ipv6/icmp.c, and `inet_peer_xrlim_allow`,
//! net/ipv4/inetpeer.c of v6.17).

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::sysctl::ipv6_net::{self as sysctl, NetKey};
use narf_scheduler::narf_time::monotonic_ns;

use super::exception::ExceptionTable;
use super::{addrs, route};

/// `XRLIM_BURST_FACTOR`: so many messages one after another.
const BURST: u64 = 6;

/// `struct inet_peer`: the time that a destination has saved for messages, and when that
/// was last looked at.
#[derive(Clone, Copy, Debug)]
struct Peer {
    tokens_ns: u64,
    last_ns: u64,
}

/// By namespace and destination. A new one takes the place of the oldest of its
/// namespace once there are many.
static PEERS: IrqSafeSpinLock<ExceptionTable<Peer>> = IrqSafeSpinLock::new(ExceptionTable::new());

/// `icmpv6_xrlim_allow`: whether a message of type `kind` may go to `destination` now.
/// `net.ipv6.icmp.ratelimit` is the time between two to one destination, less where the
/// route is one for many, and `ratemask` says which messages it is for.
pub(crate) fn allows(net_ns_id: u64, kind: u8, destination: &[u8; 16]) -> bool {
    // Out of `lo` nothing is limited.
    let own = *destination == addrs::LOOPBACK || addrs::is_local_in(net_ns_id, destination);
    if own || !sysctl::is_rate_limited(net_ns_id, kind) {
        return true;
    }
    let ms = u64::try_from(sysctl::get(net_ns_id, NetKey::IcmpRatelimit)).unwrap_or(0);
    let plen = route::prefix_towards(net_ns_id, destination).map_or(128, |(_, plen, _)| plen);
    // "Give more bandwidth to wider prefixes."
    let wait_ns = (ms * 1_000_000) >> ((128 - u32::from(plen.min(128))) >> 5);
    wait_ns == 0 || peer_allows((net_ns_id, *destination), wait_ns, monotonic_ns())
}

/// `ndisc_send_redirect`, `ip6_forward`: a second of the time of `addr` for a Redirect
/// about it, or to it.
pub(super) fn allows_redirect(net_ns_id: u64, addr: &[u8; 16]) -> bool {
    peer_allows((net_ns_id, *addr), 1_000_000_000, monotonic_ns())
}

/// `inet_peer_xrlim_allow`.
fn peer_allows(key: (u64, [u8; 16]), wait_ns: u64, now_ns: u64) -> bool {
    let most = BURST * wait_ns;
    let mut peers = PEERS.lock();
    let Some(peer) = peers.get_mut(&key) else {
        let peer = Peer {
            tokens_ns: most - wait_ns,
            last_ns: now_ns,
        };
        peers.insert(key, peer);
        return true;
    };
    let saved = now_ns.saturating_sub(peer.last_ns);
    peer.last_ns = now_ns;
    if saved != 0 {
        peer.tokens_ns = peer.tokens_ns.saturating_add(saved).min(most);
    }
    if peer.tokens_ns < wait_ns {
        return false;
    }
    peer.tokens_ns -= wait_ns;
    true
}

pub(super) fn remove_namespace(net_ns_id: u64) {
    PEERS.lock().retain(|(ns, _), _| *ns != net_ns_id);
}

/// `icmpv6_route_lookup`: whether an error may go to `destination`, the source of the
/// packet that it is about. Nobody sends from an anycast address, such as that of the
/// routers of a prefix (`ipv6_anycast_destination`), unless `error_anycast_as_unicast`
/// says so.
pub(crate) fn may_hear_errors(net_ns_id: u64, destination: &[u8; 16]) -> bool {
    if sysctl::is_on(net_ns_id, NetKey::IcmpErrorAnycastAsUnicast) {
        return true;
    }
    let of_routers = route::prefix_towards(net_ns_id, destination)
        .is_some_and(|(prefix, plen, gateway)| plen < 127 && !gateway && prefix == *destination);
    !of_routers
}

/// Whether `addr`, which this host takes packets for, is an anycast address: no group
/// and none of its own.
fn is_anycast(net_ns_id: u64, addr: &[u8; 16]) -> bool {
    addr[0] != 0xff && *addr != addrs::LOOPBACK && !addrs::is_local_in(net_ns_id, addr)
}

/// `icmpv6_echo_reply`: from where the echo request to `to`, which came in on `iface` from
/// `from`, is answered. `None` where the keys have it ignored.
pub(crate) fn echo_source(
    net_ns_id: u64,
    iface: &str,
    from: &[u8; 16],
    to: &[u8; 16],
) -> Option<[u8; 16]> {
    let is = |key| sysctl::is_on(net_ns_id, key);
    let (group, anycast) = (to[0] == 0xff, is_anycast(net_ns_id, to));
    if is(NetKey::IcmpEchoIgnoreAll)
        || (group && is(NetKey::IcmpEchoIgnoreMulticast))
        || (anycast && is(NetKey::IcmpEchoIgnoreAnycast))
    {
        return None;
    }
    if group || (anycast && !is(NetKey::AnycastSrcEchoReply)) {
        return addrs::source_for(net_ns_id, iface, from);
    }
    Some(*to)
}

#[doc(hidden)]
pub(crate) fn __reset_for_test() {
    PEERS.lock().clear();
}

/// `inet_peer_xrlim_allow`: six messages at once, then one for each `ratelimit`.
#[cfg(any(test, feature = "kernel-test"))]
fn a_destination_gets_six_errors_at_once() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    const KEY: (u64, [u8; 16]) = (0x7636_0015, [0x20; 16]);
    const SECOND: u64 = 1_000_000_000;
    let start = 100 * SECOND;
    let now = (0..7).filter(|_| peer_allows(KEY, SECOND, start)).count();
    let next = peer_allows(KEY, SECOND, start + SECOND);
    let early = peer_allows(KEY, SECOND, start + SECOND + SECOND / 2);
    let much_later = (0..9)
        .filter(|_| peer_allows(KEY, SECOND, start + 90 * SECOND))
        .count();
    remove_namespace(KEY.0);
    if now != 6 || much_later != 6 {
        return TestResult::Fail("a burst is not six messages");
    }
    if !next || early {
        return TestResult::Fail("a message does not take ratelimit to earn");
    }
    TestResult::Pass
}
#[cfg(any(test, feature = "kernel-test"))]
narf_kernel_test::kernel_test_in!("net/ipv6_net", a_destination_gets_six_errors_at_once);
