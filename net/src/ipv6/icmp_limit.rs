// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What `net.ipv6.icmp.*` says of the messages that this host sends (`icmpv6_xrlim_allow`,
//! `icmpv6_echo_reply`, net/ipv6/icmp.c, and `inet_peer_xrlim_allow`,
//! net/ipv4/inetpeer.c of v7.4).

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::sysctl::ipv6_net::{self as sysctl, NetKey};
use narf_scheduler::narf_time::monotonic_ns;

use super::exception::ExceptionTable;
use super::{addrs, anycast, mib};
use crate::icmp_limit;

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

/// `icmpv6_global_allow`, `icmpv6_xrlim_allow`: whether a message of type `kind` about a
/// packet that came in on `iface` may go to `destination` now, for those types that
/// `net.ipv6.icmp.ratemask` names. The host has a limit for all of them
/// ([`crate::icmp_limit`]), and
/// `net.ipv6.icmp.ratelimit` is the time between two to one destination. A message that its
/// destination has had enough of takes nothing from what the others may hear.
pub(crate) fn allows(net_ns_id: u64, iface: &str, kind: u8, destination: &[u8; 16]) -> bool {
    // Nothing is limited that is about a packet out of `lo`.
    if iface == "lo" || !sysctl::is_rate_limited(net_ns_id, kind) {
        return true;
    }
    if !icmp_limit::host_allows(net_ns_id) {
        return false;
    }
    let own = *destination == addrs::LOOPBACK || addrs::is_local_in(net_ns_id, destination);
    let ms = u64::try_from(sysctl::get(net_ns_id, NetKey::IcmpRatelimit)).unwrap_or(0);
    let wait_ns = ms * 1_000_000;
    let key = (net_ns_id, *destination);
    if own || wait_ns == 0 || peer_allows(key, wait_ns, monotonic_ns()) {
        icmp_limit::consume(net_ns_id);
        return true;
    }
    mib::of(net_ns_id, iface).limited();
    false
}

/// `ndisc_send_redirect`, `ip6_forward`: a second of the time of `addr` for a Redirect
/// about it, or to it.
pub(super) fn allows_redirect(net_ns_id: u64, addr: &[u8; 16]) -> bool {
    peer_allows((net_ns_id, *addr), 1_000_000_000, monotonic_ns())
}

/// `inet_peer_xrlim_allow`.
pub(crate) fn peer_allows(key: (u64, [u8; 16]), wait_ns: u64, now_ns: u64) -> bool {
    peer_pays(key, wait_ns, BURST * wait_ns, now_ns)
}

/// Whether the destination `key` has saved the time `wait_ns`, which it then gives, with
/// `most` as the most that it saves.
pub(crate) fn peer_pays(key: (u64, [u8; 16]), wait_ns: u64, most: u64, now_ns: u64) -> bool {
    let mut peers = PEERS.lock();
    let Some(peer) = peers.get_mut(&key) else {
        let left = most.checked_sub(wait_ns);
        let peer = Peer {
            tokens_ns: left.unwrap_or(most),
            last_ns: now_ns,
        };
        peers.insert(key, peer);
        return left.is_some();
    };
    let saved = now_ns.saturating_sub(peer.last_ns);
    peer.last_ns = now_ns;
    peer.tokens_ns = peer.tokens_ns.saturating_add(saved).min(most);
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
pub(crate) fn may_hear_errors(net_ns_id: u64, iface: &str, destination: &[u8; 16]) -> bool {
    sysctl::is_on(net_ns_id, NetKey::IcmpErrorAnycastAsUnicast)
        || !anycast::is_shared(net_ns_id, iface, destination)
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
    // `ipv6_unicast_destination`, `ipv6_anycast_destination`.
    let own = *to == addrs::LOOPBACK || addrs::is_local_in(net_ns_id, to);
    let (group, anycast) = (to[0] == 0xff, !own && anycast::is_for(net_ns_id, iface, to));
    if is(NetKey::IcmpEchoIgnoreAll)
        || (group && is(NetKey::IcmpEchoIgnoreMulticast))
        || (anycast && is(NetKey::IcmpEchoIgnoreAnycast))
    {
        return None;
    }
    if (own && !group) || (anycast && is(NetKey::AnycastSrcEchoReply)) {
        return Some(*to);
    }
    addrs::source_for(net_ns_id, iface, from)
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
