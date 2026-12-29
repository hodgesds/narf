// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! How many ICMP errors a network namespace sends (`icmpv4_global_allow`,
//! `icmpv4_xrlim_allow`, net/ipv4/icmp.c, and `inet_peer_xrlim_allow`, net/ipv4/inetpeer.c,
//! of v7.4): so many for each second whomever they are for, and then one for each
//! `net.ipv4.icmp_ratelimit` to one destination, of which it gets six at once.

use core::sync::atomic::Ordering;

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::sysctl::ipv4::ICMP_RATELIMIT;
use narf_scheduler::narf_time::monotonic_ns;

use crate::ipv6::exception::ExceptionTable;
use crate::per_net::PerNet;

const SECOND_NS: u64 = 1_000_000_000;
/// `sysctl_icmp_msgs_per_sec`, `sysctl_icmp_msgs_burst`.
const PER_SECOND: u64 = 10_000;
const AT_ONCE: i64 = 10_000;
/// `XRLIM_BURST_FACTOR`: so many messages to one destination one after another.
const BURST: u64 = 6;

/// `icmp_global_credit`, `icmp_global_stamp`: how many messages may go before the time is
/// looked at again, below 0 after more than were allowed, and when it was.
#[derive(Clone, Copy, Debug, Default)]
struct Bucket {
    credit: i64,
    stamp_ns: Option<u64>,
}

impl Bucket {
    /// `icmp_global_allow`: whether a message may go at `now_ns`. It takes nothing
    /// ([`Self::consume`]).
    fn allows(&mut self, now_ns: u64) -> bool {
        if self.credit > 0 {
            return true;
        }
        let since = self.stamp_ns.map(|stamp| now_ns.saturating_sub(stamp));
        let passed = since.unwrap_or(SECOND_NS).min(SECOND_NS);
        if passed < SECOND_NS / 50 {
            return false;
        }
        let earned = PER_SECOND * passed / SECOND_NS;
        self.stamp_ns = Some(now_ns);
        self.credit = (self.credit + earned as i64).min(AT_ONCE);
        true
    }

    /// `icmp_global_consume`: none, one or two, at random, so that nobody learns from
    /// what is left how many messages others got.
    fn consume(&mut self, random: u32) {
        self.credit -= i64::from(random % 3);
    }
}

static BUCKETS: PerNet<Bucket> = PerNet::new(Bucket {
    credit: 0,
    stamp_ns: None,
});

/// `struct inet_peer`: the time that a destination has saved for messages, and when that
/// was last looked at.
#[derive(Clone, Copy, Debug)]
struct Peer {
    tokens_ns: u64,
    last_ns: u64,
}

/// By namespace and destination, as `::ffff:a.b.c.d`. A new one takes the place of the
/// oldest of its namespace once there are many.
static PEERS: IrqSafeSpinLock<ExceptionTable<Peer>> = IrqSafeSpinLock::new(ExceptionTable::new());

/// `inet_peer_xrlim_allow`: whether `destination` has saved the time `wait_ns`, which it then
/// gives.
fn peer_allows(net_ns_id: u64, destination: [u8; 4], wait_ns: u64, now_ns: u64) -> bool {
    let mapped = core::net::Ipv4Addr::from(destination).to_ipv6_mapped();
    let key = (net_ns_id, mapped.octets());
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
    peer.tokens_ns = peer.tokens_ns.saturating_add(saved).min(most);
    if peer.tokens_ns < wait_ns {
        return false;
    }
    peer.tokens_ns -= wait_ns;
    true
}

/// `icmpv4_global_allow`, `icmpv4_xrlim_allow`: whether a message of type `kind` with `code`
/// may go to `destination` now, for the types that `sysctl_icmp_ratemask` names. What stays
/// within the host is not limited.
pub(crate) fn allows(net_ns_id: u64, kind: u8, code: u8, destination: [u8; 4]) -> bool {
    /// `sysctl_icmp_ratemask`: Destination Unreachable, Source Quench, Time Exceeded and
    /// Parameter Problem.
    const MASK: u32 = 0x1818;
    /// `ICMP_DEST_UNREACH`, `ICMP_FRAG_NEEDED`: without it nobody would find the MTU of a path.
    const FRAG_NEEDED: (u8, u8) = (3, 4);
    if MASK.checked_shr(u32::from(kind)).unwrap_or(0) & 1 == 0
        || (kind, code) == FRAG_NEEDED
        || crate::iface::is_local_addr_in(net_ns_id, destination)
    {
        return true;
    }
    let now_ns = monotonic_ns();
    if !BUCKETS.of_mut(net_ns_id).lock().allows(now_ns) {
        return false;
    }
    let wait_ns = u64::from(ICMP_RATELIMIT.load(Ordering::Relaxed)) * 1_000_000;
    if wait_ns != 0 && !peer_allows(net_ns_id, destination, wait_ns, now_ns) {
        return false;
    }
    let mut random = [0; 4];
    crate::ip_output::get_random_bytes(&mut random);
    let buckets = BUCKETS.of_mut(net_ns_id);
    buckets.lock().consume(u32::from_ne_bytes(random));
    true
}

/// Namespace `net_ns_id` ended.
pub(crate) fn remove_namespace(net_ns_id: u64) {
    BUCKETS.remove(net_ns_id);
    PEERS.lock().retain(|(ns, _), _| *ns != net_ns_id);
}

/// No message has been sent yet, in any namespace and to anybody.
#[doc(hidden)]
pub fn __reset_for_test() {
    PEERS.lock().clear();
    BUCKETS.for_each(|bucket| *bucket = Bucket::default());
}

/// `icmp_global_allow`, `icmp_global_consume`: a burst at once, then what the time since the
/// last look earns, looked at 50 times in a second at the most.
#[cfg(any(test, feature = "kernel-test"))]
fn messages_are_earned_with_time() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let start = 100 * SECOND_NS;
    let mut bucket = Bucket::default();
    // One token for each message.
    let burst = |bucket: &mut Bucket, now_ns| {
        (0..2 * PER_SECOND)
            .take_while(|_| {
                let allows = bucket.allows(now_ns);
                if allows {
                    bucket.consume(1);
                }
                allows
            })
            .count() as i64
    };
    if burst(&mut bucket, start) != AT_ONCE {
        return TestResult::Fail("a burst is not icmp_msgs_burst messages");
    }
    if burst(&mut bucket, start + SECOND_NS / 100) != 0 {
        return TestResult::Fail("messages were earned in less than 20 ms");
    }
    if burst(&mut bucket, start + SECOND_NS / 25) != 400 {
        return TestResult::Fail("40 ms did not earn 400 messages of 10000 in a second");
    }
    if burst(&mut bucket, start + 90 * SECOND_NS) != AT_ONCE {
        return TestResult::Fail("a long time earns more than icmp_msgs_burst");
    }
    TestResult::Pass
}
#[cfg(any(test, feature = "kernel-test"))]
narf_kernel_test::kernel_test_in!("net/icmp_limit", messages_are_earned_with_time);

/// `inet_peer_xrlim_allow`, `icmpv4_mask_allow`: a destination gets six errors at once and then
/// one for each `icmp_ratelimit`, whatever another one gets. A Redirect, an extended echo reply
/// and Fragmentation Needed are not limited.
#[cfg(any(test, feature = "kernel-test"))]
fn a_destination_gets_six_errors_of_ipv4() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    const NET: u64 = 0x7636_00b2;
    let start = 100 * SECOND_NS;
    let sent = |to, now_ns| {
        (0..9)
            .filter(|_| peer_allows(NET, to, SECOND_NS, now_ns))
            .count()
    };
    let (one, other) = ([10, 0, 0, 1], [10, 0, 0, 2]);
    let at_once = (sent(one, start), sent(other, start));
    let next = sent(one, start + SECOND_NS);
    let much_later = sent(one, start + 90 * SECOND_NS);
    let free = [(5, 1), (43, 0), (3, 4)]
        .iter()
        .all(|(kind, code)| (0..9).all(|_| allows(NET, *kind, *code, one)));
    remove_namespace(NET);
    if at_once != (6, 6) {
        return TestResult::Fail("a destination does not get six errors and no more");
    }
    if (next, much_later) != (1, 6) {
        return TestResult::Fail("time does not earn an error for each icmp_ratelimit");
    }
    if !free {
        return TestResult::Fail("a message is limited that is to go");
    }
    TestResult::Pass
}
#[cfg(any(test, feature = "kernel-test"))]
narf_kernel_test::kernel_test_in!("net/icmp_limit", a_destination_gets_six_errors_of_ipv4);
