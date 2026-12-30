// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! How many ICMP messages a network namespace sends (`icmp_global_allow`,
//! `icmpv4_global_allow`, `icmpv4_xrlim_allow`, net/ipv4/icmp.c of v7.4): so many for each
//! second whomever they are for, ICMPv6 ones too (`net.ipv4.icmp_msgs_per_sec`,
//! `icmp_msgs_burst`), and then one for each `icmp_ratelimit` to one destination
//! ([`crate::ipv6::icmp_limit`] keeps count of the destinations of both).

use narf_lib::sysctl::ipv4_net::{self as sysctl, NetKey};
use narf_lib::sysctl::route4::{self, Key};
use narf_scheduler::narf_time::monotonic_ns;

use crate::ipv6::icmp_limit::{peer_allows, peer_pays};
use crate::per_net::PerNet;

const SECOND_NS: u64 = 1_000_000_000;

/// `icmp_global_credit`, `icmp_global_stamp`: how many messages may go before the time is
/// looked at again, below 0 after more than were allowed, and when it was.
#[derive(Clone, Copy, Debug, Default)]
struct Bucket {
    credit: i64,
    stamp_ns: Option<u64>,
}

impl Bucket {
    /// `icmp_global_allow`: whether a message may go at `now_ns`, with `burst` of them at
    /// once and `per_sec` in a second. It takes nothing ([`Self::consume`]).
    fn allows(&mut self, per_sec: i32, burst: i32, now_ns: u64) -> bool {
        if self.credit > 0 {
            return true;
        }
        let since = self.stamp_ns.map(|stamp| now_ns.saturating_sub(stamp));
        let passed = since.unwrap_or(SECOND_NS).min(SECOND_NS);
        if passed < SECOND_NS / 50 {
            return false;
        }
        let earned = u64::try_from(per_sec).unwrap_or(0) * passed / SECOND_NS;
        if earned == 0 {
            return false;
        }
        self.stamp_ns = Some(now_ns);
        self.credit = (self.credit + earned as i64).min(i64::from(burst));
        true
    }

    /// `icmp_global_consume`: none, one or two, at random, so that nobody learns from
    /// what is left how many messages others got.
    fn consume(&mut self, random: u32) {
        self.credit -= i64::from(random % 3);
    }
}

#[derive(Debug, Default)]
struct Net {
    bucket: Bucket,
    /// `ICMP_MIB_RATELIMITGLOBAL`, `ICMP_MIB_RATELIMITHOST`.
    refused: (u64, u64),
}

static NETS: PerNet<Net> = PerNet::new(Net {
    bucket: Bucket {
        credit: 0,
        stamp_ns: None,
    },
    refused: (0, 0),
});

/// `icmp_global_allow` for a message of either family that is limited, counted if it may not
/// go.
pub(crate) fn host_allows(net_ns_id: u64) -> bool {
    let per_sec = sysctl::get(net_ns_id, NetKey::IcmpMsgsPerSec);
    let burst = sysctl::get(net_ns_id, NetKey::IcmpMsgsBurst);
    let nets = NETS.of_mut(net_ns_id);
    let mut net = nets.lock();
    let allows = net.bucket.allows(per_sec, burst, monotonic_ns());
    if !allows {
        net.refused.0 += 1;
    }
    allows
}

/// `icmp_global_consume`.
pub(crate) fn consume(net_ns_id: u64) {
    let mut random = [0; 4];
    crate::ip_output::get_random_bytes(&mut random);
    let nets = NETS.of_mut(net_ns_id);
    nets.lock().bucket.consume(u32::from_ne_bytes(random));
}

/// What an ICMPv4 message has yet to be asked: whether its destination has had enough.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Limited(bool);

/// `icmpv4_global_allow`: whether a message of type `kind` with `code` may go, for those
/// types that `icmp_ratemask` names. `None` if the host has sent enough of them. What is about
/// a packet that came in on `lo`, as `of_lo` says, is not limited.
pub(crate) fn allows(net_ns_id: u64, kind: u8, code: u8, of_lo: bool) -> Option<Limited> {
    /// `NR_ICMP_TYPES`.
    const LAST: u8 = 18;
    const DEST_UNREACH: u8 = 3;
    const FRAG_NEEDED: u8 = 4;
    let mask = || sysctl::get(net_ns_id, NetKey::IcmpRatemask);
    // Without the last, nobody would find the MTU of a path.
    let free = of_lo
        || kind > LAST
        || (kind, code) == (DEST_UNREACH, FRAG_NEEDED)
        || mask() & (1 << kind) == 0;
    if free {
        return Some(Limited(false));
    }
    host_allows(net_ns_id).then_some(Limited(true))
}

impl Limited {
    /// `icmpv4_xrlim_allow`: whether `to`, which it leaves for by the device `egress`, may
    /// get another message.
    pub(crate) fn allows(self, net_ns_id: u64, to: [u8; 4], egress: &str) -> bool {
        if !self.0 {
            return true;
        }
        let ms = sysctl::get(net_ns_id, NetKey::IcmpRatelimit);
        let wait_ns = u64::try_from(ms).unwrap_or(0) * 1_000_000;
        let allows = wait_ns == 0
            || egress == "lo"
            || peer_allows((net_ns_id, mapped(to)), wait_ns, monotonic_ns());
        if allows {
            consume(net_ns_id);
        } else {
            NETS.of_mut(net_ns_id).lock().refused.1 += 1;
        }
        allows
    }
}

/// `::ffff:a.b.c.d`, which no packet of IPv6 is for.
fn mapped(addr: [u8; 4]) -> [u8; 16] {
    let mut mapped = [0; 16];
    mapped[10..12].fill(0xff);
    mapped[12..].copy_from_slice(&addr);
    mapped
}

/// `ip_error`: whether `sender`, whose packet has no route here, may hear of that. Each time
/// costs it `net.ipv4.route.error_cost` of the time that it has saved, which is
/// `error_burst` at most and the same as that of its other errors ([`Limited::allows`]).
pub(crate) fn may_hear_of_no_route(net_ns_id: u64, sender: [u8; 4]) -> bool {
    // As an `unsigned long`, what is below 0 is more than any time.
    let ns = |key| {
        u64::try_from(route4::get(key)).map_or(u64::MAX, |ms: u64| ms.saturating_mul(1_000_000))
    };
    let (cost, burst) = (ns(Key::ErrorCost), ns(Key::ErrorBurst));
    peer_pays((net_ns_id, mapped(sender)), cost, burst, monotonic_ns())
}

/// `OutRateLimitGlobal` and `OutRateLimitHost` of `/proc/net/snmp`.
pub fn refused_in(net_ns_id: u64) -> (u64, u64) {
    NETS.of(net_ns_id).lock().refused
}

/// Namespace `net_ns_id` ended.
pub(crate) fn remove_namespace(net_ns_id: u64) {
    NETS.remove(net_ns_id);
}

/// No message has been sent yet, in any namespace and to anybody.
#[doc(hidden)]
pub fn __reset_for_test() {
    crate::ipv6::icmp_limit::__reset_for_test();
    NETS.for_each(|net| net.bucket = Bucket::default());
}

/// `icmp_global_allow`, `icmp_global_consume`: a burst at once, then what the time since
/// the last look earns, looked at 50 times in a second at the most.
#[cfg(any(test, feature = "kernel-test"))]
fn messages_are_earned_with_time() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let start = 100 * SECOND_NS;
    let mut bucket = Bucket::default();
    // One token for each message.
    let burst = |bucket: &mut Bucket, now_ns| {
        (0..100)
            .take_while(|_| {
                let allows = bucket.allows(1000, 50, now_ns);
                if allows {
                    bucket.consume(1);
                }
                allows
            })
            .count()
    };
    if burst(&mut bucket, start) != 50 {
        return TestResult::Fail("a burst is not icmp_msgs_burst messages");
    }
    if burst(&mut bucket, start + SECOND_NS / 100) != 0 {
        return TestResult::Fail("messages were earned in less than 20 ms");
    }
    if burst(&mut bucket, start + SECOND_NS / 25) != 40 {
        return TestResult::Fail("40 ms did not earn 40 messages of 1000 in a second");
    }
    if burst(&mut bucket, start + 90 * SECOND_NS) != 50 {
        return TestResult::Fail("a long time earns more than icmp_msgs_burst");
    }
    if bucket.allows(0, 50, start + 200 * SECOND_NS) {
        return TestResult::Fail("icmp_msgs_per_sec 0 lets a message go");
    }
    bucket.credit = 1;
    bucket.consume(2);
    if bucket.credit != -1 {
        return TestResult::Fail("what goes beyond the limit is not made up for");
    }
    TestResult::Pass
}
#[cfg(any(test, feature = "kernel-test"))]
narf_kernel_test::kernel_test_in!("net/icmp_limit", messages_are_earned_with_time);

/// `icmpv4_global_allow`, `icmpv4_xrlim_allow`: a destination gets six errors at once and then
/// one for each `icmp_ratelimit`. Types that `icmp_ratemask` does not name are not limited, nor
/// is Fragmentation Needed or what is about a packet out of `lo`.
#[cfg(any(test, feature = "kernel-test"))]
fn a_destination_gets_six_errors_of_ipv4() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    const NET: u64 = 0x7636_00b2;
    let sent = |kind, code, of_lo, to| {
        (0..9)
            .filter(|_| {
                let limited = allows(NET, kind, code, of_lo);
                limited.is_some_and(|limited| limited.allows(NET, to, "eth0"))
            })
            .count()
    };
    let run = || {
        // No time passes for a token of an hour.
        sysctl::set(NET, NetKey::IcmpRatelimit, 3_600_000);
        if sent(11, 0, false, [10, 0, 0, 1]) != 6 || sent(11, 0, false, [10, 0, 0, 2]) != 6 {
            return Err("a destination does not get six errors and no more");
        }
        if refused_in(NET) != (0, 6) {
            return Err("errors that a destination has had enough of are not counted");
        }
        // A Redirect, an extended echo reply, Fragmentation Needed.
        for (kind, code) in [(5, 1), (43, 0), (3, 4)] {
            if sent(kind, code, false, [10, 0, 0, 1]) != 9 {
                return Err("a message is limited that is to go");
            }
        }
        if sent(11, 0, true, [10, 0, 0, 1]) != 9 {
            return Err("an error about a packet out of lo is limited");
        }
        sysctl::set(NET, NetKey::IcmpRatemask, 1 << 5);
        if sent(5, 1, false, [10, 0, 0, 1]) != 0 || sent(11, 0, false, [10, 0, 0, 1]) != 9 {
            return Err("icmp_ratemask does not say which messages are limited");
        }
        NETS.of_mut(NET).lock().bucket = Bucket::default();
        sysctl::set(NET, NetKey::IcmpMsgsPerSec, 0);
        if sent(5, 1, false, [10, 0, 0, 3]) != 0 || refused_in(NET).0 != 9 {
            return Err("icmp_msgs_per_sec 0 lets a message go, or does not count it");
        }
        Ok(())
    };
    crate::create_network_namespace(NET);
    let outcome = run();
    crate::release_network_namespace(NET);
    match outcome {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
#[cfg(any(test, feature = "kernel-test"))]
narf_kernel_test::kernel_test_in!("net/icmp_limit", a_destination_gets_six_errors_of_ipv4);

/// `ip_error`: a sender hears `error_burst / error_cost` times at once that there is no route,
/// whatever another one hears, and nothing if that costs more than it can save.
#[cfg(any(test, feature = "kernel-test"))]
fn a_sender_hears_five_times_of_no_route() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    const NET: u64 = 0x7636_00b3;
    let heard = |last| {
        (0..9)
            .filter(|_| may_hear_of_no_route(NET, [10, 0, 1, last]))
            .count()
    };
    let run = || {
        // As on Linux, but that no time passes for one more: minutes in place of seconds.
        let _ = route4::write(Key::ErrorCost, 360_000);
        let _ = route4::write(Key::ErrorBurst, 1_800_000);
        if heard(1) != 5 || heard(2) != 5 || heard(1) != 0 {
            return Err("a sender does not hear five times that there is no route");
        }
        let _ = route4::write(Key::ErrorBurst, 720_000);
        if heard(3) != 2 {
            return Err("error_burst does not say how many a sender hears at once");
        }
        let _ = route4::write(Key::ErrorCost, 720_001);
        if heard(4) != 0 {
            return Err("a sender hears what costs more than it can save");
        }
        let _ = route4::write(Key::ErrorCost, 0);
        if heard(1) != 9 {
            return Err("error_cost 0 is a limit");
        }
        Ok(())
    };
    crate::create_network_namespace(NET);
    let outcome = run();
    route4::__reset_for_test();
    crate::release_network_namespace(NET);
    match outcome {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
#[cfg(any(test, feature = "kernel-test"))]
narf_kernel_test::kernel_test_in!("net/icmp_limit", a_sender_hears_five_times_of_no_route);
