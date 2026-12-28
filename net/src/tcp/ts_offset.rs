// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source: net/core/secure_seq.c (secure_tcp_seq_and_ts_off,
// secure_tcpv6_seq_and_ts_off) of v7.4.

//! What a connection adds to the clock in its timestamps (`tp->tsoffset`).
//!
//! The clock counts milliseconds since the start of the host. What goes out as TSval is
//! that clock plus an offset, which is a keyed hash of the two ends of the
//! connection: it is the same for every connection between them, one after the
//! other, so that their timestamps keep growing, and says nothing about those of any
//! other two ends. The peer echoes the sum, and [`OptionsState::echoed_clock`] takes
//! the offset off again before the echo is compared with the clock.
//!
//! `net.ipv4.tcp_timestamps` 2 leaves the offset out.
//!
//! [`OptionsState::echoed_clock`]: super::options::OptionsState::echoed_clock

use core::net::{IpAddr, SocketAddr};
use core::sync::atomic::Ordering;

use narf_lib::sysctl::ipv4::TCP_TIMESTAMPS;

use super::core::{tcp_ends_hash, tcpv6_ends_hash, Tcb};

/// `secure_tcp_seq_and_ts_off(net, saddr, daddr, sport, dport).ts_off`, for
/// connections between `local` and `peer`: the half of the hash that the initial
/// sequence number does not use.
pub(super) fn between(net_ns_id: u64, local: SocketAddr, peer: SocketAddr) -> u32 {
    if TCP_TIMESTAMPS.load(Ordering::Relaxed) != 1 {
        return 0;
    }
    let (sport, dport) = (local.port(), peer.port());
    let hash = match (local.ip(), peer.ip()) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            tcp_ends_hash(net_ns_id, s.octets(), d.octets(), sport, dport)
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            tcpv6_ends_hash(net_ns_id, s.octets(), d.octets(), sport, dport)
        }
        // No connection has ends of two families.
        _ => return 0,
    };
    (hash >> 32) as u32
}

/// The offset of the connection `t`.
pub(super) fn of(t: &Tcb) -> u32 {
    let (local, peer): (IpAddr, IpAddr) = match t.is_ipv6 {
        true => (t.local_addr6.into(), t.remote_addr6.into()),
        false => (t.local_addr.into(), t.remote_addr.into()),
    };
    between(
        t.net_ns_id,
        SocketAddr::new(local, t.local_port),
        SocketAddr::new(peer, t.remote_port),
    )
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};

    /// Two ends have one offset, whoever asks and however often. Another port,
    /// address, direction or network namespace has another, and with
    /// `tcp_timestamps` 0 and 2 there is none.
    fn each_pair_of_ends_has_an_offset() -> TestResult {
        let at = |addr: &str, port| addr.parse::<IpAddr>().map(|ip| SocketAddr::new(ip, port));
        for (a, b, c) in [
            ("192.0.2.1", "192.0.2.7", "192.0.2.8"),
            ("2001:db8::1", "2001:db8::7", "2001:db8::8"),
        ] {
            let (Ok(local), Ok(peer), Ok(other)) = (at(a, 443), at(b, 40_000), at(c, 40_000))
            else {
                return TestResult::Fail("setup: an address does not parse");
            };
            let mut next = peer;
            next.set_port(40_001);
            let offsets = || {
                [
                    between(3, local, peer),
                    between(3, local, next),
                    between(3, local, other),
                    between(3, peer, local),
                    between(4, local, peer),
                ]
            };
            TCP_TIMESTAMPS.store(1, Ordering::Relaxed);
            let (first, again) = (offsets(), offsets());
            TCP_TIMESTAMPS.store(2, Ordering::Relaxed);
            let plain = offsets();
            TCP_TIMESTAMPS.store(0, Ordering::Relaxed);
            let off = offsets();
            TCP_TIMESTAMPS.store(1, Ordering::Relaxed);
            kt_assert_eq!(first, again);
            for (i, one) in first.iter().enumerate() {
                kt_assert!(!first[..i].contains(one));
            }
            kt_assert_eq!((plain, off), ([0; 5], [0; 5]));
        }
        TestResult::Pass
    }
    kernel_test_in!("net/tcp/ts_offset", each_pair_of_ends_has_an_offset);
}
