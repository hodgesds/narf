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

use narf_lib::sysctl::tcp::Tunables;

use super::core::{tcp_ends_hash, tcpv6_ends_hash, Tcb};

/// `secure_tcp_seq_and_ts_off(net, saddr, daddr, sport, dport).ts_off`, for
/// connections between `local` and `peer` in namespace `net_ns_id`, whose sysctls
/// are `ctl`: the half of the hash that the initial sequence number does not use.
pub(super) fn between(ctl: &Tunables, net_ns_id: u64, local: SocketAddr, peer: SocketAddr) -> u32 {
    if ctl.timestamps.get() != 1 {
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
        &t.ctl,
        t.net_ns_id,
        SocketAddr::new(local, t.local_port),
        SocketAddr::new(peer, t.remote_port),
    )
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};
    use narf_lib::sysctl::tcp;

    /// Two ends have one offset, whoever asks and however often. Another port,
    /// address, direction or network namespace has another, and with
    /// `tcp_timestamps` 0 and 2 in the namespace there is none.
    fn each_pair_of_ends_has_an_offset() -> TestResult {
        // Not a namespace that is there: these are its own values, and nobody else's.
        let ctl = tcp::of(0x7473_6f66);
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
                    between(&ctl, 3, local, peer),
                    between(&ctl, 3, local, next),
                    between(&ctl, 3, local, other),
                    between(&ctl, 3, peer, local),
                    between(&ctl, 4, local, peer),
                ]
            };
            ctl.timestamps.set(1);
            let (first, again) = (offsets(), offsets());
            ctl.timestamps.set(2);
            let plain = offsets();
            ctl.timestamps.set(0);
            let off = offsets();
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
