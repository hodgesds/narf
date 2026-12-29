// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Which IPv4 packets a device takes after they have a route (`ip_rcv_finish_core` in
//! net/ipv4/ip_input.c of Linux v7.4), by `accept_source_route` and
//! `drop_unicast_in_l2_multicast` of `net.ipv4.conf.{all,<dev>}`.

use narf_lib::sysctl::ipv4_conf::{self as conf, Key};

const IPOPT_END: u8 = 0;
const IPOPT_NOOP: u8 = 1;
const IPOPT_LSRR: u8 = 131;
const IPOPT_SSRR: u8 = 137;

/// Whether `packet`, whose IPv4 header is whole, goes on from `dev`, to which it came in a
/// frame for `frame_dst`.
pub(crate) fn takes(net_ns_id: u64, dev: &str, frame_dst: [u8; 6], packet: &[u8]) -> bool {
    if packet[0] & 0x0f > 5
        && names_its_way(packet)
        && !conf::everywhere(dev, Key::AcceptSourceRoute)
    {
        return false;
    }
    // RFC 1122, 3.3.6: a frame for many has a packet for many.
    let dst = [packet[16], packet[17], packet[18], packet[19]];
    frame_dst[0] & 1 == 0
        || dst[0] & 0xf0 == 0xe0
        || !conf::either(dev, Key::DropUnicastInL2Multicast)
        || crate::iface::is_broadcast_in(net_ns_id, dst)
}

/// Whether the options of `packet` have a source route.
fn names_its_way(packet: &[u8]) -> bool {
    let end = usize::from(packet[0] & 0x0f) * 4;
    let mut options = packet.get(20..end).unwrap_or(&[]);
    while let Some((&kind, rest)) = options.split_first() {
        let len = match kind {
            IPOPT_END => return false,
            IPOPT_NOOP => 1,
            IPOPT_LSRR | IPOPT_SSRR => return true,
            _ => rest.first().map_or(0, |&len| usize::from(len)),
        };
        if len == 0 {
            return false;
        }
        options = options.get(len..).unwrap_or(&[]);
    }
    false
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::{conf, takes, Key};
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// The device does not exist, so no other test has its settings.
    fn packets_are_taken_as_the_settings_of_the_device_say() -> TestResult {
        const DEV: &str = "ipinrule-a";
        const OWN: [u8; 6] = [2, 0, 0, 0, 0, 1];
        const ALL: [u8; 6] = [0xff; 6];
        let mut plain = [0u8; 24];
        plain[0] = 0x46;
        plain[16..20].copy_from_slice(&[10, 78, 0, 1]);
        plain[20] = super::IPOPT_NOOP;
        let mut routed = plain;
        routed[21..24].copy_from_slice(&[super::IPOPT_LSRR, 3, 4]);
        let mut multicast = plain;
        multicast[16] = 224;

        let by_default = takes(0, DEV, OWN, &plain)
            && takes(0, DEV, ALL, &plain)
            && !takes(0, DEV, OWN, &routed);
        conf::set_device(DEV, Key::DropUnicastInL2Multicast, 1);
        let dropped = !takes(0, DEV, ALL, &plain)
            && takes(0, DEV, OWN, &plain)
            && takes(0, DEV, ALL, &multicast);
        let _ = conf::write(0, conf::Target::All, Key::AcceptSourceRoute, 1);
        conf::set_device(DEV, Key::AcceptSourceRoute, 1);
        let both = takes(0, DEV, OWN, &routed);
        conf::set_device(DEV, Key::AcceptSourceRoute, 0);
        let one = takes(0, DEV, OWN, &routed);
        let _ = conf::write(0, conf::Target::All, Key::AcceptSourceRoute, 0);
        conf::forget_device(DEV);
        if !by_default {
            return TestResult::Fail("the defaults take or drop the wrong packets");
        }
        if !dropped {
            return TestResult::Fail("drop_unicast_in_l2_multicast has no effect");
        }
        if !both || one {
            return TestResult::Fail("a source route needs both accept_source_route");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "net/ip-input",
        packets_are_taken_as_the_settings_of_the_device_say
    );
}
