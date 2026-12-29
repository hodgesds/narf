// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Which IPv4 packets a device takes after they have a route (`ip_rcv_finish_core` in
//! net/ipv4/ip_input.c of Linux v7.4), by `drop_unicast_in_l2_multicast` of
//! `net.ipv4.conf.{all,<dev>}`, and which go to a whole subnet by `bc_forwarding`.

use narf_lib::sysctl::ipv4_conf::{self as conf, Key};

/// Whether `packet`, whose IPv4 header is whole, goes on from `dev`, to which it came in a
/// frame for `frame_dst`.
pub(crate) fn takes(net_ns_id: u64, dev: &str, frame_dst: [u8; 6], packet: &[u8]) -> bool {
    // RFC 1122, 3.3.6: a frame for many has a packet for many.
    let dst = [packet[16], packet[17], packet[18], packet[19]];
    frame_dst[0] & 1 == 0
        || dst[0] & 0xf0 == 0xe0
        || !conf::either(dev, Key::DropUnicastInL2Multicast)
        || crate::iface::is_broadcast_in(net_ns_id, dst)
}

/// `ip_route_input_slow`: whether a packet to `dst` that `dev` got, for all hosts of a subnet
/// of this host, goes to that subnet instead of to this host (`bc_forwarding`).
pub(crate) fn passes_on_to_all(net_ns_id: u64, dev: &str, dst: [u8; 4]) -> bool {
    dst[3] & 1 != 0
        && dst != [0xff; 4]
        && dst[0] & 0xf0 != 0xe0
        && conf::everywhere(dev, Key::BcForwarding)
        && crate::iface::is_broadcast_in(net_ns_id, dst)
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
        plain[20] = 1;
        let mut multicast = plain;
        multicast[16] = 224;

        let by_default = takes(0, DEV, OWN, &plain) && takes(0, DEV, ALL, &plain);
        conf::set_device(DEV, Key::DropUnicastInL2Multicast, 1);
        let dropped = !takes(0, DEV, ALL, &plain)
            && takes(0, DEV, OWN, &plain)
            && takes(0, DEV, ALL, &multicast);
        conf::forget_device(DEV);
        if !by_default {
            return TestResult::Fail("the defaults take or drop the wrong packets");
        }
        if !dropped {
            return TestResult::Fail("drop_unicast_in_l2_multicast has no effect");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "net/ip-input",
        packets_are_taken_as_the_settings_of_the_device_say
    );
}
