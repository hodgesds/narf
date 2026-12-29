// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The source routes of low-power networks (`ipv6_rpl_srh_rcv`, net/ipv6/exthdrs.c).

use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sysctl::ipv6::{self as sysctl, Key, Target};

use crate::ipv6::{conf, icmp_limit};
use crate::ipv6_net_tests::{echo, global, icmp_type, packet, sent, with_net};
use crate::ipv6_seg6_tests::routed;
use crate::ipv6_stack;

/// A header in front of the protocol `next`: `left` of `segments` are left, and all of them
/// leave out the first seven bytes, which those of [`global`] have in common.
fn route(next: u8, left: u8, segments: &[[u8; 16]]) -> Vec<u8> {
    let size = segments.len() * 9;
    let units = size.div_ceil(8);
    let pad = (units * 8 - size) as u8;
    let mut header = alloc::vec![next, units as u8, 3, left, 0x77, pad << 4, 0, 0];
    for segment in segments {
        header.extend_from_slice(&segment[7..]);
    }
    header.resize(8 + units * 8, 0);
    header
}

/// Where `rpl_seg_enabled` of all devices and of its own are on, a packet goes by the
/// addresses of this host to those of others, and each is left in the place of the next.
fn source_routes_are_followed() -> TestResult {
    const IN: &str = "v6rpl-in";
    const OUT: &str = "v6rpl-out";
    with_net(0x7636_0065, &[IN, OUT], |net| {
        let (ours, other, far) = (global(0, 1), global(1, 1), global(1, 2));
        let send = |packet: &[u8]| {
            crate::icmp_limit::__reset_for_test();
            icmp_limit::__reset_for_test();
            let _ = ipv6_stack::rx_frame_csum(net, IN, packet, false);
            sent()
        };
        let _ = conf::write(net, Target::All, Key::Forwarding, 1);
        let onward = routed(ours, far, &route(58, 2, &[other, far]));
        sysctl::set_all(net, Key::RplSegEnabled, 1);
        if !send(&onward).is_empty() {
            return Err("source routes are followed although the device does not");
        }
        sysctl::set_device_in(net, IN, Key::RplSegEnabled, 1);
        let packets = send(&onward);
        let [p] = &packets[..] else {
            return Err("the packet does not go on");
        };
        // The addresses it was sent to before are in the header, of which the first has
        // seven bytes in common with the destination, and the last fifteen.
        let mut header = alloc::vec![58, 2, 3, 0, 0x7f, 0x60, 0, 0];
        header.extend_from_slice(&ours[7..]);
        header.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0]);
        let whole = echo(global(0, 2), far);
        let behind = header.len() + whole.len() - 40;
        if p[24..40] != far || p[7] != 62 || p[4..6] != (behind as u16).to_be_bytes() {
            return Err("the packet that goes on is not for the next node");
        }
        if p.get(40..64) != Some(&header[..]) || p.get(64..) != Some(&whole[40..]) {
            return Err("the header or what is behind it is not right");
        }
        let taken = send(&routed(ours, other, &route(58, 1, &[other])));
        if !matches!(&taken[..], [p] if icmp_type(p) == Some(129) && p[8..24] == other) {
            return Err("the last node does not take the packet");
        }
        let mut inside = route(41, 0, &[ours]);
        inside.extend_from_slice(&echo(global(0, 2), other));
        let taken = send(&packet(far, ours, 43, &inside));
        if !matches!(&taken[..], [p] if icmp_type(p) == Some(129) && p[8..24] == other) {
            return Err("the last node does not take out the packet inside");
        }
        // More are left than there are, and a route that comes back.
        let more = routed(ours, ours, &route(58, 3, &[ours, ours]));
        let back = routed(ours, ours, &route(58, 4, &[other, other, far, other]));
        for (packet, pointer) in [(more, 43), (back, 0)] {
            let answers = send(&packet);
            let is = |p: &Vec<u8>| p[40..42] == [4, 0] && p[44..48] == [0, 0, 0, pointer];
            if !matches!(&answers[..], [p] if is(p)) {
                return Err("a wrong route is not answered with its place");
            }
        }
        // A route has 127 addresses at most.
        for (len, goes_on) in [(127, true), (128, false)] {
            let mut segments = alloc::vec![other; len - 1];
            segments.push(far);
            let packets = send(&routed(ours, far, &route(58, 1, &segments)));
            if matches!(&packets[..], [p] if p[24..40] == far) != goes_on {
                return Err("a route has not as many addresses as it may");
            }
        }
        // The addresses do not fill the header, and one is a group.
        let mut uneven = route(58, 1, &[other, far]);
        uneven[5] = 0x50;
        let mut group = alloc::vec![58, 2, 3, 1, 0, 0, 0, 0, 0xff, 2];
        group.extend_from_slice(&[0; 13]);
        group.push(1);
        for header in [uneven, group] {
            if !send(&routed(ours, far, &header)).is_empty() {
                return Err("a route that is none is followed");
            }
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_rpl", source_routes_are_followed);
