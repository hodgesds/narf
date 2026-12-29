// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What the keys of `net.ipv6.conf.<dev>` do to packets (net/ipv6/addrconf.c, ndisc.c,
//! ip6_output.c): each test has a network namespace of its own ([`with_net`]).

use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sysctl::ipv6::{self as sysctl, Key, Target};

use crate::ipv6::addrs::{self, Ifa6Config};
use crate::ipv6::conf;
use crate::ipv6_net_tests::{echo, global, icmp_type, sent, with_net, Outcome};
use crate::xfrm::uapi::XFRM_USERPOLICY_BLOCK;
use crate::{ip_forward, ipv6_stack, xfrm};

/// Run `body` while the IPsec policies of `net` refuse every packet to this host and
/// through it.
fn refusing_all(net: u64, body: impl FnOnce() -> Outcome) -> Outcome {
    {
        let tables = xfrm::net(net);
        let mut policies = tables.spd.lock();
        policies.default_in = XFRM_USERPOLICY_BLOCK;
        policies.default_fwd = XFRM_USERPOLICY_BLOCK;
    }
    xfrm::active_add(1);
    let outcome = body();
    xfrm::active_sub(1);
    outcome
}

/// `addrconf_disable_policy`, `ip6_forward`: `disable_policy` lets packets to the
/// addresses of a device and packets that it forwards pass by the IPsec policies.
fn disable_policy_passes_by_the_policies() -> TestResult {
    const IN: &str = "v6dev-pol0";
    const OUT: &str = "v6dev-pol1";
    with_net(0x7636_0030, &[IN, OUT], |net| {
        let answered = || {
            let request = echo(global(0, 2), global(0, 1));
            let _ = ipv6_stack::rx_frame_csum(net, IN, &request, false);
            sent().iter().any(|p| icmp_type(p) == Some(129))
        };
        let forwarded = || {
            let request = echo(global(0, 2), global(1, 2));
            ip_forward::try_forward6(net, IN, &request);
            sent().iter().any(|p| icmp_type(p) == Some(128))
        };
        let set = |target, v| conf::write(net, target, Key::DisablePolicy, v);
        sysctl::set_all(net, Key::Forwarding, 1);
        if !answered() || !forwarded() {
            return Err("without policies, packets do not pass");
        }
        refusing_all(net, || {
            if answered() || forwarded() {
                return Err("the policies do not refuse packets");
            }
            if set(Target::Device(IN), 1).is_err() || !answered() || !forwarded() {
                return Err("disable_policy of the device does not let them pass");
            }
            if set(Target::Device(IN), 0).is_err() || answered() || forwarded() {
                return Err("it lets them pass when it is off again");
            }
            if set(Target::All, 1).is_err() || !answered() || !forwarded() {
                return Err("disable_policy of all does not let them pass");
            }
            Ok(())
        })
    })
}
kernel_test_in!("net/ipv6_devconf", disable_policy_passes_by_the_policies);

/// `ipv6_dev_get_saddr`: with `use_oif_addrs_only`, a packet has a source of the device
/// that it leaves through, although another has a better one.
fn sources_are_of_the_device_alone() -> TestResult {
    const OUT: &str = "v6dev-oif0";
    const OTHER: &str = "v6dev-oif1";
    with_net(0x7636_0031, &[OUT, OTHER], |net| {
        // Another address is taken before one that is deprecated.
        let deprecated = Ifa6Config {
            flags: addrs::IFA_F_NODAD,
            preferred_lft: 0,
            ..Ifa6Config::default()
        };
        if addrs::configure_in(net, OUT, global(0, 1), 64, deprecated).is_err() {
            return Err("the address takes no lifetimes");
        }
        let source = || addrs::source_for(net, OUT, &global(9, 9));
        if source() != Some(global(1, 1)) {
            return Err("a deprecated address is taken before another");
        }
        sysctl::set_device_in(net, OUT, Key::UseOifAddrsOnly, 1);
        if source() != Some(global(0, 1)) {
            return Err("the source is of another device");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_devconf", sources_are_of_the_device_alone);

/// `ip6_nd_hdr`: neighbour discovery has the traffic class of `ndisc_tclass`, and other
/// ICMPv6 messages do not.
fn discovery_has_its_traffic_class() -> TestResult {
    const NAME: &str = "v6dev-tc";
    with_net(0x7636_0032, &[NAME], |net| {
        sysctl::set_device_in(net, NAME, Key::NdiscTclass, 0xb8);
        let _ = ipv6_stack::send_ns_in(net, NAME, global(0, 1), global(0, 9));
        let request = echo(global(0, 2), global(0, 1));
        let _ = ipv6_stack::rx_frame_csum(net, NAME, &request, false);
        let starts = |kind: u8, packets: &[Vec<u8>]| {
            packets
                .iter()
                .find(|p| icmp_type(p) == Some(kind))
                .map(|p| [p[0], p[1], p[2], p[3]])
        };
        let packets = sent();
        if starts(135, &packets) != Some([0x6b, 0x80, 0, 0]) {
            return Err("a solicitation has not the class of ndisc_tclass");
        }
        let class = |word: [u8; 4]| [word[0], word[1] & 0xf0];
        if starts(129, &packets).map(class) != Some([0x60, 0]) {
            return Err("an echo reply has the class of ndisc_tclass");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_devconf", discovery_has_its_traffic_class);

/// `ip6_ra_control`, `ip6_call_ra_chain`: a packet with a Router Alert that a router is to
/// pass on goes to the sockets that ask for its value, and to nobody else.
fn router_alerts_go_to_who_asks_for_them() -> TestResult {
    use crate::ipv6::icmp6_sock::{self, Alert};
    const IN: &str = "v6dev-ra0";
    const OUT: &str = "v6dev-ra1";
    with_net(0x7636_00f1, &[IN, OUT], |net| {
        sysctl::set_all(net, Key::Forwarding, 1);
        // Behind a Hop-by-Hop header with a Router Alert of the value 1 (RSVP).
        let plain = echo(global(0, 2), global(1, 2));
        let mut packet = plain[..40].to_vec();
        packet[6] = 0;
        let len = (plain.len() - 40 + 8) as u16;
        packet[4..6].copy_from_slice(&len.to_be_bytes());
        packet.extend_from_slice(&[58, 0, 5, 2, 0, 1, 1, 0]);
        packet.extend_from_slice(&plain[40..]);
        let ifindex = crate::iface::ifindex_of(IN).unwrap_or(0);
        let gets = |alert: Alert| {
            let _ = sent();
            let id = icmp6_sock::open_alert(net, alert);
            ip_forward::try_forward6(net, IN, &packet);
            let got = icmp6_sock::next_msg(id);
            icmp6_sock::close(id);
            got.is_some_and(|got| got.body == packet && got.ifindex == ifindex)
        };
        let alert = |sel, device| Alert {
            sel,
            device,
            isolated: true,
        };
        if !gets(alert(1, 0)) || !gets(alert(1, ifindex)) {
            return Err("a packet with a Router Alert is not handed over");
        }
        if gets(alert(0, 0)) || gets(alert(1, ifindex + 1)) {
            return Err("a socket gets a packet that it has not asked for");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_devconf", router_alerts_go_to_who_asks_for_them);
