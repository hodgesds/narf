// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Kernel tests for the headers of mobile nodes (`xfrm6_input_addr`, net/ipv6/mip6.c).

use alloc::sync::Arc;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sysctl::ipv6::{self as sysctl, Key, Target};

use super::mobility::output;
use super::state::XfrmState;
use super::tests::{add_sa, sa};
use super::uapi::*;
use crate::ipv6::addrs::{self, Ifa6Config};
use crate::ipv6::{conf, route};
use crate::ipv6_net_tests::{echo, global, icmp_type, neighbour, sent, with_net};
use crate::ipv6_stack;

/// A state of the header `proto` for packets from `src` to `dst`, one of which has
/// `care_of` in the packets.
fn state(
    net: u64,
    proto: u8,
    src: [u8; 16],
    dst: [u8; 16],
    care_of: [u8; 16],
) -> Result<Arc<XfrmState>, &'static str> {
    let info = sa(
        proto,
        0,
        XFRM_MODE_ROUTEOPTIMIZATION,
        AF_INET6,
        &src,
        &dst,
        0,
        0,
    );
    if add_sa(net, &info, &[(XFRMA_COADDR, &care_of)]) != 0 {
        return Err("a state for route optimization is not taken");
    }
    super::net(net)
        .state_find_byaddr(&dst, &src, AF_INET6, |x| x.proto == proto)
        .ok_or("the state is not found by its addresses")
}

/// `ipv6_dest_hao`: a mobile node whose home address IPsec has a state for is answered at
/// that. `ipv6_rthdr_rcv`: a packet with a type 2 routing header is for the home address of
/// this host, unless `accept_source_route` is below 0.
fn mobile_nodes_are_known_by_their_home_address() -> TestResult {
    const NAME: &str = "v6mobile";
    with_net(0x7636_0060, &[NAME], |net| {
        let (ours, theirs) = (global(0, 1), global(0, 2));
        let (our_home, their_home) = (global(5, 1), global(6, 1));
        let home = Ifa6Config {
            flags: addrs::IFA_F_NODAD | addrs::IFA_F_HOMEADDRESS,
            ..Ifa6Config::default()
        };
        if addrs::configure_in(net, NAME, our_home, 128, home).is_err() {
            return Err("the device takes no home address");
        }
        route::add_in(
            net,
            route::Route {
                prefix: global(6, 0),
                prefix_len: 64,
                gateway: None,
                iface: NAME.into(),
                metric: 1024,
                valid_deadline_ns: 0,
                protocol: route::RTPROT_BOOT,
                pref: route::PREF_MEDIUM,
            },
        );
        neighbour(net, NAME, their_home);
        // Without a policy, what has come by such a state is not taken.
        let _ = conf::write(net, Target::All, Key::DisablePolicy, 1);
        let _ = sent();
        // What the packet is answered with: the type, and between whom.
        let hears = |packet: &[u8]| {
            let _ = ipv6_stack::rx_frame_csum(net, NAME, packet, false);
            let answers = sent();
            let answer = answers.first()?;
            Some((
                icmp_type(answer)?,
                answer[8..24].to_vec(),
                answer[24..40].to_vec(),
            ))
        };
        let answered = |from: [u8; 16], to: [u8; 16]| Some((129, from.to_vec(), to.to_vec()));

        let by_option = state(net, IPPROTO_DSTOPTS, their_home, ours, theirs)?;
        let packet = output(&by_option, echo(their_home, ours)).map_err(|_| "no option is made")?;
        if packet[8..24] != theirs || packet[6] != IPPROTO_DSTOPTS {
            return Err("the option does not have the home address");
        }
        if hears(&packet) != answered(ours, their_home) {
            return Err("a mobile node is not answered at its home address");
        }
        // No option goes behind a header that is longer than the packet.
        for (len, is_there) in [(0, true), (1, false), (255, false)] {
            let cut = [59, len, 1, 4, 0, 0, 0, 0];
            let cut = crate::ipv6_net_tests::packet(their_home, ours, IPPROTO_DSTOPTS, &cut);
            if output(&by_option, cut).is_ok() != is_there {
                return Err("an option goes behind a header that is cut, or behind none");
            }
        }
        // From another care-of address than that of the state.
        let mut other = packet;
        other[8..24].copy_from_slice(&global(0, 3));
        if hears(&other).is_some() {
            return Err("a home address is taken from anybody");
        }

        let by_route = state(net, IPPROTO_ROUTING, theirs, our_home, ours)?;
        let packet = output(&by_route, echo(theirs, our_home)).map_err(|_| "no route is made")?;
        if packet[24..40] != ours || packet[6] != IPPROTO_ROUTING {
            return Err("the routing header does not have the home address");
        }
        if hears(&packet) != answered(our_home, theirs) {
            return Err("a packet for the home address does not come there");
        }
        sysctl::set_device_in(net, NAME, Key::AcceptSourceRoute, -1);
        crate::icmp_limit::__reset_for_test();
        if hears(&packet) != Some((4, ours.to_vec(), theirs.to_vec())) {
            return Err("accept_source_route below 0 does not refuse the header");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipsec", mobile_nodes_are_known_by_their_home_address);
