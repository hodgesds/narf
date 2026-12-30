// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/raw.c (raw_rcv), net/ipv6/raw.c (rawv6_rcv) of v7.4.
// Linux kernel credits: see LICENSES.md.

//! What the inbound policies say of packets for raw sockets.

use alloc::vec::Vec;
use narf_lib::tcb_arena::{TcbArc, TcbWeak};

use narf_kernel_test::{kernel_test_in, TestResult};

use super::raw::{lets_in4, lets_in6};
use super::sock::{forget, user_policy, SockBinding, XfrmSock, IPV6_XFRM_POLICY, IP_XFRM_POLICY};
use super::tests::{errno, in_ns, msg, req, udp4, A, A6, B, B6, NLM_F_ACK};
use super::uapi::*;
use crate::ipv6::raw::Received;

/// A raw socket, which has no port.
struct RawSock;

impl XfrmSock for RawSock {
    fn xfrm_proto(&self) -> Option<u8> {
        None
    }

    fn xfrm_binding(&self) -> Option<SockBinding> {
        None
    }
}

/// A policy without templates for all packets of `family` that come in.
fn policy(family: u16, action: u8) -> Vec<u8> {
    let policy = UserpolicyInfo {
        sel: Selector {
            family,
            ..Default::default()
        },
        dir: XFRM_POLICY_IN,
        action,
        ..Default::default()
    };
    let mut bytes = alloc::vec![0; USERPOLICY_INFO_LEN];
    policy.write(&mut bytes);
    bytes
}

/// `raw_rcv`, `rawv6_rcv`: a raw socket gets what the policies of its namespace let in, and one
/// with a policy of its own what that lets in.
fn raw_sockets_go_by_the_inbound_policy() -> TestResult {
    in_ns(0x74, |ns| {
        let sockets = [(); 2].map(|()| TcbArc::new(RawSock) as TcbArc<dyn XfrmSock>);
        let [plain, own] = sockets.each_ref().map(TcbArc::downgrade);
        let packet = udp4(A, B, b"raw");
        let to_ipv4 = |sock: &TcbWeak<dyn XfrmSock>| lets_in4(sock, ns, "", &packet);
        let to_ipv6 = |sock: &TcbWeak<dyn XfrmSock>| {
            let packet = Received {
                net_ns_id: ns,
                iface: "",
                source: A6,
                destination: B6,
                protocol: 253,
                hop_limit: 64,
                traffic_class: 0,
                body: &[0; 8],
            };
            lets_in6(Some(sock), &packet)
        };
        // What each socket gets of both families.
        let seen = || [&plain, &own].map(|sock| (to_ipv4(sock), to_ipv6(sock)));
        let set = |action: u8| {
            let kinds = [(AF_INET, IP_XFRM_POLICY), (AF_INET6, IPV6_XFRM_POLICY)];
            kinds.map(|(family, option)| {
                user_policy(&own, ns, family, option, Some(&policy(family, action)))
            })
        };
        if seen() != [(true, true); 2] {
            return Err("a raw socket does not get a packet that no policy is about");
        }
        // The policy for IPv6 takes the place of the one for IPv4.
        if set(XFRM_POLICY_BLOCK) != [Ok(()); 2] {
            return Err("a raw socket takes no policy");
        }
        if seen() != [(true, true), (true, false)] {
            return Err("a raw socket does not go by its own policy");
        }
        let block = [XFRM_USERPOLICY_BLOCK, 0, 0];
        let changed = req(ns, &msg(XFRM_MSG_SETDEFAULT, NLM_F_ACK, &block, &[]));
        if errno(&changed) != 0 || set(XFRM_POLICY_ALLOW) != [Ok(()); 2] {
            return Err("the policies are not changed");
        }
        let got = seen();
        forget(&own);
        if got != [(false, false), (false, true)] {
            return Err("a raw socket does not go by the policy of its namespace");
        }
        // No socket has a policy any more, and the namespace has none but its default.
        if seen() != [(false, false); 2] {
            return Err("the default action needs a policy beside it");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipsec", raw_sockets_go_by_the_inbound_policy);
