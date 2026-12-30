// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Where an IPv4 packet goes by the settings of the devices that it comes and leaves by
//! (`accept_source_route`, `bc_forwarding`, `disable_policy`, `disable_xfrm`): a router with
//! two devices in a namespace of its own.

use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::sysctl::ipv4_conf::{self as conf, Key, Target};

use crate::pkt::{ip_checksum, ETH_HDR_LEN};
use crate::xfrm::policy::XfrmPolicy;
use crate::xfrm::uapi::{
    Mark, Selector, UserpolicyInfo, AF_INET, XFRM_POLICY_BLOCK, XFRM_POLICY_FWD, XFRM_POLICY_OUT,
    XFRM_POLICY_TYPE_MAIN, XFRM_USERPOLICY_ACCEPT, XFRM_USERPOLICY_BLOCK,
};
use crate::{arp_cache, iface, xfrm};

type Outcome = Result<(), &'static str>;

const NET: u64 = 0x7636_00e1;
const A: &str = "ways4-a";
const B: &str = "ways4-b";
const MAC_A: [u8; 6] = [2, 0, 0, 0, 0x83, 1];
const MAC_B: [u8; 6] = [2, 0, 0, 0, 0x83, 2];
const PEER: [u8; 6] = [2, 0, 0, 0, 0x83, 9];
const A_IP: [u8; 4] = [10, 83, 1, 1];
const B_IP: [u8; 4] = [10, 83, 2, 1];
const NEAR: [u8; 4] = [10, 83, 1, 9];
const FAR: [u8; 4] = [10, 83, 2, 9];
/// Behind the gateway [`FAR`].
const BEHIND: [u8; 4] = [203, 0, 113, 83];
const TO_ALL: [u8; 4] = [10, 83, 2, 255];

static SENT_A: IrqSafeSpinLock<Vec<Vec<u8>>> = IrqSafeSpinLock::new(Vec::new());
static SENT_B: IrqSafeSpinLock<Vec<Vec<u8>>> = IrqSafeSpinLock::new(Vec::new());

fn capture_a(frame: &[u8], _: crate::TxMeta) -> Result<(), ()> {
    SENT_A.lock().push(frame.to_vec());
    Ok(())
}

fn capture_b(frame: &[u8], _: crate::TxMeta) -> Result<(), ()> {
    SENT_B.lock().push(frame.to_vec());
    Ok(())
}

/// The IPv4 packets, with the MAC that they go to, that left since the last time.
fn taken(sent: &IrqSafeSpinLock<Vec<Vec<u8>>>) -> Vec<([u8; 6], Vec<u8>)> {
    let mut frames = core::mem::take(&mut *sent.lock());
    frames.retain(|f| f.len() > ETH_HDR_LEN + 20 && f[12..14] == [8, 0]);
    let split = |f: &Vec<u8>| {
        let mut mac = [0; 6];
        mac.copy_from_slice(&f[..6]);
        (mac, f[ETH_HDR_LEN..].to_vec())
    };
    frames.iter().map(split).collect()
}

/// Device A gets a datagram from [`NEAR`] to `dst` with `options`, whose length is a
/// multiple of four. Returns what left by B.
fn arrives(dst: [u8; 4], options: &[u8]) -> Vec<([u8; 6], Vec<u8>)> {
    arrives_in_frame_for(MAC_A, dst, options)
}

/// The same in a frame for `mac`.
fn arrives_in_frame_for(mac: [u8; 6], dst: [u8; 4], options: &[u8]) -> Vec<([u8; 6], Vec<u8>)> {
    let header = 20 + options.len();
    let mut packet = alloc::vec![0u8; header + 8];
    packet[0] = 0x40 | (header / 4) as u8;
    packet[3] = packet.len() as u8;
    packet[8] = 64;
    packet[9] = 17;
    packet[12..16].copy_from_slice(&NEAR);
    packet[16..20].copy_from_slice(&dst);
    packet[20..header].copy_from_slice(options);
    packet[header..header + 6].copy_from_slice(&[0x9c, 0x40, 0x9c, 0x41, 0, 8]);
    let sum = ip_checksum(&packet[..header]);
    packet[10..12].copy_from_slice(&sum.to_be_bytes());
    let mut frame = Vec::new();
    frame.extend_from_slice(&mac);
    frame.extend_from_slice(&PEER);
    frame.extend_from_slice(&[8, 0]);
    frame.extend_from_slice(&packet);
    SENT_A.lock().clear();
    SENT_B.lock().clear();
    crate::tcp_stack::rx_handler(A, &mut frame);
    taken(&SENT_B)
}

/// A source route of `kind` over `hops`, the next of which is the one at `pointer`.
fn route_over(kind: u8, pointer: u8, hops: &[[u8; 4]]) -> Vec<u8> {
    let mut option = alloc::vec![1, kind, 3 + 4 * hops.len() as u8, pointer];
    hops.iter().for_each(|hop| option.extend_from_slice(hop));
    option
}

/// The type, the code and the pointer of the ICMP error that A has sent.
fn told() -> Option<(u8, u8, u8)> {
    let sent = taken(&SENT_A);
    let (_, packet) = sent.first()?;
    let icmp = packet.get(usize::from(packet[0] & 0x0f) * 4..)?;
    Some((*icmp.first()?, *icmp.get(1)?, *icmp.get(4)?))
}

fn in_a_router(body: impl FnOnce() -> Outcome) -> TestResult {
    crate::create_network_namespace(NET);
    for (name, mac, ip, send) in [
        (A, MAC_A, A_IP, capture_a as iface::SendFn),
        (B, MAC_B, B_IP, capture_b as iface::SendFn),
    ] {
        iface::register(name, mac, send);
        iface::set_net_ns(name, NET);
        iface::set_link_state(name, true);
        iface::add_addr(name, ip, 24);
        conf::set_device(name, Key::Forwarding, 1);
        conf::set_device(name, Key::RpFilter, 0);
    }
    let _ = conf::write(NET, Target::All, Key::RpFilter, 0);
    iface::set_gateway(B, FAR);
    arp_cache::insert(A, NEAR, PEER);
    arp_cache::insert(B, FAR, PEER);
    crate::icmp_limit::__reset_for_test();
    let outcome = body();
    for name in [A, B] {
        iface::unregister(name);
    }
    crate::release_network_namespace(NET);
    SENT_A.lock().clear();
    SENT_B.lock().clear();
    match outcome {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}

/// `ip_options_rcv_srr`, `ip_forward_options`, `ip_forward`.
fn source_routes_are_followed_or_refused() -> TestResult {
    const LOOSE: u8 = 131;
    const STRICT: u8 = 137;
    in_a_router(|| {
        let set = |v| {
            conf::set_device(A, Key::AcceptSourceRoute, v);
            let _ = conf::write(NET, Target::All, Key::AcceptSourceRoute, 1);
        };
        set(0);
        if !arrives(A_IP, &route_over(LOOSE, 4, &[FAR])).is_empty() {
            return Err("a source route is followed without accept_source_route");
        }
        set(1);
        // Over both addresses of this host, and on.
        let sent = arrives(A_IP, &route_over(LOOSE, 4, &[B_IP, FAR]));
        let [(mac, packet)] = &sent[..] else {
            return Err("a source route is not followed");
        };
        let right = *mac == PEER
            && packet[16..20] == FAR
            && packet[23] == 12
            && packet[24..28] == B_IP
            && packet[28..32] == B_IP
            && ip_checksum(&packet[..32]) == 0;
        if !right {
            return Err("the address of this host is not recorded, or the next is wrong");
        }
        // At the end of its route a packet is for this host, where nobody has its port. The
        // error goes the way back (`ip_options_echo`): to the last hop first, and on to who
        // sent the packet.
        let sent = arrives(A_IP, &route_over(LOOSE, 8, &[FAR]));
        let [(mac, error)] = &sent[..] else {
            return Err("a packet at the end of its source route: not one error went back");
        };
        let right = *mac == PEER
            && error[9] == crate::pkt::IP_PROTO_ICMP
            && error[12..16] == A_IP
            && error[16..20] == FAR
            && error[20..23] == [LOOSE, 7, 4]
            && error[23..27] == NEAR
            && error.get(28..30) == Some(&[3, 3][..]);
        if !right {
            return Err("a packet at the end of its source route went on, or its error goes wrong");
        }
        if arrives(FAR, &route_over(LOOSE, 4, &[BEHIND])).len() != 1 {
            return Err("a loose source route of others does not pass");
        }
        if !arrives(FAR, &route_over(STRICT, 4, &[BEHIND])).is_empty()
            || told() != Some((12, 0, 16))
        {
            return Err("a strict source route passes a host that it does not name");
        }
        if !arrives(A_IP, &route_over(STRICT, 4, &[BEHIND])).is_empty()
            || told().map(|t| (t.0, t.1)) != Some((3, 5))
        {
            return Err("a strict source route goes by a gateway");
        }
        if !arrives(A_IP, &route_over(LOOSE, 3, &[FAR])).is_empty() || told() != Some((12, 0, 23)) {
            return Err("a wrong source route is not told of");
        }
        Ok(())
    })
}
kernel_test_in!("net/ip-ways", source_routes_are_followed_or_refused);

/// `__ip_options_compile`, `ip_forward_options`: a router writes its address and the time into
/// the options of what it passes on, as far as there is room.
fn a_router_writes_into_the_options() -> TestResult {
    in_a_router(|| {
        let passed = |options: &[u8]| {
            let sent = arrives(FAR, options);
            let packet = sent.first().map(|(_, packet)| packet.clone());
            packet.filter(|packet| ip_checksum(&packet[..20 + options.len()]) == 0)
        };
        let record = [7, 11, 4, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let Some(packet) = passed(&record) else {
            return Err("a packet with a record of its route does not pass");
        };
        if packet[20..23] != [7, 11, 8] || packet[23..27] != B_IP || packet[27..32] != record[7..] {
            return Err("the route is not recorded");
        }
        let full = [7, 7, 8, 1, 2, 3, 4, 1];
        if passed(&full).is_none_or(|packet| packet[20..28] != full) {
            return Err("a full record is changed");
        }
        let times = [68, 12, 5, 1, 0, 0, 0, 0, 0, 0, 0, 0];
        let Some(packet) = passed(&times) else {
            return Err("a packet with timestamps does not pass");
        };
        let time = u32::from_be_bytes([packet[28], packet[29], packet[30], packet[31]]);
        if packet[22] != 13 || packet[24..28] != A_IP || time == 0 || time >= 86_400_000 {
            return Err("the address and the time are not recorded");
        }
        let full = [68, 8, 9, 0x20, 1, 2, 3, 4];
        if passed(&full).is_none_or(|packet| packet[23] != 0x30 || packet[24..28] != full[4..]) {
            return Err("a router without room for its time is not counted");
        }
        for (options, at) in [
            ([7, 7, 3, 0, 0, 0, 0, 1], 22),
            ([7, 8, 6, 0, 0, 0, 0, 0], 22),
            ([1, 1, 1, 1, 7, 4, 4, 0], 26),
            ([68, 3, 5, 0, 0, 0, 0, 0], 21),
            ([68, 8, 9, 0xf0, 0, 0, 0, 0], 23),
            ([68, 8, 5, 1, 0, 0, 0, 0], 22),
            ([1, 1, 1, 1, 1, 130, 9, 0], 25),
            ([1, 1, 1, 1, 1, 1, 1, 7], 27),
        ] {
            crate::icmp_limit::__reset_for_test();
            if passed(&options).is_some() || told() != Some((12, 0, at)) {
                return Err("a wrong option is not told of");
            }
        }
        Ok(())
    })
}
kernel_test_in!("net/ip-ways", a_router_writes_into_the_options);

/// `ip_forward`: a router passes on what came to it alone (PACKET_HOST).
fn a_frame_for_many_is_not_passed_on() -> TestResult {
    in_a_router(|| {
        if arrives(FAR, &[]).len() != 1 {
            return Err("a packet for another host is not passed on");
        }
        for mac in [[0xff; 6], [1, 0, 0x5e, 0, 0, 1]] {
            if !arrives_in_frame_for(mac, FAR, &[]).is_empty() {
                return Err("a packet in a frame for many is passed on");
            }
        }
        Ok(())
    })
}
kernel_test_in!("net/ip-ways", a_frame_for_many_is_not_passed_on);

/// `ip_route_input_slow`: RTN_BROADCAST with `IN_DEV_BFORWARD`.
fn a_packet_to_all_goes_to_their_subnet() -> TestResult {
    in_a_router(|| {
        let set = |all, own| {
            let _ = conf::write(NET, Target::All, Key::BcForwarding, all);
            conf::set_device(A, Key::BcForwarding, own);
            arrives(TO_ALL, &[])
        };
        if !set(0, 1).is_empty() || !set(1, 0).is_empty() {
            return Err("a packet to all goes on without bc_forwarding");
        }
        let sent = set(1, 1);
        if !arrives_in_frame_for([0xff; 6], TO_ALL, &[]).is_empty() {
            return Err("a packet to all in a frame for many goes on");
        }
        if sent.len() != 1 || sent[0].0 != [0xff; 6] || sent[0].1[16..20] != TO_ALL {
            return Err("bc_forwarding has no effect");
        }
        Ok(())
    })
}
kernel_test_in!("net/ip-ways", a_packet_to_all_goes_to_their_subnet);

/// `IPSKB_NOPOLICY`, `DST_NOXFRM`.
fn policies_are_passed_by_where_a_device_says_so() -> TestResult {
    in_a_router(|| {
        let passes = || arrives(FAR, &[]).len() == 1;
        if !passes() {
            return Err("without policies, a packet does not pass");
        }
        let tables = xfrm::net(NET);
        let refused_by_default = |way: u8| {
            let mut policies = tables.spd.lock();
            let is = |own: u8| {
                if own == way {
                    XFRM_USERPOLICY_BLOCK
                } else {
                    XFRM_USERPOLICY_ACCEPT
                }
            };
            policies.default_fwd = is(XFRM_POLICY_FWD);
            policies.default_out = is(XFRM_POLICY_OUT);
        };
        xfrm::active_add(1);
        refused_by_default(XFRM_POLICY_FWD);
        let refused = !passes();
        conf::set_device(A, Key::NoPolicy, 1);
        let passed = passes();
        refused_by_default(XFRM_POLICY_OUT);
        conf::set_device(B, Key::NoXfrm, 1);
        let by_default = passes();
        refused_by_default(0xff);
        conf::set_device(B, Key::NoXfrm, 0);
        let info = UserpolicyInfo {
            sel: Selector {
                family: AF_INET,
                ..Default::default()
            },
            dir: XFRM_POLICY_OUT,
            action: XFRM_POLICY_BLOCK,
            ..Default::default()
        };
        let policy = XfrmPolicy::new(&info, &[], XFRM_POLICY_TYPE_MAIN, Mark::default(), 0);
        let inserted = tables.policy_insert(XFRM_POLICY_OUT, &policy, true).is_ok();
        let kept = !passes();
        conf::set_device(B, Key::NoXfrm, 1);
        let left = passes();
        xfrm::active_sub(1);
        if !refused || !passed {
            return Err("disable_policy is not what lets a packet in");
        }
        if by_default {
            return Err("disable_xfrm lets out what the namespace refuses by default");
        }
        if !inserted || !kept || !left {
            return Err("disable_xfrm is not what lets a packet out");
        }
        Ok(())
    })
}
kernel_test_in!("net/ip-ways", policies_are_passed_by_where_a_device_says_so);

/// `ipv4_default_advmss`: the offered MSS is what the way has room for, no less than
/// `net.ipv4.route.min_adv_mss` of the namespace and no more than a packet holds.
fn the_offered_mss_has_a_floor() -> TestResult {
    use crate::ip_pmtu::{default_advmss, show_min_adv_mss, store_min_adv_mss};
    const NET: u64 = 0x7634_0a55;
    let offered = |mtu| default_advmss(NET, mtu, 40);
    let from_the_start = [offered(1500), offered(68), offered(u32::MAX)] == [1460, 256, 65_495];
    let set = store_min_adv_mss(NET, "4000\n").is_ok()
        && [offered(1500), offered(9000)] == [4000, 8960]
        && show_min_adv_mss(NET) == "4000\n"
        && store_min_adv_mss(NET, "-1").is_ok()
        && offered(1500) == 65_495
        && store_min_adv_mss(NET, "much").is_err();
    crate::ip_pmtu::remove_namespace(NET);
    if !from_the_start || !set || offered(68) != 256 {
        return TestResult::Fail("the offered MSS does not go by min_adv_mss");
    }
    TestResult::Pass
}
kernel_test_in!("net/ip-ways", the_offered_mss_has_a_floor);
