// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What an ICMPv4 error quotes, and what it says about the device that the packet came in on
//! if `net.ipv4.icmp_errors_extension_mask` asks for it (`__icmp_send`, `icmp_ext_append`,
//! net/ipv4/icmp.c of v7.4): Destination Unreachable, Time Exceeded and Parameter Problem
//! messages have the start of the packet, then an Interface Information Object
//! ([`crate::ipv6::icmp_ext`]).

use alloc::vec::Vec;

use narf_lib::sysctl::ipv4_net::{self as sysctl, NetKey};

use crate::ifaddr;
use crate::ipv6::icmp_ext::{device_object, structure, QUOTED};
use crate::pkt::ip_checksum;

/// The header of an ICMP message, and that of an IPv4 packet.
const HEADER: usize = 8;
const IP_HEADER: usize = 20;
/// "Return as much as we can without exceeding 576 bytes".
const MAX_ICMP_ERROR: usize = 576;
/// `icmp_ext_max_len`: the longest extension there is.
const MOST: usize = 44;

/// The error `body` as it leaves for a path with the MTU `mtu` behind a header with `options`
/// bytes of options, about a packet that came in on `iif`, if on any. `None` where not even the header of the packet has room.
pub(crate) fn fit(
    net_ns_id: u64,
    iif: Option<&str>,
    mut body: Vec<u8>,
    mtu: u32,
    options: usize,
) -> Option<Vec<u8>> {
    let room = (mtu as usize)
        .min(MAX_ICMP_ERROR)
        .saturating_sub(IP_HEADER + options + HEADER);
    if room <= IP_HEADER {
        return None;
    }
    if let Some(iif) = iif {
        if let Some(extended) = append(net_ns_id, iif, &body, room) {
            return Some(extended);
        }
    }
    if body.len() > HEADER + room {
        body.truncate(HEADER + room);
        stamp(&mut body);
    }
    Some(body)
}

fn stamp(body: &mut [u8]) {
    body[2..4].fill(0);
    let sum = ip_checksum(body);
    body[2..4].copy_from_slice(&sum.to_be_bytes());
}

/// `icmp_ext_append`, `icmp_ext_iio_iif_append`.
fn append(net_ns_id: u64, iif: &str, body: &[u8], room: usize) -> Option<Vec<u8>> {
    const AFI_IP: u16 = 1;
    const DEST_UNREACH: u8 = 3;
    const TIME_EXCEEDED: u8 = 11;
    const PARAMETER_PROBLEM: u8 = 12;
    let kind = *body.first()?;
    if !matches!(kind, DEST_UNREACH | TIME_EXCEEDED | PARAMETER_PROBLEM)
        || !sysctl::is_on(net_ns_id, NetKey::IcmpErrorsExtensionMask)
        || QUOTED + MOST > room
    {
        return None;
    }
    // `icmp_ext_iio_addr4_find`: the first global unicast address of the device.
    let mut held = ifaddr::iface_addrs(iif).into_iter().map(|held| held.addr.0);
    let addr = held.find(|addr| addr[0] != 127 && addr[0] < 224);
    let addr = addr.map(|addr| (AFI_IP, addr));
    let addr = addr.as_ref().map(|(afi, addr)| (*afi, &addr[..]));
    let object = device_object(net_ns_id, iif, addr)?;
    let mut out = body[..body.len().min(HEADER + QUOTED)].to_vec();
    out.resize(HEADER + QUOTED, 0);
    // The length of the quoted packet in 32-bit words (RFC 4884).
    out[5] = (QUOTED / 4) as u8;
    out.extend_from_slice(&structure(&object));
    stamp(&mut out);
    Some(out)
}

/// `inet_select_addr` with `RT_SCOPE_LINK`: the address of the device `iface` that its
/// packets to `dst` have: one with `dst` in its subnet, else the first.
pub(crate) fn address_for(iface: &str, dst: crate::ipv4::Ipv4Addr) -> Option<[u8; 4]> {
    let held = ifaddr::iface_addrs(iface);
    let near = held.iter().find(|held| held.covers(dst));
    near.or(held.first()).map(|held| held.addr.0)
}

/// `__icmp_send`, `icmp_ext_append`: an error has 576 bytes at the most and less on a path
/// with a small MTU; with `icmp_errors_extension_mask` it has 128 bytes of the packet and then
/// the device that this came in on.
#[cfg(any(test, feature = "kernel-test"))]
fn errors_of_ipv4_name_the_device_if_asked_to() -> narf_kernel_test::TestResult {
    use crate::pkt::ones_complement_sum;
    use crate::pkt_icmp_extra::{build_error, ICMP_REDIRECT, ICMP_TIME_EXCEEDED};
    use narf_kernel_test::TestResult;
    const NET: u64 = 0x7636_00b1;
    const NAME: &str = "icmpext-a";
    fn discard(_: &[u8], _: crate::TxMeta) -> Result<(), ()> {
        Ok(())
    }
    let run = || {
        let packet = alloc::vec![7u8; 100];
        let error = |kind, mtu| fit(NET, Some(NAME), build_error(kind, 0, 0, &packet), mtu, 0);
        let sound = |body: &[u8]| ip_checksum(body) == 0;
        let small = error(ICMP_TIME_EXCEEDED, 68).unwrap_or_default();
        if small.len() != 68 - 20 || !sound(&small) || error(ICMP_TIME_EXCEEDED, 48).is_some() {
            return Err("an error is longer than its path takes");
        }
        if error(ICMP_TIME_EXCEEDED, 1500).is_none_or(|body| body.len() != 108) {
            return Err("an error is extended without being asked to");
        }
        sysctl::set(NET, NetKey::IcmpErrorsExtensionMask, 1);
        if error(ICMP_REDIRECT, 1500).is_none_or(|body| body.len() != 108) {
            return Err("a Redirect is extended");
        }
        let body = error(ICMP_TIME_EXCEEDED, 1500).unwrap_or_default();
        let Some((quoted, extension)) = body.split_at_checked(HEADER + QUOTED) else {
            return Err("the packet is not filled up to 128 bytes");
        };
        if quoted[4..8] != [0, 32, 0, 0] || quoted[8..108] != packet[..] || !sound(&body) {
            return Err("the error does not quote the packet");
        }
        let object = extension.get(4..).unwrap_or_default();
        let dev = crate::iface::ifindex_of(NAME).unwrap_or(0);
        if extension.len() != MOST
            || ones_complement_sum(extension) != 0xffff
            || object[..4] != [0, 40, 2, 0b1111]
            || object[4..8] != dev.to_be_bytes()
            || object[8..16] != [0, 1, 0, 0, 10, 76, 0, 1]
            || object[16] != 20
            || !object[17..].starts_with(NAME.as_bytes())
            || object[36..] != 1500u32.to_be_bytes()
        {
            return Err("the error does not say what the device is");
        }
        let near = crate::ipv4::Ipv4Addr([10, 77, 0, 9]);
        if address_for(NAME, near) != Some([10, 77, 0, 1])
            || address_for(NAME, crate::ipv4::Ipv4Addr([9, 9, 9, 9])) != Some([10, 76, 0, 1])
        {
            return Err("the address nearest to a sender is not the one of its subnet");
        }
        Ok(())
    };
    crate::create_network_namespace(NET);
    crate::iface::register(NAME, [2, 0, 0, 0, 0x76, 0xb1], discard);
    crate::iface::set_net_ns(NAME, NET);
    crate::iface::add_addr(NAME, [10, 76, 0, 1], 24);
    crate::iface::add_addr(NAME, [10, 77, 0, 1], 24);
    let outcome = run();
    crate::iface::unregister(NAME);
    crate::release_network_namespace(NET);
    match outcome {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
#[cfg(any(test, feature = "kernel-test"))]
narf_kernel_test::kernel_test_in!("net/icmp_limit", errors_of_ipv4_name_the_device_if_asked_to);
