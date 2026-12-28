// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What an ICMPv6 error says about the device that the packet came in on, if
//! `net.ipv6.icmp.errors_extension_mask` asks for it (`icmp6_ext_append`, net/ipv6/icmp.c
//! of v7.4; RFC 4884, RFC 5837): Destination Unreachable and Time Exceeded messages have
//! the start of the packet, then an Interface Information Object.

use alloc::vec::Vec;

use narf_lib::sysctl::ipv6_net::{self as sysctl, NetKey};

use super::addrs::{self, AddrState};
use crate::iface;
use crate::pkt::ones_complement_sum;

/// `ICMP_EXT_ORIG_DGRAM_MIN_LEN`: so many bytes of the packet are there, zeros where it is
/// shorter.
pub(crate) const QUOTED: usize = 128;
/// The header of an ICMPv6 message.
const HEADER: usize = 8;

/// `ICMP_EXT_CTYPE_IIO_*` of the role `ICMP_EXT_CTYPE_IIO_ROLE_IIF`: what the object has.
const MTU: u8 = 1 << 0;
const NAME: u8 = 1 << 1;
const ADDRESS: u8 = 1 << 2;
const IFINDEX: u8 = 1 << 3;

/// The error `body`, which quotes `packet`, with what there is to say about the device
/// `name` that this came in on. `None` where that is not asked for.
pub(crate) fn append(net_ns_id: u64, name: &str, body: &[u8], packet: &[u8]) -> Option<Vec<u8>> {
    const DEST_UNREACH: u8 = 1;
    const TIME_EXCEED: u8 = 3;
    let kind = *body.first()?;
    if !matches!(kind, DEST_UNREACH | TIME_EXCEED)
        || !sysctl::is_on(net_ns_id, NetKey::IcmpErrorsExtensionMask)
    {
        return None;
    }
    const AFI_IP6: u16 = 2;
    let addr = global_address(net_ns_id, name);
    let addr = addr.as_ref().map(|addr| (AFI_IP6, &addr[..]));
    let object = device_object(net_ns_id, name, addr)?;
    let mut out = body.get(..HEADER)?.to_vec();
    // The length of the quoted packet in 64-bit words.
    out[4] = (QUOTED / 8) as u8;
    out.extend_from_slice(&packet[..packet.len().min(QUOTED)]);
    out.resize(HEADER + QUOTED, 0);
    out.extend_from_slice(&structure(&object));
    Some(out)
}

/// `struct icmp_ext_hdr`: version 2, and the checksum of it and the `object` that follows.
pub(crate) fn structure(object: &[u8]) -> Vec<u8> {
    let mut extension = alloc::vec![0x20, 0, 0, 0];
    extension.extend_from_slice(object);
    let sum = !ones_complement_sum(&extension);
    extension[2..4].copy_from_slice(&sum.to_be_bytes());
    extension
}

/// `icmp6_ext_iio_iif_append`, `icmp_ext_iio_iif_append`: the number of the device, a global
/// address of it with its family if it has one, its name and its MTU.
pub(crate) fn device_object(
    net_ns_id: u64,
    name: &str,
    addr: Option<(u16, &[u8])>,
) -> Option<Vec<u8>> {
    const CLASS: u8 = 2;
    /// `struct icmp_ext_iio_name_subobj`: its length and 16 bytes, up to a multiple of 4.
    const NAME_LEN: usize = 20;
    let dev = iface::lookup_in(net_ns_id, name)?;
    let mut has = IFINDEX | NAME | MTU;
    let mut object = alloc::vec![0, 0, CLASS, 0];
    object.extend_from_slice(&dev.ifindex.to_be_bytes());
    if let Some((family, addr)) = addr {
        has |= ADDRESS;
        object.extend_from_slice(&family.to_be_bytes());
        object.extend_from_slice(&[0; 2]);
        object.extend_from_slice(addr);
    }
    let shown = iface::ifname_of(name);
    let shown = shown.as_bytes();
    let mut sub = alloc::vec![NAME_LEN as u8];
    sub.extend_from_slice(&shown[..shown.len().min(15)]);
    sub.resize(NAME_LEN, 0);
    object.extend_from_slice(&sub);
    object.extend_from_slice(&dev.mtu.to_be_bytes());
    let len = object.len() as u16;
    object[..2].copy_from_slice(&len.to_be_bytes());
    object[3] = has;
    Some(object)
}

/// `icmp6_ext_iio_addr6_find`: the first global unicast address of the device that no other
/// node may have.
fn global_address(net_ns_id: u64, name: &str) -> Option<[u8; 16]> {
    // `ipv6_addr_type`: neither a group, nor link-local or site-local, nor `::`, `::1` or one
    // that stands for an IPv4 address.
    let is_global = |a: &[u8; 16]| {
        let of_link_or_site = a[0] == 0xfe && a[1] & 0x80 != 0;
        let special = a[..10] == [0; 10] && matches!(a[10..12], [0, 0] | [0xff, 0xff]);
        a[0] != 0xff && !of_link_or_site && !special
    };
    let mut held = addrs::shown_in(net_ns_id).into_iter();
    let found = held.find(|ifa| {
        ifa.addr.iface == name
            && !matches!(ifa.addr.state, AddrState::Tentative | AddrState::Duplicate)
            && is_global(&ifa.addr.addr)
    });
    found.map(|ifa| ifa.addr.addr)
}
