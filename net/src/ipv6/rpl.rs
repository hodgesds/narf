// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The source routes of low-power networks (RFC 6554; `ipv6_rpl_srh_rcv`,
//! net/ipv6/exthdrs.c, and net/ipv6/rpl.c of v7.4): a device where
//! `net.ipv6.conf.{all,<dev>}.rpl_seg_enabled` are both on takes packets that this host is
//! on the way of, and sends them on to the next one. The addresses in the header leave out
//! what they have in common with the destination, so that it is made anew at each.

use alloc::vec::Vec;

use narf_lib::sysctl::ipv6::Key;

use super::addrs;
use super::exthdrs::{is_group, least, Chain, Step, HEADER_FIELD};
use super::mib::Ip6;
use super::seg6::take_out;
use crate::ipv6_stack::Icmp6ErrorKind;
use crate::pkt_ipv6::IPV6_HDR_LEN;

/// `IPV6_SRCRT_TYPE_3`.
pub(super) const TYPE: u8 = 3;

/// Offsets in `struct ipv6_rpl_sr_hdr`: that of how many bytes the addresses leave out is
/// followed by that of how much is behind them.
const SEGMENTS_LEFT: usize = 3;
const LEFT_OUT: usize = 4;
const PAD: usize = 5;
const SEGMENTS: usize = 8;

/// `IPV6_RPL_BEST_ADDR_COMPRESSION`.
const MOST_LEFT_OUT: usize = 15;
/// How many addresses a route has at most.
const MOST: usize = 127;

/// `ipv6_rpl_srh_rcv`: the source routing header of `len` bytes is next in `chain`.
pub(super) fn receive(chain: &mut Chain<'_>, mut len: usize) -> Step {
    const IPV6: u8 = 41;
    if least(chain.net_ns_id, chain.iface, Key::RplSegEnabled) == 0 {
        return Step::Done;
    }
    while chain.packet[chain.at + SEGMENTS_LEFT] != 0 {
        let Some(new_len) = advance(chain, len) else {
            return Step::Done;
        };
        len = new_len;
        if !chain.go_on() {
            return Step::Done;
        }
    }
    if chain.packet[chain.at] == IPV6 {
        return take_out(chain, len);
    }
    chain.pass_route(len);
    Step::Next
}

/// The next address of the route becomes the destination of the packet, and takes the place
/// of the one before. Returns the new length of the header, or `None` if the packet is
/// dropped.
fn advance(chain: &mut Chain<'_>, len: usize) -> Option<usize> {
    let (at, dst) = (chain.at, chain.dst());
    let header = &chain.packet[at..at + len];
    let mut segments = addresses(header, &dst)?;
    let left = usize::from(header[SEGMENTS_LEFT]);
    if left > segments.len() {
        chain.count(Ip6::InHdrErrors);
        let pointer = (at + SEGMENTS_LEFT) as u32;
        chain.tell(Icmp6ErrorKind::ParameterProblem(HEADER_FIELD, pointer));
        return None;
    }
    chain.packet.to_mut()[at + SEGMENTS_LEFT] -= 1;
    let place = segments.len() - left;
    let next = segments[place];
    if is_group(&next) {
        return None;
    }
    if comes_back(chain.net_ns_id, &segments) {
        chain.tell(Icmp6ErrorKind::ParameterProblem(HEADER_FIELD, 0));
        return None;
    }
    segments[place] = dst;
    chain.set_dst(&next);
    let packet = chain.packet.to_mut();
    let new = build(packet[at], packet[at + SEGMENTS_LEFT], &next, &segments)?;
    let new_len = new.len();
    drop(packet.splice(at..at + len, new));
    let payload = u16::try_from(packet.len() - IPV6_HDR_LEN).ok()?;
    packet[4..6].copy_from_slice(&payload.to_be_bytes());
    Some(new_len)
}

/// `ipv6_rpl_srh_decompress`: the addresses in `header` of a packet to `dst`. `None` if its
/// length is not that of a number of them, or of too many.
fn addresses(header: &[u8], dst: &[u8; 16]) -> Option<Vec<[u8; 16]>> {
    let shared = usize::from(header[LEFT_OUT] >> 4);
    let shared_by_last = usize::from(header[LEFT_OUT] & 15);
    let behind = usize::from(header[PAD] >> 4) + 16 - shared_by_last;
    let others = header.get(SEGMENTS..header.len().checked_sub(behind)?)?;
    let size = 16 - shared;
    if others.len() % size != 0 || others.len() / size + 1 > MOST {
        return None;
    }
    let whole = |rest: &[u8]| {
        let mut address = *dst;
        address[16 - rest.len()..].copy_from_slice(rest);
        address
    };
    let mut addresses: Vec<_> = others.chunks_exact(size).map(whole).collect();
    let last = SEGMENTS + others.len();
    addresses.push(whole(&header[last..last + 16 - shared_by_last]));
    Some(addresses)
}

/// `ipv6_rpl_srh_compress`: the header with `segments` for a packet to `dst`. `None` if they
/// are too many for one.
fn build(next: u8, left: u8, dst: &[u8; 16], segments: &[[u8; 16]]) -> Option<Vec<u8>> {
    let in_common = |segment: &[u8; 16]| {
        let same = segment.iter().zip(dst).take_while(|(a, b)| a == b);
        same.count().min(MOST_LEFT_OUT)
    };
    let (last, others) = segments.split_last()?;
    let shared = others.iter().map(in_common).min();
    let shared = shared.unwrap_or(MOST_LEFT_OUT);
    let shared_by_last = in_common(last);
    let size = others.len() * (16 - shared) + 16 - shared_by_last;
    let units = size.div_ceil(8);
    let left_out = (shared << 4) | shared_by_last;
    let pad = units * 8 - size;
    let mut header = Vec::with_capacity(SEGMENTS + units * 8);
    header.extend_from_slice(&[next, u8::try_from(units).ok()?, TYPE, left]);
    header.extend_from_slice(&[left_out as u8, (pad << 4) as u8, 0, 0]);
    for segment in others {
        header.extend_from_slice(&segment[shared..]);
    }
    header.extend_from_slice(&last[shared_by_last..]);
    header.resize(SEGMENTS + units * 8, 0);
    Some(header)
}

/// `ipv6_chk_rpl_srh_loop`: whether the route leaves this host, which has two of
/// `segments` by then, and comes back.
fn comes_back(net_ns_id: u64, segments: &[[u8; 16]]) -> bool {
    let (mut ours, mut left) = (0, false);
    for segment in segments {
        if !addrs::has_holder_in(net_ns_id, segment) {
            left = true;
        } else if ours > 1 && left {
            return true;
        } else {
            left = false;
            ours += 1;
        }
    }
    false
}
