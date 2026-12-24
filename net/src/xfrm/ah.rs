// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2002 USAGI/WIDE Project
// Linux sources for portions of this file:
// - net/ipv4/ah4.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/ipv4/ah4.c
//   Original authors: none named in the Linux source file header at v7.3-rc4 — see history: https://github.com/torvalds/linux/commits/v7.3-rc4/net/ipv4/ah4.c
// - net/ipv6/ah6.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/ipv6/ah6.c
//   Original authors: USAGI/WIDE Project (Mitsuru KANDA, Kazunori
//   MIYAZAWA), Kunihiro Ishiguro
// Modified for NARF. Attribution updated 2026-12-15.
// License texts are in the repository LICENSES directory.

//! AH (RFC 4302) for IPv4 and IPv6.
//!
//! The ICV covers the whole packet with the fields a router may change
//! set to zero (RFC 4302 §3.3.3.1): for IPv4 the TOS, flags and fragment
//! offset, TTL, checksum and the mutable options (`ip_clear_mutable_options`);
//! for IPv6 the traffic class, flow label, hop limit and every option
//! whose type has the "may change" bit (`zero_out_mutable_opts`). The AH
//! header is padded to 4 bytes on IPv4 and 8 on IPv6; with ESN the high
//! sequence half is appended to the authenticated data (§3.3.3.2.1).
//!
//! IPv6 extension headers in front of AH are covered as they will look at
//! the final destination (RFC 4302 §3.3.3.1.2, Linux
//! `ipv6_clear_mutable_options`): a routing header whose Segments Left is
//! not zero has its addresses rotated the way RFC 2460 type 0 processing
//! leaves them (`ipv6_rearrange_rthdr`, RFC 2402 Appendix A2) — the final
//! address becomes the destination, the destination joins the list and
//! Segments Left becomes 0 — on output and on input alike; on output a
//! destination options header's Home Address option (RFC 6275 §6.3)
//! trades places with the source address (`ipv6_rearrange_destopt`).
//! Linux applies the type 0 rotation to every routing type: it is exact
//! for type 0 (deprecated by RFC 5095, so only raw packets carry one) and
//! type 2 (RFC 6275 §6.4, one address). RFC 8754 §7.5 leaves AH over a
//! segment routing header (type 4) undefined; NARF computes what Linux
//! computes, so the two agree with each other: an SRH whose Segments
//! Left is 0 is covered as it is, one sent with Segments Left above 0 is
//! covered in the rotated order Linux uses (which an RFC 8754 endpoint's
//! view does not reproduce). NARF does no Mobile IPv6 receive processing:
//! a packet whose Home Address option the IPv6 layer would have swapped
//! is verified as received.

use alloc::vec::Vec;

use super::esp::count_replay_err;
use super::state::XfrmState;
use super::uapi::*;
use super::Mib;

/// Next header, length, reserved, SPI, sequence number.
pub const AH_HDR_LEN: usize = 12;

/// The AH header length (header and padded ICV) on `family`.
pub fn hdr_len(x: &XfrmState, family: u16) -> usize {
    padded_len(x, family, x.ah.as_ref().map_or(0, |a| a.icv_len))
}

/// The AH header with an `icv`-byte ICV, padded for `x` and `family`.
fn padded_len(x: &XfrmState, family: u16, icv: usize) -> usize {
    // `XFRM_ALIGN8` unless an IPv4 SA asks for `XFRM_STATE_ALIGN4`.
    let align = if family == AF_INET && x.flags & XFRM_STATE_ALIGN4 != 0 {
        4
    } else {
        8
    };
    (AH_HDR_LEN + icv).div_ceil(align) * align
}

/// `ip_clear_mutable_options` over the IPv4 header `h` (options
/// included). On output (`final_daddr`) a source route's last hop
/// becomes the destination the ICV covers, as `ah_output` passes
/// `&top_iph->daddr`; input passes a dummy.
fn zero_mutable4(h: &mut [u8], final_daddr: bool) -> Result<(), ()> {
    h[1] = 0;
    h[6] = 0;
    h[7] = 0;
    h[8] = 0;
    h[10] = 0;
    h[11] = 0;
    let mut i = 20;
    while i < h.len() {
        match h[i] {
            0 => return Ok(()),
            1 => {
                i += 1;
                continue;
            }
            _ => {}
        }
        if i + 1 >= h.len() {
            return Err(());
        }
        let l = usize::from(h[i + 1]);
        if l < 2 || i + l > h.len() {
            return Err(());
        }
        // Security, extended security, CIPSO, router alert and RFC 1770
        // (0x80|21) are immutable; everything else is zeroed.
        match h[i] {
            130 | 133 | 134 | 148 | 149 => {}
            // LSRR, SSRR.
            131 | 137 => {
                if l < 6 {
                    return Err(());
                }
                if final_daddr {
                    let hop = [h[i + l - 4], h[i + l - 3], h[i + l - 2], h[i + l - 1]];
                    h[16..20].copy_from_slice(&hop);
                }
                h[i..i + l].fill(0);
            }
            _ => h[i..i + l].fill(0),
        }
        i += l;
    }
    Ok(())
}

/// `zero_out_mutable_opts` for one hop-by-hop or destination options
/// header.
fn zero_mutable_opts6(opt: &mut [u8]) -> Result<(), ()> {
    let mut i = 2;
    while i < opt.len() {
        if opt[i] == 0 {
            i += 1;
            continue;
        }
        if i + 1 >= opt.len() {
            return Err(());
        }
        let l = usize::from(opt[i + 1]) + 2;
        if i + l > opt.len() {
            return Err(());
        }
        if opt[i] & 0x20 != 0 {
            opt[i + 2..i + l].fill(0);
        }
        i += l;
    }
    Ok(())
}

/// `IPV6_TLV_HAO`: the Mobile IPv6 Home Address destination option.
const IPV6_TLV_HAO: u8 = 0xc9;

/// `ipv6_rearrange_destopt` for the destination options header at
/// `v[off..off + len]`: a Home Address option swaps its address with the
/// IPv6 source address. A malformed option stops the walk, as in Linux;
/// `zero_mutable_opts6` then refuses the header.
fn rearrange_destopt6(v: &mut [u8], off: usize, len: usize) {
    let end = off + len;
    let mut i = off + 2;
    while i < end {
        if v[i] == 0 {
            i += 1;
            continue;
        }
        if i + 1 >= end {
            return;
        }
        let l = usize::from(v[i + 1]) + 2;
        if i + l > end {
            return;
        }
        if v[i] == IPV6_TLV_HAO {
            if v[i + 1] != 16 {
                return;
            }
            for k in 0..16 {
                v.swap(i + 2 + k, 8 + k);
            }
        }
        i += l;
    }
}

/// `ipv6_rearrange_rthdr` for the routing header at `v[off..]`: the
/// addresses as the final destination sees them (type 0 processing,
/// RFC 2402 Appendix A2), whatever the routing type, as Linux does.
/// Segments Left above the address count is refused.
fn rearrange_rthdr6(v: &mut [u8], off: usize) -> Result<(), ()> {
    let left = usize::from(v[off + 3]);
    if left == 0 {
        return Ok(());
    }
    let segments = usize::from(v[off + 1]) >> 1;
    if left > segments {
        return Err(());
    }
    v[off + 3] = 0;
    // The addresses follow the 8-byte header (`struct rt0_hdr`); the
    // header's length covers `segments` of them.
    let addr = |i: usize| off + 8 + 16 * i;
    let mut last = [0u8; 16];
    last.copy_from_slice(&v[addr(segments - 1)..addr(segments)]);
    let first = segments - left;
    v.copy_within(addr(first)..addr(segments - 1), addr(first + 1));
    v.copy_within(24..40, addr(first));
    v[24..40].copy_from_slice(&last);
    Ok(())
}

/// `ipv6_clear_mutable_options` over the extension headers in front of
/// AH (`v[40..ah_off]`): hop-by-hop and destination options lose their
/// mutable option data, routing headers are rearranged, and on output a
/// Home Address option is moved into place. Any other header ends the
/// walk. A header that overruns AH is refused.
fn clear_mutable6(v: &mut [u8], ah_off: usize, output: bool) -> Result<(), ()> {
    let mut nh = v[6];
    let mut off = 40;
    while off < ah_off {
        if !matches!(nh, IPPROTO_HOPOPTS | IPPROTO_DSTOPTS | IPPROTO_ROUTING) {
            return Ok(());
        }
        if off + 8 > ah_off {
            return Err(());
        }
        let l = (usize::from(v[off + 1]) + 1) * 8;
        if off + l > ah_off {
            return Err(());
        }
        match nh {
            IPPROTO_ROUTING => rearrange_rthdr6(v, off)?,
            _ => {
                if nh == IPPROTO_DSTOPTS && output {
                    rearrange_destopt6(v, off, l);
                }
                zero_mutable_opts6(&mut v[off..off + l])?;
            }
        }
        nh = v[off];
        off += l;
    }
    Ok(())
}

/// The packet `pkt` (IP header first, AH at `ah_off`, its ICV zeroed)
/// with the mutable fields cleared for the ICV computation.
fn icv_input(pkt: &[u8], ah_off: usize, family: u16, output: bool) -> Result<Vec<u8>, ()> {
    let mut v = pkt.to_vec();
    if family == AF_INET {
        let ihl = usize::from(v[0] & 0x0f) * 4;
        zero_mutable4(&mut v[..ihl], output)?;
    } else {
        if ah_off < 40 || ah_off > v.len() {
            return Err(());
        }
        v[0] &= 0xf0;
        v[1] = 0;
        v[2] = 0;
        v[3] = 0;
        v[7] = 0;
        clear_mutable6(&mut v, ah_off, output)?;
    }
    Ok(v)
}

/// `ah_output`: insert the AH header after the first `hlen` bytes of
/// `pkt` (the IP header and any headers AH follows), whose protocol
/// field the caller has already pointed at AH, and fill in the ICV. The
/// IP length fields must already count the AH header.
pub fn output(
    x: &XfrmState,
    pkt: &mut Vec<u8>,
    hlen: usize,
    nexthdr: u8,
    family: u16,
) -> Result<(), Mib> {
    let ah = x.ah.as_ref().ok_or(Mib::OutStateProtoError)?;
    let (hi, lo, due) = {
        let mut d = x.dynm.lock();
        let (hi, lo) = d.replay.next_output().ok_or(Mib::OutStateSeqError)?;
        (hi, lo, d.replay_update_due())
    };
    if due {
        super::netlink::notify_aevent(x.net_ns_id, x, XFRM_AE_CR);
    }
    let alen = hdr_len(x, family);
    let mut h = alloc::vec![0u8; alen];
    h[0] = nexthdr;
    h[1] = (alen / 4 - 2) as u8;
    wr_be32(&mut h, 4, x.spi());
    wr_be32(&mut h, 8, lo);
    let tail = pkt.split_off(hlen);
    pkt.extend_from_slice(&h);
    pkt.extend_from_slice(&tail);
    let mut data = icv_input(pkt, hlen, family, true).map_err(|_| Mib::OutStateProtoError)?;
    if x.esn() {
        data.extend_from_slice(&hi.to_be_bytes());
    }
    let icv = ah.icv(&data).map_err(|_| Mib::OutStateProtoError)?;
    pkt[hlen + AH_HDR_LEN..hlen + AH_HDR_LEN + icv.len()].copy_from_slice(&icv);
    x.account(pkt.len());
    Ok(())
}

/// The SPI and sequence number of an AH header.
pub fn spi_seq(ah: &[u8]) -> Option<(u32, u32)> {
    if ah.len() < AH_HDR_LEN {
        return None;
    }
    Some((rd_be32(ah, 4), rd_be32(ah, 8)))
}

/// `ah_input`: verify the AH header at `ah_off` of `pkt` and the ICV.
/// Returns the next header and the AH length to remove.
pub fn input(x: &XfrmState, pkt: &[u8], ah_off: usize, family: u16) -> Result<(u8, usize), Mib> {
    let ah = x.ah.as_ref().ok_or(Mib::InStateProtoError)?;
    let h = pkt.get(ah_off..).ok_or(Mib::InHdrError)?;
    let (_, seq) = spi_seq(h).ok_or(Mib::InHdrError)?;
    let alen = (usize::from(h[1]) + 2) * 4;
    // `ah_input`: the length must be the SA's truncated or full ICV,
    // padded as on output.
    if (alen != hdr_len(x, family) && alen != padded_len(x, family, ah.full_len()))
        || alen > h.len()
    {
        return Err(Mib::InHdrError);
    }
    let nexthdr = h[0];
    let seq_hi = {
        let mut d = x.dynm.lock();
        if let Err(e) = d.replay.check(seq) {
            count_replay_err(&mut d.stats, e);
            return Err(Mib::InStateSeqError);
        }
        d.replay.seqhi(seq)
    };
    let mut data = icv_input(pkt, ah_off, family, false).map_err(|_| Mib::InHdrError)?;
    let icv_off = ah_off + AH_HDR_LEN;
    let got = data[icv_off..icv_off + ah.icv_len].to_vec();
    data[icv_off..ah_off + alen].fill(0);
    if x.esn() {
        data.extend_from_slice(&seq_hi.to_be_bytes());
    }
    let want = ah.icv(&data).map_err(|_| Mib::InStateProtoError)?;
    if !super::algo::ct_eq(&want, &got) {
        let mut d = x.dynm.lock();
        d.stats.integrity_failed = d.stats.integrity_failed.wrapping_add(1);
        return Err(Mib::InStateProtoError);
    }
    let due = {
        let mut d = x.dynm.lock();
        if let Err(e) = d.replay.recheck(seq, seq_hi) {
            count_replay_err(&mut d.stats, e);
            return Err(Mib::InStateSeqError);
        }
        d.replay.advance(seq);
        d.replay_update_due()
    };
    if due {
        super::netlink::notify_aevent(x.net_ns_id, x, XFRM_AE_CR);
    }
    x.account(pkt.len());
    Ok((nexthdr, alen))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mutable_v4_fields_and_options() {
        let mut h = [0u8; 28];
        h[0] = 0x47;
        h[1] = 0xb8;
        h[6] = 0x40;
        h[8] = 64;
        h[10] = 0x12;
        // Router alert (kept), then a timestamp option (zeroed).
        h[20..24].copy_from_slice(&[148, 4, 0, 0]);
        h[24..28].copy_from_slice(&[68, 4, 5, 0]);
        zero_mutable4(&mut h, false).unwrap();
        assert_eq!(h[1], 0);
        assert_eq!(h[6], 0);
        assert_eq!(h[8], 0);
        assert_eq!(h[10], 0);
        assert_eq!(&h[20..24], &[148, 4, 0, 0]);
        assert_eq!(&h[24..28], &[0, 0, 0, 0]);
    }

    #[test]
    fn mutable_v6_options() {
        // Hop-by-hop: PadN-free header with a mutable option (type 0x3e).
        let mut o = [59u8, 0, 0x3e, 2, 0xaa, 0xbb, 0x05, 0];
        o[6] = 1;
        zero_mutable_opts6(&mut o).unwrap();
        assert_eq!(&o[4..6], &[0, 0]);
    }

    #[test]
    fn routing_header_final_order() {
        // IPv6 header to address 1, routing header listing 2, 3 with
        // Segments Left 2: the final destination sees 3, with 1, 2 listed.
        let mut v = alloc::vec![0u8; 40 + 8 + 32];
        v[6] = IPPROTO_ROUTING;
        v[39] = 1;
        v[41] = 4;
        v[43] = 2;
        v[63] = 2;
        v[79] = 3;
        rearrange_rthdr6(&mut v, 40).unwrap();
        assert_eq!((v[39], v[43], v[63], v[79]), (3, 0, 1, 2));
        // Segments Left 1 rotates only the last address.
        v[43] = 1;
        rearrange_rthdr6(&mut v, 40).unwrap();
        assert_eq!((v[39], v[43], v[63], v[79]), (2, 0, 1, 3));
        // More segments left than addresses.
        v[43] = 3;
        assert!(rearrange_rthdr6(&mut v, 40).is_err());
    }

    #[test]
    fn home_address_swaps_on_output_only() {
        let mut v = alloc::vec![0u8; 40 + 24 + 12];
        v[6] = IPPROTO_DSTOPTS;
        v[23] = 7; // source
        v[40] = IPPROTO_AH;
        v[41] = 2;
        v[42..46].copy_from_slice(&[1, 2, 0, 0]);
        v[46] = IPV6_TLV_HAO;
        v[47] = 16;
        v[63] = 9; // home address
        let out = icv_input(&v, 64, AF_INET6, true).unwrap();
        assert_eq!((out[23], out[63]), (9, 7));
        let inp = icv_input(&v, 64, AF_INET6, false).unwrap();
        assert_eq!((inp[23], inp[63]), (7, 9));
        // A header running past AH is refused.
        v[41] = 3;
        assert!(icv_input(&v, 64, AF_INET6, false).is_err());
    }
}
