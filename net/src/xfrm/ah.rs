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
//! IPv6 routing headers are not rearranged: AH over a packet that has one
//! is refused.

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

/// The packet `pkt` (IP header first, AH at `ah_off`, its ICV zeroed)
/// with the mutable fields cleared for the ICV computation.
fn icv_input(pkt: &[u8], ah_off: usize, family: u16, output: bool) -> Result<Vec<u8>, ()> {
    let mut v = pkt.to_vec();
    if family == AF_INET {
        let ihl = usize::from(v[0] & 0x0f) * 4;
        zero_mutable4(&mut v[..ihl], output)?;
    } else {
        v[0] &= 0xf0;
        v[1] = 0;
        v[2] = 0;
        v[3] = 0;
        v[7] = 0;
        let mut nh = v[6];
        let mut off = 40;
        while off < ah_off {
            match nh {
                0 | 60 => {
                    let l = (usize::from(*v.get(off + 1).ok_or(())?) + 1) * 8;
                    if off + l > ah_off {
                        return Err(());
                    }
                    zero_mutable_opts6(&mut v[off..off + l])?;
                    nh = v[off];
                    off += l;
                }
                _ => return Err(()),
            }
        }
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
}
