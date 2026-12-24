// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - include/net/xfrm.h (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/include/net/xfrm.h
//   Original authors: none named in the Linux source file header at v7.3-rc4 — see history: https://github.com/torvalds/linux/commits/v7.3-rc4/include/net/xfrm.h
// - net/xfrm/xfrm_policy.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/xfrm/xfrm_policy.c
//   Original authors: Mitsuru KANDA (USAGI), Kazunori MIYAZAWA (USAGI), Kunihiro Ishiguro, YOSHIFUJI Hideaki, Derek Atkins
// Modified for NARF. Attribution updated 2026-12-15.
// License texts are in the repository LICENSES directory.

//! Flows and selectors: the packet's 5-tuple as the SPD and SAD see it
//! (Linux `struct flowi` built by `xfrm_decode_session`), and
//! `xfrm_selector_match`.

use super::uapi::*;

/// A decoded packet (`struct flowi4` / `flowi6` as `xfrm_decode_session`
/// fills it). For ICMP the "ports" are the type (source) and code
/// (destination), as `xfrm_flowi_sport` / `xfrm_flowi_dport` read them;
/// for GRE the key halves.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Flow {
    pub family: u16,
    pub daddr: XAddr,
    pub saddr: XAddr,
    pub proto: u8,
    pub sport: u16,
    pub dport: u16,
    /// `flowi_oif` (output) / `flowi_iif` is not matched by selectors.
    pub oif: i32,
    /// `flowi_mark`.
    pub mark: u32,
}

/// IPv4 address into an `xfrm_address_t`.
pub fn a4(a: [u8; 4]) -> XAddr {
    let mut x = [0u8; 16];
    x[..4].copy_from_slice(&a);
    x
}

/// The first four bytes of an `xfrm_address_t`.
pub fn v4(a: &XAddr) -> [u8; 4] {
    [a[0], a[1], a[2], a[3]]
}

/// `addr4_match` / `addr_match`: the first `prefixlen` bits equal.
pub fn prefix_match(a: &XAddr, b: &XAddr, prefixlen: u8, family: u16) -> bool {
    let max = if family == AF_INET { 32 } else { 128 };
    let bits = usize::from(prefixlen.min(max));
    let whole = bits / 8;
    if a[..whole] != b[..whole] {
        return false;
    }
    let rem = bits % 8;
    if rem == 0 {
        return true;
    }
    let mask = 0xffu8 << (8 - rem);
    (a[whole] ^ b[whole]) & mask == 0
}

/// `xfrm_addr_equal` for `family`.
pub fn addr_equal(a: &XAddr, b: &XAddr, family: u16) -> bool {
    if family == AF_INET {
        a[..4] == b[..4]
    } else {
        a == b
    }
}

/// `xfrm_addr_any`.
pub fn addr_any(a: &XAddr, family: u16) -> bool {
    if family == AF_INET {
        a[..4] == [0; 4]
    } else {
        *a == [0; 16]
    }
}

/// `xfrm_selector_match` (`__xfrm4_selector_match` /
/// `__xfrm6_selector_match`): the selector's family decides, a flow of
/// another family never matches.
pub fn selector_match(sel: &Selector, fl: &Flow, family: u16) -> bool {
    if family != AF_INET && family != AF_INET6 {
        return false;
    }
    if fl.family != family {
        return false;
    }
    prefix_match(&fl.daddr, &sel.daddr, sel.prefixlen_d, family)
        && prefix_match(&fl.saddr, &sel.saddr, sel.prefixlen_s, family)
        && (fl.dport ^ sel.dport) & sel.dport_mask == 0
        && (fl.sport ^ sel.sport) & sel.sport_mask == 0
        && (fl.proto == sel.proto || sel.proto == 0)
        && (fl.oif == sel.ifindex || sel.ifindex == 0)
}

/// `xfrm4_init_tempsel` / `xfrm6_init_tempsel`: the host-wide selector a
/// larval (ACQUIRE) state carries for `fl`.
pub fn tempsel(fl: &Flow) -> Selector {
    let host = if fl.family == AF_INET { 32 } else { 128 };
    Selector {
        daddr: fl.daddr,
        saddr: fl.saddr,
        dport: fl.dport,
        dport_mask: 0xffff,
        sport: fl.sport,
        sport_mask: 0xffff,
        family: fl.family,
        prefixlen_d: host,
        prefixlen_s: host,
        proto: fl.proto,
        ifindex: fl.oif,
        user: 0,
    }
}

/// The ports of an upper-layer header `l4` of protocol `proto`
/// (`decode_session4` / `decode_session6` → `xfrm_flowi_sport` /
/// `xfrm_flowi_dport`).
pub fn l4_ports(proto: u8, l4: &[u8]) -> (u16, u16) {
    match proto {
        IPPROTO_TCP | IPPROTO_UDP | IPPROTO_UDPLITE | IPPROTO_SCTP if l4.len() >= 4 => (
            u16::from_be_bytes([l4[0], l4[1]]),
            u16::from_be_bytes([l4[2], l4[3]]),
        ),
        IPPROTO_ICMP | IPPROTO_ICMPV6 if l4.len() >= 2 => (u16::from(l4[0]), u16::from(l4[1])),
        IPPROTO_MH if l4.len() >= 3 => (u16::from(l4[2]), 0),
        IPPROTO_GRE if l4.len() >= 8 && l4[0] & 0x20 != 0 => {
            // GRE key present: the key follows the 4-byte base header
            // (and the checksum word when C is set).
            let off = if l4[0] & 0x80 != 0 { 8 } else { 4 };
            if l4.len() < off + 4 {
                return (0, 0);
            }
            (
                u16::from_be_bytes([l4[off], l4[off + 1]]),
                u16::from_be_bytes([l4[off + 2], l4[off + 3]]),
            )
        }
        _ => (0, 0),
    }
}

/// Decode an IPv4 packet into a flow (`decode_session4`). Non-first
/// fragments carry no ports.
pub fn flow4(pkt: &[u8]) -> Option<Flow> {
    if pkt.len() < 20 || pkt[0] >> 4 != 4 {
        return None;
    }
    let ihl = usize::from(pkt[0] & 0x0f) * 4;
    if ihl < 20 || pkt.len() < ihl {
        return None;
    }
    let total = usize::from(u16::from_be_bytes([pkt[2], pkt[3]])).min(pkt.len());
    let frag = u16::from_be_bytes([pkt[6], pkt[7]]) & 0x1fff;
    let proto = pkt[9];
    let (sport, dport) = if frag == 0 && total > ihl {
        l4_ports(proto, &pkt[ihl..total])
    } else {
        (0, 0)
    };
    Some(Flow {
        family: AF_INET,
        daddr: a4([pkt[16], pkt[17], pkt[18], pkt[19]]),
        saddr: a4([pkt[12], pkt[13], pkt[14], pkt[15]]),
        proto,
        sport,
        dport,
        oif: 0,
        mark: 0,
    })
}

/// The upper-layer protocol and its offset after the IPv6 extension
/// headers xfrm skips (`decode_session6`): hop-by-hop, routing,
/// destination options and fragment headers. ESP / AH / IPComp end the
/// walk as upper layers.
pub fn ipv6_upper(pkt: &[u8]) -> Option<(u8, usize, bool)> {
    if pkt.len() < 40 {
        return None;
    }
    let mut nh = pkt[6];
    let mut off = 40usize;
    let mut fragmented = false;
    loop {
        match nh {
            IPPROTO_HOPOPTS | IPPROTO_ROUTING | IPPROTO_DSTOPTS => {
                if pkt.len() < off + 2 {
                    return None;
                }
                let next = pkt[off];
                off += (usize::from(pkt[off + 1]) + 1) * 8;
                nh = next;
            }
            IPPROTO_FRAGMENT => {
                if pkt.len() < off + 8 {
                    return None;
                }
                let next = pkt[off];
                if u16::from_be_bytes([pkt[off + 2], pkt[off + 3]]) & 0xfff8 != 0 {
                    fragmented = true;
                }
                off += 8;
                nh = next;
            }
            _ => return Some((nh, off.min(pkt.len()), fragmented)),
        }
    }
}

/// Decode an IPv6 packet into a flow (`decode_session6`).
pub fn flow6(pkt: &[u8]) -> Option<Flow> {
    if pkt.len() < 40 || pkt[0] >> 4 != 6 {
        return None;
    }
    let (proto, off, fragmented) = ipv6_upper(pkt)?;
    let end = (40 + usize::from(u16::from_be_bytes([pkt[4], pkt[5]]))).min(pkt.len());
    let (sport, dport) = if !fragmented && end > off {
        l4_ports(proto, &pkt[off..end])
    } else {
        (0, 0)
    };
    let mut daddr = [0u8; 16];
    daddr.copy_from_slice(&pkt[24..40]);
    let mut saddr = [0u8; 16];
    saddr.copy_from_slice(&pkt[8..24]);
    Some(Flow {
        family: AF_INET6,
        daddr,
        saddr,
        proto,
        sport,
        dport,
        oif: 0,
        mark: 0,
    })
}

/// Decode an IP packet of either family.
pub fn flow_of(pkt: &[u8]) -> Option<Flow> {
    match pkt.first().map(|b| b >> 4) {
        Some(4) => flow4(pkt),
        Some(6) => flow6(pkt),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selector_prefixes_ports_proto() {
        let sel = Selector {
            daddr: a4([10, 1, 0, 0]),
            saddr: a4([10, 2, 0, 0]),
            prefixlen_d: 16,
            prefixlen_s: 24,
            dport: 443,
            dport_mask: 0xffff,
            family: AF_INET,
            proto: IPPROTO_TCP,
            ..Default::default()
        };
        let mut fl = Flow {
            family: AF_INET,
            daddr: a4([10, 1, 9, 9]),
            saddr: a4([10, 2, 0, 7]),
            proto: IPPROTO_TCP,
            sport: 5555,
            dport: 443,
            ..Default::default()
        };
        assert!(selector_match(&sel, &fl, AF_INET));
        fl.dport = 80;
        assert!(!selector_match(&sel, &fl, AF_INET));
        fl.dport = 443;
        fl.saddr = a4([10, 2, 1, 7]);
        assert!(!selector_match(&sel, &fl, AF_INET));
        fl.saddr = a4([10, 2, 0, 7]);
        fl.proto = IPPROTO_UDP;
        assert!(!selector_match(&sel, &fl, AF_INET));
        assert!(!selector_match(&sel, &fl, AF_INET6));
        assert!(prefix_match(
            &a4([10, 0, 0, 1]),
            &a4([10, 0, 0, 0]),
            31,
            AF_INET
        ));
        assert!(!prefix_match(
            &a4([10, 0, 0, 2]),
            &a4([10, 0, 0, 0]),
            31,
            AF_INET
        ));
    }

    #[test]
    fn decode_v4_and_v6() {
        let mut p = [0u8; 28];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&28u16.to_be_bytes());
        p[9] = IPPROTO_UDP;
        p[12..16].copy_from_slice(&[1, 2, 3, 4]);
        p[16..20].copy_from_slice(&[5, 6, 7, 8]);
        p[20..22].copy_from_slice(&500u16.to_be_bytes());
        p[22..24].copy_from_slice(&4500u16.to_be_bytes());
        let f = flow4(&p).unwrap();
        assert_eq!((f.sport, f.dport, f.proto), (500, 4500, IPPROTO_UDP));
        let mut q = [0u8; 48];
        q[0] = 0x60;
        q[4..6].copy_from_slice(&8u16.to_be_bytes());
        q[6] = IPPROTO_ICMPV6;
        q[40] = 128;
        q[41] = 0;
        let f = flow6(&q).unwrap();
        assert_eq!((f.sport, f.dport, f.proto), (128, 0, IPPROTO_ICMPV6));
    }
}
