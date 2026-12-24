// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Transmit hash policies: `__bond_xmit_hash` and its helpers
//! (`drivers/net/bonding/bond_main.c`), which spread flows over the slaves
//! of `balance-xor`, `802.3ad` and `balance-tlb` without dynamic balancing.
//!
//! Linux hashes the bytes of the addresses and ports as they lie in the
//! packet (`__be32` read as a native word), and so does this: a flow lands
//! on the same slave number as on Linux.

use super::{
    BOND_XMIT_POLICY_ENCAP23, BOND_XMIT_POLICY_ENCAP34, BOND_XMIT_POLICY_LAYER2,
    BOND_XMIT_POLICY_LAYER23, BOND_XMIT_POLICY_LAYER34, BOND_XMIT_POLICY_VLAN_SRCMAC,
};
use crate::pkt::ETH_HDR_LEN;

const ETH_P_IP: u16 = 0x0800;
const ETH_P_IPV6: u16 = 0x86dd;
const ETH_P_TEB: u16 = 0x6558;

const IPPROTO_ICMP: u8 = 1;
const IPPROTO_IPIP: u8 = 4;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
const IPPROTO_DCCP: u8 = 33;
const IPPROTO_IPV6: u8 = 41;
const IPPROTO_GRE: u8 = 47;
const IPPROTO_ESP: u8 = 50;
const IPPROTO_AH: u8 = 51;
const IPPROTO_ICMPV6: u8 = 58;
const IPPROTO_SCTP: u8 = 132;
const IPPROTO_UDPLITE: u8 = 136;

/// `MAX_FLOW_DISSECT_HDRS`: the headers the encapsulation policies follow.
const MAX_FLOW_DISSECT_HDRS: usize = 15;

/// `struct flow_keys`, folded as `flow_get_u32_src` / `flow_get_u32_dst`
/// read it.
#[derive(Clone, Copy, Debug, Default)]
struct FlowKeys {
    src: u32,
    dst: u32,
    /// `ports.ports`.
    ports: u32,
    /// `struct flow_dissector_key_icmp` as one word: type, code, id.
    icmp: u32,
    icmp_id: u16,
}

fn word(bytes: &[u8], at: usize) -> Option<u32> {
    let raw: [u8; 4] = bytes.get(at..at + 4)?.try_into().ok()?;
    Some(u32::from_ne_bytes(raw))
}

fn be16(bytes: &[u8], at: usize) -> Option<u16> {
    let raw: [u8; 2] = bytes.get(at..at + 2)?.try_into().ok()?;
    Some(u16::from_be_bytes(raw))
}

/// The frame as Linux sees the skb: the tags in the bytes skipped, the outer
/// one beside them (`skb_vlan_tag_get`).
struct View<'a> {
    frame: &'a [u8],
    /// `ethhdr->h_proto` / `skb->protocol` behind the tags.
    proto: u16,
    /// `skb_network_offset`.
    nhoff: usize,
    tci: u16,
}

impl<'a> View<'a> {
    fn new(frame: &'a [u8], vlan_tag: Option<u16>) -> Option<Self> {
        let mut proto = be16(frame, 12)?;
        let mut nhoff = ETH_HDR_LEN;
        let mut tci = vlan_tag;
        for _ in 0..crate::rx_core::VLAN_MAX_DEPTH {
            if !crate::raw_sock::eth_type_vlan(proto) {
                break;
            }
            let tag = be16(frame, nhoff)?;
            proto = be16(frame, nhoff + 2)?;
            nhoff += crate::rx_core::VLAN_HLEN;
            tci = tci.or(Some(tag));
        }
        Some(Self {
            frame,
            proto,
            nhoff,
            tci: tci.unwrap_or(0),
        })
    }

    /// `bond_eth_hash`.
    fn eth_hash(&self) -> u32 {
        u32::from(self.frame[5]) ^ u32::from(self.frame[11]) ^ u32::from(self.proto)
    }

    /// `bond_vlan_srcmac_hash`.
    fn vlan_srcmac_hash(&self) -> u32 {
        let half = |at: usize| {
            self.frame[at..at + 3]
                .iter()
                .fold(0u32, |acc, b| (acc << 8) | u32::from(*b))
        };
        u32::from(self.tci) ^ half(6) ^ half(9)
    }
}

/// `skb_flow_get_ports` (`proto_ports_offset`).
fn flow_get_ports(frame: &[u8], thoff: usize, ip_proto: u8) -> u32 {
    let off = match ip_proto {
        IPPROTO_TCP | IPPROTO_UDP | IPPROTO_DCCP | IPPROTO_ESP | IPPROTO_SCTP | IPPROTO_UDPLITE => {
            0
        }
        IPPROTO_AH => 4,
        _ => return 0,
    };
    word(frame, thoff + off).unwrap_or(0)
}

/// `bond_flow_ip`: the addresses of the IP header at `nhoff`, which moves
/// past it, and its transport protocol (`None` for a fragment, whose ports
/// only the first one carries).
fn flow_ip(
    frame: &[u8],
    l2_proto: u16,
    nhoff: &mut usize,
    fk: &mut FlowKeys,
    l34: bool,
) -> Option<Option<u8>> {
    let at = *nhoff;
    let ip_proto = match l2_proto {
        ETH_P_IP => {
            let iph = frame.get(at..at + 20)?;
            fk.src = word(iph, 12)?;
            fk.dst = word(iph, 16)?;
            *nhoff += usize::from(iph[0] & 0x0f) << 2;
            // `ip_is_fragment`: IP_MF or an offset.
            let frag = u16::from_be_bytes([iph[6], iph[7]]) & 0x3fff != 0;
            (!frag).then_some(iph[9])
        }
        ETH_P_IPV6 => {
            let ip6h = frame.get(at..at + 40)?;
            let fold = |from: usize| (0..4).filter_map(|i| word(ip6h, from + i * 4)).fold(0, xor);
            fk.src = fold(8);
            fk.dst = fold(24);
            *nhoff += 40;
            Some(ip6h[6])
        }
        _ => return None,
    };
    if l34 {
        if let Some(proto) = ip_proto {
            fk.ports = flow_get_ports(frame, *nhoff, proto);
        }
    }
    Some(ip_proto)
}

fn xor(a: u32, b: u32) -> u32 {
    a ^ b
}

/// `skb_flow_get_icmp_tci`: type and code, and the id of the messages that
/// carry one (`icmp_has_id`), 1 for an id of 0.
fn flow_get_icmp(frame: &[u8], thoff: usize, fk: &mut FlowKeys) -> Option<u8> {
    let ih = frame.get(thoff..thoff + 8)?;
    // ECHOREPLY, ECHO, TIMESTAMP, TIMESTAMPREPLY, ICMPV6_ECHO_REQUEST/REPLY.
    let id = if matches!(ih[0], 0 | 8 | 13 | 14 | 128 | 129) {
        u16::from_be_bytes([ih[4], ih[5]]).max(1)
    } else {
        0
    };
    let raw = id.to_ne_bytes();
    fk.icmp = u32::from_ne_bytes([ih[0], ih[1], raw[0], raw[1]]);
    fk.icmp_id = id;
    Some(ih[0])
}

/// `bond_flow_dissect` for the policies that read the outer headers only.
fn flow_dissect(view: &View<'_>, l34: bool) -> Option<FlowKeys> {
    let mut fk = FlowKeys::default();
    let mut nhoff = view.nhoff;
    let proto = flow_ip(view.frame, view.proto, &mut nhoff, &mut fk, l34)?;
    // An ICMP error carries the header of the packet it is about: hash it
    // with that packet's flow.
    let err = match proto {
        // `icmp_is_err`.
        Some(IPPROTO_ICMP) => flow_get_icmp(view.frame, nhoff, &mut fk)
            .is_some_and(|ty| matches!(ty, 3 | 4 | 5 | 11 | 12)),
        // `icmpv6_is_err`.
        Some(IPPROTO_ICMPV6) => {
            flow_get_icmp(view.frame, nhoff, &mut fk).is_some_and(|ty| matches!(ty, 1..=4))
        }
        _ => false,
    };
    if err {
        nhoff += 8;
        flow_ip(view.frame, view.proto, &mut nhoff, &mut fk, l34)?;
    }
    Some(fk)
}

/// `__skb_flow_dissect` with `flow_keys_bonding`, for the encapsulation
/// policies: the addresses and ports inside IPIP, 6in4 / 4in6 and GRE.
fn flow_dissect_encap(view: &View<'_>) -> Option<FlowKeys> {
    let mut fk = FlowKeys::default();
    let mut nhoff = view.nhoff;
    let mut l2 = view.proto;
    let mut seen_ip = false;
    for _ in 0..MAX_FLOW_DISSECT_HDRS {
        // A header the tunnel names but the frame does not hold in full ends
        // the walk with what the outer ones gave.
        let Some(proto) = flow_ip(view.frame, l2, &mut nhoff, &mut fk, false) else {
            return seen_ip.then_some(fk);
        };
        seen_ip = true;
        match proto {
            Some(IPPROTO_IPIP) => l2 = ETH_P_IP,
            Some(IPPROTO_IPV6) => l2 = ETH_P_IPV6,
            Some(IPPROTO_GRE) => {
                let (Some(flags), Some(inner)) =
                    (be16(view.frame, nhoff), be16(view.frame, nhoff + 2))
                else {
                    return Some(fk);
                };
                // "Only look inside GRE without routing", version 0.
                if flags & 0x4007 != 0 {
                    return Some(fk);
                }
                nhoff += 4;
                for bit in [0x8000u16, 0x2000, 0x1000] {
                    if flags & bit != 0 {
                        nhoff += 4;
                    }
                }
                l2 = inner;
                if inner == ETH_P_TEB {
                    let Some(ty) = be16(view.frame, nhoff + 12) else {
                        return Some(fk);
                    };
                    l2 = ty;
                    nhoff += ETH_HDR_LEN;
                }
            }
            Some(IPPROTO_ICMP | IPPROTO_ICMPV6) => {
                let _ = flow_get_icmp(view.frame, nhoff, &mut fk);
                return Some(fk);
            }
            Some(p) => {
                fk.ports = flow_get_ports(view.frame, nhoff, p);
                return Some(fk);
            }
            None => return Some(fk),
        }
    }
    Some(fk)
}

/// `bond_ip_hash`.
fn ip_hash(mut hash: u32, flow: &FlowKeys, policy: u8) -> u32 {
    hash ^= flow.dst ^ flow.src;
    hash ^= hash >> 16;
    hash ^= hash >> 8;
    // "discard lowest hash bit to deal with the common even ports pattern"
    if matches!(policy, BOND_XMIT_POLICY_LAYER34 | BOND_XMIT_POLICY_ENCAP34) {
        return hash >> 1;
    }
    hash
}

/// `bond_xmit_hash` → `__bond_xmit_hash`: the hash of `frame` under
/// `policy`; `vlan_tag` is the tag beside the bytes (`skb->vlan_tci`).
pub(crate) fn bond_xmit_hash(frame: &[u8], vlan_tag: Option<u16>, policy: u8) -> u32 {
    let Some(view) = View::new(frame, vlan_tag) else {
        return 0;
    };
    let flow = match policy {
        BOND_XMIT_POLICY_VLAN_SRCMAC => return view.vlan_srcmac_hash(),
        BOND_XMIT_POLICY_LAYER2 => None,
        BOND_XMIT_POLICY_ENCAP23 | BOND_XMIT_POLICY_ENCAP34 => flow_dissect_encap(&view),
        _ => flow_dissect(&view, policy == BOND_XMIT_POLICY_LAYER34),
    };
    let Some(flow) = flow else {
        return view.eth_hash();
    };
    let hash = if matches!(policy, BOND_XMIT_POLICY_LAYER23 | BOND_XMIT_POLICY_ENCAP23) {
        view.eth_hash()
    } else if flow.icmp_id != 0 {
        flow.icmp
    } else {
        flow.ports
    };
    ip_hash(hash, &flow, policy)
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use alloc::vec::Vec;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn udp4(sport: u16, frag: u16) -> Vec<u8> {
        let mut f = alloc::vec![0u8; 14 + 20 + 8];
        f[..12].copy_from_slice(&[2, 0, 0, 0, 0, 9, 2, 0, 0, 0, 0, 1]);
        f[12..14].copy_from_slice(&ETH_P_IP.to_be_bytes());
        f[14] = 0x45;
        f[20..22].copy_from_slice(&frag.to_be_bytes());
        f[23] = IPPROTO_UDP;
        f[26..30].copy_from_slice(&[10, 0, 0, 1]);
        f[30..34].copy_from_slice(&[10, 0, 0, 2]);
        f[34..36].copy_from_slice(&sport.to_be_bytes());
        f[36..38].copy_from_slice(&53u16.to_be_bytes());
        f
    }

    /// 1000 even source ports spread over two and four slaves
    /// (`bond_ip_hash` folds the ports down and drops the lowest bit); a
    /// fragment has no ports and hashes with the others of its datagram.
    fn smoke_bond_hash_spreads_ports() -> TestResult {
        for slaves in [2usize, 4] {
            let mut hits = [0usize; 4];
            for i in 0..1000u16 {
                let f = udp4(20_000 + i * 2, 0);
                hits[bond_xmit_hash(&f, None, BOND_XMIT_POLICY_LAYER34) as usize % slaves] += 1;
            }
            let fair = 1000 / slaves;
            if hits[..slaves].iter().any(|h| *h < fair / 2) {
                return TestResult::Fail("layer3+4 does not spread source ports");
            }
        }
        let first = bond_xmit_hash(&udp4(1000, 0x2000), None, BOND_XMIT_POLICY_LAYER34);
        let later = bond_xmit_hash(&udp4(7777, 0x2001), None, BOND_XMIT_POLICY_LAYER34);
        if first != later {
            return TestResult::Fail("fragments of one datagram hash apart");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/bonding", smoke_bond_hash_spreads_ports);

    /// `bond_eth_hash` includes the EtherType behind a tag, the tag itself
    /// counts for `vlan+srcmac` whether it is in the bytes or beside them,
    /// and the encapsulation policies hash the inner flow.
    fn smoke_bond_hash_l2_vlan_encap() -> TestResult {
        let f = udp4(1, 0);
        if bond_xmit_hash(&f, None, BOND_XMIT_POLICY_LAYER2) != 9 ^ 1 ^ 0x0800 {
            return TestResult::Fail("layer2 hash is not bond_eth_hash");
        }
        let tagged = crate::vlan_reinsert(&f, 100);
        for policy in [BOND_XMIT_POLICY_LAYER2, BOND_XMIT_POLICY_VLAN_SRCMAC] {
            if bond_xmit_hash(&tagged, None, policy) != bond_xmit_hash(&f, Some(100), policy) {
                return TestResult::Fail("a tag in the bytes hashes unlike one beside them");
            }
        }
        if bond_xmit_hash(&f, Some(100), BOND_XMIT_POLICY_VLAN_SRCMAC) != 100 ^ 0x0002_0000 ^ 1 {
            return TestResult::Fail("vlan+srcmac hash");
        }
        // The same inner flow in IPIP between other endpoints.
        let mut ipip = udp4(0, 0)[..34].to_vec();
        ipip[23] = IPPROTO_IPIP;
        ipip[29] = 77;
        ipip.extend_from_slice(&f[14..]);
        if bond_xmit_hash(&ipip, None, BOND_XMIT_POLICY_ENCAP34)
            != bond_xmit_hash(&f, None, BOND_XMIT_POLICY_ENCAP34)
            || bond_xmit_hash(&f, None, BOND_XMIT_POLICY_ENCAP34)
                != bond_xmit_hash(&f, None, BOND_XMIT_POLICY_LAYER34)
        {
            return TestResult::Fail("encap3+4 does not hash the inner flow");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/bonding", smoke_bond_hash_l2_vlan_encap);
}
