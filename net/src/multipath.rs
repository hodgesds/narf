// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md (`net/ipv4/route.c`,
// `net/ipv6/route.c`, `net/core/flow_dissector.c`).

//! Which of the next hops of a route a packet takes: by a hash of what tells its
//! flow from others, so that the packets of one flow stay in order
//! (`fib_multipath_hash`, `rt6_multipath_hash`). What counts, the
//! `fib_multipath_hash_policy` of the address family says.

use core::sync::atomic::Ordering;

use narf_lib::sysctl::multipath as sysctl;

use crate::route::ports_of;

/// What tells flows apart (`struct flow_keys`). Addresses are
/// [`crate::prefix_trie`] keys, and what is not known is 0.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Keys {
    pub(crate) v6: bool,
    pub(crate) src: u128,
    pub(crate) dst: u128,
    /// The flow label of IPv6, 20 bits.
    pub(crate) label: u32,
    pub(crate) proto: u8,
    pub(crate) sport: u16,
    pub(crate) dport: u16,
}

impl Keys {
    /// Those of `packet`, and what is behind its headers; `None` where it is no
    /// IP packet, or its header not whole. A fragment, even the first, has
    /// nothing behind them (`__skb_flow_dissect`).
    pub(crate) fn dissect(packet: &[u8]) -> Option<(Self, &[u8])> {
        let (mut keys, segment) = if packet.first()? >> 4 == 4 {
            let header = packet.get(..20)?;
            let word = |at: usize| {
                let mut a = [0u8; 4];
                a.copy_from_slice(&header[at..at + 4]);
                u128::from(u32::from_be_bytes(a)) << 96
            };
            let fragment = u16::from_be_bytes([header[6], header[7]]) & 0x3fff != 0;
            let keys = Self {
                src: word(12),
                dst: word(16),
                proto: header[9],
                ..Self::default()
            };
            let segment = packet.get(usize::from(header[0] & 0x0f) * 4..);
            (keys, segment.filter(|_| !fragment))
        } else if packet[0] >> 4 == 6 {
            let header = packet.get(..40)?;
            let address = |at: usize| {
                let mut a = [0u8; 16];
                a.copy_from_slice(&header[at..at + 16]);
                u128::from_be_bytes(a)
            };
            let l4 = crate::ipv6_stack::skip_extension_headers(header[6], &packet[40..]);
            let (proto, segment) = match l4 {
                Some(l4) if l4.fragmented => (l4.proto, None),
                Some(l4) => (l4.proto, packet.get(40 + l4.offset..)),
                None => (header[6], packet.get(40..)),
            };
            let keys = Self {
                v6: true,
                src: address(8),
                dst: address(24),
                label: u32::from_be_bytes([0, header[1] & 0x0f, header[2], header[3]]),
                proto,
                ..Self::default()
            };
            (keys, segment)
        } else {
            return None;
        };
        let segment = segment.unwrap_or(&[]);
        (keys.sport, keys.dport) = ports_of(keys.proto, segment);
        Some((keys, segment))
    }

    /// `ip_multipath_l3_keys`, `ip6_multipath_l3_keys`: the addresses, to IPv6
    /// the flow label and the protocol too.
    fn layer3(self) -> Self {
        Self {
            label: if self.v6 { self.label } else { 0 },
            proto: if self.v6 { self.proto } else { 0 },
            sport: 0,
            dport: 0,
            ..self
        }
    }

    /// Those that `fields` names: from bit 0 the source, the destination, the
    /// protocol, the flow label and the ports
    /// (`FIB_MULTIPATH_HASH_FIELD_SRC_IP`).
    fn only(self, fields: u32) -> Self {
        let has = |bit: u32| (fields >> bit) & 1 != 0;
        Self {
            v6: false,
            src: if has(0) { self.src } else { 0 },
            dst: if has(1) { self.dst } else { 0 },
            proto: if has(2) { self.proto } else { 0 },
            label: if has(3) { self.label } else { 0 },
            sport: if has(4) { self.sport } else { 0 },
            dport: if has(5) { self.dport } else { 0 },
        }
    }

    /// `flow_hash_from_keys`: both directions of a flow have one hash
    /// (`__flow_hash_consistentify`).
    fn hash(&self) -> u32 {
        let (src, dst) = (self.src.min(self.dst), self.src.max(self.dst));
        let (sport, dport) = (self.sport.min(self.dport), self.sport.max(self.dport));
        let words = [
            (src >> 64) as u64,
            src as u64,
            (dst >> 64) as u64,
            dst as u64,
            (u64::from(self.label) << 8) | u64::from(self.proto),
            (u64::from(sport) << 16) | u64::from(dport),
        ];
        crate::ip_output::siphash24(&seed(), &words) as u32
    }
}

/// `fib_multipath_hash_construct_key`: the key of the hashes.
fn seed() -> [u64; 2] {
    match u64::from(sysctl::HASH_SEED.load(Ordering::Relaxed)) {
        0 => crate::rps::HASHRND.get(),
        seed => [(seed << 32) | seed; 2],
    }
}

/// The packet that an ICMP or ICMPv6 error is about (`icmp_is_err`,
/// `icmpv6_is_err`); `segment` is behind the headers that have `keys`.
fn quoted<'a>(keys: &Keys, segment: &'a [u8]) -> Option<&'a [u8]> {
    let error = matches!(
        (keys.proto, segment.first()?),
        (1, 3 | 4 | 5 | 11 | 12) | (58, 1..=4)
    );
    segment.get(8..).filter(|_| error)
}

/// The packet that one of a tunnel carries (`FLOW_DIS_ENCAPSULATION`): in IP, or
/// in GRE.
fn carried(proto: u8, segment: &[u8]) -> Option<&[u8]> {
    match (proto, segment) {
        (4 | 41, _) => Some(segment),
        (47, [flags, version, hi, lo, ..]) if flags & 0x40 == 0 && version & 7 == 0 => {
            // A checksum, a key and a sequence number take four bytes each.
            let options = (flags & 0xb0).count_ones() as usize;
            let inner = segment.get(4 + 4 * options..)?;
            match u16::from_be_bytes([*hi, *lo]) {
                0x0800 | 0x86dd => Some(inner),
                // An Ethernet frame.
                0x6558 => inner.get(14..),
                _ => None,
            }
        }
        _ => None,
    }
}

/// The keys of what the packet in `keys` and `segment` carries, `None` where it
/// is no tunnel's. With `innermost`, of the last such packet.
fn inside(keys: &Keys, segment: &[u8], innermost: bool) -> Option<Keys> {
    /// `MAX_FLOW_DISSECT_HDRS`.
    const MOST: usize = 15;
    let mut found = None;
    let (mut proto, mut segment) = (keys.proto, segment);
    for _ in 0..MOST {
        let Some((keys, behind)) = carried(proto, segment).and_then(Keys::dissect) else {
            break;
        };
        found = Some(keys);
        if !innermost {
            break;
        }
        (proto, segment) = (keys.proto, behind);
    }
    found
}

/// The hash, 31 bits, of a flow of namespace `net_ns_id` which has the keys `own`. Of
/// a packet that came in, or that an ICMP error from here is about, more counts than
/// what it is routed by, so `packet` is that.
pub(crate) fn hash(net_ns_id: u64, own: &Keys, packet: Option<&[u8]>) -> u32 {
    hash_by(sysctl::hash_policy(net_ns_id, own.v6), own, packet)
}

/// [`hash`] with this `fib_multipath_hash_policy` and
/// `fib_multipath_hash_fields`.
fn hash_by((policy, fields): (u32, u32), own: &Keys, packet: Option<&[u8]>) -> u32 {
    let packet = packet.and_then(Keys::dissect);
    let (outer, segment) = packet.unwrap_or((*own, &[]));
    let hash = match policy {
        1 => Keys { label: 0, ..outer }.hash(),
        2 => match inside(&outer, segment, true) {
            Some(inner) => inner.layer3().hash(),
            None => layer3(outer, segment),
        },
        3 => {
            let hash = outer.only(fields).hash();
            match inside(&outer, segment, false) {
                Some(inner) => {
                    let inner = inner.only(fields >> 6).hash();
                    let both = [(u64::from(hash) << 32) | u64::from(inner)];
                    crate::ip_output::siphash24(&seed(), &both) as u32
                }
                None => hash,
            }
        }
        _ => layer3(outer, segment),
    };
    hash >> 1
}

/// `fib_multipath_hash_policy` 0. An ICMP error is of the flow of the packet it is
/// about, so that it comes to the router that has to hear of it.
fn layer3(keys: Keys, segment: &[u8]) -> u32 {
    let about = quoted(&keys, segment).and_then(Keys::dissect);
    about.map_or(keys, |(about, _)| about).layer3().hash()
}

/// Whether the ports of a flow may count, so that a route has to be looked up
/// again once they are known.
pub(crate) fn ports_count(net_ns_id: u64, v6: bool) -> bool {
    sysctl::hash_policy(net_ns_id, v6).0 != 0
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use alloc::vec::Vec;

    use narf_kernel_test::{kernel_test_in, TestResult};

    use super::*;

    /// A UDP datagram over IPv4 from `src` to `dst`.
    fn udp4(src: u8, dst: u8, sport: u16) -> Vec<u8> {
        let mut p = alloc::vec![0u8; 28];
        (p[0], p[9]) = (0x45, 17);
        (p[12], p[16]) = (src, dst);
        p[20..22].copy_from_slice(&sport.to_be_bytes());
        p[23] = 53;
        p
    }

    /// `inner` in an IPv6 packet of protocol `proto`, behind `head`.
    fn within6(proto: u8, head: &[u8], inner: &[u8]) -> Vec<u8> {
        let mut p = alloc::vec![0u8; 40];
        (p[0], p[6]) = (0x60, proto);
        (p[8], p[24]) = (0x20, 0x30);
        p.extend_from_slice(head);
        p.extend_from_slice(inner);
        p
    }

    /// What of a packet each `fib_multipath_hash_policy` looks at.
    fn a_policy_hashes_what_it_names() -> TestResult {
        let hash = |policy: u32, fields: u32, packet: &[u8]| {
            let own = Keys::dissect(packet).map(|(keys, _)| keys);
            hash_by((policy, fields), &own.unwrap_or_default(), Some(packet))
        };
        let (one, other) = (udp4(1, 2, 1000), udp4(1, 2, 1001));
        let (gre, frame) = ([0x20, 0, 8, 0, 0, 0, 0, 9], [0u8, 0, 0x65, 0x58]);
        let mut ethernet = alloc::vec![0u8; 14];
        ethernet.extend_from_slice(&one);
        let carried = [
            within6(4, &[], &one),
            within6(47, &gre, &one),
            within6(47, &frame, &ethernet),
        ];
        // An ICMP error to the sender, about the packet.
        let mut error = udp4(9, 1, 0);
        (error[9], error[20]) = (1, 3);
        error.extend_from_slice(&one);
        if hash(0, 0, &one) != hash(0, 0, &other) || hash(0, 0, &one) != hash(0, 0, &error) {
            return TestResult::Fail("by the addresses, ports count or an error is on its own");
        }
        if hash(1, 0, &one) == hash(1, 0, &other) {
            return TestResult::Fail("by ports, two flows between two hosts are one");
        }
        if hash(1, 0, &one) != hash(1, 0, &one) {
            return TestResult::Fail("the packets of one flow have two hashes");
        }
        let far = within6(4, &[], &udp4(1, 3, 1000));
        for packet in &carried {
            if hash(2, 0, packet) != hash(2, 0, &carried[0])
                || hash(2, 0, packet) == hash(2, 0, &far)
                || hash(0, 0, packet) == hash(2, 0, packet)
            {
                return TestResult::Fail("a tunnel's packet does not go by what it carries");
            }
        }
        // The destination port alone, then the inner source port with it.
        let others = within6(4, &[], &other);
        if hash(3, 0x20, &one) != hash(3, 0x20, &udp4(7, 8, 9))
            || hash(3, 0x10, &one) == hash(3, 0x10, &other)
            || hash(3, 0x7, &carried[0]) != hash(3, 0x7, &others)
            || hash(3, 0x400, &carried[0]) == hash(3, 0x400, &others)
        {
            return TestResult::Fail("fib_multipath_hash_fields does not say what counts");
        }
        let before = sysctl::HASH_SEED.load(Ordering::Relaxed);
        let [first, second, again] = [1, 2, 1].map(|seed| {
            sysctl::HASH_SEED.store(seed, Ordering::Relaxed);
            hash(0, 0, &one)
        });
        sysctl::HASH_SEED.store(before, Ordering::Relaxed);
        if first != again || first == second {
            return TestResult::Fail("fib_multipath_hash_seed does not say what a hash is");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/route", a_policy_hashes_what_it_names);
}
