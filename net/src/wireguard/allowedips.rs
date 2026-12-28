// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): drivers/net/wireguard/allowedips.c,
//   drivers/net/wireguard/allowedips.h, drivers/net/wireguard/netlink.c
// Linux kernel credits: see LICENSES.md.

//! Cryptokey routing table: the allowed-IPs trie (whitepaper §2).
//!
//! Each peer owns a set of IPv4 / IPv6 prefixes. Outbound, the inner
//! packet's destination selects the peer by longest-prefix match; inbound,
//! a decrypted packet is accepted only when its source address maps back
//! to the peer whose session decrypted it.
//!
//! The trie is a path-compressed binary trie written for NARF. What Linux
//! fixed at the device / netlink level is kept: an inserted prefix has its
//! host bits cleared (`10.0.0.1/24` is stored as `10.0.0.0/24`); inserting
//! a prefix that exists moves it to the new peer; removing a prefix
//! (`WGALLOWEDIP_F_REMOVE_ME`) only removes it when it belongs to the
//! named peer, and is not an error otherwise; and a peer's prefixes are
//! listed in the order they were last assigned to it (the order
//! `wg show` prints), from any place in that order on
//! ([`AllowedIps::entries_from`], `peer->allowedips_list`).

extern crate alloc;

use crate::tcb_map::TcbMap;
use alloc::vec::Vec;
use core::ops::Bound;
use narf_lib::tcb_arena::TcbBox;

/// A peer's identity in the table: the device's per-peer id.
pub type PeerId = u64;

/// One address family's trie over `N`-byte addresses.
#[derive(Debug)]
struct Node<const N: usize> {
    /// The prefix, host bits zero.
    bits: [u8; N],
    cidr: u8,
    /// The prefix's owner; `None` for a pure branching node.
    peer: Option<PeerId>,
    /// When the prefix was last assigned (per-peer listing order).
    stamp: u64,
    child: [Option<TcbBox<Node<N>>>; 2],
}

/// Bit `i` (0 = most significant bit of byte 0).
fn bit_at<const N: usize>(bits: &[u8; N], i: u8) -> usize {
    usize::from((bits[usize::from(i) / 8] >> (7 - (i % 8))) & 1)
}

/// `bits` with everything past the first `cidr` bits cleared.
fn masked<const N: usize>(bits: &[u8; N], cidr: u8) -> [u8; N] {
    let mut out = [0u8; N];
    let full = usize::from(cidr) / 8;
    out[..full].copy_from_slice(&bits[..full]);
    let rem = cidr % 8;
    if rem != 0 && full < N {
        out[full] = bits[full] & (0xFFu8 << (8 - rem));
    }
    out
}

/// The number of leading bits `a` and `b` share.
fn common_bits<const N: usize>(a: &[u8; N], b: &[u8; N]) -> u8 {
    for i in 0..N {
        let x = a[i] ^ b[i];
        if x != 0 {
            return (i * 8) as u8 + x.leading_zeros() as u8;
        }
    }
    (N * 8) as u8
}

#[derive(Debug, Default)]
struct Trie<const N: usize> {
    root: Option<TcbBox<Node<N>>>,
}

impl<const N: usize> Trie<N> {
    const MAX_CIDR: u8 = (N * 8) as u8;

    fn insert(&mut self, ip: &[u8; N], cidr: u8, peer: PeerId, stamp: u64) {
        let bits = masked(ip, cidr);
        insert_at(&mut self.root, bits, cidr, peer, stamp);
    }

    fn lookup(&self, ip: &[u8; N]) -> Option<PeerId> {
        let mut best = None;
        let mut cur = self.root.as_deref();
        while let Some(node) = cur {
            if common_bits(&node.bits, ip) < node.cidr {
                break;
            }
            if node.peer.is_some() {
                best = node.peer;
            }
            if node.cidr == Self::MAX_CIDR {
                break;
            }
            cur = node.child[bit_at(ip, node.cidr)].as_deref();
        }
        best
    }

    /// The node holding exactly `bits/cidr`.
    fn find_exact(&self, bits: &[u8; N], cidr: u8) -> Option<&Node<N>> {
        let mut cur = self.root.as_deref();
        while let Some(node) = cur {
            if node.cidr > cidr || common_bits(&node.bits, bits) < node.cidr {
                return None;
            }
            if node.cidr == cidr {
                return Some(node);
            }
            cur = node.child[bit_at(bits, node.cidr)].as_deref();
        }
        None
    }

    fn remove(&mut self, ip: &[u8; N], cidr: u8, peer: PeerId) -> bool {
        let bits = masked(ip, cidr);
        if self
            .find_exact(&bits, cidr)
            .is_none_or(|n| n.peer != Some(peer))
        {
            return false;
        }
        remove_at(&mut self.root, &bits, cidr);
        true
    }

    fn remove_by_peer(&mut self, peer: PeerId) -> bool {
        remove_peer_at(&mut self.root, peer)
    }

    /// Whose `bits/cidr` is and since when.
    fn assigned(&self, bits: &[u8; N], cidr: u8) -> Option<(PeerId, u64)> {
        let node = self.find_exact(bits, cidr)?;
        Some((node.peer?, node.stamp))
    }

    fn count(&self) -> usize {
        let mut n = 0;
        let mut stack: Vec<&Node<N>> = Vec::new();
        if let Some(r) = self.root.as_deref() {
            stack.push(r);
        }
        while let Some(node) = stack.pop() {
            n += usize::from(node.peer.is_some());
            for c in node.child.iter().flatten() {
                stack.push(c);
            }
        }
        n
    }
}

fn leaf<const N: usize>(bits: [u8; N], cidr: u8, peer: PeerId, stamp: u64) -> TcbBox<Node<N>> {
    TcbBox::new(Node {
        bits,
        cidr,
        peer: Some(peer),
        stamp,
        child: [None, None],
    })
}

fn insert_at<const N: usize>(
    slot: &mut Option<TcbBox<Node<N>>>,
    bits: [u8; N],
    cidr: u8,
    peer: PeerId,
    stamp: u64,
) {
    let Some(node) = slot.as_mut() else {
        *slot = Some(leaf(bits, cidr, peer, stamp));
        return;
    };
    let common = common_bits(&node.bits, &bits).min(node.cidr).min(cidr);
    if common == node.cidr && node.cidr == cidr {
        node.peer = Some(peer);
        node.stamp = stamp;
        return;
    }
    if common == node.cidr {
        // The node's prefix covers the new one: descend.
        let b = bit_at(&bits, node.cidr);
        insert_at(&mut node.child[b], bits, cidr, peer, stamp);
        return;
    }
    let Some(old) = slot.take() else {
        return;
    };
    if common == cidr {
        // The new prefix covers the node: it goes above it.
        let mut new = leaf(bits, cidr, peer, stamp);
        let side = bit_at(&old.bits, cidr);
        new.child[side] = Some(old);
        *slot = Some(new);
        return;
    }
    // They diverge at bit `common`: a branching node there.
    let mut branch = TcbBox::new(Node {
        bits: masked(&bits, common),
        cidr: common,
        peer: None,
        stamp: 0,
        child: [None, None],
    });
    let old_side = bit_at(&old.bits, common);
    branch.child[old_side] = Some(old);
    branch.child[1 - old_side] = Some(leaf(bits, cidr, peer, stamp));
    *slot = Some(branch);
}

/// Drop `slot`'s node if it no longer owns a prefix and branches to fewer
/// than two children.
fn compact<const N: usize>(slot: &mut Option<TcbBox<Node<N>>>) {
    let Some(node) = slot.as_mut() else {
        return;
    };
    if node.peer.is_some() {
        return;
    }
    match (&node.child[0], &node.child[1]) {
        (Some(_), Some(_)) => {}
        _ => {
            let child = node.child[0].take().or_else(|| node.child[1].take());
            *slot = child;
        }
    }
}

fn remove_at<const N: usize>(slot: &mut Option<TcbBox<Node<N>>>, bits: &[u8; N], cidr: u8) {
    let Some(node) = slot.as_mut() else {
        return;
    };
    if node.cidr == cidr {
        node.peer = None;
    } else {
        let b = bit_at(bits, node.cidr);
        remove_at(&mut node.child[b], bits, cidr);
    }
    compact(slot);
}

fn remove_peer_at<const N: usize>(slot: &mut Option<TcbBox<Node<N>>>, peer: PeerId) -> bool {
    let Some(node) = slot.as_mut() else {
        return false;
    };
    let mut changed = false;
    if node.peer == Some(peer) {
        node.peer = None;
        changed = true;
    }
    for c in node.child.iter_mut() {
        changed |= remove_peer_at(c, peer);
    }
    compact(slot);
    changed
}

/// An allowed-IP entry as netlink reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AllowedIp {
    V4([u8; 4], u8),
    V6([u8; 16], u8),
}

/// `EINVAL`: a prefix length past the family's width.
pub const EINVAL: i32 = 22;

/// A device's cryptokey routing table.
#[derive(Debug, Default)]
pub struct AllowedIps {
    v4: Trie<4>,
    v6: Trie<16>,
    /// The prefixes of both by their peer and [`Node::stamp`].
    by_peer: TcbMap<(PeerId, u64), AllowedIp>,
    seq: u64,
    stamp: u64,
}

impl AllowedIps {
    pub fn new() -> Self {
        Self {
            seq: 1,
            ..Self::default()
        }
    }

    /// The modification counter (`allowedips.seq`).
    pub fn seq(&self) -> u64 {
        self.seq
    }

    fn bump(&mut self) -> u64 {
        self.seq = self.seq.wrapping_add(1);
        self.stamp += 1;
        self.stamp
    }

    /// Assign `ip/cidr` to `peer` (host bits cleared); a prefix another
    /// peer had moves to `peer`.
    pub fn insert_v4(&mut self, ip: [u8; 4], cidr: u8, peer: PeerId) -> Result<(), i32> {
        if cidr > 32 {
            return Err(EINVAL);
        }
        let stamp = self.bump();
        let bits = masked(&ip, cidr);
        if let Some(before) = self.v4.assigned(&bits, cidr) {
            self.by_peer.remove(&before);
        }
        self.v4.insert(&ip, cidr, peer, stamp);
        self.by_peer
            .insert((peer, stamp), AllowedIp::V4(bits, cidr));
        Ok(())
    }

    pub fn insert_v6(&mut self, ip: [u8; 16], cidr: u8, peer: PeerId) -> Result<(), i32> {
        if cidr > 128 {
            return Err(EINVAL);
        }
        let stamp = self.bump();
        let bits = masked(&ip, cidr);
        if let Some(before) = self.v6.assigned(&bits, cidr) {
            self.by_peer.remove(&before);
        }
        self.v6.insert(&ip, cidr, peer, stamp);
        self.by_peer
            .insert((peer, stamp), AllowedIp::V6(bits, cidr));
        Ok(())
    }

    /// Remove `ip/cidr` if `peer` owns it; anything else is a no-op.
    pub fn remove_v4(&mut self, ip: [u8; 4], cidr: u8, peer: PeerId) -> Result<(), i32> {
        if cidr > 32 {
            return Err(EINVAL);
        }
        let before = self.v4.assigned(&masked(&ip, cidr), cidr);
        if self.v4.remove(&ip, cidr, peer) {
            if let Some(before) = before {
                self.by_peer.remove(&before);
            }
            self.bump();
        }
        Ok(())
    }

    pub fn remove_v6(&mut self, ip: [u8; 16], cidr: u8, peer: PeerId) -> Result<(), i32> {
        if cidr > 128 {
            return Err(EINVAL);
        }
        let before = self.v6.assigned(&masked(&ip, cidr), cidr);
        if self.v6.remove(&ip, cidr, peer) {
            if let Some(before) = before {
                self.by_peer.remove(&before);
            }
            self.bump();
        }
        Ok(())
    }

    /// Every prefix of `peer` goes (`WGPEER_F_REPLACE_ALLOWEDIPS`, peer
    /// removal).
    pub fn remove_by_peer(&mut self, peer: PeerId) {
        let a = self.v4.remove_by_peer(peer);
        let b = self.v6.remove_by_peer(peer);
        if a || b {
            let first = |by_peer: &TcbMap<(PeerId, u64), AllowedIp>| {
                let mut of_peer = by_peer.range((peer, 0)..=(peer, u64::MAX));
                of_peer.next().map(|(key, _)| *key)
            };
            while let Some(key) = first(&self.by_peer) {
                self.by_peer.remove(&key);
            }
            self.bump();
        }
    }

    /// Longest-prefix match of an IPv4 address.
    pub fn lookup_v4(&self, ip: [u8; 4]) -> Option<PeerId> {
        self.v4.lookup(&ip)
    }

    /// Longest-prefix match of an IPv6 address.
    pub fn lookup_v6(&self, ip: [u8; 16]) -> Option<PeerId> {
        self.v6.lookup(&ip)
    }

    /// The peer an IP packet's destination routes to (`lookup_dst`).
    pub fn lookup_dst(&self, packet: &[u8]) -> Option<PeerId> {
        match packet.first()? >> 4 {
            4 if packet.len() >= 20 => self.lookup_v4(packet[16..20].try_into().ok()?),
            6 if packet.len() >= 40 => self.lookup_v6(packet[24..40].try_into().ok()?),
            _ => None,
        }
    }

    /// The peer an IP packet's source maps to (`lookup_src`).
    pub fn lookup_src(&self, packet: &[u8]) -> Option<PeerId> {
        match packet.first()? >> 4 {
            4 if packet.len() >= 20 => self.lookup_v4(packet[12..16].try_into().ok()?),
            6 if packet.len() >= 40 => self.lookup_v6(packet[8..24].try_into().ok()?),
            _ => None,
        }
    }

    /// `peer`'s prefixes, IPv4 and IPv6 together, in the order they were
    /// last assigned to it.
    pub fn entries(&self, peer: PeerId) -> Vec<AllowedIp> {
        self.entries_from(peer, 0).map(|(_, ip)| ip).collect()
    }

    /// Those of [`Self::entries`] behind the one that came with `last`, and all of
    /// them for zero, each with its own such number.
    pub fn entries_from(
        &self,
        peer: PeerId,
        last: u64,
    ) -> impl Iterator<Item = (u64, AllowedIp)> + '_ {
        let of_peer = (
            Bound::Excluded((peer, last)),
            Bound::Included((peer, u64::MAX)),
        );
        self.by_peer
            .range(of_peer)
            .map(|((_, stamp), ip)| (*stamp, *ip))
    }

    /// Prefixes in the table.
    pub fn len(&self) -> usize {
        self.v4.count() + self.v6.count()
    }

    pub fn is_empty(&self) -> bool {
        self.v4.root.is_none() && self.v6.root.is_none()
    }

    /// Drop every prefix.
    pub fn clear(&mut self) {
        self.v4 = Trie::default();
        self.v6 = Trie::default();
        self.by_peer.clear();
        self.bump();
    }
}
