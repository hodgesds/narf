// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Source NAT (masquerading) — single-IP NAT against the iface's
//! current address. Egress (POST_ROUTING) rewrites
//! `(src_ip, src_port) → (nat_src_ip, nat_src_port)`; ingress
//! (PRE_ROUTING) restores the original when a reply matches.
//!
//! There is no table of mappings: the mapping is the reply tuple of the tracked
//! flow. A port is in use while the table has a flow whose answers come to it
//! from the same peer, and free as soon as that flow is gone.
//!
//! Linux ref: `net/netfilter/nf_nat_core.c:get_unique_tuple()` and
//! `net/netfilter/nf_nat_masquerade.c`.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use narf_lib::sync::{lock_with_spare, vec_snapshot_pre_reserved, IrqSafeSpinLock};

use super::conntrack::{self, Conntrack, CtRef, CtState};
use super::{
    ipv4_datagram, HookPoint, L4Proto, PktCtx, Tuple, Verdict, IPV4_MIN_HDR_LEN, IPV4_OFF_DST,
    IPV4_OFF_PROTO, IPV4_OFF_SRC, L4_OFF_DPORT, L4_OFF_SPORT,
};
use crate::pkt_icmp_extra::ICMP_REDIRECT;

/// `NF_NAT_MAX_ATTEMPTS`: how many ports in a row are tried before the search
/// begins somewhere else, for half as many.
const MAX_ATTEMPTS: u32 = 128;

/// `NF_NAT_HARDER_THRESH`: for the last so many of them, a connection that is
/// over is no hindrance.
const HARDER_ATTEMPTS: u32 = 32;

/// One masquerade rule. Stage-3: a single-source-CIDR rule per iface.
#[derive(Clone, Debug)]
pub struct MasqRule {
    pub iface: String,
    /// CIDR — first 4 bytes are the network address, last byte is the
    /// prefix length (0–32). Mask is derived.
    pub net: [u8; 4],
    pub prefix: u8,
    /// Iface IP — the address packets get rewritten to on egress.
    pub iface_ip: [u8; 4],
}

impl MasqRule {
    /// True if `addr` falls within `self.net / self.prefix`.
    pub fn matches(&self, addr: [u8; 4]) -> bool {
        let net_u32 = u32::from_be_bytes(self.net);
        let addr_u32 = u32::from_be_bytes(addr);
        let mask = if self.prefix == 0 {
            0u32
        } else {
            (!0u32) << (32 - self.prefix)
        };
        (net_u32 & mask) == (addr_u32 & mask)
    }
}

/// The masquerade rules of a network namespace.
#[derive(Debug)]
pub struct Nat {
    rules: IrqSafeSpinLock<Vec<MasqRule>>,
    /// Whether `rules` holds any, or did.
    has_rules: AtomicBool,
    /// How often there began to be rules.
    starts: AtomicU32,
}

impl Default for Nat {
    fn default() -> Self {
        Self::new()
    }
}

impl Nat {
    pub const fn new() -> Self {
        Self {
            rules: IrqSafeSpinLock::new(Vec::new()),
            has_rules: AtomicBool::new(false),
            starts: AtomicU32::new(0),
        }
    }

    /// Install a masquerade rule.
    pub fn masquerade_add(&self, rule: MasqRule) {
        let mut rules = lock_with_spare(|| self.rules.lock(), 1);
        rules.push(rule);
        if !self.has_rules() {
            // Ahead of `has_rules`, which lets packets read it.
            self.starts.fetch_add(1, Ordering::Relaxed);
            self.has_rules.store(true, Ordering::Release);
        }
    }

    /// Remove a masquerade rule by iface name. The flows it translated go on, and
    /// so does tracking for them.
    pub fn masquerade_remove(&self, iface: &str) {
        self.rules.lock().retain(|r| r.iface != iface);
    }

    /// Whether any flow may need translating, which takes connection
    /// tracking.
    pub(crate) fn has_rules(&self) -> bool {
        self.has_rules.load(Ordering::Acquire)
    }

    /// How often translation began to need connection tracking.
    pub(super) fn starts(&self) -> u32 {
        self.starts.load(Ordering::Relaxed)
    }

    /// Find the rule for an outbound packet, if any.
    pub fn lookup_rule(&self, iface_out: &str, src_ip: [u8; 4]) -> Option<MasqRule> {
        let rules = self.rules.lock();
        rules
            .iter()
            .find(|r| r.iface == iface_out && r.matches(src_ip))
            .cloned()
    }

    /// Wipe NAT state. Test-only.
    #[doc(hidden)]
    pub fn __reset_for_test(&self) {
        self.rules.lock().clear();
        self.has_rules.store(false, Ordering::Release);
    }

    /// Snapshot all rules (smoke instrumentation).
    pub fn rules_snapshot(&self) -> Vec<MasqRule> {
        vec_snapshot_pre_reserved(&self.rules)
    }
}

static NAT: Nat = Nat::new();

pub fn nat() -> &'static Nat {
    &NAT
}

/// Whether the flow of `ct` is translated, or may yet be when its first packet
/// leaves. A redirect about such a flow goes nowhere, as the other way does not
/// lead through the translation (`nf_nat_icmp_reply_translation`).
pub(crate) fn may_translate(net_ns_id: u64, ct: &CtRef) -> bool {
    let (original, reply) = ct.tuples();
    if reply != original.invert() {
        return true;
    }
    ct.is_unconfirmed()
        && match net_ns_id {
            0 => NAT.has_rules(),
            id => super::namespace::lookup(id).is_some_and(|ns| ns.nat.has_rules()),
        }
}

/// Public masquerade-add helper.
pub fn nat_masquerade_add(iface: &str, net: [u8; 4], prefix: u8, iface_ip: [u8; 4]) {
    nat_masquerade_add_in(0, iface, net, prefix, iface_ip);
}

pub fn nat_masquerade_add_in(
    net_ns_id: u64,
    iface: &str,
    net: [u8; 4],
    prefix: u8,
    iface_ip: [u8; 4],
) {
    let rule = MasqRule {
        iface: iface.to_string(),
        net,
        prefix,
        iface_ip,
    };
    if net_ns_id == 0 {
        NAT.masquerade_add(rule);
    } else {
        super::namespace::get(net_ns_id).nat.masquerade_add(rule);
    }
}

/// Public masquerade-remove helper.
pub fn nat_masquerade_remove(iface: &str) {
    nat_masquerade_remove_in(0, iface);
}

pub fn nat_masquerade_remove_in(net_ns_id: u64, iface: &str) {
    if net_ns_id == 0 {
        NAT.masquerade_remove(iface);
    } else {
        super::namespace::get(net_ns_id)
            .nat
            .masquerade_remove(iface);
    }
}

#[doc(hidden)]
pub fn __reset_for_test() {
    NAT.__reset_for_test();
}

// ── Checksum maths ─────────────────────────────────────────────────
//
// RFC 1624 incremental checksum: HC' = ~(~HC + ~m + m'), where HC is
// the original checksum, m the old 16-bit field, m' the new. Plain
// recompute is also fine for short payloads; we do incremental to keep
// the rewrite O(1).

fn csum_incremental(old_csum: u16, old_word: u16, new_word: u16) -> u16 {
    let hc = !old_csum as u32;
    let m = !old_word as u32;
    let mp = new_word as u32;
    let sum = hc + m + mp;
    let mut folded = (sum & 0xFFFF) + (sum >> 16);
    folded = (folded & 0xFFFF) + (folded >> 16);
    !(folded as u16)
}

/// Offset of the L4 header a rewrite may touch: past the IPv4 options
/// (IHL, not a fixed 20 bytes), and `None` for a non-first fragment, whose
/// bytes after the IP header are datagram payload — rewriting "ports" or a
/// "checksum" there silently corrupts the user's data.
fn l4_rewrite_offset(packet: &[u8]) -> Option<usize> {
    if super::ipv4_is_later_fragment(packet) {
        return None;
    }
    super::ipv4_l4_offset(packet)
}

/// Store a rewritten L4 checksum. RFC 768: a computed UDP checksum of zero
/// is transmitted as all ones, because an on-wire zero means "no checksum";
/// storing a zero an incremental update produced would silently switch
/// checksumming off for that datagram (Linux: `CSUM_MANGLED_0`).
fn put_l4_csum(l4: &mut [u8], csum_off: usize, proto: u8, value: u16) {
    let value = if value == 0 && proto == 17 {
        0xFFFF
    } else {
        value
    };
    l4[csum_off..csum_off + 2].copy_from_slice(&value.to_be_bytes());
}

/// Update IP src/dst + L4 checksums after rewriting `src_ip`. With `partial`
/// ([`PktCtx::csum_partial`]) the L4 one is the sum of the pseudo-header, which is
/// not inverted (`inet_proto_csum_replace4`).
fn rewrite_src_ip(packet: &mut [u8], new_src: [u8; 4], partial: bool) {
    let old = [
        packet[IPV4_OFF_SRC],
        packet[IPV4_OFF_SRC + 1],
        packet[IPV4_OFF_SRC + 2],
        packet[IPV4_OFF_SRC + 3],
    ];
    packet[IPV4_OFF_SRC..IPV4_OFF_SRC + 4].copy_from_slice(&new_src);

    // IP header checksum (offset 10–11). Update in-place — two
    // 16-bit words swapped.
    let ip_csum = u16::from_be_bytes([packet[10], packet[11]]);
    let mut new_csum = csum_incremental(
        ip_csum,
        u16::from_be_bytes([old[0], old[1]]),
        u16::from_be_bytes([new_src[0], new_src[1]]),
    );
    new_csum = csum_incremental(
        new_csum,
        u16::from_be_bytes([old[2], old[3]]),
        u16::from_be_bytes([new_src[2], new_src[3]]),
    );
    packet[10..12].copy_from_slice(&new_csum.to_be_bytes());

    // L4 checksum incremental update — TCP at offset 16, UDP at offset 6
    // within the L4 header.
    let proto = packet[9];
    let Some(l4_off) = l4_rewrite_offset(packet) else {
        return;
    };
    let l4 = &mut packet[l4_off..];
    let (csum_off, applies) = match L4Proto::from_u8(proto) {
        L4Proto::Tcp => (16, l4.len() >= 18),
        L4Proto::Udp => (6, l4.len() >= 8),
        _ => (0, false),
    };
    if applies {
        let cur = u16::from_be_bytes([l4[csum_off], l4[csum_off + 1]]);
        // UDP csum=0 means "no checksum" — leave it.
        if cur != 0 || proto == 6 {
            let flip = if partial { 0xFFFF } else { 0 };
            let mut new_l4 = csum_incremental(
                cur ^ flip,
                u16::from_be_bytes([old[0], old[1]]),
                u16::from_be_bytes([new_src[0], new_src[1]]),
            );
            new_l4 = csum_incremental(
                new_l4,
                u16::from_be_bytes([old[2], old[3]]),
                u16::from_be_bytes([new_src[2], new_src[3]]),
            );
            put_l4_csum(l4, csum_off, proto, new_l4 ^ flip);
        }
    }
}

/// Update IP dst + L4 checksums after rewriting `dst_ip`.
fn rewrite_dst_ip(packet: &mut [u8], new_dst: [u8; 4]) {
    let old = [
        packet[IPV4_OFF_DST],
        packet[IPV4_OFF_DST + 1],
        packet[IPV4_OFF_DST + 2],
        packet[IPV4_OFF_DST + 3],
    ];
    packet[IPV4_OFF_DST..IPV4_OFF_DST + 4].copy_from_slice(&new_dst);

    let ip_csum = u16::from_be_bytes([packet[10], packet[11]]);
    let mut new_csum = csum_incremental(
        ip_csum,
        u16::from_be_bytes([old[0], old[1]]),
        u16::from_be_bytes([new_dst[0], new_dst[1]]),
    );
    new_csum = csum_incremental(
        new_csum,
        u16::from_be_bytes([old[2], old[3]]),
        u16::from_be_bytes([new_dst[2], new_dst[3]]),
    );
    packet[10..12].copy_from_slice(&new_csum.to_be_bytes());

    let proto = packet[9];
    let Some(l4_off) = l4_rewrite_offset(packet) else {
        return;
    };
    let l4 = &mut packet[l4_off..];
    let (csum_off, applies) = match L4Proto::from_u8(proto) {
        L4Proto::Tcp => (16, l4.len() >= 18),
        L4Proto::Udp => (6, l4.len() >= 8),
        _ => (0, false),
    };
    if applies {
        let cur = u16::from_be_bytes([l4[csum_off], l4[csum_off + 1]]);
        if cur != 0 || proto == 6 {
            let mut new_l4 = csum_incremental(
                cur,
                u16::from_be_bytes([old[0], old[1]]),
                u16::from_be_bytes([new_dst[0], new_dst[1]]),
            );
            new_l4 = csum_incremental(
                new_l4,
                u16::from_be_bytes([old[2], old[3]]),
                u16::from_be_bytes([new_dst[2], new_dst[3]]),
            );
            put_l4_csum(l4, csum_off, proto, new_l4);
        }
    }
}

/// Update L4 src port + L4 checksum after rewriting `src_port`. With `partial`
/// the device sums up the port (`inet_proto_csum_replace2`).
fn rewrite_src_port(packet: &mut [u8], new_port: u16, partial: bool) {
    let proto = packet[9];
    let Some(l4_off) = l4_rewrite_offset(packet) else {
        return;
    };
    let l4 = &mut packet[l4_off..];
    if l4.len() < 4 {
        return;
    }
    let old = u16::from_be_bytes([l4[L4_OFF_SPORT], l4[L4_OFF_SPORT + 1]]);
    l4[L4_OFF_SPORT..L4_OFF_SPORT + 2].copy_from_slice(&new_port.to_be_bytes());
    let (csum_off, applies) = match L4Proto::from_u8(proto) {
        L4Proto::Tcp => (16, l4.len() >= 18),
        L4Proto::Udp => (6, l4.len() >= 8),
        _ => (0, false),
    };
    if applies && !partial {
        let cur = u16::from_be_bytes([l4[csum_off], l4[csum_off + 1]]);
        if cur != 0 || proto == 6 {
            let new_l4 = csum_incremental(cur, old, new_port);
            put_l4_csum(l4, csum_off, proto, new_l4);
        }
    }
}

/// Update L4 dst port + L4 checksum after rewriting `dst_port`.
fn rewrite_dst_port(packet: &mut [u8], new_port: u16) {
    let proto = packet[9];
    let Some(l4_off) = l4_rewrite_offset(packet) else {
        return;
    };
    let l4 = &mut packet[l4_off..];
    if l4.len() < 4 {
        return;
    }
    let old = u16::from_be_bytes([l4[L4_OFF_DPORT], l4[L4_OFF_DPORT + 1]]);
    l4[L4_OFF_DPORT..L4_OFF_DPORT + 2].copy_from_slice(&new_port.to_be_bytes());
    let (csum_off, applies) = match L4Proto::from_u8(proto) {
        L4Proto::Tcp => (16, l4.len() >= 18),
        L4Proto::Udp => (6, l4.len() >= 8),
        _ => (0, false),
    };
    if applies {
        let cur = u16::from_be_bytes([l4[csum_off], l4[csum_off + 1]]);
        if cur != 0 || proto == 6 {
            let new_l4 = csum_incremental(cur, old, new_port);
            put_l4_csum(l4, csum_off, proto, new_l4);
        }
    }
}

/// `icmp_manip_pkt`: update the identifier of an ICMP query and the checksum.
fn rewrite_icmp_id(packet: &mut [u8], new_id: u16) {
    let Some(l4_off) = l4_rewrite_offset(packet) else {
        return;
    };
    let icmp = &mut packet[l4_off..];
    if icmp.len() < 8 {
        return;
    }
    let sum = u16::from_be_bytes([icmp[2], icmp[3]]);
    let old_id = u16::from_be_bytes([icmp[4], icmp[5]]);
    let sum = csum_incremental(sum, old_id, new_id);
    icmp[2..4].copy_from_slice(&sum.to_be_bytes());
    icmp[4..6].copy_from_slice(&new_id.to_be_bytes());
}

/// `nf_nat_icmp_reply_translation`: the ICMP error `packet` quotes a packet of a
/// translated flow as it was on the side of the translation that the error comes
/// from. On the other side its source, or if `destination` its destination, is
/// `ip` with `number`, a port or ICMP identifier. `false` for a packet that may
/// not pass: a wrong checksum would be a right one afterwards, and a redirect
/// makes no sense on the other side.
fn rewrite_quoted(packet: &mut [u8], destination: bool, ip: [u8; 4], number: u16) -> bool {
    let end = ipv4_datagram(packet).len();
    let Some(l4_off) = l4_rewrite_offset(packet) else {
        return false;
    };
    // Tracking found the flow by it, so there is a whole header.
    let Some(icmp) = packet
        .get_mut(l4_off..end)
        .filter(|icmp| icmp.len() >= 8 + IPV4_MIN_HDR_LEN)
    else {
        return false;
    };
    if crate::pkt::ip_checksum(icmp) != 0 || icmp[0] == ICMP_REDIRECT {
        return false;
    }
    let quoted = &mut icmp[8..];
    if destination {
        rewrite_dst_ip(quoted, ip);
    } else {
        rewrite_src_ip(quoted, ip, false);
    }
    match L4Proto::from_u8(quoted[IPV4_OFF_PROTO]) {
        L4Proto::Tcp | L4Proto::Udp if destination => rewrite_dst_port(quoted, number),
        L4Proto::Tcp | L4Proto::Udp => rewrite_src_port(quoted, number, false),
        L4Proto::Icmp => rewrite_icmp_id(quoted, number),
        L4Proto::Other(_) => {}
    }
    icmp[2..4].fill(0);
    let sum = crate::pkt::ip_checksum(icmp);
    icmp[2..4].copy_from_slice(&sum.to_be_bytes());
    true
}

// ── Hooks ───────────────────────────────────────────────────────────

/// `get_unique_tuple` and `nf_nat_l4proto_unique_tuple`: what the answers look
/// like to `ct`, which begins with this packet, when that leaves from `source`.
/// It leaves from the port, or with the ICMP identifier, that other flows of the
/// same sender do, or else keeps its own, unless the answers could then not be
/// told from those of another flow in `table`. `None` when no free one was found.
fn unique_reply(table: &Conntrack, ct: &CtRef, source: [u8; 4]) -> Option<Tuple> {
    let now = narf_scheduler::narf_time::monotonic_ns();
    let (original, _) = ct.tuples();
    // Its `dst_port` is the port, or for ICMP the identifier.
    let mut reply = original.invert();
    reply.dst_ip = source;
    let own = reply.dst_port;
    if source != original.src_ip {
        if let Some(port) = table.port_of_source(&original, source) {
            reply.dst_port = port;
            if !table.is_taken(&reply, &original, now) {
                return Some(reply);
            }
            reply.dst_port = own;
        }
    }
    if !table.is_taken(&reply, &original, now) {
        return Some(reply);
    }
    let (least, count) = match (L4Proto::from_u8(original.proto), own) {
        (L4Proto::Icmp, _) => (0, 65_536),
        // A server may go by whether a port is a privileged one.
        (L4Proto::Tcp | L4Proto::Udp, 0..=511) => (1, 511),
        (L4Proto::Tcp | L4Proto::Udp, 512..=1023) => (600, 424),
        (L4Proto::Tcp | L4Proto::Udp, _) => (1024, 64_512),
        // Only its addresses tell such a flow from others.
        (L4Proto::Other(_), _) => return None,
    };
    let mut attempts = MAX_ATTEMPTS;
    while attempts >= 8 {
        let from = u32::from(crate::ip_output::get_random_u16());
        for n in 0..attempts {
            reply.dst_port = (least + (from + n) % count) as u16;
            if !table.is_taken(&reply, &original, now)
                || (attempts - n <= HARDER_ATTEMPTS && table.succeed(&reply, ct, now))
            {
                return Some(reply);
            }
        }
        attempts /= 2;
    }
    None
}

/// POST_ROUTING hook: source-NAT outgoing flows matching a masquerade
/// rule. The first packet of a flow finds it a port that is free and notes
/// that in the flow's reply tuple, by which tracking knows the answers; the
/// flow keeps it as long as it lasts, whatever becomes of the rule. Packets of
/// no flow, and the answers in one, stay as they are (`nf_nat_inet_fn`).
pub fn snat_postrouting(ctx: &mut PktCtx<'_>) -> Verdict {
    let Some(ct) = ctx.ct.as_ref().filter(|ct| !ct.is_reply()) else {
        return Verdict::Accept;
    };
    let (original, mut reply) = ct.tuples();
    let related = ct.state() == CtState::Related;
    if ct.is_unconfirmed() {
        let namespace = match ctx.net_ns_id {
            0 => None,
            id => match super::namespace::lookup(id) {
                None => return Verdict::Accept,
                namespace => namespace,
            },
        };
        let nat = namespace.as_ref().map_or(&NAT, |ns| &ns.nat);
        let table = namespace
            .as_ref()
            .map_or(conntrack::ct(), |ns| &ns.conntrack);
        // Without a rule the flow keeps its address, but its answers must not be
        // taken for those of a translated one (`nf_nat_alloc_null_binding`).
        let rule = nat.lookup_rule(ctx.iface_out, original.src_ip);
        let source = rule.as_ref().map_or(original.src_ip, |rule| rule.iface_ip);
        if nat.has_rules() {
            let Some(unique) = unique_reply(table, ct, source) else {
                return Verdict::Drop; // port pressure
            };
            reply = unique;
            ct.set_reply(reply);
        }
        if rule.is_some() {
            ct.set_masquerade(ctx.iface_out);
        }
    } else if !related && ct.is_masqueraded_elsewhere(ctx.iface_out) {
        // `oif_changed`: the route is by another device now, and the peer does not
        // know the flow by the address of that. The next packet begins it anew.
        conntrack::end(ctx.net_ns_id, ct);
        return Verdict::Drop;
    }
    // `nf_nat_packet`: the source is what the answers go to.
    if reply == original.invert() {
        return Verdict::Accept;
    }
    let partial = ctx.csum_partial;
    let packet = ctx.packet_mut();
    if related {
        if !rewrite_quoted(packet, true, reply.dst_ip, reply.dst_port) {
            return Verdict::Drop;
        }
        rewrite_src_ip(packet, reply.dst_ip, false);
        return Verdict::Accept;
    }
    rewrite_src_ip(packet, reply.dst_ip, partial);
    match L4Proto::from_u8(original.proto) {
        L4Proto::Tcp | L4Proto::Udp => rewrite_src_port(packet, reply.dst_port, partial),
        L4Proto::Icmp => rewrite_icmp_id(packet, reply.dst_port),
        L4Proto::Other(_) => {}
    }
    Verdict::Accept
}

/// PRE_ROUTING hook: reverse-NAT the answers in a flow whose source was
/// translated. Rewrites `(dst_ip, dst_port) → (orig_src_ip, orig_src_port)`.
pub fn dnat_prerouting(ctx: &mut PktCtx<'_>) -> Verdict {
    let Some(ct) = ctx.ct.as_ref().filter(|ct| ct.is_reply()) else {
        return Verdict::Accept;
    };
    let related = ct.state() == CtState::Related;
    let (original, reply) = ct.tuples();
    let answer = original.invert();
    if reply == answer {
        return Verdict::Accept;
    }
    let packet = ctx.packet_mut();
    if related {
        if !rewrite_quoted(packet, false, answer.dst_ip, answer.dst_port) {
            return Verdict::Drop;
        }
        rewrite_dst_ip(packet, answer.dst_ip);
        return Verdict::Accept;
    }
    rewrite_dst_ip(packet, answer.dst_ip);
    match L4Proto::from_u8(original.proto) {
        L4Proto::Tcp | L4Proto::Udp => rewrite_dst_port(packet, answer.dst_port),
        L4Proto::Icmp => rewrite_icmp_id(packet, answer.dst_port),
        L4Proto::Other(_) => {}
    }
    Verdict::Accept
}

/// Register NAT hooks: PRE_ROUTING (reverse) at `NF_IP_PRI_NAT_DST`,
/// POST_ROUTING (forward) at `NF_IP_PRI_NAT_SRC`.
pub fn register_default_hooks() {
    super::nf_register_hook(
        HookPoint::PreRouting,
        super::NF_IP_PRI_NAT_DST,
        dnat_prerouting,
    );
    super::nf_register_hook(
        HookPoint::PostRouting,
        super::NF_IP_PRI_NAT_SRC,
        snat_postrouting,
    );
}
