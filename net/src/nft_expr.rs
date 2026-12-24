// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! nftables expression evaluation (#4097).
//!
//! The evaluator core for payload/meta/ct loads, cmp, range,
//! lookup, counter, verdict, jump/goto/return to regular chains,
//! NAT (masquerade/snat/dnat) and mark-set expressions, over the
//! packet fields the filter/conntrack datapath exposes. A rule
//! is a list of expressions; evaluation is Linux's: expressions
//! run in order, a failed cmp breaks to the next rule, a verdict
//! expression ends the chain. The nfnetlink rule/set plumbing in
//! `netlink_netfilter` wires it to userspace.

use alloc::string::String;
use alloc::vec::Vec;

/// A packet field a payload/meta expression can load.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Field {
    /// IPv4 source address (host order).
    Saddr4,
    /// IPv4 destination address (host order).
    Daddr4,
    /// IP protocol number.
    Protocol,
    /// Transport source port.
    Sport,
    /// Transport destination port.
    Dport,
    /// Input interface index (meta iif).
    Iif,
    /// Output interface index (meta oif).
    Oif,
    /// Packet length in bytes (meta len).
    Len,
    /// Conntrack state bits (meta ct state, simplified).
    CtState,
    /// Packet mark (meta mark; SO_MARK / fwmark).
    Mark,
}

/// The packet facts evaluation reads.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Packet {
    /// IPv4 source.
    pub saddr4: u32,
    /// IPv4 destination.
    pub daddr4: u32,
    /// IP protocol.
    pub protocol: u8,
    /// Source port.
    pub sport: u16,
    /// Destination port.
    pub dport: u16,
    /// There is no transport header to read the ports from: a later
    /// fragment, or a packet cut short.
    pub no_ports: bool,
    /// Input interface index.
    pub iif: u32,
    /// Output interface index.
    pub oif: u32,
    /// Length bytes.
    pub len: u32,
    /// Conntrack state bits.
    pub ct_state: u32,
    /// Packet mark (meta mark).
    pub mark: u32,
}

impl Field {
    /// Bytes the expression loads into its register.
    pub fn size(self) -> usize {
        match self {
            Field::Protocol => 1,
            Field::Sport | Field::Dport => 2,
            _ => 4,
        }
    }
}

impl Packet {
    /// Load `field` into a register: its bytes, first byte first, as one
    /// number, which is how the operands of a rule are read as well.
    /// Header fields are in network order, `meta` and `ct` values in the
    /// host's. `None` when the packet does not have the field.
    fn load(&self, field: Field) -> Option<u64> {
        let host = |value: u32| u64::from(u32::from_be_bytes(value.to_ne_bytes()));
        Some(match field {
            Field::Saddr4 => u64::from(self.saddr4),
            Field::Daddr4 => u64::from(self.daddr4),
            Field::Protocol => u64::from(self.protocol),
            Field::Sport | Field::Dport if self.no_ports => return None,
            Field::Sport => u64::from(self.sport),
            Field::Dport => u64::from(self.dport),
            Field::Iif => host(self.iif),
            Field::Oif => host(self.oif),
            Field::Len => host(self.len),
            Field::CtState => host(self.ct_state),
            Field::Mark => host(self.mark),
        })
    }
}

/// Comparison operator (Linux `NFT_CMP_*`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CmpOp {
    /// `NFT_CMP_EQ`.
    Eq,
    /// `NFT_CMP_NEQ`.
    Neq,
    /// `NFT_CMP_LT`.
    Lt,
    /// `NFT_CMP_GT`.
    Gt,
    /// `NFT_CMP_LTE`.
    Lte,
    /// `NFT_CMP_GTE`.
    Gte,
}

impl CmpOp {
    fn apply(self, lhs: u64, rhs: u64) -> bool {
        match self {
            CmpOp::Eq => lhs == rhs,
            CmpOp::Neq => lhs != rhs,
            CmpOp::Lt => lhs < rhs,
            CmpOp::Gt => lhs > rhs,
            CmpOp::Lte => lhs <= rhs,
            CmpOp::Gte => lhs >= rhs,
        }
    }
}

/// Chain verdict (Linux `NF_ACCEPT`/`NF_DROP`/`NFT_CONTINUE`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Accept the packet.
    Accept,
    /// Drop the packet.
    Drop,
    /// Continue to the next rule / chain policy.
    Continue,
}

/// NAT action (`masquerade` / `snat` / `dnat` expressions).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NatKind {
    Masquerade,
    Snat,
    Dnat,
}

/// One expression in a rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Expr {
    /// `payload/meta load + cmp`: compare a field, optionally
    /// masked first (the nft bitwise+cmp pair, folded).
    Cmp {
        /// Field to load.
        field: Field,
        /// Mask applied before comparing (all-ones = none).
        mask: u64,
        /// Operator.
        op: CmpOp,
        /// Value compared against.
        value: u64,
    },
    /// Inclusive range match (nft range expression).
    Range {
        /// Field to load.
        field: Field,
        /// Low end, inclusive.
        lo: u64,
        /// High end, inclusive.
        hi: u64,
    },
    /// Terminal verdict expression.
    Verdict(Verdict),
    /// Set lookup (nft `lookup`): the field value must be an
    /// element of set `set_id` (or must not, when `invert`).
    Lookup {
        /// Field to load.
        field: Field,
        /// Filter-owned set id (see netfilter::filter::Filter).
        set_id: u32,
        /// `NFT_LOOKUP_F_INV`.
        invert: bool,
    },
    /// Counter expression: counts packets/bytes reaching it;
    /// evaluation continues (accounting lives in the chain).
    Counter,
    /// Jump/goto to a regular chain in the same table.
    Jump { chain: String, goto: bool },
    /// Return from a regular chain (or break to policy at base).
    Return,
    /// NAT rewrite: masquerade (addr 0 = egress address chosen by
    /// the datapath), snat/dnat to `addr`/`port` (0 = keep).
    Nat { kind: NatKind, addr: u32, port: u16 },
    /// Set packet mark (`meta mark set`).
    SetMark(u32),
}

/// Outcome of evaluating one rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RuleOutcome {
    Verdict(Verdict),
    Jump { chain: String, goto: bool },
    Return,
}

/// Evaluate one rule: `Some(outcome)` when a verdict/jump/return
/// expression is reached, `None` when a match fails or the packet lacks
/// a field to load (`NFT_BREAK`: on to the next rule). A rule with no
/// verdict expression continues. NAT and mark expressions mutate `packet`
/// in place.
pub fn eval_rule(exprs: &[Expr], packet: &Packet) -> Option<Verdict> {
    let mut pkt = *packet;
    match eval_rule_outcome(exprs, &mut pkt, &|_, _| false) {
        Some(RuleOutcome::Verdict(v)) => Some(v),
        Some(_) => Some(Verdict::Continue),
        None => None,
    }
}

/// [`eval_rule`] with set membership resolved by `in_set(set_id, value)`.
pub fn eval_rule_with_sets(
    exprs: &[Expr],
    packet: &Packet,
    in_set: &dyn Fn(u32, u64) -> bool,
) -> Option<Verdict> {
    let mut pkt = *packet;
    match eval_rule_outcome(exprs, &mut pkt, in_set) {
        Some(RuleOutcome::Verdict(v)) => Some(v),
        Some(_) => Some(Verdict::Continue),
        None => None,
    }
}

/// Full rule evaluation with jump/goto/return and packet mutation.
pub fn eval_rule_outcome(
    exprs: &[Expr],
    packet: &mut Packet,
    in_set: &dyn Fn(u32, u64) -> bool,
) -> Option<RuleOutcome> {
    for expr in exprs {
        match expr {
            Expr::Cmp {
                field,
                mask,
                op,
                value,
            } => {
                if !op.apply(packet.load(*field)? & mask, *value) {
                    return None;
                }
            }
            Expr::Range { field, lo, hi } => {
                let v = packet.load(*field)?;
                if v < *lo || v > *hi {
                    return None;
                }
            }
            Expr::Verdict(verdict) => return Some(RuleOutcome::Verdict(*verdict)),
            Expr::Lookup {
                field,
                set_id,
                invert,
            } => {
                if in_set(*set_id, packet.load(*field)?) == *invert {
                    return None;
                }
            }
            Expr::Counter => {}
            Expr::Jump { chain, goto } => {
                return Some(RuleOutcome::Jump {
                    chain: chain.clone(),
                    goto: *goto,
                });
            }
            Expr::Return => return Some(RuleOutcome::Return),
            Expr::Nat { kind, addr, port } => match kind {
                NatKind::Masquerade | NatKind::Snat => {
                    if *addr != 0 {
                        packet.saddr4 = *addr;
                    }
                    if *port != 0 {
                        packet.sport = *port;
                    }
                }
                NatKind::Dnat => {
                    if *addr != 0 {
                        packet.daddr4 = *addr;
                    }
                    if *port != 0 {
                        packet.dport = *port;
                    }
                }
            },
            Expr::SetMark(mark) => packet.mark = *mark,
        }
    }
    Some(RuleOutcome::Verdict(Verdict::Continue))
}

/// Evaluate a chain of rules in order; the first rule reaching a
/// terminal verdict decides, otherwise the chain policy applies.
pub fn eval_chain(rules: &[Vec<Expr>], packet: &Packet, policy: Verdict) -> Verdict {
    for rule in rules {
        match eval_rule(rule, packet) {
            Some(Verdict::Continue) | None => {}
            Some(verdict) => return verdict,
        }
    }
    policy
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn pkt() -> Packet {
        Packet {
            saddr4: 0xc0a8_0105, // 192.168.1.5
            daddr4: 0x0a00_0001,
            protocol: 6,
            sport: 40000,
            dport: 443,
            iif: 2,
            oif: 0,
            len: 1200,
            ct_state: 0,
        }
    }

    #[test]
    fn cmp_and_verdict() {
        let rule = [
            Expr::Cmp {
                field: Field::Dport,
                mask: u64::MAX,
                op: CmpOp::Eq,
                value: 443,
            },
            Expr::Verdict(Verdict::Accept),
        ];
        assert_eq!(eval_rule(&rule, &pkt()), Some(Verdict::Accept));
        let mut p = pkt();
        p.dport = 80;
        assert_eq!(eval_rule(&rule, &p), None);
    }

    #[test]
    fn masked_subnet_match() {
        // saddr in 192.168.1.0/24
        let rule = [
            Expr::Cmp {
                field: Field::Saddr4,
                mask: 0xffff_ff00,
                op: CmpOp::Eq,
                value: 0xc0a8_0100,
            },
            Expr::Verdict(Verdict::Drop),
        ];
        assert_eq!(eval_rule(&rule, &pkt()), Some(Verdict::Drop));
    }

    #[test]
    fn range_and_chain_policy() {
        let rules = vec![
            vec![
                Expr::Range {
                    field: Field::Sport,
                    lo: 1024,
                    hi: 65535,
                },
                Expr::Cmp {
                    field: Field::Protocol,
                    mask: u64::MAX,
                    op: CmpOp::Eq,
                    value: 17,
                },
                Expr::Verdict(Verdict::Accept),
            ],
            vec![Expr::Verdict(Verdict::Drop)],
        ];
        assert_eq!(eval_chain(&rules, &pkt(), Verdict::Accept), Verdict::Drop);
        let mut p = pkt();
        p.protocol = 17;
        assert_eq!(eval_chain(&rules, &p, Verdict::Drop), Verdict::Accept);
        assert_eq!(eval_chain(&[], &pkt(), Verdict::Drop), Verdict::Drop);
    }
}

// ── kernel smoke ─────────────────────────────────────────────────
#[cfg(any(test, feature = "kernel-test"))]
mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_nft_expr() -> TestResult {
        let rule = [
            Expr::Cmp {
                field: Field::Dport,
                mask: u64::MAX,
                op: CmpOp::Eq,
                value: 22,
            },
            Expr::Verdict(Verdict::Drop),
        ];
        let p = Packet {
            dport: 22,
            ..Packet::default()
        };
        if eval_rule(&rule, &p) != Some(Verdict::Drop) {
            return TestResult::Fail("nft expr evaluation wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/nft", smoke_nft_expr);
}
