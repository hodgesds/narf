// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! nftables expression evaluation subset (#4097 remainder).
//!
//! Message/verdict classification landed; `NFT_MSG_NEWRULE` still
//! refuses because there is no expression engine. This module is
//! the evaluator core for the subset the issue's lean names —
//! payload/meta loads, cmp, and verdict — over the packet fields
//! the existing filter/conntrack datapath already exposes. A rule
//! is a list of expressions; evaluation is Linux's: expressions
//! run in order, a failed cmp breaks to the next rule, a verdict
//! expression ends the chain. The nfnetlink rule/set plumbing
//! and the scope call remain the #4097 remainder.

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
    /// Input interface index.
    pub iif: u32,
    /// Output interface index.
    pub oif: u32,
    /// Length bytes.
    pub len: u32,
    /// Conntrack state bits.
    pub ct_state: u32,
}

impl Packet {
    fn field(&self, field: Field) -> u64 {
        match field {
            Field::Saddr4 => u64::from(self.saddr4),
            Field::Daddr4 => u64::from(self.daddr4),
            Field::Protocol => u64::from(self.protocol),
            Field::Sport => u64::from(self.sport),
            Field::Dport => u64::from(self.dport),
            Field::Iif => u64::from(self.iif),
            Field::Oif => u64::from(self.oif),
            Field::Len => u64::from(self.len),
            Field::CtState => u64::from(self.ct_state),
        }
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

/// One expression in a rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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
}

/// Evaluate one rule: `Some(verdict)` when a verdict expression
/// is reached, `None` when a match fails (break to next rule).
/// A rule with no verdict expression continues.
pub fn eval_rule(exprs: &[Expr], packet: &Packet) -> Option<Verdict> {
    for expr in exprs {
        match *expr {
            Expr::Cmp {
                field,
                mask,
                op,
                value,
            } => {
                if !op.apply(packet.field(field) & mask, value) {
                    return None;
                }
            }
            Expr::Range { field, lo, hi } => {
                let v = packet.field(field);
                if v < lo || v > hi {
                    return None;
                }
            }
            Expr::Verdict(verdict) => return Some(verdict),
        }
    }
    Some(Verdict::Continue)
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
