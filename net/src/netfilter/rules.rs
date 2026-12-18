// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Rule-list types — match predicate + verdict, organised into tables
//! and chains, modeled (loosely) after nftables.
//!
//! Linux ref: `net/netfilter/nf_tables_api.c` for the table/chain
//! hierarchy, `nf_tables_core.c:nft_do_chain()` for the dispatch
//! loop. We don't implement the full expression language — just the
//! 5-tuple + iface + conntrack-state predicate matrix that covers
//! the common filter/NAT use cases.

use alloc::string::String;
use alloc::vec::Vec;

use super::conntrack::CtState;
use super::{HookPoint, Tuple, Verdict};

/// Direction relative to the interface a packet is leaving or
/// arriving on. Useful for the `iifname` / `oifname` distinction
/// in nftables.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Direction {
    /// `--in-interface` — packet is on the way in.
    In,
    /// `--out-interface` — packet is on the way out.
    Out,
}

/// A rule's match predicate. `None` on a field means "don't care".
/// All `Some` fields must match (AND semantics).
#[derive(Clone, Debug, Default)]
pub struct Match {
    pub src_ip: Option<[u8; 4]>,
    pub dst_ip: Option<[u8; 4]>,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub proto: Option<u8>,
    pub iface_in: Option<String>,
    pub iface_out: Option<String>,
    pub ct_state: Option<CtState>,
}

impl Match {
    pub const fn any() -> Self {
        Self {
            src_ip: None,
            dst_ip: None,
            src_port: None,
            dst_port: None,
            proto: None,
            iface_in: None,
            iface_out: None,
            ct_state: None,
        }
    }

    /// Convenience: match-source helper.
    pub fn from_src_ip(ip: [u8; 4]) -> Self {
        let mut m = Self::any();
        m.src_ip = Some(ip);
        m
    }

    /// Check the match against a (tuple, iface_in, iface_out, ct_state).
    pub fn matches(
        &self,
        t: &Tuple,
        iface_in: &str,
        iface_out: &str,
        ct_state: Option<CtState>,
    ) -> bool {
        if let Some(s) = self.src_ip {
            if s != t.src_ip {
                return false;
            }
        }
        if let Some(d) = self.dst_ip {
            if d != t.dst_ip {
                return false;
            }
        }
        if let Some(p) = self.src_port {
            if p != t.src_port {
                return false;
            }
        }
        if let Some(p) = self.dst_port {
            if p != t.dst_port {
                return false;
            }
        }
        if let Some(p) = self.proto {
            if p != t.proto {
                return false;
            }
        }
        if let Some(ref n) = self.iface_in {
            if n.as_str() != iface_in {
                return false;
            }
        }
        if let Some(ref n) = self.iface_out {
            if n.as_str() != iface_out {
                return false;
            }
        }
        if let Some(s) = self.ct_state {
            if ct_state != Some(s) {
                return false;
            }
        }
        true
    }
}

/// One rule: a match predicate paired with the verdict to apply on
/// match. Rules installed through nfnetlink (#4097) additionally
/// carry their nft expression list; when `exprs` is non-empty the
/// expression evaluator decides (payload/meta/cmp/range/lookup/
/// counter/verdict) and `m`/`verdict` are the rendered summary.
#[derive(Clone, Debug)]
pub struct Rule {
    pub m: Match,
    pub verdict: Verdict,
    /// nft expressions (empty for internal 5-tuple rules).
    pub exprs: Vec<crate::nft_expr::Expr>,
    /// nfnetlink rule handle (0 = internal rule).
    pub handle: u64,
    /// Counter expression accounting (packets / bytes matched).
    pub counter_pkts: u64,
    pub counter_bytes: u64,
}

impl Rule {
    pub fn new(m: Match, verdict: Verdict) -> Self {
        Self {
            m,
            verdict,
            exprs: Vec::new(),
            handle: 0,
            counter_pkts: 0,
            counter_bytes: 0,
        }
    }
}

/// A chain — ordered list of rules + which hook point the chain is
/// bound to + a default policy (applied if no rule matches).
#[derive(Clone, Debug)]
pub struct Chain {
    pub name: String,
    pub hook: HookPoint,
    pub policy: Verdict,
    pub rules: Vec<Rule>,
}

impl Chain {
    pub fn new(name: String, hook: HookPoint) -> Self {
        Self {
            name,
            hook,
            policy: Verdict::Accept,
            rules: Vec::new(),
        }
    }

    /// Append a rule.
    pub fn append(&mut self, r: Rule) {
        self.rules.push(r);
    }

    /// Walk rules, return the first matching verdict or the policy.
    pub fn eval(
        &self,
        t: &Tuple,
        iface_in: &str,
        iface_out: &str,
        ct_state: Option<CtState>,
    ) -> Verdict {
        self.eval_packet(
            t,
            iface_in,
            iface_out,
            ct_state,
            &crate::nft_expr::Packet::default(),
            &|_, _| false,
        )
    }

    /// [`Self::eval`] with the full nft packet facts (iif/oif/len/
    /// mark) and set membership for expression rules (#4097).
    /// Expression rules evaluate through `nft_expr`; a rule whose
    /// expressions reach no terminal verdict continues, exactly as
    /// Linux `nft_do_chain`.
    pub fn eval_packet(
        &self,
        t: &Tuple,
        iface_in: &str,
        iface_out: &str,
        ct_state: Option<CtState>,
        packet: &crate::nft_expr::Packet,
        in_set: &dyn Fn(u32, u64) -> bool,
    ) -> Verdict {
        for r in &self.rules {
            if r.exprs.is_empty() {
                if r.m.matches(t, iface_in, iface_out, ct_state) {
                    return r.verdict;
                }
                continue;
            }
            match crate::nft_expr::eval_rule_with_sets(&r.exprs, packet, in_set) {
                Some(crate::nft_expr::Verdict::Accept) => return Verdict::Accept,
                Some(crate::nft_expr::Verdict::Drop) => return Verdict::Drop,
                Some(crate::nft_expr::Verdict::Continue) | None => {}
            }
        }
        self.policy
    }
}

/// One nft set: named element collection (`NFT_MSG_NEWSET`).
#[derive(Clone, Debug)]
pub struct NftSet {
    pub name: String,
    /// Filter-wide set id referenced by lookup expressions.
    pub id: u32,
    /// `NFTA_SET_KEY_TYPE` (nft data type of elements).
    pub key_type: u32,
    /// `NFTA_SET_KEY_LEN`.
    pub key_len: u32,
    /// `NFTA_SET_FLAGS`.
    pub flags: u32,
    pub elements: Vec<u64>,
}

/// A table — collection of chains, in the spirit of nftables tables.
#[derive(Clone, Debug)]
pub struct Table {
    pub name: String,
    pub chains: Vec<Chain>,
    pub sets: Vec<NftSet>,
}

impl Table {
    pub fn new(name: String) -> Self {
        Self {
            name,
            chains: Vec::new(),
            sets: Vec::new(),
        }
    }

    pub fn chain(&mut self, name: &str) -> &mut Chain {
        let idx = self.chains.iter().position(|c| c.name == name);
        match idx {
            Some(i) => &mut self.chains[i],
            None => {
                // Auto-create with a default hook based on chain name.
                let hook = match name {
                    "prerouting" => HookPoint::PreRouting,
                    "input" => HookPoint::LocalIn,
                    "forward" => HookPoint::Forward,
                    "output" => HookPoint::LocalOut,
                    "postrouting" => HookPoint::PostRouting,
                    _ => HookPoint::LocalIn,
                };
                self.chains.push(Chain::new(name.into(), hook));
                self.chains.last_mut().unwrap()
            }
        }
    }
}
