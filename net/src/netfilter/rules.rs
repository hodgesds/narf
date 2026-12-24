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

use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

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

/// Packets and bytes a rule's `counter` expression saw. Every copy of the
/// ruleset shares it, so replacing the ruleset loses no count.
#[derive(Debug, Default)]
pub struct RuleCounter {
    packets: AtomicU64,
    bytes: AtomicU64,
}

impl RuleCounter {
    /// `nft_counter_do_eval`.
    pub fn add(&self, bytes: u32) {
        self.packets.fetch_add(1, Ordering::Relaxed);
        self.bytes.fetch_add(u64::from(bytes), Ordering::Relaxed);
    }

    /// `(packets, bytes)` so far.
    pub fn read(&self) -> (u64, u64) {
        (
            self.packets.load(Ordering::Relaxed),
            self.bytes.load(Ordering::Relaxed),
        )
    }
}

/// One rule: a match predicate paired with the verdict to apply on
/// match. Rules installed through nfnetlink (#4097) have a `handle` and
/// carry their nft expression list instead: the expression evaluator
/// decides (payload/meta/cmp/range/lookup/counter/verdict) and
/// `m`/`verdict` are the rendered summary.
#[derive(Clone, Debug)]
pub struct Rule {
    pub m: Match,
    pub verdict: Verdict,
    /// nft expressions (empty for internal 5-tuple rules).
    pub exprs: Vec<crate::nft_expr::Expr>,
    /// nfnetlink rule handle (0 = internal rule).
    pub handle: u64,
    /// Counter expression accounting (packets / bytes matched).
    pub counter: Arc<RuleCounter>,
}

impl Rule {
    pub fn new(m: Match, verdict: Verdict) -> Self {
        Self {
            m,
            verdict,
            exprs: Vec::new(),
            handle: 0,
            counter: Arc::default(),
        }
    }

    /// Whether the rule reads connection-tracking state, which is then
    /// needed for the namespace's packets (`nf_ct_netns_get`).
    pub fn uses_conntrack(&self) -> bool {
        use crate::nft_expr::{Expr, Field};
        self.m.ct_state.is_some()
            || self.exprs.iter().any(|expr| {
                matches!(
                    expr,
                    Expr::Cmp {
                        field: Field::CtState,
                        ..
                    } | Expr::Range {
                        field: Field::CtState,
                        ..
                    } | Expr::Lookup {
                        field: Field::CtState,
                        ..
                    }
                )
            })
    }
}

/// Where a base chain runs (`nf_hook_ops`): the chains of a hook run in
/// ascending priority.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct BaseHook {
    pub hook: HookPoint,
    pub priority: i32,
}

/// A chain — ordered list of rules. A base chain is bound to a hook point
/// and has a default policy (applied if no rule matches); a regular chain
/// has no hook and runs only when a rule jumps to it.
#[derive(Clone, Debug)]
pub struct Chain {
    pub name: String,
    pub base: Option<BaseHook>,
    pub policy: Verdict,
    pub rules: Vec<Rule>,
}

impl Chain {
    pub fn new(name: String, base: Option<BaseHook>) -> Self {
        Self {
            name,
            base,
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
            if r.handle == 0 {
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
    pub elements: BTreeSet<u64>,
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

    /// Get-or-create a chain for in-kernel rules: one named after a hook is
    /// that hook's base chain.
    pub fn chain(&mut self, name: &str) -> &mut Chain {
        let idx = self.chains.iter().position(|c| c.name == name);
        match idx {
            Some(i) => &mut self.chains[i],
            None => {
                let base =
                    HookPoint::from_chain_name(name).map(|hook| BaseHook { hook, priority: 0 });
                self.chains.push(Chain::new(name.into(), base));
                self.chains.last_mut().unwrap()
            }
        }
    }
}
