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

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use super::conntrack::CtState;
use super::{HookPoint, Tuple, Verdict};
use crate::obj_memory::ObjMemory;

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
    /// `NFTA_RULE_USERDATA`: kept for user space, which has its comments here.
    pub userdata: Vec<u8>,
    /// Of the task that had it made (`nf_tables_newrule` allocates with
    /// GFP_KERNEL_ACCOUNT, as does what makes a chain, a table, a set and an
    /// element). A changed copy of a ruleset shares it with the original, and
    /// the last of them that has the object gives it back.
    pub(crate) _memory: Arc<ObjMemory>,
}

impl Rule {
    pub fn new(m: Match, verdict: Verdict) -> Self {
        Self {
            m,
            verdict,
            exprs: Vec::new(),
            handle: 0,
            counter: Arc::default(),
            userdata: Vec::new(),
            _memory: Arc::default(),
        }
    }

    pub(super) fn bytes(&self) -> usize {
        size_of::<Self>()
            + size_of::<RuleCounter>()
            + size_of_val(&*self.exprs)
            + self.userdata.len()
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

    /// The handles of the chains the rule jumps to and of the sets it looks
    /// into.
    pub fn references(&self) -> impl Iterator<Item = u64> + '_ {
        use crate::nft_expr::Expr;
        self.exprs.iter().filter_map(|expr| match expr {
            Expr::Jump { chain, .. } => Some(*chain),
            Expr::Lookup { set, .. } => Some(*set),
            _ => None,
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
    pub name: Arc<str>,
    pub handle: u64,
    pub base: Option<BaseHook>,
    pub policy: Verdict,
    pub rules: Vec<Arc<Rule>>,
    /// `NFTA_CHAIN_USERDATA`.
    pub userdata: Vec<u8>,
    /// See [`Rule::_memory`].
    pub(crate) _memory: Arc<ObjMemory>,
}

impl Chain {
    pub(super) fn bytes(&self) -> usize {
        size_of::<Self>() + self.name.len() + self.userdata.len()
    }
}

/// One nft set: named element collection (`NFT_MSG_NEWSET`).
#[derive(Clone, Debug)]
pub struct NftSet {
    pub name: Arc<str>,
    /// What lookup expressions refer to it by.
    pub handle: u64,
    /// `NFTA_SET_KEY_TYPE` (nft data type of elements).
    pub key_type: u32,
    /// `NFTA_SET_KEY_LEN`.
    pub key_len: u32,
    /// `NFTA_SET_FLAGS`.
    pub flags: u32,
    /// `NFTA_SET_DESC_SIZE`: the most elements it takes, 0 for any number.
    pub size: u32,
    /// Each with its memory, see [`Rule::_memory`].
    pub(crate) elements: BTreeMap<u128, Arc<ObjMemory>>,
    /// `NFTA_SET_USERDATA`.
    pub userdata: Vec<u8>,
    /// Without the elements, see [`Rule::_memory`].
    pub(crate) _memory: Arc<ObjMemory>,
}

impl NftSet {
    /// What an element takes.
    pub(super) const ELEMENT: usize = size_of::<(u128, Arc<ObjMemory>)>() + size_of::<ObjMemory>();

    pub(super) fn bytes(&self) -> usize {
        size_of::<Self>() + self.name.len() + self.userdata.len()
    }
}

/// A table — collection of chains and sets, in the spirit of nftables
/// tables. A changed copy of a table shares with the original every chain,
/// rule and set that was not changed.
#[derive(Clone, Debug)]
pub struct Table {
    pub name: String,
    pub handle: u64,
    /// `NFTA_TABLE_USERDATA`.
    pub userdata: Vec<u8>,
    /// Without what is in it, see [`Rule::_memory`].
    pub(crate) _memory: Arc<ObjMemory>,
    /// `hgenerator`: the last handle given to a chain, rule or set here.
    last_handle: u64,
    /// By handle, which is the order they were made in.
    pub chains: BTreeMap<u64, Arc<Chain>>,
    pub sets: BTreeMap<u64, Arc<NftSet>>,
    pub(super) chain_names: BTreeMap<Arc<str>, u64>,
    pub(super) set_names: BTreeMap<Arc<str>, u64>,
    /// How many expressions refer to a chain or set, by its handle.
    pub(super) uses: BTreeMap<u64, usize>,
}

impl Table {
    pub fn new(name: String, handle: u64) -> Self {
        Self {
            name,
            handle,
            userdata: Vec::new(),
            _memory: Arc::default(),
            last_handle: 0,
            chains: BTreeMap::new(),
            sets: BTreeMap::new(),
            chain_names: BTreeMap::new(),
            set_names: BTreeMap::new(),
            uses: BTreeMap::new(),
        }
    }

    pub(super) fn bytes(&self) -> usize {
        size_of::<Self>() + self.name.len() + self.userdata.len()
    }

    /// `nf_tables_alloc_handle`.
    pub(super) fn new_handle(&mut self) -> u64 {
        self.last_handle += 1;
        self.last_handle
    }

    pub fn chain(&self, name: &str) -> Option<&Arc<Chain>> {
        self.chains.get(self.chain_names.get(name)?)
    }

    pub fn set(&self, name: &str) -> Option<&Arc<NftSet>> {
        self.sets.get(self.set_names.get(name)?)
    }

    /// How many expressions refer to the chain or set with this handle.
    pub fn uses(&self, handle: u64) -> usize {
        self.uses.get(&handle).copied().unwrap_or(0)
    }

    pub(super) fn hold(&mut self, rule: &Rule) {
        for handle in rule.references() {
            *self.uses.entry(handle).or_default() += 1;
        }
    }

    pub(super) fn release(&mut self, rule: &Rule) {
        for handle in rule.references() {
            if let Some(uses) = self.uses.get_mut(&handle) {
                *uses -= 1;
                if *uses == 0 {
                    self.uses.remove(&handle);
                }
            }
        }
    }
}
