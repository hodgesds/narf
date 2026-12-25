// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Tables, chains, rules and sets of nftables
//! (`net/netfilter/nf_tables_api.c`), and the match predicate of rules that
//! come from inside the kernel.
//!
//! A ruleset is copied to be changed while packets still read it, so what a
//! copy need not change is shared: rules, and the elements of sets.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use super::conntrack::CtState;
use super::filter::Summary;
use super::{HookPoint, Tuple, Verdict, NFPROTO_INET, NFPROTO_IPV4, NFPROTO_IPV6};
use crate::nft_expr::{self, Data, Expr};

#[cfg(feature = "cgroup")]
pub(crate) use narf_memory::KernelCharge as Charge;

/// Nothing is charged without memory cgroups.
#[cfg(not(feature = "cgroup"))]
#[derive(Debug, Default)]
pub(crate) struct Charge(());

#[cfg(not(feature = "cgroup"))]
impl Charge {
    pub(crate) fn current(_bytes: u64) -> Option<Self> {
        Some(Self(()))
    }
}

/// Charge an object of the ruleset to the memory cgroup of the task that
/// makes it, as Linux does with `GFP_KERNEL_ACCOUNT`: `T`, and `more` bytes
/// that it points to. The copies of the object share the charge, which goes
/// back to that cgroup with the last of them. `None` where a `memory.max`
/// refuses it.
pub(crate) fn account<T>(more: usize) -> Option<Arc<Charge>> {
    let bytes = core::mem::size_of::<T>().saturating_add(more);
    Charge::current(bytes as u64).map(Arc::new)
}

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

/// A rule of nftables is a list of expressions and has a `handle`. A rule of
/// the in-kernel API has none and is a match predicate with the verdict to
/// apply on match.
#[derive(Debug)]
pub struct Rule {
    pub m: Match,
    pub verdict: Verdict,
    /// nftables expressions; empty for an in-kernel rule.
    pub exprs: Vec<Expr>,
    /// The handle in its table; 0 for an in-kernel rule.
    pub handle: u64,
    /// `NFTA_RULE_USERDATA`: comments of the program that made the rule.
    pub userdata: Vec<u8>,
    _charge: Arc<Charge>,
}

impl Rule {
    pub fn new(m: Match, verdict: Verdict) -> Self {
        Self {
            m,
            verdict,
            exprs: Vec::new(),
            handle: 0,
            userdata: Vec::new(),
            _charge: Arc::default(),
        }
    }

    /// A rule of nftables. `None` when the memory cgroup has no room for it.
    pub fn nft(handle: u64, mut exprs: Vec<Expr>, userdata: Vec<u8>) -> Option<Self> {
        exprs.shrink_to_fit();
        let size = core::mem::size_of_val(exprs.as_slice()) + userdata.len();
        Some(Self {
            _charge: account::<Self>(size)?,
            exprs,
            handle,
            userdata,
            ..Self::new(Match::any(), Verdict::Accept)
        })
    }

    /// Whether the rule reads connection-tracking state, which is then
    /// needed for the namespace's packets (`nf_ct_netns_get`).
    pub fn uses_conntrack(&self) -> bool {
        self.m.ct_state.is_some()
            || self
                .exprs
                .iter()
                .any(|expr| matches!(expr, Expr::CtState { .. }))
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
    pub handle: u64,
    pub base: Option<BaseHook>,
    /// Orders the base chains of one hook and priority by age.
    pub registered: u64,
    pub policy: Verdict,
    pub rules: Vec<Arc<Rule>>,
    /// Rules and set elements that jump here (`nft_chain::use`, which counts
    /// the chain's own rules too).
    pub jumps: u32,
    /// `NFTA_CHAIN_USERDATA`.
    pub userdata: Vec<u8>,
    _charge: Arc<Charge>,
}

impl Chain {
    pub fn new(name: String, handle: u64, base: Option<BaseHook>) -> Self {
        Self {
            name,
            handle,
            base,
            registered: 0,
            policy: Verdict::Accept,
            rules: Vec::new(),
            jumps: 0,
            userdata: Vec::new(),
            _charge: Arc::default(),
        }
    }

    /// Charge the chain to the current task's memory cgroup. False when that
    /// has no room for it.
    pub fn charge(&mut self) -> bool {
        match account::<Self>(self.name.len() + self.userdata.len()) {
            Some(charge) => {
                self._charge = charge;
                true
            }
            None => false,
        }
    }

    /// Append a rule.
    pub fn append(&mut self, r: Rule) {
        self.rules.push(Arc::new(r));
    }

    /// Where the rule with `handle` is.
    pub fn position(&self, handle: u64) -> Option<usize> {
        self.rules.iter().position(|rule| rule.handle == handle)
    }
}

/// `NFT_DATA_VALUE_MAXLEN`: the longest key.
pub const KEY_BYTES: usize = 64;

/// `NFT_SET_ANONYMOUS`: the set belongs to the one rule that uses it.
pub const NFT_SET_ANONYMOUS: u32 = 1;
/// `NFT_SET_CONSTANT`: no element comes or goes once a rule uses the set.
pub const NFT_SET_CONSTANT: u32 = 2;
/// `NFT_SET_INTERVAL`: an element is where a range begins or ends.
pub const NFT_SET_INTERVAL: u32 = 4;
/// `NFT_SET_MAP`.
pub const NFT_SET_MAP: u32 = 8;

/// An element's key, zeroes behind its last byte, and whether the element
/// begins a range (every one does in a set without ranges). In this order the
/// end of a range comes before one that begins at the same key.
pub type ElemKey = ([u8; KEY_BYTES], bool);

/// What a map has for a key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ElemData {
    Value(Data),
    Verdict(nft_expr::Verdict),
}

/// An element of a set.
#[derive(Clone, Debug, Default)]
pub struct Elem {
    pub data: Option<ElemData>,
    /// `NFTA_SET_ELEM_USERDATA`.
    pub userdata: Option<Arc<[u8]>>,
    /// Shared by the copies of the element.
    pub(crate) _charge: Option<Arc<Charge>>,
}

/// A set or map (`struct nft_set`).
#[derive(Clone, Debug)]
pub struct NftSet {
    pub name: String,
    pub handle: u64,
    pub flags: u32,
    pub key_type: u32,
    /// Bytes in a key, 1 to [`KEY_BYTES`].
    pub key_len: u32,
    /// Type and length of what a map has for a key.
    pub data_type: u32,
    pub data_len: u32,
    /// `NFTA_SET_POLICY`.
    pub policy: u32,
    /// `NFTA_SET_DESC_SIZE`: the most elements, 0 for no limit.
    pub size: u32,
    /// `NFTA_SET_DESC_CONCAT`: the lengths of a key's parts.
    pub fields: Vec<u8>,
    /// `NFTA_SET_USERDATA`.
    pub userdata: Vec<u8>,
    /// Rules that look into the set.
    pub bindings: u32,
    /// Shared by the copies of the set, until one of them gains or loses an
    /// element.
    pub elements: Arc<BTreeMap<ElemKey, Elem>>,
    pub(crate) _charge: Arc<Charge>,
}

/// `key` as an [`ElemKey`] has it. It is at most [`KEY_BYTES`] long.
pub fn padded_key(key: &[u8]) -> [u8; KEY_BYTES] {
    let mut padded = [0; KEY_BYTES];
    padded[..key.len()].copy_from_slice(key);
    padded
}

impl NftSet {
    /// The element for `key`: with ranges, the one that begins the range
    /// around it (`nft_rbtree_lookup`).
    pub fn lookup(&self, key: &[u8]) -> Option<&Elem> {
        let key = (padded_key(key), true);
        if self.flags & NFT_SET_INTERVAL == 0 {
            return self.elements.get(&key);
        }
        self.elements
            .range(..=key)
            .next_back()
            .filter(|((_, begins), _)| *begins)
            .map(|(_, elem)| elem)
    }

    pub fn is_anonymous(&self) -> bool {
        self.flags & NFT_SET_ANONYMOUS != 0
    }
}

/// The handles of a table's chains, or of its sets, by name
/// (`nft_table::chains_ht`).
type Names = Arc<BTreeMap<Arc<str>, u64>>;

/// The most patterns [`Table::free_set_name`] remembers.
const PATTERNS: usize = 8;

/// A table: the chains and sets of one family. Both are in the order of
/// their handles, which is that of their creation.
#[derive(Clone, Debug)]
pub struct Table {
    /// `NFPROTO_*`.
    pub family: u8,
    pub name: String,
    pub handle: u64,
    /// `hgenerator`: the last handle given to a chain, rule or set.
    last_handle: u64,
    /// `NFTA_TABLE_USERDATA`.
    pub userdata: Vec<u8>,
    pub chains: Vec<Arc<Chain>>,
    pub sets: Vec<Arc<NftSet>>,
    chain_names: Names,
    set_names: Names,
    /// How many base chains it has at each hook.
    hooked: [usize; HookPoint::NUM],
    /// For what stands before and behind the number in the names of sets, a
    /// number below which none is free.
    numbered: BTreeMap<(String, String), usize>,
    /// What its rules come to. `None` when it was changed since.
    pub(super) summary: Option<Arc<Summary>>,
    _charge: Arc<Charge>,
}

impl Table {
    pub fn new(family: u8, name: String, handle: u64) -> Self {
        Self {
            family,
            name,
            handle,
            last_handle: 0,
            userdata: Vec::new(),
            chains: Vec::new(),
            sets: Vec::new(),
            chain_names: Names::default(),
            set_names: Names::default(),
            hooked: [0; HookPoint::NUM],
            numbered: BTreeMap::new(),
            summary: None,
            _charge: Arc::default(),
        }
    }

    /// Charge the table to the current task's memory cgroup. False when that
    /// has no room for it.
    pub fn charge(&mut self) -> bool {
        match account::<Self>(self.name.len() + self.userdata.len()) {
            Some(charge) => {
                self._charge = charge;
                true
            }
            None => false,
        }
    }

    /// The families of the packets its base chains see.
    pub fn packets(&self) -> &'static [u8] {
        match self.family {
            NFPROTO_INET => &[NFPROTO_IPV4, NFPROTO_IPV6],
            NFPROTO_IPV6 => &[NFPROTO_IPV6],
            _ => &[NFPROTO_IPV4],
        }
    }

    /// `nf_tables_alloc_handle`.
    pub fn next_handle(&mut self) -> u64 {
        self.last_handle += 1;
        self.last_handle
    }

    pub fn find_chain(&self, name: &str) -> Option<&Arc<Chain>> {
        self.chains
            .get(self.chain_index(*self.chain_names.get(name)?)?)
    }

    /// Put in a chain with a handle from [`Self::next_handle`] and a name that
    /// no other has.
    pub fn add_chain(&mut self, chain: Chain) {
        Arc::make_mut(&mut self.chain_names).insert(chain.name.as_str().into(), chain.handle);
        if let Some(base) = chain.base {
            self.hooked[base.hook as usize] += 1;
        }
        self.chains.push(Arc::new(chain));
    }

    /// Take the chain with `handle` out. What it refers to is still counted.
    pub fn take_chain(&mut self, handle: u64) -> Option<Arc<Chain>> {
        let index = self.chain_index(handle)?;
        let chain = self.chains.remove(index);
        Arc::make_mut(&mut self.chain_names).remove(chain.name.as_str());
        if let Some(base) = chain.base {
            self.hooked[base.hook as usize] -= 1;
        }
        Some(chain)
    }

    /// How many base chains it has at `hook`.
    pub fn base_chains(&self, hook: HookPoint) -> usize {
        self.hooked[hook as usize]
    }

    /// Give the chain with `handle` a name that no other has. `None` when the
    /// memory cgroup has no room for it.
    pub fn rename_chain(&mut self, handle: u64, name: &str) -> Option<()> {
        let chain = self.chain_mut(handle)?;
        let old = core::mem::replace(&mut chain.name, name.into());
        if !chain.charge() {
            return None;
        }
        let names = Arc::make_mut(&mut self.chain_names);
        names.remove(old.as_str());
        names.insert(name.into(), handle);
        Some(())
    }

    /// Where the chain with `handle` is.
    pub fn chain_index(&self, handle: u64) -> Option<usize> {
        self.chains
            .binary_search_by_key(&handle, |chain| chain.handle)
            .ok()
    }

    /// The chain with `handle`, to change it.
    pub fn chain_mut(&mut self, handle: u64) -> Option<&mut Chain> {
        let index = self.chain_index(handle)?;
        self.chains.get_mut(index).map(Arc::make_mut)
    }

    pub fn find_set(&self, name: &str) -> Option<&Arc<NftSet>> {
        nft_expr::find_set(&self.sets, *self.set_names.get(name)?)
    }

    /// Put in a set with a handle from [`Self::next_handle`] and a name that no
    /// other has.
    pub fn add_set(&mut self, set: NftSet) {
        Arc::make_mut(&mut self.set_names).insert(set.name.as_str().into(), set.handle);
        self.sets.push(Arc::new(set));
    }

    /// The first name that no set has of `before`, a number, and `after`
    /// (`nf_tables_set_alloc_name`).
    pub fn free_set_name(&mut self, before: &str, after: &str) -> String {
        let pattern = (String::from(before), String::from(after));
        let mut number = self.numbered.get(&pattern).copied().unwrap_or(0);
        let mut name = alloc::format!("{before}{number}{after}");
        while self.set_names.contains_key(name.as_str()) {
            number += 1;
            name = alloc::format!("{before}{number}{after}");
        }
        if self.numbered.len() >= PATTERNS && !self.numbered.contains_key(&pattern) {
            self.numbered.clear();
        }
        self.numbered.insert(pattern, number);
        name
    }

    /// The set with `handle`, to change it.
    pub fn set_mut(&mut self, handle: u64) -> Option<&mut NftSet> {
        let index = self
            .sets
            .binary_search_by_key(&handle, |set| set.handle)
            .ok()?;
        self.sets.get_mut(index).map(Arc::make_mut)
    }

    /// Get-or-create a chain for in-kernel rules: one named after a hook is
    /// that hook's base chain.
    pub fn chain(&mut self, name: &str) -> &mut Chain {
        let known = self.chain_names.get(name).copied();
        let index = match known.and_then(|handle| self.chain_index(handle)) {
            Some(index) => index,
            None => {
                let base =
                    HookPoint::from_chain_name(name).map(|hook| BaseHook { hook, priority: 0 });
                let handle = self.next_handle();
                self.add_chain(Chain::new(name.into(), handle, base));
                self.chains.len() - 1
            }
        };
        Arc::make_mut(&mut self.chains[index])
    }

    /// Count the jump that `verdict` makes, or no longer makes.
    pub fn count_jump(&mut self, verdict: nft_expr::Verdict, gone: bool) {
        if let nft_expr::Verdict::Jump { chain, .. } = verdict {
            if let Some(chain) = self.chain_mut(chain) {
                chain.jumps = if gone {
                    chain.jumps.saturating_sub(1)
                } else {
                    chain.jumps.saturating_add(1)
                };
            }
        }
    }

    /// Count what `rule` refers to (`nft_rule_expr_activate`).
    pub fn bind(&mut self, rule: &Rule) {
        for expr in &rule.exprs {
            match expr {
                Expr::Verdict(verdict) => self.count_jump(*verdict, false),
                Expr::Lookup { set, .. } => {
                    if let Some(set) = self.set_mut(*set) {
                        set.bindings = set.bindings.saturating_add(1);
                    }
                }
                _ => {}
            }
        }
    }

    /// `rule` is gone, and with it the anonymous sets it had
    /// (`nft_rule_expr_deactivate`).
    pub fn unbind(&mut self, rule: &Rule) {
        for expr in &rule.exprs {
            match expr {
                Expr::Verdict(verdict) => self.count_jump(*verdict, true),
                Expr::Lookup { set: handle, .. } => {
                    let Some(set) = self.set_mut(*handle) else {
                        continue;
                    };
                    set.bindings = set.bindings.saturating_sub(1);
                    if set.bindings == 0 && set.is_anonymous() {
                        self.remove_set(*handle);
                    }
                }
                _ => {}
            }
        }
    }

    /// Take a set out, with the jumps its elements make (`nft_map_deactivate`).
    pub fn remove_set(&mut self, handle: u64) {
        let Ok(index) = self.sets.binary_search_by_key(&handle, |set| set.handle) else {
            return;
        };
        let set = self.sets.remove(index);
        Arc::make_mut(&mut self.set_names).remove(set.name.as_str());
        for ((before, after), free) in &mut self.numbered {
            let number = set.name.strip_prefix(before.as_str());
            let number = number.and_then(|rest| rest.strip_suffix(after.as_str()));
            if let Some(Ok(number)) = number.map(str::parse::<usize>) {
                *free = number.min(*free);
            }
        }
        self.uncount_elements(set.elements.values());
    }

    /// Take back the jumps of `elements`, which are gone.
    pub fn uncount_elements<'a>(&mut self, elements: impl Iterator<Item = &'a Elem>) {
        for elem in elements {
            if let Some(ElemData::Verdict(verdict)) = elem.data {
                self.count_jump(verdict, true);
            }
        }
    }
}

/// Parts of rulesets that nobody can come to read any more, freed a few at a
/// time. What another version of the ruleset has too stays.
#[derive(Default)]
pub(super) struct Garbage {
    tables: Vec<Arc<Table>>,
    chains: Vec<Arc<Chain>>,
    rules: Vec<Arc<Rule>>,
    sets: Vec<Arc<NftSet>>,
    elements: BTreeMap<ElemKey, Elem>,
    names: Vec<BTreeMap<Arc<str>, u64>>,
}

impl Garbage {
    pub(super) fn new(tables: Vec<Arc<Table>>) -> Self {
        Self {
            tables,
            ..Self::default()
        }
    }

    /// Free up to `most` parts. True when nothing is left.
    pub(super) fn free(&mut self, most: usize) -> bool {
        for _ in 0..most {
            if self.rules.pop().is_some() || self.elements.pop_first().is_some() {
                continue;
            }
            if let Some(names) = self.names.last_mut() {
                if names.pop_first().is_none() {
                    self.names.pop();
                }
            } else if let Some(chain) = self.chains.pop() {
                self.rules = Arc::into_inner(chain).map_or_else(Vec::new, |chain| chain.rules);
            } else if let Some(set) = self.sets.pop() {
                let elements = Arc::into_inner(set).and_then(|set| Arc::into_inner(set.elements));
                self.elements = elements.unwrap_or_default();
            } else if let Some(table) = self.tables.pop() {
                let Some(table) = Arc::into_inner(table) else {
                    continue;
                };
                self.chains = table.chains;
                self.sets = table.sets;
                let names = [table.chain_names, table.set_names];
                self.names = names.into_iter().filter_map(Arc::into_inner).collect();
            } else {
                return true;
            }
        }
        false
    }
}
