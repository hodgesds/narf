// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Packet filter — verdict-driven rule lists keyed by chain name,
//! evaluated at the chain's hook point.
//!
//! `NETLINK_NETFILTER` installs nftables chains and rules here. A base chain
//! runs at the hook, in the priority and with the policy it was created
//! with; a chain without a hook runs only when a rule jumps to it. In-kernel
//! users call `nf_table_add(table, chain, rule)`, where a chain named
//! `prerouting`, `input`, `forward`, `output` or `postrouting` is that
//! hook's base chain and accepts by default.
//!
//! The chains of a hook run there in ascending priority, before or after
//! connection tracking (`-200`) and address translation (`-100` and `100`)
//! as their priority says.
//!
//! A change is made on a private copy of the ruleset, by one writer at a
//! time ([`Filter::begin`]), and takes effect as a whole
//! ([`Update::commit`]). The lock that packets take is held only to read or
//! replace one pointer, and what a change replaces is freed by a writer.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::ToString;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ops::RangeInclusive;
use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};

use narf_lib::sync::{IrqSafeSpinLock, OnceLock};

use super::rules::{BaseHook, Chain, Match, NftSet, Rule, Table};
use super::{
    conntrack, ipv4_is_later_fragment, ipv4_l4_offset, parse_tuple_ipv4, HookPoint, PktCtx, Tuple,
    Verdict, IPV4_OFF_DST, IPV4_OFF_PROTO, IPV4_OFF_SRC, NF_IP_PRI_CONNTRACK,
    NF_IP_PRI_CONNTRACK_DEFRAG, NF_IP_PRI_NAT_DST, NF_IP_PRI_NAT_SRC,
};
use crate::nft_expr::{self, Expr, RuleOutcome};
use crate::obj_memory::ObjMemory;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RulesetError {
    AlreadyExists,
    NotFound,
    /// The object is in use: it is not empty, or a rule refers to it.
    NotEmpty,
    /// The set holds as many elements as it was made for.
    Full,
    /// The memory cgroup of the task has no room for the object.
    NoMemory,
}

/// Memory for an object of `bytes`, charged to the cgroup of the current task.
fn charged(bytes: usize) -> Result<Arc<ObjMemory>, RulesetError> {
    ObjMemory::take(bytes, 0)
        .map(Arc::new)
        .map_err(|_| RulesetError::NoMemory)
}

/// Where a new rule goes in its chain (`nf_tables_newrule`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RulePlace {
    /// Before every rule.
    Head,
    /// After every rule.
    Tail,
    /// Before the rule with this handle.
    Before(u64),
    /// After the rule with this handle.
    After(u64),
    /// Instead of the rule with this handle, whose handle it takes over.
    Replace(u64),
}

/// What packets and listings read: the tables, in the order they were made,
/// and the base chains of every hook in the order they run.
#[derive(Clone, Debug, Default)]
pub struct Tables {
    all: Vec<Arc<Table>>,
    base: [Vec<BaseChain>; HookPoint::NUM],
}

/// A base chain by the handles of its table and its own.
#[derive(Copy, Clone, Debug)]
struct BaseChain {
    priority: i32,
    table: u64,
    chain: u64,
}

impl core::ops::Deref for Tables {
    type Target = [Arc<Table>];

    fn deref(&self) -> &Self::Target {
        &self.all
    }
}

impl Tables {
    fn index_of(&self, handle: u64) -> Option<usize> {
        self.all
            .binary_search_by_key(&handle, |table| table.handle)
            .ok()
    }

    /// The base chains at `hook` with one of `priorities`.
    fn base_chains(&self, hook: HookPoint, priorities: &RangeInclusive<i32>) -> &[BaseChain] {
        let chains = &self.base[hook as usize];
        let from = chains.partition_point(|chain| chain.priority < *priorities.start());
        let to = chains.partition_point(|chain| chain.priority <= *priorities.end());
        &chains[from..to]
    }

    /// The verdict of some of the [`Self::base_chains`], with what their rules
    /// change of the packet visible to the caller.
    fn eval(
        &self,
        chains: &[BaseChain],
        fields: &Fields<'_>,
        packet: &mut nft_expr::Packet,
    ) -> Verdict {
        for base in chains {
            let chain = self.index_of(base.table).and_then(|at| {
                let table = &self.all[at];
                Some((&**table, &**table.chains.get(&base.chain)?))
            });
            let Some((table, chain)) = chain else {
                continue;
            };
            match eval_base_chain(table, chain, fields, packet) {
                Verdict::Accept => {}
                verdict => return verdict,
            }
        }
        Verdict::Accept
    }
}

/// A ruleset and how to change it. The tables are shared with the packets
/// being filtered and with other copies; a change copies the parts it
/// touches that anyone else still reads.
#[derive(Clone, Debug)]
pub(crate) struct Ruleset {
    tables: Arc<Tables>,
    generation: u32,
    last_table_handle: u64,
    /// Rules that read connection-tracking state.
    ct_rules: usize,
    /// Something was changed since the ruleset was copied.
    changed: bool,
    /// The rules with a jump added since, by the handles of their table and
    /// their own.
    new_jumps: Vec<(u64, u64)>,
}

const fn hook_bit(hook: HookPoint) -> u8 {
    1 << (hook as u8)
}

/// In [`Filter::active`], beside the hooks: a rule reads connection state.
const ACTIVE_CT: u8 = 1 << 7;

fn count_ct<'a>(rules: impl IntoIterator<Item = &'a Arc<Rule>>) -> usize {
    rules
        .into_iter()
        .filter(|rule| rule.uses_conntrack())
        .count()
}

/// A chain on the way of a walk along the jumps of a table.
struct Walk {
    chain: u64,
    /// The next rule to look at.
    next: usize,
    /// The rule that led here.
    by: Option<u64>,
    deepest: Below,
}

/// How far the jumps of a chain lead at most: how many chains further, and
/// the rule and the chain the longest way begins with.
#[derive(Copy, Clone, Default)]
struct Below {
    chains: usize,
    rule: u64,
    chain: u64,
}

impl Ruleset {
    fn new() -> Self {
        Self {
            tables: Arc::default(),
            generation: 1,
            last_table_handle: 0,
            ct_rules: 0,
            changed: false,
            new_jumps: Vec::new(),
        }
    }

    pub(crate) fn tables(&self) -> &Tables {
        &self.tables
    }

    pub(crate) fn table(&self, name: &str) -> Result<&Table, RulesetError> {
        self.tables
            .iter()
            .find(|table| table.name == name)
            .map(|table| &**table)
            .ok_or(RulesetError::NotFound)
    }

    fn table_mut(&mut self, name: &str) -> Result<&mut Table, RulesetError> {
        let at = self
            .tables
            .iter()
            .position(|table| table.name == name)
            .ok_or(RulesetError::NotFound)?;
        Ok(Arc::make_mut(&mut Arc::make_mut(&mut self.tables).all[at]))
    }

    /// Append `rule` to a chain of the in-kernel API, creating table and
    /// chain: one named after a hook is that hook's base chain.
    fn append(&mut self, table: &str, chain: &str, rule: Rule) {
        let handle = self.get_or_create_chain(table, chain);
        let ct = usize::from(rule.uses_conntrack());
        if let Some(chain) = self
            .table_mut(table)
            .ok()
            .and_then(|table| table.chains.get_mut(&handle))
        {
            Arc::make_mut(chain).rules.push(Arc::new(rule));
            self.ct_rules += ct;
            self.changed = true;
        }
    }

    fn get_or_create_chain(&mut self, table: &str, chain: &str) -> u64 {
        // Both exist already, or are made.
        let _ = self.create_table(table);
        let base = HookPoint::from_chain_name(chain).map(|hook| BaseHook { hook, priority: 0 });
        match self.create_chain(table, chain, base, Verdict::Accept) {
            Ok(handle) => handle,
            Err(_) => self
                .table(table)
                .ok()
                .and_then(|table| table.chain(chain))
                .map_or(0, |chain| chain.handle),
        }
    }

    pub(crate) fn create_table(&mut self, name: &str) -> Result<(), RulesetError> {
        if self.table(name).is_ok() {
            return Err(RulesetError::AlreadyExists);
        }
        let mut table = Table::new(name.to_string(), self.last_table_handle + 1);
        table._memory = charged(table.bytes())?;
        self.last_table_handle += 1;
        Arc::make_mut(&mut self.tables).all.push(Arc::new(table));
        self.changed = true;
        Ok(())
    }

    /// Delete a table with all it contains; with `only_empty`
    /// (`NLM_F_NONREC`) not when it contains anything.
    pub(crate) fn delete_table(
        &mut self,
        handle: u64,
        only_empty: bool,
    ) -> Result<(), RulesetError> {
        let at = self.tables.index_of(handle).ok_or(RulesetError::NotFound)?;
        let table = &self.tables[at];
        if only_empty && !(table.chains.is_empty() && table.sets.is_empty()) {
            return Err(RulesetError::NotEmpty);
        }
        let ct = count_ct(table.chains.values().flat_map(|chain| &chain.rules));
        let tables = Arc::make_mut(&mut self.tables);
        tables.all.remove(at);
        for chains in &mut tables.base {
            chains.retain(|chain| chain.table != handle);
        }
        self.ct_rules -= ct;
        self.changed = true;
        Ok(())
    }

    /// `nft_flush`: delete every table, or the one called `name` if there is
    /// one, with all they contain.
    pub(crate) fn flush(&mut self, name: Option<&str>) {
        let gone = |table: &Table| name.is_none_or(|name| name == table.name);
        if !self.tables.iter().any(|table| gone(table)) {
            return;
        }
        let ct: usize = self
            .tables
            .iter()
            .filter(|table| gone(table))
            .flat_map(|table| table.chains.values())
            .map(|chain| count_ct(&chain.rules))
            .sum();
        // In one pass, however many tables there are.
        let Tables { all, base } = Arc::make_mut(&mut self.tables);
        all.retain(|table| !gone(table));
        for chains in base {
            chains.retain(|chain| {
                all.binary_search_by_key(&chain.table, |table| table.handle)
                    .is_ok()
            });
        }
        self.ct_rules -= ct;
        self.changed = true;
    }

    /// Keep `userdata` with a table, or with its chain `chain`.
    pub(crate) fn set_userdata(
        &mut self,
        table: &str,
        chain: Option<u64>,
        userdata: Vec<u8>,
    ) -> Result<(), RulesetError> {
        let table = self.table_mut(table)?;
        match chain {
            None => {
                table.userdata = userdata;
                table._memory = charged(table.bytes())?;
            }
            Some(chain) => {
                let chain = table.chains.get_mut(&chain).ok_or(RulesetError::NotFound)?;
                let chain = Arc::make_mut(chain);
                chain.userdata = userdata;
                chain._memory = charged(chain.bytes())?;
            }
        }
        self.changed = true;
        Ok(())
    }

    /// Delete every rule in every chain of a table (`NFT_MSG_DELRULE`
    /// without a chain).
    pub(crate) fn flush_table(&mut self, table: &str) -> Result<(), RulesetError> {
        let chains: Vec<u64> = self.table(table)?.chains.keys().copied().collect();
        for chain in chains {
            self.flush_chain(table, chain)?;
        }
        Ok(())
    }

    /// Delete every rule in a chain.
    pub(crate) fn flush_chain(&mut self, table: &str, chain: u64) -> Result<(), RulesetError> {
        let table = self.table_mut(table)?;
        let chain = table.chains.get_mut(&chain).ok_or(RulesetError::NotFound)?;
        if chain.rules.is_empty() {
            return Ok(());
        }
        let rules = core::mem::take(&mut Arc::make_mut(chain).rules);
        for rule in &rules {
            table.release(rule);
        }
        self.ct_rules -= count_ct(&rules);
        self.changed = true;
        Ok(())
    }

    /// Create a chain: a base chain running at `base`, where `policy` is the
    /// verdict on a packet no rule decided, or a regular chain. Returns its
    /// handle.
    pub(crate) fn create_chain(
        &mut self,
        table: &str,
        name: &str,
        base: Option<BaseHook>,
        policy: Verdict,
    ) -> Result<u64, RulesetError> {
        if self.table(table)?.chain(name).is_some() {
            return Err(RulesetError::AlreadyExists);
        }
        let table = self.table_mut(table)?;
        let table_handle = table.handle;
        let handle = table.new_handle();
        let name: Arc<str> = Arc::from(name);
        let mut chain = Chain {
            name: name.clone(),
            handle,
            base,
            policy,
            rules: Vec::new(),
            userdata: Vec::new(),
            _memory: Arc::default(),
        };
        chain._memory = charged(chain.bytes())?;
        table.chain_names.insert(name, handle);
        table.chains.insert(handle, Arc::new(chain));
        if let Some(BaseHook { hook, priority }) = base {
            let chains = &mut Arc::make_mut(&mut self.tables).base[hook as usize];
            // `nf_hook_entries_grow`: in front of others of its priority.
            let at = chains.partition_point(|other| other.priority < priority);
            chains.insert(
                at,
                BaseChain {
                    priority,
                    table: table_handle,
                    chain: handle,
                },
            );
        }
        self.changed = true;
        Ok(handle)
    }

    /// Give a chain another name. The rules that jump to it still do.
    pub(crate) fn rename_chain(
        &mut self,
        table: &str,
        chain: u64,
        name: &str,
    ) -> Result<(), RulesetError> {
        if self.table(table)?.chain(name).is_some() {
            return Err(RulesetError::AlreadyExists);
        }
        let table = self.table_mut(table)?;
        let chain = table.chains.get_mut(&chain).ok_or(RulesetError::NotFound)?;
        let name: Arc<str> = Arc::from(name);
        table.chain_names.remove(&chain.name);
        table.chain_names.insert(name.clone(), chain.handle);
        Arc::make_mut(chain).name = name;
        self.changed = true;
        Ok(())
    }

    /// Delete a chain no rule jumps to, its own included, with its rules; with
    /// `only_empty` (`NLM_F_NONREC`) not when it has any.
    pub(crate) fn delete_chain(
        &mut self,
        table: &str,
        handle: u64,
        only_empty: bool,
    ) -> Result<(), RulesetError> {
        let in_table = self.table(table)?;
        let chain = in_table.chains.get(&handle).ok_or(RulesetError::NotFound)?;
        if in_table.uses(handle) != 0 || (only_empty && !chain.rules.is_empty()) {
            return Err(RulesetError::NotEmpty);
        }
        let base = chain.base;
        self.flush_chain(table, handle)?;
        let table = self.table_mut(table)?;
        if let Some(chain) = table.chains.remove(&handle) {
            table.chain_names.remove(&chain.name);
        }
        let table_handle = table.handle;
        if let Some(base) = base {
            Arc::make_mut(&mut self.tables).base[base.hook as usize]
                .retain(|other| (other.table, other.chain) != (table_handle, handle));
        }
        self.changed = true;
        Ok(())
    }

    /// Set a base chain's default policy.
    pub(crate) fn set_policy(
        &mut self,
        table: &str,
        chain: u64,
        policy: Verdict,
    ) -> Result<(), RulesetError> {
        let chain = self
            .table_mut(table)?
            .chains
            .get_mut(&chain)
            .ok_or(RulesetError::NotFound)?;
        Arc::make_mut(chain).policy = policy;
        self.changed = true;
        Ok(())
    }

    /// Add an nft expression rule (`NFT_MSG_NEWRULE`, #4097), whose jumps
    /// and lookups name chains and sets of `table`, with the `userdata` to
    /// keep. Returns its handle.
    /// Whether the jumps lead in a circle is for [`Self::validate`] to say.
    pub(crate) fn add_rule(
        &mut self,
        table: &str,
        chain: u64,
        exprs: Vec<Expr>,
        userdata: Vec<u8>,
        place: RulePlace,
    ) -> Result<u64, RulesetError> {
        let rules = &self
            .table(table)?
            .chains
            .get(&chain)
            .ok_or(RulesetError::NotFound)?
            .rules;
        let position = |handle: u64| {
            rules
                .iter()
                .position(|rule| rule.handle == handle)
                .ok_or(RulesetError::NotFound)
        };
        let index = match place {
            RulePlace::Head => 0,
            RulePlace::Tail => rules.len(),
            RulePlace::Before(handle) | RulePlace::Replace(handle) => position(handle)?,
            RulePlace::After(handle) => position(handle)? + 1,
        };
        let table = self.table_mut(table)?;
        let handle = match place {
            RulePlace::Replace(handle) => handle,
            _ => table.new_handle(),
        };
        let verdict = exprs.iter().rev().find_map(|e| match e {
            Expr::Verdict(nft_expr::Verdict::Drop) => Some(Verdict::Drop),
            Expr::Verdict(_) => Some(Verdict::Accept),
            _ => None,
        });
        let mut rule = Rule::new(Match::any(), verdict.unwrap_or(Verdict::Accept));
        rule.exprs = exprs;
        rule.userdata = userdata;
        rule.handle = handle;
        rule._memory = charged(rule.bytes())?;
        let jumps = rule
            .exprs
            .iter()
            .any(|expr| matches!(expr, Expr::Jump { .. }));
        let added = usize::from(rule.uses_conntrack());
        table.hold(&rule);
        let rules =
            &mut Arc::make_mut(table.chains.get_mut(&chain).ok_or(RulesetError::NotFound)?).rules;
        let mut removed = 0;
        if matches!(place, RulePlace::Replace(_)) {
            let old = rules.remove(index);
            rules.insert(index, Arc::new(rule));
            table.release(&old);
            removed = usize::from(old.uses_conntrack());
        } else {
            rules.insert(index, Arc::new(rule));
        }
        let table_handle = table.handle;
        if jumps {
            self.new_jumps.push((table_handle, handle));
        }
        self.ct_rules = self.ct_rules + added - removed;
        self.changed = true;
        Ok(handle)
    }

    /// Delete the rule with this handle.
    pub(crate) fn delete_rule(
        &mut self,
        table: &str,
        chain: u64,
        handle: u64,
    ) -> Result<(), RulesetError> {
        let at = self
            .table(table)?
            .chains
            .get(&chain)
            .and_then(|chain| chain.rules.iter().position(|rule| rule.handle == handle))
            .ok_or(RulesetError::NotFound)?;
        let table = self.table_mut(table)?;
        let chain = table.chains.get_mut(&chain).ok_or(RulesetError::NotFound)?;
        let rule = Arc::make_mut(chain).rules.remove(at);
        table.release(&rule);
        self.ct_rules -= usize::from(rule.uses_conntrack());
        self.changed = true;
        Ok(())
    }

    /// Create a set (`NFT_MSG_NEWSET`) like `set`, which gets a handle of
    /// the table's; returns it.
    pub(crate) fn create_set(&mut self, table: &str, mut set: NftSet) -> Result<u64, RulesetError> {
        if self.table(table)?.set(&set.name).is_some() {
            return Err(RulesetError::AlreadyExists);
        }
        let table = self.table_mut(table)?;
        set._memory = charged(set.bytes())?;
        let handle = table.new_handle();
        set.handle = handle;
        table.set_names.insert(set.name.clone(), handle);
        table.sets.insert(handle, Arc::new(set));
        self.changed = true;
        Ok(handle)
    }

    /// Delete a set no rule looks into; with `only_empty` (`NLM_F_NONREC`)
    /// not when it has elements.
    pub(crate) fn delete_set(
        &mut self,
        table: &str,
        handle: u64,
        only_empty: bool,
    ) -> Result<(), RulesetError> {
        let in_table = self.table(table)?;
        let set = in_table.sets.get(&handle).ok_or(RulesetError::NotFound)?;
        if in_table.uses(handle) != 0 || (only_empty && !set.elements.is_empty()) {
            return Err(RulesetError::NotEmpty);
        }
        let table = self.table_mut(table)?;
        if let Some(set) = table.sets.remove(&handle) {
            table.set_names.remove(&set.name);
        }
        self.changed = true;
        Ok(())
    }

    fn set_mut(&mut self, table: &str, set: u64) -> Result<&mut NftSet, RulesetError> {
        let set = self
            .table_mut(table)?
            .sets
            .get_mut(&set)
            .ok_or(RulesetError::NotFound)?;
        Ok(Arc::make_mut(set))
    }

    /// Change how many elements a set takes (`nft_trans_set_size`).
    pub(crate) fn resize_set(
        &mut self,
        table: &str,
        set: u64,
        size: u32,
    ) -> Result<(), RulesetError> {
        self.set_mut(table, set)?.size = size;
        self.changed = true;
        Ok(())
    }

    /// `nft_add_set_elem`: add elements to a set. One that is there already
    /// stays, or with `exclusive` (`NLM_F_EXCL`) is an error.
    pub(crate) fn add_elements(
        &mut self,
        table: &str,
        set: u64,
        elements: &[u128],
        exclusive: bool,
    ) -> Result<(), RulesetError> {
        let set = self.set_mut(table, set)?;
        let before = set.elements.len();
        for element in elements {
            if set.elements.contains_key(element) {
                if exclusive {
                    return Err(RulesetError::AlreadyExists);
                }
                continue;
            }
            if set.size != 0 && set.elements.len() >= set.size as usize {
                return Err(RulesetError::Full);
            }
            set.elements.insert(*element, charged(NftSet::ELEMENT)?);
        }
        let added = set.elements.len() != before;
        self.changed |= added;
        Ok(())
    }

    /// `nft_del_setelem`: delete elements of a set. One that is not there is
    /// an error, except with `may_miss` (`NFT_MSG_DESTROYSETELEM`).
    pub(crate) fn delete_elements(
        &mut self,
        table: &str,
        set: u64,
        elements: &[u128],
        may_miss: bool,
    ) -> Result<(), RulesetError> {
        let set = self.set_mut(table, set)?;
        let mut removed = false;
        for element in elements {
            if set.elements.remove(element).is_some() {
                removed = true;
            } else if !may_miss {
                return Err(RulesetError::NotFound);
            }
        }
        self.changed |= removed;
        Ok(())
    }

    /// `nft_set_flush`: delete every element of a set.
    pub(crate) fn flush_set(&mut self, table: &str, set: u64) -> Result<(), RulesetError> {
        let set = self.set_mut(table, set)?;
        let removed = !set.elements.is_empty();
        set.elements.clear();
        self.changed |= removed;
        Ok(())
    }

    /// `nft_table_validate`: jumps lead from a base chain through no more than
    /// [`JUMP_STACK`] chains with itself, so in no circle either. The error is
    /// the place in `new_jumps` of the last rule added on such a way.
    /// Every chain is looked at once, however many rules lead to it.
    pub(crate) fn validate(&self) -> Result<(), Option<usize>> {
        let touched: BTreeSet<u64> = self.new_jumps.iter().map(|(table, _)| *table).collect();
        for handle in touched {
            let Some(at) = self.tables.index_of(handle) else {
                continue;
            };
            if let Err(way) = validate_table(&self.tables[at]) {
                return Err(self
                    .new_jumps
                    .iter()
                    .rposition(|(table, rule)| *table == handle && way.contains(rule)));
            }
        }
        Ok(())
    }

    /// How many rules with a jump were added since the ruleset was copied.
    pub(crate) fn new_jumps(&self) -> usize {
        self.new_jumps.len()
    }
}

/// [`Ruleset::validate`] of one table; the error holds the rules on the way
/// that is too long.
fn validate_table(table: &Table) -> Result<(), Vec<u64>> {
    let mut known: BTreeMap<u64, Below> = BTreeMap::new();
    for base in table.chains.values().filter(|chain| chain.base.is_some()) {
        let mut path: Vec<Walk> = alloc::vec![Walk {
            chain: base.handle,
            next: 0,
            by: None,
            deepest: Below::default(),
        }];
        while let Some(here) = path.last_mut() {
            let rule = table
                .chains
                .get(&here.chain)
                .and_then(|chain| chain.rules.get(here.next));
            let Some(rule) = rule else {
                // Every rule was looked at.
                let (chain, below, by) = (here.chain, here.deepest, here.by);
                known.insert(chain, below);
                path.pop();
                if let (Some(from), Some(rule)) = (path.last_mut(), by) {
                    if below.chains + 1 > from.deepest.chains {
                        from.deepest = Below {
                            chains: below.chains + 1,
                            rule,
                            chain,
                        };
                    }
                }
                continue;
            };
            here.next += 1;
            let target = rule.exprs.iter().find_map(|expr| match expr {
                Expr::Jump { chain, .. } => Some(*chain),
                _ => None,
            });
            let Some(target) = target else {
                continue;
            };
            let below = known.get(&target).copied();
            if path.len() + 1 + below.map_or(0, |below| below.chains) > JUMP_STACK {
                let mut way: Vec<u64> = path.iter().filter_map(|walk| walk.by).collect();
                way.push(rule.handle);
                let mut next = below;
                while let Some(below) = next.filter(|below| below.chains != 0) {
                    way.push(below.rule);
                    next = known.get(&below.chain).copied();
                }
                return Err(way);
            }
            match below {
                Some(below) => {
                    if let Some(from) = path.last_mut() {
                        if below.chains + 1 > from.deepest.chains {
                            from.deepest = Below {
                                chains: below.chains + 1,
                                rule: rule.handle,
                                chain: target,
                            };
                        }
                    }
                }
                None => path.push(Walk {
                    chain: target,
                    next: 0,
                    by: Some(rule.handle),
                    deepest: Below::default(),
                }),
            }
        }
    }
    Ok(())
}

/// Tables and their generation belong to the same network namespace.
#[derive(Debug)]
pub struct Filter {
    inner: IrqSafeSpinLock<Ruleset>,
    /// What the ruleset needs of each packet, readable without the lock:
    /// [`hook_bit`]s and [`ACTIVE_CT`].
    active: AtomicU8,
    /// Somebody is changing the ruleset (`nftables_pernet::commit_mutex`).
    writing: AtomicBool,
    /// Replaced tables that a packet or a listing still reads.
    retired: IrqSafeSpinLock<Vec<Arc<Tables>>>,
}

impl Default for Filter {
    fn default() -> Self {
        Self::new()
    }
}

/// The right to change a ruleset, held by one task at a time.
struct Writer<'a> {
    filter: &'a Filter,
    /// Nothing that could wait for the right runs on top of its holder.
    _nested: narf_scheduler::sleep_pumps::NestedBlock,
}

impl Drop for Writer<'_> {
    fn drop(&mut self) {
        self.filter.writing.store(false, Ordering::Release);
    }
}

/// A change to a ruleset: a private copy that packets see once it is
/// committed. Dropped before that, it changes nothing.
pub(crate) struct Update<'a> {
    pub(crate) ruleset: Ruleset,
    writer: Writer<'a>,
}

impl Update<'_> {
    /// `nf_tables_commit`: packets see all changes at once, as one new
    /// generation.
    pub(crate) fn commit(self) {
        let Self {
            mut ruleset,
            writer,
        } = self;
        if !ruleset.changed {
            return;
        }
        ruleset.changed = false;
        ruleset.new_jumps = Vec::new();
        // Linux reserves zero for an unspecified generation.
        ruleset.generation = ruleset.generation.wrapping_add(1).max(1);
        let filter = writer.filter;
        let old = {
            let mut live = filter.inner.lock();
            filter.publish(&ruleset);
            core::mem::replace(&mut *live, ruleset)
        };
        filter.retire(old.tables);
    }
}

impl Filter {
    pub fn new() -> Self {
        Self {
            inner: IrqSafeSpinLock::new(Ruleset::new()),
            active: AtomicU8::new(0),
            writing: AtomicBool::new(false),
            retired: IrqSafeSpinLock::new(Vec::new()),
        }
    }

    fn publish(&self, ruleset: &Ruleset) {
        let hooks = (0..HookPoint::NUM as u32)
            .filter_map(HookPoint::from_hooknum)
            .filter(|hook| !ruleset.tables.base[*hook as usize].is_empty())
            .fold(0, |hooks, hook| hooks | hook_bit(hook));
        let ct = if ruleset.ct_rules != 0 { ACTIVE_CT } else { 0 };
        self.active.store(hooks | ct, Ordering::Release);
    }

    /// Free replaced tables, except those still being read: they wait for the
    /// next change. No new reader can come to them.
    fn retire(&self, old: Arc<Tables>) {
        let mut waiting = core::mem::take(&mut *self.retired.lock());
        waiting.push(old);
        waiting.retain(|tables| Arc::strong_count(tables) > 1);
        *self.retired.lock() = waiting;
    }

    /// Whether a base chain runs at `hook`.
    fn runs_at(&self, hook: HookPoint) -> bool {
        self.active.load(Ordering::Acquire) & hook_bit(hook) != 0
    }

    /// Whether a rule reads connection-tracking state.
    pub(crate) fn uses_conntrack(&self) -> bool {
        self.active.load(Ordering::Acquire) & ACTIVE_CT != 0
    }

    /// Start a change of the ruleset, once no other is under way. Not from
    /// atomic context: it waits, as `rtnl_lock` does.
    pub(crate) fn begin(&self) -> Update<'_> {
        while self
            .writing
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            if !narf_scheduler::cooperative_yield() {
                if !narf_lib::context::in_irq() {
                    narf_scheduler::sleep_pumps::run();
                }
                narf_lib::sync::service_masked_spin();
                core::hint::spin_loop();
            }
        }
        let writer = Writer {
            filter: self,
            _nested: narf_scheduler::sleep_pumps::block_nested(),
        };
        let ruleset = self.inner.lock().clone();
        Update { ruleset, writer }
    }

    /// Change the ruleset by `f` alone.
    pub(crate) fn update<R>(&self, f: impl FnOnce(&mut Ruleset) -> R) -> R {
        let mut update = self.begin();
        let result = f(&mut update.ruleset);
        update.commit();
        result
    }

    /// Add a rule. Auto-creates the table and chain.
    pub fn add(&self, table: &str, chain: &str, rule: Rule) {
        self.update(|ruleset| ruleset.append(table, chain, rule));
    }

    /// Set a chain's default policy. Auto-creates the table and chain.
    pub fn set_policy(&self, table: &str, chain: &str, policy: Verdict) {
        self.update(|ruleset| {
            let chain = ruleset.get_or_create_chain(table, chain);
            // The chain is there.
            let _ = ruleset.set_policy(table, chain, policy);
        });
    }

    /// The verdict of the base chains at `hook`, which run in ascending
    /// priority until one drops the packet.
    pub fn eval_hook(
        &self,
        hook: HookPoint,
        tuple: &Tuple,
        iface_in: &str,
        iface_out: &str,
        ct_state: Option<conntrack::CtState>,
        packet: &nft_expr::Packet,
    ) -> Verdict {
        let fields = Fields {
            tuple,
            iface_in,
            iface_out,
            ct_state,
        };
        let mut packet = *packet;
        let tables = self.snapshot();
        let chains = tables.base_chains(hook, &(i32::MIN..=i32::MAX));
        tables.eval(chains, &fields, &mut packet)
    }

    /// Consistent ruleset snapshot for read-only nfnetlink enumeration:
    /// userspace never observes a table/chain/rule mixture from different
    /// updates.
    pub fn snapshot(&self) -> Arc<Tables> {
        self.inner.lock().tables.clone()
    }

    pub(crate) fn snapshot_with_generation(&self) -> (u32, Arc<Tables>) {
        let ruleset = self.inner.lock();
        (ruleset.generation, ruleset.tables.clone())
    }

    pub(crate) fn generation(&self) -> u32 {
        self.inner.lock().generation
    }

    /// Reset to empty. Test-only.
    #[doc(hidden)]
    pub fn __reset_for_test(&self) {
        let new = Ruleset::new();
        let old = {
            let mut live = self.inner.lock();
            self.publish(&new);
            core::mem::replace(&mut *live, new)
        };
        self.retire(old.tables);
    }
}

static FILTER: OnceLock<Filter> = OnceLock::new();

pub fn filter() -> &'static Filter {
    FILTER.get_or_init(Filter::new)
}

#[doc(hidden)]
pub fn __reset_for_test() {
    filter().__reset_for_test();
}

/// Add a rule to `table`/`chain`. Auto-creates both if absent.
pub fn nf_table_add(table: &str, chain: &str, m: Match, verdict: Verdict) {
    nf_table_add_in(0, table, chain, m, verdict);
}

pub fn nf_table_add_in(net_ns_id: u64, table: &str, chain: &str, m: Match, verdict: Verdict) {
    if net_ns_id == 0 {
        filter().add(table, chain, Rule::new(m, verdict));
    } else {
        super::namespace::get(net_ns_id)
            .filter
            .add(table, chain, Rule::new(m, verdict));
    }
}

/// Set the default policy on `table`/`chain`.
pub fn nf_table_set_policy(table: &str, chain: &str, v: Verdict) {
    nf_table_set_policy_in(0, table, chain, v);
}

pub fn nf_table_set_policy_in(net_ns_id: u64, table: &str, chain: &str, v: Verdict) {
    if net_ns_id == 0 {
        filter().set_policy(table, chain, v);
    } else {
        super::namespace::get(net_ns_id)
            .filter
            .set_policy(table, chain, v);
    }
}

// ── Hooks ───────────────────────────────────────────────────────────

/// Run the base chains at the packet's hook with one of `priorities`.
fn filter_for(ctx: &mut PktCtx<'_>, priorities: &RangeInclusive<i32>) -> Verdict {
    if ctx.net_ns_id == 0 {
        return filter_with(filter(), ctx, priorities);
    }
    match ctx.netfilter() {
        Some(ns) => filter_with(&ns.filter, ctx, priorities),
        None => Verdict::Accept,
    }
}

fn filter_with(filter: &Filter, ctx: &mut PktCtx<'_>, priorities: &RangeInclusive<i32>) -> Verdict {
    let hook = ctx.hook;
    if !filter.runs_at(hook) {
        return Verdict::Accept;
    }
    // Most parts of a hook point have no chain, and need nothing of the packet.
    let tables = filter.snapshot();
    let chains = tables.base_chains(hook, priorities);
    if chains.is_empty() {
        return Verdict::Accept;
    }
    let packet = ctx.packet();
    // The IP layer sends and accepts no packet without a whole header.
    let Some(l4) = ipv4_l4_offset(packet) else {
        return Verdict::Drop;
    };
    let word = |at: usize| [packet[at], packet[at + 1], packet[at + 2], packet[at + 3]];
    // A packet too short for its transport header still meets the rules on
    // its addresses, and the policy.
    let tuple = parse_tuple_ipv4(packet).unwrap_or_else(|| Tuple {
        src_ip: word(IPV4_OFF_SRC),
        dst_ip: word(IPV4_OFF_DST),
        src_port: 0,
        dst_port: 0,
        proto: packet[IPV4_OFF_PROTO],
    });
    // `nft_payload_eval`: the transport header is there to read, whatever the
    // protocol, but in the first fragment only.
    let has_ports = !ipv4_is_later_fragment(packet) && packet.len() >= l4 + 4;
    let port = |at: usize| {
        if has_ports {
            u16::from_be_bytes([packet[at], packet[at + 1]])
        } else {
            0
        }
    };
    // `nft_ct_get_eval`. A packet of no flow is invalid, as all are in chains
    // that run before tracking.
    let ct_state = filter.uses_conntrack().then(|| {
        ctx.ct
            .as_ref()
            .map_or(conntrack::CtState::Invalid, |ct| ct.state())
    });
    let (iif, iifname) = crate::iface::meta_of(ctx.net_ns_id, ctx.iface_in);
    let (oif, oifname) = crate::iface::meta_of(ctx.net_ns_id, ctx.iface_out);
    let mut facts = nft_expr::Packet {
        saddr4: u32::from_be_bytes(tuple.src_ip),
        daddr4: u32::from_be_bytes(tuple.dst_ip),
        protocol: tuple.proto,
        sport: port(l4),
        dport: port(l4 + 2),
        no_ports: !has_ports,
        iif,
        oif,
        iifname,
        oifname,
        len: packet.len() as u32,
        ct_state: match ct_state {
            // Linux NF_CT_STATE_* bits. A packet without a flow is invalid.
            Some(conntrack::CtState::Invalid) | None => 1,
            Some(conntrack::CtState::Established) => 2,
            Some(conntrack::CtState::Related) => 4,
            Some(conntrack::CtState::New) => 8,
        },
        mark: ctx.mark,
    };
    let fields = Fields {
        tuple: &tuple,
        iface_in: ctx.iface_in,
        iface_out: ctx.iface_out,
        ct_state,
    };
    let verdict = tables.eval(chains, &fields, &mut facts);
    ctx.mark = facts.mark;
    verdict
}

/// Run the chains of the packet's hook whose priority is from `FIRST` to
/// `LAST`.
fn filter_between<const FIRST: i32, const LAST: i32>(ctx: &mut PktCtx<'_>) -> Verdict {
    filter_for(ctx, &(FIRST..=LAST))
}

pub fn filter_prerouting(ctx: &mut PktCtx<'_>) -> Verdict {
    filter_between::<{ i32::MIN }, { i32::MAX }>(ctx)
}
pub fn filter_input(ctx: &mut PktCtx<'_>) -> Verdict {
    filter_between::<{ i32::MIN }, { i32::MAX }>(ctx)
}
pub fn filter_forward(ctx: &mut PktCtx<'_>) -> Verdict {
    filter_between::<{ i32::MIN }, { i32::MAX }>(ctx)
}

/// Register the filter hooks. Something else runs in between at three of the
/// points, so a base chain runs in the part its priority is in. One with the
/// very priority of reassembly or of tracking comes after it, one with that
/// of address translation before it. Hooks of one priority run in the order
/// they were registered: this comes after `conntrack`.
pub fn register_default_hooks() {
    use HookPoint::{Forward, LocalIn, LocalOut, PostRouting, PreRouting};
    const FIRST: i32 = i32::MIN;
    const LAST: i32 = i32::MAX;
    const BEFORE_DEFRAG: i32 = NF_IP_PRI_CONNTRACK_DEFRAG - 1;
    const BEFORE_CONNTRACK: i32 = NF_IP_PRI_CONNTRACK - 1;
    const AFTER_NAT_DST: i32 = NF_IP_PRI_NAT_DST + 1;
    const AFTER_NAT_SRC: i32 = NF_IP_PRI_NAT_SRC + 1;
    // The ruleset exists before a packet, which may arrive in the middle of
    // anything, first asks for it.
    let _ = filter();
    for hook in [PreRouting, LocalOut] {
        super::nf_register_hook(hook, FIRST, filter_between::<FIRST, BEFORE_DEFRAG>);
        super::nf_register_hook(
            hook,
            NF_IP_PRI_CONNTRACK_DEFRAG,
            filter_between::<NF_IP_PRI_CONNTRACK_DEFRAG, BEFORE_CONNTRACK>,
        );
    }
    super::nf_register_hook(
        PreRouting,
        NF_IP_PRI_CONNTRACK,
        filter_between::<NF_IP_PRI_CONNTRACK, NF_IP_PRI_NAT_DST>,
    );
    super::nf_register_hook(
        PreRouting,
        AFTER_NAT_DST,
        filter_between::<AFTER_NAT_DST, LAST>,
    );
    super::nf_register_hook(
        LocalOut,
        NF_IP_PRI_CONNTRACK,
        filter_between::<NF_IP_PRI_CONNTRACK, LAST>,
    );
    super::nf_register_hook(LocalIn, 0, filter_input);
    super::nf_register_hook(Forward, 0, filter_forward);
    super::nf_register_hook(
        PostRouting,
        FIRST,
        filter_between::<FIRST, NF_IP_PRI_NAT_SRC>,
    );
    super::nf_register_hook(
        PostRouting,
        AFTER_NAT_SRC,
        filter_between::<AFTER_NAT_SRC, LAST>,
    );
}

/// One-shot initializer — installs filter + conntrack + NAT hooks.
pub fn init_all_default_hooks() {
    conntrack::register_default_hooks();
    register_default_hooks();
    super::nat::register_default_hooks();
}

/// `NFT_JUMP_STACK_SIZE`.
const JUMP_STACK: usize = 16;

/// What the rules of in-kernel users match on.
struct Fields<'a> {
    tuple: &'a Tuple,
    iface_in: &'a str,
    iface_out: &'a str,
    ct_state: Option<conntrack::CtState>,
}

/// `nft_do_chain`: the verdict of base chain `base`, following the jumps of
/// its rules into the regular chains of `table`, which lead neither in a
/// circle nor too far ([`Ruleset::validate`]).
fn eval_base_chain(
    table: &Table,
    base: &Chain,
    fields: &Fields<'_>,
    packet: &mut nft_expr::Packet,
) -> Verdict {
    let in_set = |set: u64, value: u128| {
        table
            .sets
            .get(&set)
            .is_some_and(|set| set.elements.contains_key(&value))
    };
    // The rule to go on with in each chain a jump left.
    let mut stack: [(&Chain, usize); JUMP_STACK] = [(base, 0); JUMP_STACK];
    let mut depth = 0;
    let (mut chain, mut next) = (base, 0);
    loop {
        let mut outcome = None;
        while let Some(rule) = chain.rules.get(next) {
            next += 1;
            if rule.handle == 0 {
                if rule.m.matches(
                    fields.tuple,
                    fields.iface_in,
                    fields.iface_out,
                    fields.ct_state,
                ) {
                    return rule.verdict;
                }
                continue;
            }
            match nft_expr::eval_rule_outcome(&rule.exprs, packet, &in_set, Some(&rule.counter)) {
                None | Some(RuleOutcome::Verdict(nft_expr::Verdict::Continue)) => {}
                reached => {
                    outcome = reached;
                    break;
                }
            }
        }
        match outcome {
            Some(RuleOutcome::Verdict(nft_expr::Verdict::Accept)) => return Verdict::Accept,
            Some(RuleOutcome::Verdict(nft_expr::Verdict::Drop)) => return Verdict::Drop,
            Some(RuleOutcome::Jump {
                chain: target,
                goto,
            }) => {
                let Some(target) = table.chains.get(&target) else {
                    return Verdict::Drop;
                };
                if !goto {
                    if depth == JUMP_STACK {
                        return Verdict::Drop;
                    }
                    stack[depth] = (chain, next);
                    depth += 1;
                }
                (chain, next) = (&**target, 0);
            }
            // The end of the chain, or a return from it.
            Some(RuleOutcome::Verdict(nft_expr::Verdict::Continue) | RuleOutcome::Return)
            | None => {
                if depth == 0 {
                    return base.policy;
                }
                depth -= 1;
                (chain, next) = stack[depth];
            }
        }
    }
}
