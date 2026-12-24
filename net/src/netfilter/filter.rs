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
//! Filter hooks run at priority `0` so they sit *between* conntrack
//! (`-200`) and NAT (`+100`). The chains of a hook run there in ascending
//! priority.

use alloc::collections::BTreeSet;
use alloc::string::ToString;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU8, Ordering};

use narf_lib::sync::{IrqSafeSpinLock, OnceLock};

use super::rules::{BaseHook, Chain, Match, Rule, Table};
use super::{
    conntrack, ipv4_is_later_fragment, ipv4_l4_offset, parse_tuple_ipv4, HookPoint, PktCtx, Tuple,
    Verdict, IPV4_OFF_DST, IPV4_OFF_PROTO, IPV4_OFF_SRC,
};
use crate::nft_expr::{self, Expr, RuleOutcome};

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RulesetError {
    AlreadyExists,
    NotFound,
    /// The object is in use: it is not empty, or a rule refers to it.
    NotEmpty,
    /// A jump to a base chain.
    Unsupported,
    /// A jump that would lead back to the chain it is in.
    Loop,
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

#[derive(Clone, Debug)]
struct Ruleset {
    /// Shared with the packets being filtered; a writer copies what they
    /// still read.
    tables: Arc<Vec<Table>>,
    generation: u32,
    next_rule_handle: u64,
    next_set_id: u32,
    /// The hooks with a base chain, a bit each.
    hooks: u8,
    /// Rules that read connection-tracking state.
    ct_rules: usize,
}

impl Ruleset {
    fn new() -> Self {
        Self {
            tables: Arc::default(),
            generation: 1,
            next_rule_handle: 1,
            next_set_id: 1,
            hooks: 0,
            ct_rules: 0,
        }
    }

    fn table(&self, name: &str) -> Result<&Table, RulesetError> {
        self.tables
            .iter()
            .find(|table| table.name == name)
            .ok_or(RulesetError::NotFound)
    }

    fn table_mut(&mut self, name: &str) -> Result<&mut Table, RulesetError> {
        Arc::make_mut(&mut self.tables)
            .iter_mut()
            .find(|table| table.name == name)
            .ok_or(RulesetError::NotFound)
    }

    /// Bring `hooks` and `ct_rules` up to date with `tables`.
    fn recount(&mut self) {
        self.hooks = self
            .tables
            .iter()
            .flat_map(|table| &table.chains)
            .filter_map(|chain| chain.base)
            .fold(0, |hooks, base| hooks | hook_bit(base.hook));
        self.ct_rules = self
            .tables
            .iter()
            .flat_map(|table| &table.chains)
            .map(|chain| count_ct(&chain.rules))
            .sum();
    }
}

const fn hook_bit(hook: HookPoint) -> u8 {
    1 << (hook as u8)
}

/// In [`Filter::active`], beside the hooks: a rule reads connection state.
const ACTIVE_CT: u8 = 1 << 7;

fn count_ct(rules: &[Rule]) -> usize {
    rules.iter().filter(|rule| rule.uses_conntrack()).count()
}

fn find_chain<'a>(table: &'a Table, name: &str) -> Result<&'a Chain, RulesetError> {
    table
        .chains
        .iter()
        .find(|chain| chain.name == name)
        .ok_or(RulesetError::NotFound)
}

fn jumps(chain: &Chain) -> impl Iterator<Item = &str> {
    chain
        .rules
        .iter()
        .flat_map(|rule| &rule.exprs)
        .filter_map(|expr| match expr {
            Expr::Jump { chain, .. } => Some(chain.as_str()),
            _ => None,
        })
}

/// Whether following jumps from chain `from` leads to chain `to`.
fn leads_to(table: &Table, from: &str, to: &str) -> bool {
    let mut names: Vec<&str> = alloc::vec![from];
    let mut next = 0;
    while let Some(&name) = names.get(next) {
        if name == to {
            return true;
        }
        next += 1;
        if let Ok(chain) = find_chain(table, name) {
            for target in jumps(chain) {
                if !names.contains(&target) {
                    names.push(target);
                }
            }
        }
    }
    false
}

/// Tables and their generation belong to the same network namespace.
#[derive(Debug)]
pub struct Filter {
    inner: IrqSafeSpinLock<Ruleset>,
    /// What the ruleset needs of each packet, readable without the lock:
    /// [`hook_bit`]s and [`ACTIVE_CT`].
    active: AtomicU8,
}

impl Default for Filter {
    fn default() -> Self {
        Self::new()
    }
}

impl Filter {
    pub fn new() -> Self {
        Self::with(Ruleset::new())
    }

    fn with(ruleset: Ruleset) -> Self {
        let filter = Self {
            inner: IrqSafeSpinLock::new(ruleset),
            active: AtomicU8::new(0),
        };
        filter.publish(&filter.inner.lock());
        filter
    }

    /// `ruleset`, the content of the held lock, was changed.
    fn changed(&self, ruleset: &mut Ruleset) {
        // Linux reserves zero for an unspecified generation.
        ruleset.generation = ruleset.generation.wrapping_add(1).max(1);
        self.publish(ruleset);
    }

    fn publish(&self, ruleset: &Ruleset) {
        let ct = if ruleset.ct_rules != 0 { ACTIVE_CT } else { 0 };
        self.active.store(ruleset.hooks | ct, Ordering::Release);
    }

    /// Whether a base chain runs at `hook`.
    fn runs_at(&self, hook: HookPoint) -> bool {
        self.active.load(Ordering::Acquire) & hook_bit(hook) != 0
    }

    /// Whether a rule reads connection-tracking state.
    pub(crate) fn uses_conntrack(&self) -> bool {
        self.active.load(Ordering::Acquire) & ACTIVE_CT != 0
    }

    /// Get-or-create a table and chain of the in-kernel API.
    fn chain_mut<F>(&self, table: &str, chain: &str, f: F)
    where
        F: FnOnce(&mut Chain),
    {
        let mut guard = self.inner.lock();
        let ruleset = &mut *guard;
        let tables = Arc::make_mut(&mut ruleset.tables);
        let i = match tables.iter().position(|t| t.name == table) {
            Some(i) => i,
            None => {
                tables.push(Table::new(table.to_string()));
                tables.len() - 1
            }
        };
        f(tables[i].chain(chain));
        ruleset.recount();
        self.changed(ruleset);
    }

    /// Add a rule. Auto-creates the table and chain.
    pub fn add(&self, table: &str, chain: &str, rule: Rule) {
        self.chain_mut(table, chain, |c| c.append(rule));
    }

    pub fn create_table(&self, name: &str) -> Result<(), RulesetError> {
        let mut ruleset = self.inner.lock();
        if ruleset.table(name).is_ok() {
            return Err(RulesetError::AlreadyExists);
        }
        Arc::make_mut(&mut ruleset.tables).push(Table::new(name.to_string()));
        self.changed(&mut ruleset);
        Ok(())
    }

    /// Delete a table with all it contains; with `only_empty`
    /// (`NLM_F_NONREC`) not when it contains anything.
    pub fn delete_table(&self, name: &str, only_empty: bool) -> Result<(), RulesetError> {
        let mut ruleset = self.inner.lock();
        let table = ruleset.table(name)?;
        if only_empty && !(table.chains.is_empty() && table.sets.is_empty()) {
            return Err(RulesetError::NotEmpty);
        }
        Arc::make_mut(&mut ruleset.tables).retain(|table| table.name != name);
        ruleset.recount();
        self.changed(&mut ruleset);
        Ok(())
    }

    /// `nft_flush`: delete every table, or the one called `name` if there is
    /// one, with all they contain.
    pub fn flush(&self, name: Option<&str>) {
        let mut ruleset = self.inner.lock();
        let gone = |table: &Table| name.is_none_or(|name| name == table.name);
        if !ruleset.tables.iter().any(gone) {
            return;
        }
        Arc::make_mut(&mut ruleset.tables).retain(|table| !gone(table));
        ruleset.recount();
        self.changed(&mut ruleset);
    }

    /// Delete every rule in every chain of a table (`NFT_MSG_DELRULE`
    /// without a chain).
    pub fn flush_table(&self, name: &str) -> Result<(), RulesetError> {
        let mut ruleset = self.inner.lock();
        for chain in &mut ruleset.table_mut(name)?.chains {
            chain.rules.clear();
        }
        ruleset.recount();
        self.changed(&mut ruleset);
        Ok(())
    }

    /// Create a chain: a base chain running at `base`, where `policy` is the
    /// verdict on a packet no rule decided, or a regular chain.
    pub fn create_chain(
        &self,
        table: &str,
        chain: &str,
        base: Option<BaseHook>,
        policy: Verdict,
    ) -> Result<(), RulesetError> {
        let mut ruleset = self.inner.lock();
        if find_chain(ruleset.table(table)?, chain).is_ok() {
            return Err(RulesetError::AlreadyExists);
        }
        let mut chain = Chain::new(chain.to_string(), base);
        chain.policy = policy;
        ruleset.table_mut(table)?.chains.push(chain);
        if let Some(base) = base {
            ruleset.hooks |= hook_bit(base.hook);
        }
        self.changed(&mut ruleset);
        Ok(())
    }

    /// `NotFound` without the table.
    pub fn check_table(&self, table: &str) -> Result<(), RulesetError> {
        self.inner.lock().table(table).map(|_| ())
    }

    /// Where `chain` runs; `None` is a regular chain.
    pub fn chain_base(&self, table: &str, chain: &str) -> Result<Option<BaseHook>, RulesetError> {
        find_chain(self.inner.lock().table(table)?, chain).map(|chain| chain.base)
    }

    /// Delete a chain no rule jumps to, with its rules; with `only_empty`
    /// (`NLM_F_NONREC`) not when it has any.
    pub fn delete_chain(
        &self,
        table: &str,
        chain: &str,
        only_empty: bool,
    ) -> Result<(), RulesetError> {
        let mut ruleset = self.inner.lock();
        let in_table = ruleset.table(table)?;
        let has_rules = !find_chain(in_table, chain)?.rules.is_empty();
        let used = in_table
            .chains
            .iter()
            .flat_map(jumps)
            .any(|target| target == chain);
        if used || (only_empty && has_rules) {
            return Err(RulesetError::NotEmpty);
        }
        ruleset
            .table_mut(table)?
            .chains
            .retain(|candidate| candidate.name != chain);
        ruleset.recount();
        self.changed(&mut ruleset);
        Ok(())
    }

    /// Set a chain's default policy. Auto-creates the table and chain.
    pub fn set_policy(&self, table: &str, chain: &str, v: Verdict) {
        self.chain_mut(table, chain, |c| c.policy = v);
    }

    /// Append an nft expression rule (`NFT_MSG_NEWRULE`, #4097).
    /// Table and chain must exist (Linux: ENOENT otherwise), and so must
    /// every chain it jumps to, which has to be a regular one.
    /// Returns the assigned rule handle.
    pub fn add_nft_rule(
        &self,
        table: &str,
        chain: &str,
        exprs: Vec<Expr>,
        place: RulePlace,
    ) -> Result<u64, RulesetError> {
        let mut guard = self.inner.lock();
        let in_table = guard.table(table)?;
        let position = |handle: u64| -> Result<usize, RulesetError> {
            find_chain(in_table, chain)?
                .rules
                .iter()
                .position(|rule| rule.handle == handle)
                .ok_or(RulesetError::NotFound)
        };
        let index = match place {
            RulePlace::Head => 0,
            RulePlace::Tail => find_chain(in_table, chain)?.rules.len(),
            RulePlace::Before(handle) | RulePlace::Replace(handle) => position(handle)?,
            RulePlace::After(handle) => position(handle)? + 1,
        };
        for expr in &exprs {
            // `nft_verdict_init`, `nft_chain_validate`.
            if let Expr::Jump { chain: target, .. } = expr {
                if find_chain(in_table, target)?.base.is_some() {
                    return Err(RulesetError::Unsupported);
                }
                if leads_to(in_table, target, chain) {
                    return Err(RulesetError::Loop);
                }
            }
        }
        let ruleset = &mut *guard;
        let handle = match place {
            RulePlace::Replace(handle) => handle,
            _ => {
                let handle = ruleset.next_rule_handle;
                ruleset.next_rule_handle = handle.wrapping_add(1).max(1);
                handle
            }
        };
        let verdict = exprs.iter().rev().find_map(|e| match e {
            Expr::Verdict(nft_expr::Verdict::Drop) => Some(Verdict::Drop),
            Expr::Verdict(_) => Some(Verdict::Accept),
            _ => None,
        });
        let mut rule = Rule::new(Match::any(), verdict.unwrap_or(Verdict::Accept));
        rule.exprs = exprs;
        rule.handle = handle;
        let added = usize::from(rule.uses_conntrack());
        let rules = &mut ruleset
            .table_mut(table)?
            .chains
            .iter_mut()
            .find(|c| c.name == chain)
            .ok_or(RulesetError::NotFound)?
            .rules;
        let removed = if matches!(place, RulePlace::Replace(_)) {
            usize::from(rules.remove(index).uses_conntrack())
        } else {
            0
        };
        rules.insert(index, rule);
        ruleset.ct_rules = ruleset.ct_rules + added - removed;
        self.changed(ruleset);
        Ok(handle)
    }

    /// Delete one rule by handle, or every rule in the chain when
    /// `handle` is 0 (`NFT_MSG_DELRULE` flush form).
    pub fn delete_nft_rule(
        &self,
        table: &str,
        chain: &str,
        handle: u64,
    ) -> Result<(), RulesetError> {
        let mut guard = self.inner.lock();
        let ruleset = &mut *guard;
        let rules = &mut ruleset
            .table_mut(table)?
            .chains
            .iter_mut()
            .find(|c| c.name == chain)
            .ok_or(RulesetError::NotFound)?
            .rules;
        let ct_before = count_ct(rules);
        if handle == 0 {
            rules.clear();
        } else {
            let pos = rules
                .iter()
                .position(|r| r.handle == handle)
                .ok_or(RulesetError::NotFound)?;
            rules.remove(pos);
        }
        let ct_after = count_ct(rules);
        ruleset.ct_rules = ruleset.ct_rules - ct_before + ct_after;
        self.changed(ruleset);
        Ok(())
    }

    /// Create a set (`NFT_MSG_NEWSET`); returns its set id.
    pub fn create_set(
        &self,
        table: &str,
        name: &str,
        key_type: u32,
        key_len: u32,
        flags: u32,
    ) -> Result<u32, RulesetError> {
        let mut ruleset = self.inner.lock();
        let id = ruleset.next_set_id;
        if ruleset
            .table(table)?
            .sets
            .iter()
            .any(|set| set.name == name)
        {
            return Err(RulesetError::AlreadyExists);
        }
        ruleset.table_mut(table)?.sets.push(super::rules::NftSet {
            name: name.to_string(),
            id,
            key_type,
            key_len,
            flags,
            elements: BTreeSet::new(),
        });
        ruleset.next_set_id = id.wrapping_add(1).max(1);
        self.changed(&mut ruleset);
        Ok(id)
    }

    /// Delete a set no rule looks into.
    pub fn delete_set(&self, table: &str, name: &str) -> Result<(), RulesetError> {
        let mut ruleset = self.inner.lock();
        let in_table = ruleset.table(table)?;
        let id = in_table
            .sets
            .iter()
            .find(|set| set.name == name)
            .ok_or(RulesetError::NotFound)?
            .id;
        let used = in_table
            .chains
            .iter()
            .flat_map(|chain| &chain.rules)
            .flat_map(|rule| &rule.exprs)
            .any(|expr| matches!(expr, Expr::Lookup { set_id, .. } if *set_id == id));
        if used {
            return Err(RulesetError::NotEmpty);
        }
        ruleset.table_mut(table)?.sets.retain(|set| set.id != id);
        self.changed(&mut ruleset);
        Ok(())
    }

    /// Add/remove set elements (`NFT_MSG_NEWSETELEM`/`DELSETELEM`).
    pub fn set_elements(
        &self,
        table: &str,
        name: &str,
        elements: &[u64],
        add: bool,
    ) -> Result<(), RulesetError> {
        let mut ruleset = self.inner.lock();
        let set = ruleset
            .table_mut(table)?
            .sets
            .iter_mut()
            .find(|set| set.name == name)
            .ok_or(RulesetError::NotFound)?;
        for element in elements {
            if add {
                set.elements.insert(*element);
            } else {
                set.elements.remove(element);
            }
        }
        self.changed(&mut ruleset);
        Ok(())
    }

    /// A copy of set `name` in `table` without its elements.
    pub fn set_info(&self, table: &str, name: &str) -> Option<super::rules::NftSet> {
        let ruleset = self.inner.lock();
        let set = ruleset
            .table(table)
            .ok()?
            .sets
            .iter()
            .find(|set| set.name == name)?;
        Some(super::rules::NftSet {
            name: set.name.clone(),
            elements: BTreeSet::new(),
            ..*set
        })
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
        let mut pkt = *packet;
        self.eval_hook_mut(hook, tuple, iface_in, iface_out, ct_state, &mut pkt)
    }

    /// [`Self::eval_hook`] with packet mutation (NAT/mark) visible
    /// to the caller.
    pub fn eval_hook_mut(
        &self,
        hook: HookPoint,
        tuple: &Tuple,
        iface_in: &str,
        iface_out: &str,
        ct_state: Option<conntrack::CtState>,
        packet: &mut nft_expr::Packet,
    ) -> Verdict {
        let tables = self.inner.lock().tables.clone();
        let mut chains: Vec<(i32, &Table, &Chain)> = Vec::new();
        for table in tables.iter() {
            for chain in &table.chains {
                if let Some(base) = chain.base.filter(|base| base.hook == hook) {
                    chains.push((base.priority, table, chain));
                }
            }
        }
        chains.sort_by_key(|(priority, ..)| *priority);
        for (_, table, chain) in chains {
            match eval_base_chain(table, chain, tuple, iface_in, iface_out, ct_state, packet) {
                Verdict::Accept => continue,
                v => return v,
            }
        }
        Verdict::Accept
    }

    /// Consistent ruleset snapshot for read-only nfnetlink enumeration:
    /// userspace never observes a table/chain/rule mixture from different
    /// updates.
    pub fn snapshot(&self) -> Arc<Vec<Table>> {
        self.inner.lock().tables.clone()
    }

    /// Start an nfnetlink batch: a private copy of the ruleset to change, and
    /// the generation it was made from for [`Self::commit`].
    pub(crate) fn fork(&self) -> (u32, Filter) {
        let ruleset = self.inner.lock().clone();
        (ruleset.generation, Self::with(ruleset))
    }

    /// End an nfnetlink batch (`nf_tables_commit`): packets see all changes
    /// of `fork` at once, as one new generation. False, with nothing changed,
    /// when the ruleset is no longer the one `fork` was made from.
    pub(crate) fn commit(&self, base: u32, fork: &Filter) -> bool {
        let mut new = fork.inner.lock().clone();
        if new.generation == base {
            return true;
        }
        let old = {
            let mut live = self.inner.lock();
            if live.generation != base {
                return false;
            }
            new.generation = base;
            let old = core::mem::replace(&mut *live, new);
            self.changed(&mut live);
            old
        };
        // Freed outside the lock.
        drop(old);
        true
    }

    pub(crate) fn snapshot_with_generation(&self) -> (u32, Arc<Vec<Table>>) {
        let ruleset = self.inner.lock();
        (ruleset.generation, ruleset.tables.clone())
    }

    pub(crate) fn generation(&self) -> u32 {
        self.inner.lock().generation
    }

    /// Reset to empty. Test-only.
    #[doc(hidden)]
    pub fn __reset_for_test(&self) {
        let mut ruleset = self.inner.lock();
        *ruleset = Ruleset::new();
        self.publish(&ruleset);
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

fn filter_for(hook: HookPoint, ctx: &mut PktCtx<'_>) -> Verdict {
    if ctx.net_ns_id == 0 {
        return filter_with(filter(), conntrack::ct(), hook, ctx);
    }
    match super::namespace::lookup(ctx.net_ns_id) {
        Some(ns) => filter_with(&ns.filter, &ns.conntrack, hook, ctx),
        None => Verdict::Accept,
    }
}

fn filter_with(
    filter: &Filter,
    table: &conntrack::Conntrack,
    hook: HookPoint,
    ctx: &mut PktCtx<'_>,
) -> Verdict {
    if !filter.runs_at(hook) {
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
    let ct_state = filter
        .uses_conntrack()
        .then(|| conntrack::packet_state(table, packet));
    let mut facts = nft_expr::Packet {
        saddr4: u32::from_be_bytes(tuple.src_ip),
        daddr4: u32::from_be_bytes(tuple.dst_ip),
        protocol: tuple.proto,
        sport: port(l4),
        dport: port(l4 + 2),
        no_ports: !has_ports,
        iif: crate::iface::ifindex_of(ctx.iface_in).unwrap_or(0),
        oif: crate::iface::ifindex_of(ctx.iface_out).unwrap_or(0),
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
    let verdict = filter.eval_hook_mut(
        hook,
        &tuple,
        ctx.iface_in,
        ctx.iface_out,
        ct_state,
        &mut facts,
    );
    ctx.mark = facts.mark;
    verdict
}

pub fn filter_prerouting(ctx: &mut PktCtx<'_>) -> Verdict {
    filter_for(HookPoint::PreRouting, ctx)
}
pub fn filter_input(ctx: &mut PktCtx<'_>) -> Verdict {
    filter_for(HookPoint::LocalIn, ctx)
}
pub fn filter_forward(ctx: &mut PktCtx<'_>) -> Verdict {
    filter_for(HookPoint::Forward, ctx)
}
pub fn filter_output(ctx: &mut PktCtx<'_>) -> Verdict {
    filter_for(HookPoint::LocalOut, ctx)
}
pub fn filter_postrouting(ctx: &mut PktCtx<'_>) -> Verdict {
    filter_for(HookPoint::PostRouting, ctx)
}

/// Register the filter hooks at priority `0` (sits between conntrack
/// `-200` and NAT `+100`).
pub fn register_default_hooks() {
    // The ruleset exists before a packet, which may arrive in the middle of
    // anything, first asks for it.
    let _ = filter();
    super::nf_register_hook(HookPoint::PreRouting, 0, filter_prerouting);
    super::nf_register_hook(HookPoint::LocalIn, 0, filter_input);
    super::nf_register_hook(HookPoint::Forward, 0, filter_forward);
    super::nf_register_hook(HookPoint::LocalOut, 0, filter_output);
    super::nf_register_hook(HookPoint::PostRouting, 0, filter_postrouting);
}

/// One-shot initializer — installs filter + conntrack + NAT hooks.
pub fn init_all_default_hooks() {
    conntrack::register_default_hooks();
    register_default_hooks();
    super::nat::register_default_hooks();
}

/// `NFT_JUMP_STACK_SIZE`.
const JUMP_STACK: usize = 16;

/// `nft_do_chain`: the verdict of base chain `base`, following the jumps of
/// its rules into the regular chains of `table`. Jumps never lead in a circle
/// ([`Filter::add_nft_rule`]).
fn eval_base_chain(
    table: &Table,
    base: &Chain,
    tuple: &Tuple,
    iface_in: &str,
    iface_out: &str,
    ct_state: Option<conntrack::CtState>,
    packet: &mut nft_expr::Packet,
) -> Verdict {
    let in_set = |id: u32, value: u64| {
        table
            .sets
            .iter()
            .any(|set| set.id == id && set.elements.contains(&value))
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
                if rule.m.matches(tuple, iface_in, iface_out, ct_state) {
                    return rule.verdict;
                }
                continue;
            }
            let Some(reached) = nft_expr::eval_rule_outcome(&rule.exprs, packet, &in_set) else {
                continue;
            };
            if rule.exprs.iter().any(|e| matches!(e, Expr::Counter)) {
                rule.counter.add(packet.len);
            }
            if reached != RuleOutcome::Verdict(nft_expr::Verdict::Continue) {
                outcome = Some(reached);
                break;
            }
        }
        match outcome {
            Some(RuleOutcome::Verdict(nft_expr::Verdict::Accept)) => return Verdict::Accept,
            Some(RuleOutcome::Verdict(nft_expr::Verdict::Drop)) => return Verdict::Drop,
            Some(RuleOutcome::Jump { chain: name, goto }) => {
                let Ok(target) = find_chain(table, &name) else {
                    return Verdict::Drop;
                };
                if !goto {
                    if depth == JUMP_STACK {
                        return Verdict::Drop;
                    }
                    stack[depth] = (chain, next);
                    depth += 1;
                }
                (chain, next) = (target, 0);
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
