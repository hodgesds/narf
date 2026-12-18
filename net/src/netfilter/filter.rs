// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Packet filter — verdict-driven rule lists keyed by chain name,
//! evaluated at the chain's hook point.
//!
//! The public API mirrors nftables minus the expression language:
//!
//! - `nf_table_add(table, chain, rule)` to install a rule.
//! - Five builtin chains: `prerouting`, `input`, `forward`, `output`,
//!   `postrouting` — each registered at its corresponding hook point.
//! - Default policy: `ACCEPT` (open). A user can flip to `DROP` by
//!   calling `set_default_policy`.
//!
//! Filter hooks run at priority `0` so they sit *between* conntrack
//! (`-200`) and NAT (`+100`).

use alloc::string::ToString;
use alloc::vec::Vec;

use narf_lib::sync::IrqSafeSpinLock;

use super::rules::{Chain, Match, Rule, Table};
use super::{conntrack, parse_tuple_ipv4, HookPoint, PktCtx, Verdict};

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RulesetError {
    AlreadyExists,
    NotFound,
    NotEmpty,
}

#[derive(Clone, Debug)]
struct Ruleset {
    tables: Vec<Table>,
    generation: u32,
    next_rule_handle: u64,
    next_set_id: u32,
}

impl Ruleset {
    fn changed(&mut self) {
        // Linux reserves zero for an unspecified generation.
        self.generation = self.generation.wrapping_add(1).max(1);
    }
}

/// Tables and their generation belong to the same network namespace.
#[derive(Debug)]
pub struct Filter {
    inner: IrqSafeSpinLock<Ruleset>,
}

impl Default for Filter {
    fn default() -> Self {
        Self::new()
    }
}

impl Filter {
    pub const fn new() -> Self {
        Self {
            inner: IrqSafeSpinLock::new(Ruleset {
                tables: Vec::new(),
                generation: 1,
                next_rule_handle: 1,
                next_set_id: 1,
            }),
        }
    }

    /// Get-or-create a table.
    fn table_mut<F, R>(&self, name: &str, f: F) -> R
    where
        F: FnOnce(&mut Table) -> R,
    {
        let mut ruleset = self.inner.lock();
        let tables = &mut ruleset.tables;
        let idx = tables.iter().position(|t| t.name == name);
        let i = match idx {
            Some(i) => i,
            None => {
                tables.push(Table::new(name.to_string()));
                tables.len() - 1
            }
        };
        let result = f(&mut tables[i]);
        ruleset.changed();
        result
    }

    /// Add a rule. Auto-creates the table and chain.
    pub fn add(&self, table: &str, chain: &str, rule: Rule) {
        self.table_mut(table, |t| {
            let c = t.chain(chain);
            c.append(rule);
        });
    }

    pub fn create_table(&self, name: &str) -> Result<(), RulesetError> {
        let mut ruleset = self.inner.lock();
        let tables = &mut ruleset.tables;
        if tables.iter().any(|table| table.name == name) {
            return Err(RulesetError::AlreadyExists);
        }
        tables.push(Table::new(name.to_string()));
        ruleset.changed();
        Ok(())
    }

    pub fn delete_table(&self, name: &str) -> Result<(), RulesetError> {
        let mut ruleset = self.inner.lock();
        let tables = &mut ruleset.tables;
        let index = tables
            .iter()
            .position(|table| table.name == name)
            .ok_or(RulesetError::NotFound)?;
        if !tables[index].chains.is_empty() || !tables[index].sets.is_empty() {
            return Err(RulesetError::NotEmpty);
        }
        tables.remove(index);
        ruleset.changed();
        Ok(())
    }

    pub fn create_chain(&self, table: &str, chain: &str) -> Result<(), RulesetError> {
        let mut ruleset = self.inner.lock();
        let table = ruleset
            .tables
            .iter_mut()
            .find(|candidate| candidate.name == table)
            .ok_or(RulesetError::NotFound)?;
        if table.chains.iter().any(|candidate| candidate.name == chain) {
            return Err(RulesetError::AlreadyExists);
        }
        let hook = match chain {
            "prerouting" => HookPoint::PreRouting,
            "input" => HookPoint::LocalIn,
            "forward" => HookPoint::Forward,
            "output" => HookPoint::LocalOut,
            "postrouting" => HookPoint::PostRouting,
            _ => HookPoint::LocalIn,
        };
        table.chains.push(Chain::new(chain.to_string(), hook));
        ruleset.changed();
        Ok(())
    }

    pub fn delete_chain(&self, table: &str, chain: &str) -> Result<(), RulesetError> {
        let mut ruleset = self.inner.lock();
        let table = ruleset
            .tables
            .iter_mut()
            .find(|candidate| candidate.name == table)
            .ok_or(RulesetError::NotFound)?;
        let index = table
            .chains
            .iter()
            .position(|candidate| candidate.name == chain)
            .ok_or(RulesetError::NotFound)?;
        if !table.chains[index].rules.is_empty() {
            return Err(RulesetError::NotEmpty);
        }
        table.chains.remove(index);
        ruleset.changed();
        Ok(())
    }

    /// Set a chain's default policy.
    pub fn set_policy(&self, table: &str, chain: &str, v: Verdict) {
        self.table_mut(table, |t| {
            let c = t.chain(chain);
            c.policy = v;
        });
    }

    /// Append an nft expression rule (`NFT_MSG_NEWRULE`, #4097).
    /// Table and chain must exist (Linux: ENOENT otherwise).
    /// Returns the assigned rule handle.
    pub fn add_nft_rule(
        &self,
        table: &str,
        chain: &str,
        exprs: Vec<crate::nft_expr::Expr>,
    ) -> Result<u64, RulesetError> {
        let mut ruleset = self.inner.lock();
        let handle = ruleset.next_rule_handle;
        ruleset.next_rule_handle = ruleset.next_rule_handle.wrapping_add(1).max(1);
        let table = ruleset
            .tables
            .iter_mut()
            .find(|t| t.name == table)
            .ok_or(RulesetError::NotFound)?;
        let chain = table
            .chains
            .iter_mut()
            .find(|c| c.name == chain)
            .ok_or(RulesetError::NotFound)?;
        let verdict = exprs.iter().rev().find_map(|e| match e {
            crate::nft_expr::Expr::Verdict(crate::nft_expr::Verdict::Drop) => Some(Verdict::Drop),
            crate::nft_expr::Expr::Verdict(_) => Some(Verdict::Accept),
            _ => None,
        });
        let mut rule = Rule::new(Match::any(), verdict.unwrap_or(Verdict::Accept));
        rule.exprs = exprs;
        rule.handle = handle;
        chain.rules.push(rule);
        ruleset.changed();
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
        let mut ruleset = self.inner.lock();
        let table = ruleset
            .tables
            .iter_mut()
            .find(|t| t.name == table)
            .ok_or(RulesetError::NotFound)?;
        let chain = table
            .chains
            .iter_mut()
            .find(|c| c.name == chain)
            .ok_or(RulesetError::NotFound)?;
        if handle == 0 {
            chain.rules.clear();
        } else {
            let pos = chain
                .rules
                .iter()
                .position(|r| r.handle == handle)
                .ok_or(RulesetError::NotFound)?;
            chain.rules.remove(pos);
        }
        ruleset.changed();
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
        ruleset.next_set_id = ruleset.next_set_id.wrapping_add(1).max(1);
        let table = ruleset
            .tables
            .iter_mut()
            .find(|t| t.name == table)
            .ok_or(RulesetError::NotFound)?;
        if table.sets.iter().any(|set| set.name == name) {
            return Err(RulesetError::AlreadyExists);
        }
        table.sets.push(super::rules::NftSet {
            name: name.to_string(),
            id,
            key_type,
            key_len,
            flags,
            elements: Vec::new(),
        });
        ruleset.changed();
        Ok(id)
    }

    pub fn delete_set(&self, table: &str, name: &str) -> Result<(), RulesetError> {
        let mut ruleset = self.inner.lock();
        let table = ruleset
            .tables
            .iter_mut()
            .find(|t| t.name == table)
            .ok_or(RulesetError::NotFound)?;
        let pos = table
            .sets
            .iter()
            .position(|set| set.name == name)
            .ok_or(RulesetError::NotFound)?;
        table.sets.remove(pos);
        ruleset.changed();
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
        let table = ruleset
            .tables
            .iter_mut()
            .find(|t| t.name == table)
            .ok_or(RulesetError::NotFound)?;
        let set = table
            .sets
            .iter_mut()
            .find(|set| set.name == name)
            .ok_or(RulesetError::NotFound)?;
        for element in elements {
            if add {
                if !set.elements.contains(element) {
                    set.elements.push(*element);
                }
            } else {
                set.elements.retain(|e| e != element);
            }
        }
        ruleset.changed();
        Ok(())
    }

    /// Resolve a set name in `table` to its id (lookup exprs).
    pub fn set_id(&self, table: &str, name: &str) -> Option<u32> {
        self.inner
            .lock()
            .tables
            .iter()
            .find(|t| t.name == table)
            .and_then(|t| t.sets.iter().find(|set| set.name == name))
            .map(|set| set.id)
    }

    /// Evaluate every chain at `hook` under the ruleset lock so
    /// counter expressions account and lookup expressions resolve
    /// against live sets (#4097).
    pub fn eval_hook(
        &self,
        hook: HookPoint,
        tuple: &super::Tuple,
        iface_in: &str,
        iface_out: &str,
        ct_state: Option<conntrack::CtState>,
        packet: &crate::nft_expr::Packet,
    ) -> Verdict {
        let mut pkt = *packet;
        self.eval_hook_mut(hook, tuple, iface_in, iface_out, ct_state, &mut pkt)
    }

    /// [`Self::eval_hook`] with packet mutation (NAT/mark) visible
    /// to the caller, and jump/goto/return regular-chain
    /// evaluation (`nft_do_chain` recursion, depth-capped).
    pub fn eval_hook_mut(
        &self,
        hook: HookPoint,
        tuple: &super::Tuple,
        iface_in: &str,
        iface_out: &str,
        ct_state: Option<conntrack::CtState>,
        packet: &mut crate::nft_expr::Packet,
    ) -> Verdict {
        // Clone tables for recursion; counter hits are applied
        // back by rule handle afterwards.
        let tables = self.inner.lock().tables.clone();
        let sets: Vec<(u32, Vec<u64>)> = tables
            .iter()
            .flat_map(|t| t.sets.iter().map(|set| (set.id, set.elements.clone())))
            .collect();
        let in_set = |id: u32, value: u64| {
            sets.iter()
                .any(|(set_id, elements)| *set_id == id && elements.contains(&value))
        };
        let mut counter_hits: Vec<u64> = Vec::new();
        let verdict = eval_tables_hook(
            &tables,
            hook,
            tuple,
            iface_in,
            iface_out,
            ct_state,
            packet,
            &in_set,
            &mut counter_hits,
        );
        if !counter_hits.is_empty() {
            let mut ruleset = self.inner.lock();
            for table in ruleset.tables.iter_mut() {
                for chain in table.chains.iter_mut() {
                    for rule in chain.rules.iter_mut() {
                        let hits = counter_hits.iter().filter(|h| **h == rule.handle).count();
                        if hits > 0 && rule.handle != 0 {
                            rule.counter_pkts = rule.counter_pkts.wrapping_add(hits as u64);
                            rule.counter_bytes = rule
                                .counter_bytes
                                .wrapping_add(hits as u64 * u64::from(packet.len));
                        }
                    }
                }
            }
        }
        verdict
    }

    /// Snapshot every chain bound to `hook` across every table —
    /// returns clones to avoid lock-during-eval.
    fn chains_at(&self, hook: HookPoint) -> Vec<Chain> {
        let ruleset = self.inner.lock();
        let mut out = Vec::new();
        for t in &ruleset.tables {
            for c in t.chains.iter() {
                if c.hook == hook {
                    out.push(c.clone());
                }
            }
        }
        out
    }

    /// Consistent ruleset snapshot for read-only nfnetlink enumeration.
    /// Cloning under the one store lock prevents userspace from observing a
    /// table/chain/rule mixture from different updates.
    pub fn snapshot(&self) -> Vec<Table> {
        self.inner.lock().tables.clone()
    }

    /// Whole-ruleset snapshot for nfnetlink batch atomicity.
    pub fn snapshot_state(&self) -> (Vec<Table>, u32, u64, u32) {
        let r = self.inner.lock();
        (
            r.tables.clone(),
            r.generation,
            r.next_rule_handle,
            r.next_set_id,
        )
    }

    /// Restore a [`Self::snapshot_state`] (batch rollback).
    pub fn restore_state(&self, state: (Vec<Table>, u32, u64, u32)) {
        let mut r = self.inner.lock();
        r.tables = state.0;
        r.generation = state.1;
        r.next_rule_handle = state.2;
        r.next_set_id = state.3;
    }

    pub(crate) fn snapshot_with_generation(&self) -> (u32, Vec<Table>) {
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
        ruleset.tables.clear();
        ruleset.generation = 1;
        ruleset.next_rule_handle = 1;
        ruleset.next_set_id = 1;
    }
}

static FILTER: Filter = Filter::new();

pub fn filter() -> &'static Filter {
    &FILTER
}

#[doc(hidden)]
pub fn __reset_for_test() {
    FILTER.__reset_for_test();
}

/// Add a rule to `table`/`chain`. Auto-creates both if absent.
pub fn nf_table_add(table: &str, chain: &str, m: Match, verdict: Verdict) {
    nf_table_add_in(0, table, chain, m, verdict);
}

pub fn nf_table_add_in(net_ns_id: u64, table: &str, chain: &str, m: Match, verdict: Verdict) {
    if net_ns_id == 0 {
        FILTER.add(table, chain, Rule::new(m, verdict));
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
        FILTER.set_policy(table, chain, v);
    } else {
        super::namespace::get(net_ns_id)
            .filter
            .set_policy(table, chain, v);
    }
}

// ── Hooks ───────────────────────────────────────────────────────────

fn filter_for(hook: HookPoint, ctx: &mut PktCtx<'_>) -> Verdict {
    let tuple = match parse_tuple_ipv4(ctx.packet()) {
        Some(t) => t,
        None => return Verdict::Accept,
    };
    let ct_state = ctx.conntrack_id.and_then(|id| {
        let map = if ctx.net_ns_id == 0 {
            conntrack::ct().lookup(&tuple)
        } else {
            super::namespace::get(ctx.net_ns_id)
                .conntrack
                .lookup(&tuple)
        };
        map.map(|e| e.lock().state).or_else(|| {
            let _ = id;
            None
        })
    });
    let mut packet = crate::nft_expr::Packet {
        saddr4: u32::from_be_bytes(tuple.src_ip),
        daddr4: u32::from_be_bytes(tuple.dst_ip),
        protocol: tuple.proto,
        sport: tuple.src_port,
        dport: tuple.dst_port,
        iif: crate::iface::ifindex_of(ctx.iface_in).unwrap_or(0),
        oif: crate::iface::ifindex_of(ctx.iface_out).unwrap_or(0),
        len: ctx.packet().len() as u32,
        ct_state: match ct_state {
            // Linux NF_CT_STATE_* bits.
            Some(conntrack::CtState::Invalid) => 1,
            Some(conntrack::CtState::Established) => 2,
            Some(conntrack::CtState::Related) => 4,
            Some(conntrack::CtState::New) => 8,
            None => 0,
        },
        mark: ctx.mark,
    };
    let verdict = if ctx.net_ns_id == 0 {
        FILTER.eval_hook_mut(
            hook,
            &tuple,
            ctx.iface_in,
            ctx.iface_out,
            ct_state,
            &mut packet,
        )
    } else {
        super::namespace::get(ctx.net_ns_id).filter.eval_hook_mut(
            hook,
            &tuple,
            ctx.iface_in,
            ctx.iface_out,
            ct_state,
            &mut packet,
        )
    };
    ctx.mark = packet.mark;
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

/// Recursive chain evaluation for one table.
#[allow(clippy::too_many_arguments)]
fn eval_chain_recursive(
    table: &Table,
    chain: &Chain,
    tuple: &super::Tuple,
    iface_in: &str,
    iface_out: &str,
    ct_state: Option<conntrack::CtState>,
    packet: &mut crate::nft_expr::Packet,
    in_set: &dyn Fn(u32, u64) -> bool,
    counter_hits: &mut Vec<u64>,
    depth: usize,
) -> Option<Verdict> {
    if depth > 16 {
        return Some(Verdict::Drop);
    }
    for rule in &chain.rules {
        if rule.exprs.is_empty() {
            if rule.m.matches(tuple, iface_in, iface_out, ct_state) {
                return Some(rule.verdict);
            }
            continue;
        }
        let has_counter = rule
            .exprs
            .iter()
            .any(|e| matches!(e, crate::nft_expr::Expr::Counter));
        match crate::nft_expr::eval_rule_outcome(&rule.exprs, packet, in_set) {
            Some(crate::nft_expr::RuleOutcome::Verdict(crate::nft_expr::Verdict::Accept)) => {
                if has_counter {
                    counter_hits.push(rule.handle);
                }
                return Some(Verdict::Accept);
            }
            Some(crate::nft_expr::RuleOutcome::Verdict(crate::nft_expr::Verdict::Drop)) => {
                if has_counter {
                    counter_hits.push(rule.handle);
                }
                return Some(Verdict::Drop);
            }
            Some(crate::nft_expr::RuleOutcome::Verdict(crate::nft_expr::Verdict::Continue)) => {
                if has_counter {
                    counter_hits.push(rule.handle);
                }
            }
            Some(crate::nft_expr::RuleOutcome::Jump {
                chain: target,
                goto,
            }) => {
                if has_counter {
                    counter_hits.push(rule.handle);
                }
                let Some(target_chain) = table.chains.iter().find(|c| c.name == target) else {
                    continue;
                };
                let sub = eval_chain_recursive(
                    table,
                    target_chain,
                    tuple,
                    iface_in,
                    iface_out,
                    ct_state,
                    packet,
                    in_set,
                    counter_hits,
                    depth + 1,
                );
                match sub {
                    Some(v) => return Some(v),
                    None => {
                        if goto {
                            return None;
                        }
                    }
                }
            }
            Some(crate::nft_expr::RuleOutcome::Return) => return None,
            None => {}
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn eval_tables_hook(
    tables: &[Table],
    hook: HookPoint,
    tuple: &super::Tuple,
    iface_in: &str,
    iface_out: &str,
    ct_state: Option<conntrack::CtState>,
    packet: &mut crate::nft_expr::Packet,
    in_set: &dyn Fn(u32, u64) -> bool,
    counter_hits: &mut Vec<u64>,
) -> Verdict {
    for table in tables {
        for chain in table.chains.iter().filter(|c| c.hook == hook) {
            let verdict = eval_chain_recursive(
                table,
                chain,
                tuple,
                iface_in,
                iface_out,
                ct_state,
                packet,
                in_set,
                counter_hits,
                0,
            )
            .unwrap_or(chain.policy);
            match verdict {
                Verdict::Accept => continue,
                v => return v,
            }
        }
    }
    Verdict::Accept
}
