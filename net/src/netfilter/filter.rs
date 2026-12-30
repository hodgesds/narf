// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Packet filter: the nftables ruleset of a network namespace, evaluated at
//! the hooks of its base chains (`net/netfilter/nf_tables_core.c`).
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

use alloc::string::ToString;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::cell::Cell;
use core::cmp::Reverse;
use core::ops::RangeInclusive;
use core::sync::atomic::{AtomicU16, AtomicU32, AtomicUsize, Ordering};
use narf_lib::tcb_arena::TcbVec;

use narf_lib::mutex::Mutex;
use narf_lib::sync::{lock_with_spare, IrqSafeSpinLock, OnceLock};
use narf_scheduler::workqueue::{self, DelayedWork, WorkFn, WorkFuture, WorkRef};

use super::rules::{BaseHook, Chain, ElemData, Garbage, Match, Rule, Table};
use super::{
    conntrack, ipv4_is_later_fragment, ipv4_l4_offset, ipv6_transport, parse_tuple_ipv4, HookPoint,
    L3Proto, PktCtx, Tuple, Verdict, IPV4_OFF_DST, IPV4_OFF_PROTO, IPV4_OFF_SRC, NFPROTO_IPV4,
    NFPROTO_IPV6, NF_IP_PRI_CONNTRACK, NF_IP_PRI_CONNTRACK_DEFRAG, NF_IP_PRI_NAT_DST,
    NF_IP_PRI_NAT_SRC,
};
use crate::nft_expr::{self, Expr, MapTarget};
use crate::pkt_ipv6::IPV6_HDR_LEN;
use narf_lib::tcb_arena::TcbArc;

/// A base chain: when it runs at its hook, the index of its table and its own.
#[derive(Clone, Copy, Debug)]
struct Hooked {
    priority: i32,
    /// Of one priority the newest runs first (`nf_hook_entries_grow`).
    registered: Reverse<u64>,
    table: usize,
    chain: usize,
}

/// The base chains of every hook in the order they run; those of IPv4 packets
/// first, then those of IPv6 ([`slot`]).
type HookOrder = [Vec<Hooked>; 2 * HookPoint::NUM];

/// Where the chains that packets of family `nfproto` meet at `hook` are in a
/// [`HookOrder`].
fn slot(nfproto: u8, hook: HookPoint) -> usize {
    let family = if nfproto == NFPROTO_IPV6 {
        HookPoint::NUM
    } else {
        0
    };
    family + hook as usize
}

/// In [`Filter::active`], beside the hooks: a rule reads the connection state
/// of IPv4 packets, or of IPv6 packets.
const ACTIVE_CT: u16 = 1 << 15;
const ACTIVE_CT6: u16 = 1 << 14;
/// In it, the chains that IPv4 packets meet, and those that IPv6 packets meet.
const ACTIVE_IPV4: u16 = (1 << HookPoint::NUM) - 1;
const ACTIVE_IPV6: u16 = ACTIVE_IPV4 << HookPoint::NUM;

/// How many namespaces have chains that IPv4 packets meet. Without any, a
/// packet need not ask for the ruleset of its own.
static IPV4_FILTERS: AtomicUsize = AtomicUsize::new(0);
/// The same for IPv6 packets.
static IPV6_FILTERS: AtomicUsize = AtomicUsize::new(0);

/// Whether any namespace has chains that packets of family `nfproto` meet.
fn any_filters(nfproto: u8) -> bool {
    let filters = if nfproto == NFPROTO_IPV6 {
        &IPV6_FILTERS
    } else {
        &IPV4_FILTERS
    };
    filters.load(Ordering::Acquire) != 0
}

/// The bit in [`Filter::active`] for the connections of `nfproto`.
fn conntrack_bit(nfproto: u8) -> u16 {
    if nfproto == NFPROTO_IPV6 {
        ACTIVE_CT6
    } else {
        ACTIVE_CT
    }
}

/// `cond_resched` every so many rules, elements or tables that a batch looks
/// at.
struct Pace<'a> {
    rest: &'a dyn Fn(),
    left: Cell<u32>,
}

impl<'a> Pace<'a> {
    const STEPS: u32 = 1000;

    fn new(rest: &'a dyn Fn()) -> Self {
        Self {
            rest,
            left: Cell::new(Self::STEPS),
        }
    }

    fn step(&self) {
        let left = self.left.get();
        if left == 0 {
            (self.rest)();
        }
        self.left.set(left.checked_sub(1).unwrap_or(Self::STEPS));
    }
}

/// What the rules of a table come to. It holds until the table is changed, so
/// a batch looks only at the rules of the tables that it changes.
#[derive(Debug)]
pub(super) struct Summary {
    /// A rule reads the state of connections.
    uses_conntrack: bool,
    /// The base chains, each with [`Chain::registered`] and its index.
    base_chains: Vec<(BaseHook, u64, usize)>,
    /// What the jumps repeat for one packet at each hook at the most, as
    /// [`cost`] counts it. `None` when they go too far.
    repeated: Option<[u64; HookPoint::NUM]>,
}

impl Summary {
    fn of(table: &Table, pace: &Pace<'_>) -> Self {
        let mut uses_conntrack = false;
        let mut base_chains = Vec::new();
        for (index, chain) in table.chains.iter().enumerate() {
            pace.step();
            for rule in &chain.rules {
                pace.step();
                uses_conntrack |= rule.uses_conntrack();
            }
            if let Some(base) = chain.base {
                base_chains.push((base, chain.registered, index));
            }
        }
        let repeated = repeated(table, &base_chains, pace);
        Self {
            uses_conntrack,
            base_chains,
            repeated,
        }
    }
}

/// [`Summary::repeated`] of `table`, whose base chains are `base_chains`.
fn repeated(
    table: &Table,
    base_chains: &[(BaseHook, u64, usize)],
    pace: &Pace<'_>,
) -> Option<[u64; HookPoint::NUM]> {
    let mut walk = Walk::new(table, pace);
    let mut bases: [Vec<usize>; HookPoint::NUM] = Default::default();
    let mut repeated = [0u64; HookPoint::NUM];
    for (base, _, index) in base_chains {
        let reach = walk.chain(*index, 0)?;
        let hook = base.hook as usize;
        bases[hook].push(*index);
        repeated[hook] = repeated[hook].saturating_add(reach.evaluations);
    }
    for (evaluations, bases) in repeated.iter_mut().zip(&bases) {
        if !bases.is_empty() {
            *evaluations = evaluations.saturating_sub(rules_reached(table, bases, pace));
        }
    }
    Some(repeated)
}

/// All tables of a network namespace. A copy shares what is not changed in
/// it, so an nfnetlink batch changes one while packets read another.
#[derive(Clone, Debug)]
pub struct Ruleset {
    tables: Arc<Vec<Arc<Table>>>,
    generation: u32,
    last_table: u64,
    last_base_chain: u64,
    /// Something was changed since the copy was made.
    changed: bool,
}

/// What packets read of a [`Ruleset`]. Nothing else holds one, so that the
/// last packet that does is soon gone when it was replaced ([`retire`]).
#[derive(Debug, Default)]
struct Live {
    tables: Arc<Vec<Arc<Table>>>,
    order: HookOrder,
}

impl Live {
    /// The base chains with one of `priorities` that packets of family
    /// `nfproto` meet at `hook`.
    fn base_chains(
        &self,
        nfproto: u8,
        hook: HookPoint,
        priorities: &RangeInclusive<i32>,
    ) -> &[Hooked] {
        let chains = &self.order[slot(nfproto, hook)];
        let from = chains.partition_point(|chain| chain.priority < *priorities.start());
        let to = chains.partition_point(|chain| chain.priority <= *priorities.end());
        &chains[from..to]
    }

    /// The verdict of some of the [`Self::base_chains`], which run one after
    /// another until one drops the packet.
    fn eval(&self, chains: &[Hooked], at: &Arrival<'_>) -> Verdict {
        for hooked in chains {
            let Some(table) = self.tables.get(hooked.table) else {
                continue;
            };
            let Some(chain) = table.chains.get(hooked.chain) else {
                continue;
            };
            match eval_base_chain(table, chain, at) {
                Verdict::Accept => continue,
                v => return v,
            }
        }
        Verdict::Accept
    }
}

impl Ruleset {
    pub(crate) fn new() -> Self {
        Self {
            tables: Arc::default(),
            generation: 1,
            last_table: 0,
            last_base_chain: 0,
            changed: false,
        }
    }

    /// `base_seq`: how often the ruleset was changed. Never zero.
    pub fn generation(&self) -> u32 {
        self.generation
    }

    /// The generation after this one.
    pub(crate) fn next_generation(&self) -> u32 {
        next_generation(self.generation)
    }

    /// Whether something was changed since the copy was made.
    pub(crate) fn is_changed(&self) -> bool {
        self.changed
    }

    /// The tables in the order of their creation.
    pub fn tables(&self) -> &[Arc<Table>] {
        &self.tables
    }

    pub fn table(&self, family: u8, name: &str) -> Option<&Arc<Table>> {
        self.tables
            .iter()
            .find(|table| table.family == family && table.name == name)
    }

    /// The table with `handle`.
    pub fn table_by_handle(&self, handle: u64) -> Option<&Arc<Table>> {
        let index = self
            .tables
            .binary_search_by_key(&handle, |table| table.handle)
            .ok()?;
        self.tables.get(index)
    }

    /// A table, to change it.
    pub fn table_mut(&mut self, family: u8, name: &str) -> Option<&mut Table> {
        let index = self
            .tables
            .iter()
            .position(|table| table.family == family && table.name == name)?;
        self.changed = true;
        let table = Arc::make_mut(Arc::make_mut(&mut self.tables).get_mut(index)?);
        table.summary = None;
        Some(table)
    }

    /// Add an empty table; there is none of this family and name.
    pub fn add_table(&mut self, family: u8, name: &str) -> &mut Table {
        self.changed = true;
        self.last_table += 1;
        let table = Table::new(family, name.to_string(), self.last_table);
        let tables = Arc::make_mut(&mut self.tables);
        tables.push(Arc::new(table));
        let last = tables.len() - 1;
        Arc::make_mut(&mut tables[last])
    }

    /// Delete the tables that `gone` names, with all they contain.
    pub fn delete_tables(&mut self, gone: impl Fn(&Table) -> bool) {
        if self.tables.iter().any(|table| gone(table)) {
            self.changed = true;
            Arc::make_mut(&mut self.tables).retain(|table| !gone(table));
        }
    }

    /// How many base chains the packets of families `packets` meet at `hook`,
    /// of the family that meets the most.
    pub fn hooked(&self, packets: &[u8], hook: HookPoint) -> usize {
        let chains = |nfproto: &u8| {
            let tables = self.tables.iter();
            let theirs = tables.filter(|table| table.packets().contains(nfproto));
            theirs.map(|table| table.base_chains(hook)).sum::<usize>()
        };
        packets.iter().map(chains).max().unwrap_or(0)
    }

    /// The place of a new base chain among those of its hook.
    pub fn next_base_chain(&mut self) -> u64 {
        self.last_base_chain += 1;
        self.last_base_chain
    }

    /// Look at the tables that were changed.
    fn summarize(&mut self, pace: &Pace<'_>) {
        for index in 0..self.tables.len() {
            pace.step();
            if self.tables[index].summary.is_some() {
                continue;
            }
            let summary = Summary::of(&self.tables[index], pace);
            // Whoever changed it had copied it before.
            let table = &mut Arc::make_mut(&mut self.tables)[index];
            Arc::make_mut(table).summary = Some(Arc::new(summary));
        }
    }

    /// What packets read of it, and what it needs of each packet
    /// ([`Filter::active`]).
    fn index(&mut self, pace: &Pace<'_>) -> (TcbArc<Live>, u16) {
        self.summarize(pace);
        let mut order = HookOrder::default();
        let mut active = 0;
        for (t, table) in self.tables.iter().enumerate() {
            pace.step();
            let Some(summary) = &table.summary else {
                continue;
            };
            for nfproto in table.packets() {
                if summary.uses_conntrack {
                    // `nf_ct_netns_get` for the family of the table.
                    active |= conntrack_bit(*nfproto);
                }
                for &(base, registered, chain) in &summary.base_chains {
                    let slot = slot(*nfproto, base.hook);
                    active |= 1 << slot;
                    order[slot].push(Hooked {
                        priority: base.priority,
                        registered: Reverse(registered),
                        table: t,
                        chain,
                    });
                }
            }
        }
        for chains in &mut order {
            chains.sort_by_key(|hooked| (hooked.priority, hooked.registered));
        }
        let tables = self.tables.clone();
        (TcbArc::new(Live { tables, order }), active)
    }

    /// `nft_table_validate`: whether the jumps from every base chain end, and
    /// soon enough.
    ///
    /// They may go through [`JUMP_STACK`] chains, the base chain included; a
    /// jump back into a chain goes through any number. And at no hook may what
    /// they repeat for one packet cost more than [`MAX_REPEATED`].
    ///
    /// `rest` is called every now and then (`cond_resched`).
    pub fn jumps_end(&mut self, rest: &dyn Fn()) -> bool {
        let pace = Pace::new(rest);
        self.summarize(&pace);
        let mut sums = [0u64; 2 * HookPoint::NUM];
        for table in self.tables.iter() {
            pace.step();
            let summary = table.summary.as_ref();
            let Some(repeated) = summary.and_then(|summary| summary.repeated) else {
                return false;
            };
            for nfproto in table.packets() {
                let first = slot(*nfproto, HookPoint::PreRouting);
                for (sum, more) in sums[first..].iter_mut().zip(repeated) {
                    *sum = sum.saturating_add(more);
                }
            }
        }
        sums.iter().all(|more| *more <= MAX_REPEATED)
    }
}

impl Drop for Ruleset {
    /// With the last copy goes what no other has: an old ruleset, or what a
    /// batch made that failed.
    fn drop(&mut self) {
        // Of two holders that let go at once, exactly one gets the tables.
        if let Some(tables) = Arc::into_inner(core::mem::take(&mut self.tables)) {
            discard(tables);
        }
    }
}

/// The most that the jumps may repeat for one packet at a hook, as [`cost`]
/// counts it.
///
/// The cost of a rule list grows with its length, which is its owner's
/// choice, and with the memory that it is charged for; jumps multiply it: 16
/// chains with two jumps each to the next cost some 200000, and have 31
/// rules. Linux lets them. This much takes a packet about a millisecond.
///
/// The rulesets of Docker, firewalld and kube-proxy jump to most chains from
/// one place, which repeats nothing, and to short ones from many: kube-proxy
/// jumps to the rule that marks a packet for masquerading (a cost of 5) once
/// for each service and endpoint, for which there is room 26000 times.
const MAX_REPEATED: u64 = 131_072;

/// What it costs to evaluate `rule` of `table`: one for the rule and for each
/// expression, and in a set a step more each time the set doubles.
fn cost(table: &Table, rule: &Rule) -> u64 {
    let exprs = rule.exprs.iter().map(|expr| match expr {
        Expr::Lookup { set, .. } => {
            let set = nft_expr::find_set(&table.sets, *set);
            let len = set.map_or(0, |set| set.elements.len());
            1 + u64::from(usize::BITS - len.leading_zeros())
        }
        _ => 1,
    });
    1 + exprs.sum::<u64>()
}

/// The [`cost`] of the rules in the chains that jumps from the chains `bases`
/// lead to, those included, each counted once.
fn rules_reached(table: &Table, bases: &[usize], pace: &Pace<'_>) -> u64 {
    let mut seen = alloc::vec![false; table.chains.len()];
    let mut maps = alloc::collections::BTreeSet::new();
    let mut next = bases.to_vec();
    let mut sum = 0;
    while let Some(index) = next.pop() {
        if core::mem::replace(&mut seen[index], true) {
            continue;
        }
        for rule in &table.chains[index].rules {
            pace.step();
            sum += cost(table, rule);
            for expr in &rule.exprs {
                match expr {
                    Expr::Verdict(nft_expr::Verdict::Jump { chain, .. }) => {
                        next.extend(table.chain_index(*chain).filter(|to| !seen[*to]));
                    }
                    Expr::Lookup {
                        set,
                        dreg: Some(MapTarget::Verdict),
                        ..
                    } if maps.insert(*set) => {
                        let set = nft_expr::find_set(&table.sets, *set);
                        for elem in set.iter().flat_map(|set| set.elements.values()) {
                            pace.step();
                            if let Some(ElemData::Verdict(nft_expr::Verdict::Jump {
                                chain, ..
                            })) = elem.data
                            {
                                next.extend(table.chain_index(chain).filter(|to| !seen[*to]));
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    sum
}

/// The most base chains at a hook (`net/netfilter/core.c`).
pub const MAX_HOOK_COUNT: usize = 1024;

/// `NFT_JUMP_STACK_SIZE`.
const JUMP_STACK: usize = 16;

/// What a chain leads to at the worst.
#[derive(Clone, Copy, Debug, Default)]
struct Reach {
    /// The most chains gone through behind this one.
    height: usize,
    /// The most that its rules cost ([`cost`]), those of the chains it jumps to
    /// included.
    evaluations: u64,
}

/// What a verdict, or the worst one of a verdict map, leads to.
#[derive(Clone, Copy, Debug, Default)]
struct Targets {
    height: usize,
    /// What a jump costs until it comes back.
    jump: u64,
    /// What a jump costs that does not come back.
    goto: u64,
}

impl Targets {
    fn or(self, other: Self) -> Self {
        Self {
            height: self.height.max(other.height),
            jump: self.jump.max(other.jump),
            goto: self.goto.max(other.goto),
        }
    }
}

/// A walk along the jumps of a table that looks at each chain and map once
/// (`nft_chain_validate`, `nft_lookup_validate`).
struct Walk<'a> {
    table: &'a Table,
    pace: &'a Pace<'a>,
    chains: Vec<Option<Reach>>,
    maps: alloc::collections::BTreeMap<u64, Targets>,
}

impl<'a> Walk<'a> {
    fn new(table: &'a Table, pace: &'a Pace<'a>) -> Self {
        Self {
            table,
            pace,
            chains: alloc::vec![None; table.chains.len()],
            maps: alloc::collections::BTreeMap::new(),
        }
    }

    /// What the chain at `index` leads to, `level` jumps behind a base chain.
    /// `None` when that is too far.
    fn chain(&mut self, index: usize, level: usize) -> Option<Reach> {
        if level >= JUMP_STACK {
            return None;
        }
        if let Some(known) = *self.chains.get(index)? {
            return (level + known.height < JUMP_STACK).then_some(known);
        }
        let table = self.table;
        let mut reach = Reach::default();
        // From the last rule to the first: each adds itself to what follows
        // it, and at the worst a jump on top or a goto instead.
        for rule in table.chains[index].rules.iter().rev() {
            self.pace.step();
            let mut targets = Targets::default();
            for expr in &rule.exprs {
                targets = targets.or(match expr {
                    Expr::Verdict(verdict) => self.verdict(*verdict, level)?,
                    Expr::Lookup {
                        set,
                        dreg: Some(MapTarget::Verdict),
                        ..
                    } => self.map(*set, level)?,
                    _ => continue,
                });
            }
            reach.height = reach.height.max(targets.height);
            reach.evaluations = reach
                .evaluations
                .saturating_add(targets.jump)
                .max(targets.goto)
                .saturating_add(cost(table, rule));
        }
        self.chains[index] = Some(reach);
        Some(reach)
    }

    /// What `verdict` leads to from a chain at `level`.
    fn verdict(&mut self, verdict: nft_expr::Verdict, level: usize) -> Option<Targets> {
        let nft_expr::Verdict::Jump { chain, goto } = verdict else {
            return Some(Targets::default());
        };
        let index = self.table.chain_index(chain)?;
        let target = self.chain(index, level + 1)?;
        let (jump, goto) = if goto {
            (0, target.evaluations)
        } else {
            (target.evaluations, 0)
        };
        Some(Targets {
            height: target.height + 1,
            jump,
            goto,
        })
    }

    /// The worst that an element of verdict map `handle` leads to.
    fn map(&mut self, handle: u64, level: usize) -> Option<Targets> {
        if let Some(known) = self.maps.get(&handle).copied() {
            return (level + known.height < JUMP_STACK).then_some(known);
        }
        let table = self.table;
        let mut targets = Targets::default();
        let set = nft_expr::find_set(&table.sets, handle)?;
        for elem in set.elements.values() {
            self.pace.step();
            if let Some(ElemData::Verdict(verdict)) = elem.data {
                targets = targets.or(self.verdict(verdict, level)?);
            }
        }
        self.maps.insert(handle, targets);
        Some(targets)
    }
}

/// Linux reserves zero for an unspecified generation.
fn next_generation(generation: u32) -> u32 {
    generation.wrapping_add(1).max(1)
}

/// What was replaced while a packet read it.
static RETIRED: IrqSafeSpinLock<TcbVec<TcbArc<Live>>> = IrqSafeSpinLock::new(TcbVec::new());

/// What nobody reads and is still to be freed.
static GARBAGE: IrqSafeSpinLock<TcbVec<Garbage>> = IrqSafeSpinLock::new(TcbVec::new());

/// How many rules, chains and the like are freed at once.
const FREED_AT_ONCE: usize = 1000;

static DESTROY_WORK: DelayedWork = DelayedWork::new(WorkFn::Async(destroy_work), false);

/// Free what was replaced (`nf_tables_commit_release`). A packet on another CPU
/// may still read it, and must not be the one to free it in the middle of an
/// interrupt: then it is left to a worker (`nf_tables_trans_destroy_work`).
fn retire(old: TcbArc<Live>) {
    match TcbArc::try_unwrap(old) {
        // A listing or a batch may have the same tables.
        Ok(live) => discard(Arc::into_inner(live.tables).unwrap_or_default()),
        Err(old) => {
            lock_with_spare(|| RETIRED.lock(), 1).push(old);
            arm_destroy();
        }
    }
}

/// Free `tables`, except for what others share. The task that no longer needs
/// them does so if there is little to free, and a worker otherwise.
fn discard(tables: Vec<Arc<Table>>) {
    let mut garbage = Garbage::new(tables);
    if !garbage.free(FREED_AT_ONCE) {
        lock_with_spare(|| GARBAGE.lock(), 1).push(garbage);
        arm_destroy();
    }
}

fn arm_destroy() {
    // SAFETY: the delayed work is a static.
    unsafe { workqueue::queue_delayed_work(workqueue::system_wq(), &DESTROY_WORK, 1) };
}

fn destroy_work(_: WorkRef) -> WorkFuture {
    narf_scheduler::workqueue::work_future(async {
        let retired = core::mem::take(&mut *RETIRED.lock());
        for old in retired {
            // What a packet still reads goes back, for the next run.
            retire(old);
            narf_scheduler::yield_now().await;
        }
        while free_garbage() {
            narf_scheduler::yield_now().await;
        }
    })
}

/// Free some of the [`GARBAGE`]. False when there is none.
fn free_garbage() -> bool {
    let next = GARBAGE.lock().pop();
    let Some(mut garbage) = next else {
        return false;
    };
    if !garbage.free(FREED_AT_ONCE) {
        lock_with_spare(|| GARBAGE.lock(), 1).push(garbage);
    }
    true
}

/// The ruleset of a [`Filter`], and the same for packets.
#[derive(Debug)]
struct Current {
    ruleset: Ruleset,
    live: TcbArc<Live>,
}

impl Current {
    fn new() -> Self {
        Self {
            ruleset: Ruleset::new(),
            live: TcbArc::default(),
        }
    }
}

/// The ruleset of a network namespace, and what packets need to know of it.
#[derive(Debug)]
pub struct Filter {
    inner: IrqSafeSpinLock<Current>,
    /// What the ruleset needs of each packet, readable without the lock: a
    /// bit for each [`slot`] with a base chain, [`ACTIVE_CT`] and
    /// [`ACTIVE_CT6`].
    active: AtomicU16,
    /// How often rules began to read the state of IPv4 connections, and of IPv6
    /// ones.
    conntrack_starts: [AtomicU32; 2],
    /// `nft_net->commit_mutex`: held from the start of a batch to its end.
    pub(crate) commit_mutex: Mutex<()>,
}

impl Default for Filter {
    fn default() -> Self {
        Self::new()
    }
}

impl Filter {
    pub fn new() -> Self {
        Self {
            inner: IrqSafeSpinLock::new(Current::new()),
            active: AtomicU16::new(0),
            conntrack_starts: [AtomicU32::new(0), AtomicU32::new(0)],
            commit_mutex: Mutex::new(()),
        }
    }

    /// Set what the ruleset needs of each packet, with `inner` locked.
    fn set_active(&self, active: u16) {
        let old = self.active.load(Ordering::Acquire);
        for (bit, starts) in [ACTIVE_CT, ACTIVE_CT6].iter().zip(&self.conntrack_starts) {
            if active & bit != 0 && old & bit == 0 {
                // Ahead of `active`, which lets packets read it.
                starts.fetch_add(1, Ordering::Relaxed);
            }
        }
        self.active.store(active, Ordering::Release);
        for (mask, filters) in [(ACTIVE_IPV4, &IPV4_FILTERS), (ACTIVE_IPV6, &IPV6_FILTERS)] {
            match (old & mask != 0, active & mask != 0) {
                (false, true) => filters.fetch_add(1, Ordering::AcqRel),
                (true, false) => filters.fetch_sub(1, Ordering::AcqRel),
                _ => 0,
            };
        }
    }

    /// Whether a base chain runs at `hook` for packets of family `nfproto`.
    fn runs_at(&self, nfproto: u8, hook: HookPoint) -> bool {
        self.active.load(Ordering::Acquire) & (1 << slot(nfproto, hook)) != 0
    }

    /// Whether a rule reads the connection state of packets of family
    /// `nfproto`.
    pub(crate) fn uses_conntrack(&self, nfproto: u8) -> bool {
        self.active.load(Ordering::Acquire) & conntrack_bit(nfproto) != 0
    }

    /// How often rules began to read that. Packets may have passed untracked
    /// before each time.
    pub(super) fn conntrack_starts(&self, nfproto: u8) -> u32 {
        let [ipv4, ipv6] = &self.conntrack_starts;
        let starts = if nfproto == NFPROTO_IPV6 { ipv6 } else { ipv4 };
        starts.load(Ordering::Relaxed)
    }

    /// Get-or-create a table and chain of the in-kernel API, and change it.
    fn chain_mut(&self, table: &str, chain: &str, f: impl FnOnce(&mut Chain)) {
        let mut current = self.inner.lock();
        let ruleset = &mut current.ruleset;
        let table = if ruleset.table(NFPROTO_IPV4, table).is_some() {
            ruleset.table_mut(NFPROTO_IPV4, table)
        } else {
            Some(ruleset.add_table(NFPROTO_IPV4, table))
        };
        if let Some(table) = table {
            f(table.chain(chain));
        }
        ruleset.generation = next_generation(ruleset.generation);
        let (live, active) = ruleset.index(&Pace::new(&|| {}));
        let old = core::mem::replace(&mut current.live, live);
        self.set_active(active);
        drop(current);
        retire(old);
    }

    /// Add a rule. Auto-creates the table and chain.
    pub fn add(&self, table: &str, chain: &str, rule: Rule) {
        self.chain_mut(table, chain, |c| c.append(rule));
    }

    /// Set a chain's default policy. Auto-creates the table and chain.
    pub fn set_policy(&self, table: &str, chain: &str, v: Verdict) {
        self.chain_mut(table, chain, |c| c.policy = v);
    }

    /// What a packet reads.
    fn live(&self) -> TcbArc<Live> {
        self.inner.lock().live.clone()
    }

    /// The tables of one moment.
    pub fn snapshot(&self) -> Arc<Vec<Arc<Table>>> {
        self.inner.lock().ruleset.tables.clone()
    }

    /// Start an nfnetlink batch or a listing: a private copy of the ruleset,
    /// and the generation it was made from for [`Self::commit`].
    pub fn fork(&self) -> (u32, Ruleset) {
        let mut ruleset = self.inner.lock().ruleset.clone();
        ruleset.changed = false;
        (ruleset.generation, ruleset)
    }

    /// End an nfnetlink batch (`nf_tables_commit`): packets see all changes
    /// of `new` at once, as one new generation. False, with nothing changed,
    /// when the ruleset is no longer the one `new` was made from. `rest` is
    /// called every now and then (`cond_resched`).
    pub fn commit(&self, base: u32, mut new: Ruleset, rest: &dyn Fn()) -> bool {
        if !new.changed {
            return true;
        }
        new.generation = next_generation(base);
        let (live, active) = new.index(&Pace::new(rest));
        let new = Current { ruleset: new, live };
        let old = {
            let mut current = self.inner.lock();
            if current.ruleset.generation != base {
                return false;
            }
            self.set_active(active);
            core::mem::replace(&mut *current, new)
        };
        // Freed outside the lock.
        drop(old.ruleset);
        retire(old.live);
        true
    }

    /// Forget all tables, of a namespace that is gone.
    pub(super) fn clear(&self) {
        let old = {
            let mut current = self.inner.lock();
            self.set_active(0);
            core::mem::replace(&mut *current, Current::new())
        };
        drop(old.ruleset);
        retire(old.live);
    }

    /// Reset to empty. Test-only.
    #[doc(hidden)]
    pub fn __reset_for_test(&self) {
        self.clear();
    }
}

impl Drop for Filter {
    fn drop(&mut self) {
        self.clear();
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
    let ipv6 = ctx.l3_proto == L3Proto::Ipv6;
    if !any_filters(if ipv6 { NFPROTO_IPV6 } else { NFPROTO_IPV4 }) {
        return Verdict::Accept;
    }
    if ctx.net_ns_id == 0 {
        return if ipv6 {
            filter_ipv6(filter(), ctx, priorities)
        } else {
            filter_with(filter(), ctx, priorities)
        };
    }
    match ctx.netfilter() {
        Some(ns) if ipv6 => filter_ipv6(&ns.filter, ctx, priorities),
        Some(ns) => filter_with(&ns.filter, ctx, priorities),
        None => Verdict::Accept,
    }
}

/// What the ruleset of namespace `net_ns_id` needs of IPv6 packets: whether
/// they meet any chain there, and whether their connections are tracked.
fn ipv6_needs(net_ns_id: u64) -> (bool, bool) {
    if !any_filters(NFPROTO_IPV6) {
        return (false, false);
    }
    let needs = |filter: &Filter| {
        let active = filter.active.load(Ordering::Acquire);
        (active & ACTIVE_IPV6 != 0, active & ACTIVE_CT6 != 0)
    };
    if net_ns_id == 0 {
        return needs(filter());
    }
    super::namespace::lookup(net_ns_id).map_or((false, false), |ns| needs(&ns.filter))
}

/// Whether IPv6 packets meet a chain in namespace `net_ns_id`. Their
/// connections are tracked for the chains only.
pub(crate) fn meets_ipv6(net_ns_id: u64) -> bool {
    ipv6_needs(net_ns_id).0
}

/// Whether IPv4 packets meet a chain in namespace `net_ns_id`.
pub(crate) fn meets_ipv4(net_ns_id: u64) -> bool {
    if !any_filters(NFPROTO_IPV4) {
        return false;
    }
    let meets = |filter: &Filter| filter.active.load(Ordering::Acquire) & ACTIVE_IPV4 != 0;
    if net_ns_id == 0 {
        return meets(filter());
    }
    super::namespace::lookup(net_ns_id).is_some_and(|ns| meets(&ns.filter))
}

/// Whether IPv6 connections are tracked in namespace `net_ns_id`, so that the
/// hooks see datagrams as a whole (`nf_defrag_ipv6_enable`).
pub(crate) fn tracks_ipv6(net_ns_id: u64) -> bool {
    ipv6_needs(net_ns_id).1
}

/// A packet at a hook, as both kinds of rule need it.
struct Arrival<'a> {
    packet: nft_expr::Packet<'a>,
    /// For in-kernel rules, which match IPv4 packets.
    tuple: Option<Tuple>,
    /// The kernel's own names of the devices, which in-kernel rules compare.
    iface_in: &'a str,
    iface_out: &'a str,
    /// `None` when no rule reads it.
    ct_state: Option<conntrack::CtState>,
}

/// Whether a chain of `priority` at `hook` comes behind connection tracking.
/// One in front of it does not see what has no connection by design
/// (`nft_ct_get_eval`).
fn is_tracked(hook: HookPoint, priority: i32) -> bool {
    !matches!(hook, HookPoint::PreRouting | HookPoint::LocalOut) || priority >= NF_IP_PRI_CONNTRACK
}

/// `NF_CT_STATE_UNTRACKED_BIT`.
const CT_STATE_UNTRACKED: u32 = 1 << 6;

/// `NF_CT_STATE_BIT`. A packet without a flow is invalid.
fn ct_state_bit(state: Option<conntrack::CtState>) -> u32 {
    match state {
        Some(conntrack::CtState::Invalid) | None => 1,
        Some(conntrack::CtState::Established) => 2,
        Some(conntrack::CtState::Related) => 4,
        Some(conntrack::CtState::New) => 8,
    }
}

fn filter_with(filter: &Filter, ctx: &mut PktCtx<'_>, priorities: &RangeInclusive<i32>) -> Verdict {
    let hook = ctx.hook;
    if !filter.runs_at(NFPROTO_IPV4, hook) {
        return Verdict::Accept;
    }
    // Most parts of a hook point have no chain, and need nothing of the packet.
    let live = filter.live();
    let chains = live.base_chains(NFPROTO_IPV4, hook, priorities);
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
    // Behind the packet's end there may be padding of the link layer.
    let total = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    let data = if total >= l4 {
        packet.get(..total).unwrap_or(packet)
    } else {
        packet
    };
    // `nft_ct_get_eval`. A packet of no flow is invalid, as all but those from
    // loopback are in chains that run before tracking.
    let ct_state = filter.uses_conntrack(NFPROTO_IPV4).then(|| {
        ctx.ct
            .as_ref()
            .map_or(conntrack::CtState::Invalid, |ct| ct.state())
    });
    let (iif, iifname) = crate::iface::meta_of(ctx.net_ns_id, ctx.iface_in);
    let (oif, oifname) = crate::iface::meta_of(ctx.net_ns_id, ctx.iface_out);
    live.eval(
        chains,
        &Arrival {
            packet: nft_expr::Packet {
                data,
                nfproto: NFPROTO_IPV4,
                transport: Some(nft_expr::Transport {
                    proto: tuple.proto,
                    offset: l4,
                    later_fragment: ipv4_is_later_fragment(packet),
                }),
                iif,
                iifname,
                oif,
                oifname,
                ct_state: ct_state_bit(ct_state),
            },
            tuple: Some(tuple),
            iface_in: ctx.iface_in,
            iface_out: ctx.iface_out,
            ct_state,
        },
    )
}

/// [`filter_with`] for an IPv6 packet, which in-kernel rules do not match.
fn filter_ipv6(filter: &Filter, ctx: &mut PktCtx<'_>, priorities: &RangeInclusive<i32>) -> Verdict {
    let hook = ctx.hook;
    if !filter.runs_at(NFPROTO_IPV6, hook) {
        return Verdict::Accept;
    }
    let live = filter.live();
    let chains = live.base_chains(NFPROTO_IPV6, hook, priorities);
    if chains.is_empty() {
        return Verdict::Accept;
    }
    let packet = ctx.packet();
    // The IP layer sends and accepts no packet without a whole header.
    if packet.len() < IPV6_HDR_LEN {
        return Verdict::Drop;
    }
    let total = IPV6_HDR_LEN + usize::from(u16::from_be_bytes([packet[4], packet[5]]));
    let data = packet.get(..total).unwrap_or(packet);
    let ct_state = match &ctx.ct6 {
        None if filter.uses_conntrack(NFPROTO_IPV6) && conntrack::is_untracked_ipv6(data) => {
            CT_STATE_UNTRACKED
        }
        ct => ct_state_bit(ct.as_ref().map(|ct| ct.state())),
    };
    // `nft_set_pktinfo_ipv6`.
    let transport =
        ipv6_transport(data, false).map(|(proto, offset, later_fragment)| nft_expr::Transport {
            proto,
            offset,
            later_fragment,
        });
    let (iif, iifname) = crate::iface::meta_of(ctx.net_ns_id, ctx.iface_in);
    let (oif, oifname) = crate::iface::meta_of(ctx.net_ns_id, ctx.iface_out);
    live.eval(
        chains,
        &Arrival {
            packet: nft_expr::Packet {
                data,
                nfproto: NFPROTO_IPV6,
                transport,
                iif,
                iifname,
                oif,
                oifname,
                ct_state,
            },
            tuple: None,
            iface_in: ctx.iface_in,
            iface_out: ctx.iface_out,
            ct_state: None,
        },
    )
}

/// Run the chains of the packet's hook whose priority is from `FIRST` to
/// `LAST`.
fn filter_between<const FIRST: i32, const LAST: i32>(ctx: &mut PktCtx<'_>) -> Verdict {
    filter_for(ctx, &(FIRST..=LAST))
}

/// All chains at the packet's hook.
fn filter_all(ctx: &mut PktCtx<'_>) -> Verdict {
    filter_between::<{ i32::MIN }, { i32::MAX }>(ctx)
}

pub fn filter_prerouting(ctx: &mut PktCtx<'_>) -> Verdict {
    filter_all(ctx)
}
pub fn filter_input(ctx: &mut PktCtx<'_>) -> Verdict {
    filter_all(ctx)
}
pub fn filter_forward(ctx: &mut PktCtx<'_>) -> Verdict {
    filter_all(ctx)
}
pub fn filter_output(ctx: &mut PktCtx<'_>) -> Verdict {
    filter_all(ctx)
}
pub fn filter_postrouting(ctx: &mut PktCtx<'_>) -> Verdict {
    filter_all(ctx)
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
    super::nf_register_hook(LocalIn, 0, filter_all);
    super::nf_register_hook(Forward, 0, filter_all);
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

/// `nft_do_chain`: the verdict of base chain `base`, following the jumps of
/// its rules into the regular chains of `table`. Jumps never lead in a circle
/// ([`Ruleset::jumps_end`]).
fn eval_base_chain(table: &Table, base: &Chain, at: &Arrival<'_>) -> Verdict {
    let mut packet = at.packet;
    let in_front = |place: BaseHook| !is_tracked(place.hook, place.priority);
    if packet.ct_state == CT_STATE_UNTRACKED && base.base.is_some_and(in_front) {
        packet.ct_state = ct_state_bit(None);
    }
    let mut regs = nft_expr::Regs::default();
    // The rule to go on with in each chain a jump left.
    let mut stack: [(&Chain, usize); JUMP_STACK] = [(base, 0); JUMP_STACK];
    let mut depth = 0;
    let (mut chain, mut next) = (base, 0);
    loop {
        // The end of a chain is a return from it.
        let mut reached = nft_expr::Verdict::Return;
        while let Some(rule) = chain.rules.get(next) {
            next += 1;
            if rule.handle == 0 {
                let matches = at.tuple.as_ref().is_some_and(|tuple| {
                    rule.m
                        .matches(tuple, at.iface_in, at.iface_out, at.ct_state)
                });
                if matches {
                    return rule.verdict;
                }
                continue;
            }
            match nft_expr::eval(&rule.exprs, &mut regs, &packet, &table.sets) {
                nft_expr::Verdict::Continue | nft_expr::Verdict::Break => {}
                verdict => {
                    reached = verdict;
                    break;
                }
            }
        }
        match reached {
            nft_expr::Verdict::Accept => return Verdict::Accept,
            nft_expr::Verdict::Drop => return Verdict::Drop,
            nft_expr::Verdict::Jump {
                chain: handle,
                goto,
            } => {
                let Some(index) = table.chain_index(handle) else {
                    return Verdict::Drop;
                };
                if !goto {
                    if depth == JUMP_STACK {
                        return Verdict::Drop;
                    }
                    stack[depth] = (chain, next);
                    depth += 1;
                }
                chain = &table.chains[index];
                next = 0;
            }
            nft_expr::Verdict::Return | nft_expr::Verdict::Continue | nft_expr::Verdict::Break => {
                if depth == 0 {
                    return base.policy;
                }
                depth -= 1;
                (chain, next) = stack[depth];
            }
        }
    }
}
