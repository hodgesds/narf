// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md (`net/core/fib_rules.c`,
// `net/ipv4/fib_rules.c`, `net/ipv6/fib6_rules.c`).

//! Policy rules: which routing table a packet is looked up in, by where it
//! comes from and goes to, its mark, its user, its protocol and ports.
//!
//! A namespace has one list for each address family, which is kept beside its
//! routes and under their lock, so a lookup takes no other. Until a request
//! changes the list, a lookup reads the tables of the default rules without a
//! look at any rule (`fib_has_custom_rules`).

use alloc::string::String;
use alloc::vec::Vec;
use core::cell::OnceCell;
use narf_lib::tcb_arena::TcbVec;

use narf_lib::errno::{EACCES, EEXIST, EINVAL, ENETUNREACH, ENOENT, ENOMEM};

use crate::obj_memory::ObjMemory;
use crate::prefix_trie::mask;

/// `FR_ACT_*`: what a rule does with the packets it is for.
pub const ACT_TO_TABLE: u8 = 1;
pub const ACT_GOTO: u8 = 2;
pub const ACT_NOP: u8 = 3;
pub const ACT_BLACKHOLE: u8 = 6;
pub const ACT_UNREACHABLE: u8 = 7;
pub const ACT_PROHIBIT: u8 = 8;

/// `FIB_RULE_*` in `fib_rule_hdr.flags`.
pub(crate) const RULE_INVERT: u32 = 0x2;
pub(crate) const RULE_UNRESOLVED: u32 = 0x4;
pub(crate) const RULE_IIF_DETACHED: u32 = 0x8;
pub(crate) const RULE_OIF_DETACHED: u32 = 0x10;
pub(crate) const RULE_FIND_SADDR: u32 = 0x1_0000;

/// `RTPROT_KERNEL`.
const PROTO_KERNEL: u8 = 2;

/// `INET_DSCP_MASK`: the type of service without its two ECN bits.
pub(crate) const DSCP_MASK: u8 = 0xfc;

/// The device that packets of this host come in from (`LOOPBACK_IFINDEX` in
/// `flowi_iif`).
pub(crate) const THIS_HOST: &str = "lo";

/// The ports a rule is for (`struct fib_rule_port_range` and its mask).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Ports {
    /// 0 is no range.
    pub start: u16,
    pub end: u16,
    /// 0 for a range of more than one port.
    pub mask: u16,
}

impl Ports {
    /// `fib_rule_port_range_set`.
    pub(crate) fn is_set(&self) -> bool {
        self.start != 0 && self.end != 0
    }

    /// `fib_rule_port_match`.
    fn matches(&self, port: u16) -> bool {
        if self.mask != 0 {
            return (self.start ^ port) & self.mask == 0;
        }
        !self.is_set() || (self.start..=self.end).contains(&port)
    }
}

/// One policy rule (`struct fib_rule` with `fib4_rule` or `fib6_rule`).
/// Addresses are [`crate::prefix_trie`] keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FibRule {
    pub priority: u32,
    /// `ACT_*`.
    pub action: u8,
    pub table: u32,
    /// For [`ACT_GOTO`], the priority of the rule to go on with.
    pub target: u32,
    /// `FIB_RULE_INVERT`, `FIB_RULE_FIND_SADDR`.
    pub flags: u32,
    pub mark: u32,
    pub mask: u32,
    /// The names of the devices as programs see them (`iifname`, `oifname`); empty
    /// is any device. The rule is for the device of the namespace that has the name
    /// now, so it follows no device that is renamed or moves away
    /// (`attach_rules`, `detach_rules`).
    pub iif: String,
    pub oif: String,
    pub src: u128,
    pub src_len: u8,
    pub dst: u128,
    pub dst_len: u8,
    /// The upper six bits of the type of service, where they are in the header.
    pub dscp: u8,
    /// The bits of it that count; 0 where the rule is for any.
    pub dscp_mask: u8,
    /// `dscp_full`: FRA_DSCP gave it, not `fib_rule_hdr.tos`.
    pub dscp_full: bool,
    /// The flow label of IPv6, 20 bits.
    pub label: u32,
    pub label_mask: u32,
    /// FRA_TUN_ID, in network byte order as it was given.
    pub tun_id: [u8; 8],
    /// The first and the last user, as the kernel numbers them.
    pub uids: Option<(u32, u32)>,
    pub ip_proto: u8,
    pub sport: Ports,
    pub dport: Ports,
    /// FRA_SUPPRESS_PREFIXLEN: a route to a prefix no longer than this is left
    /// out, and the next rule asked.
    pub suppress_prefixlen: Option<u32>,
    /// FRA_SUPPRESS_IFGROUP: the same for a route out of a device of this group.
    pub suppress_ifgroup: Option<u32>,
    /// `RTPROT_*`: who added the rule.
    pub protocol: u8,
}

impl Default for FibRule {
    /// The rule for all packets that asks table 0.
    fn default() -> Self {
        Self {
            priority: 0,
            action: ACT_TO_TABLE,
            table: 0,
            target: 0,
            flags: 0,
            mark: 0,
            mask: 0,
            iif: String::new(),
            oif: String::new(),
            src: 0,
            src_len: 0,
            dst: 0,
            dst_len: 0,
            dscp: 0,
            dscp_mask: 0,
            dscp_full: false,
            label: 0,
            label_mask: 0,
            tun_id: [0; 8],
            uids: None,
            ip_proto: 0,
            sport: Ports::default(),
            dport: Ports::default(),
            suppress_prefixlen: None,
            suppress_ifgroup: None,
            protocol: 0,
        }
    }
}

/// What the rules ask of a packet (`struct flowi_common` and the ports).
#[derive(Clone, Copy, Debug)]
pub(crate) struct RuleFlow<'a> {
    pub(crate) net_ns_id: u64,
    /// The devices, by the kernel's own names for them.
    pub(crate) iif: &'a str,
    /// Empty when the sender named none.
    pub(crate) oif: &'a str,
    pub(crate) mark: u32,
    pub(crate) uid: u32,
    pub(crate) tos: u8,
    pub(crate) label: u32,
    pub(crate) proto: u8,
    pub(crate) sport: u16,
    pub(crate) dport: u16,
    pub(crate) src: u128,
    pub(crate) dst: u128,
    /// IPv6 only: a packet without a source yet is not compared by it
    /// (`RT6_LOOKUP_F_HAS_SADDR`).
    pub(crate) sourceless: bool,
}

/// The names that programs see for the devices of a flow, each looked up for the
/// first rule that asks for it.
#[derive(Default)]
struct Names {
    iif: OnceCell<[u8; 16]>,
    oif: OnceCell<[u8; 16]>,
}

/// Whether `rule` names the device `key` of namespace `net_ns_id`, or any.
fn names_device(rule: &str, known: &OnceCell<[u8; 16]>, net_ns_id: u64, key: &str) -> bool {
    use crate::iface::meta_of;
    use crate::nft_expr::ifname;
    rule.is_empty() || ifname(rule) == *known.get_or_init(|| meta_of(net_ns_id, key).1)
}

impl FibRule {
    /// `fib_rule_match` with `fib4_rule_match` or `fib6_rule_match`.
    fn matches(&self, flow: &RuleFlow<'_>, names: &Names) -> bool {
        self.selects(flow, names) != (self.flags & RULE_INVERT != 0)
    }

    fn selects(&self, flow: &RuleFlow<'_>, names: &Names) -> bool {
        let source = if flow.sourceless && self.src_len != 0 {
            self.flags & RULE_FIND_SADDR != 0
        } else {
            self.has_source(flow.src)
        };
        (self.mark ^ flow.mark) & self.mask == 0
            && names_device(&self.iif, &names.iif, flow.net_ns_id, flow.iif)
            && names_device(&self.oif, &names.oif, flow.net_ns_id, flow.oif)
            // No tunnel here keeps its key beside the packet, so every packet
            // has key 0.
            && self.tun_id == [0; 8]
            && self
                .uids
                .is_none_or(|(first, last)| (first..=last).contains(&flow.uid))
            && (flow.dst ^ self.dst) & mask(self.dst_len) == 0
            && source
            && (self.dscp ^ flow.tos) & self.dscp_mask == 0
            && (self.label ^ flow.label) & self.label_mask == 0
            && (self.ip_proto == 0 || self.ip_proto == flow.proto)
            && self.sport.matches(flow.sport)
            && self.dport.matches(flow.dport)
    }

    /// `fib4_rule_suppress`, `fib6_rule_suppress`: whether a route to a prefix of
    /// `len` bits out of `iface`, empty for none, is left out.
    pub(crate) fn suppresses(&self, len: u8, iface: &str) -> bool {
        self.suppress_prefixlen
            .is_some_and(|most| u32::from(len) <= most)
            || self.suppress_ifgroup.is_some_and(|group| {
                !iface.is_empty() && crate::iface::group_of(iface) == Some(group)
            })
    }

    /// `FIB_RULE_FIND_SADDR` in a rule for some sources: a packet without one
    /// takes a route of its table only if the source it then gets is one of them.
    pub(crate) fn finds_source(&self) -> bool {
        self.flags & RULE_FIND_SADDR != 0 && self.src_len != 0
    }

    pub(crate) fn has_source(&self, src: u128) -> bool {
        (src ^ self.src) & mask(self.src_len) == 0
    }

    /// `rule_exists`: whether there is no need of `new` beside this one. What a
    /// goto leads to, and the flags, do not count.
    fn serves_as(&self, new: &FibRule) -> bool {
        self.action == new.action
            && self.table == new.table
            && self.priority == new.priority
            && self.iif == new.iif
            && self.oif == new.oif
            && self.mark == new.mark
            && self.mask == new.mask
            && self.suppress_ifgroup == new.suppress_ifgroup
            && self.suppress_prefixlen == new.suppress_prefixlen
            && self.tun_id == new.tun_id
            && self.uids == new.uids
            && self.ip_proto == new.ip_proto
            && self.protocol == new.protocol
            && self.sport == new.sport
            && self.dport == new.dport
            && self.compare(new)
    }

    /// `rule_find`: whether this is a rule that the request `asked` names. What
    /// the request leaves out is any.
    fn is_named_by(&self, asked: &FibRule, by_priority: bool) -> bool {
        let ports = |asked: &Ports, own: &Ports| {
            (!asked.is_set() || (asked.start, asked.end) == (own.start, own.end))
                && (asked.mask == 0 || asked.mask == own.mask)
        };
        (asked.action == 0 || self.action == asked.action)
            && (asked.table == 0 || self.table == asked.table)
            && (!by_priority || self.priority == asked.priority)
            && (asked.iif.is_empty() || self.iif == asked.iif)
            && (asked.oif.is_empty() || self.oif == asked.oif)
            && (asked.mark == 0 || self.mark == asked.mark)
            && (asked.mask == 0 || self.mask == asked.mask)
            && (asked.suppress_ifgroup.is_none() || self.suppress_ifgroup == asked.suppress_ifgroup)
            && (asked.suppress_prefixlen.is_none()
                || self.suppress_prefixlen == asked.suppress_prefixlen)
            && (asked.tun_id == [0; 8] || self.tun_id == asked.tun_id)
            && (asked.uids.is_none() || self.uids == asked.uids)
            && (asked.ip_proto == 0 || self.ip_proto == asked.ip_proto)
            && (asked.protocol == 0 || self.protocol == asked.protocol)
            && ports(&asked.sport, &self.sport)
            && ports(&asked.dport, &self.dport)
            && self.compare(asked)
    }

    /// `fib4_rule_compare`, `fib6_rule_compare`: whether the addresses, the type
    /// of service and the flow label are those that `asked` has; one it has not
    /// is any.
    fn compare(&self, asked: &FibRule) -> bool {
        let dscp = if asked.dscp_full {
            self.dscp_full
                && self.dscp == asked.dscp
                && (asked.dscp_mask == DSCP_MASK || self.dscp_mask == asked.dscp_mask)
        } else {
            asked.dscp == 0 || (!self.dscp_full && self.dscp == asked.dscp)
        };
        dscp && (asked.src_len == 0 || (self.src_len, self.src) == (asked.src_len, asked.src))
            && (asked.dst_len == 0 || (self.dst_len, self.dst) == (asked.dst_len, asked.dst))
            && (asked.label_mask == 0
                || (self.label, self.label_mask) == (asked.label, asked.label_mask))
    }
}

/// `fib_default_rule_add` for each of `defaults`.
fn default_rules(defaults: &[(u32, u32)]) -> Vec<FibRule> {
    let rule = |&(priority, table): &(u32, u32)| FibRule {
        priority,
        table,
        protocol: PROTO_KERNEL,
        ..FibRule::default()
    };
    defaults.iter().map(rule).collect()
}

/// A rule for a listing.
#[derive(Clone, Debug)]
pub(crate) struct Shown {
    pub(crate) rule: FibRule,
    /// The place behind it ([`RuleSet::list_from`]).
    pub(crate) behind: (u32, usize),
    /// There is a rule with the priority that it sends to.
    pub(crate) followed: bool,
}

/// A rule as the list keeps it.
#[derive(Clone, Debug)]
struct Held {
    rule: FibRule,
    /// `fib_nl2rule` allocates with GFP_KERNEL_ACCOUNT. Empty for a default rule.
    _memory: ObjMemory,
}

impl From<FibRule> for Held {
    fn from(rule: FibRule) -> Self {
        Self {
            rule,
            _memory: ObjMemory::default(),
        }
    }
}

fn default_held(defaults: &[(u32, u32)]) -> TcbVec<Held> {
    default_rules(defaults)
        .into_iter()
        .map(Held::from)
        .collect()
}

/// Memory for one rule more, asked for by the current task (`ENOMEM`).
pub(crate) fn rule_memory() -> Result<ObjMemory, i32> {
    ObjMemory::take(size_of::<Held>(), ENOMEM as i32)
}

/// The rules of a namespace for one address family (`struct fib_rules_ops`).
#[derive(Clone, Debug)]
pub(crate) struct RuleSet {
    /// The priorities and tables of `fib_default_rules_init`.
    defaults: &'static [(u32, u32)],
    /// By priority; `None` while they are the default ones.
    held: Option<TcbVec<Held>>,
}

impl RuleSet {
    pub(crate) const fn new(defaults: &'static [(u32, u32)]) -> Self {
        Self {
            defaults,
            held: None,
        }
    }

    /// Every rule in its order.
    #[cfg(any(test, feature = "kernel-test"))]
    pub(crate) fn list(&self) -> Vec<FibRule> {
        match &self.held {
            Some(rules) => rules.iter().map(|held| held.rule.clone()).collect(),
            None => default_rules(self.defaults),
        }
    }

    /// The next few rules from `(priority, number)` on, the number among those
    /// with that priority (`dump_rules`). None are left when it gives none.
    pub(crate) fn list_from(&self, (priority, number): (u32, usize)) -> Vec<Shown> {
        const TAKEN: usize = 32;
        let defaults: TcbVec<Held>;
        let rules = match &self.held {
            Some(rules) => rules,
            None => {
                defaults = default_held(self.defaults);
                &defaults
            }
        };
        let first_of = |priority: u32| rules.partition_point(|held| held.rule.priority < priority);
        // When rules of `priority` went out, it goes on with those behind them.
        let end = rules.partition_point(|held| held.rule.priority <= priority);
        let from = end.min(first_of(priority) + number);
        let shown = |(at, held): (usize, &Held)| {
            let target = held.rule.target;
            let to = rules.get(first_of(target));
            Shown {
                rule: held.rule.clone(),
                behind: (held.rule.priority, at + 1 - first_of(held.rule.priority)),
                followed: to.is_some_and(|to| to.rule.priority == target),
            }
        };
        rules
            .iter()
            .enumerate()
            .skip(from)
            .take(TAKEN)
            .map(shown)
            .collect()
    }

    /// Whether they are other than the default ones.
    pub(crate) fn is_changed(&self) -> bool {
        self.held.is_some()
    }

    /// The tables that rules lead to, by their number; none while the rules are the
    /// default ones.
    pub(crate) fn named_tables(&self) -> Vec<u32> {
        let rules = self.held.as_deref().unwrap_or(&[]);
        let to_table = rules
            .iter()
            .map(|held| &held.rule)
            .filter(|rule| rule.action == ACT_TO_TABLE);
        let mut named: Vec<u32> = to_table.map(|rule| rule.table).collect();
        named.sort_unstable();
        named
    }

    /// How many rules there are besides the default ones.
    pub(crate) fn len(&self) -> usize {
        let held = self.held.as_ref().map_or(0, |rules| rules.len());
        held.saturating_sub(self.defaults.len())
    }

    /// Forget the list if it holds the default rules again.
    fn settle(&mut self) {
        let defaults = self.defaults;
        self.held = self.held.take().filter(|rules| {
            rules.len() != defaults.len()
                || !rules
                    .iter()
                    .map(|held| &held.rule)
                    .eq(&default_rules(defaults))
        });
    }

    /// `fib_newrule`: add `rule` behind those of its priority; without a
    /// `priority`, ahead of all but the first (`fib_default_rule_pref`).
    /// `EEXIST` when `exclusive` (NLM_F_EXCL) and there is one just like it.
    /// `memory` is that of the rule ([`rule_memory`]).
    pub(crate) fn insert(
        &mut self,
        rule: FibRule,
        priority: Option<u32>,
        exclusive: bool,
        msg: &mut Option<&'static str>,
        memory: ObjMemory,
    ) -> Result<FibRule, i32> {
        let defaults = self.defaults;
        let rules = self.held.get_or_insert_with(|| default_held(defaults));
        let second = rules.get(1).map_or(0, |held| held.rule.priority);
        let priority = priority.unwrap_or(second.saturating_sub(1));
        let rule = FibRule { priority, ..rule };
        let refused = if rule.action == ACT_GOTO && rule.target <= priority {
            *msg = Some("Backward goto not supported");
            Some(EINVAL as i32)
        } else if exclusive && rules.iter().any(|held| held.rule.serves_as(&rule)) {
            Some(EEXIST as i32)
        } else {
            None
        };
        if let Some(errno) = refused {
            self.settle();
            return Err(errno);
        }
        let at = rules.partition_point(|held| held.rule.priority <= priority);
        let held = Held {
            rule: rule.clone(),
            _memory: memory,
        };
        rules.insert(at, held);
        Ok(rule)
    }

    /// `fib_delrule`: remove the first rule that `asked` names, by its priority
    /// only with `by_priority`.
    pub(crate) fn remove(&mut self, asked: &FibRule, by_priority: bool) -> Result<FibRule, i32> {
        let defaults = self.defaults;
        let rules = self.held.get_or_insert_with(|| default_held(defaults));
        let found = rules
            .iter()
            .position(|held| held.rule.is_named_by(asked, by_priority));
        let gone = found.map(|at| rules.remove(at).rule);
        self.settle();
        gone.ok_or(ENOENT as i32)
    }

    /// Whether some rule has priority `target`: one that goes there is followed
    /// (`rule->ctarget`).
    pub(crate) fn has_priority(&self, target: u32) -> bool {
        match &self.held {
            Some(rules) => rules.iter().any(|held| held.rule.priority == target),
            None => self
                .defaults
                .iter()
                .any(|(priority, _)| *priority == target),
        }
    }

    /// `fib_rules_lookup`: the answer of the first table, in the order of the
    /// rules that `flow` matches, that has one. `table` is given the number and
    /// the rule, and answers `None` to leave it to the next rule. The errno is
    /// that of the action of a rule.
    pub(crate) fn lookup<'f, T>(
        &self,
        flow: impl FnOnce() -> RuleFlow<'f>,
        mut table: impl FnMut(u32, Option<&FibRule>) -> Option<Result<T, i32>>,
    ) -> Option<Result<T, i32>> {
        let Some(rules) = &self.held else {
            return self.defaults.iter().find_map(|(_, id)| table(*id, None));
        };
        let flow = flow();
        let names = Names::default();
        let mut at = 0;
        while let Some(Held { rule, .. }) = rules.get(at) {
            at += 1;
            if !rule.matches(&flow, &names) {
                continue;
            }
            let answer = match rule.action {
                ACT_TO_TABLE => table(rule.table, Some(rule)),
                ACT_GOTO => {
                    // A target is always further on.
                    let target = rules.partition_point(|r| r.rule.priority < rule.target);
                    if rules
                        .get(target)
                        .is_some_and(|r| r.rule.priority == rule.target)
                    {
                        at = target.max(at);
                    }
                    None
                }
                ACT_NOP => None,
                ACT_UNREACHABLE => Some(Err(ENETUNREACH as i32)),
                ACT_PROHIBIT => Some(Err(EACCES as i32)),
                _ => Some(Err(EINVAL as i32)),
            };
            if answer.is_some() {
                return answer;
            }
        }
        None
    }

    /// Give the set `n` rules besides the default ones.
    #[cfg(any(test, feature = "kernel-test"))]
    pub(crate) fn fill_for_test(&mut self, n: usize) {
        let mut rules = default_held(self.defaults);
        rules.extend((0..n as u32).map(|n| {
            Held::from(FibRule {
                priority: 40_000 + n,
                mark: 1,
                mask: u32::MAX,
                ..FibRule::default()
            })
        }));
        self.held = Some(rules);
    }
}
