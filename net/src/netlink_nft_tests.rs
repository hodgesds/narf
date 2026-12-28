// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! nf_tables from the netlink bytes a program sends to the verdict on a
//! packet, each test in a network namespace of its own.

use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};
use narf_lib::mutex::{SharedMutex, SharedMutexGuard};
use narf_lib::sync::SharedRegistryLock;

use crate::netfilter::{
    conntrack, filter, namespace, HookPoint, NetfilterAdminHandle, NetfilterRights, PktCtx,
    Verdict, NFPROTO_INET, NFPROTO_IPV4, NFPROTO_IPV6, NFPROTO_UNSPEC,
};
use crate::netlink_dump::{messages, Dump, NoSocket, GOODSIZE};
use crate::netlink_netfilter::{
    answer, build_replies_authorized, frame, push_attr, push_string_attr, Alone, Answer, Sender,
    NFNL_SUBSYS_NFTABLES, NLMSG_DONE, NLM_F_ACK, NLM_F_APPEND, NLM_F_CREATE, NLM_F_DUMP,
    NLM_F_ECHO, NLM_F_EXCL, NLM_F_MULTI, NLM_F_NONREC, NLM_F_REPLACE, NLM_F_REQUEST,
};
use crate::netlink_nft::*;
use crate::nft_expr::Expr;

const APPEND: u16 = NLM_F_CREATE | NLM_F_APPEND;
const BATCH_BEGIN: u16 = 0x10;
const BATCH_END: u16 = 0x11;

/// Attributes one after another.
#[derive(Clone, Default)]
pub(crate) struct Attrs(pub(crate) Vec<u8>);

impl Attrs {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn raw(mut self, kind: usize, value: &[u8]) -> Self {
        push_attr(&mut self.0, kind as u16, value);
        self
    }

    pub(crate) fn str(mut self, kind: usize, value: &str) -> Self {
        push_string_attr(&mut self.0, kind as u16, value);
        self
    }

    pub(crate) fn num(self, kind: usize, value: u32) -> Self {
        self.raw(kind, &value.to_be_bytes())
    }

    fn num64(self, kind: usize, value: u64) -> Self {
        self.raw(kind, &value.to_be_bytes())
    }

    pub(crate) fn nest(self, kind: usize, value: Attrs) -> Self {
        // `NLA_F_NESTED`, which programs set and the kernel does not ask for.
        self.raw(kind | (1 << 15), &value.0)
    }

    /// `NFTA_DATA_VALUE` in attribute `kind`.
    fn value(self, kind: usize, value: &[u8]) -> Self {
        self.nest(kind, Attrs::new().raw(NFTA_DATA_VALUE, value))
    }

    /// `NFTA_DATA_VERDICT` in attribute `kind`.
    fn verdict(self, kind: usize, code: i32, chain: Option<&str>) -> Self {
        let mut verdict = Attrs::new().num(NFTA_VERDICT_CODE, code as u32);
        if let Some(chain) = chain {
            verdict = verdict.str(NFTA_VERDICT_CHAIN, chain);
        }
        self.nest(kind, Attrs::new().nest(NFTA_DATA_VERDICT, verdict))
    }
}

/// One expression.
fn expr(name: &str, data: Attrs) -> Attrs {
    Attrs::new()
        .str(NFTA_EXPR_NAME, name)
        .nest(NFTA_EXPR_DATA, data)
}

fn load(base: u32, offset: u32, len: u32) -> Attrs {
    let data = Attrs::new().num(1, 1).num(2, base).num(3, offset);
    expr("payload", data.num(4, len))
}

fn meta(key: u32) -> Attrs {
    expr("meta", Attrs::new().num(2, key).num(1, 1))
}

fn ct_state() -> Attrs {
    expr("ct", Attrs::new().num(2, 0).num(1, 1))
}

fn cmp(op: u32, value: &[u8]) -> Attrs {
    expr("cmp", Attrs::new().num(1, 1).num(2, op).value(3, value))
}

fn mask(value: &[u8]) -> Attrs {
    let data = Attrs::new().num(1, 1).num(2, 1).num(3, value.len() as u32);
    let zero = alloc::vec![0; value.len()];
    expr("bitwise", data.value(4, value).value(5, &zero))
}

fn lookup(set: &str, id: u32) -> Attrs {
    expr("lookup", Attrs::new().str(1, set).num(2, 1).num(4, id))
}

fn verdict(code: i32) -> Attrs {
    expr("immediate", Attrs::new().num(1, 0).verdict(2, code, None))
}

fn jump(chain: &str) -> Attrs {
    let data = Attrs::new().num(1, 0).verdict(2, NFT_JUMP, Some(chain));
    expr("immediate", data)
}

/// `NFT_MSG_NEWTABLE` and friends for table "t".
pub(crate) fn table() -> Attrs {
    Attrs::new().str(NFTA_TABLE_NAME, "t")
}

/// `NFT_MSG_NEWCHAIN` attributes in table "t".
fn chain(name: &str, hook: Option<(u32, i32)>, policy: Option<i32>) -> Attrs {
    let mut attrs = Attrs::new()
        .str(NFTA_CHAIN_TABLE, "t")
        .str(NFTA_CHAIN_NAME, name);
    if let Some((num, priority)) = hook {
        let hook = Attrs::new()
            .num(NFTA_HOOK_HOOKNUM, num)
            .num(NFTA_HOOK_PRIORITY, priority as u32);
        attrs = attrs.nest(NFTA_CHAIN_HOOK, hook);
    }
    if let Some(policy) = policy {
        attrs = attrs.num(NFTA_CHAIN_POLICY, policy as u32);
    }
    attrs
}

/// `NFT_MSG_NEWRULE` attributes for a chain of table "t".
fn rule(chain: &str, exprs: &[Attrs]) -> Attrs {
    let mut list = Attrs::new();
    for expr in exprs {
        list = list.nest(NFTA_LIST_ELEM, expr.clone());
    }
    Attrs::new()
        .str(NFTA_RULE_TABLE, "t")
        .str(NFTA_RULE_CHAIN, chain)
        .nest(NFTA_RULE_EXPRESSIONS, list)
}

/// `NFT_MSG_NEWSET` attributes in table "t".
fn set(name: &str, id: u32, flags: u32, key_len: u32) -> Attrs {
    Attrs::new()
        .str(NFTA_SET_TABLE, "t")
        .str(NFTA_SET_NAME, name)
        .num(NFTA_SET_FLAGS, flags)
        .num(NFTA_SET_KEY_TYPE, 13)
        .num(NFTA_SET_KEY_LEN, key_len)
        .num(NFTA_SET_ID, id)
}

/// `NFT_MSG_NEWSETELEM` attributes in table "t".
fn elements(name: &str, id: u32, list: &[Attrs]) -> Attrs {
    let mut nested = Attrs::new();
    for element in list {
        nested = nested.nest(NFTA_LIST_ELEM, element.clone());
    }
    Attrs::new()
        .str(NFTA_SET_ELEM_LIST_TABLE, "t")
        .str(NFTA_SET_ELEM_LIST_SET, name)
        .num(NFTA_SET_ELEM_LIST_SET_ID, id)
        .nest(NFTA_SET_ELEM_LIST_ELEMENTS, nested)
}

fn element(key: &[u8]) -> Attrs {
    Attrs::new().value(NFTA_SET_ELEM_KEY, key)
}

/// Where a range that begins at another element ends, itself not included.
fn range_end(key: &[u8]) -> Attrs {
    Attrs::new()
        .num(NFTA_SET_ELEM_FLAGS, NFT_SET_ELEM_INTERVAL_END)
        .value(NFTA_SET_ELEM_KEY, key)
}

/// One nf_tables message with sequence number `seq`.
pub(crate) fn message(kind: u16, flags: u16, family: u8, seq: u32, attrs: &Attrs) -> Vec<u8> {
    let mut body = alloc::vec![family, 0, 0, 0];
    body.extend_from_slice(&attrs.0);
    frame(
        (NFNL_SUBSYS_NFTABLES << 8) | kind,
        NLM_F_REQUEST | flags,
        seq,
        &body,
    )
}

/// `messages` between the begin and the end of a batch.
pub(crate) fn batch(messages: &[Vec<u8>]) -> Vec<u8> {
    let mark = |kind: u16| frame(kind, NLM_F_REQUEST, 0, &[0, 0, 0, 10]);
    let mut datagram = mark(BATCH_BEGIN);
    datagram.extend(messages.concat());
    datagram.extend(mark(BATCH_END));
    datagram
}

/// Sequence number and error of each answer to `datagram`; an answer that is
/// neither an error nor an acknowledgement has none.
pub(crate) fn errors(replies: &[Vec<u8>]) -> Vec<(u32, i32)> {
    let word = |reply: &Vec<u8>, at: usize| {
        let bytes = reply.get(at..at + 4).and_then(|raw| raw.try_into().ok());
        u32::from_ne_bytes(bytes.unwrap_or([0; 4]))
    };
    replies
        .iter()
        .filter(|reply| reply.get(4..6) == Some(&2u16.to_ne_bytes()[..]))
        .map(|reply| (word(reply, 8), -(word(reply, 16) as i32)))
        .collect()
}

/// Requests against the ruleset of one test's own namespace.
struct Nft {
    ns: u64,
    family: u8,
    admin: NetfilterAdminHandle,
}

impl Drop for Nft {
    fn drop(&mut self) {
        namespace::remove(self.ns);
    }
}

impl Nft {
    fn new(ns: u64) -> Self {
        namespace::remove(ns);
        Self {
            ns,
            family: NFPROTO_IPV4,
            admin: NetfilterAdminHandle::mint(ns, NetfilterRights::ALL),
        }
    }

    fn raw(&self, datagram: &[u8]) -> Vec<Vec<u8>> {
        build_replies_authorized(self.ns, datagram, Some(&self.admin))
    }

    /// Send `messages` in one batch; the answers with an error.
    fn send(&self, messages: &[(u16, u16, Attrs)]) -> Vec<(u32, i32)> {
        let messages: Vec<Vec<u8>> = messages
            .iter()
            .enumerate()
            .map(|(seq, (kind, flags, attrs))| {
                message(*kind, *flags, self.family, seq as u32 + 1, attrs)
            })
            .collect();
        errors(&self.raw(&batch(&messages)))
    }

    /// Send one message in a batch of its own; its errno.
    fn call(&self, kind: u16, flags: u16, attrs: &Attrs) -> i32 {
        let request = message(kind, NLM_F_ACK | flags, self.family, 1, attrs);
        let errors = errors(&self.raw(&batch(&[request])));
        errors.last().map_or(-1, |(_, errno)| *errno)
    }

    /// The messages of a dump, `NLMSG_DONE` taken off.
    fn dump(&self, kind: u16, attrs: &Attrs) -> Vec<Vec<u8>> {
        let request = message(kind, NLM_F_DUMP | NLM_F_ACK, self.family, 1, attrs);
        let mut replies = self.raw(&request);
        let done = replies.pop();
        if done.is_none_or(|done| done.get(4..6) != Some(&NLMSG_DONE.to_ne_bytes()[..])) {
            replies.clear();
        }
        replies
    }

    /// The verdict of the rules at `hook` on a packet.
    fn eval(&self, hook: HookPoint, packet: &[u8]) -> Verdict {
        let ctx = if packet[0] >> 4 == 6 {
            PktCtx::new_ipv6_ref(hook, "", "", packet)
        } else {
            PktCtx::new_ipv4_ref(hook, "", "", packet)
        };
        let mut ctx = ctx.with_net_ns(self.ns);
        let _ = conntrack::conntrack_in(&mut ctx);
        match hook {
            HookPoint::PreRouting => filter::filter_prerouting(&mut ctx),
            HookPoint::LocalIn => filter::filter_input(&mut ctx),
            HookPoint::Forward => filter::filter_forward(&mut ctx),
            HookPoint::LocalOut => filter::filter_output(&mut ctx),
            HookPoint::PostRouting => filter::filter_postrouting(&mut ctx),
        }
    }

    /// Table "t" with base chain "in" at the input hook, which accepts.
    fn with_input(ns: u64) -> Self {
        let nft = Self::new(ns);
        nft.send(&[
            (NFT_MSG_NEWTABLE, NLM_F_CREATE, table()),
            (
                NFT_MSG_NEWCHAIN,
                NLM_F_CREATE,
                chain("in", Some((1, 0)), None),
            ),
        ]);
        nft
    }

    /// `(generation, tables, chains, rules, sets)`.
    fn state(&self) -> (u32, usize, usize, usize, usize) {
        let (generation, ruleset) = namespace::get(self.ns).filter.fork();
        let tables = ruleset.tables();
        let chains = tables.iter().flat_map(|table| &table.chains);
        (
            generation,
            tables.len(),
            chains.clone().count(),
            chains.map(|chain| chain.rules.len()).sum(),
            tables.iter().map(|table| table.sets.len()).sum(),
        )
    }
}

/// A TCP packet to port `dport`.
fn tcp(dport: u16) -> Vec<u8> {
    let mut packet = alloc::vec![0u8; 40];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&40u16.to_be_bytes());
    packet[8] = 64;
    packet[9] = 6;
    packet[12..16].copy_from_slice(&[10, 0, 0, 1]);
    packet[16..20].copy_from_slice(&[10, 0, 0, 2]);
    packet[20..22].copy_from_slice(&40_000u16.to_be_bytes());
    packet[22..24].copy_from_slice(&dport.to_be_bytes());
    packet[32] = 0x50;
    packet[33] = 0x02;
    packet
}

/// An IPv6 packet from fd00::1 to fd00::2.
fn ipv6(next_header: u8, body: &[u8]) -> Vec<u8> {
    let mut packet = alloc::vec![0u8; 40];
    packet[0] = 0x60;
    packet[4..6].copy_from_slice(&(body.len() as u16).to_be_bytes());
    packet[6] = next_header;
    packet[7] = 64;
    (packet[8], packet[23]) = (0xfd, 1);
    (packet[24], packet[39]) = (0xfd, 2);
    packet.extend_from_slice(body);
    packet
}

/// Give namespace `ns` a table of `family` with one chain, at hook `num`,
/// that drops every packet.
pub(crate) fn drop_all(ns: u64, family: u8, num: u32) -> bool {
    let request = batch(&[
        message(NFT_MSG_NEWTABLE, NLM_F_CREATE, family, 1, &table()),
        message(
            NFT_MSG_NEWCHAIN,
            NLM_F_CREATE,
            family,
            2,
            &chain("all", Some((num, 0)), Some(NF_DROP)),
        ),
    ]);
    let admin = NetfilterAdminHandle::for_request(ns);
    build_replies_authorized(ns, &request, Some(&admin)).is_empty()
}

/// Give namespace `ns` a table of family inet with a rule at the input hook that
/// reads `ct state`, so that its connections are tracked.
pub(crate) fn read_state(ns: u64) -> bool {
    let request = batch(&[
        message(NFT_MSG_NEWTABLE, NLM_F_CREATE, NFPROTO_INET, 1, &table()),
        message(
            NFT_MSG_NEWCHAIN,
            NLM_F_CREATE,
            NFPROTO_INET,
            2,
            &chain("in", Some((1, 0)), None),
        ),
        message(
            NFT_MSG_NEWRULE,
            APPEND,
            NFPROTO_INET,
            3,
            &rule("in", &[ct_state()]),
        ),
    ]);
    let admin = NetfilterAdminHandle::for_request(ns);
    build_replies_authorized(ns, &request, Some(&admin)).is_empty()
}

/// The value of attribute `kind` in a message or a nest.
fn attr(attrs: &[u8], kind: usize) -> Option<&[u8]> {
    let mut rest = attrs;
    while let [l0, l1, t0, t1, ..] = *rest {
        let len = usize::from(u16::from_ne_bytes([l0, l1]));
        if usize::from(u16::from_ne_bytes([t0, t1]) & 0x3fff) == kind {
            return rest.get(4..len);
        }
        rest = rest.get(len.next_multiple_of(4).max(4)..)?;
    }
    None
}

/// The entries of list `kind` in `message`, all of type `NFTA_LIST_ELEM`.
fn list_len(message: &[u8], kind: usize) -> usize {
    let mut rest = message.get(20..).and_then(|attrs| attr(attrs, kind));
    let mut entries = 0;
    while let Some([l0, l1, 1, 0, ..]) = rest {
        let len = usize::from(u16::from_ne_bytes([*l0, *l1]));
        rest = rest.and_then(|rest| rest.get(len.next_multiple_of(4).max(4)..));
        entries += 1;
    }
    entries
}

/// `nf_tables_addchain` / `nf_tables_updchain`: a base chain runs at the
/// hook and with the policy its creator gave it, whatever its name; a chain
/// without a hook runs only when jumped to.
fn nft_chain_hook_and_policy() -> TestResult {
    let nft = Nft::new(0x7566_7705);
    let packet = tcp(22);
    kt_assert_eq!(
        nft.call(NFT_MSG_NEWCHAIN, NLM_F_CREATE, &chain("fwd", None, None)),
        ENOENT
    );
    kt_assert_eq!(nft.call(NFT_MSG_NEWTABLE, NLM_F_CREATE, &table()), 0);
    let nat = chain("c", Some((1, 0)), None).str(NFTA_CHAIN_TYPE, "nat");
    let no_priority =
        chain("c", None, None).nest(NFTA_CHAIN_HOOK, Attrs::new().num(NFTA_HOOK_HOOKNUM, 1));
    let long_name = alloc::string::String::from_utf8(alloc::vec![b'c'; 256]).unwrap_or_default();
    let longest_name = &long_name[..255];
    for (attrs, errno) in [
        (chain("c", None, Some(NF_DROP)), EOPNOTSUPP),
        (chain("c", Some((1, 0)), Some(2)), EINVAL),
        (chain("c", Some((5, 0)), None), EOPNOTSUPP),
        (no_priority, ENOENT),
        (nat, ENOENT),
        // `NFT_CHAIN_MAXNAMELEN`.
        (chain(&long_name, None, None), ERANGE),
        (chain(longest_name, None, None), 0),
    ] {
        kt_assert_eq!(nft.call(NFT_MSG_NEWCHAIN, NLM_F_CREATE, &attrs), errno);
    }

    let forward = chain("fwd", Some((2, 0)), Some(NF_DROP));
    kt_assert_eq!(nft.call(NFT_MSG_NEWCHAIN, NLM_F_CREATE, &forward), 0);
    kt_assert_eq!(nft.eval(HookPoint::Forward, &packet), Verdict::Drop);
    kt_assert_eq!(nft.eval(HookPoint::LocalIn, &packet), Verdict::Accept);

    // A regular chain, even one named like a hook.
    let regular = chain("input", None, None);
    kt_assert_eq!(nft.call(NFT_MSG_NEWCHAIN, NLM_F_CREATE, &regular), 0);
    let drop = rule("input", &[verdict(NF_DROP)]);
    kt_assert_eq!(nft.call(NFT_MSG_NEWRULE, APPEND, &drop), 0);
    kt_assert_eq!(nft.eval(HookPoint::LocalIn, &packet), Verdict::Accept);

    // Updates: the policy changes, the place does not.
    for (attrs, errno) in [
        (chain("fwd", Some((2, 1)), None), EOPNOTSUPP),
        (chain("input", Some((1, 0)), None), EEXIST),
        (chain("input", None, Some(NF_DROP)), EOPNOTSUPP),
        (chain("fwd", None, None), 0),
    ] {
        kt_assert_eq!(nft.call(NFT_MSG_NEWCHAIN, NLM_F_CREATE, &attrs), errno);
    }
    kt_assert_eq!(nft.eval(HookPoint::Forward, &packet), Verdict::Drop);
    let accept = chain("fwd", None, Some(NF_ACCEPT));
    kt_assert_eq!(nft.call(NFT_MSG_NEWCHAIN, NLM_F_CREATE, &accept), 0);
    kt_assert_eq!(nft.eval(HookPoint::Forward, &packet), Verdict::Accept);

    // `nft rename chain`, by the handle that a listing gives.
    let listed = nft.dump(NFT_MSG_GETCHAIN, &Attrs::new());
    let handle = listed
        .iter()
        .filter(|reply| attr(&reply[20..], NFTA_CHAIN_NAME) == Some(&b"input\0"[..]))
        .find_map(|reply| attr(&reply[20..], NFTA_CHAIN_HANDLE))
        .unwrap_or(&[]);
    let renamed = chain("fwd", None, None).raw(NFTA_CHAIN_HANDLE, handle);
    kt_assert_eq!(nft.call(NFT_MSG_NEWCHAIN, 0, &renamed), EEXIST);
    let renamed = chain("other", None, None).raw(NFTA_CHAIN_HANDLE, handle);
    kt_assert_eq!(nft.call(NFT_MSG_NEWCHAIN, 0, &renamed), 0);
    let old = chain("input", None, None);
    kt_assert_eq!(nft.call(NFT_MSG_DELCHAIN, 0, &old), ENOENT);
    kt_assert_eq!(nft.call(NFT_MSG_DESTROYCHAIN, 0, &old), 0);
    kt_assert_eq!(
        nft.call(NFT_MSG_DELCHAIN, 0, &chain("other", None, None)),
        0
    );
    TestResult::Pass
}
kernel_test_in!("net/netlink_nft", nft_chain_hook_and_policy);

/// `nf_tables_newrule`: a rule goes where the message puts it, jumps lead to
/// regular chains, and what a rule refers to cannot be deleted. Base chains
/// of a hook run by priority.
fn nft_rule_places_and_jumps() -> TestResult {
    let nft = Nft::with_input(0x7566_7706);
    let packet = tcp(22);
    for name in ["a", "b"] {
        let attrs = chain(name, None, None);
        kt_assert_eq!(nft.call(NFT_MSG_NEWCHAIN, NLM_F_CREATE, &attrs), 0);
    }
    let add = |flags: u16, chain: &str, expr: Attrs| {
        nft.call(NFT_MSG_NEWRULE, flags, &rule(chain, &[expr]))
    };
    let (drop, accept) = (verdict(NF_DROP), verdict(NF_ACCEPT));
    kt_assert_eq!(add(0, "in", drop.clone()), EINVAL);
    kt_assert_eq!(add(APPEND, "none", drop.clone()), ENOENT);
    kt_assert_eq!(add(APPEND, "in", jump("none")), ENOENT);
    kt_assert_eq!(add(APPEND, "a", jump("in")), EOPNOTSUPP);
    kt_assert_eq!(add(APPEND, "in", jump("a")), 0);
    kt_assert_eq!(add(APPEND, "a", jump("b")), 0);
    // A circle that a base chain leads into (`nft_chain_validate`).
    kt_assert_eq!(add(APPEND, "b", jump("a")), EMLINK);
    let b = chain("b", None, None);
    kt_assert_eq!(nft.call(NFT_MSG_DELCHAIN, 0, &b), EBUSY);
    kt_assert_eq!(nft.eval(HookPoint::LocalIn, &packet), Verdict::Accept);
    kt_assert_eq!(add(APPEND, "b", drop.clone()), 0);
    kt_assert_eq!(nft.eval(HookPoint::LocalIn, &packet), Verdict::Drop);
    // Appended behind the jump, an accept decides nothing; in front of it,
    // everything.
    kt_assert_eq!(add(APPEND, "in", accept.clone()), 0);
    kt_assert_eq!(nft.eval(HookPoint::LocalIn, &packet), Verdict::Drop);
    kt_assert_eq!(add(NLM_F_CREATE, "in", accept.clone()), 0);
    kt_assert_eq!(nft.eval(HookPoint::LocalIn, &packet), Verdict::Accept);

    // In place of the first rule, which a listing names; then behind it.
    let rules = nft.dump(NFT_MSG_GETRULE, &rule("in", &[]));
    kt_assert_eq!(rules.len(), 3);
    let first = attr(&rules[0][20..], NFTA_RULE_HANDLE).unwrap_or(&[]);
    let replace = rule("in", core::slice::from_ref(&drop)).raw(NFTA_RULE_HANDLE, first);
    kt_assert_eq!(nft.call(NFT_MSG_NEWRULE, 0, &replace), EOPNOTSUPP);
    kt_assert_eq!(nft.call(NFT_MSG_NEWRULE, NLM_F_REPLACE, &replace), 0);
    kt_assert_eq!(nft.eval(HookPoint::LocalIn, &packet), Verdict::Drop);
    let insert = rule("in", &[accept]).raw(NFTA_RULE_POSITION, first);
    kt_assert_eq!(nft.call(NFT_MSG_NEWRULE, NLM_F_CREATE, &insert), 0);
    kt_assert_eq!(nft.eval(HookPoint::LocalIn, &packet), Verdict::Accept);
    let one = rule("in", &[]).raw(NFTA_RULE_HANDLE, first);
    kt_assert_eq!(nft.call(NFT_MSG_DELRULE, 0, &one), 0);
    kt_assert_eq!(nft.call(NFT_MSG_DELRULE, 0, &one), ENOENT);
    // `NFT_RULE_MAXEXPRS`.
    let many = alloc::vec![verdict(NFT_CONTINUE); 129];
    for (exprs, errno) in [(&many[..], EINVAL), (&many[..128], 0)] {
        let attrs = rule("in", exprs);
        kt_assert_eq!(nft.call(NFT_MSG_NEWRULE, APPEND, &attrs), errno);
    }

    // A later base chain still has its say.
    let late = chain("late", Some((1, 10)), Some(NF_DROP));
    kt_assert_eq!(nft.call(NFT_MSG_NEWCHAIN, NLM_F_CREATE, &late), 0);
    kt_assert_eq!(nft.eval(HookPoint::LocalIn, &packet), Verdict::Drop);
    TestResult::Pass
}
kernel_test_in!("net/netlink_nft", nft_rule_places_and_jumps);

/// Jumps go through 16 chains, the base chain included
/// (`NFT_JUMP_STACK_SIZE`).
fn nft_jump_depth() -> TestResult {
    let nft = Nft::with_input(0x7566_770b);
    let names: Vec<alloc::string::String> = (1..=16).map(|n| alloc::format!("c{n}")).collect();
    for name in &names {
        nft.call(NFT_MSG_NEWCHAIN, NLM_F_CREATE, &chain(name, None, None));
    }
    let drop = rule("c15", &[verdict(NF_DROP)]);
    kt_assert_eq!(nft.call(NFT_MSG_NEWRULE, APPEND, &drop), 0);
    for pair in names.windows(2) {
        let attrs = rule(&pair[0], &[jump(&pair[1])]);
        kt_assert_eq!(nft.call(NFT_MSG_NEWRULE, APPEND, &attrs), 0);
    }
    // "c16" would be the seventeenth.
    let first = rule("in", &[jump("c1")]);
    kt_assert_eq!(nft.call(NFT_MSG_NEWRULE, APPEND, &first), EMLINK);
    kt_assert_eq!(nft.call(NFT_MSG_DELRULE, 0, &rule("c15", &[])), 0);
    kt_assert_eq!(nft.call(NFT_MSG_NEWRULE, APPEND, &drop), 0);
    kt_assert_eq!(nft.call(NFT_MSG_NEWRULE, APPEND, &first), 0);
    kt_assert_eq!(nft.eval(HookPoint::LocalIn, &tcp(22)), Verdict::Drop);
    TestResult::Pass
}
kernel_test_in!("net/netlink_nft", nft_jump_depth);

/// Jumps do not multiply without end: 16 chains with two jumps each to the
/// next are refused, whether the jumps are rules or elements of a map. What
/// does not repeat many rules loads, at any length.
fn nft_jump_tree_is_refused() -> TestResult {
    // `levels` chains, the base chain included, the last with one rule.
    let tree = |ns: u64, levels: usize, through_maps: bool| {
        let nft = Nft::with_input(ns);
        let name = |n: usize| {
            if n == 0 {
                alloc::string::String::from("in")
            } else {
                alloc::format!("c{n}")
            }
        };
        let mut messages: Vec<(u16, u16, Attrs)> = (1..levels)
            .map(|n| (NFT_MSG_NEWCHAIN, NLM_F_CREATE, chain(&name(n), None, None)))
            .collect();
        let leaf = rule(&name(levels - 1), &[verdict(NFT_CONTINUE)]);
        messages.push((NFT_MSG_NEWRULE, APPEND, leaf));
        for n in (0..levels - 1).rev() {
            let next = name(n + 1);
            let mut exprs = alloc::vec![jump(&next)];
            if through_maps {
                // NFT_SET_MAP; the source port is not in question.
                let map = alloc::format!("m{n}");
                let attrs = set(&map, n as u32, 8, 2)
                    .num(NFTA_SET_DATA_TYPE, NFT_DATA_VERDICT)
                    .num(NFTA_SET_DATA_LEN, 16);
                messages.push((NFT_MSG_NEWSET, NLM_F_CREATE, attrs));
                let entry = element(&40_000u16.to_be_bytes());
                let entry = entry.verdict(NFTA_SET_ELEM_DATA, NFT_JUMP, Some(&next));
                let attrs = elements(&map, 0, &[entry]);
                messages.push((NFT_MSG_NEWSETELEM, NLM_F_CREATE, attrs));
                let into = Attrs::new().str(1, &map).num(2, 1).num(3, 0);
                exprs = alloc::vec![load(2, 0, 2), expr("lookup", into)];
            }
            for _ in 0..2 {
                messages.push((NFT_MSG_NEWRULE, APPEND, rule(&name(n), &exprs)));
            }
        }
        let refused = nft.send(&messages);
        let reached = nft.eval(HookPoint::LocalIn, &tcp(22));
        (
            refused.first().map(|(_, errno)| *errno),
            nft.state().3,
            reached,
        )
    };
    for through_maps in [false, true] {
        let refused = tree(0x7566_770e, 16, through_maps);
        kt_assert_eq!(refused, (Some(EMLINK), 0, Verdict::Accept));
        // About 2^13 rules met.
        let taken = tree(0x7566_770e, 13, through_maps);
        kt_assert_eq!(taken, (None, 25, Verdict::Accept));
    }

    // 100000 rules one after another, 60000 of which jump to a chain of one
    // rule; twice as many jumps are too many.
    let nft = Nft::with_input(0x7566_770f);
    let single = chain("one", None, None);
    kt_assert_eq!(nft.call(NFT_MSG_NEWCHAIN, NLM_F_CREATE, &single), 0);
    let first = rule("one", &[verdict(NFT_CONTINUE)]);
    kt_assert_eq!(nft.call(NFT_MSG_NEWRULE, APPEND, &first), 0);
    let into = rule("in", &[jump("one")]);
    kt_assert_eq!(nft.call(NFT_MSG_NEWRULE, APPEND, &into), 0);
    let (_, mut ruleset) = namespace::get(nft.ns).filter.fork();
    let Some(table) = ruleset.table_mut(NFPROTO_IPV4, "t") else {
        return TestResult::Fail("no table");
    };
    let (Some(plain), Some(jumps)) = (
        table
            .find_chain("one")
            .and_then(|chain| chain.rules.first().cloned()),
        table
            .find_chain("in")
            .and_then(|chain| chain.rules.first().cloned()),
    ) else {
        return TestResult::Fail("no rules");
    };
    let Some(base) = table.find_chain("in").map(|chain| chain.handle) else {
        return TestResult::Fail("no chain");
    };
    if let Some(chain) = table.chain_mut(base) {
        chain.rules.resize(60_000, jumps.clone());
        chain.rules.resize(100_000, plain);
    }
    kt_assert!(ruleset.jumps_end(&|| {}));
    let table = ruleset.table_mut(NFPROTO_IPV4, "t");
    if let Some(chain) = table.and_then(|table| table.chain_mut(base)) {
        chain.rules.resize(160_000, jumps);
    }
    kt_assert!(!ruleset.jumps_end(&|| {}));
    TestResult::Pass
}
kernel_test_in!("net/netlink_nft", nft_jump_tree_is_refused);

/// What the evaluator does not do is refused, and so is what Linux refuses.
fn nft_refuses_what_it_cannot_do() -> TestResult {
    let nft = Nft::with_input(0x7566_7707);
    let port = 22u16.to_be_bytes();
    let refused: [(&str, Attrs, i32); 12] = [
        ("masq", expr("masq", Attrs::new()), EOPNOTSUPP),
        ("unknown", expr("nothing", Attrs::new()), ENOENT),
        ("meta mark", meta(3), EOPNOTSUPP),
        (
            "ct mark",
            expr("ct", Attrs::new().num(2, 3).num(1, 1)),
            EOPNOTSUPP,
        ),
        ("link layer", load(0, 0, 6), EOPNOTSUPP),
        // Registers: not loaded, not there, past the end.
        ("not stored", cmp(0, &port), ENODATA),
        (
            "no such register",
            expr(
                "payload",
                Attrs::new().num(1, 5).num(2, 1).num(3, 0).num(4, 2),
            ),
            ERANGE,
        ),
        (
            "past the last",
            expr(
                "payload",
                Attrs::new().num(1, 4).num(2, 1).num(3, 0).num(4, 17),
            ),
            ERANGE,
        ),
        ("no length", load(1, 0, 0), EINVAL),
        ("offset", load(1, 65536, 1), ERANGE),
        ("no such set", lookup("none", 0), ENOENT),
        ("queue", verdict(3), EINVAL),
    ];
    for (what, expr, errno) in refused {
        if nft.call(NFT_MSG_NEWRULE, APPEND, &rule("in", &[expr])) != errno {
            return TestResult::Fail(what);
        }
    }
    let rules = nft.state().3;
    kt_assert_eq!(rules, 0);

    // NFT_SET_TIMEOUT, NFT_SET_EVAL, NFT_SET_OBJECT, concatenated ranges.
    for flags in [0x10, 0x20, 0x40, 0x84] {
        let attrs = set("s", 1, flags, 2);
        kt_assert_eq!(nft.call(NFT_MSG_NEWSET, NLM_F_CREATE, &attrs), EOPNOTSUPP);
    }
    let counted = set("s", 1, 0, 2).nest(NFTA_SET_EXPR, Attrs::new());
    kt_assert_eq!(nft.call(NFT_MSG_NEWSET, NLM_F_CREATE, &counted), EOPNOTSUPP);
    for (attrs, errno) in [
        // Keys of 1 to 64 bytes.
        (set("s", 1, 0, 0), EINVAL),
        (set("s", 1, 0, 65), EINVAL),
        // A map has a data type, a set has none.
        (set("s", 1, 8, 2), EINVAL),
        (
            set("s", 1, 0, 2).num(NFTA_SET_DATA_TYPE, NFT_DATA_VERDICT),
            EINVAL,
        ),
        // `NLA_POLICY_MASK`.
        (set("s", 1, 0x200, 2), EINVAL),
        (set("s", 1, 0, 2), 0),
        (set("s", 1, 0, 2), 0),
        (set("s", 1, 2, 2), EEXIST),
    ] {
        kt_assert_eq!(nft.call(NFT_MSG_NEWSET, NLM_F_CREATE, &attrs), errno);
    }
    // Changes are taken in a batch, listings outside one.
    let request = message(NFT_MSG_NEWTABLE, NLM_F_CREATE, NFPROTO_IPV4, 7, &table());
    kt_assert_eq!(errors(&nft.raw(&request)), alloc::vec![(7, EINVAL)]);
    kt_assert_eq!(nft.call(NFT_MSG_GETTABLE, 0, &table()), EINVAL);
    TestResult::Pass
}
kernel_test_in!("net/netlink_nft", nft_refuses_what_it_cannot_do);

/// `ct state` and device operands are read in the host's byte order and
/// packet fields in the network's, as Linux loads them.
fn nft_operands_are_as_linux_loads_them() -> TestResult {
    let nft = Nft::with_input(0x7566_7709);
    let drops = |exprs: &[Attrs]| {
        let mut exprs = exprs.to_vec();
        exprs.push(verdict(NF_DROP));
        let added = nft.call(NFT_MSG_NEWRULE, APPEND, &rule("in", &exprs));
        let reached = nft.eval(HookPoint::LocalIn, &tcp(22));
        nft.call(NFT_MSG_DELRULE, 0, &rule("in", &[]));
        added == 0 && reached == Verdict::Drop
    };
    // `ct state new`: a SYN may begin a flow.
    let state = |bits: u32| [ct_state(), mask(&bits.to_ne_bytes()), cmp(1, &[0; 4])];
    kt_assert!(drops(&state(8)));
    kt_assert!(!drops(&state(2)));
    // `meta length`, `meta protocol ip`, `meta nfproto`, `meta l4proto tcp`.
    kt_assert!(drops(&[meta(0), cmp(0, &40u32.to_ne_bytes())]));
    kt_assert!(drops(&[meta(1), cmp(0, &[8, 0])]));
    kt_assert!(drops(&[meta(15), cmp(0, &[2])]));
    kt_assert!(drops(&[meta(16), cmp(0, &[6])]));
    // No device: index 0 and an empty name.
    kt_assert!(drops(&[meta(4), cmp(0, &[0; 4])]));
    kt_assert!(!drops(&[
        meta(6),
        cmp(0, b"lo\0\0\0\0\0\0\0\0\0\0\0\0\0\0")
    ]));
    // `ip saddr 10.0.0.0/24`, `ip saddr 10.0.0.1`, `tcp dport > 100`.
    kt_assert!(drops(&[load(1, 12, 3), cmp(0, &[10, 0, 0])]));
    kt_assert!(drops(&[load(1, 12, 4), cmp(0, &[10, 0, 0, 1])]));
    kt_assert!(!drops(&[load(2, 2, 2), cmp(4, &100u16.to_be_bytes())]));
    // `meta length 40-60`: turned to the network's order to be compared.
    let swap = Attrs::new().num(1, 1).num(2, 1).num(3, 1).num(4, 4);
    let range = Attrs::new().num(1, 1).num(2, 0);
    let range = range
        .value(3, &40u32.to_be_bytes())
        .value(4, &60u32.to_be_bytes());
    kt_assert!(drops(&[
        meta(0),
        expr("byteorder", swap.num(5, 4)),
        expr("range", range),
    ]));
    TestResult::Pass
}
kernel_test_in!("net/netlink_nft", nft_operands_are_as_linux_loads_them);

/// Named sets: elements come and go as Linux has it, a set in use stays, and
/// a set of any size is listed whole.
fn nft_named_sets() -> TestResult {
    let nft = Nft::with_input(0x7566_7704);
    let key = |port: u16| element(&port.to_be_bytes());
    let named = set("ports", 1, 0, 2).nest(NFTA_SET_DESC, Attrs::new().num(NFTA_SET_DESC_SIZE, 3));
    let in_set = rule("in", &[load(2, 2, 2), lookup("ports", 0), verdict(NF_DROP)]);
    let sent = nft.send(&[
        (NFT_MSG_NEWSET, NLM_F_CREATE, named),
        (
            NFT_MSG_NEWSETELEM,
            NLM_F_CREATE,
            elements("ports", 0, &[key(22), key(443)]),
        ),
        (NFT_MSG_NEWRULE, APPEND, in_set),
    ]);
    kt_assert!(sent.is_empty());
    kt_assert_eq!(nft.eval(HookPoint::LocalIn, &tcp(22)), Verdict::Drop);
    kt_assert_eq!(nft.eval(HookPoint::LocalIn, &tcp(80)), Verdict::Accept);
    let change = |kind: u16, flags: u16, ports: &[u16]| {
        let list: Vec<Attrs> = ports.iter().map(|port| key(*port)).collect();
        nft.call(kind, flags, &elements("ports", 0, &list))
    };
    // Again is no error, unless the program says so.
    kt_assert_eq!(change(NFT_MSG_NEWSETELEM, NLM_F_CREATE, &[22]), 0);
    kt_assert_eq!(change(NFT_MSG_NEWSETELEM, NLM_F_EXCL, &[22]), EEXIST);
    kt_assert_eq!(change(NFT_MSG_DELSETELEM, 0, &[80]), ENOENT);
    kt_assert_eq!(change(NFT_MSG_DESTROYSETELEM, 0, &[80, 443]), 0);
    kt_assert_eq!(nft.eval(HookPoint::LocalIn, &tcp(443)), Verdict::Accept);
    // Three at most, and all of a message or nothing.
    kt_assert_eq!(change(NFT_MSG_NEWSETELEM, 0, &[80, 81, 82]), ENFILE);
    kt_assert_eq!(nft.eval(HookPoint::LocalIn, &tcp(80)), Verdict::Accept);
    let bare = Attrs::new()
        .str(NFTA_SET_TABLE, "t")
        .str(NFTA_SET_NAME, "ports");
    kt_assert_eq!(nft.call(NFT_MSG_DELSET, 0, &bare), EBUSY);
    kt_assert_eq!(nft.call(NFT_MSG_DELRULE, 0, &rule("in", &[])), 0);
    kt_assert_eq!(nft.call(NFT_MSG_DELSET, NLM_F_NONREC, &bare), EBUSY);
    kt_assert_eq!(nft.call(NFT_MSG_DELSET, 0, &bare), 0);

    kt_assert_eq!(
        nft.call(NFT_MSG_NEWSET, NLM_F_CREATE, &set("s", 1, 0, 4)),
        0
    );
    for part in 0..5u32 {
        let list: Vec<Attrs> = (part * 1000..(part + 1) * 1000)
            .map(|n| element(&n.to_be_bytes()))
            .collect();
        let attrs = elements("s", 0, &list);
        kt_assert_eq!(nft.call(NFT_MSG_NEWSETELEM, 0, &attrs), 0);
    }
    let name = Attrs::new()
        .str(NFTA_SET_ELEM_LIST_TABLE, "t")
        .str(NFTA_SET_ELEM_LIST_SET, "s");
    let listed = nft.dump(NFT_MSG_GETSETELEM, &name);
    let listed: usize = listed
        .iter()
        .map(|reply| list_len(reply, NFTA_SET_ELEM_LIST_ELEMENTS))
        .sum();
    kt_assert_eq!(listed, 5000);
    TestResult::Pass
}
kernel_test_in!("net/netlink_nft", nft_named_sets);

/// `tcp dport { 22, 80-443 }` and `tcp dport vmap { 22 : drop, 80 : jump c }`
/// as nft sends them: an anonymous set by its number in the batch, ranges as
/// a beginning and an end. The set goes with its rule.
fn nft_anonymous_sets_ranges_and_maps() -> TestResult {
    let nft = Nft::with_input(0x7566_770c);
    let port = |port: u16| port.to_be_bytes();
    // NFT_SET_ANONYMOUS | NFT_SET_CONSTANT | NFT_SET_INTERVAL.
    let ports = [
        range_end(&port(0)),
        element(&port(22)),
        range_end(&port(23)),
        element(&port(80)),
        range_end(&port(444)),
    ];
    let size = Attrs::new().num(NFTA_SET_DESC_SIZE, 2);
    let ranges = set("__set%d", 1, 7, 2).nest(NFTA_SET_DESC, size);
    let dport = rule(
        "in",
        &[
            meta(16),
            cmp(0, &[6]),
            load(2, 2, 2),
            lookup("__set%d", 1),
            verdict(NF_DROP),
        ],
    );
    let before = nft.state();
    let sent = nft.send(&[
        (NFT_MSG_NEWSET, NLM_F_CREATE, ranges.clone()),
        (
            NFT_MSG_NEWSETELEM,
            NLM_F_CREATE,
            elements("__set%d", 1, &ports),
        ),
        (NFT_MSG_NEWRULE, APPEND, dport),
    ]);
    kt_assert!(sent.is_empty());
    kt_assert_eq!(nft.state().0, before.0 + 1);
    for (dport, dropped) in [
        (21, false),
        (22, true),
        (23, false),
        (79, false),
        (80, true),
        (443, true),
        (444, false),
    ] {
        let reached = nft.eval(HookPoint::LocalIn, &tcp(dport)) == Verdict::Drop;
        kt_assert_eq!(reached, dropped);
    }
    // The rule names the set by the name it got.
    let rules = nft.dump(NFT_MSG_GETRULE, &Attrs::new());
    let named = rules[0].windows(7).any(|bytes| bytes == b"__set0\0");
    kt_assert!(named);
    let sets = nft.dump(NFT_MSG_GETSET, &Attrs::new());
    kt_assert_eq!(attr(&sets[0][20..], NFTA_SET_NAME), Some(&b"__set0\0"[..]));
    kt_assert_eq!(nft.call(NFT_MSG_DELRULE, 0, &rule("in", &[])), 0);
    kt_assert_eq!(nft.state().4, 0);

    // Left without a rule, the set makes the batch fail.
    let unbound = nft.send(&[(NFT_MSG_NEWSET, NLM_F_CREATE, ranges)]);
    kt_assert_eq!(unbound, alloc::vec![(0, EINVAL)]);

    // NFT_SET_ANONYMOUS | NFT_SET_CONSTANT | NFT_SET_MAP.
    let map = set("__map%d", 1, 11, 2)
        .num(NFTA_SET_DATA_TYPE, NFT_DATA_VERDICT)
        .num(NFTA_SET_DATA_LEN, 16);
    let verdicts = [
        element(&port(22)).verdict(NFTA_SET_ELEM_DATA, NF_DROP, None),
        element(&port(80)).verdict(NFTA_SET_ELEM_DATA, NFT_JUMP, Some("c")),
    ];
    let vmap = Attrs::new().str(1, "__map%d").num(2, 1).num(3, 0).num(4, 1);
    let sent = nft.send(&[
        (NFT_MSG_NEWCHAIN, NLM_F_CREATE, chain("c", None, None)),
        (NFT_MSG_NEWRULE, APPEND, rule("c", &[verdict(NF_DROP)])),
        (NFT_MSG_NEWSET, NLM_F_CREATE, map),
        (
            NFT_MSG_NEWSETELEM,
            NLM_F_CREATE,
            elements("__map%d", 1, &verdicts),
        ),
        (
            NFT_MSG_NEWRULE,
            APPEND,
            rule("in", &[load(2, 2, 2), expr("lookup", vmap)]),
        ),
    ]);
    kt_assert!(sent.is_empty());
    for (dport, reached) in [
        (22, Verdict::Drop),
        (80, Verdict::Drop),
        (81, Verdict::Accept),
    ] {
        kt_assert_eq!(nft.eval(HookPoint::LocalIn, &tcp(dport)), reached);
    }
    // The map jumps to the chain, which stays as long as it does.
    let c = chain("c", None, None);
    kt_assert_eq!(nft.call(NFT_MSG_DELCHAIN, 0, &c), EBUSY);
    kt_assert_eq!(nft.call(NFT_MSG_DELRULE, 0, &rule("in", &[])), 0);
    kt_assert_eq!(nft.call(NFT_MSG_DELCHAIN, 0, &c), 0);

    // Ranges of a named set do not overlap.
    let range = |from: u16, to: u16| [element(&port(from)), range_end(&port(to))];
    let add =
        |from: u16, to: u16| nft.call(NFT_MSG_NEWSETELEM, 0, &elements("r", 0, &range(from, to)));
    kt_assert_eq!(
        nft.call(NFT_MSG_NEWSET, NLM_F_CREATE, &set("r", 1, 4, 2)),
        0
    );
    kt_assert_eq!(add(80, 90), 0);
    kt_assert_eq!(add(80, 90), 0);
    // An end alone shortens and lengthens none either.
    for (from, to) in [(85, 95), (70, 100), (85, 86), (80, 85), (80, 100)] {
        kt_assert_eq!(add(from, to), EEXIST);
    }
    kt_assert_eq!(add(90, 100), 0);
    // Both elements are there, of two ranges.
    kt_assert_eq!(add(80, 100), EEXIST);
    kt_assert_eq!(add(90, 100), 0);
    // The end before the first range is no element of its own.
    for flags in [0, NLM_F_EXCL, NLM_F_EXCL] {
        let null = elements("r", 0, &[range_end(&port(0))]);
        kt_assert_eq!(nft.call(NFT_MSG_NEWSETELEM, flags, &null), 0);
    }
    TestResult::Pass
}
kernel_test_in!("net/netlink_nft", nft_anonymous_sets_ranges_and_maps);

/// `udp dport vmap { 53 : accept, 54-60 : drop }`: of two ranges side by side
/// in an anonymous set nft sends no end of the first (`__nft_rbtree_insert`).
fn nft_ranges_side_by_side() -> TestResult {
    let nft = Nft::with_input(0x7566_7720);
    let port = |port: u16| port.to_be_bytes();
    // NFT_SET_ANONYMOUS | NFT_SET_CONSTANT | NFT_SET_INTERVAL | NFT_SET_MAP,
    // and a named one.
    let map = |name: &str, flags: u32| {
        set(name, 1, flags, 2)
            .num(NFTA_SET_DATA_TYPE, NFT_DATA_VERDICT)
            .num(NFTA_SET_DATA_LEN, 16)
    };
    let starts =
        |from: u16, code: i32| element(&port(from)).verdict(NFTA_SET_ELEM_DATA, code, None);
    let list = [
        range_end(&port(0)),
        starts(53, NF_ACCEPT),
        starts(54, NF_DROP),
        range_end(&port(61)),
    ];
    let vmap = Attrs::new().str(1, "__map%d").num(2, 1).num(3, 0).num(4, 1);
    let look = rule("in", &[load(2, 2, 2), expr("lookup", vmap)]);
    let send = |list: &[Attrs]| {
        nft.send(&[
            (NFT_MSG_NEWSET, NLM_F_CREATE, map("__map%d", 15)),
            (
                NFT_MSG_NEWSETELEM,
                NLM_F_CREATE,
                elements("__map%d", 1, list),
            ),
            (NFT_MSG_NEWRULE, APPEND, look.clone()),
        ])
    };
    kt_assert!(send(&list).is_empty());
    for (dport, dropped) in [
        (52, false),
        (53, false),
        (54, true),
        (60, true),
        (61, false),
    ] {
        let reached = nft.eval(HookPoint::LocalIn, &tcp(dport)) == Verdict::Drop;
        kt_assert_eq!(reached, dropped);
    }
    // One that begins inside a range that has ended is an overlap here too.
    let inside = [
        starts(53, NF_ACCEPT),
        range_end(&port(61)),
        starts(54, NF_DROP),
    ];
    kt_assert_eq!(send(&inside), alloc::vec![(2, EEXIST)]);
    // In a named set every range has its end.
    let named = nft.send(&[
        (NFT_MSG_NEWSET, NLM_F_CREATE, map("m", 12)),
        (NFT_MSG_NEWSETELEM, NLM_F_CREATE, elements("m", 1, &list)),
    ]);
    kt_assert_eq!(named, alloc::vec![(2, EEXIST)]);
    TestResult::Pass
}
kernel_test_in!("net/netlink_nft", nft_ranges_side_by_side);

/// What `nft -f` sends for
/// `table <family> filter { chain input { type filter hook input priority
/// filter; policy drop; ct state established,related accept; iifname "lo"
/// accept; tcp dport { 22, 80-443 } accept; } }`.
fn host_firewall(family: u8) -> Vec<u8> {
    let port = |port: u16| port.to_be_bytes();
    let input = |exprs: &[Attrs]| {
        let mut list = Attrs::new();
        for expr in exprs {
            list = list.nest(NFTA_LIST_ELEM, expr.clone());
        }
        Attrs::new()
            .str(NFTA_RULE_TABLE, "filter")
            .str(NFTA_RULE_CHAIN, "input")
            .nest(NFTA_RULE_EXPRESSIONS, list)
    };
    let hook = Attrs::new()
        .num(NFTA_HOOK_HOOKNUM, 1)
        .num(NFTA_HOOK_PRIORITY, 0);
    let chain = Attrs::new()
        .str(NFTA_CHAIN_TABLE, "filter")
        .str(NFTA_CHAIN_NAME, "input")
        .num(NFTA_CHAIN_POLICY, NF_DROP as u32)
        .str(NFTA_CHAIN_TYPE, "filter")
        .nest(NFTA_CHAIN_HOOK, hook);
    // Host byte order: IP_CT_ESTABLISHED and IP_CT_RELATED. With the
    // operation, NFT_BITWISE_MASK_XOR, named.
    let state = Attrs::new()
        .num(1, 1)
        .num(2, 1)
        .num(3, 4)
        .num(6, 0)
        .value(4, &6u32.to_ne_bytes())
        .value(5, &[0; 4]);
    // `iifname "lo"` compares the whole name.
    let mut lo = [0u8; 16];
    lo[..2].copy_from_slice(b"lo");
    let ports = Attrs::new()
        .str(NFTA_SET_TABLE, "filter")
        .str(NFTA_SET_NAME, "__set%d")
        .num(NFTA_SET_FLAGS, 7)
        .num(NFTA_SET_KEY_TYPE, 13)
        .num(NFTA_SET_KEY_LEN, 2)
        .num(NFTA_SET_ID, 1)
        .nest(NFTA_SET_DESC, Attrs::new().num(NFTA_SET_DESC_SIZE, 5));
    let mut list = Attrs::new();
    for element in [
        range_end(&port(0)),
        element(&port(22)),
        range_end(&port(23)),
        element(&port(80)),
        range_end(&port(444)),
    ] {
        list = list.nest(NFTA_LIST_ELEM, element);
    }
    let elements = Attrs::new()
        .str(NFTA_SET_ELEM_LIST_SET, "__set%d")
        .num(NFTA_SET_ELEM_LIST_SET_ID, 1)
        .str(NFTA_SET_ELEM_LIST_TABLE, "filter")
        .nest(NFTA_SET_ELEM_LIST_ELEMENTS, list);
    let accept = || verdict(NF_ACCEPT);
    let messages = [
        (
            NFT_MSG_NEWTABLE,
            0,
            Attrs::new().str(NFTA_TABLE_NAME, "filter").num(2, 0),
        ),
        (NFT_MSG_NEWCHAIN, 0, chain),
        (
            NFT_MSG_NEWRULE,
            APPEND,
            input(&[
                ct_state(),
                expr("bitwise", state),
                cmp(1, &[0; 4]),
                accept(),
            ]),
        ),
        (
            NFT_MSG_NEWRULE,
            APPEND,
            input(&[meta(6), cmp(0, &lo), accept()]),
        ),
        (NFT_MSG_NEWSET, NLM_F_CREATE, ports),
        (NFT_MSG_NEWSETELEM, NLM_F_CREATE, elements),
        (
            NFT_MSG_NEWRULE,
            APPEND,
            input(&[
                meta(16),
                cmp(0, &[6]),
                load(2, 2, 2),
                lookup("__set%d", 1),
                accept(),
            ]),
        ),
    ];
    let messages: Vec<Vec<u8>> = messages
        .iter()
        .enumerate()
        .map(|(seq, (kind, flags, attrs))| message(*kind, *flags, family, seq as u32 + 1, attrs))
        .collect();
    batch(&messages)
}

/// What the firewall of [`host_firewall`] lets into namespace `nft`, by a
/// packet of the IP version that `tcp` makes: `(source port, destination
/// port, flags)`, from the host's address 1 to 2 or, `back`, from 2 to 1.
fn check_host_firewall(
    nft: &Nft,
    tcp: impl Fn(u16, u16, u8, bool) -> Vec<u8>,
) -> Result<(), &'static str> {
    let arrives = |packet: &[u8]| nft.eval(HookPoint::LocalIn, packet) == Verdict::Accept;
    let syn = |dport: u16| tcp(40_000, dport, 0x02, false);
    for (dport, served) in [
        (21, false),
        (22, true),
        (23, false),
        (80, true),
        (443, true),
        (444, false),
    ] {
        if arrives(&syn(dport)) != served {
            return Err("a port is open that is not served, or the other way round");
        }
    }
    let local = syn(9999);
    let ctx = if local[0] >> 4 == 6 {
        PktCtx::new_ipv6_ref(HookPoint::LocalIn, "lo", "", &local)
    } else {
        PktCtx::new_ipv4_ref(HookPoint::LocalIn, "lo", "", &local)
    };
    if filter::filter_input(&mut ctx.with_net_ns(nft.ns)) != Verdict::Accept {
        return Err("a packet on lo was dropped");
    }

    // The answer to a connection that the host made, and only that.
    let answer = tcp(9999, 40_000, 0x12, true);
    if arrives(&answer) {
        return Err("an answer to nothing got in");
    }
    if !track(nft, &syn(9999)) || !arrives(&answer) {
        return Err("an answer was dropped");
    }
    if arrives(&tcp(9998, 40_000, 0x12, true)) {
        return Err("another port's answer got in");
    }
    Ok(())
}

/// Note a packet that namespace `nft` sends in its flow.
fn track(nft: &Nft, packet: &[u8]) -> bool {
    let ctx = if packet[0] >> 4 == 6 {
        PktCtx::new_ipv6_ref(HookPoint::LocalOut, "", "lo", packet)
    } else {
        PktCtx::new_ipv4_ref(HookPoint::LocalOut, "", "lo", packet)
    };
    conntrack::conntrack_hook(&mut ctx.with_net_ns(nft.ns)) == Verdict::Accept
}

/// The usual firewall of a host: what it began itself, what is local and what
/// it serves gets in. A table of family inet does it for both versions of IP,
/// others for theirs.
fn nft_host_firewall() -> TestResult {
    let tcp4 = |sport: u16, dport: u16, flags: u8, back: bool| {
        let mut packet = tcp(dport);
        packet[20..22].copy_from_slice(&sport.to_be_bytes());
        packet[33] = flags;
        if back {
            (packet[15], packet[19]) = (2, 1);
        }
        packet
    };
    let tcp6 = |sport: u16, dport: u16, flags: u8, back: bool| {
        let mut packet = ipv6(6, &tcp4(sport, dport, flags, back)[20..]);
        if back {
            (packet[23], packet[39]) = (2, 1);
        }
        packet
    };
    for family in [NFPROTO_IPV4, NFPROTO_IPV6, NFPROTO_INET] {
        let nft = Nft::new(0x7566_7710);
        kt_assert!(nft.raw(&host_firewall(family)).is_empty());
        let (_, tables, chains, rules, sets) = nft.state();
        kt_assert_eq!((tables, chains, rules, sets), (1, 1, 3, 1));
        // Of the other version, everything gets in.
        let other = nft.eval(HookPoint::LocalIn, &tcp4(1, 21, 0x02, false));
        kt_assert_eq!(other == Verdict::Accept, family == NFPROTO_IPV6);
        let other = nft.eval(HookPoint::LocalIn, &tcp6(1, 21, 0x02, false));
        kt_assert_eq!(other == Verdict::Accept, family == NFPROTO_IPV4);
        if family != NFPROTO_IPV6 {
            kt_assert_eq!(check_host_firewall(&nft, tcp4), Ok(()));
            // Not TCP, though what would be its port is served.
            let mut udp = tcp(22);
            udp[9] = 17;
            kt_assert_eq!(nft.eval(HookPoint::LocalIn, &udp), Verdict::Drop);
        }
        if family != NFPROTO_IPV4 {
            kt_assert_eq!(check_host_firewall(&nft, tcp6), Ok(()));
        }
    }

    // No packet of these families meets a hook yet: refused, not ignored.
    let nft = Nft::new(0x7566_7710);
    let before = nft.state();
    // NFPROTO_ARP, NFPROTO_NETDEV, NFPROTO_BRIDGE.
    for family in [3, 5, 7] {
        let sent = errors(&nft.raw(&host_firewall(family)));
        kt_assert_eq!(sent.first(), Some(&(1, EOPNOTSUPP)));
    }
    kt_assert_eq!(nft.state(), before);
    TestResult::Pass
}
kernel_test_in!("net/netlink_nft", nft_host_firewall);

/// `ct state` of IPv6 packets: ICMPv6 as in `nf_conntrack_icmpv6_error` and
/// `nf_conntrack_invert_icmpv6_tuple`, extension headers and fragments as in
/// `ipv6_skip_exthdr`.
fn nft_ipv6_connection_state() -> TestResult {
    let mut nft = Nft::new(0x7566_7711);
    nft.family = NFPROTO_INET;
    // A chain for each state, tried one at a time.
    let state_of = |packet: &[u8]| {
        for state in [1u32, 2, 4, 8, 64] {
            nft.send(&[
                (NFT_MSG_NEWTABLE, NLM_F_CREATE, table()),
                (NFT_MSG_DELTABLE, 0, table()),
                (NFT_MSG_NEWTABLE, NLM_F_CREATE, table()),
                (
                    NFT_MSG_NEWCHAIN,
                    NLM_F_CREATE,
                    chain("in", Some((1, 0)), None),
                ),
                (
                    NFT_MSG_NEWRULE,
                    APPEND,
                    rule(
                        "in",
                        &[ct_state(), cmp(0, &state.to_ne_bytes()), verdict(NF_DROP)],
                    ),
                ),
            ]);
            if nft.eval(HookPoint::LocalIn, packet) == Verdict::Drop {
                return state;
            }
        }
        0
    };
    let back = |mut packet: Vec<u8>| {
        (packet[23], packet[39]) = (2, 1);
        packet
    };
    let ping = ipv6(58, &[128, 0, 0, 0, 0, 7, 0, 1]);
    let pong = back(ipv6(58, &[129, 0, 0, 0, 0, 7, 0, 1]));
    kt_assert_eq!(state_of(&ping), 8);
    kt_assert_eq!(state_of(&pong), 1);
    kt_assert!(track(&nft, &ping));
    kt_assert_eq!(state_of(&pong), 2);
    // Neighbour solicitation and advertisement are no connection.
    for kind in [135, 136] {
        kt_assert_eq!(state_of(&ipv6(58, &[kind, 0, 0, 0, 0, 0, 0, 0])), 64);
    }
    // Packet Too Big for the ping, and for a packet that was never sent.
    let too_big = |quoted: &[u8]| {
        let body = [&[2u8, 0, 0, 0, 0, 0, 5, 0][..], quoted].concat();
        back(ipv6(58, &body))
    };
    kt_assert_eq!(state_of(&too_big(&ping)), 4);
    let other = ipv6(58, &[128, 0, 0, 0, 0, 8, 0, 1]);
    kt_assert_eq!(state_of(&too_big(&other)), 1);
    // A Redirect quotes the packet in an option, and counts only from the link.
    let redirect = |hop_limit: u8, quoted: &[u8]| {
        let mut body = alloc::vec![0u8; 48];
        body[0] = 137;
        (body[40], body[41]) = (4, 7);
        body.extend_from_slice(quoted);
        let mut packet = back(ipv6(58, &body));
        packet[7] = hop_limit;
        (packet[8], packet[9]) = (0xfe, 0x80);
        packet
    };
    kt_assert_eq!(state_of(&redirect(255, &ping)), 4);
    kt_assert_eq!(state_of(&redirect(64, &ping)), 1);
    kt_assert_eq!(state_of(&redirect(255, &other)), 1);

    // Behind destination options and an atomic fragment header, the same
    // flow; a later fragment does not show it.
    let request = [0x9cu8, 0x40, 0, 53, 0, 8, 0, 0];
    let mut answer = [0u8, 53, 0x9c, 0x40, 0, 8, 0, 0];
    kt_assert!(track(&nft, &ipv6(17, &request)));
    let options = [44u8, 0, 1, 4, 0, 0, 0, 0];
    let mut fragment = [17u8, 0, 0, 0, 0, 0, 0, 1];
    let packet = [&options[..], &fragment, &answer].concat();
    kt_assert_eq!(state_of(&back(ipv6(60, &packet))), 2);
    fragment[3] = 8;
    let packet = [&options[..], &fragment, &answer].concat();
    kt_assert_eq!(state_of(&back(ipv6(60, &packet))), 1);
    answer[1] = 54;
    kt_assert_eq!(state_of(&back(ipv6(17, &answer))), 8);
    // Cut short within its extension headers.
    kt_assert_eq!(state_of(&ipv6(60, &options[..4])), 1);
    TestResult::Pass
}
kernel_test_in!("net/netlink_nft", nft_ipv6_connection_state);

/// `nft_delchain`, `nft_deltable`, `nft_flush`: a chain goes with its rules
/// and a table with its chains, unless `NLM_F_NONREC` asks for an empty one.
fn nft_delete_and_flush() -> TestResult {
    let nft = Nft::new(0x7566_770d);
    let fill = || {
        nft.send(&[
            (NFT_MSG_NEWTABLE, NLM_F_CREATE, table()),
            (
                NFT_MSG_NEWCHAIN,
                NLM_F_CREATE,
                chain("in", Some((1, 0)), None),
            ),
            (NFT_MSG_NEWCHAIN, NLM_F_CREATE, chain("a", None, None)),
            (
                NFT_MSG_NEWRULE,
                APPEND,
                rule("in", &[ct_state(), jump("a")]),
            ),
            (NFT_MSG_NEWRULE, APPEND, rule("a", &[verdict(NF_DROP)])),
        ])
        .is_empty()
    };
    // Tables, chains, rules, and whether a rule reads `ct state`.
    let state = || {
        let (_, tables, chains, rules, _) = nft.state();
        let tracked = namespace::get(nft.ns).filter.uses_conntrack(NFPROTO_IPV4);
        (tables, chains, rules, tracked)
    };
    kt_assert!(fill());
    kt_assert_eq!(state(), (1, 2, 2, true));

    // `flush table`.
    let none = Attrs::new().str(NFTA_RULE_TABLE, "none");
    kt_assert_eq!(nft.call(NFT_MSG_DELRULE, 0, &none), ENOENT);
    kt_assert_eq!(nft.call(NFT_MSG_DELRULE, 0, &table()), 0);
    kt_assert_eq!(state(), (1, 2, 0, false));

    // A chain with rules, then a table with chains.
    kt_assert!(fill());
    for (kind, attrs, left) in [
        (NFT_MSG_DELCHAIN, chain("in", None, None), (1, 1, 1, false)),
        (NFT_MSG_DELTABLE, table(), (0, 0, 0, false)),
    ] {
        let before = state();
        kt_assert_eq!(nft.call(kind, NLM_F_NONREC, &attrs), EBUSY);
        kt_assert_eq!(state(), before);
        kt_assert_eq!(nft.call(kind, 0, &attrs), 0);
        kt_assert_eq!(state(), left);
        kt_assert_eq!(nft.call(kind, 0, &attrs), ENOENT);
    }

    // `flush ruleset`, twice. A name that is too long deletes nothing.
    kt_assert!(fill());
    let flush = message(
        NFT_MSG_DELTABLE,
        NLM_F_ACK,
        NFPROTO_UNSPEC,
        1,
        &Attrs::new(),
    );
    let too_long = Attrs::new().raw(NFTA_TABLE_NAME, &[b'a'; 300]);
    kt_assert_eq!(nft.call(NFT_MSG_DELTABLE, 0, &too_long), ERANGE);
    kt_assert_eq!(state(), (1, 2, 2, true));
    for _ in 0..2 {
        let answers = errors(&nft.raw(&batch(core::slice::from_ref(&flush))));
        kt_assert_eq!(answers, alloc::vec![(1, 0)]);
        kt_assert_eq!(state(), (0, 0, 0, false));
    }
    TestResult::Pass
}
kernel_test_in!("net/netlink_nft", nft_delete_and_flush);

/// `nfnetlink_rcv_batch`: a batch is applied whole, as one generation, or
/// not at all, and all its errors are told.
fn nft_batch_is_all_or_nothing() -> TestResult {
    let nft = Nft::new(0x7566_7708);
    let named = |name: &str| Attrs::new().str(NFTA_TABLE_NAME, name);
    let add = |name: &str, flags: u16| (NFT_MSG_NEWTABLE, NLM_F_CREATE | flags, named(name));
    kt_assert!(nft.send(&[add("first", 0)]).is_empty());
    let state = || {
        let state = nft.state();
        (state.0, state.1)
    };
    let before = state();

    // An error in the middle undoes what came before it and after it.
    let failing = [
        add("one", 0),
        add("first", NLM_F_EXCL),
        add("two", 0),
        (NFT_MSG_DELTABLE, 0, named("none")),
    ];
    kt_assert_eq!(nft.send(&failing), alloc::vec![(2, EEXIST), (4, ENOENT)]);
    kt_assert_eq!(state(), before);

    // Without its end a batch is not applied, and one in which another
    // begins is not even answered.
    let one = message(
        NFT_MSG_NEWTABLE,
        NLM_F_CREATE | NLM_F_ACK,
        NFPROTO_IPV4,
        1,
        &named("one"),
    );
    let whole = batch(core::slice::from_ref(&one));
    let without_end = &whole[..whole.len() - 20];
    kt_assert_eq!(errors(&nft.raw(without_end)), alloc::vec![(1, 0)]);
    kt_assert_eq!(state(), before);
    kt_assert!(nft.raw(&[without_end, &whole[..]].concat()).is_empty());
    kt_assert_eq!(state(), before);

    // Made for another generation (`NFNL_BATCH_GENID`), it is refused; for
    // this one it is applied, and nothing behind its end is read.
    let made_for = |generation: u32| {
        let mut body = alloc::vec![0, 0, 0, 10];
        push_attr(&mut body, 1, &generation.to_be_bytes());
        let mut datagram = frame(BATCH_BEGIN, NLM_F_REQUEST, 9, &body);
        datagram.extend_from_slice(&whole[20..]);
        datagram.extend_from_slice(&one);
        errors(&nft.raw(&datagram))
    };
    kt_assert_eq!(made_for(before.0 + 5), alloc::vec![(9, 85)]);
    kt_assert_eq!(made_for(before.0), alloc::vec![(1, 0)]);
    kt_assert_eq!(state(), (before.0 + 1, before.1 + 1));

    // A batch that changes nothing makes no new generation.
    kt_assert!(nft.send(&[add("one", 0)]).is_empty());
    kt_assert_eq!(state(), (before.0 + 1, before.1 + 1));
    // Only the tables of a subsystem that has batches: conntrack has none.
    let mut other = whole.clone();
    other[18..20].copy_from_slice(&[0, 1]);
    kt_assert_eq!(errors(&nft.raw(&other)), alloc::vec![(0, EOPNOTSUPP)]);
    TestResult::Pass
}
kernel_test_in!("net/netlink_nft", nft_batch_is_all_or_nothing);

/// A listing gives back what was sent, in the generation it shows.
fn nft_listing_gives_back_what_was_sent() -> TestResult {
    let nft = Nft::with_input(0x7566_7701);
    let exprs = [
        load(2, 2, 2),
        cmp(0, &22u16.to_be_bytes()),
        expr("counter", Attrs::new().num64(1, 500).num64(2, 5)),
        expr("limit", {
            let rate = Attrs::new().num64(1, 10).num64(2, 60);
            rate.num(3, 5).num(4, 0).num(5, 0)
        }),
        verdict(NF_DROP),
    ];
    let sent = rule("in", &exprs).raw(NFTA_RULE_USERDATA, b"\0\x05note\0");
    kt_assert_eq!(nft.call(NFT_MSG_NEWRULE, APPEND, &sent), 0);
    let generation = nft.state().0;
    let count = || {
        let rules = nft.dump(NFT_MSG_GETRULE, &table());
        rule_counter(&rules)
    };
    kt_assert_eq!(count(), Some((5, 500)));
    kt_assert_eq!(nft.eval(HookPoint::LocalIn, &tcp(22)), Verdict::Drop);
    kt_assert_eq!(nft.eval(HookPoint::LocalIn, &tcp(23)), Verdict::Accept);
    kt_assert_eq!(count(), Some((6, 540)));

    let rules = nft.dump(NFT_MSG_GETRULE, &table());
    kt_assert_eq!(rules.len(), 1);
    kt_assert_eq!(list_len(&rules[0], NFTA_RULE_EXPRESSIONS), exprs.len());
    kt_assert_eq!(&rules[0][18..20], &(generation as u16).to_be_bytes());
    kt_assert_eq!(
        attr(&rules[0][20..], NFTA_RULE_USERDATA),
        Some(&b"\0\x05note\0"[..])
    );
    // What `flush` and `list ruleset` ask of kinds of objects there are none
    // of is an empty listing, and an object that is not there an error.
    for kind in [NFT_MSG_GETOBJ, NFT_MSG_GETFLOWTABLE] {
        let request = message(kind, NLM_F_DUMP, NFPROTO_UNSPEC, 3, &Attrs::new());
        let replies = nft.raw(&request);
        kt_assert!(replies.len() == 1 && errors(&replies).is_empty());
    }
    let none = Attrs::new().str(NFTA_TABLE_NAME, "none");
    let request = message(NFT_MSG_GETTABLE, 0, NFPROTO_IPV4, 4, &none);
    kt_assert_eq!(errors(&nft.raw(&request)), alloc::vec![(4, ENOENT)]);

    // `nft reset rules`.
    nft.dump(NFT_MSG_GETRULE_RESET, &table());
    kt_assert_eq!(count(), Some((0, 0)));
    let request = message(NFT_MSG_GETGEN, NLM_F_ACK, NFPROTO_UNSPEC, 5, &Attrs::new());
    let replies = nft.raw(&request);
    kt_assert_eq!(
        attr(&replies[0][20..], NFTA_GEN_ID),
        Some(&generation.to_be_bytes()[..])
    );
    kt_assert_eq!(errors(&replies), alloc::vec![(5, 0)]);
    TestResult::Pass
}
kernel_test_in!("net/netlink_nft", nft_listing_gives_back_what_was_sent);

/// Packets and bytes of the third expression, a counter, of the first rule.
fn rule_counter(rules: &[Vec<u8>]) -> Option<(u64, u64)> {
    let mut list = attr(rules.first()?.get(20..)?, NFTA_RULE_EXPRESSIONS)?;
    for _ in 0..2 {
        let len = usize::from(u16::from_ne_bytes([*list.first()?, *list.get(1)?]));
        list = list.get(len.next_multiple_of(4)..)?;
    }
    let data = attr(attr(list, NFTA_LIST_ELEM)?, NFTA_EXPR_DATA)?;
    let number = |kind: usize| {
        let raw = attr(data, kind)?.try_into().ok()?;
        Some(u64::from_be_bytes(raw))
    };
    Some((number(2)?, number(1)?))
}

/// The messages of the next datagram of `dump`.
fn fill(dump: &mut Dump) -> Vec<Vec<u8>> {
    let datagram = dump.next_datagram(0, 0, false, &NoSocket);
    messages(&datagram.messages).map(<[u8]>::to_vec).collect()
}

/// `netlink_dump`: a listing is made in pieces as it is read, each from the
/// ruleset of its moment. In between it keeps none, and when it is no longer
/// the one that the piece before was made from, the next message says so
/// (`nl_dump_check_consistent`).
fn nft_listing_in_pieces() -> TestResult {
    const NLM_F_DUMP_INTR: u16 = 0x10;
    const NO_DUMP: TestResult = TestResult::Fail("a dump is no listing");
    let nft = Nft::with_input(0x7566_7730);
    let start = |kind: u16, attrs: &Attrs| {
        let request = message(kind, NLM_F_DUMP, nft.family, 1, attrs);
        match answer(nft.ns, &request, Some(&nft.admin), &Alone) {
            Answer::Dump(dump) => Some(dump),
            _ => None,
        }
    };
    let flags = |message: &[u8]| u16::from_ne_bytes([message[6], message[7]]);
    let long = rule("in", &[verdict(NFT_CONTINUE)]).raw(NFTA_RULE_USERDATA, &[7; 200]);
    let rules: Vec<_> = (0..300)
        .map(|_| (NFT_MSG_NEWRULE, APPEND, long.clone()))
        .collect();
    kt_assert!(nft.send(&rules).is_empty());
    let Some(mut dump) = start(NFT_MSG_GETRULE, &Attrs::new()) else {
        return NO_DUMP;
    };
    let mut seen = fill(&mut dump);
    kt_assert!(!dump.ended() && !seen.is_empty() && seen.len() <= GOODSIZE / 200);
    let marks = NLM_F_MULTI | NLM_F_APPEND;
    kt_assert!(seen.iter().all(|rule| flags(rule) == marks));

    let old = Arc::downgrade(&namespace::get(nft.ns).filter.snapshot());
    kt_assert_eq!(nft.call(NFT_MSG_NEWRULE, APPEND, &long), 0);
    kt_assert!(old.upgrade().is_none());
    let mut rest = Vec::new();
    while !dump.ended() {
        rest.append(&mut fill(&mut dump));
    }
    let done = rest.pop().unwrap_or_default();
    kt_assert_eq!(flags(&rest[0]), marks | NLM_F_DUMP_INTR);
    kt_assert!(rest[1..].iter().all(|rule| flags(rule) == marks));
    kt_assert_eq!(flags(&done), NLM_F_MULTI);
    kt_assert_eq!(&done[16..20], &[0; 4]);
    seen.append(&mut rest);
    let handles: Vec<_> = seen
        .iter()
        .map(|rule| attr(&rule[20..], NFTA_RULE_HANDLE).map(<[u8]>::to_vec))
        .collect();
    kt_assert!(handles.len() == 301 && handles.is_sorted_by(|a, b| a < b));

    // A set takes as many messages, each beginning behind the last key.
    let numbers = set("s", 1, 0, 4);
    kt_assert_eq!(nft.call(NFT_MSG_NEWSET, NLM_F_CREATE, &numbers), 0);
    for part in 0..3u32 {
        let keys: Vec<Attrs> = (0..1000)
            .map(|n| element(&(part * 1000 + n).to_be_bytes()))
            .collect();
        let attrs = elements("s", 0, &keys);
        kt_assert_eq!(nft.call(NFT_MSG_NEWSETELEM, NLM_F_CREATE, &attrs), 0);
    }
    let of = Attrs::new()
        .str(NFTA_SET_ELEM_LIST_TABLE, "t")
        .str(NFTA_SET_ELEM_LIST_SET, "s");
    let Some(mut dump) = start(NFT_MSG_GETSETELEM, &of) else {
        return NO_DUMP;
    };
    let mut listed = fill(&mut dump);
    kt_assert!(!dump.ended());
    let other = set("other", 1, 0, 4);
    kt_assert_eq!(nft.call(NFT_MSG_NEWSET, NLM_F_CREATE, &other), 0);
    while !dump.ended() {
        listed.append(&mut fill(&mut dump));
    }
    kt_assert!(listed.len() > 3);
    let sum: usize = listed
        .iter()
        .map(|message| list_len(message, NFTA_SET_ELEM_LIST_ELEMENTS))
        .sum();
    kt_assert_eq!(sum, 3000);

    // `nf_tables_dump_set`: with the set gone, the listing ends in an error.
    let Some(mut dump) = start(NFT_MSG_GETSETELEM, &of) else {
        return NO_DUMP;
    };
    fill(&mut dump);
    let gone = Attrs::new()
        .str(NFTA_SET_TABLE, "t")
        .str(NFTA_SET_NAME, "s");
    kt_assert_eq!(nft.call(NFT_MSG_DELSET, 0, &gone), 0);
    let end = fill(&mut dump);
    kt_assert!(dump.ended() && end.len() == 1);
    kt_assert_eq!(&end[0][16..20], &(-ENOENT).to_ne_bytes());
    TestResult::Pass
}
kernel_test_in!("net/netlink_nft", nft_listing_in_pieces);

/// `NFNL_ABORT_VALIDATE`: a batch without its end (`nft -c`) changes nothing,
/// and says of which message the jumps go too far. In a batch with one Linux
/// says so of every message that adds to the table behind it (`EMLINK`).
fn nft_check_reports_jumps() -> TestResult {
    let nft = Nft::with_input(0x7566_7731);
    let to = |chain: &str, target: &str| rule(chain, &[jump(target)]);
    let bodies = [
        (NFT_MSG_NEWCHAIN, NLM_F_CREATE, chain("a", None, None)),
        (NFT_MSG_NEWCHAIN, NLM_F_CREATE, chain("b", None, None)),
        (NFT_MSG_NEWRULE, APPEND, to("in", "a")),
        (NFT_MSG_NEWRULE, APPEND, to("a", "b")),
        (NFT_MSG_NEWRULE, APPEND, to("b", "a")),
        (NFT_MSG_NEWCHAIN, NLM_F_CREATE, chain("c", None, None)),
        (NFT_MSG_NEWRULE, APPEND, to("in", "c")),
    ];
    let messages: Vec<Vec<u8>> = bodies
        .iter()
        .zip(1..)
        .map(|((kind, flags, attrs), seq)| message(*kind, *flags, nft.family, seq, attrs))
        .collect();
    let whole = batch(&messages);
    let check = &whole[..whole.len() - 20];
    let before = nft.state();
    for request in [&whole[..], check] {
        let refused = errors(&nft.raw(request));
        kt_assert_eq!(refused.as_slice(), [(5, EMLINK), (7, EMLINK)].as_slice());
    }
    // Without the wrong rule there is nothing to say.
    let fine = batch(&messages[..4]);
    kt_assert!(nft.raw(&fine[..fine.len() - 20]).is_empty());
    kt_assert_eq!(nft.state(), before);
    TestResult::Pass
}
kernel_test_in!("net/netlink_nft", nft_check_reports_jumps);

/// `nf_tables_del*`: `NFT_MSG_DESTROY*` passes over what is not there, but not
/// a table or a set that would hold it.
fn nft_destroy_needs_the_table() -> TestResult {
    let nft = Nft::with_input(0x7566_7732);
    // The first attribute names the table "t"; make that "x".
    let gone = |mut attrs: Attrs| {
        attrs.0[4] = b'x';
        attrs
    };
    let one = elements("none", 0, &[element(&[0, 1])]);
    for (kind, attrs, without_table) in [
        (NFT_MSG_DESTROYTABLE, Attrs::new().str(1, "t2"), 0),
        (NFT_MSG_DESTROYCHAIN, chain("none", None, None), ENOENT),
        (NFT_MSG_DESTROYRULE, rule("none", &[]), ENOENT),
        (
            NFT_MSG_DESTROYRULE,
            rule("in", &[]).num64(NFTA_RULE_HANDLE, 99),
            ENOENT,
        ),
        (NFT_MSG_DESTROYSET, set("none", 1, 0, 2), ENOENT),
    ] {
        kt_assert_eq!(nft.call(kind, 0, &attrs), 0);
        kt_assert_eq!(nft.call(kind, 0, &gone(attrs)), without_table);
    }
    kt_assert_eq!(nft.call(NFT_MSG_DESTROYSETELEM, 0, &one), ENOENT);
    kt_assert_eq!(nft.state().1, 1);
    TestResult::Pass
}
kernel_test_in!("net/netlink_nft", nft_destroy_needs_the_table);

/// `nf_tables_newset` for a set that is there: it may get another size, not
/// other keys. Its elements may go by the number that the batch gave it
/// (`nft_set_lookup_global`).
fn nft_named_set_again() -> TestResult {
    let nft = Nft::with_input(0x7566_7733);
    let sized = |id: u32, size: u32| {
        set("s", id, 0, 2).nest(NFTA_SET_DESC, Attrs::new().num(NFTA_SET_DESC_SIZE, size))
    };
    let keys: Vec<Attrs> = (0..3u16).map(|n| element(&n.to_be_bytes())).collect();
    kt_assert_eq!(nft.call(NFT_MSG_NEWSET, NLM_F_CREATE, &sized(1, 2)), 0);
    let three = elements("s", 0, &keys);
    kt_assert_eq!(nft.call(NFT_MSG_NEWSETELEM, 0, &three), ENFILE);
    kt_assert_eq!(nft.call(NFT_MSG_NEWSET, NLM_F_EXCL, &sized(1, 3)), EEXIST);
    let mut list = Attrs::new();
    for key in &keys {
        list = list.nest(NFTA_LIST_ELEM, key.clone());
    }
    let by_number = Attrs::new()
        .str(NFTA_SET_ELEM_LIST_TABLE, "t")
        .num(NFTA_SET_ELEM_LIST_SET_ID, 9)
        .nest(NFTA_SET_ELEM_LIST_ELEMENTS, list);
    kt_assert_eq!(nft.call(NFT_MSG_NEWSETELEM, 0, &by_number), ENOENT);
    let sent = nft.send(&[
        (NFT_MSG_NEWSET, NLM_F_CREATE, sized(9, 3)),
        (NFT_MSG_NEWSETELEM, 0, by_number),
    ]);
    kt_assert!(sent.is_empty());
    kt_assert_eq!(
        nft.call(NFT_MSG_NEWSET, NLM_F_CREATE, &set("s", 1, 0, 4)),
        EEXIST
    );
    // `NFTA_LOOKUP_FLAGS` has one flag.
    let flagged = |flags: u32| {
        let lookup = Attrs::new().str(1, "s").num(2, 1).num(5, flags);
        rule("in", &[load(2, 2, 2), expr("lookup", lookup)])
    };
    kt_assert_eq!(nft.call(NFT_MSG_NEWRULE, APPEND, &flagged(1)), 0);
    kt_assert_eq!(nft.call(NFT_MSG_NEWRULE, APPEND, &flagged(2)), EINVAL);
    TestResult::Pass
}
kernel_test_in!("net/netlink_nft", nft_named_set_again);

/// A sender that sees the events of its batches, as `nft monitor` in another
/// task would if `listens`.
struct Watcher {
    listens: bool,
    seen: SharedRegistryLock<Vec<(bool, Vec<u8>)>>,
}

impl Watcher {
    const PORTID: u32 = 4242;

    /// Of each event since the last call: the message's type, its sequence
    /// number, and whether it is an echo.
    fn take(&self) -> Vec<(u16, u32, bool)> {
        let datagrams = core::mem::take(&mut *self.seen.lock());
        let mut events = Vec::new();
        for (echo, datagram) in &datagrams {
            let mut rest = &datagram[..];
            while let [l0, l1, _, _, kind, 10, _, _, s0, s1, s2, s3, p0, p1, p2, p3, ..] = *rest {
                let portid = u32::from_ne_bytes([p0, p1, p2, p3]);
                let kind = if portid == Self::PORTID {
                    u16::from(kind)
                } else {
                    u16::MAX
                };
                events.push((kind, u32::from_ne_bytes([s0, s1, s2, s3]), *echo));
                let len = usize::from(u16::from_ne_bytes([l0, l1]));
                rest = rest.get(len.max(4)..).unwrap_or(&[]);
            }
        }
        events
    }
}

impl Sender for Watcher {
    fn rest(&self) -> bool {
        false
    }

    fn lock<'a>(&self, mutex: &'a SharedMutex<()>) -> SharedMutexGuard<'a, ()> {
        Alone.lock(mutex)
    }

    fn task(&self) -> (u32, alloc::string::String) {
        (1, "nft".into())
    }

    fn portid(&self) -> u32 {
        Self::PORTID
    }

    fn has_listeners(&self, group: u32) -> bool {
        // NFNLGRP_NFTABLES.
        self.listens && group == 7
    }

    fn notify(&self, _group: u32, datagrams: &[(bool, Vec<u8>)]) {
        self.seen.lock().extend_from_slice(datagrams);
    }

    fn lost(&self, _group: u32) {}
}

/// `nf_tables_commit` tells of what it changed in the order of the batch, of a
/// table's end from the inside out (`nft_flush_table`), and of the new
/// generation last. Without listeners it answers the messages that ask for an
/// echo; of a batch that fails there is nothing to tell.
fn nft_changes_are_told() -> TestResult {
    let nft = Nft::new(0x7566_7734);
    let send = |watcher: &Watcher, messages: &[(u16, u16, Attrs)]| {
        let messages: Vec<Vec<u8>> = messages
            .iter()
            .zip(1..)
            .map(|((kind, flags, attrs), seq)| message(*kind, *flags, nft.family, seq, attrs))
            .collect();
        answer(nft.ns, &batch(&messages), Some(&nft.admin), watcher);
        watcher.take()
    };
    let key = |port: u16| element(&port.to_be_bytes());
    let watcher = Watcher {
        listens: true,
        seen: SharedRegistryLock::new(Vec::new()),
    };
    let made = send(
        &watcher,
        &[
            (NFT_MSG_NEWTABLE, NLM_F_CREATE, table()),
            (
                NFT_MSG_NEWCHAIN,
                NLM_F_CREATE,
                chain("in", Some((1, 0)), None),
            ),
            (NFT_MSG_NEWSET, NLM_F_CREATE, set("ports", 1, 0, 2)),
            (
                NFT_MSG_NEWSETELEM,
                NLM_F_CREATE,
                elements("ports", 1, &[key(22), key(443), key(22)]),
            ),
            (
                NFT_MSG_NEWRULE,
                APPEND,
                rule("in", &[load(2, 2, 2), lookup("ports", 1)]),
            ),
        ],
    );
    let expected = [
        (NFT_MSG_NEWTABLE, 1, false),
        (NFT_MSG_NEWCHAIN, 2, false),
        (NFT_MSG_NEWSET, 3, false),
        (NFT_MSG_NEWSETELEM, 0, false),
        (NFT_MSG_NEWSETELEM, 0, false),
        (NFT_MSG_NEWRULE, 5, false),
        (NFT_MSG_NEWGEN, 0, false),
    ];
    kt_assert_eq!(made.as_slice(), expected.as_slice());
    let failed = send(
        &watcher,
        &[
            (NFT_MSG_NEWCHAIN, NLM_F_CREATE, chain("c", None, None)),
            (NFT_MSG_DELCHAIN, 0, chain("none", None, None)),
        ],
    );
    kt_assert!(failed.is_empty());

    let quiet = Watcher {
        listens: false,
        seen: SharedRegistryLock::new(Vec::new()),
    };
    let echoed = send(
        &quiet,
        &[
            (NFT_MSG_NEWCHAIN, NLM_F_CREATE, chain("c", None, None)),
            (
                NFT_MSG_DELSETELEM,
                NLM_F_ECHO,
                elements("ports", 0, &[key(443)]),
            ),
        ],
    );
    kt_assert_eq!(
        echoed.as_slice(),
        [(NFT_MSG_DELSETELEM, 0, true)].as_slice()
    );
    let gone = send(&watcher, &[(NFT_MSG_DELTABLE, 0, table())]);
    let expected = [
        (NFT_MSG_DELRULE, 1, false),
        (NFT_MSG_DELSET, 1, false),
        (NFT_MSG_DELCHAIN, 1, false),
        (NFT_MSG_DELCHAIN, 1, false),
        (NFT_MSG_DELTABLE, 1, false),
        (NFT_MSG_NEWGEN, 0, false),
    ];
    kt_assert_eq!(gone.as_slice(), expected.as_slice());
    TestResult::Pass
}
kernel_test_in!("net/netlink_nft", nft_changes_are_told);

/// `enum nf_ip_hook_priorities`: a base chain runs before or after tracking
/// and address translation as its priority says, and sees the packet as it is
/// there. Before tracking every packet is of no flow (`nft_ct_get_eval`).
fn nft_chains_run_around_tracking_and_translation() -> TestResult {
    const REMOTE: ([u8; 4], u16) = ([10, 99, 0, 2], 1234);
    const SERVER: ([u8; 4], u16) = ([198, 51, 100, 1], 80);
    const PUBLIC: [u8; 4] = [203, 0, 113, 7];
    // NF_INET_PRE_ROUTING and NF_INET_POST_ROUTING.
    const PRE: u32 = 0;
    const POST: u32 = 4;
    crate::netfilter::__reset_all_for_test();
    filter::init_all_default_hooks();
    let mut nft = Nft::new(0x7566_7740);
    nft.family = NFPROTO_INET;
    crate::netfilter::nat::nat_masquerade_add_in(nft.ns, "wan", [10, 99, 0, 0], 24, PUBLIC);

    let state = |bit: u32| [ct_state(), cmp(0, &bit.to_ne_bytes())];
    let from = |address: [u8; 4]| [load(1, 12, 4), cmp(0, &address)];
    let to = |address: [u8; 4]| [load(1, 16, 4), cmp(0, &address)];
    let (invalid, established, new) = (state(1), state(2), state(8));
    // Each chain counts the packets that its matches are true of.
    let chains: [(&str, u32, i32, Vec<Attrs>); 8] = [
        ("untracked", PRE, -300, invalid.to_vec()),
        ("raw", PRE, -201, established.to_vec()),
        ("new", PRE, -200, new.to_vec()),
        (
            "mangle",
            PRE,
            -150,
            [&established[..], &to(PUBLIC)].concat(),
        ),
        ("filter", PRE, 0, [&established[..], &to(REMOTE.0)].concat()),
        ("before", POST, 0, from(REMOTE.0).to_vec()),
        ("after", POST, 150, from(PUBLIC).to_vec()),
        (
            "answered",
            POST,
            150,
            [&established[..], &from(PUBLIC)].concat(),
        ),
    ];
    let mut messages = alloc::vec![(NFT_MSG_NEWTABLE, NLM_F_CREATE, table())];
    for (name, hook, priority, mut exprs) in chains {
        let hook = Some((hook, priority));
        messages.push((NFT_MSG_NEWCHAIN, NLM_F_CREATE, chain(name, hook, None)));
        exprs.push(expr("counter", Attrs::new().num64(1, 0).num64(2, 0)));
        messages.push((NFT_MSG_NEWRULE, APPEND, rule(name, &exprs)));
    }
    kt_assert!(nft.send(&messages).is_empty());
    let counted = |names: &[&str]| -> Vec<u64> {
        let tables = namespace::get(nft.ns).filter.snapshot();
        let count = |name: &str| {
            let chain = tables.first()?.find_chain(name)?;
            chain
                .rules
                .first()?
                .exprs
                .iter()
                .find_map(|expr| match expr {
                    Expr::Counter(counter) => Some(counter.read().0),
                    _ => None,
                })
        };
        let counts = names.iter().map(|name| count(name).unwrap_or(u64::MAX));
        counts.collect()
    };

    // Through this host, from REMOTE to the server and back.
    let segment = |from: ([u8; 4], u16), to: ([u8; 4], u16), flags: u8| {
        let mut packet = tcp(to.1);
        packet[12..16].copy_from_slice(&from.0);
        packet[16..20].copy_from_slice(&to.0);
        packet[20..22].copy_from_slice(&from.1.to_be_bytes());
        packet[33] = flags;
        packet
    };
    let pass = |packet: &mut Vec<u8>, from: &str, to: &str| {
        let mut ctx = PktCtx::new_ipv4(HookPoint::PreRouting, from, "", packet).with_net_ns(nft.ns);
        ctx.csum_unnecessary = true;
        let accepted = crate::netfilter::nf_dispatch(&mut ctx) == Verdict::Accept;
        let ct = ctx.ct.take();
        let mut ctx = PktCtx::new_ipv4(HookPoint::PostRouting, from, to, packet)
            .with_net_ns(nft.ns)
            .with_conntrack(ct);
        accepted && crate::netfilter::nf_dispatch(&mut ctx) == Verdict::Accept
    };
    let mut syn = segment(REMOTE, SERVER, 0x02);
    kt_assert!(pass(&mut syn, "lan", "wan"));
    kt_assert_eq!(&syn[12..16], &PUBLIC[..]);
    let port = u16::from_be_bytes([syn[20], syn[21]]);
    let sent = counted(&["untracked", "new", "before", "after", "answered"]);
    kt_assert_eq!(sent, alloc::vec![1, 1, 1, 1, 0]);

    let mut answer = segment(SERVER, (PUBLIC, port), 0x12);
    kt_assert!(pass(&mut answer, "wan", "lan"));
    kt_assert_eq!(&answer[16..20], &REMOTE.0[..]);
    let seen = counted(&["untracked", "raw", "new", "mangle", "filter"]);
    kt_assert_eq!(seen, alloc::vec![2, 0, 1, 1, 1]);

    let mut ack = segment(REMOTE, SERVER, 0x10);
    kt_assert!(pass(&mut ack, "lan", "wan"));
    kt_assert_eq!(counted(&["after", "answered"]), alloc::vec![2, 1]);

    // IPv6 packets meet the parts of a hook in the same order.
    let packet = ipv6(6, &tcp(80)[20..]);
    let mut ctx =
        PktCtx::new_ipv6_ref(HookPoint::PreRouting, "lan", "", &packet).with_net_ns(nft.ns);
    ctx.csum_unnecessary = true;
    kt_assert_eq!(crate::netfilter::nf_dispatch(&mut ctx), Verdict::Accept);
    let seen = counted(&["untracked", "raw", "new"]);
    kt_assert_eq!(seen, alloc::vec![4, 0, 2]);
    TestResult::Pass
}
kernel_test_in!(
    "net/netlink_nft",
    nft_chains_run_around_tracking_and_translation
);

/// A copy of the ruleset shares what a batch does not change, and what it
/// replaced is freed once nobody reads it.
fn nft_changes_copy_what_they_touch() -> TestResult {
    let nft = Nft::new(0x7566_7741);
    let other = Attrs::new().str(NFTA_TABLE_NAME, "other");
    kt_assert!(nft
        .send(&[
            (NFT_MSG_NEWTABLE, NLM_F_CREATE, table()),
            (NFT_MSG_NEWTABLE, NLM_F_CREATE, other),
            (NFT_MSG_NEWCHAIN, NLM_F_CREATE, chain("a", None, None)),
            (NFT_MSG_NEWCHAIN, NLM_F_CREATE, chain("b", None, None)),
            (NFT_MSG_NEWRULE, APPEND, rule("a", &[verdict(NF_DROP)])),
            (NFT_MSG_NEWRULE, APPEND, rule("b", &[verdict(NF_DROP)])),
        ])
        .is_empty());
    let namespace = namespace::get(nft.ns);
    let filter = &namespace.filter;
    let old = filter.snapshot();
    let accept = |chain: &str| rule(chain, &[verdict(NF_ACCEPT)]);
    kt_assert_eq!(nft.call(NFT_MSG_NEWRULE, APPEND, &accept("a")), 0);
    let new = filter.snapshot();
    kt_assert_eq!((old.len(), new.len()), (2, 2));
    // Not even looked at again: that would have been another copy.
    kt_assert!(Arc::ptr_eq(&old[1], &new[1]));
    let chains = |name: &str| Some((old[0].find_chain(name)?, new[0].find_chain(name)?));
    let (Some((a, new_a)), Some((b, new_b))) = (chains("a"), chains("b")) else {
        return TestResult::Fail("no chain");
    };
    kt_assert_eq!((a.rules.len(), new_a.rules.len()), (1, 2));
    kt_assert!(Arc::ptr_eq(&a.rules[0], &new_a.rules[0]));
    kt_assert!(Arc::ptr_eq(b, new_b));

    // A reader keeps what it reads, and nobody else does.
    let watched = Arc::downgrade(&old);
    kt_assert_eq!(nft.call(NFT_MSG_NEWRULE, APPEND, &accept("b")), 0);
    kt_assert_eq!(old[0].chains.len(), 2);
    drop(old);
    kt_assert!(watched.upgrade().is_none());
    TestResult::Pass
}
kernel_test_in!("net/netlink_nft", nft_changes_copy_what_they_touch);

/// A namespace has no netfilter state because somebody listed its ruleset or
/// its connections.
fn nft_listing_creates_no_state() -> TestResult {
    let nft = Nft::new(0x7566_7742);
    for kind in [
        NFT_MSG_GETTABLE,
        NFT_MSG_GETCHAIN,
        NFT_MSG_GETRULE,
        NFT_MSG_GETSET,
    ] {
        let request = message(kind, NLM_F_DUMP, NFPROTO_UNSPEC, 1, &Attrs::new());
        let replies = nft.raw(&request);
        kt_assert!(replies.len() == 1 && errors(&replies).is_empty());
    }
    let request = message(NFT_MSG_GETTABLE, 0, NFPROTO_IPV4, 2, &table());
    kt_assert_eq!(errors(&nft.raw(&request)), alloc::vec![(2, ENOENT)]);
    let request = message(NFT_MSG_GETGEN, 0, NFPROTO_UNSPEC, 3, &Attrs::new());
    kt_assert_eq!(nft.raw(&request).len(), 1);
    kt_assert!(conntrack::snapshot_in(nft.ns).is_empty());
    kt_assert!(conntrack::snapshot6_in(nft.ns).is_empty());
    kt_assert!(namespace::lookup(nft.ns).is_none());
    // The first change is the second generation, as in any other.
    kt_assert_eq!(nft.call(NFT_MSG_NEWTABLE, NLM_F_CREATE, &table()), 0);
    kt_assert_eq!(nft.state().0, 2);
    TestResult::Pass
}
kernel_test_in!("net/netlink_nft", nft_listing_creates_no_state);

/// What a program leaves with a table, chain, set or rule is listed with it,
/// up to `NFT_USERDATA_MAXLEN` bytes.
fn nft_userdata_is_kept() -> TestResult {
    let nft = Nft::new(0x7566_7743);
    let kept: Vec<u8> = (0..=255).collect();
    let too_long = [1u8; 257];
    let drop_rule = rule("a", &[verdict(NF_DROP)]);
    for (make, list, kind, attrs) in [
        (
            NFT_MSG_NEWTABLE,
            NFT_MSG_GETTABLE,
            NFTA_TABLE_USERDATA,
            table(),
        ),
        (
            NFT_MSG_NEWCHAIN,
            NFT_MSG_GETCHAIN,
            NFTA_CHAIN_USERDATA,
            chain("a", None, None),
        ),
        (
            NFT_MSG_NEWSET,
            NFT_MSG_GETSET,
            NFTA_SET_USERDATA,
            set("s", 1, 0, 2),
        ),
        (
            NFT_MSG_NEWRULE,
            NFT_MSG_GETRULE,
            NFTA_RULE_USERDATA,
            drop_rule,
        ),
    ] {
        let longer = attrs.clone().raw(kind, &too_long);
        kt_assert_eq!(nft.call(make, APPEND, &longer), ERANGE);
        kt_assert_eq!(nft.call(make, APPEND, &attrs.raw(kind, &kept)), 0);
        let listed = nft.dump(list, &table());
        kt_assert_eq!(listed.len(), 1);
        kt_assert_eq!(attr(&listed[0][20..], kind), Some(&kept[..]));
    }
    TestResult::Pass
}
kernel_test_in!("net/netlink_nft", nft_userdata_is_kept);

/// `nft_flush`: the tables of one name go, of every family where none is
/// given, with their base chains and the rules that need tracking; the others
/// stay as they were.
fn nft_flush_by_name_leaves_the_others() -> TestResult {
    let nft = Nft::new(0x7566_7744);
    let make = |family: u8, name: &str, policy: i32| {
        let hook = Attrs::new()
            .num(NFTA_HOOK_HOOKNUM, 1)
            .num(NFTA_HOOK_PRIORITY, 0);
        let chain = Attrs::new()
            .str(NFTA_CHAIN_TABLE, name)
            .str(NFTA_CHAIN_NAME, "in")
            .nest(NFTA_CHAIN_HOOK, hook)
            .num(NFTA_CHAIN_POLICY, policy as u32);
        let rule = Attrs::new()
            .str(NFTA_RULE_TABLE, name)
            .str(NFTA_RULE_CHAIN, "in")
            .nest(
                NFTA_RULE_EXPRESSIONS,
                Attrs::new().nest(NFTA_LIST_ELEM, ct_state()),
            );
        let table = Attrs::new().str(NFTA_TABLE_NAME, name);
        let request = batch(&[
            message(NFT_MSG_NEWTABLE, NLM_F_CREATE, family, 1, &table),
            message(NFT_MSG_NEWCHAIN, NLM_F_CREATE, family, 2, &chain),
            message(NFT_MSG_NEWRULE, APPEND, family, 3, &rule),
        ]);
        nft.raw(&request).is_empty()
    };
    let tracked = || {
        let filter = &namespace::get(nft.ns).filter;
        [NFPROTO_IPV4, NFPROTO_IPV6].map(|nfproto| filter.uses_conntrack(nfproto))
    };
    let flush = |attrs: &Attrs| {
        let request = message(NFT_MSG_DELTABLE, NLM_F_ACK, NFPROTO_UNSPEC, 1, attrs);
        errors(&nft.raw(&batch(&[request]))) == [(1, 0)]
    };
    kt_assert!(make(NFPROTO_IPV4, "one", NF_ACCEPT));
    kt_assert!(make(NFPROTO_IPV4, "two", NF_DROP));
    kt_assert!(make(NFPROTO_INET, "two", NF_DROP));
    kt_assert!(make(NFPROTO_IPV4, "three", NF_ACCEPT));
    kt_assert_eq!(nft.eval(HookPoint::LocalIn, &tcp(22)), Verdict::Drop);
    kt_assert_eq!(tracked(), [true, true]);

    let two = Attrs::new().str(NFTA_TABLE_NAME, "two");
    kt_assert!(flush(&two));
    let (generation, tables, ..) = nft.state();
    kt_assert_eq!(tables, 2);
    kt_assert_eq!(nft.eval(HookPoint::LocalIn, &tcp(22)), Verdict::Accept);
    kt_assert_eq!(tracked(), [true, false]);
    // There is nothing left of that name to change.
    kt_assert!(flush(&two));
    kt_assert_eq!(nft.state().0, generation);
    kt_assert!(flush(&Attrs::new()));
    kt_assert_eq!(nft.state().1, 0);
    kt_assert_eq!(tracked(), [false, false]);
    TestResult::Pass
}
kernel_test_in!("net/netlink_nft", nft_flush_by_name_leaves_the_others);

/// `nf_hook_entries_grow`: a hook has at most 1024 chains (`E2BIG`), counted for
/// each version of IP, whichever tables they are in.
fn nft_hook_has_so_many_chains() -> TestResult {
    let nft = Nft::new(0x7566_7745);
    let base = |name: &str, hook: u32| chain(name, Some((hook, 0)), None);
    let mut messages = alloc::vec![(NFT_MSG_NEWTABLE, NLM_F_CREATE, table())];
    for number in 0..filter::MAX_HOOK_COUNT {
        let name = alloc::format!("c{number}");
        messages.push((NFT_MSG_NEWCHAIN, NLM_F_CREATE, base(&name, 1)));
    }
    kt_assert!(nft.send(&messages).is_empty());
    let more = |hook: u32| nft.call(NFT_MSG_NEWCHAIN, NLM_F_CREATE, &base("more", hook));
    kt_assert_eq!(more(1), E2BIG);
    // The table and one chain in it, of `family`.
    let elsewhere = |family: u8| {
        let request = batch(&[
            message(NFT_MSG_NEWTABLE, NLM_F_CREATE, family, 1, &table()),
            message(NFT_MSG_NEWCHAIN, NLM_F_CREATE, family, 2, &base("c", 1)),
        ]);
        errors(&nft.raw(&request))
    };
    kt_assert_eq!(elsewhere(NFPROTO_INET), alloc::vec![(2, E2BIG)]);
    kt_assert!(elsewhere(NFPROTO_IPV6).is_empty());
    kt_assert_eq!(more(3), 0);
    let gone = chain("c7", None, None);
    kt_assert_eq!(nft.call(NFT_MSG_DELCHAIN, 0, &gone), 0);
    kt_assert!(elsewhere(NFPROTO_INET).is_empty());
    TestResult::Pass
}
kernel_test_in!("net/netlink_nft", nft_hook_has_so_many_chains);
