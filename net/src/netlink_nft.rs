// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The messages of nf_tables (`net/netfilter/nf_tables_api.c`).
//!
//! `netlink_netfilter` reads the nfnetlink envelope and checks who sends.
//! Here a message of a batch changes the batch's private copy of the ruleset
//! ([`Transaction`]), and a `GET` message lists the ruleset. What Linux does
//! and this evaluator does not is refused with `EOPNOTSUPP`, never taken and
//! left out.

mod events;

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ops::Bound;

use self::events::Events;
use crate::netfilter::filter::{Ruleset, MAX_HOOK_COUNT};
use crate::netfilter::rules::{
    account, padded_key, BaseHook, Chain, Elem, ElemData, ElemKey, NftSet, Rule, Table, KEY_BYTES,
    NFT_SET_ANONYMOUS, NFT_SET_CONSTANT, NFT_SET_INTERVAL, NFT_SET_MAP,
};
use crate::netfilter::{self, HookPoint, NFPROTO_INET, NFPROTO_IPV4, NFPROTO_IPV6, NFPROTO_UNSPEC};
use crate::netlink_dump::{self, Callback, Skb, Walk, EMSGSIZE};
use crate::netlink_netfilter::{
    align, current_ruleset, frame, push_attr, push_string_attr, Sender, NFNL_SUBSYS_NFTABLES,
    NLM_F_APPEND, NLM_F_CREATE, NLM_F_DUMP, NLM_F_EXCL, NLM_F_MULTI, NLM_F_NONREC, NLM_F_REPLACE,
};
use crate::nft_expr::{
    Base, CmpOp, Counter, Data, Expr, Limit, MapTarget, MetaKey, Reg, Verdict, DATA_BYTES,
};

pub(crate) const EPERM: i32 = 1;
pub(crate) const ENOENT: i32 = 2;
pub(crate) const E2BIG: i32 = 7;
pub(crate) const ENOMEM: i32 = 12;
pub(crate) const EBUSY: i32 = 16;
pub(crate) const EEXIST: i32 = 17;
pub(crate) const EINVAL: i32 = 22;
pub(crate) const ENFILE: i32 = 23;
pub(crate) const EMLINK: i32 = 31;
pub(crate) const ERANGE: i32 = 34;
pub(crate) const ENODATA: i32 = 61;
pub(crate) const EOVERFLOW: i32 = 75;
pub(crate) const EOPNOTSUPP: i32 = 95;
pub(crate) const EAFNOSUPPORT: i32 = 97;

/// `enum nf_tables_msg_types`.
pub const NFT_MSG_NEWTABLE: u16 = 0;
pub const NFT_MSG_GETTABLE: u16 = 1;
pub const NFT_MSG_DELTABLE: u16 = 2;
pub const NFT_MSG_NEWCHAIN: u16 = 3;
pub const NFT_MSG_GETCHAIN: u16 = 4;
pub const NFT_MSG_DELCHAIN: u16 = 5;
pub const NFT_MSG_NEWRULE: u16 = 6;
pub const NFT_MSG_GETRULE: u16 = 7;
pub const NFT_MSG_DELRULE: u16 = 8;
pub const NFT_MSG_NEWSET: u16 = 9;
pub const NFT_MSG_GETSET: u16 = 10;
pub const NFT_MSG_DELSET: u16 = 11;
pub const NFT_MSG_NEWSETELEM: u16 = 12;
pub const NFT_MSG_GETSETELEM: u16 = 13;
pub const NFT_MSG_DELSETELEM: u16 = 14;
pub const NFT_MSG_NEWGEN: u16 = 15;
pub const NFT_MSG_GETGEN: u16 = 16;
pub const NFT_MSG_NEWOBJ: u16 = 18;
pub const NFT_MSG_GETOBJ: u16 = 19;
pub const NFT_MSG_DELOBJ: u16 = 20;
pub const NFT_MSG_GETOBJ_RESET: u16 = 21;
pub const NFT_MSG_NEWFLOWTABLE: u16 = 22;
pub const NFT_MSG_GETFLOWTABLE: u16 = 23;
pub const NFT_MSG_DELFLOWTABLE: u16 = 24;
pub const NFT_MSG_GETRULE_RESET: u16 = 25;
pub const NFT_MSG_DESTROYTABLE: u16 = 26;
pub const NFT_MSG_DESTROYCHAIN: u16 = 27;
pub const NFT_MSG_DESTROYRULE: u16 = 28;
pub const NFT_MSG_DESTROYSET: u16 = 29;
pub const NFT_MSG_DESTROYSETELEM: u16 = 30;
pub const NFT_MSG_DESTROYOBJ: u16 = 31;
pub const NFT_MSG_DESTROYFLOWTABLE: u16 = 32;
pub const NFT_MSG_GETSETELEM_RESET: u16 = 33;

pub(crate) const NFTA_GEN_ID: usize = 1;
const NFTA_GEN_PROC_PID: usize = 2;
const NFTA_GEN_PROC_NAME: usize = 3;
/// The type of every entry of a list of expressions or set elements.
pub(crate) const NFTA_LIST_ELEM: usize = 1;

pub(crate) const NFTA_TABLE_NAME: usize = 1;
const NFTA_TABLE_FLAGS: usize = 2;
const NFTA_TABLE_USE: usize = 3;
pub(crate) const NFTA_TABLE_HANDLE: usize = 4;
pub(crate) const NFTA_TABLE_USERDATA: usize = 6;

pub(crate) const NFTA_CHAIN_TABLE: usize = 1;
pub(crate) const NFTA_CHAIN_HANDLE: usize = 2;
pub(crate) const NFTA_CHAIN_NAME: usize = 3;
pub(crate) const NFTA_CHAIN_HOOK: usize = 4;
pub(crate) const NFTA_CHAIN_POLICY: usize = 5;
const NFTA_CHAIN_USE: usize = 6;
pub(crate) const NFTA_CHAIN_TYPE: usize = 7;
const NFTA_CHAIN_COUNTERS: usize = 8;
const NFTA_CHAIN_FLAGS: usize = 10;
pub(crate) const NFTA_CHAIN_USERDATA: usize = 12;
pub(crate) const NFTA_HOOK_HOOKNUM: usize = 1;
pub(crate) const NFTA_HOOK_PRIORITY: usize = 2;
const NFTA_HOOK_DEV: usize = 3;
const NFTA_HOOK_DEVS: usize = 4;
const NFT_CHAIN_BASE: u32 = 1;
const NFT_CHAIN_HW_OFFLOAD: u32 = 2;
const NFT_CHAIN_BINDING: u32 = 4;

pub(crate) const NFTA_RULE_TABLE: usize = 1;
pub(crate) const NFTA_RULE_CHAIN: usize = 2;
pub(crate) const NFTA_RULE_HANDLE: usize = 3;
pub(crate) const NFTA_RULE_EXPRESSIONS: usize = 4;
const NFTA_RULE_COMPAT: usize = 5;
pub(crate) const NFTA_RULE_POSITION: usize = 6;
pub(crate) const NFTA_RULE_USERDATA: usize = 7;
const NFTA_RULE_ID: usize = 9;
const NFTA_RULE_POSITION_ID: usize = 10;
const NFTA_RULE_CHAIN_ID: usize = 11;

pub(crate) const NFTA_SET_TABLE: usize = 1;
pub(crate) const NFTA_SET_NAME: usize = 2;
pub(crate) const NFTA_SET_FLAGS: usize = 3;
pub(crate) const NFTA_SET_KEY_TYPE: usize = 4;
pub(crate) const NFTA_SET_KEY_LEN: usize = 5;
pub(crate) const NFTA_SET_DATA_TYPE: usize = 6;
pub(crate) const NFTA_SET_DATA_LEN: usize = 7;
const NFTA_SET_POLICY: usize = 8;
pub(crate) const NFTA_SET_DESC: usize = 9;
pub(crate) const NFTA_SET_ID: usize = 10;
const NFTA_SET_TIMEOUT: usize = 11;
const NFTA_SET_GC_INTERVAL: usize = 12;
pub(crate) const NFTA_SET_USERDATA: usize = 13;
const NFTA_SET_OBJ_TYPE: usize = 15;
const NFTA_SET_HANDLE: usize = 16;
pub(crate) const NFTA_SET_EXPR: usize = 17;
const NFTA_SET_EXPRESSIONS: usize = 18;
pub(crate) const NFTA_SET_DESC_SIZE: usize = 1;
const NFTA_SET_DESC_CONCAT: usize = 2;
const NFT_SET_CONCAT: u32 = 0x80;
/// Every `enum nft_set_flags`.
const NFT_SET_FLAGS: u32 = 0x1ff;

pub(crate) const NFTA_SET_ELEM_LIST_TABLE: usize = 1;
pub(crate) const NFTA_SET_ELEM_LIST_SET: usize = 2;
pub(crate) const NFTA_SET_ELEM_LIST_ELEMENTS: usize = 3;
pub(crate) const NFTA_SET_ELEM_LIST_SET_ID: usize = 4;
pub(crate) const NFTA_SET_ELEM_KEY: usize = 1;
pub(crate) const NFTA_SET_ELEM_DATA: usize = 2;
pub(crate) const NFTA_SET_ELEM_FLAGS: usize = 3;
const NFTA_SET_ELEM_TIMEOUT: usize = 4;
const NFTA_SET_ELEM_EXPIRATION: usize = 5;
const NFTA_SET_ELEM_USERDATA: usize = 6;
const NFTA_SET_ELEM_EXPR: usize = 7;
const NFTA_SET_ELEM_OBJREF: usize = 9;
const NFTA_SET_ELEM_KEY_END: usize = 10;
const NFTA_SET_ELEM_EXPRESSIONS: usize = 11;
pub(crate) const NFT_SET_ELEM_INTERVAL_END: u32 = 1;
const NFT_SET_ELEM_CATCHALL: u32 = 2;

pub(crate) const NFTA_EXPR_NAME: usize = 1;
pub(crate) const NFTA_EXPR_DATA: usize = 2;
pub(crate) const NFTA_DATA_VALUE: usize = 1;
pub(crate) const NFTA_DATA_VERDICT: usize = 2;
pub(crate) const NFTA_VERDICT_CODE: usize = 1;
pub(crate) const NFTA_VERDICT_CHAIN: usize = 2;
/// `NFT_DATA_VERDICT`, and the bits all reserved types have.
pub(crate) const NFT_DATA_VERDICT: u32 = 0xffff_ff00;

/// Verdicts (`enum nft_verdicts` and `NF_*`).
pub const NFT_CONTINUE: i32 = -1;
pub const NFT_BREAK: i32 = -2;
pub const NFT_JUMP: i32 = -3;
pub const NFT_GOTO: i32 = -4;
pub const NFT_RETURN: i32 = -5;
pub const NF_DROP: i32 = 0;
pub const NF_ACCEPT: i32 = 1;

/// `NFT_NAME_MAXLEN` without the byte that ends a string.
const NAME_LEN: usize = 255;
/// `NFT_USERDATA_MAXLEN`.
const USERDATA_LEN: usize = 256;
/// `NFT_MODULE_AUTOLOAD_LIMIT`.
const TYPE_NAME_LEN: usize = 42;
/// `NFT_RULE_MAXEXPRS`.
const MAX_EXPRS: usize = 128;
/// So many bytes of set elements go into one message at most: the length of an
/// attribute has 16 bits.
const LIST_BYTES: usize = 60 * 1024;
const NLA_TYPE_MASK: u16 = !(3 << 14);

// ── Attributes ───────────────────────────────────────────────────────

/// What an attribute must be like (`struct nla_policy`).
#[derive(Clone, Copy)]
enum Pol {
    /// `NLA_UNSPEC`.
    Any,
    /// `NLA_U32`.
    Be32,
    /// `NLA_U64`.
    Be64,
    /// `NLA_POLICY_MASK(NLA_BE32, mask)`.
    Mask(u32),
    /// `NLA_STRING` of at most so many bytes.
    Str(usize),
    /// `NLA_BINARY` of at most so many bytes; 0 for no limit.
    Binary(usize),
    /// `NLA_NESTED`.
    Nested,
    /// `NLA_POLICY_NESTED_ARRAY`: a list of nested attributes.
    List(&'static [Pol]),
    /// `NLA_REJECT`.
    Reject,
}

/// Attributes by type, as `nla_parse_nested_deprecated` fills `tb`.
type Attrs<'a, const N: usize> = [Option<&'a [u8]>; N];

/// `nla_for_each_attr`: type and value of each attribute, up to the first
/// that is not whole.
fn entries(raw: &[u8]) -> impl Iterator<Item = (usize, &[u8])> {
    let mut rest = raw;
    core::iter::from_fn(move || {
        let [l0, l1, t0, t1] = *rest.first_chunk::<4>()?;
        let len = usize::from(u16::from_ne_bytes([l0, l1]));
        let kind = usize::from(u16::from_ne_bytes([t0, t1]) & NLA_TYPE_MASK);
        let value = rest.get(4..len)?;
        rest = rest.get(align(len)..).unwrap_or(&[]);
        Some((kind, value))
    })
}

/// `validate_nla` without the strict checks, which nf_tables does not ask
/// for: a value may be longer than its type.
fn check(kind: usize, value: &[u8], policy: &[Pol]) -> Result<(), i32> {
    let fits = match policy.get(kind).copied().unwrap_or(Pol::Any) {
        _ if kind == 0 => true,
        Pol::Any => true,
        Pol::Be32 => value.len() >= 4,
        Pol::Be64 => value.len() >= 8,
        Pol::Mask(mask) => {
            if be32(Some(value)).is_some_and(|value| value & !mask != 0) {
                return Err(EINVAL);
            }
            value.len() >= 4
        }
        Pol::Str(max) => {
            let len = value.strip_suffix(&[0]).unwrap_or(value).len();
            !value.is_empty() && len <= max
        }
        Pol::Binary(max) => max == 0 || value.len() <= max,
        Pol::Nested => value.is_empty() || value.len() >= 4,
        Pol::List(policy) => {
            for (_, entry) in entries(value).filter(|(_, entry)| !entry.is_empty()) {
                if entry.len() < 4 {
                    return Err(ERANGE);
                }
                for (kind, value) in entries(entry) {
                    check(kind, value, policy)?;
                }
            }
            value.is_empty() || value.len() >= 4
        }
        Pol::Reject => return Err(EINVAL),
    };
    if fits {
        Ok(())
    } else {
        Err(ERANGE)
    }
}

/// `nla_parse_nested_deprecated`: of a type given twice the last counts, and
/// types behind the policy's end are passed over.
fn parse<'a, const N: usize>(raw: &'a [u8], policy: &[Pol; N]) -> Result<Attrs<'a, N>, i32> {
    let mut attrs = [None; N];
    for (kind, value) in entries(raw) {
        check(kind, value, policy)?;
        if kind != 0 {
            if let Some(attr) = attrs.get_mut(kind) {
                *attr = Some(value);
            }
        }
    }
    Ok(attrs)
}

fn be32(value: Option<&[u8]>) -> Option<u32> {
    Some(u32::from_be_bytes(*value?.first_chunk()?))
}

fn be64(value: Option<&[u8]>) -> Option<u64> {
    Some(u64::from_be_bytes(*value?.first_chunk()?))
}

/// `nft_parse_u32_check`.
fn be32_up_to(value: Option<&[u8]>, max: u32) -> Result<u32, i32> {
    match be32(value) {
        Some(value) if value <= max => Ok(value),
        Some(_) => Err(ERANGE),
        None => Err(EINVAL),
    }
}

/// A name up to its first zero byte (`nla_strdup`), `EINVAL` without one.
fn name(value: Option<&[u8]>) -> Result<&str, i32> {
    let value = value.ok_or(EINVAL)?;
    let end = value.iter().position(|b| *b == 0).unwrap_or(value.len());
    core::str::from_utf8(&value[..end]).map_err(|_| EINVAL)
}

fn put_be32(body: &mut Vec<u8>, kind: usize, value: u32) {
    push_attr(body, kind as u16, &value.to_be_bytes());
}

fn put_be64(body: &mut Vec<u8>, kind: usize, value: u64) {
    push_attr(body, kind as u16, &value.to_be_bytes());
}

fn put(body: &mut Vec<u8>, kind: usize, value: &[u8]) {
    push_attr(body, kind as u16, value);
}

fn put_name(body: &mut Vec<u8>, kind: usize, value: &str) {
    push_string_attr(body, kind as u16, value);
}

/// `NFTA_*_USERDATA`, which an object without has not.
fn put_userdata(body: &mut Vec<u8>, kind: usize, value: &[u8]) {
    if !value.is_empty() {
        put(body, kind, value);
    }
}

const TABLE: [Pol; 8] = [
    Pol::Any,
    Pol::Str(NAME_LEN),
    // `NFT_TABLE_F_MASK`.
    Pol::Mask(7),
    Pol::Any,
    Pol::Be64,
    Pol::Any,
    Pol::Binary(USERDATA_LEN),
    Pol::Any,
];

const CHAIN: [Pol; 13] = [
    Pol::Any,
    Pol::Str(NAME_LEN),
    Pol::Be64,
    Pol::Str(NAME_LEN),
    Pol::Nested,
    Pol::Be32,
    Pol::Any,
    Pol::Str(TYPE_NAME_LEN),
    Pol::Nested,
    Pol::Any,
    // `NFT_CHAIN_FLAGS`.
    Pol::Mask(NFT_CHAIN_BASE | NFT_CHAIN_HW_OFFLOAD | NFT_CHAIN_BINDING),
    Pol::Be32,
    Pol::Binary(USERDATA_LEN),
];

const HOOK: [Pol; 5] = [
    Pol::Any,
    Pol::Be32,
    Pol::Be32,
    // `IFNAMSIZ - 1`.
    Pol::Str(15),
    Pol::Any,
];

const EXPR: [Pol; 3] = [Pol::Any, Pol::Str(TYPE_NAME_LEN), Pol::Nested];

const RULE: [Pol; 12] = [
    Pol::Any,
    Pol::Str(NAME_LEN),
    Pol::Str(NAME_LEN),
    Pol::Be64,
    Pol::List(&EXPR),
    Pol::Nested,
    Pol::Be64,
    Pol::Binary(USERDATA_LEN),
    Pol::Any,
    Pol::Be32,
    Pol::Be32,
    Pol::Be32,
];

const SET: [Pol; 21] = [
    Pol::Any,
    Pol::Str(NAME_LEN),
    Pol::Str(NAME_LEN),
    Pol::Mask(NFT_SET_FLAGS),
    Pol::Be32,
    Pol::Be32,
    Pol::Be32,
    Pol::Be32,
    Pol::Be32,
    Pol::Nested,
    Pol::Be32,
    Pol::Be64,
    Pol::Be32,
    Pol::Binary(USERDATA_LEN),
    Pol::Any,
    Pol::Be32,
    Pol::Be64,
    Pol::Nested,
    Pol::List(&EXPR),
    Pol::Reject,
    Pol::Reject,
];

/// `nft_concat_policy`.
const FIELD: [Pol; 2] = [Pol::Any, Pol::Be32];

const SET_DESC: [Pol; 3] = [Pol::Any, Pol::Be32, Pol::List(&FIELD)];

const ELEM: [Pol; 12] = [
    Pol::Any,
    Pol::Nested,
    Pol::Nested,
    Pol::Mask(NFT_SET_ELEM_INTERVAL_END | NFT_SET_ELEM_CATCHALL),
    Pol::Be64,
    Pol::Be64,
    Pol::Binary(USERDATA_LEN),
    Pol::Nested,
    Pol::Any,
    Pol::Str(NAME_LEN),
    Pol::Nested,
    Pol::List(&EXPR),
];

const ELEM_LIST: [Pol; 5] = [
    Pol::Any,
    Pol::Str(NAME_LEN),
    Pol::Str(NAME_LEN),
    Pol::List(&ELEM),
    Pol::Be32,
];

const DATA: [Pol; 3] = [Pol::Any, Pol::Binary(0), Pol::Nested];

const VERDICT: [Pol; 4] = [Pol::Any, Pol::Be32, Pol::Str(NAME_LEN), Pol::Be32];

/// `nft_data_init` of a value: 1 to `max` bytes long.
fn value(raw: Option<&[u8]>, max: usize) -> Result<&[u8], i32> {
    let data = parse(raw.ok_or(EINVAL)?, &DATA)?;
    match data[NFTA_DATA_VALUE] {
        Some([]) | None => Err(EINVAL),
        Some(value) if value.len() > max => Err(EOVERFLOW),
        Some(value) => Ok(value),
    }
}

/// [`value`] in an expression.
fn data(raw: Option<&[u8]>) -> Result<Data, i32> {
    Data::new(value(raw, DATA_BYTES)?).ok_or(EOVERFLOW)
}

/// `nft_data_init` and `nft_verdict_init` of a verdict in `table`.
fn verdict(table: &Table, raw: Option<&[u8]>) -> Result<Verdict, i32> {
    let data = parse(raw.ok_or(EINVAL)?, &DATA)?;
    if data[NFTA_DATA_VALUE].is_some() {
        return Err(EINVAL);
    }
    let verdict = parse(data[NFTA_DATA_VERDICT].ok_or(EINVAL)?, &VERDICT)?;
    let code = be32(verdict[NFTA_VERDICT_CODE]).ok_or(EINVAL)? as i32;
    Ok(match code {
        NF_ACCEPT => Verdict::Accept,
        NF_DROP => Verdict::Drop,
        NFT_CONTINUE => Verdict::Continue,
        NFT_BREAK => Verdict::Break,
        NFT_RETURN => Verdict::Return,
        NFT_JUMP | NFT_GOTO => {
            if verdict[NFTA_VERDICT_CHAIN].is_none() && verdict[3].is_some() {
                // `NFTA_VERDICT_CHAIN_ID`, of a chain bound to this rule.
                return Err(EOPNOTSUPP);
            }
            let chain = table
                .find_chain(name(verdict[NFTA_VERDICT_CHAIN])?)
                .ok_or(ENOENT)?;
            if chain.base.is_some() {
                return Err(EOPNOTSUPP);
            }
            Verdict::Jump {
                chain: chain.handle,
                goto: code == NFT_GOTO,
            }
        }
        _ => return Err(EINVAL),
    })
}

// ── Expressions ──────────────────────────────────────────────────────

/// Sets made by a batch by their `NFTA_SET_ID`: handles of table and set.
type SetIds = BTreeMap<u32, (u64, u64)>;

/// `nft_set_lookup_global`.
fn find_set<'a>(
    table: &'a Table,
    ids: &SetIds,
    set: Option<&[u8]>,
    id: Option<&[u8]>,
) -> Result<&'a Arc<NftSet>, i32> {
    match name(set) {
        Ok(name) => {
            if let Some(set) = table.find_set(name) {
                return Ok(set);
            }
        }
        // A set that this batch made may go by its number alone.
        Err(errno) if id.is_none() => return Err(errno),
        Err(_) => {}
    }
    be32(id)
        .and_then(|id| ids.get(&id))
        .filter(|(in_table, _)| *in_table == table.handle)
        .and_then(|(_, handle)| crate::nft_expr::find_set(&table.sets, *handle))
        .ok_or(ENOENT)
}

/// The expressions of one rule being read (`nf_tables_newexpr`).
struct Reader<'a> {
    table: &'a Table,
    ids: &'a SetIds,
    /// `reg_inited`: registers that hold something, a bit each.
    stored: u16,
    /// Anonymous sets the rule looks into.
    bound: Vec<u64>,
}

/// `NFTA_*` of an expression, up to the most any of them has here.
type ExprAttrs<'a> = Attrs<'a, 8>;

impl Reader<'_> {
    /// `nft_parse_register_load`: `len` bytes that were stored before.
    fn load(&self, number: Option<&[u8]>, len: usize) -> Result<Reg, i32> {
        let reg = register(number, len)?;
        if reg.mask(len) & !self.stored != 0 {
            return Err(ENODATA);
        }
        Ok(reg)
    }

    /// `nft_parse_register_store`.
    fn store(&mut self, number: Option<&[u8]>, len: usize) -> Result<Reg, i32> {
        let reg = register(number, len)?;
        self.stored |= reg.mask(len);
        Ok(reg)
    }

    fn rule(&mut self, list: &[u8]) -> Result<Vec<Expr>, i32> {
        let mut exprs = Vec::new();
        for (kind, raw) in entries(list) {
            if kind != NFTA_LIST_ELEM || exprs.len() == MAX_EXPRS {
                return Err(EINVAL);
            }
            exprs.push(self.expr(raw)?);
        }
        Ok(exprs)
    }

    fn expr(&mut self, raw: &[u8]) -> Result<Expr, i32> {
        let expr = parse(raw, &EXPR)?;
        let kind = name(expr[NFTA_EXPR_NAME])?;
        let raw = expr[NFTA_EXPR_DATA].unwrap_or(&[]);
        const NUM: Pol = Pol::Be32;
        const NEST: Pol = Pol::Nested;
        const NONE: Pol = Pol::Any;
        match kind {
            "immediate" => self.immediate(parse(
                raw,
                &[NONE, NUM, NEST, NONE, NONE, NONE, NONE, NONE],
            )?),
            "payload" => self.payload(parse(raw, &[NONE, NUM, NUM, NUM, NUM, NUM, NUM, NUM])?),
            "meta" => {
                // NFTA_META_DREG, NFTA_META_KEY, NFTA_META_SREG.
                let attrs: ExprAttrs<'_> =
                    parse(raw, &[NONE, NUM, NUM, NUM, NONE, NONE, NONE, NONE])?;
                let key = be32(attrs[2]).ok_or(EINVAL)?;
                if attrs[3].is_some() {
                    // Setting a mark or a priority.
                    return Err(if attrs[1].is_some() {
                        EINVAL
                    } else {
                        EOPNOTSUPP
                    });
                }
                let key = MetaKey::from_number(key).ok_or(EOPNOTSUPP)?;
                Ok(Expr::Meta {
                    key,
                    dreg: self.store(attrs[1], key.size())?,
                })
            }
            "ct" => {
                // NFTA_CT_DREG, NFTA_CT_KEY, NFTA_CT_DIRECTION, NFTA_CT_SREG.
                let attrs: ExprAttrs<'_> =
                    parse(raw, &[NONE, NUM, NUM, NONE, NUM, NONE, NONE, NONE])?;
                let key = be32(attrs[2]).ok_or(EINVAL)?;
                if attrs[4].is_some() || key != 0 {
                    // Only `NFT_CT_STATE` has a value.
                    return Err(EOPNOTSUPP);
                }
                if attrs[3].is_some() {
                    return Err(EINVAL);
                }
                Ok(Expr::CtState {
                    dreg: self.store(attrs[1], 4)?,
                })
            }
            "cmp" => {
                // NFTA_CMP_SREG, NFTA_CMP_OP, NFTA_CMP_DATA.
                let attrs: ExprAttrs<'_> =
                    parse(raw, &[NONE, NUM, NUM, NEST, NONE, NONE, NONE, NONE])?;
                let op = CmpOp::from_number(be32(attrs[2]).ok_or(EINVAL)?).ok_or(EINVAL)?;
                let data = data(attrs[3])?;
                Ok(Expr::Cmp {
                    sreg: self.load(attrs[1], data.len())?,
                    op,
                    data,
                })
            }
            "range" => {
                // NFTA_RANGE_SREG, NFTA_RANGE_OP, NFTA_RANGE_FROM_DATA,
                // NFTA_RANGE_TO_DATA.
                let attrs: ExprAttrs<'_> =
                    parse(raw, &[NONE, NUM, NUM, NEST, NEST, NONE, NONE, NONE])?;
                let (from, to) = (data(attrs[3])?, data(attrs[4])?);
                if from.len() != to.len() {
                    return Err(EINVAL);
                }
                let sreg = self.load(attrs[1], from.len())?;
                let op = be32_up_to(attrs[2], 0xff)?;
                if op > 1 {
                    return Err(EINVAL);
                }
                Ok(Expr::Range {
                    sreg,
                    invert: op == 1,
                    from,
                    to,
                })
            }
            "bitwise" => {
                let policy = [NONE, NUM, NUM, NUM, NEST, NEST, NUM, NEST, NUM];
                self.bitwise(parse(raw, &policy)?)
            }
            "byteorder" => {
                // NFTA_BYTEORDER_SREG, _DREG, _OP, _LEN, _SIZE.
                let attrs: ExprAttrs<'_> =
                    parse(raw, &[NONE, NUM, NUM, NUM, NUM, NUM, NONE, NONE])?;
                let op = be32(attrs[3]).ok_or(EINVAL)?;
                let size = be32_up_to(attrs[5], 0xff)?;
                if op > 1 || !matches!(size, 2 | 4 | 8) {
                    return Err(EINVAL);
                }
                if be32_up_to(attrs[4], 0xff)? != size {
                    return Err(EOPNOTSUPP);
                }
                let sreg = self.load(attrs[1], size as usize)?;
                let dreg = self.store(attrs[2], size as usize)?;
                if overlap(sreg, dreg, size as usize) {
                    return Err(EINVAL);
                }
                Ok(Expr::Byteorder {
                    sreg,
                    dreg,
                    hton: op == 1,
                    size: size as u8,
                })
            }
            "lookup" => self.lookup(parse(
                raw,
                // `NFT_LOOKUP_F_INV` is the one flag.
                &[
                    NONE,
                    Pol::Str(NAME_LEN),
                    NUM,
                    NUM,
                    NUM,
                    Pol::Mask(1),
                    NONE,
                    NONE,
                ],
            )?),
            "counter" => {
                // NFTA_COUNTER_BYTES, NFTA_COUNTER_PACKETS.
                let policy = [NONE, Pol::Be64, Pol::Be64, NONE, NONE, NONE, NONE, NONE];
                let attrs: ExprAttrs<'_> = parse(raw, &policy)?;
                Ok(Expr::Counter(Counter::new(
                    be64(attrs[2]).unwrap_or(0),
                    be64(attrs[1]).unwrap_or(0),
                )))
            }
            "limit" => {
                // NFTA_LIMIT_RATE, _UNIT, _BURST, _TYPE, _FLAGS.
                let flags = Pol::Mask(1);
                let policy = [NONE, Pol::Be64, Pol::Be64, NUM, NUM, flags, NONE, NONE];
                let attrs: ExprAttrs<'_> = parse(raw, &policy)?;
                let kind = be32(attrs[4]).unwrap_or(0);
                if kind > 1 {
                    return Err(EOPNOTSUPP);
                }
                let (Some(rate), Some(unit)) = (be64(attrs[1]), be64(attrs[2])) else {
                    return Err(EINVAL);
                };
                if rate == 0 {
                    return Err(EINVAL);
                }
                Limit::new(
                    rate,
                    unit,
                    be32(attrs[3]).unwrap_or(0),
                    kind == 1,
                    be32(attrs[5]).unwrap_or(0) & 1 != 0,
                    narf_scheduler::narf_time::monotonic_ns(),
                )
                .map(Expr::Limit)
                .ok_or(EOVERFLOW)
            }
            // What Linux has and this evaluator has not.
            "connlimit" | "dup" | "dynset" | "exthdr" | "fib" | "flow_offload" | "fwd" | "hash"
            | "inner" | "last" | "log" | "masq" | "match" | "nat" | "notrack" | "numgen"
            | "objref" | "osf" | "queue" | "quota" | "redir" | "reject" | "rt" | "socket"
            | "synproxy" | "target" | "tproxy" | "tunnel" | "xfrm" => Err(EOPNOTSUPP),
            _ => Err(ENOENT),
        }
    }

    /// `nft_immediate_init`: NFTA_IMMEDIATE_DREG, NFTA_IMMEDIATE_DATA.
    fn immediate(&mut self, attrs: ExprAttrs<'_>) -> Result<Expr, i32> {
        if attrs[1].is_none() || attrs[2].is_none() {
            return Err(EINVAL);
        }
        if be32(attrs[1]) == Some(0) {
            return verdict(self.table, attrs[2]).map(Expr::Verdict);
        }
        let data = data(attrs[2])?;
        Ok(Expr::Immediate {
            dreg: self.store(attrs[1], data.len())?,
            data,
        })
    }

    /// `nft_payload_select_ops` and `nft_payload_init`: NFTA_PAYLOAD_DREG,
    /// _BASE, _OFFSET, _LEN, _SREG and what goes with it.
    fn payload(&mut self, attrs: ExprAttrs<'_>) -> Result<Expr, i32> {
        let base = be32(attrs[2]).ok_or(EINVAL)?;
        if attrs[3].is_none() || attrs[4].is_none() {
            return Err(EINVAL);
        }
        let base = match base {
            1 => Base::Network,
            2 => Base::Transport,
            // The link layer's header does not reach the hooks.
            _ => return Err(EOPNOTSUPP),
        };
        if attrs[5].is_some() {
            // Writing into the packet.
            return Err(if attrs[1].is_some() {
                EINVAL
            } else {
                EOPNOTSUPP
            });
        }
        let offset = be32_up_to(attrs[3], u32::from(u16::MAX))? as u16;
        let len = be32_up_to(attrs[4], u32::from(u8::MAX))? as u8;
        Ok(Expr::Payload {
            base,
            offset,
            len,
            dreg: self.store(attrs[1], usize::from(len))?,
        })
    }

    /// `nft_bitwise_init`: NFTA_BITWISE_SREG, _DREG, _LEN, _MASK, _XOR, _OP,
    /// _DATA, _SREG2.
    fn bitwise(&mut self, attrs: Attrs<'_, 9>) -> Result<Expr, i32> {
        let len = be32_up_to(attrs[3], 0xff)? as usize;
        let sreg = self.load(attrs[1], len)?;
        let dreg = self.store(attrs[2], len)?;
        if overlap(sreg, dreg, len) {
            return Err(EINVAL);
        }
        if be32(attrs[6]).unwrap_or(0) != 0 {
            // Only `NFT_BITWISE_MASK_XOR`.
            return Err(EOPNOTSUPP);
        }
        if attrs[7].is_some() || attrs[8].is_some() {
            return Err(EINVAL);
        }
        let (mask, xor) = (data(attrs[4])?, data(attrs[5])?);
        if mask.len() != len || xor.len() != len {
            return Err(EINVAL);
        }
        Ok(Expr::Bitwise {
            sreg,
            dreg,
            mask,
            xor,
        })
    }

    /// `nft_lookup_init`: NFTA_LOOKUP_SET, _SREG, _DREG, _SET_ID, _FLAGS.
    fn lookup(&mut self, attrs: ExprAttrs<'_>) -> Result<Expr, i32> {
        if attrs[1].is_none() || attrs[2].is_none() {
            return Err(EINVAL);
        }
        let set = find_set(self.table, self.ids, attrs[1], attrs[4])?;
        let sreg = self.load(attrs[2], set.key_len as usize)?;
        let invert = be32(attrs[5]).unwrap_or(0) & 1 != 0;
        let is_map = set.flags & NFT_SET_MAP != 0;
        let dreg = match attrs[3] {
            Some(_) if invert || !is_map => return Err(EINVAL),
            Some(number) if set.data_type == NFT_DATA_VERDICT => {
                if be32(Some(number)) != Some(0) {
                    return Err(EINVAL);
                }
                Some(MapTarget::Verdict)
            }
            Some(number) => Some(MapTarget::Reg(
                self.store(Some(number), set.data_len as usize)?,
            )),
            None if is_map && set.is_anonymous() => return Err(EINVAL),
            None => None,
        };
        // `nf_tables_bind_set`.
        if set.is_anonymous() {
            if set.bindings != 0 || self.bound.contains(&set.handle) {
                return Err(EBUSY);
            }
            self.bound.push(set.handle);
        }
        Ok(Expr::Lookup {
            set: set.handle,
            sreg,
            dreg,
            invert,
        })
    }
}

/// `nft_parse_register` and the bounds of `nft_validate_register_store`.
fn register(number: Option<&[u8]>, len: usize) -> Result<Reg, i32> {
    let number = be32(number).ok_or(EINVAL)?;
    let reg = Reg::from_number(number).ok_or(ERANGE)?.ok_or(EINVAL)?;
    if len == 0 {
        return Err(EINVAL);
    }
    if !reg.holds(len) {
        return Err(ERANGE);
    }
    Ok(reg)
}

/// `nft_reg_overlap`: two places of `len` bytes that share registers without
/// being the same.
fn overlap(a: Reg, b: Reg, len: usize) -> bool {
    a != b && a.mask(len) & b.mask(len) != 0
}

/// `nft_verdict_dump` in `NFTA_DATA_VERDICT`.
fn put_verdict(body: &mut Vec<u8>, kind: usize, table: &Table, verdict: Verdict) {
    let (code, chain) = match verdict {
        Verdict::Accept => (NF_ACCEPT, None),
        Verdict::Drop => (NF_DROP, None),
        Verdict::Continue => (NFT_CONTINUE, None),
        Verdict::Break => (NFT_BREAK, None),
        Verdict::Return => (NFT_RETURN, None),
        Verdict::Jump { chain, goto } => (if goto { NFT_GOTO } else { NFT_JUMP }, Some(chain)),
    };
    let mut inner = Vec::new();
    put_be32(&mut inner, NFTA_VERDICT_CODE, code as u32);
    let chain = chain.and_then(|handle| table.chain_index(handle));
    if let Some(chain) = chain.and_then(|index| table.chains.get(index)) {
        put_name(&mut inner, NFTA_VERDICT_CHAIN, &chain.name);
    }
    let mut data = Vec::new();
    put(&mut data, NFTA_DATA_VERDICT, &inner);
    put(body, kind, &data);
}

/// `nft_data_dump` of a value.
fn put_value(body: &mut Vec<u8>, kind: usize, value: &[u8]) {
    let mut data = Vec::new();
    put(&mut data, NFTA_DATA_VALUE, value);
    put(body, kind, &data);
}

/// `nft_expr_dump`: an entry of a list of expressions. `reset` takes the
/// counters back to zero.
fn put_expr(list: &mut Vec<u8>, table: &Table, expr: &Expr, reset: bool) {
    let mut data = Vec::new();
    let kind = match expr {
        Expr::Immediate { dreg, data: value } => {
            put_be32(&mut data, 1, dreg.number());
            put_value(&mut data, 2, value.as_slice());
            "immediate"
        }
        Expr::Verdict(verdict) => {
            put_be32(&mut data, 1, 0);
            put_verdict(&mut data, 2, table, *verdict);
            "immediate"
        }
        Expr::Payload {
            base,
            offset,
            len,
            dreg,
        } => {
            put_be32(&mut data, 1, dreg.number());
            put_be32(&mut data, 2, *base as u32);
            put_be32(&mut data, 3, u32::from(*offset));
            put_be32(&mut data, 4, u32::from(*len));
            "payload"
        }
        Expr::Meta { key, dreg } => {
            put_be32(&mut data, 2, *key as u32);
            put_be32(&mut data, 1, dreg.number());
            "meta"
        }
        Expr::CtState { dreg } => {
            put_be32(&mut data, 1, dreg.number());
            put_be32(&mut data, 2, 0);
            "ct"
        }
        Expr::Cmp {
            sreg,
            op,
            data: value,
        } => {
            put_be32(&mut data, 1, sreg.number());
            put_be32(&mut data, 2, *op as u32);
            put_value(&mut data, 3, value.as_slice());
            "cmp"
        }
        Expr::Range {
            sreg,
            invert,
            from,
            to,
        } => {
            put_be32(&mut data, 1, sreg.number());
            put_be32(&mut data, 2, u32::from(*invert));
            put_value(&mut data, 3, from.as_slice());
            put_value(&mut data, 4, to.as_slice());
            "range"
        }
        Expr::Bitwise {
            sreg,
            dreg,
            mask,
            xor,
        } => {
            put_be32(&mut data, 1, sreg.number());
            put_be32(&mut data, 2, dreg.number());
            put_be32(&mut data, 3, mask.len() as u32);
            put_be32(&mut data, 6, 0);
            put_value(&mut data, 4, mask.as_slice());
            put_value(&mut data, 5, xor.as_slice());
            "bitwise"
        }
        Expr::Byteorder {
            sreg,
            dreg,
            hton,
            size,
        } => {
            put_be32(&mut data, 1, sreg.number());
            put_be32(&mut data, 2, dreg.number());
            put_be32(&mut data, 3, u32::from(*hton));
            put_be32(&mut data, 4, u32::from(*size));
            put_be32(&mut data, 5, u32::from(*size));
            "byteorder"
        }
        Expr::Lookup {
            set,
            sreg,
            dreg,
            invert,
        } => {
            if let Some(set) = crate::nft_expr::find_set(&table.sets, *set) {
                put_name(&mut data, 1, &set.name);
            }
            put_be32(&mut data, 2, sreg.number());
            match dreg {
                Some(MapTarget::Verdict) => put_be32(&mut data, 3, 0),
                Some(MapTarget::Reg(dreg)) => put_be32(&mut data, 3, dreg.number()),
                None => {}
            }
            put_be32(&mut data, 5, u32::from(*invert));
            "lookup"
        }
        Expr::Counter(counter) => {
            let (packets, bytes) = if reset {
                counter.take()
            } else {
                counter.read()
            };
            put_be64(&mut data, 1, bytes);
            put_be64(&mut data, 2, packets);
            "counter"
        }
        Expr::Limit(limit) => {
            put_be64(&mut data, 1, limit.rate);
            put_be64(&mut data, 2, limit.unit_secs);
            put_be32(&mut data, 3, limit.burst);
            put_be32(&mut data, 4, u32::from(limit.bytes));
            put_be32(&mut data, 5, u32::from(limit.invert));
            "limit"
        }
    };
    let mut entry = Vec::new();
    put_name(&mut entry, NFTA_EXPR_NAME, kind);
    put(&mut entry, NFTA_EXPR_DATA, &data);
    put(list, NFTA_LIST_ELEM, &entry);
}

// ── Changes ──────────────────────────────────────────────────────────

/// A message of a batch: what follows its header.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Message<'a> {
    pub kind: u16,
    /// `nlmsg_flags`.
    pub flags: u16,
    /// `nlmsg_seq`.
    pub seq: u32,
    /// `nfgen_family`.
    pub family: u8,
    /// The attributes behind `struct nfgenmsg`.
    pub attrs: &'a [u8],
}

/// An nfnetlink batch being applied to a copy of the ruleset
/// (`nft_pernet(net)->commit_list`).
#[derive(Debug)]
pub(crate) struct Transaction {
    ruleset: Ruleset,
    sets: SetIds,
    /// Rules made by the batch by their `NFTA_RULE_ID`: handles of table and
    /// rule.
    rules: SetIds,
    /// By the handles of table and set, the element that began a range and was
    /// given again (`start_rbe_cookie`).
    starts: BTreeMap<(u64, u64), Option<ElemKey>>,
    /// The anonymous sets that the batch made, by the handles of table and set.
    anonymous: Vec<(u64, u64)>,
    events: Events,
}

/// What a [`Transaction`] has to tell once it is committed.
#[derive(Debug)]
pub(crate) struct Notice(Events);

impl Notice {
    /// Tell of a batch that began with a message of these `nlmsg_flags` and
    /// `nlmsg_seq`.
    pub fn send(self, flags: u16, seq: u32, sender: &dyn Sender) {
        self.0.send(flags, seq, sender);
    }
}

impl Transaction {
    /// Only to see what becomes of `ruleset`.
    pub fn new(ruleset: Ruleset) -> Self {
        Self {
            ruleset,
            sets: SetIds::new(),
            rules: SetIds::new(),
            starts: BTreeMap::new(),
            anonymous: Vec::new(),
            events: Events::default(),
        }
    }

    /// To commit what becomes of `ruleset`, and tell of it.
    pub fn of(ruleset: Ruleset, sender: &dyn Sender) -> Self {
        let events = Events::new(ruleset.next_generation(), sender);
        Self {
            events,
            ..Self::new(ruleset)
        }
    }

    /// The ruleset to commit, unless the batch as a whole is wrong
    /// (`nf_tables_commit`), and what to tell of it once it is. The caller has
    /// looked at the jumps.
    pub fn finish(self) -> Result<(Ruleset, Notice), i32> {
        // "nftables ruleset with unbound set".
        let unbound = self.anonymous.iter().any(|(table, set)| {
            self.ruleset
                .table_by_handle(*table)
                .and_then(|table| crate::nft_expr::find_set(&table.sets, *set))
                .is_some_and(|set| set.bindings == 0)
        });
        if unbound {
            return Err(EINVAL);
        }
        Ok((self.ruleset, Notice(self.events)))
    }

    /// `nf_tables_validate`: whether the jumps go no further than they may.
    pub fn jumps_end(&mut self, rest: &dyn Fn()) -> bool {
        self.ruleset.jumps_end(rest)
    }

    /// One message of the batch (the `NFNL_CB_BATCH` entries of
    /// `nf_tables_cb`).
    pub fn change(&mut self, message: Message<'_>) -> Result<(), i32> {
        match message.kind {
            // `NFT_MSG_DESTROY*`: what is not there needs no deleting. The
            // table, and the set of an element, have to be.
            NFT_MSG_NEWTABLE => self.new_table(message),
            NFT_MSG_DELTABLE | NFT_MSG_DESTROYTABLE => self.del_table(message),
            NFT_MSG_NEWCHAIN => self.new_chain(message),
            NFT_MSG_DELCHAIN | NFT_MSG_DESTROYCHAIN => self.del_chain(message),
            NFT_MSG_NEWRULE => self.new_rule(message),
            NFT_MSG_DELRULE | NFT_MSG_DESTROYRULE => self.del_rule(message),
            NFT_MSG_NEWSET => self.new_set(message),
            NFT_MSG_DELSET | NFT_MSG_DESTROYSET => self.del_set(message),
            NFT_MSG_NEWSETELEM => self.new_elements(message),
            NFT_MSG_DELSETELEM | NFT_MSG_DESTROYSETELEM => self.del_elements(message),
            NFT_MSG_NEWOBJ
            | NFT_MSG_DELOBJ
            | NFT_MSG_DESTROYOBJ
            | NFT_MSG_NEWFLOWTABLE
            | NFT_MSG_DELFLOWTABLE
            | NFT_MSG_DESTROYFLOWTABLE => Err(EOPNOTSUPP),
            _ => Err(EINVAL),
        }
    }

    /// `nf_tables_newtable`.
    fn new_table(&mut self, message: Message<'_>) -> Result<(), i32> {
        let attrs = parse(message.attrs, &TABLE)?;
        // `nft_supported_family`, as far as there are hooks: not arp, bridge
        // and netdev.
        if !matches!(message.family, NFPROTO_IPV4 | NFPROTO_IPV6 | NFPROTO_INET) {
            return Err(EOPNOTSUPP);
        }
        let name = name(attrs[NFTA_TABLE_NAME])?;
        let exists = self.ruleset.table(message.family, name).is_some();
        if exists && message.flags & NLM_F_EXCL != 0 {
            return Err(EEXIST);
        }
        if exists && message.flags & NLM_F_REPLACE != 0 {
            return Err(EOPNOTSUPP);
        }
        // Dormant tables and tables with an owner have no support.
        if be32(attrs[NFTA_TABLE_FLAGS]).unwrap_or(0) != 0 {
            return Err(EOPNOTSUPP);
        }
        if !exists {
            let table = self.ruleset.add_table(message.family, name);
            table.userdata = attrs[NFTA_TABLE_USERDATA].unwrap_or(&[]).to_vec();
            if !table.charge() {
                return Err(ENOMEM);
            }
            let show = |listing: &Listing| listing.table(table);
            self.events.push(&message, 0, false, show);
        }
        Ok(())
    }

    /// `nf_tables_deltable`; without a family, or a table's name or handle,
    /// `nft_flush`.
    fn del_table(&mut self, message: Message<'_>) -> Result<(), i32> {
        let attrs = parse(message.attrs, &TABLE)?;
        let wanted = attrs[NFTA_TABLE_NAME]
            .map(|raw| name(Some(raw)))
            .transpose()?;
        let handle = be64(attrs[NFTA_TABLE_HANDLE]);
        if message.family == NFPROTO_UNSPEC || (wanted.is_none() && handle.is_none()) {
            let goes = |table: &Table| {
                (message.family == NFPROTO_UNSPEC || message.family == table.family)
                    && wanted.is_none_or(|name| name == table.name)
            };
            for table in self.ruleset.tables().iter().filter(|table| goes(table)) {
                self.events.table_gone(&message, table);
            }
            self.ruleset.delete_tables(goes);
            return Ok(());
        }
        let is_it = |table: &Table| {
            table.family == message.family
                && match handle {
                    Some(handle) => table.handle == handle,
                    None => wanted == Some(table.name.as_str()),
                }
        };
        let table = self.ruleset.tables().iter().find(|table| is_it(table));
        let table = match table {
            Some(table) => table,
            None if message.kind == NFT_MSG_DESTROYTABLE => return Ok(()),
            None => return Err(ENOENT),
        };
        if message.flags & NLM_F_NONREC != 0 && !(table.chains.is_empty() && table.sets.is_empty())
        {
            return Err(EBUSY);
        }
        self.events.table_gone(&message, table);
        self.ruleset.delete_tables(is_it);
        Ok(())
    }

    /// `nf_tables_newchain`: create a chain, or change the policy or the name
    /// of one. A chain without `NFTA_CHAIN_HOOK` is a regular chain.
    fn new_chain(&mut self, message: Message<'_>) -> Result<(), i32> {
        let attrs = parse(message.attrs, &CHAIN)?;
        let registered = self.ruleset.next_base_chain();
        let Self {
            ruleset, events, ..
        } = self;
        let table_name = name(attrs[NFTA_CHAIN_TABLE])?;
        let table = ruleset
            .table_mut(message.family, table_name)
            .ok_or(ENOENT)?;
        let mut tell = |table: &Table, handle: u64| {
            let chain = table.chain_index(handle);
            if let Some(chain) = chain.and_then(|index| table.chains.get(index)) {
                let show = |listing: &Listing| listing.chain(table, chain);
                events.push(&message, 0, false, show);
            }
        };
        let hook = attrs[NFTA_CHAIN_HOOK];
        let name = attrs[NFTA_CHAIN_NAME]
            .map(|raw| name(Some(raw)))
            .transpose()?;
        let existing = match be64(attrs[NFTA_CHAIN_HANDLE]) {
            Some(handle) => {
                let index = table.chain_index(handle).ok_or(ENOENT)?;
                Some(&table.chains[index])
            }
            None => table.find_chain(name.ok_or(EINVAL)?),
        };
        let policy = match attrs[NFTA_CHAIN_POLICY] {
            None => None,
            // Only a base chain has a policy.
            Some(_) if existing.map_or(hook.is_none(), |chain| chain.base.is_none()) => {
                return Err(EOPNOTSUPP);
            }
            raw => match be32(raw).map(|policy| policy as i32) {
                Some(NF_DROP) => Some(netfilter::Verdict::Drop),
                Some(NF_ACCEPT) => Some(netfilter::Verdict::Accept),
                _ => return Err(EINVAL),
            },
        };
        let flags = be32(attrs[NFTA_CHAIN_FLAGS]);
        // Counters of a chain itself are not kept.
        if attrs[NFTA_CHAIN_COUNTERS].is_some() {
            return Err(EOPNOTSUPP);
        }
        let Some(chain) = existing else {
            // `nf_tables_addchain`.
            let flags = flags.unwrap_or(0);
            if flags & (NFT_CHAIN_HW_OFFLOAD | NFT_CHAIN_BINDING) != 0 {
                return Err(EOPNOTSUPP);
            }
            let base = match hook {
                Some(hook) => Some(chain_hook(&attrs, hook, None)?),
                None if flags & NFT_CHAIN_BASE != 0 => return Err(EINVAL),
                None => None,
            };
            // `nf_hook_entries_grow`.
            let packets = table.packets();
            if base.is_some_and(|base| ruleset.hooked(packets, base.hook) >= MAX_HOOK_COUNT) {
                return Err(E2BIG);
            }
            let table = ruleset
                .table_mut(message.family, table_name)
                .ok_or(ENOENT)?;
            let handle = table.next_handle();
            let mut chain = Chain::new(String::from(name.ok_or(EINVAL)?), handle, base);
            chain.registered = registered;
            chain.policy = policy.unwrap_or(netfilter::Verdict::Accept);
            chain.userdata = attrs[NFTA_CHAIN_USERDATA].unwrap_or(&[]).to_vec();
            if !chain.charge() {
                return Err(ENOMEM);
            }
            table.add_chain(chain);
            tell(table, handle);
            return Ok(());
        };
        if message.flags & NLM_F_EXCL != 0 {
            return Err(EEXIST);
        }
        if message.flags & NLM_F_REPLACE != 0 {
            return Err(EOPNOTSUPP);
        }
        // `nf_tables_updchain`.
        let own = if chain.base.is_some() {
            NFT_CHAIN_BASE
        } else {
            0
        };
        if flags.unwrap_or(own) | own != own {
            return Err(EOPNOTSUPP);
        }
        if let Some(hook) = hook {
            let current = chain.base.ok_or(EEXIST)?;
            chain_hook(&attrs, hook, Some(current))?;
        }
        let new_name = name.filter(|_| attrs[NFTA_CHAIN_HANDLE].is_some());
        if new_name.is_some_and(|name| table.find_chain(name).is_some()) {
            return Err(EEXIST);
        }
        let handle = chain.handle;
        if let Some(policy) = policy {
            table.chain_mut(handle).ok_or(ENOENT)?.policy = policy;
        }
        if let Some(name) = new_name {
            table.rename_chain(handle, name).ok_or(ENOMEM)?;
        }
        tell(table, handle);
        Ok(())
    }

    /// `nf_tables_delchain`: a chain goes with its rules, unless something
    /// else jumps to it.
    fn del_chain(&mut self, message: Message<'_>) -> Result<(), i32> {
        let attrs = parse(message.attrs, &CHAIN)?;
        let Self {
            ruleset, events, ..
        } = self;
        let table = ruleset
            .table_mut(message.family, name(attrs[NFTA_CHAIN_TABLE])?)
            .ok_or(ENOENT)?;
        let chain = match be64(attrs[NFTA_CHAIN_HANDLE]) {
            Some(handle) => table
                .chain_index(handle)
                .and_then(|index| table.chains.get(index)),
            None => table.find_chain(name(attrs[NFTA_CHAIN_NAME])?),
        };
        let chain = match chain {
            Some(chain) => chain,
            None if message.kind == NFT_MSG_DESTROYCHAIN => return Ok(()),
            None => return Err(ENOENT),
        };
        if message.kind == NFT_MSG_DESTROYCHAIN && attrs[NFTA_CHAIN_HOOK].is_some() {
            return Err(EOPNOTSUPP);
        }
        if chain.jumps != 0 || (message.flags & NLM_F_NONREC != 0 && !chain.rules.is_empty()) {
            return Err(EBUSY);
        }
        let handle = chain.handle;
        let chain = table.take_chain(handle).ok_or(ENOENT)?;
        for rule in &chain.rules {
            events.rule(&message, None, table, &chain, rule);
        }
        let show = |listing: &Listing| listing.chain(table, &chain);
        events.push(&message, 0, true, show);
        for rule in &chain.rules {
            table.unbind(rule);
        }
        Ok(())
    }

    /// `nf_tables_newrule`.
    fn new_rule(&mut self, message: Message<'_>) -> Result<(), i32> {
        let attrs = parse(message.attrs, &RULE)?;
        let flags = message.flags;
        let Self {
            ruleset,
            sets,
            rules,
            events,
            ..
        } = self;
        let table = ruleset
            .table_mut(message.family, name(attrs[NFTA_RULE_TABLE])?)
            .ok_or(ENOENT)?;
        if attrs[NFTA_RULE_CHAIN].is_none() && attrs[NFTA_RULE_CHAIN_ID].is_some() {
            // A chain bound to a rule.
            return Err(EOPNOTSUPP);
        }
        let chain = table
            .find_chain(name(attrs[NFTA_RULE_CHAIN])?)
            .ok_or(ENOENT)?;
        // Where the rule goes: next to, or in place of, another.
        let mut beside = None;
        let replace = flags & NLM_F_REPLACE != 0;
        if let Some(handle) = be64(attrs[NFTA_RULE_HANDLE]) {
            beside = Some(rule_position(chain, handle)?);
            if flags & NLM_F_EXCL != 0 {
                return Err(EEXIST);
            }
            if !replace {
                return Err(EOPNOTSUPP);
            }
        } else {
            if flags & NLM_F_CREATE == 0 || replace {
                return Err(EINVAL);
            }
            if let Some(handle) = be64(attrs[NFTA_RULE_POSITION]) {
                beside = Some(rule_position(chain, handle)?);
            } else if let Some(id) = be32(attrs[NFTA_RULE_POSITION_ID]) {
                beside = Some(rule_by_id(table, chain, rules, id)?);
            }
        }
        if attrs[NFTA_RULE_COMPAT].is_some() {
            // Only extensions of iptables have a use for it.
            return Err(EOPNOTSUPP);
        }
        let mut reader = Reader {
            table,
            ids: sets,
            stored: 0,
            bound: Vec::new(),
        };
        let exprs = match attrs[NFTA_RULE_EXPRESSIONS] {
            Some(list) => reader.rule(list)?,
            None => Vec::new(),
        };
        let index = match beside {
            Some(index) if flags & NLM_F_APPEND != 0 && !replace => index + 1,
            Some(index) => index,
            None if flags & NLM_F_APPEND != 0 => chain.rules.len(),
            None => 0,
        };
        let chain = chain.handle;
        // `NLM_F_REPLACE` keeps the old rule's handle.
        let handle = match be64(attrs[NFTA_RULE_HANDLE]) {
            Some(handle) => handle,
            None => table.next_handle(),
        };
        let userdata = attrs[NFTA_RULE_USERDATA].unwrap_or(&[]).to_vec();
        let rule = Rule::nft(handle, exprs, userdata).ok_or(ENOMEM)?;
        table.bind(&rule);
        let rule = Arc::new(rule);
        let place = &mut table.chain_mut(chain).ok_or(ENOENT)?.rules;
        let old = replace.then(|| place.remove(index));
        place.insert(index, rule.clone());
        let at = table.chain_index(chain).ok_or(ENOENT)?;
        if let Some(old) = &old {
            events.rule(&message, None, table, &table.chains[at], old);
        }
        events.rule(&message, Some(index), table, &table.chains[at], &rule);
        if let Some(old) = old {
            table.unbind(&old);
        }
        if let Some(id) = be32(attrs[NFTA_RULE_ID]) {
            rules.insert(id, (table.handle, handle));
        }
        Ok(())
    }

    /// `nf_tables_delrule`: one rule, all of a chain, or all of a table.
    fn del_rule(&mut self, message: Message<'_>) -> Result<(), i32> {
        let attrs = parse(message.attrs, &RULE)?;
        let Self {
            ruleset,
            rules,
            events,
            ..
        } = self;
        let table = ruleset
            .table_mut(message.family, name(attrs[NFTA_RULE_TABLE])?)
            .ok_or(ENOENT)?;
        // Each with the handle of its chain.
        let mut gone = Vec::new();
        if attrs[NFTA_RULE_CHAIN].is_none() {
            for chain in &mut table.chains {
                if !chain.rules.is_empty() {
                    let handle = chain.handle;
                    let rules = core::mem::take(&mut Arc::make_mut(chain).rules);
                    gone.extend(rules.into_iter().map(|rule| (handle, rule)));
                }
            }
        } else {
            let destroy = message.kind == NFT_MSG_DESTROYRULE;
            let chain = match table.find_chain(name(attrs[NFTA_RULE_CHAIN])?) {
                Some(chain) => chain,
                None if destroy => return Ok(()),
                None => return Err(ENOENT),
            };
            let index = if let Some(handle) = be64(attrs[NFTA_RULE_HANDLE]) {
                match rule_position(chain, handle) {
                    Err(ENOENT) if destroy => return Ok(()),
                    position => Some(position?),
                }
            } else if let Some(id) = be32(attrs[NFTA_RULE_ID]) {
                Some(rule_by_id(table, chain, rules, id)?)
            } else {
                None
            };
            let chain = chain.handle;
            let from = &mut table.chain_mut(chain).ok_or(ENOENT)?.rules;
            match index {
                Some(index) => gone.push((chain, from.remove(index))),
                None => {
                    let rules = core::mem::take(from);
                    gone.extend(rules.into_iter().map(|rule| (chain, rule)));
                }
            }
        }
        for (chain, rule) in &gone {
            if let Some(at) = table.chain_index(*chain) {
                events.rule(&message, None, table, &table.chains[at], rule);
            }
        }
        for (_, rule) in &gone {
            table.unbind(rule);
        }
        Ok(())
    }

    /// `nf_tables_newset`.
    fn new_set(&mut self, message: Message<'_>) -> Result<(), i32> {
        let attrs = parse(message.attrs, &SET)?;
        let id = be32(attrs[NFTA_SET_ID]).ok_or(EINVAL)?;
        let set = read_set(&attrs)?;
        let Self {
            ruleset,
            sets,
            anonymous,
            events,
            ..
        } = self;
        let table = ruleset
            .table_mut(message.family, name(attrs[NFTA_SET_TABLE])?)
            .ok_or(ENOENT)?;
        if let Some(existing) = table.find_set(&set.name) {
            if message.flags & NLM_F_EXCL != 0 {
                return Err(EEXIST);
            }
            if message.flags & NLM_F_REPLACE != 0 || existing.is_anonymous() {
                return Err(EOPNOTSUPP);
            }
            // `nft_set_is_same`; how large it may be, and what it is to be
            // fast at, may differ.
            let same = existing.flags == set.flags
                && existing.key_type == set.key_type
                && existing.key_len == set.key_len
                && existing.data_type == set.data_type
                && existing.data_len == set.data_len
                && existing.fields == set.fields;
            if !same {
                return Err(EEXIST);
            }
            let handle = existing.handle;
            if set.size != 0 && set.size != existing.size {
                // `nft_trans_set_size`.
                table.set_mut(handle).ok_or(ENOENT)?.size = set.size;
            }
            if let Some(set) = crate::nft_expr::find_set(&table.sets, handle) {
                events.push(&message, 0, false, |listing| listing.set(table, set));
            }
            sets.insert(id, (table.handle, handle));
            return Ok(());
        }
        if message.flags & NLM_F_CREATE == 0 {
            return Err(ENOENT);
        }
        let handle = table.next_handle();
        let more = set.name.len() + set.fields.len() + set.userdata.len();
        let set = NftSet {
            name: set_name(table, &set.name)?,
            handle,
            _charge: account::<NftSet>(more).ok_or(ENOMEM)?,
            ..set
        };
        if set.is_anonymous() {
            anonymous.push((table.handle, handle));
        }
        table.add_set(set);
        if let Some(set) = table.sets.last() {
            events.push(&message, 0, false, |listing| listing.set(table, set));
        }
        sets.insert(id, (table.handle, handle));
        Ok(())
    }

    /// `nf_tables_delset`.
    fn del_set(&mut self, message: Message<'_>) -> Result<(), i32> {
        let attrs = parse(message.attrs, &SET)?;
        if message.family == NFPROTO_UNSPEC {
            return Err(EAFNOSUPPORT);
        }
        let Self {
            ruleset, events, ..
        } = self;
        let table = ruleset
            .table_mut(message.family, name(attrs[NFTA_SET_TABLE])?)
            .ok_or(ENOENT)?;
        let set = match be64(attrs[NFTA_SET_HANDLE]) {
            Some(handle) => crate::nft_expr::find_set(&table.sets, handle),
            None => table.find_set(name(attrs[NFTA_SET_NAME])?),
        };
        let set = match set {
            Some(set) => set,
            None if message.kind == NFT_MSG_DESTROYSET => return Ok(()),
            None => return Err(ENOENT),
        };
        if set.bindings != 0 || (message.flags & NLM_F_NONREC != 0 && !set.elements.is_empty()) {
            return Err(EBUSY);
        }
        events.push(&message, 0, true, |listing| listing.set(table, set));
        let handle = set.handle;
        table.remove_set(handle);
        Ok(())
    }

    /// `nf_tables_newsetelem`.
    fn new_elements(&mut self, message: Message<'_>) -> Result<(), i32> {
        let attrs = parse(message.attrs, &ELEM_LIST)?;
        let list = attrs[NFTA_SET_ELEM_LIST_ELEMENTS].ok_or(EINVAL)?;
        let Self {
            ruleset,
            sets,
            starts,
            events,
            ..
        } = self;
        let table = ruleset
            .table_mut(message.family, name(attrs[NFTA_SET_ELEM_LIST_TABLE])?)
            .ok_or(ENOENT)?;
        let set = find_set(
            table,
            sets,
            attrs[NFTA_SET_ELEM_LIST_SET],
            attrs[NFTA_SET_ELEM_LIST_SET_ID],
        )?;
        if set.bindings != 0 && set.flags & (NFT_SET_CONSTANT | NFT_SET_ANONYMOUS) != 0 {
            return Err(EBUSY);
        }
        let handle = set.handle;
        let start = starts.entry((table.handle, handle)).or_default();
        for (_, raw) in entries(list) {
            let added = add_element(table, handle, raw, message.flags, start)?;
            let set = crate::nft_expr::find_set(&table.sets, handle);
            let Some((set, key)) = set.zip(added) else {
                continue;
            };
            let added = set.elements.get_key_value(&key);
            events.push(&unnumbered(message), 0, false, |listing| {
                listing
                    .elements(table, set, added.into_iter(), usize::MAX)
                    .0
            });
            if too_large(set) {
                return Err(ENFILE);
            }
        }
        Ok(())
    }

    /// `nf_tables_delsetelem`: the elements named, or all.
    fn del_elements(&mut self, message: Message<'_>) -> Result<(), i32> {
        let attrs = parse(message.attrs, &ELEM_LIST)?;
        // `NFT_MSG_DESTROYSETELEM` passes over elements that are not there.
        let destroy = message.kind == NFT_MSG_DESTROYSETELEM;
        let Self {
            ruleset, events, ..
        } = self;
        let table = ruleset
            .table_mut(message.family, name(attrs[NFTA_SET_ELEM_LIST_TABLE])?)
            .ok_or(ENOENT)?;
        let set = table
            .find_set(name(attrs[NFTA_SET_ELEM_LIST_SET])?)
            .ok_or(ENOENT)?;
        if set.is_anonymous() {
            return Err(EOPNOTSUPP);
        }
        if set.bindings != 0 && set.flags & NFT_SET_CONSTANT != 0 {
            return Err(EBUSY);
        }
        let handle = set.handle;
        let mut keys = Vec::new();
        if let Some(list) = attrs[NFTA_SET_ELEM_LIST_ELEMENTS] {
            for (_, raw) in entries(list) {
                keys.push(element_key(set, &parse(raw, &ELEM)?)?);
            }
        }
        let mut tell = |table: &Table, key: &ElemKey, elem: &Elem| {
            if let Some(set) = crate::nft_expr::find_set(&table.sets, handle) {
                let gone = core::iter::once((key, elem));
                events.push(&unnumbered(message), 0, true, |listing| {
                    listing.elements(table, set, gone, usize::MAX).0
                });
            }
        };
        let set = table.set_mut(handle).ok_or(ENOENT)?;
        let mut gone = Vec::new();
        if attrs[NFTA_SET_ELEM_LIST_ELEMENTS].is_none() {
            let all = core::mem::take(&mut set.elements);
            for (key, elem) in all.iter() {
                tell(table, key, elem);
            }
            table.uncount_elements(all.values());
            return Ok(());
        }
        let elements = Arc::make_mut(&mut set.elements);
        for key in keys {
            match elements.remove(&key) {
                Some(elem) => gone.push((key, elem)),
                None if destroy => {}
                None => return Err(ENOENT),
            }
        }
        for (key, elem) in &gone {
            tell(table, key, elem);
        }
        table.uncount_elements(gone.iter().map(|(_, elem)| elem));
        Ok(())
    }
}

/// `nf_tables_fill_setelem_info`: an event of an element has no `nlmsg_seq`.
fn unnumbered(message: Message<'_>) -> Message<'_> {
    Message { seq: 0, ..message }
}

/// `nft_chain_parse_hook`: where a base chain runs. `current` is an existing
/// chain's place, which cannot change. The one chain type is "filter".
fn chain_hook(
    attrs: &Attrs<'_, 13>,
    raw: &[u8],
    current: Option<BaseHook>,
) -> Result<BaseHook, i32> {
    let hook = parse(raw, &HOOK)?;
    let num = be32(hook[NFTA_HOOK_HOOKNUM]);
    let priority = be32(hook[NFTA_HOOK_PRIORITY]).map(|priority| priority as i32);
    if let Some(base) = current {
        if num.is_some_and(|num| num != base.hook as u32)
            || priority.is_some_and(|priority| priority != base.priority)
        {
            return Err(EOPNOTSUPP);
        }
    } else if num.is_none() || priority.is_none() {
        return Err(ENOENT);
    }
    if attrs[NFTA_CHAIN_TYPE].is_some() && name(attrs[NFTA_CHAIN_TYPE]) != Ok("filter") {
        return Err(ENOENT);
    }
    let place = match (current, num.and_then(HookPoint::from_hooknum), priority) {
        (Some(base), ..) => base,
        (None, Some(hook), Some(priority)) => BaseHook { hook, priority },
        _ => return Err(EOPNOTSUPP),
    };
    if hook[NFTA_HOOK_DEV].is_some() || hook[NFTA_HOOK_DEVS].is_some() {
        return Err(EOPNOTSUPP);
    }
    Ok(place)
}

/// `nft_rule_lookup`: where the rule with `handle` is in its chain.
fn rule_position(chain: &Chain, handle: u64) -> Result<usize, i32> {
    // In-kernel rules have the handle 0.
    chain.position(handle).filter(|_| handle != 0).ok_or(ENOENT)
}

/// `nft_rule_lookup_byid`: the same for a rule this batch made.
fn rule_by_id(table: &Table, chain: &Chain, ids: &SetIds, id: u32) -> Result<usize, i32> {
    match ids.get(&id) {
        Some((in_table, handle)) if *in_table == table.handle => rule_position(chain, *handle),
        _ => Err(ENOENT),
    }
}

/// `nf_tables_set_alloc_name`: with `%d` in it, the first name of this
/// pattern that is free.
fn set_name(table: &mut Table, pattern: &str) -> Result<String, i32> {
    let Some((before, after)) = pattern.split_once('%') else {
        return Ok(String::from(pattern));
    };
    let after = after.strip_prefix('d').ok_or(EINVAL)?;
    // `NFT_SET_MAX_ANONLEN`.
    if after.contains('%') || pattern.len() >= 16 {
        return Err(EINVAL);
    }
    Ok(table.free_set_name(before, after))
}

/// The set that `NFT_MSG_NEWSET` describes, with the name as given.
fn read_set(attrs: &Attrs<'_, 21>) -> Result<NftSet, i32> {
    let reserved = |kind: u32| kind & NFT_DATA_VERDICT == NFT_DATA_VERDICT;
    let set_name = name(attrs[NFTA_SET_NAME])?;
    let key_type = be32(attrs[NFTA_SET_KEY_TYPE]).unwrap_or(0);
    let key_len = be32(attrs[NFTA_SET_KEY_LEN]).ok_or(EINVAL)?;
    if reserved(key_type) || key_len == 0 || key_len as usize > KEY_BYTES {
        return Err(EINVAL);
    }
    let flags = be32(attrs[NFTA_SET_FLAGS]).unwrap_or(0);
    // No objects, no timeouts, nothing that a rule adds, no counters of
    // elements, no ranges of keys of several parts.
    let known = NFT_SET_ANONYMOUS | NFT_SET_CONSTANT | NFT_SET_INTERVAL | NFT_SET_MAP;
    if flags & !(known | NFT_SET_CONCAT) != 0
        || flags & (NFT_SET_CONCAT | NFT_SET_INTERVAL) == NFT_SET_CONCAT | NFT_SET_INTERVAL
        || attrs[NFTA_SET_EXPR].is_some()
        || attrs[NFTA_SET_EXPRESSIONS].is_some()
    {
        return Err(EOPNOTSUPP);
    }
    let is_map = flags & NFT_SET_MAP != 0;
    if attrs[NFTA_SET_DATA_TYPE].is_some() != is_map
        || attrs[NFTA_SET_OBJ_TYPE].is_some()
        || attrs[NFTA_SET_TIMEOUT].is_some()
        || attrs[NFTA_SET_GC_INTERVAL].is_some()
    {
        return Err(EINVAL);
    }
    let data_type = be32(attrs[NFTA_SET_DATA_TYPE]).unwrap_or(0);
    let data_len = if !is_map {
        0
    } else if data_type == NFT_DATA_VERDICT {
        // `sizeof(struct nft_verdict)`.
        16
    } else {
        let len = be32(attrs[NFTA_SET_DATA_LEN]).ok_or(EINVAL)?;
        if reserved(data_type) || len == 0 || len as usize > KEY_BYTES {
            return Err(EINVAL);
        }
        if len as usize > DATA_BYTES {
            return Err(EOPNOTSUPP);
        }
        len
    };
    let policy = be32(attrs[NFTA_SET_POLICY]).unwrap_or(0);
    if policy > 1 {
        return Err(EOPNOTSUPP);
    }
    // `nf_tables_set_desc_parse`.
    let (mut size, mut fields) = (0, Vec::new());
    if let Some(raw) = attrs[NFTA_SET_DESC] {
        let desc = parse(raw, &SET_DESC)?;
        size = be32(desc[NFTA_SET_DESC_SIZE]).unwrap_or(0);
        if let Some(list) = desc[NFTA_SET_DESC_CONCAT] {
            fields = set_fields(list, key_len)?;
        }
    }
    if (fields.len() > 1) != (flags & NFT_SET_CONCAT != 0) {
        return Err(EINVAL);
    }
    Ok(NftSet {
        name: String::from(set_name),
        handle: 0,
        flags,
        key_type,
        key_len,
        data_type,
        data_len,
        policy,
        size,
        fields,
        userdata: attrs[NFTA_SET_USERDATA].unwrap_or(&[]).to_vec(),
        bindings: 0,
        elements: Arc::default(),
        _charge: Arc::default(),
    })
}

/// `nft_set_desc_concat`: the lengths of the parts of a key of `key_len`
/// bytes, each of which begins a new register.
fn set_fields(list: &[u8], key_len: u32) -> Result<Vec<u8>, i32> {
    let mut fields = Vec::new();
    let mut total = 0u32;
    for (kind, raw) in entries(list) {
        if kind != NFTA_LIST_ELEM {
            return Err(EINVAL);
        }
        // `NFT_REG32_COUNT`.
        if fields.len() == 16 {
            return Err(E2BIG);
        }
        let field = parse(raw, &FIELD)?;
        let len = be32(field[1]).ok_or(EINVAL)?;
        if len == 0 || len > 0xff {
            return Err(EINVAL);
        }
        total += len.next_multiple_of(4);
        fields.push(len as u8);
    }
    if total != key_len {
        return Err(EINVAL);
    }
    Ok(fields)
}

/// `nft_setelem_parse_flags` and `nft_setelem_parse_key`.
fn element_key(set: &NftSet, attrs: &Attrs<'_, 12>) -> Result<ElemKey, i32> {
    let flags = be32(attrs[NFTA_SET_ELEM_FLAGS]).unwrap_or(0);
    let ends = flags & NFT_SET_ELEM_INTERVAL_END != 0;
    if ends && set.flags & NFT_SET_INTERVAL == 0 {
        return Err(EINVAL);
    }
    if flags & NFT_SET_ELEM_CATCHALL != 0 {
        return Err(EOPNOTSUPP);
    }
    // Only ranges of keys of several parts have it.
    if attrs[NFTA_SET_ELEM_KEY_END].is_some() {
        return Err(EINVAL);
    }
    let key = value(attrs[NFTA_SET_ELEM_KEY], KEY_BYTES)?;
    if key.len() != set.key_len as usize {
        return Err(EINVAL);
    }
    Ok((padded_key(key), !ends))
}

/// `nft_add_set_elem`, up to putting the element in.
fn read_element(table: &Table, set: &NftSet, raw: &[u8]) -> Result<(ElemKey, Elem), i32> {
    let attrs = parse(raw, &ELEM)?;
    let key = element_key(set, &attrs)?;
    let ends = !key.1;
    let is_map = set.flags & NFT_SET_MAP != 0;
    if attrs[NFTA_SET_ELEM_DATA].is_some() != (is_map && !ends)
        || attrs[NFTA_SET_ELEM_OBJREF].is_some()
        || attrs[NFTA_SET_ELEM_TIMEOUT].is_some()
        || attrs[NFTA_SET_ELEM_EXPIRATION].is_some()
        || (ends && attrs[NFTA_SET_ELEM_USERDATA].is_some())
    {
        return Err(EINVAL);
    }
    if attrs[NFTA_SET_ELEM_EXPR].is_some() || attrs[NFTA_SET_ELEM_EXPRESSIONS].is_some() {
        return Err(if ends { EINVAL } else { EOPNOTSUPP });
    }
    let data = match attrs[NFTA_SET_ELEM_DATA] {
        None => None,
        raw if set.data_type == NFT_DATA_VERDICT => Some(ElemData::Verdict(verdict(table, raw)?)),
        raw => {
            let value = data(raw)?;
            if value.len() != set.data_len as usize {
                return Err(EINVAL);
            }
            Some(ElemData::Value(value))
        }
    };
    let userdata = attrs[NFTA_SET_ELEM_USERDATA]
        .filter(|raw| !raw.is_empty())
        .map(Arc::from);
    let elem = Elem {
        data,
        userdata,
        _charge: None,
    };
    Ok((key, elem))
}

/// Whether an element can go into its set (`nft_setelem_insert`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Place {
    Free,
    /// An element with this key is there.
    Taken,
    /// `ECANCELED`: so is the end that only says where the first range has not
    /// begun yet.
    Null,
}

/// `__nft_rbtree_insert`, up to putting the element in: whether `key` may
/// begin or end a range in `set`. Ranges that overlap are `EEXIST`. `start` is
/// `start_rbe_cookie`, by which a range that is given again has the end that
/// it had.
fn range_place(set: &NftSet, key: &ElemKey, start: &mut Option<ElemKey>) -> Result<Place, i32> {
    let elements = &set.elements;
    let (bytes, begins) = *key;
    let null = !begins && bytes == [0; KEY_BYTES];
    // `rbe_le` and `rbe_ge`.
    let below = elements.range(..=(bytes, false)).next_back();
    let above = elements.range((bytes, true)..).next();
    let (below, above) = (below.map(|(key, _)| *key), above.map(|(key, _)| *key));
    let ends = |neighbour: Option<ElemKey>| neighbour.is_some_and(|(_, begins)| !begins);
    if null || begins {
        *start = None;
    }
    if begins {
        if above == Some(*key) {
            *start = above;
            return Ok(Place::Taken);
        }
        // Where one range of an anonymous set ends and the next begins, only
        // the beginning is given.
        if below.is_some_and(|(_, begins)| begins) && (!set.is_anonymous() || ends(above)) {
            return Err(EEXIST);
        }
        return Ok(Place::Free);
    }
    if below == Some(*key) {
        if null {
            return Ok(Place::Null);
        }
        let begun = elements.range(..*key).next_back().map(|(key, _)| *key);
        return match start.take() {
            Some(start) if begun != Some(start) => Err(EEXIST),
            _ => Ok(Place::Taken),
        };
    }
    if ends(below) || ends(above) {
        return Err(EEXIST);
    }
    Ok(Place::Free)
}

/// `nft_add_set_elem`: put the element that `raw` describes into the set with
/// handle `set`, and give its key unless it was there before. See
/// [`range_place`] for `start`. The set may be [`too_large`] then.
fn add_element(
    table: &mut Table,
    set: u64,
    raw: &[u8],
    flags: u16,
    start: &mut Option<ElemKey>,
) -> Result<Option<ElemKey>, i32> {
    let found = crate::nft_expr::find_set(&table.sets, set).ok_or(ENOENT)?;
    let (key, mut elem) = read_element(table, found, raw)?;
    let ranges = found.flags & NFT_SET_INTERVAL != 0;
    let existing = found.elements.get(&key);
    let place = match existing {
        _ if ranges => range_place(found, &key, start)?,
        Some(_) => Place::Taken,
        None => Place::Free,
    };
    match place {
        Place::Free => {}
        Place::Null => return Ok(None),
        Place::Taken => {
            let same = existing.is_some_and(|existing| existing.data == elem.data);
            return if same && flags & NLM_F_EXCL == 0 {
                Ok(None)
            } else {
                Err(EEXIST)
            };
        }
    }
    // The nodes of the tree are between half and all full.
    let more = core::mem::size_of::<(ElemKey, Elem)>() / 2
        + elem.userdata.as_ref().map_or(0, |data| data.len());
    elem._charge = Some(account::<(ElemKey, Elem)>(more).ok_or(ENOMEM)?);
    let data = elem.data;
    let set = table.set_mut(set).ok_or(ENOENT)?;
    Arc::make_mut(&mut set.elements).insert(key, elem);
    if let Some(ElemData::Verdict(verdict)) = data {
        table.count_jump(verdict, false);
    }
    Ok(Some(key))
}

/// `nft_set_maxsize`: a range is two elements, and one that only says where the
/// first range has not begun yet is not counted.
fn too_large(set: &NftSet) -> bool {
    let limit = match (set.size, set.flags & NFT_SET_INTERVAL != 0) {
        (0, _) => return false,
        (size, false) => size as usize,
        (size, true) => {
            let null = set.elements.contains_key(&([0; KEY_BYTES], false));
            (size as usize).saturating_mul(2) + usize::from(null)
        }
    };
    set.elements.len() > limit
}

// ── Listing ──────────────────────────────────────────────────────────

/// The generation that messages show, and how they are marked.
struct Listing {
    generation: u32,
    seq: u32,
    /// `NLM_F_MULTI` in a dump.
    flags: u16,
    /// They tell that something was deleted, and say little more than its
    /// name.
    deleted: bool,
}

impl Listing {
    /// `nfnl_msg_put`: a body of `family` that names the generation it shows.
    fn body(&self, family: u8) -> Vec<u8> {
        let mut body = alloc::vec![family, 0, 0, 0];
        body[2..4].copy_from_slice(&(self.generation as u16).to_be_bytes());
        body
    }

    fn message(&self, kind: u16, body: &[u8]) -> Vec<u8> {
        frame(
            (NFNL_SUBSYS_NFTABLES << 8) | kind,
            self.flags,
            self.seq,
            body,
        )
    }

    /// `nf_tables_fill_table_info`.
    fn table(&self, table: &Table) -> Vec<u8> {
        let mut body = self.body(table.family);
        put_name(&mut body, NFTA_TABLE_NAME, &table.name);
        let used = table.chains.len() + table.sets.len();
        put_be32(&mut body, NFTA_TABLE_USE, used as u32);
        put_be64(&mut body, NFTA_TABLE_HANDLE, table.handle);
        if self.deleted {
            return self.message(NFT_MSG_DELTABLE, &body);
        }
        put_be32(&mut body, NFTA_TABLE_FLAGS, 0);
        put_userdata(&mut body, NFTA_TABLE_USERDATA, &table.userdata);
        self.message(NFT_MSG_NEWTABLE, &body)
    }

    /// `nf_tables_fill_chain_info`.
    fn chain(&self, table: &Table, chain: &Chain) -> Vec<u8> {
        let mut body = self.body(table.family);
        put_name(&mut body, NFTA_CHAIN_TABLE, &table.name);
        put_name(&mut body, NFTA_CHAIN_NAME, &chain.name);
        put_be64(&mut body, NFTA_CHAIN_HANDLE, chain.handle);
        if self.deleted {
            return self.message(NFT_MSG_DELCHAIN, &body);
        }
        if let Some(base) = chain.base {
            let mut hook = Vec::new();
            put_be32(&mut hook, NFTA_HOOK_HOOKNUM, base.hook as u32);
            put_be32(&mut hook, NFTA_HOOK_PRIORITY, base.priority as u32);
            put(&mut body, NFTA_CHAIN_HOOK, &hook);
            let policy = match chain.policy {
                netfilter::Verdict::Drop => NF_DROP,
                _ => NF_ACCEPT,
            };
            put_be32(&mut body, NFTA_CHAIN_POLICY, policy as u32);
            put_name(&mut body, NFTA_CHAIN_TYPE, "filter");
            put_be32(&mut body, NFTA_CHAIN_FLAGS, NFT_CHAIN_BASE);
        }
        let used = (chain.rules.len() as u32).saturating_add(chain.jumps);
        put_be32(&mut body, NFTA_CHAIN_USE, used);
        put_userdata(&mut body, NFTA_CHAIN_USERDATA, &chain.userdata);
        self.message(NFT_MSG_NEWCHAIN, &body)
    }

    /// `nf_tables_fill_rule_info`; `before` is the handle of the rule in
    /// front, which only a dump gives.
    fn rule(
        &self,
        table: &Table,
        chain: &Chain,
        rule: &Rule,
        before: Option<u64>,
        reset: bool,
    ) -> Vec<u8> {
        let mut body = self.body(table.family);
        put_name(&mut body, NFTA_RULE_TABLE, &table.name);
        put_name(&mut body, NFTA_RULE_CHAIN, &chain.name);
        put_be64(&mut body, NFTA_RULE_HANDLE, rule.handle);
        if let Some(before) = before {
            put_be64(&mut body, NFTA_RULE_POSITION, before);
        }
        let mut list = Vec::new();
        for expr in &rule.exprs {
            put_expr(&mut list, table, expr, reset);
        }
        put(&mut body, NFTA_RULE_EXPRESSIONS, &list);
        put_userdata(&mut body, NFTA_RULE_USERDATA, &rule.userdata);
        let kind = if self.deleted {
            NFT_MSG_DELRULE
        } else {
            NFT_MSG_NEWRULE
        };
        self.message(kind, &body)
    }

    /// `nf_tables_fill_set`.
    fn set(&self, table: &Table, set: &NftSet) -> Vec<u8> {
        let mut body = self.body(table.family);
        put_name(&mut body, NFTA_SET_TABLE, &table.name);
        put_name(&mut body, NFTA_SET_NAME, &set.name);
        put_be64(&mut body, NFTA_SET_HANDLE, set.handle);
        if self.deleted {
            return self.message(NFT_MSG_DELSET, &body);
        }
        if set.flags != 0 {
            put_be32(&mut body, NFTA_SET_FLAGS, set.flags);
        }
        put_be32(&mut body, NFTA_SET_KEY_TYPE, set.key_type);
        put_be32(&mut body, NFTA_SET_KEY_LEN, set.key_len);
        if set.flags & NFT_SET_MAP != 0 {
            put_be32(&mut body, NFTA_SET_DATA_TYPE, set.data_type);
            put_be32(&mut body, NFTA_SET_DATA_LEN, set.data_len);
        }
        if set.policy != 0 {
            put_be32(&mut body, NFTA_SET_POLICY, set.policy);
        }
        put_userdata(&mut body, NFTA_SET_USERDATA, &set.userdata);
        let mut desc = Vec::new();
        if set.size != 0 {
            put_be32(&mut desc, NFTA_SET_DESC_SIZE, set.size);
        }
        if set.fields.len() > 1 {
            let mut fields = Vec::new();
            for len in &set.fields {
                let mut field = Vec::new();
                put_be32(&mut field, 1, u32::from(*len));
                put(&mut fields, NFTA_LIST_ELEM, &field);
            }
            put(&mut desc, NFTA_SET_DESC_CONCAT, &fields);
        }
        put(&mut body, NFTA_SET_DESC, &desc);
        self.message(NFT_MSG_NEWSET, &body)
    }

    /// `nf_tables_fill_setelem`: as many of the `elements` of `set` as go into
    /// one message of `room` bytes, the last of them, and whether they were all.
    fn elements<'e>(
        &self,
        table: &Table,
        set: &NftSet,
        elements: impl Iterator<Item = (&'e ElemKey, &'e Elem)>,
        room: usize,
    ) -> (Vec<u8>, Option<ElemKey>, bool) {
        let mut body = self.body(table.family);
        put_name(&mut body, NFTA_SET_ELEM_LIST_TABLE, &table.name);
        put_name(&mut body, NFTA_SET_ELEM_LIST_SET, &set.name);
        // Less the headers of the message and of the list.
        let room = room.saturating_sub(16 + body.len() + 4).min(LIST_BYTES);
        let mut list = Vec::new();
        let (mut last, mut all) = (None, true);
        for (whole, elem) in elements {
            let (key, begins) = whole;
            let mut entry = Vec::new();
            put_value(
                &mut entry,
                NFTA_SET_ELEM_KEY,
                &key[..(set.key_len as usize).min(KEY_BYTES)],
            );
            match elem.data {
                Some(ElemData::Value(value)) => {
                    put_value(&mut entry, NFTA_SET_ELEM_DATA, value.as_slice());
                }
                Some(ElemData::Verdict(verdict)) => {
                    put_verdict(&mut entry, NFTA_SET_ELEM_DATA, table, verdict);
                }
                None => {}
            }
            if !begins {
                put_be32(&mut entry, NFTA_SET_ELEM_FLAGS, NFT_SET_ELEM_INTERVAL_END);
            }
            if let Some(userdata) = &elem.userdata {
                put(&mut entry, NFTA_SET_ELEM_USERDATA, userdata);
            }
            if list.len() + 4 + entry.len().next_multiple_of(4) > room {
                all = false;
                break;
            }
            put(&mut list, NFTA_LIST_ELEM, &entry);
            last = Some(*whole);
        }
        put(&mut body, NFTA_SET_ELEM_LIST_ELEMENTS, &list);
        let kind = if self.deleted {
            NFT_MSG_DELSETELEM
        } else {
            NFT_MSG_NEWSETELEM
        };
        (self.message(kind, &body), last, all)
    }

    /// `nft_get_set_elem`: the element a request names.
    fn element(&self, table: &Table, set: &NftSet, raw: &[u8]) -> Result<Vec<u8>, i32> {
        let key = element_key(set, &parse(raw, &ELEM)?)?;
        let found = if set.flags & NFT_SET_INTERVAL == 0 {
            set.elements.get_key_value(&key)
        } else if key.1 {
            // `nft_rbtree_get`: the range around the key.
            set.elements.range(..=key).next_back()
        } else {
            // The end of the range around it, the key itself included.
            set.elements.range(key..).next()
        };
        // The beginning at the key itself answers for an end too.
        let found = found.filter(|((at, begins), _)| *begins == key.1 || (*begins && *at == key.0));
        let found = found.ok_or(ENOENT)?;
        let found = core::iter::once(found);
        Ok(self.elements(table, set, found, usize::MAX).0)
    }
}

/// What a [`Dump`] lists.
#[derive(Debug)]
enum Listed {
    Tables,
    Chains,
    /// Of the table and the chain with these names; the chain's counts only
    /// beside a table's.
    Rules {
        table: Option<String>,
        chain: Option<String>,
        reset: bool,
    },
    /// Of the table with this handle.
    Sets(Option<u64>),
    /// Of the set with these handles of table and set.
    Elements {
        table: u64,
        set: u64,
        last: Option<ElemKey>,
    },
    /// There are none of these to list.
    Nothing,
}

/// A listing being read (`struct netlink_callback`). It keeps its place, not a
/// ruleset: each datagram is made from the ruleset of the moment.
#[derive(Debug)]
pub(crate) struct Dump {
    family: u8,
    seq: u32,
    listed: Listed,
    /// The next table, in it the next chain or set, and in it the next rule. Of
    /// a set's elements, `at[1]` counts: 0 before the first message, 2 behind
    /// the last.
    at: [usize; 3],
}

impl Walk for (u64, Dump) {
    fn min_dump_alloc(&self) -> usize {
        // A rule or a set element with its expressions.
        16384
    }

    fn pass(
        &mut self,
        skb: &mut Skb,
        cb: &mut Callback,
        reader: &dyn netlink_dump::Reader,
    ) -> Result<(), i32> {
        let (net_ns_id, dump) = self;
        let ruleset = current_ruleset(*net_ns_id);
        cb.seq = ruleset.generation();
        loop {
            let place = dump.at;
            let Some(message) = dump.next_of(&ruleset, skb.tailroom())? else {
                return Ok(());
            };
            // Of a set's elements only as many are taken as fit.
            if let Err(error) = skb.put_checked(cb, &message, 0) {
                dump.at = place;
                return Err(error);
            }
            reader.cond_resched();
        }
    }
}

impl Dump {
    /// The next message, made from `ruleset`. An error ends the listing, but for
    /// `EMSGSIZE`: what must not be made in vain is longer than `room`.
    fn next_of(&mut self, ruleset: &Ruleset, room: usize) -> Result<Option<Vec<u8>>, i32> {
        let [at_table, at, at_rule] = &mut self.at;
        let append = matches!(self.listed, Listed::Rules { .. });
        let listing = Listing {
            generation: ruleset.generation(),
            deleted: false,
            seq: self.seq,
            // `__nf_tables_dump_rules` marks rules so.
            flags: NLM_F_MULTI | if append { NLM_F_APPEND } else { 0 },
        };
        if let Listed::Elements { table, set, last } = &mut self.listed {
            // `nf_tables_dump_set`: it may be gone, or another have its name.
            let table = ruleset.table_by_handle(*table).ok_or(ENOENT)?;
            let set = crate::nft_expr::find_set(&table.sets, *set).ok_or(ENOENT)?;
            let from = match (*at, *last) {
                (0, _) | (1, None) => Bound::Unbounded,
                (1, Some(last)) => Bound::Excluded(last),
                _ => return Ok(None),
            };
            let elements = set.elements.range((from, Bound::Unbounded));
            let (message, reached, all) = listing.elements(table, set, elements, room);
            if message.len() > room || (reached.is_none() && !all) {
                return Err(EMSGSIZE);
            }
            *at = if all { 2 } else { 1 };
            *last = reached;
            return Ok(Some(message));
        }
        while let Some(table) = ruleset.tables().get(*at_table) {
            let shown = self.family == NFPROTO_UNSPEC || self.family == table.family;
            let message = match &mut self.listed {
                _ if !shown => None,
                Listed::Nothing | Listed::Elements { .. } => return Ok(None),
                Listed::Tables => (*at == 0).then(|| listing.table(table)),
                Listed::Chains => table
                    .chains
                    .get(*at)
                    .map(|chain| listing.chain(table, chain)),
                Listed::Sets(only) if only.is_some_and(|only| only != table.handle) => None,
                Listed::Sets(_) => table.sets.get(*at).map(|set| listing.set(table, set)),
                Listed::Rules { table: only, .. }
                    if only.as_ref().is_some_and(|only| *only != table.name) =>
                {
                    None
                }
                Listed::Rules {
                    table: only,
                    chain: wanted,
                    reset,
                } => loop {
                    // `nf_tables_dump_rules`.
                    let chain = match wanted {
                        Some(name) if only.is_some() => {
                            (*at == 0).then(|| table.find_chain(name)).flatten()
                        }
                        _ => table.chains.get(*at),
                    };
                    let Some(chain) = chain else {
                        break None;
                    };
                    if let Some(rule) = chain.rules.get(*at_rule) {
                        let before = at_rule.checked_sub(1).and_then(|at| chain.rules.get(at));
                        let before = before.map(|rule| rule.handle);
                        let message = listing.rule(table, chain, rule, before, false);
                        if !*reset {
                            break Some(message);
                        }
                        // The counters start again, so it has to go out.
                        if message.len() > room {
                            return Err(EMSGSIZE);
                        }
                        break Some(listing.rule(table, chain, rule, before, true));
                    }
                    *at += 1;
                    *at_rule = 0;
                },
            };
            let Some(message) = message else {
                *at_table += 1;
                (*at, *at_rule) = (0, 0);
                continue;
            };
            if append {
                *at_rule += 1;
            } else {
                *at += 1;
            }
            return Ok(Some(message));
        }
        Ok(None)
    }
}

/// The answer to a `NFT_MSG_GET*` request.
pub(crate) enum Answer {
    Messages(Vec<Vec<u8>>),
    Dump(Dump),
}

/// `nf_tables_fill_gen_info`.
fn generation_message(generation: u32, seq: u32, sender: &dyn Sender) -> Vec<u8> {
    let listing = Listing {
        generation,
        seq,
        flags: 0,
        deleted: false,
    };
    let (pid, comm) = sender.task();
    let mut body = listing.body(NFPROTO_UNSPEC);
    put_be32(&mut body, NFTA_GEN_ID, generation);
    put_be32(&mut body, NFTA_GEN_PROC_PID, pid);
    put_name(&mut body, NFTA_GEN_PROC_NAME, &comm);
    listing.message(NFT_MSG_NEWGEN, &body)
}

/// Answer a `NFT_MSG_GET*` request (the other entries of `nf_tables_cb`).
pub(crate) fn get(
    ruleset: &Ruleset,
    message: Message<'_>,
    seq: u32,
    sender: &dyn Sender,
) -> Result<Answer, i32> {
    let dump = message.flags & NLM_F_DUMP != 0;
    let family = message.family;
    let listing = Listing {
        generation: ruleset.generation(),
        seq,
        flags: 0,
        deleted: false,
    };
    let find_table = |raw: Option<&[u8]>| ruleset.table(family, name(raw)?).ok_or(ENOENT);
    let mut out = Vec::new();
    let listed = match message.kind {
        NFT_MSG_GETGEN => {
            // It has no dump.
            out.push(generation_message(ruleset.generation(), seq, sender));
            return Ok(Answer::Messages(out));
        }
        NFT_MSG_GETTABLE => {
            let attrs = parse(message.attrs, &TABLE)?;
            if !dump {
                out.push(listing.table(find_table(attrs[NFTA_TABLE_NAME])?));
            }
            Listed::Tables
        }
        NFT_MSG_GETCHAIN => {
            let attrs = parse(message.attrs, &CHAIN)?;
            if !dump {
                let table = find_table(attrs[NFTA_CHAIN_TABLE])?;
                let chain = table
                    .find_chain(name(attrs[NFTA_CHAIN_NAME])?)
                    .ok_or(ENOENT)?;
                out.push(listing.chain(table, chain));
            }
            Listed::Chains
        }
        NFT_MSG_GETRULE | NFT_MSG_GETRULE_RESET => {
            let attrs = parse(message.attrs, &RULE)?;
            let reset = message.kind == NFT_MSG_GETRULE_RESET;
            if !dump {
                let table = find_table(attrs[NFTA_RULE_TABLE])?;
                let chain = table
                    .find_chain(name(attrs[NFTA_RULE_CHAIN])?)
                    .ok_or(ENOENT)?;
                let handle = be64(attrs[NFTA_RULE_HANDLE]).ok_or(EINVAL)?;
                let rule = &chain.rules[rule_position(chain, handle)?];
                out.push(listing.rule(table, chain, rule, None, reset));
            }
            // What is no name is the name of nothing.
            let wanted = |raw: Option<&[u8]>| {
                raw.map(|raw| String::from(name(Some(raw)).unwrap_or_default()))
            };
            Listed::Rules {
                table: wanted(attrs[NFTA_RULE_TABLE]),
                chain: wanted(attrs[NFTA_RULE_CHAIN]),
                reset,
            }
        }
        NFT_MSG_GETSET => {
            let attrs = parse(message.attrs, &SET)?;
            let table = match attrs[NFTA_SET_TABLE] {
                None => None,
                raw => Some(find_table(raw)?),
            };
            if !dump {
                if family == NFPROTO_UNSPEC {
                    return Err(EAFNOSUPPORT);
                }
                let table = table.ok_or(EINVAL)?;
                let set = table.find_set(name(attrs[NFTA_SET_NAME])?).ok_or(ENOENT)?;
                out.push(listing.set(table, set));
            }
            Listed::Sets(table.map(|table| table.handle))
        }
        NFT_MSG_GETSETELEM | NFT_MSG_GETSETELEM_RESET => {
            let attrs = parse(message.attrs, &ELEM_LIST)?;
            let list = attrs[NFTA_SET_ELEM_LIST_ELEMENTS];
            if !dump && list.is_none() {
                return Err(EINVAL);
            }
            let table = find_table(attrs[NFTA_SET_ELEM_LIST_TABLE])?;
            let set = table
                .find_set(name(attrs[NFTA_SET_ELEM_LIST_SET])?)
                .ok_or(ENOENT)?;
            if !dump {
                for (_, raw) in entries(list.unwrap_or(&[])) {
                    out.push(listing.element(table, set, raw)?);
                }
            }
            Listed::Elements {
                table: table.handle,
                set: set.handle,
                last: None,
            }
        }
        NFT_MSG_GETOBJ | NFT_MSG_GETOBJ_RESET | NFT_MSG_GETFLOWTABLE => {
            if !dump {
                return Err(ENOENT);
            }
            Listed::Nothing
        }
        _ => return Err(EINVAL),
    };
    if !dump {
        return Ok(Answer::Messages(out));
    }
    Ok(Answer::Dump(Dump {
        family,
        seq,
        listed,
        at: [0; 3],
    }))
}
