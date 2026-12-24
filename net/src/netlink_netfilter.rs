// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux nfnetlink conntrack and nftables responder.
//!
//! `conntrack -L` sends an `IPCTNL_MSG_CT_GET` dump to
//! `NETLINK_NETFILTER`. Replies are `IPCTNL_MSG_CT_NEW` records sourced from
//! the canonical conntrack snapshot, followed by `NLMSG_DONE`.

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

use crate::netfilter::filter::{Filter, RulePlace, RulesetError};
use crate::netfilter::rules::BaseHook;
use crate::netfilter::HookPoint;

const NLMSG_HDRLEN: usize = 16;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NFNL_MSG_BATCH_BEGIN: u16 = 0x10;
const NFNL_MSG_BATCH_END: u16 = 0x11;
const NLM_F_MULTI: u16 = 2;
const NLM_F_REQUEST: u16 = 1;
const NLM_F_ACK: u16 = 4;
const NLM_F_DUMP: u16 = 0x300;
const NLM_F_REPLACE: u16 = 0x100;
const NLM_F_EXCL: u16 = 0x200;
const NLM_F_NONREC: u16 = 0x100;
const NLM_F_CREATE: u16 = 0x400;
const NLM_F_APPEND: u16 = 0x800;
const NLA_F_NESTED: u16 = 1 << 15;
const NLA_F_NET_BYTEORDER: u16 = 1 << 14;
const NFNL_SUBSYS_CTNETLINK: u16 = 1;
const NFNL_SUBSYS_NFTABLES: u16 = 10;
const IPCTNL_MSG_CT_NEW: u16 = 0;
const IPCTNL_MSG_CT_GET: u16 = 1;
const AF_INET: u8 = 2;
const NFPROTO_UNSPEC: u8 = 0;
const NFT_MSG_NEWTABLE: u16 = 0;
const NFT_MSG_GETTABLE: u16 = 1;
const NFT_MSG_DELTABLE: u16 = 2;
const NFT_MSG_NEWCHAIN: u16 = 3;
const NFT_MSG_GETCHAIN: u16 = 4;
const NFT_MSG_DELCHAIN: u16 = 5;
const NFT_MSG_NEWGEN: u16 = 15;
const NFT_MSG_GETGEN: u16 = 16;
const NFTA_GEN_ID: u16 = 1;
const NFTA_TABLE_NAME: u16 = 1;
const NFTA_TABLE_FLAGS: u16 = 2;
const NFTA_TABLE_USE: u16 = 3;
const NFTA_TABLE_HANDLE: u16 = 4;
const NFTA_CHAIN_TABLE: u16 = 1;
const NFTA_CHAIN_HANDLE: u16 = 2;
const NFTA_CHAIN_NAME: u16 = 3;
const NFTA_CHAIN_HOOK: u16 = 4;
const NFTA_CHAIN_POLICY: u16 = 5;
const NFTA_CHAIN_USE: u16 = 6;
const NFTA_CHAIN_TYPE: u16 = 7;
const NFTA_CHAIN_FLAGS: u16 = 10;
const NFTA_HOOK_HOOKNUM: u16 = 1;
const NFTA_HOOK_PRIORITY: u16 = 2;
const NFTA_HOOK_DEV: u16 = 3;
const NFTA_HOOK_DEVS: u16 = 4;
const NFT_CHAIN_BASE: u32 = 1;
/// Set elements in one message of a dump: 16 KiB, where an attribute ends at
/// 64 KiB.
const ELEMENTS_PER_MESSAGE: usize = 1024;
/// The type of every entry of a list of expressions or set elements.
const NFTA_LIST_ELEM: u16 = 1;
const CTA_TUPLE_ORIG: u16 = 1;
const CTA_TUPLE_REPLY: u16 = 2;
const CTA_STATUS: u16 = 3;
const CTA_TIMEOUT: u16 = 7;
const CTA_ID: u16 = 12;
const CTA_TUPLE_IP: u16 = 1;
const CTA_TUPLE_PROTO: u16 = 2;
const CTA_IP_V4_SRC: u16 = 1;
const CTA_IP_V4_DST: u16 = 2;
const CTA_PROTO_NUM: u16 = 1;
const CTA_PROTO_SRC_PORT: u16 = 2;
const CTA_PROTO_DST_PORT: u16 = 3;
const IPS_SEEN_REPLY: u32 = 1 << 1;
const IPS_ASSURED: u32 = 1 << 2;
const IPS_CONFIRMED: u32 = 1 << 3;
const EINVAL: i32 = 22;
const ENOENT: i32 = 2;
const EPERM: i32 = 1;
const EEXIST: i32 = 17;
const EBUSY: i32 = 16;
const EMLINK: i32 = 31;
const EOPNOTSUPP: i32 = 95;
const NLA_TYPE_MASK: u16 = !(3 << 14);

fn align(len: usize) -> usize {
    (len + 3) & !3
}

fn frame(kind: u16, flags: u16, seq: u32, payload: &[u8]) -> Vec<u8> {
    let len = NLMSG_HDRLEN + payload.len();
    let mut out = Vec::with_capacity(align(len));
    out.extend_from_slice(&(len as u32).to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(&flags.to_ne_bytes());
    out.extend_from_slice(&seq.to_ne_bytes());
    out.extend_from_slice(&0u32.to_ne_bytes());
    out.extend_from_slice(payload);
    out.resize(align(len), 0);
    out
}

fn error(errno: i32, seq: u32, request: &[u8]) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&(-errno).to_ne_bytes());
    payload.extend_from_slice(request);
    frame(NLMSG_ERROR, 0, seq, &payload)
}

fn push_attr(body: &mut Vec<u8>, kind: u16, payload: &[u8]) {
    let len = (4 + payload.len()) as u16;
    body.extend_from_slice(&len.to_ne_bytes());
    body.extend_from_slice(&kind.to_ne_bytes());
    body.extend_from_slice(payload);
    body.resize(align(body.len()), 0);
}

fn push_string_attr(body: &mut Vec<u8>, kind: u16, value: &str) {
    let mut bytes = value.as_bytes().to_vec();
    bytes.push(0);
    push_attr(body, kind, &bytes);
}

fn push_be_u32_attr(body: &mut Vec<u8>, kind: u16, value: u32) {
    push_attr(body, kind | NLA_F_NET_BYTEORDER, &value.to_be_bytes());
}

fn push_be_u64_attr(body: &mut Vec<u8>, kind: u16, value: u64) {
    push_attr(body, kind | NLA_F_NET_BYTEORDER, &value.to_be_bytes());
}

fn tuple(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, proto_num: u8) -> Vec<u8> {
    let mut ip = Vec::new();
    push_attr(&mut ip, CTA_IP_V4_SRC, &src);
    push_attr(&mut ip, CTA_IP_V4_DST, &dst);
    let mut proto = Vec::new();
    push_attr(&mut proto, CTA_PROTO_NUM, &[proto_num]);
    push_attr(&mut proto, CTA_PROTO_SRC_PORT, &sport.to_be_bytes());
    push_attr(&mut proto, CTA_PROTO_DST_PORT, &dport.to_be_bytes());
    let mut out = Vec::new();
    push_attr(&mut out, CTA_TUPLE_IP | NLA_F_NESTED, &ip);
    push_attr(&mut out, CTA_TUPLE_PROTO | NLA_F_NESTED, &proto);
    out
}

fn encode_entry(
    entry: &crate::netfilter::conntrack::ConntrackSnapshot,
    seq: u32,
    multipart: bool,
) -> Vec<u8> {
    let mut body = alloc::vec![AF_INET, 0, 0, 0]; // struct nfgenmsg
    let original = tuple(
        entry.orig_src,
        entry.orig_dst,
        entry.orig_sport,
        entry.orig_dport,
        entry.l4proto_num,
    );
    push_attr(&mut body, CTA_TUPLE_ORIG | NLA_F_NESTED, &original);
    let reply = tuple(
        entry.reply_src,
        entry.reply_dst,
        entry.reply_sport,
        entry.reply_dport,
        entry.l4proto_num,
    );
    push_attr(&mut body, CTA_TUPLE_REPLY | NLA_F_NESTED, &reply);
    let mut status = IPS_CONFIRMED;
    if entry.state != "NEW" {
        status |= IPS_SEEN_REPLY;
    }
    if entry.assured {
        status |= IPS_ASSURED;
    }
    push_attr(&mut body, CTA_STATUS, &status.to_be_bytes());
    push_attr(&mut body, CTA_TIMEOUT, &entry.timeout.to_be_bytes());
    push_attr(&mut body, CTA_ID, &(entry.id as u32).to_be_bytes());
    frame(
        (NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_NEW,
        if multipart { NLM_F_MULTI } else { 0 },
        seq,
        &body,
    )
}

fn find_attr(attrs: &[u8], requested_kind: u16) -> Option<&[u8]> {
    let mut offset = 0;
    while offset + 4 <= attrs.len() {
        let len = u16::from_ne_bytes(attrs[offset..offset + 2].try_into().ok()?) as usize;
        let kind =
            u16::from_ne_bytes(attrs[offset + 2..offset + 4].try_into().ok()?) & NLA_TYPE_MASK;
        if len < 4 || offset + len > attrs.len() {
            return None;
        }
        if kind == requested_kind {
            return Some(&attrs[offset + 4..offset + len]);
        }
        offset += align(len);
    }
    None
}

fn requested_tuple(attrs: &[u8]) -> Option<crate::netfilter::Tuple> {
    let tuple = find_attr(attrs, CTA_TUPLE_ORIG)?;
    let ip = find_attr(tuple, CTA_TUPLE_IP)?;
    let proto = find_attr(tuple, CTA_TUPLE_PROTO)?;
    let src_ip = find_attr(ip, CTA_IP_V4_SRC)?.try_into().ok()?;
    let dst_ip = find_attr(ip, CTA_IP_V4_DST)?.try_into().ok()?;
    let proto_num = *find_attr(proto, CTA_PROTO_NUM)?.first()?;
    let src_port = u16::from_be_bytes(find_attr(proto, CTA_PROTO_SRC_PORT)?.try_into().ok()?);
    let dst_port = u16::from_be_bytes(find_attr(proto, CTA_PROTO_DST_PORT)?.try_into().ok()?);
    Some(crate::netfilter::Tuple {
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        proto: proto_num,
    })
}

fn nft_table_record(
    table: &crate::netfilter::rules::Table,
    handle: u64,
    generation: u32,
    seq: u32,
    multipart: bool,
) -> Vec<u8> {
    let mut body = alloc::vec![AF_INET, 0, 0, 0];
    body[2..4].copy_from_slice(&(generation as u16).to_be_bytes());
    push_string_attr(&mut body, NFTA_TABLE_NAME, &table.name);
    push_be_u32_attr(&mut body, NFTA_TABLE_FLAGS, 0);
    push_be_u32_attr(&mut body, NFTA_TABLE_USE, table.chains.len() as u32);
    push_be_u64_attr(&mut body, NFTA_TABLE_HANDLE, handle);
    frame(
        (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWTABLE,
        if multipart { NLM_F_MULTI } else { 0 },
        seq,
        &body,
    )
}

fn nft_chain_record(
    table: &crate::netfilter::rules::Table,
    chain: &crate::netfilter::rules::Chain,
    handle: u64,
    generation: u32,
    seq: u32,
    multipart: bool,
) -> Vec<u8> {
    let mut body = alloc::vec![AF_INET, 0, 0, 0];
    body[2..4].copy_from_slice(&(generation as u16).to_be_bytes());
    push_string_attr(&mut body, NFTA_CHAIN_TABLE, &table.name);
    push_be_u64_attr(&mut body, NFTA_CHAIN_HANDLE, handle);
    push_string_attr(&mut body, NFTA_CHAIN_NAME, &chain.name);
    if let Some(base) = chain.base {
        let mut hook = Vec::new();
        push_be_u32_attr(&mut hook, NFTA_HOOK_HOOKNUM, base.hook as u32);
        push_be_u32_attr(&mut hook, NFTA_HOOK_PRIORITY, base.priority as u32);
        push_attr(&mut body, NFTA_CHAIN_HOOK | NLA_F_NESTED, &hook);
        push_be_u32_attr(
            &mut body,
            NFTA_CHAIN_POLICY,
            match chain.policy {
                crate::netfilter::Verdict::Drop => 0,
                _ => 1,
            },
        );
        push_string_attr(&mut body, NFTA_CHAIN_TYPE, "filter");
        push_be_u32_attr(&mut body, NFTA_CHAIN_FLAGS, NFT_CHAIN_BASE);
    }
    push_be_u32_attr(&mut body, NFTA_CHAIN_USE, chain.rules.len() as u32);
    frame(
        (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWCHAIN,
        if multipart { NLM_F_MULTI } else { 0 },
        seq,
        &body,
    )
}

fn attr_string(attrs: &[u8], kind: u16) -> Option<&str> {
    let bytes = find_attr(attrs, kind)?;
    let bytes = bytes.strip_suffix(&[0]).unwrap_or(bytes);
    core::str::from_utf8(bytes).ok()
}

/// Run `f` on the ruleset of namespace `net_ns_id`.
fn with_ruleset<R>(net_ns_id: u64, f: impl FnOnce(&Filter) -> R) -> R {
    if net_ns_id == 0 {
        return f(crate::netfilter::filter::filter());
    }
    f(&crate::netfilter::namespace::get(net_ns_id).filter)
}

fn build_nft_get(filter: &Filter, kind: u16, flags: u16, seq: u32, request: &[u8]) -> Vec<Vec<u8>> {
    if kind == NFT_MSG_GETGEN {
        let generation = filter.generation();
        let mut body = alloc::vec![NFPROTO_UNSPEC, 0, 0, 0];
        body[2..4].copy_from_slice(&(generation as u16).to_be_bytes());
        // nf_tables_fill_gen_info uses nla_put_be32, with the plain attribute ID.
        push_attr(&mut body, NFTA_GEN_ID, &generation.to_be_bytes());
        return alloc::vec![frame(
            (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWGEN,
            0,
            seq,
            &body
        )];
    }
    let dump = flags & NLM_F_DUMP == NLM_F_DUMP;
    let attrs = &request[NLMSG_HDRLEN + 4..];
    let requested_table = attr_string(attrs, NFTA_TABLE_NAME);
    // The rule attributes number the chain's name differently.
    let (requested_chain, requested_rule) = if kind == NFT_MSG_GETRULE {
        (
            attr_string(attrs, NFTA_RULE_CHAIN),
            attr_be_u64(attrs, NFTA_RULE_HANDLE),
        )
    } else {
        (attr_string(attrs, NFTA_CHAIN_NAME), None)
    };
    let requested_set =
        attr_string(attrs, NFTA_SET_NAME).or_else(|| attr_string(attrs, NFTA_SET_ELEM_LIST_SET));
    let (generation, ruleset) = filter.snapshot_with_generation();
    let mut out = Vec::new();
    match kind {
        NFT_MSG_GETTABLE => {
            for (table_index, table) in ruleset.iter().enumerate() {
                if requested_table.is_none_or(|name| name == table.name) {
                    out.push(nft_table_record(
                        table,
                        table_index as u64 + 1,
                        generation,
                        seq,
                        dump,
                    ));
                }
            }
        }
        NFT_MSG_GETCHAIN => {
            for (table_index, table) in ruleset.iter().enumerate() {
                if requested_table.is_some_and(|name| name != table.name) {
                    continue;
                }
                for (chain_index, chain) in table.chains.iter().enumerate() {
                    if requested_chain.is_none_or(|name| name == chain.name) {
                        let handle = ((table_index as u64 + 1) << 32) | (chain_index as u64 + 1);
                        out.push(nft_chain_record(
                            table, chain, handle, generation, seq, dump,
                        ));
                    }
                }
            }
        }
        NFT_MSG_GETRULE => {
            for table in ruleset.iter() {
                if requested_table.is_some_and(|name| name != table.name) {
                    continue;
                }
                for chain in table.chains.iter() {
                    if requested_chain.is_some_and(|name| name != chain.name) {
                        continue;
                    }
                    for rule in chain.rules.iter() {
                        if requested_rule.is_some_and(|handle| handle != rule.handle) {
                            continue;
                        }
                        out.push(nft_rule_record(table, chain, rule, generation, seq, dump));
                    }
                }
            }
        }
        NFT_MSG_GETSET => {
            for table in ruleset.iter() {
                if requested_table.is_some_and(|name| name != table.name) {
                    continue;
                }
                for set in table.sets.iter() {
                    if requested_set.is_none_or(|name| name == set.name) {
                        out.push(nft_set_record(table, set, generation, seq, dump));
                    }
                }
            }
        }
        NFT_MSG_GETSETELEM => {
            for table in ruleset.iter() {
                if requested_table.is_some_and(|name| name != table.name) {
                    continue;
                }
                for set in table.sets.iter() {
                    if requested_set.is_some_and(|name| name != set.name) {
                        continue;
                    }
                    // One message, or as many as the elements need.
                    let mut left = set.elements.iter().peekable();
                    loop {
                        let mut body = alloc::vec![AF_INET, 0, 0, 0];
                        body[2..4].copy_from_slice(&(generation as u16).to_be_bytes());
                        push_string_attr(&mut body, NFTA_SET_ELEM_LIST_TABLE, &table.name);
                        push_string_attr(&mut body, NFTA_SET_ELEM_LIST_SET, &set.name);
                        let mut elements = Vec::new();
                        for element in left.by_ref().take(ELEMENTS_PER_MESSAGE) {
                            let mut key = Vec::new();
                            push_data_value(&mut key, *element, set.key_len.clamp(1, 8) as usize);
                            let mut elem = Vec::new();
                            push_attr(&mut elem, NFTA_SET_ELEM_KEY | NLA_F_NESTED, &key);
                            push_attr(&mut elements, NFTA_LIST_ELEM | NLA_F_NESTED, &elem);
                        }
                        push_attr(
                            &mut body,
                            NFTA_SET_ELEM_LIST_ELEMENTS | NLA_F_NESTED,
                            &elements,
                        );
                        out.push(frame(
                            (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWSETELEM,
                            if dump { NLM_F_MULTI } else { 0 },
                            seq,
                            &body,
                        ));
                        if left.peek().is_none() {
                            break;
                        }
                    }
                }
            }
        }
        _ => {}
    }
    if dump {
        out.push(frame(NLMSG_DONE, NLM_F_MULTI, seq, &0i32.to_ne_bytes()));
    } else if out.is_empty() {
        out.push(error(ENOENT, seq, request));
    }
    out
}

fn mutation_error(error: RulesetError) -> i32 {
    match error {
        RulesetError::AlreadyExists => EEXIST,
        RulesetError::NotFound => ENOENT,
        RulesetError::NotEmpty => EBUSY,
        RulesetError::Unsupported => EOPNOTSUPP,
        RulesetError::Loop => EMLINK,
    }
}

/// A `__be32` attribute that may be absent, but not malformed.
fn optional_be_u32(attrs: &[u8], kind: u16) -> Result<Option<u32>, i32> {
    match find_attr(attrs, kind) {
        None => Ok(None),
        Some(raw) => <[u8; 4]>::try_from(raw)
            .map(|raw| Some(u32::from_be_bytes(raw)))
            .map_err(|_| EINVAL),
    }
}

/// `nft_chain_parse_hook`: where a base chain runs. `current` is an existing
/// chain's place, which cannot change. The one chain type is "filter".
fn chain_hook(attrs: &[u8], hook: &[u8], current: Option<BaseHook>) -> Result<BaseHook, i32> {
    let num = optional_be_u32(hook, NFTA_HOOK_HOOKNUM)?;
    let priority = optional_be_u32(hook, NFTA_HOOK_PRIORITY)?.map(|p| p as i32);
    if let Some(base) = current {
        if num.is_some_and(|num| num != base.hook as u32)
            || priority.is_some_and(|priority| priority != base.priority)
        {
            return Err(EOPNOTSUPP);
        }
    } else if num.is_none() || priority.is_none() {
        return Err(ENOENT);
    }
    if find_attr(attrs, NFTA_CHAIN_TYPE).is_some()
        && attr_string(attrs, NFTA_CHAIN_TYPE) != Some("filter")
    {
        return Err(ENOENT);
    }
    if find_attr(hook, NFTA_HOOK_DEV).is_some() || find_attr(hook, NFTA_HOOK_DEVS).is_some() {
        return Err(EOPNOTSUPP);
    }
    match (current, num.and_then(HookPoint::from_hooknum), priority) {
        (Some(base), ..) => Ok(base),
        (None, Some(hook), Some(priority)) => Ok(BaseHook { hook, priority }),
        _ => Err(EOPNOTSUPP),
    }
}

/// `nf_tables_newchain`: create a chain, or update the policy of a base
/// chain. A chain without `NFTA_CHAIN_HOOK` is a regular chain.
fn new_chain(filter: &Filter, table: &str, flags: u16, attrs: &[u8]) -> Result<(), i32> {
    filter.check_table(table).map_err(mutation_error)?;
    if find_attr(attrs, NFTA_CHAIN_HANDLE).is_some() {
        // Chains have no handle of their own to look up.
        return Err(EOPNOTSUPP);
    }
    let name = attr_string(attrs, NFTA_CHAIN_NAME)
        .filter(|name| !name.is_empty())
        .ok_or(EINVAL)?;
    let existing = filter.chain_base(table, name).ok();
    let hook = find_attr(attrs, NFTA_CHAIN_HOOK);
    let policy = match find_attr(attrs, NFTA_CHAIN_POLICY) {
        None => None,
        // Only a base chain has a policy.
        Some(_) if existing.map_or(hook.is_none(), |base| base.is_none()) => {
            return Err(EOPNOTSUPP);
        }
        Some(_) => match optional_be_u32(attrs, NFTA_CHAIN_POLICY)?.map(|p| p as i32) {
            Some(NF_DROP) => Some(crate::netfilter::Verdict::Drop),
            Some(NF_ACCEPT) => Some(crate::netfilter::Verdict::Accept),
            _ => return Err(EINVAL),
        },
    };
    // `NFT_CHAIN_HW_OFFLOAD` and `NFT_CHAIN_BINDING` have no support.
    let chain_flags = optional_be_u32(attrs, NFTA_CHAIN_FLAGS)?.unwrap_or(0);
    if chain_flags & !NFT_CHAIN_BASE != 0 {
        return Err(EOPNOTSUPP);
    }
    let Some(current) = existing else {
        let base = match hook {
            Some(hook) => Some(chain_hook(attrs, hook, None)?),
            None if chain_flags & NFT_CHAIN_BASE != 0 => return Err(EINVAL),
            None => None,
        };
        let policy = policy.unwrap_or(crate::netfilter::Verdict::Accept);
        return filter
            .create_chain(table, name, base, policy)
            .map_err(mutation_error);
    };
    if flags & NLM_F_EXCL != 0 {
        return Err(EEXIST);
    }
    if flags & NLM_F_REPLACE != 0 {
        return Err(EOPNOTSUPP);
    }
    // `nf_tables_updchain`.
    if chain_flags & NFT_CHAIN_BASE != 0 && current.is_none() {
        return Err(EOPNOTSUPP);
    }
    if let Some(hook) = hook {
        if current.is_none() {
            return Err(EEXIST);
        }
        chain_hook(attrs, hook, current)?;
    }
    if let Some(policy) = policy {
        filter.set_policy(table, name, policy);
    }
    Ok(())
}

/// `nf_tables_newrule`: where the rule goes, by the message's flags and the
/// handles it names.
fn rule_place(flags: u16, attrs: &[u8]) -> Result<RulePlace, i32> {
    if [NFTA_RULE_COMPAT, NFTA_RULE_POSITION_ID, NFTA_RULE_CHAIN_ID]
        .iter()
        .any(|kind| find_attr(attrs, *kind).is_some())
    {
        return Err(EOPNOTSUPP);
    }
    if find_attr(attrs, NFTA_RULE_HANDLE).is_some() {
        let handle = attr_be_u64(attrs, NFTA_RULE_HANDLE).ok_or(EINVAL)?;
        if flags & NLM_F_EXCL != 0 {
            return Err(EEXIST);
        }
        if flags & NLM_F_REPLACE == 0 {
            return Err(EOPNOTSUPP);
        }
        return Ok(RulePlace::Replace(handle));
    }
    if flags & NLM_F_CREATE == 0 || flags & NLM_F_REPLACE != 0 {
        return Err(EINVAL);
    }
    let append = flags & NLM_F_APPEND != 0;
    if find_attr(attrs, NFTA_RULE_POSITION).is_some() {
        let handle = attr_be_u64(attrs, NFTA_RULE_POSITION).ok_or(EINVAL)?;
        return Ok(if append {
            RulePlace::After(handle)
        } else {
            RulePlace::Before(handle)
        });
    }
    Ok(if append {
        RulePlace::Tail
    } else {
        RulePlace::Head
    })
}

/// The keys in a list of set elements, each `key_len` bytes long. Elements
/// that are more than a key (an interval's end, a mapping, a timeout) are
/// refused.
fn element_keys(elements: &[u8], key_len: u32) -> Result<Vec<u64>, i32> {
    let mut keys = Vec::new();
    each_attr(elements, |_, elem| {
        each_attr(elem, |kind, value| match kind {
            NFTA_SET_ELEM_KEY | NFTA_SET_ELEM_USERDATA => Ok(()),
            NFTA_SET_ELEM_FLAGS if value.iter().all(|byte| *byte == 0) => Ok(()),
            _ => Err(EOPNOTSUPP),
        })?;
        let key = find_attr(elem, NFTA_SET_ELEM_KEY).ok_or(EINVAL)?;
        if find_attr(key, NFTA_DATA_VALUE).map(<[u8]>::len) != Some(key_len as usize) {
            return Err(EINVAL);
        }
        keys.push(data_value(key).ok_or(EINVAL)?);
        Ok(())
    })?;
    Ok(keys)
}

fn mutate_nft(
    net_ns_id: u64,
    filter: &Filter,
    message: u16,
    flags: u16,
    request: &[u8],
    admin: Option<&crate::netfilter::NetfilterAdminHandle>,
) -> i32 {
    let Some(admin) = admin else {
        return EPERM;
    };
    if admin.net_ns_id() != net_ns_id
        || admin
            .check(crate::netfilter::NetfilterRights::RULESET)
            .is_err()
    {
        return EPERM;
    }
    let attrs = &request[NLMSG_HDRLEN + 4..];
    if let Err(errno) = each_attr(attrs, |_, _| Ok(())) {
        return errno;
    }
    // `NLM_F_NONREC`: delete an object only when it is empty.
    let only_empty = flags & NLM_F_NONREC != 0;
    if message == NFT_MSG_DELTABLE {
        if find_attr(attrs, NFTA_TABLE_HANDLE).is_some() {
            // Tables have no handle of their own to look up.
            return EOPNOTSUPP;
        }
        // `nf_tables_deltable`: of no family, or without a name, it is
        // `flush ruleset`.
        let named = find_attr(attrs, NFTA_TABLE_NAME).is_some();
        if !named || request[NLMSG_HDRLEN] == NFPROTO_UNSPEC {
            let name = attr_string(attrs, NFTA_TABLE_NAME);
            if named && name.is_none() {
                return EINVAL;
            }
            filter.flush(name);
            return 0;
        }
    }
    let table_name = match message {
        NFT_MSG_NEWTABLE | NFT_MSG_DELTABLE => attr_string(attrs, NFTA_TABLE_NAME),
        NFT_MSG_NEWCHAIN | NFT_MSG_DELCHAIN => attr_string(attrs, NFTA_CHAIN_TABLE),
        NFT_MSG_NEWRULE | NFT_MSG_DELRULE => attr_string(attrs, NFTA_RULE_TABLE),
        NFT_MSG_NEWSET | NFT_MSG_DELSET => attr_string(attrs, NFTA_SET_TABLE),
        NFT_MSG_NEWSETELEM | NFT_MSG_DELSETELEM => attr_string(attrs, NFTA_SET_ELEM_LIST_TABLE),
        _ => None,
    };
    let Some(table_name) = table_name.filter(|name| !name.is_empty()) else {
        return EINVAL;
    };
    let result = match message {
        NFT_MSG_NEWTABLE => match optional_be_u32(attrs, NFTA_TABLE_FLAGS) {
            Ok(None | Some(0)) => filter.create_table(table_name),
            // Dormant tables and tables with an owner have no support.
            Ok(Some(_)) => return EOPNOTSUPP,
            Err(errno) => return errno,
        },
        NFT_MSG_DELTABLE => filter.delete_table(table_name, only_empty),
        NFT_MSG_NEWCHAIN => match new_chain(filter, table_name, flags, attrs) {
            Ok(()) => Ok(()),
            Err(errno) => return errno,
        },
        NFT_MSG_DELCHAIN => {
            let Some(chain_name) =
                attr_string(attrs, NFTA_CHAIN_NAME).filter(|name| !name.is_empty())
            else {
                return EINVAL;
            };
            filter.delete_chain(table_name, chain_name, only_empty)
        }
        NFT_MSG_NEWRULE => {
            let Some(chain_name) =
                attr_string(attrs, NFTA_RULE_CHAIN).filter(|name| !name.is_empty())
            else {
                return EINVAL;
            };
            if let Err(error) = filter.chain_base(table_name, chain_name) {
                return mutation_error(error);
            }
            let place = match rule_place(flags, attrs) {
                Ok(place) => place,
                Err(errno) => return errno,
            };
            let Some(expr_attrs) = find_attr(attrs, NFTA_RULE_EXPRESSIONS) else {
                return EINVAL;
            };
            let set = |name: &str| filter.set_info(table_name, name);
            let exprs = match parse_nft_exprs(expr_attrs, &set) {
                Ok(exprs) => exprs,
                Err(errno) => return errno,
            };
            filter
                .add_nft_rule(table_name, chain_name, exprs, place)
                .map(|_| ())
        }
        // `flush table`.
        NFT_MSG_DELRULE if find_attr(attrs, NFTA_RULE_CHAIN).is_none() => {
            filter.flush_table(table_name)
        }
        NFT_MSG_DELRULE => {
            let Some(chain_name) =
                attr_string(attrs, NFTA_RULE_CHAIN).filter(|name| !name.is_empty())
            else {
                return EINVAL;
            };
            let handle = match find_attr(attrs, NFTA_RULE_HANDLE) {
                Some(_) => match attr_be_u64(attrs, NFTA_RULE_HANDLE) {
                    Some(0) => return ENOENT,
                    Some(handle) => handle,
                    None => return EINVAL,
                },
                // A rule named by its place in the batch, not the chain's
                // every rule.
                None if find_attr(attrs, NFTA_RULE_ID).is_some() => return EOPNOTSUPP,
                None => 0,
            };
            filter.delete_nft_rule(table_name, chain_name, handle)
        }
        NFT_MSG_NEWSET => {
            let Some(set_name) = attr_string(attrs, NFTA_SET_NAME).filter(|name| !name.is_empty())
            else {
                return EINVAL;
            };
            let key_type = attr_be_u32(attrs, NFTA_SET_KEY_TYPE).unwrap_or(0);
            let Some(key_len) = attr_be_u32(attrs, NFTA_SET_KEY_LEN).filter(|len| *len != 0) else {
                return EINVAL;
            };
            // A plain set of single fields: no intervals, maps, timeouts or
            // concatenations, no set that lives and dies with one rule, and
            // no expressions run for each element.
            let set_flags = match optional_be_u32(attrs, NFTA_SET_FLAGS) {
                Ok(set_flags) => set_flags.unwrap_or(0),
                Err(errno) => return errno,
            };
            if set_flags & !NFT_SET_CONSTANT != 0
                || key_len > 4
                || find_attr(attrs, NFTA_SET_EXPR).is_some()
                || find_attr(attrs, NFTA_SET_EXPRESSIONS).is_some()
            {
                return EOPNOTSUPP;
            }
            match filter.create_set(table_name, set_name, key_type, key_len, set_flags) {
                // `nft_set_is_same`.
                Err(RulesetError::AlreadyExists)
                    if flags & (NLM_F_EXCL | NLM_F_REPLACE) == 0
                        && filter.set_info(table_name, set_name).is_some_and(|set| {
                            (set.key_type, set.key_len, set.flags) != (key_type, key_len, set_flags)
                        }) =>
                {
                    return EEXIST;
                }
                result => result.map(|_| ()),
            }
        }
        NFT_MSG_DELSET => {
            let Some(set_name) = attr_string(attrs, NFTA_SET_NAME).filter(|name| !name.is_empty())
            else {
                return EINVAL;
            };
            filter.delete_set(table_name, set_name)
        }
        NFT_MSG_NEWSETELEM | NFT_MSG_DELSETELEM => {
            let Some(set_name) =
                attr_string(attrs, NFTA_SET_ELEM_LIST_SET).filter(|name| !name.is_empty())
            else {
                return EINVAL;
            };
            let Some(elements) = find_attr(attrs, NFTA_SET_ELEM_LIST_ELEMENTS) else {
                return EINVAL;
            };
            let Some(set) = filter.set_info(table_name, set_name) else {
                return ENOENT;
            };
            let values = match element_keys(elements, set.key_len) {
                Ok(values) => values,
                Err(errno) => return errno,
            };
            filter.set_elements(table_name, set_name, &values, message == NFT_MSG_NEWSETELEM)
        }
        _ => return EOPNOTSUPP,
    };
    match result {
        Ok(()) => 0,
        // `nf_tables_newtable` / `nf_tables_newset`: an existing object is
        // -EEXIST only under NLM_F_EXCL, -EOPNOTSUPP under NLM_F_REPLACE, and
        // otherwise an in-place update that succeeds. NARF tables and sets
        // carry no updatable attributes, so the update is a no-op.
        Err(RulesetError::AlreadyExists)
            if matches!(message, NFT_MSG_NEWTABLE | NFT_MSG_NEWSET) =>
        {
            if flags & NLM_F_EXCL != 0 {
                EEXIST
            } else if flags & NLM_F_REPLACE != 0 {
                EOPNOTSUPP
            } else {
                0
            }
        }
        Err(error) => mutation_error(error),
    }
}

fn build_one(
    net_ns_id: u64,
    filter: &Filter,
    request: &[u8],
    admin: Option<&crate::netfilter::NetfilterAdminHandle>,
) -> Result<Vec<Vec<u8>>, ()> {
    if request.len() < NLMSG_HDRLEN {
        return Err(());
    }
    let declared = u32::from_ne_bytes(request[0..4].try_into().map_err(|_| ())?) as usize;
    if declared < NLMSG_HDRLEN || declared > request.len() {
        return Err(());
    }
    let kind = u16::from_ne_bytes(request[4..6].try_into().map_err(|_| ())?);
    let flags = u16::from_ne_bytes(request[6..8].try_into().map_err(|_| ())?);
    let seq = u32::from_ne_bytes(request[8..12].try_into().map_err(|_| ())?);
    let request = &request[..declared];
    if flags & NLM_F_REQUEST == 0 {
        return Ok(alloc::vec![error(EINVAL, seq, request)]);
    }
    let subsystem = kind >> 8;
    let message = kind & 0xff;
    if subsystem != NFNL_SUBSYS_CTNETLINK && subsystem != NFNL_SUBSYS_NFTABLES {
        return Ok(alloc::vec![error(EOPNOTSUPP, seq, request)]);
    }
    if request.len() < NLMSG_HDRLEN + 4 {
        return Ok(alloc::vec![error(EINVAL, seq, request)]);
    }
    let family = request[NLMSG_HDRLEN];
    let get = matches!(
        message,
        NFT_MSG_GETTABLE | NFT_MSG_GETCHAIN | NFT_MSG_GETRULE | NFT_MSG_GETSET | NFT_MSG_GETSETELEM
    );
    if subsystem == NFNL_SUBSYS_NFTABLES {
        // nf_tables: an unsupported `nfgen_family` is -EOPNOTSUPP
        // (`nft_supported_family`). NARF keeps one IPv4 ruleset, so only
        // NFPROTO_IPV4 is supported — plus NFPROTO_UNSPEC on GET and
        // DELTABLE, which mean "every family" (`nft list ruleset`,
        // `nft flush ruleset`).
        let any_family = get || message == NFT_MSG_DELTABLE;
        if message != NFT_MSG_GETGEN
            && family != AF_INET
            && !(any_family && family == NFPROTO_UNSPEC)
        {
            return Ok(alloc::vec![error(EOPNOTSUPP, seq, request)]);
        }
    } else if family != AF_INET {
        return Ok(alloc::vec![error(EINVAL, seq, request)]);
    }
    if subsystem == NFNL_SUBSYS_NFTABLES {
        if matches!(
            message,
            NFT_MSG_NEWTABLE
                | NFT_MSG_DELTABLE
                | NFT_MSG_NEWCHAIN
                | NFT_MSG_DELCHAIN
                | NFT_MSG_NEWRULE
                | NFT_MSG_DELRULE
                | NFT_MSG_NEWSET
                | NFT_MSG_DELSET
                | NFT_MSG_NEWSETELEM
                | NFT_MSG_DELSETELEM
        ) {
            let errno = mutate_nft(net_ns_id, filter, message, flags, request, admin);
            return Ok(if errno != 0 || flags & NLM_F_ACK != 0 {
                alloc::vec![error(errno, seq, request)]
            } else {
                Vec::new()
            });
        }
        if !get && message != NFT_MSG_GETGEN {
            return Ok(alloc::vec![error(EOPNOTSUPP, seq, request)]);
        }
        let mut out = build_nft_get(filter, message, flags, seq, request);
        if flags & NLM_F_ACK != 0 {
            out.push(error(0, seq, request));
        }
        return Ok(out);
    }
    if message != IPCTNL_MSG_CT_GET {
        return Ok(alloc::vec![error(EOPNOTSUPP, seq, request)]);
    }
    let dump = flags & NLM_F_DUMP == NLM_F_DUMP;
    let snapshot = crate::netfilter::conntrack::snapshot_in(net_ns_id);
    let mut out = if dump {
        let mut replies = snapshot
            .iter()
            .map(|entry| encode_entry(entry, seq, true))
            .collect::<Vec<_>>();
        replies.push(frame(NLMSG_DONE, NLM_F_MULTI, seq, &0i32.to_ne_bytes()));
        replies
    } else {
        let attrs = &request[NLMSG_HDRLEN + 4..];
        let requested_id = find_attr(attrs, CTA_ID)
            .filter(|raw| raw.len() == 4)
            .map(|raw| u32::from_be_bytes(raw.try_into().unwrap_or([0; 4])) as u64);
        let requested_tuple = requested_tuple(attrs);
        if requested_id.is_none() && requested_tuple.is_none() {
            return Ok(alloc::vec![error(EINVAL, seq, request)]);
        }
        let found = snapshot.iter().find(|entry| {
            requested_id == Some(entry.id)
                || requested_tuple.is_some_and(|tuple| {
                    tuple.src_ip == entry.orig_src
                        && tuple.dst_ip == entry.orig_dst
                        && tuple.src_port == entry.orig_sport
                        && tuple.dst_port == entry.orig_dport
                        && tuple.proto == entry.l4proto_num
                })
        });
        match found {
            Some(entry) => alloc::vec![encode_entry(entry, seq, false)],
            None => alloc::vec![error(ENOENT, seq, request)],
        }
    };
    if flags & NLM_F_ACK != 0 {
        out.push(error(0, seq, request));
    }
    Ok(out)
}

/// Build replies for every aligned nfnetlink request in one datagram.
pub fn build_replies(datagram: &[u8]) -> Result<Vec<Vec<u8>>, ()> {
    build_replies_in(0, datagram)
}

pub fn build_replies_in(net_ns_id: u64, datagram: &[u8]) -> Result<Vec<Vec<u8>>, ()> {
    build_replies_authorized(net_ns_id, datagram, None)
}

pub fn build_replies_authorized(
    net_ns_id: u64,
    datagram: &[u8],
    admin: Option<&crate::netfilter::NetfilterAdminHandle>,
) -> Result<Vec<Vec<u8>>, ()> {
    let mut offset = 0usize;
    let mut replies = Vec::new();
    let mut batch: Option<Batch> = None;
    let mut batched = false;
    while offset < datagram.len() {
        let remaining = &datagram[offset..];
        if remaining.len() < NLMSG_HDRLEN {
            return Err(());
        }
        let len = u32::from_ne_bytes(remaining[0..4].try_into().map_err(|_| ())?) as usize;
        if len < NLMSG_HDRLEN || len > remaining.len() {
            return Err(());
        }
        let batch_kind = u16::from_ne_bytes([remaining[4], remaining[5]]);
        if batch_kind == NFNL_MSG_BATCH_BEGIN {
            batched = true;
            if let Some(batch) = &mut batch {
                batch.failed = true;
            } else {
                let (base, filter) = with_ruleset(net_ns_id, Filter::fork);
                batch = Some(Batch {
                    filter,
                    base,
                    failed: false,
                    offset,
                    replies: replies.len(),
                });
            }
        }
        if batch_kind == NFNL_MSG_BATCH_END {
            if let Some(batch) = batch.take() {
                let done = batch.failed
                    || with_ruleset(net_ns_id, |live| live.commit(batch.base, &batch.filter));
                if !done {
                    // `NFNL_BATCH_REPLAY`: the ruleset has changed since.
                    offset = batch.offset;
                    replies.truncate(batch.replies);
                    continue;
                }
            }
        }
        if batch_kind == NFNL_MSG_BATCH_BEGIN || batch_kind == NFNL_MSG_BATCH_END {
            let flags = u16::from_ne_bytes([remaining[6], remaining[7]]);
            if flags & NLM_F_ACK != 0 {
                let seq = u32::from_ne_bytes(remaining[8..12].try_into().unwrap());
                replies.push(error(0, seq, &remaining[..len]));
            }
            let step = align(len);
            if step > remaining.len() {
                break;
            }
            offset += step;
            continue;
        }
        let message = &remaining[..len];
        let mut one = match &batch {
            Some(batch) => build_one(net_ns_id, &batch.filter, message, admin)?,
            None => with_ruleset(net_ns_id, |live| build_one(net_ns_id, live, message, admin))?,
        };
        if batched {
            // `nfnetlink_rcv_batch` answers with errors and acknowledgements
            // only: a batch reads nothing. Its replies are therefore no more
            // than a small multiple of the datagram.
            one.retain(|reply| reply.get(4..6) == Some(&NLMSG_ERROR.to_ne_bytes()[..]));
        }
        if let Some(batch) = &mut batch {
            batch.failed |= one.iter().any(|reply| {
                reply.len() >= NLMSG_HDRLEN + 4
                    && u16::from_ne_bytes([reply[4], reply[5]]) == NLMSG_ERROR
                    && i32::from_ne_bytes(reply[16..20].try_into().unwrap()) != 0
            });
        }
        replies.extend(one);
        let step = align(len);
        if step > remaining.len() {
            if len == remaining.len() {
                break;
            }
            return Err(());
        }
        offset += step;
    }
    Ok(replies)
}

/// An nfnetlink batch being read (`nfnetlink_rcv_batch`). Its messages
/// change a private copy of the ruleset, which replaces the ruleset at the
/// batch's end. Without that end, or after any error, nothing is changed.
struct Batch {
    filter: Filter,
    /// The generation `filter` was copied from.
    base: u32,
    failed: bool,
    /// Where the batch began in the datagram, and in the replies.
    offset: usize,
    replies: usize,
}

// ── nft rule/set plumbing (#4097) ────────────────────────────────────
//
// Expression subset (Daniel lean): payload/meta/ct loads, bitwise
// mask, cmp, range, lookup, counter, immediate verdict. Anything
// else is -EOPNOTSUPP, never a silent no-op. Attr ids from
// include/uapi/linux/netfilter/nf_tables.h.

const NFTA_RULE_TABLE: u16 = 1;
const NFTA_RULE_CHAIN: u16 = 2;
const NFTA_RULE_HANDLE: u16 = 3;
const NFTA_RULE_EXPRESSIONS: u16 = 4;
const NFTA_RULE_COMPAT: u16 = 5;
const NFTA_RULE_POSITION: u16 = 6;
const NFTA_RULE_ID: u16 = 9;
const NFTA_RULE_POSITION_ID: u16 = 10;
const NFTA_RULE_CHAIN_ID: u16 = 11;
const NFTA_EXPR_NAME: u16 = 1;
const NFTA_EXPR_DATA: u16 = 2;
const NFTA_DATA_VALUE: u16 = 1;
const NFTA_DATA_VERDICT: u16 = 2;
const NFTA_VERDICT_CODE: u16 = 1;
const NFTA_VERDICT_CHAIN: u16 = 2;
const NFTA_LOOKUP_FLAGS: u16 = 5;
const NFTA_SET_TABLE: u16 = 1;
const NFTA_SET_NAME: u16 = 2;
const NFTA_SET_FLAGS: u16 = 3;
const NFTA_SET_KEY_TYPE: u16 = 4;
const NFTA_SET_KEY_LEN: u16 = 5;
const NFTA_SET_ID: u16 = 10;
const NFTA_SET_HANDLE: u16 = 16;
const NFTA_SET_EXPR: u16 = 17;
const NFTA_SET_EXPRESSIONS: u16 = 18;
const NFT_SET_CONSTANT: u32 = 2;
const NFTA_SET_ELEM_LIST_TABLE: u16 = 1;
const NFTA_SET_ELEM_LIST_SET: u16 = 2;
const NFTA_SET_ELEM_LIST_ELEMENTS: u16 = 3;
const NFTA_SET_ELEM_KEY: u16 = 1;
const NFTA_SET_ELEM_FLAGS: u16 = 3;
const NFTA_SET_ELEM_USERDATA: u16 = 6;

fn attr_be_u32(attrs: &[u8], kind: u16) -> Option<u32> {
    let raw = find_attr(attrs, kind)?;
    match raw.len() {
        4 => Some(u32::from_be_bytes(raw.try_into().ok()?)),
        _ => None,
    }
}

fn attr_be_u64(attrs: &[u8], kind: u16) -> Option<u64> {
    let raw = find_attr(attrs, kind)?;
    match raw.len() {
        8 => Some(u64::from_be_bytes(raw.try_into().ok()?)),
        4 => Some(u64::from(u32::from_be_bytes(raw.try_into().ok()?))),
        _ => None,
    }
}

/// Fold the bytes of an nft data value to an integer, first byte first, as
/// `nft_expr::Packet` loads the fields they are compared with.
fn data_value(attrs: &[u8]) -> Option<u64> {
    let raw = find_attr(attrs, NFTA_DATA_VALUE)?;
    if raw.is_empty() || raw.len() > 8 {
        return None;
    }
    let mut value = 0u64;
    for byte in raw {
        value = (value << 8) | u64::from(*byte);
    }
    Some(value)
}

/// A data value `field` is compared with, which is as long as the field.
fn field_value(attrs: &[u8], field: Field) -> Result<u64, i32> {
    let value = data_value(attrs).ok_or(EINVAL)?;
    match find_attr(attrs, NFTA_DATA_VALUE) {
        Some(raw) if raw.len() == field.size() => Ok(value),
        _ => Err(EOPNOTSUPP),
    }
}

fn each_attr<'a>(
    attrs: &'a [u8],
    mut f: impl FnMut(u16, &'a [u8]) -> Result<(), i32>,
) -> Result<(), i32> {
    let mut offset = 0;
    while offset + 4 <= attrs.len() {
        let len =
            u16::from_ne_bytes(attrs[offset..offset + 2].try_into().map_err(|_| EINVAL)?) as usize;
        let kind = u16::from_ne_bytes(
            attrs[offset + 2..offset + 4]
                .try_into()
                .map_err(|_| EINVAL)?,
        ) & NLA_TYPE_MASK;
        if len < 4 || offset + len > attrs.len() {
            return Err(EINVAL);
        }
        f(kind, &attrs[offset + 4..offset + len])?;
        offset += align(len);
    }
    Ok(())
}

use crate::nft_expr::{CmpOp, Expr, Field};

fn payload_field(base: u32, offset: u32, len: u32) -> Option<Field> {
    // NFT_PAYLOAD_NETWORK_HEADER=1, TRANSPORT_HEADER=2.
    match (base, offset, len) {
        (1, 12, 4) => Some(Field::Saddr4),
        (1, 16, 4) => Some(Field::Daddr4),
        (1, 9, 1) => Some(Field::Protocol),
        (2, 0, 2) => Some(Field::Sport),
        (2, 2, 2) => Some(Field::Dport),
        _ => None,
    }
}

fn meta_field(key: u32) -> Option<Field> {
    // enum nft_meta_keys: LEN=0 IIF=4 OIF=5, L4PROTO=16. ct state arrives
    // via the ct expression. PROTOCOL=1 is the EtherType, and MARK=3 is not
    // carried from the socket to the hooks: neither has a field to load.
    match key {
        0 => Some(Field::Len),
        16 => Some(Field::Protocol),
        4 => Some(Field::Iif),
        5 => Some(Field::Oif),
        _ => None,
    }
}

/// Parse the NFTA_RULE_EXPRESSIONS list into evaluator exprs.
/// `find_set` finds a set by name in the rule's table. An expression that
/// cannot be evaluated exactly as written is refused.
fn parse_nft_exprs(
    attrs: &[u8],
    find_set: &dyn Fn(&str) -> Option<crate::netfilter::rules::NftSet>,
) -> Result<Vec<Expr>, i32> {
    let mut exprs = Vec::new();
    // register -> (field, pending bitwise mask)
    let mut regs: Vec<(u32, Field, u64)> = Vec::new();
    let reg_field = |regs: &Vec<(u32, Field, u64)>, reg: u32| {
        regs.iter()
            .find(|(r, _, _)| *r == reg)
            .map(|(_, f, m)| (*f, *m))
    };
    each_attr(attrs, |_, elem| {
        let name = attr_string(elem, NFTA_EXPR_NAME).ok_or(EINVAL)?;
        let data = find_attr(elem, NFTA_EXPR_DATA).unwrap_or(&[]);
        match name {
            "payload" => {
                let dreg = attr_be_u32(data, 1).ok_or(EINVAL)?;
                let base = attr_be_u32(data, 2).ok_or(EINVAL)?;
                let offset = attr_be_u32(data, 3).ok_or(EINVAL)?;
                let len = attr_be_u32(data, 4).ok_or(EINVAL)?;
                let field = payload_field(base, offset, len).ok_or(EOPNOTSUPP)?;
                regs.retain(|(r, _, _)| *r != dreg);
                regs.push((dreg, field, u64::MAX));
            }
            "meta" => {
                let dreg = attr_be_u32(data, 1).ok_or(EINVAL)?;
                let key = attr_be_u32(data, 2).ok_or(EINVAL)?;
                let field = meta_field(key).ok_or(EOPNOTSUPP)?;
                regs.retain(|(r, _, _)| *r != dreg);
                regs.push((dreg, field, u64::MAX));
            }
            "ct" => {
                let dreg = attr_be_u32(data, 1).ok_or(EINVAL)?;
                let key = attr_be_u32(data, 2).ok_or(EINVAL)?;
                if key != 0 {
                    return Err(EOPNOTSUPP); // only NFT_CT_STATE
                }
                regs.retain(|(r, _, _)| *r != dreg);
                regs.push((dreg, Field::CtState, u64::MAX));
            }
            "bitwise" => {
                let sreg = attr_be_u32(data, 1).ok_or(EINVAL)?;
                let dreg = attr_be_u32(data, 2).ok_or(EINVAL)?;
                if attr_be_u32(data, 6).unwrap_or(0) != 0 {
                    return Err(EOPNOTSUPP); // only NFT_BITWISE_MASK_XOR
                }
                let (field, masked) = reg_field(&regs, sreg).ok_or(EINVAL)?;
                let mask = field_value(find_attr(data, 4).ok_or(EINVAL)?, field)?;
                if field_value(find_attr(data, 5).ok_or(EINVAL)?, field)? != 0 {
                    return Err(EOPNOTSUPP);
                }
                regs.retain(|(r, _, _)| *r != dreg);
                regs.push((dreg, field, mask & masked));
            }
            "cmp" => {
                let sreg = attr_be_u32(data, 1).ok_or(EINVAL)?;
                let op = NftCmpOp::from_u32(attr_be_u32(data, 2).ok_or(EINVAL)?).ok_or(EINVAL)?;
                let (field, mask) = reg_field(&regs, sreg).ok_or(EINVAL)?;
                let value = field_value(find_attr(data, 3).ok_or(EINVAL)?, field)?;
                exprs.push(Expr::Cmp {
                    field,
                    mask,
                    op: match op {
                        NftCmpOp::Eq => CmpOp::Eq,
                        NftCmpOp::Neq => CmpOp::Neq,
                        NftCmpOp::Lt => CmpOp::Lt,
                        NftCmpOp::Lte => CmpOp::Lte,
                        NftCmpOp::Gt => CmpOp::Gt,
                        NftCmpOp::Gte => CmpOp::Gte,
                    },
                    value,
                });
            }
            "range" => {
                let sreg = attr_be_u32(data, 1).ok_or(EINVAL)?;
                let op = attr_be_u32(data, 2).ok_or(EINVAL)?;
                if op != 0 {
                    return Err(EOPNOTSUPP); // NFT_RANGE_NEQ
                }
                let (field, mask) = reg_field(&regs, sreg).ok_or(EINVAL)?;
                if mask != u64::MAX {
                    return Err(EOPNOTSUPP);
                }
                let lo = field_value(find_attr(data, 3).ok_or(EINVAL)?, field)?;
                let hi = field_value(find_attr(data, 4).ok_or(EINVAL)?, field)?;
                exprs.push(Expr::Range { field, lo, hi });
            }
            "lookup" => {
                let set_name = attr_string(data, 1).ok_or(EINVAL)?;
                let sreg = attr_be_u32(data, 2).ok_or(EINVAL)?;
                if find_attr(data, 3).is_some() {
                    return Err(EOPNOTSUPP); // NFTA_LOOKUP_DREG: a map
                }
                let flags = attr_be_u32(data, NFTA_LOOKUP_FLAGS).unwrap_or(0);
                if flags & !1 != 0 {
                    return Err(EINVAL);
                }
                let (field, mask) = reg_field(&regs, sreg).ok_or(EINVAL)?;
                let set = find_set(set_name).ok_or(ENOENT)?;
                if mask != u64::MAX || set.key_len as usize != field.size() {
                    return Err(EOPNOTSUPP);
                }
                exprs.push(Expr::Lookup {
                    field,
                    set_id: set.id,
                    invert: flags & 1 != 0,
                });
            }
            "counter" => exprs.push(Expr::Counter),
            "immediate" => {
                let dreg = attr_be_u32(data, 1).ok_or(EINVAL)?;
                let inner = find_attr(data, 2).ok_or(EINVAL)?;
                if dreg == 0 {
                    // NFT_REG_VERDICT
                    let verdict = find_attr(inner, NFTA_DATA_VERDICT).ok_or(EINVAL)?;
                    let code = attr_be_u32(verdict, NFTA_VERDICT_CODE).ok_or(EINVAL)? as i32;
                    match code {
                        NF_ACCEPT => exprs.push(Expr::Verdict(crate::nft_expr::Verdict::Accept)),
                        NF_DROP => exprs.push(Expr::Verdict(crate::nft_expr::Verdict::Drop)),
                        NFT_CONTINUE => {
                            exprs.push(Expr::Verdict(crate::nft_expr::Verdict::Continue))
                        }
                        NFT_JUMP | NFT_GOTO => {
                            let chain = attr_string(verdict, NFTA_VERDICT_CHAIN).ok_or(EINVAL)?;
                            exprs.push(Expr::Jump {
                                chain: alloc::string::String::from(chain),
                                goto: code == NFT_GOTO,
                            });
                        }
                        NFT_RETURN => exprs.push(Expr::Return),
                        _ => return Err(EOPNOTSUPP),
                    }
                } else if let Some(value) = data_value(inner) {
                    // Immediate load into a register: only useful as a
                    // cmp operand; model as a constant field compare
                    // is wrong, so refuse unless it is a verdict.
                    let _ = value;
                    return Err(EOPNOTSUPP);
                } else {
                    return Err(EINVAL);
                }
            }
            _ => return Err(EOPNOTSUPP),
        }
        Ok(())
    })?;
    Ok(exprs)
}

fn push_data_value(body: &mut Vec<u8>, value: u64, len: usize) {
    let bytes = value.to_be_bytes();
    push_attr(body, NFTA_DATA_VALUE, &bytes[8 - len.min(8)..]);
}

fn field_load_expr(field: Field) -> (&'static str, Vec<u8>, usize) {
    // Returns (expr name, data attrs, value byte len for cmp data).
    let mut data = Vec::new();
    match field {
        Field::Saddr4 | Field::Daddr4 | Field::Protocol | Field::Sport | Field::Dport => {
            let (base, offset, len) = match field {
                Field::Saddr4 => (1, 12, 4),
                Field::Daddr4 => (1, 16, 4),
                Field::Protocol => (1, 9, 1),
                Field::Sport => (2, 0, 2),
                _ => (2, 2, 2),
            };
            push_be_u32_attr(&mut data, 1, 1);
            push_be_u32_attr(&mut data, 2, base);
            push_be_u32_attr(&mut data, 3, offset);
            push_be_u32_attr(&mut data, 4, len);
            ("payload", data, len as usize)
        }
        Field::CtState => {
            push_be_u32_attr(&mut data, 1, 1);
            push_be_u32_attr(&mut data, 2, 0);
            ("ct", data, 4)
        }
        _ => {
            let key = match field {
                Field::Len => 0,
                Field::Mark => 3,
                Field::Iif => 4,
                _ => 5,
            };
            push_be_u32_attr(&mut data, 1, 1);
            push_be_u32_attr(&mut data, 2, key);
            ("meta", data, 4)
        }
    }
}

fn encode_expr_list(
    exprs: &[Expr],
    set_name: &dyn Fn(u32) -> Option<String>,
    counter: (u64, u64),
) -> Vec<u8> {
    let mut list = Vec::new();
    let push_expr = |list: &mut Vec<u8>, name: &str, data: Vec<u8>| {
        let mut elem = Vec::new();
        push_string_attr(&mut elem, NFTA_EXPR_NAME, name);
        push_attr(&mut elem, NFTA_EXPR_DATA | NLA_F_NESTED, &data);
        push_attr(list, NFTA_LIST_ELEM | NLA_F_NESTED, &elem);
    };
    for expr in exprs {
        match expr {
            Expr::Cmp {
                field,
                mask,
                op,
                value,
            } => {
                let (name, data, len) = field_load_expr(*field);
                push_expr(&mut list, name, data);
                if *mask != u64::MAX {
                    let mut bw = Vec::new();
                    push_be_u32_attr(&mut bw, 1, 1);
                    push_be_u32_attr(&mut bw, 2, 1);
                    push_be_u32_attr(&mut bw, 3, len as u32);
                    let mut mask_data = Vec::new();
                    push_data_value(&mut mask_data, *mask, len);
                    push_attr(&mut bw, 4 | NLA_F_NESTED, &mask_data);
                    let mut xor_data = Vec::new();
                    push_data_value(&mut xor_data, 0, len);
                    push_attr(&mut bw, 5 | NLA_F_NESTED, &xor_data);
                    push_expr(&mut list, "bitwise", bw);
                }
                let mut cmp = Vec::new();
                push_be_u32_attr(&mut cmp, 1, 1);
                push_be_u32_attr(
                    &mut cmp,
                    2,
                    match op {
                        CmpOp::Eq => 0,
                        CmpOp::Neq => 1,
                        CmpOp::Lt => 2,
                        CmpOp::Lte => 3,
                        CmpOp::Gt => 4,
                        CmpOp::Gte => 5,
                    },
                );
                let mut value_data = Vec::new();
                push_data_value(&mut value_data, *value, len);
                push_attr(&mut cmp, 3 | NLA_F_NESTED, &value_data);
                push_expr(&mut list, "cmp", cmp);
            }
            Expr::Range { field, lo, hi } => {
                let (name, data, len) = field_load_expr(*field);
                push_expr(&mut list, name, data);
                let mut range = Vec::new();
                push_be_u32_attr(&mut range, 1, 1);
                push_be_u32_attr(&mut range, 2, 0);
                let mut from = Vec::new();
                push_data_value(&mut from, *lo, len);
                push_attr(&mut range, 3 | NLA_F_NESTED, &from);
                let mut to = Vec::new();
                push_data_value(&mut to, *hi, len);
                push_attr(&mut range, 4 | NLA_F_NESTED, &to);
                push_expr(&mut list, "range", range);
            }
            Expr::Lookup {
                field,
                set_id,
                invert,
            } => {
                let (name, data, _) = field_load_expr(*field);
                push_expr(&mut list, name, data);
                let mut lookup = Vec::new();
                push_string_attr(&mut lookup, 1, &set_name(*set_id).unwrap_or_default());
                push_be_u32_attr(&mut lookup, 2, 1);
                if *invert {
                    push_be_u32_attr(&mut lookup, NFTA_LOOKUP_FLAGS, 1);
                }
                push_expr(&mut list, "lookup", lookup);
            }
            Expr::Counter => {
                let mut data = Vec::new();
                push_be_u64_attr(&mut data, 1, counter.1);
                push_be_u64_attr(&mut data, 2, counter.0);
                push_expr(&mut list, "counter", data);
            }
            Expr::Verdict(verdict) => {
                let mut verdict_data = Vec::new();
                push_be_u32_attr(
                    &mut verdict_data,
                    NFTA_VERDICT_CODE,
                    match *verdict {
                        crate::nft_expr::Verdict::Accept => NF_ACCEPT as u32,
                        crate::nft_expr::Verdict::Drop => NF_DROP as u32,
                        crate::nft_expr::Verdict::Continue => NFT_CONTINUE as u32,
                    },
                );
                let mut inner = Vec::new();
                push_attr(&mut inner, NFTA_DATA_VERDICT | NLA_F_NESTED, &verdict_data);
                let mut data = Vec::new();
                push_be_u32_attr(&mut data, 1, 0);
                push_attr(&mut data, 2 | NLA_F_NESTED, &inner);
                push_expr(&mut list, "immediate", data);
            }
            Expr::Jump { chain, goto } => {
                let mut verdict_data = Vec::new();
                push_be_u32_attr(
                    &mut verdict_data,
                    NFTA_VERDICT_CODE,
                    if *goto {
                        NFT_GOTO as u32
                    } else {
                        NFT_JUMP as u32
                    },
                );
                push_string_attr(&mut verdict_data, NFTA_VERDICT_CHAIN, chain);
                let mut inner = Vec::new();
                push_attr(&mut inner, NFTA_DATA_VERDICT | NLA_F_NESTED, &verdict_data);
                let mut data = Vec::new();
                push_be_u32_attr(&mut data, 1, 0);
                push_attr(&mut data, 2 | NLA_F_NESTED, &inner);
                push_expr(&mut list, "immediate", data);
            }
            Expr::Return => {
                let mut verdict_data = Vec::new();
                push_be_u32_attr(&mut verdict_data, NFTA_VERDICT_CODE, NFT_RETURN as u32);
                let mut inner = Vec::new();
                push_attr(&mut inner, NFTA_DATA_VERDICT | NLA_F_NESTED, &verdict_data);
                let mut data = Vec::new();
                push_be_u32_attr(&mut data, 1, 0);
                push_attr(&mut data, 2 | NLA_F_NESTED, &inner);
                push_expr(&mut list, "immediate", data);
            }
            Expr::Nat { kind, addr, port } => match kind {
                crate::nft_expr::NatKind::Masquerade => {
                    push_expr(&mut list, "masquerade", Vec::new());
                }
                crate::nft_expr::NatKind::Snat | crate::nft_expr::NatKind::Dnat => {
                    let mut data = Vec::new();
                    push_be_u32_attr(
                        &mut data,
                        1,
                        u32::from(matches!(kind, crate::nft_expr::NatKind::Dnat)),
                    );
                    push_be_u32_attr(&mut data, 2, 2);
                    if *addr != 0 {
                        let mut v = Vec::new();
                        push_data_value(&mut v, u64::from(*addr), 4);
                        push_attr(&mut data, 5 | NLA_F_NESTED, &v);
                    }
                    if *port != 0 {
                        let mut v = Vec::new();
                        push_data_value(&mut v, u64::from(*port), 2);
                        push_attr(&mut data, 7 | NLA_F_NESTED, &v);
                    }
                    push_expr(&mut list, "nat", data);
                }
            },
            Expr::SetMark(mark) => {
                let mut data = Vec::new();
                push_be_u32_attr(&mut data, 1, 0);
                push_be_u32_attr(&mut data, 2, 3);
                let _ = mark;
                push_expr(&mut list, "meta", data);
            }
        }
    }
    list
}

fn nft_rule_record(
    table: &crate::netfilter::rules::Table,
    chain: &crate::netfilter::rules::Chain,
    rule: &crate::netfilter::rules::Rule,
    generation: u32,
    seq: u32,
    multipart: bool,
) -> Vec<u8> {
    let mut body = alloc::vec![AF_INET, 0, 0, 0];
    body[2..4].copy_from_slice(&(generation as u16).to_be_bytes());
    push_string_attr(&mut body, NFTA_RULE_TABLE, &table.name);
    push_string_attr(&mut body, NFTA_RULE_CHAIN, &chain.name);
    push_be_u64_attr(&mut body, NFTA_RULE_HANDLE, rule.handle);
    let set_name = |id: u32| {
        table
            .sets
            .iter()
            .find(|set| set.id == id)
            .map(|set| set.name.clone())
    };
    let exprs = encode_expr_list(&rule.exprs, &set_name, rule.counter.read());
    push_attr(&mut body, NFTA_RULE_EXPRESSIONS | NLA_F_NESTED, &exprs);
    frame(
        (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWRULE,
        if multipart { NLM_F_MULTI } else { 0 },
        seq,
        &body,
    )
}

fn nft_set_record(
    table: &crate::netfilter::rules::Table,
    set: &crate::netfilter::rules::NftSet,
    generation: u32,
    seq: u32,
    multipart: bool,
) -> Vec<u8> {
    let mut body = alloc::vec![AF_INET, 0, 0, 0];
    body[2..4].copy_from_slice(&(generation as u16).to_be_bytes());
    push_string_attr(&mut body, NFTA_SET_TABLE, &table.name);
    push_string_attr(&mut body, NFTA_SET_NAME, &set.name);
    push_be_u32_attr(&mut body, NFTA_SET_FLAGS, set.flags);
    push_be_u32_attr(&mut body, NFTA_SET_KEY_TYPE, set.key_type);
    push_be_u32_attr(&mut body, NFTA_SET_KEY_LEN, set.key_len);
    push_be_u32_attr(&mut body, NFTA_SET_ID, set.id);
    push_be_u64_attr(&mut body, NFTA_SET_HANDLE, u64::from(set.id));
    frame(
        (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWSET,
        if multipart { NLM_F_MULTI } else { 0 },
        seq,
        &body,
    )
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;

    fn request() -> Vec<u8> {
        frame(
            (NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_GET,
            1 | NLM_F_DUMP,
            55,
            &[AF_INET, 0, 0, 0],
        )
    }

    fn nft_ruleset_generation() -> narf_kernel_test::TestResult {
        let id = 0x7566_7701;
        let other_id = id + 1;
        crate::netfilter::namespace::remove(id);
        crate::netfilter::namespace::remove(other_id);
        let namespace = crate::netfilter::namespace::get(id);
        let filter = &namespace.filter;
        let get = frame(
            (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_GETGEN,
            NLM_F_REQUEST | NLM_F_ACK,
            43,
            &[NFPROTO_UNSPEC, 0, 0, 0],
        );
        let check = |ns, expected: u32| {
            let reply = build_replies_in(ns, &get).unwrap();
            let mut body = alloc::vec![NFPROTO_UNSPEC, 0, 0, 0];
            body[2..4].copy_from_slice(&(expected as u16).to_be_bytes());
            push_attr(&mut body, NFTA_GEN_ID, &expected.to_be_bytes());
            reply
                == alloc::vec![
                    frame((NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWGEN, 0, 43, &body),
                    error(0, 43, &get),
                ]
        };
        narf_kernel_test::kt_assert!(check(id, 1));
        filter.create_table("filter").unwrap();
        narf_kernel_test::kt_assert!(filter.create_table("filter").is_err());
        narf_kernel_test::kt_assert!(check(id, 2));
        filter
            .create_chain("filter", "input", None, crate::netfilter::Verdict::Accept)
            .unwrap();
        let dump = frame(
            (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_GETCHAIN,
            NLM_F_REQUEST | NLM_F_DUMP,
            44,
            &[NFPROTO_UNSPEC, 0, 0, 0],
        );
        let records = build_replies_in(id, &dump).unwrap();
        narf_kernel_test::kt_assert_eq!(&records[0][18..20], &3u16.to_be_bytes());
        filter.delete_chain("filter", "input", true).unwrap();
        filter.delete_table("filter", true).unwrap();
        narf_kernel_test::kt_assert!(check(id, 5) && check(other_id, 1));
        crate::netfilter::namespace::remove(id);
        crate::netfilter::namespace::remove(other_id);
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/netlink_netfilter", nft_ruleset_generation);

    fn nft_batch_applies_table_create() -> narf_kernel_test::TestResult {
        let id = 0x7566_7703;
        let admin = crate::netfilter::NetfilterAdminHandle::mint(
            id,
            crate::netfilter::NetfilterRights::RULESET,
        );
        let mut transaction = frame(NFNL_MSG_BATCH_BEGIN, NLM_F_REQUEST, 10, &[0, 0, 0, 10]);
        let mut body = alloc::vec![AF_INET, 0, 0, 0];
        push_string_attr(&mut body, NFTA_TABLE_NAME, "batch-test");
        transaction.extend(frame(
            (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWTABLE,
            NLM_F_REQUEST,
            11,
            &body,
        ));
        transaction.extend(frame(
            NFNL_MSG_BATCH_BEGIN + 1,
            NLM_F_REQUEST,
            12,
            &[0, 0, 0, 10],
        ));
        let replies = build_replies_authorized(id, &transaction, Some(&admin)).unwrap();
        narf_kernel_test::kt_assert!(replies.is_empty());
        narf_kernel_test::kt_assert_eq!(
            crate::netfilter::namespace::get(id).filter.snapshot().len(),
            1
        );
        crate::netfilter::namespace::remove(id);
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/netlink_netfilter", nft_batch_applies_table_create);

    /// The entries of list `kind` in `message`, each of which has the type
    /// `NFTA_LIST_ELEM`.
    fn list_len(message: &[u8], kind: u16) -> Option<usize> {
        let mut entries = 0;
        each_attr(
            find_attr(&message[NLMSG_HDRLEN + 4..], kind)?,
            |entry, _| {
                entries += 1;
                if entry == NFTA_LIST_ELEM {
                    Ok(())
                } else {
                    Err(EINVAL)
                }
            },
        )
        .ok()?;
        Some(entries)
    }

    fn nft_rule_and_set_round_trip() -> narf_kernel_test::TestResult {
        let id = 0x7566_7704;
        crate::netfilter::namespace::remove(id);
        let admin = crate::netfilter::NetfilterAdminHandle::mint(
            id,
            crate::netfilter::NetfilterRights::RULESET,
        );
        let send = |message: u16, seq: u32, attrs: &[u8]| {
            let mut body = alloc::vec![AF_INET, 0, 0, 0];
            body.extend_from_slice(attrs);
            let request = frame(
                (NFNL_SUBSYS_NFTABLES << 8) | message,
                NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_APPEND,
                seq,
                &body,
            );
            build_replies_authorized(id, &request, Some(&admin)).unwrap()
        };
        let ack_ok = |replies: &[Vec<u8>]| {
            replies.len() == 1
                && i32::from_ne_bytes(
                    replies[0][NLMSG_HDRLEN..NLMSG_HDRLEN + 4]
                        .try_into()
                        .unwrap(),
                ) == 0
        };
        let mut attrs = Vec::new();
        push_string_attr(&mut attrs, NFTA_TABLE_NAME, "filter");
        narf_kernel_test::kt_assert!(ack_ok(&send(NFT_MSG_NEWTABLE, 1, &attrs)));
        let mut attrs = Vec::new();
        push_string_attr(&mut attrs, NFTA_CHAIN_TABLE, "filter");
        push_string_attr(&mut attrs, NFTA_CHAIN_NAME, "input");
        let mut hook = Vec::new();
        push_be_u32_attr(&mut hook, NFTA_HOOK_HOOKNUM, 1);
        push_be_u32_attr(&mut hook, NFTA_HOOK_PRIORITY, 0);
        push_attr(&mut attrs, NFTA_CHAIN_HOOK | NLA_F_NESTED, &hook);
        narf_kernel_test::kt_assert!(ack_ok(&send(NFT_MSG_NEWCHAIN, 2, &attrs)));
        // Set of dports {22, 443}.
        let mut attrs = Vec::new();
        push_string_attr(&mut attrs, NFTA_SET_TABLE, "filter");
        push_string_attr(&mut attrs, NFTA_SET_NAME, "ports");
        push_be_u32_attr(&mut attrs, NFTA_SET_KEY_LEN, 2);
        narf_kernel_test::kt_assert!(ack_ok(&send(NFT_MSG_NEWSET, 3, &attrs)));
        let mut elements = Vec::new();
        for port in [22u64, 443] {
            let mut key = Vec::new();
            push_data_value(&mut key, port, 2);
            let mut elem = Vec::new();
            push_attr(&mut elem, NFTA_SET_ELEM_KEY | NLA_F_NESTED, &key);
            push_attr(&mut elements, NFTA_LIST_ELEM | NLA_F_NESTED, &elem);
        }
        let mut attrs = Vec::new();
        push_string_attr(&mut attrs, NFTA_SET_ELEM_LIST_TABLE, "filter");
        push_string_attr(&mut attrs, NFTA_SET_ELEM_LIST_SET, "ports");
        push_attr(
            &mut attrs,
            NFTA_SET_ELEM_LIST_ELEMENTS | NLA_F_NESTED,
            &elements,
        );
        narf_kernel_test::kt_assert!(ack_ok(&send(NFT_MSG_NEWSETELEM, 4, &attrs)));
        // Rule: tcp dport in @ports counter drop — expressed as
        // payload transport+2, lookup, counter, immediate drop.
        let exprs = encode_expr_list(
            &[
                Expr::Lookup {
                    field: Field::Dport,
                    set_id: 1,
                    invert: false,
                },
                Expr::Counter,
                Expr::Verdict(crate::nft_expr::Verdict::Drop),
            ],
            &|_| Some(alloc::string::String::from("ports")),
            (0, 0),
        );
        let mut attrs = Vec::new();
        push_string_attr(&mut attrs, NFTA_RULE_TABLE, "filter");
        push_string_attr(&mut attrs, NFTA_RULE_CHAIN, "input");
        push_attr(&mut attrs, NFTA_RULE_EXPRESSIONS | NLA_F_NESTED, &exprs);
        narf_kernel_test::kt_assert!(ack_ok(&send(NFT_MSG_NEWRULE, 5, &attrs)));
        // Datapath: dport 22 dropped, 80 accepted (policy).
        let filter = &crate::netfilter::namespace::get(id).filter;
        let tuple = crate::netfilter::Tuple {
            src_ip: [10, 0, 0, 1],
            dst_ip: [10, 0, 0, 2],
            src_port: 40000,
            dst_port: 22,
            proto: 6,
        };
        let packet = crate::nft_expr::Packet {
            dport: 22,
            len: 60,
            ..Default::default()
        };
        narf_kernel_test::kt_assert_eq!(
            filter.eval_hook(
                crate::netfilter::HookPoint::LocalIn,
                &tuple,
                "eth0",
                "",
                None,
                &packet
            ),
            crate::netfilter::Verdict::Drop
        );
        let packet = crate::nft_expr::Packet {
            dport: 80,
            len: 60,
            ..Default::default()
        };
        narf_kernel_test::kt_assert_eq!(
            filter.eval_hook(
                crate::netfilter::HookPoint::LocalIn,
                &tuple,
                "eth0",
                "",
                None,
                &packet
            ),
            crate::netfilter::Verdict::Accept
        );
        // GETRULE dump returns the rule; unknown expr refused.
        let mut attrs = Vec::new();
        push_string_attr(&mut attrs, NFTA_RULE_TABLE, "filter");
        let mut body = alloc::vec![AF_INET, 0, 0, 0];
        body.extend_from_slice(&attrs);
        let request = frame(
            (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_GETRULE,
            NLM_F_REQUEST | NLM_F_DUMP,
            6,
            &body,
        );
        let replies = build_replies_authorized(id, &request, Some(&admin)).unwrap();
        narf_kernel_test::kt_assert_eq!(replies.len(), 2);
        narf_kernel_test::kt_assert_eq!(list_len(&replies[0], NFTA_RULE_EXPRESSIONS), Some(4));
        let request = frame(
            (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_GETSETELEM,
            NLM_F_REQUEST | NLM_F_DUMP,
            7,
            &body,
        );
        let replies = build_replies_authorized(id, &request, Some(&admin)).unwrap();
        narf_kernel_test::kt_assert_eq!(replies.len(), 2);
        narf_kernel_test::kt_assert_eq!(
            list_len(&replies[0], NFTA_SET_ELEM_LIST_ELEMENTS),
            Some(2)
        );
        crate::netfilter::namespace::remove(id);
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/netlink_netfilter", nft_rule_and_set_round_trip);

    /// Requests against the ruleset of one test's own namespace.
    struct Nft {
        ns: u64,
        admin: crate::netfilter::NetfilterAdminHandle,
    }

    impl Drop for Nft {
        fn drop(&mut self) {
            crate::netfilter::namespace::remove(self.ns);
        }
    }

    impl Nft {
        fn new(ns: u64) -> Self {
            crate::netfilter::namespace::remove(ns);
            Self {
                ns,
                admin: crate::netfilter::NetfilterAdminHandle::mint(
                    ns,
                    crate::netfilter::NetfilterRights::RULESET,
                ),
            }
        }

        fn message(message: u16, flags: u16, attrs: &[u8]) -> Vec<u8> {
            let mut body = alloc::vec![AF_INET, 0, 0, 0];
            body.extend_from_slice(attrs);
            let flags = NLM_F_REQUEST | NLM_F_ACK | flags;
            frame((NFNL_SUBSYS_NFTABLES << 8) | message, flags, 1, &body)
        }

        /// Send `datagram`; the errno of the last reply.
        fn send(&self, datagram: &[u8]) -> i32 {
            let replies = build_replies_authorized(self.ns, datagram, Some(&self.admin)).unwrap();
            let last = replies.last().unwrap();
            -i32::from_ne_bytes(last[16..20].try_into().unwrap())
        }

        fn call(&self, message: u16, flags: u16, attrs: &[u8]) -> i32 {
            self.send(&Self::message(message, flags, attrs))
        }

        fn eval(
            &self,
            hook: HookPoint,
            packet: crate::nft_expr::Packet,
        ) -> crate::netfilter::Verdict {
            let tuple = crate::netfilter::Tuple {
                src_ip: [10, 0, 0, 1],
                dst_ip: [10, 0, 0, 2],
                src_port: 0,
                dst_port: 0,
                proto: 17,
            };
            let namespace = crate::netfilter::namespace::get(self.ns);
            namespace
                .filter
                .eval_hook(hook, &tuple, "", "", None, &packet)
        }
    }

    fn table_attrs(table: &str) -> Vec<u8> {
        let mut attrs = Vec::new();
        push_string_attr(&mut attrs, NFTA_TABLE_NAME, table);
        attrs
    }

    /// `NFT_MSG_NEWCHAIN` attributes in table "t".
    fn chain_attrs(chain: &str, hook: Option<(u32, i32)>, policy: Option<i32>) -> Vec<u8> {
        let mut attrs = Vec::new();
        push_string_attr(&mut attrs, NFTA_CHAIN_TABLE, "t");
        push_string_attr(&mut attrs, NFTA_CHAIN_NAME, chain);
        if let Some((num, priority)) = hook {
            let mut nested = Vec::new();
            push_be_u32_attr(&mut nested, NFTA_HOOK_HOOKNUM, num);
            push_be_u32_attr(&mut nested, NFTA_HOOK_PRIORITY, priority as u32);
            push_attr(&mut attrs, NFTA_CHAIN_HOOK | NLA_F_NESTED, &nested);
        }
        if let Some(policy) = policy {
            push_be_u32_attr(&mut attrs, NFTA_CHAIN_POLICY, policy as u32);
        }
        attrs
    }

    /// `NFT_MSG_NEWRULE` attributes for a chain of table "t".
    fn rule_attrs(chain: &str, exprs: &[Expr]) -> Vec<u8> {
        let mut attrs = Vec::new();
        push_string_attr(&mut attrs, NFTA_RULE_TABLE, "t");
        push_string_attr(&mut attrs, NFTA_RULE_CHAIN, chain);
        let exprs = encode_expr_list(exprs, &|_| None, (0, 0));
        push_attr(&mut attrs, NFTA_RULE_EXPRESSIONS | NLA_F_NESTED, &exprs);
        attrs
    }

    const DROP: Expr = Expr::Verdict(crate::nft_expr::Verdict::Drop);
    const ACCEPT: Expr = Expr::Verdict(crate::nft_expr::Verdict::Accept);
    const APPEND: u16 = NLM_F_CREATE | NLM_F_APPEND;

    /// `nf_tables_addchain` / `nf_tables_updchain`: a base chain runs at the
    /// hook and with the policy its creator gave it, whatever its name; a
    /// chain without a hook runs only when jumped to.
    fn nft_chain_hook_and_policy() -> narf_kernel_test::TestResult {
        use crate::netfilter::Verdict;
        let nft = Nft::new(0x7566_7705);
        let packet = crate::nft_expr::Packet::default();
        narf_kernel_test::kt_assert_eq!(
            nft.call(
                NFT_MSG_NEWCHAIN,
                NLM_F_CREATE,
                &chain_attrs("fwd", None, None)
            ),
            ENOENT
        );
        narf_kernel_test::kt_assert_eq!(
            nft.call(NFT_MSG_NEWTABLE, NLM_F_CREATE, &table_attrs("t")),
            0
        );
        let mut nat = chain_attrs("c", Some((1, 0)), None);
        push_string_attr(&mut nat, NFTA_CHAIN_TYPE, "nat");
        let mut no_priority = chain_attrs("c", None, None);
        let mut nested = Vec::new();
        push_be_u32_attr(&mut nested, NFTA_HOOK_HOOKNUM, 1);
        push_attr(&mut no_priority, NFTA_CHAIN_HOOK | NLA_F_NESTED, &nested);
        for (attrs, errno) in [
            (chain_attrs("c", None, Some(NF_DROP)), EOPNOTSUPP),
            (chain_attrs("c", Some((1, 0)), Some(2)), EINVAL),
            (chain_attrs("c", Some((5, 0)), None), EOPNOTSUPP),
            (no_priority, ENOENT),
            (nat, ENOENT),
        ] {
            narf_kernel_test::kt_assert_eq!(
                nft.call(NFT_MSG_NEWCHAIN, NLM_F_CREATE, &attrs),
                errno
            );
        }

        let forward = chain_attrs("fwd", Some((2, 0)), Some(NF_DROP));
        narf_kernel_test::kt_assert_eq!(nft.call(NFT_MSG_NEWCHAIN, NLM_F_CREATE, &forward), 0);
        narf_kernel_test::kt_assert_eq!(nft.eval(HookPoint::Forward, packet), Verdict::Drop);
        narf_kernel_test::kt_assert_eq!(nft.eval(HookPoint::LocalIn, packet), Verdict::Accept);

        // A regular chain, even one named like a hook.
        let regular = chain_attrs("input", None, None);
        narf_kernel_test::kt_assert_eq!(nft.call(NFT_MSG_NEWCHAIN, NLM_F_CREATE, &regular), 0);
        narf_kernel_test::kt_assert_eq!(
            nft.call(NFT_MSG_NEWRULE, APPEND, &rule_attrs("input", &[DROP])),
            0
        );
        narf_kernel_test::kt_assert_eq!(nft.eval(HookPoint::LocalIn, packet), Verdict::Accept);

        // Updates: the policy changes, the place does not.
        for (attrs, errno) in [
            (chain_attrs("fwd", Some((2, 1)), None), EOPNOTSUPP),
            (chain_attrs("input", Some((1, 0)), None), EEXIST),
            (chain_attrs("input", None, Some(NF_DROP)), EOPNOTSUPP),
            (chain_attrs("fwd", None, None), 0),
        ] {
            narf_kernel_test::kt_assert_eq!(
                nft.call(NFT_MSG_NEWCHAIN, NLM_F_CREATE, &attrs),
                errno
            );
        }
        narf_kernel_test::kt_assert_eq!(nft.eval(HookPoint::Forward, packet), Verdict::Drop);
        let accept = chain_attrs("fwd", None, Some(NF_ACCEPT));
        narf_kernel_test::kt_assert_eq!(nft.call(NFT_MSG_NEWCHAIN, NLM_F_CREATE, &accept), 0);
        narf_kernel_test::kt_assert_eq!(nft.eval(HookPoint::Forward, packet), Verdict::Accept);
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/netlink_netfilter", nft_chain_hook_and_policy);

    /// `nf_tables_newrule`: a rule goes where the message puts it, jumps lead
    /// to regular chains and never in a circle, and what a rule refers to
    /// cannot be deleted. Base chains of a hook run by priority.
    fn nft_rule_places_and_jumps() -> narf_kernel_test::TestResult {
        use crate::netfilter::Verdict;
        let nft = Nft::new(0x7566_7706);
        let packet = crate::nft_expr::Packet::default();
        let jump = |chain: &str| Expr::Jump {
            chain: String::from(chain),
            goto: false,
        };
        nft.call(NFT_MSG_NEWTABLE, NLM_F_CREATE, &table_attrs("t"));
        for attrs in [
            chain_attrs("in", Some((1, 0)), None),
            chain_attrs("a", None, None),
            chain_attrs("b", None, None),
        ] {
            narf_kernel_test::kt_assert_eq!(nft.call(NFT_MSG_NEWCHAIN, NLM_F_CREATE, &attrs), 0);
        }
        let rule = |flags: u16, chain: &str, expr: Expr| {
            nft.call(NFT_MSG_NEWRULE, flags, &rule_attrs(chain, &[expr]))
        };
        narf_kernel_test::kt_assert_eq!(rule(0, "in", DROP), EINVAL);
        narf_kernel_test::kt_assert_eq!(rule(APPEND, "none", DROP), ENOENT);
        narf_kernel_test::kt_assert_eq!(rule(APPEND, "in", jump("none")), ENOENT);
        narf_kernel_test::kt_assert_eq!(rule(APPEND, "a", jump("in")), EOPNOTSUPP);
        narf_kernel_test::kt_assert_eq!(rule(APPEND, "in", jump("a")), 0);
        narf_kernel_test::kt_assert_eq!(rule(APPEND, "a", jump("b")), 0);
        narf_kernel_test::kt_assert_eq!(rule(APPEND, "b", jump("a")), EMLINK);
        narf_kernel_test::kt_assert_eq!(
            nft.call(NFT_MSG_DELCHAIN, 0, &chain_attrs("b", None, None)),
            EBUSY
        );
        narf_kernel_test::kt_assert_eq!(nft.eval(HookPoint::LocalIn, packet), Verdict::Accept);
        narf_kernel_test::kt_assert_eq!(rule(APPEND, "b", DROP), 0);
        narf_kernel_test::kt_assert_eq!(nft.eval(HookPoint::LocalIn, packet), Verdict::Drop);
        // Appended behind the jump, an accept decides nothing; in front of
        // it, everything.
        narf_kernel_test::kt_assert_eq!(rule(APPEND, "in", ACCEPT), 0);
        narf_kernel_test::kt_assert_eq!(nft.eval(HookPoint::LocalIn, packet), Verdict::Drop);
        narf_kernel_test::kt_assert_eq!(rule(NLM_F_CREATE, "in", ACCEPT), 0);
        narf_kernel_test::kt_assert_eq!(nft.eval(HookPoint::LocalIn, packet), Verdict::Accept);
        // A later base chain still has its say.
        let late = chain_attrs("late", Some((1, 10)), Some(NF_DROP));
        narf_kernel_test::kt_assert_eq!(nft.call(NFT_MSG_NEWCHAIN, NLM_F_CREATE, &late), 0);
        narf_kernel_test::kt_assert_eq!(nft.eval(HookPoint::LocalIn, packet), Verdict::Drop);
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/netlink_netfilter", nft_rule_places_and_jumps);

    /// What the evaluator does not do as written is refused; `ct state` and
    /// device operands are read in the host's byte order, as Linux loads them.
    fn nft_expressions_mean_what_they_say() -> narf_kernel_test::TestResult {
        use crate::netfilter::Verdict;
        let nft = Nft::new(0x7566_7707);
        nft.call(NFT_MSG_NEWTABLE, NLM_F_CREATE, &table_attrs("t"));
        let base = chain_attrs("in", Some((1, 0)), None);
        narf_kernel_test::kt_assert_eq!(nft.call(NFT_MSG_NEWCHAIN, NLM_F_CREATE, &base), 0);

        let nat = Expr::Nat {
            kind: crate::nft_expr::NatKind::Masquerade,
            addr: 0,
            port: 0,
        };
        let mark = Expr::Cmp {
            field: Field::Mark,
            mask: u64::MAX,
            op: CmpOp::Eq,
            value: 1,
        };
        for expr in [nat, mark] {
            narf_kernel_test::kt_assert_eq!(
                nft.call(NFT_MSG_NEWRULE, APPEND, &rule_attrs("in", &[expr, DROP])),
                EOPNOTSUPP
            );
        }
        let set = |name: &str, flags: u32| {
            let mut attrs = Vec::new();
            push_string_attr(&mut attrs, NFTA_SET_TABLE, "t");
            push_string_attr(&mut attrs, NFTA_SET_NAME, name);
            push_be_u32_attr(&mut attrs, NFTA_SET_KEY_LEN, 2);
            push_be_u32_attr(&mut attrs, NFTA_SET_FLAGS, flags);
            nft.call(NFT_MSG_NEWSET, NLM_F_CREATE, &attrs)
        };
        // NFT_SET_INTERVAL, NFT_SET_ANONYMOUS.
        narf_kernel_test::kt_assert_eq!(set("s", 4), EOPNOTSUPP);
        narf_kernel_test::kt_assert_eq!(set("s", 1), EOPNOTSUPP);
        for kind in [NFTA_SET_EXPR, NFTA_SET_EXPRESSIONS] {
            let mut attrs = Vec::new();
            push_string_attr(&mut attrs, NFTA_SET_TABLE, "t");
            push_string_attr(&mut attrs, NFTA_SET_NAME, "s");
            push_be_u32_attr(&mut attrs, NFTA_SET_KEY_LEN, 2);
            push_attr(&mut attrs, kind | NLA_F_NESTED, &[]);
            narf_kernel_test::kt_assert_eq!(
                nft.call(NFT_MSG_NEWSET, NLM_F_CREATE, &attrs),
                EOPNOTSUPP
            );
        }
        narf_kernel_test::kt_assert_eq!(set("s", 0), 0);
        narf_kernel_test::kt_assert_eq!(set("s", 0), 0);
        narf_kernel_test::kt_assert_eq!(set("s", NFT_SET_CONSTANT), EEXIST);

        // `ct state new drop`, `iif 3 drop`, with the operands nft sends.
        let host = |value: u32| u64::from(u32::from_be_bytes(value.to_ne_bytes()));
        for (field, mask, op, value) in [
            (Field::CtState, host(8), CmpOp::Neq, 0),
            (Field::Iif, u64::MAX, CmpOp::Eq, host(3)),
        ] {
            let cmp = Expr::Cmp {
                field,
                mask,
                op,
                value,
            };
            narf_kernel_test::kt_assert_eq!(
                nft.call(NFT_MSG_NEWRULE, APPEND, &rule_attrs("in", &[cmp, DROP])),
                0
            );
        }
        let packet = crate::nft_expr::Packet {
            ct_state: 2,
            iif: 2,
            ..Default::default()
        };
        narf_kernel_test::kt_assert_eq!(nft.eval(HookPoint::LocalIn, packet), Verdict::Accept);
        for dropped in [
            crate::nft_expr::Packet {
                ct_state: 8,
                ..packet
            },
            crate::nft_expr::Packet { iif: 3, ..packet },
        ] {
            narf_kernel_test::kt_assert_eq!(nft.eval(HookPoint::LocalIn, dropped), Verdict::Drop);
        }
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/netlink_netfilter", nft_expressions_mean_what_they_say);

    /// `enum nft_cmp_ops` by number: `dport <operator> 80`.
    fn nft_cmp_operators_are_linux_numbers() -> narf_kernel_test::TestResult {
        for (op, below, equal, above) in [
            (0, false, true, false),
            (1, true, false, true),
            (2, true, false, false),
            (3, true, true, false),
            (4, false, false, true),
            (5, false, true, true),
        ] {
            let mut operand = Vec::new();
            push_data_value(&mut operand, 80, 2);
            let mut cmp = Vec::new();
            push_be_u32_attr(&mut cmp, 1, 1);
            push_be_u32_attr(&mut cmp, 2, op);
            push_attr(&mut cmp, 3 | NLA_F_NESTED, &operand);
            let (load, field, _) = field_load_expr(Field::Dport);
            let mut list = Vec::new();
            for (name, data) in [(load, field), ("cmp", cmp)] {
                let mut elem = Vec::new();
                push_string_attr(&mut elem, NFTA_EXPR_NAME, name);
                push_attr(&mut elem, NFTA_EXPR_DATA | NLA_F_NESTED, &data);
                push_attr(&mut list, NFTA_LIST_ELEM | NLA_F_NESTED, &elem);
            }
            let exprs = parse_nft_exprs(&list, &|_| None).unwrap_or_default();
            for (dport, matches) in [(79, below), (80, equal), (81, above)] {
                let packet = crate::nft_expr::Packet {
                    dport,
                    ..Default::default()
                };
                narf_kernel_test::kt_assert_eq!(
                    crate::nft_expr::eval_rule(&exprs, &packet).is_some(),
                    matches
                );
            }
            // Listed as it was loaded.
            narf_kernel_test::kt_assert!(encode_expr_list(&exprs, &|_| None, (0, 0)) == list);
        }
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/netlink_netfilter", nft_cmp_operators_are_linux_numbers);

    /// `nf_tables_deltable`, `nf_tables_delchain`, `nf_tables_delrule`: an
    /// object goes with what it contains unless `NLM_F_NONREC` is given, and
    /// a message that names less deletes more.
    fn nft_delete_and_flush() -> narf_kernel_test::TestResult {
        let nft = Nft::new(0x7566_7709);
        let state_drop = Expr::Cmp {
            field: Field::CtState,
            mask: u64::MAX,
            op: CmpOp::Eq,
            value: 0,
        };
        // Table "t" with a rule in each of its two chains.
        let fill = || {
            [
                (NFT_MSG_NEWTABLE, table_attrs("t")),
                (NFT_MSG_NEWCHAIN, chain_attrs("in", Some((1, 0)), None)),
                (NFT_MSG_NEWCHAIN, chain_attrs("a", None, None)),
                (
                    NFT_MSG_NEWRULE,
                    rule_attrs("in", &[state_drop.clone(), DROP]),
                ),
                (NFT_MSG_NEWRULE, rule_attrs("a", &[DROP])),
            ]
            .iter()
            .all(|(message, attrs)| nft.call(*message, APPEND, attrs) == 0)
        };
        // Tables, chains, rules, and whether a rule reads `ct state`.
        let state = || {
            let namespace = crate::netfilter::namespace::get(nft.ns);
            let tables = namespace.filter.snapshot();
            let chains = tables.iter().flat_map(|table| &table.chains);
            (
                tables.len(),
                chains.clone().count(),
                chains.map(|chain| chain.rules.len()).sum::<usize>(),
                namespace.filter.uses_conntrack(),
            )
        };
        narf_kernel_test::kt_assert!(fill());
        narf_kernel_test::kt_assert_eq!(state(), (1, 2, 2, true));

        // `flush table`.
        let mut attrs = Vec::new();
        push_string_attr(&mut attrs, NFTA_RULE_TABLE, "none");
        narf_kernel_test::kt_assert_eq!(nft.call(NFT_MSG_DELRULE, 0, &attrs), ENOENT);
        let mut attrs = Vec::new();
        push_string_attr(&mut attrs, NFTA_RULE_TABLE, "t");
        narf_kernel_test::kt_assert_eq!(nft.call(NFT_MSG_DELRULE, 0, &attrs), 0);
        narf_kernel_test::kt_assert_eq!(state(), (1, 2, 0, false));

        // A chain with rules, then a table with chains.
        narf_kernel_test::kt_assert!(fill());
        for (message, attrs, left) in [
            (
                NFT_MSG_DELCHAIN,
                chain_attrs("in", None, None),
                (1, 1, 1, false),
            ),
            (NFT_MSG_DELTABLE, table_attrs("t"), (0, 0, 0, false)),
        ] {
            let before = state();
            narf_kernel_test::kt_assert_eq!(nft.call(message, NLM_F_NONREC, &attrs), EBUSY);
            narf_kernel_test::kt_assert_eq!(state(), before);
            narf_kernel_test::kt_assert_eq!(nft.call(message, 0, &attrs), 0);
            narf_kernel_test::kt_assert_eq!(state(), left);
            narf_kernel_test::kt_assert_eq!(nft.call(message, 0, &attrs), ENOENT);
        }

        // `flush ruleset`. A message that cannot be read deletes nothing.
        narf_kernel_test::kt_assert!(fill());
        let mut flush = Nft::message(NFT_MSG_DELTABLE, 0, &[]);
        flush[NLMSG_HDRLEN] = NFPROTO_UNSPEC;
        let cut_short = Nft::message(NFT_MSG_DELTABLE, 0, &[9, 0, 1, 0]);
        narf_kernel_test::kt_assert_eq!(nft.send(&cut_short), EINVAL);
        narf_kernel_test::kt_assert_eq!(state(), (1, 2, 2, true));
        narf_kernel_test::kt_assert_eq!(nft.send(&flush), 0);
        narf_kernel_test::kt_assert_eq!(state(), (0, 0, 0, false));
        narf_kernel_test::kt_assert_eq!(nft.send(&flush), 0);
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/netlink_netfilter", nft_delete_and_flush);

    /// A set of any size is listed in messages whose attributes are whole.
    fn nft_large_set_is_listed_whole() -> narf_kernel_test::TestResult {
        const ELEMENTS: usize = 5000;
        let nft = Nft::new(0x7566_770a);
        {
            let namespace = crate::netfilter::namespace::get(nft.ns);
            let elements: Vec<u64> = (0..ELEMENTS as u64).collect();
            namespace.filter.create_table("t").unwrap();
            namespace.filter.create_set("t", "s", 0, 4, 0).unwrap();
            namespace
                .filter
                .set_elements("t", "s", &elements, true)
                .unwrap();
        }
        let dump = Nft::message(NFT_MSG_GETSETELEM, NLM_F_DUMP, &table_attrs("t"));
        let replies = build_replies_in(nft.ns, &dump).unwrap();
        let listed: usize = replies
            .iter()
            .filter(|reply| {
                u16::from_ne_bytes([reply[4], reply[5]])
                    == (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWSETELEM
            })
            .map(|reply| list_len(reply, NFTA_SET_ELEM_LIST_ELEMENTS).unwrap_or(0))
            .sum();
        narf_kernel_test::kt_assert_eq!(listed, ELEMENTS);
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/netlink_netfilter", nft_large_set_is_listed_whole);

    /// `nfnetlink_rcv_batch`: a batch is applied whole, as one generation,
    /// or not at all.
    fn nft_batch_is_all_or_nothing() -> narf_kernel_test::TestResult {
        let nft = Nft::new(0x7566_7708);
        let mark = |kind: u16| frame(kind, NLM_F_REQUEST, 1, &[0, 0, 0, 10]);
        let table = |name: &str, flags: u16| {
            Nft::message(NFT_MSG_NEWTABLE, NLM_F_CREATE | flags, &table_attrs(name))
        };
        let state = || {
            let namespace = crate::netfilter::namespace::get(nft.ns);
            let (generation, tables) = namespace.filter.snapshot_with_generation();
            (generation, tables.len())
        };
        narf_kernel_test::kt_assert_eq!(nft.send(&table("first", 0)), 0);
        let before = state();

        // An error in the middle undoes what came before it and after it.
        let failing = [
            mark(NFNL_MSG_BATCH_BEGIN),
            table("one", 0),
            table("first", NLM_F_EXCL),
            table("two", 0),
            mark(NFNL_MSG_BATCH_END),
        ]
        .concat();
        nft.send(&failing);
        narf_kernel_test::kt_assert_eq!(state(), before);

        // Without its end a batch is not applied.
        nft.send(&[mark(NFNL_MSG_BATCH_BEGIN), table("one", 0)].concat());
        narf_kernel_test::kt_assert_eq!(state(), before);

        let good = [
            mark(NFNL_MSG_BATCH_BEGIN),
            table("one", 0),
            table("two", 0),
            mark(NFNL_MSG_BATCH_END),
        ]
        .concat();
        narf_kernel_test::kt_assert_eq!(nft.send(&good), 0);
        narf_kernel_test::kt_assert_eq!(state(), (before.0 + 1, before.1 + 2));
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/netlink_netfilter", nft_batch_is_all_or_nothing);

    fn empty_conntrack_dump_terminates() -> narf_kernel_test::TestResult {
        crate::netfilter::conntrack::__reset_for_test();
        let replies = build_replies(&request()).unwrap();
        narf_kernel_test::kt_assert_eq!(replies.len(), 1);
        narf_kernel_test::kt_assert_eq!(
            u16::from_ne_bytes(replies[0][4..6].try_into().unwrap()),
            NLMSG_DONE
        );
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/netlink_netfilter", empty_conntrack_dump_terminates);

    fn unsupported_subsystem_returns_error() -> narf_kernel_test::TestResult {
        let mut request = request();
        request[4..6].copy_from_slice(&0x0201u16.to_ne_bytes());
        let replies = build_replies(&request).unwrap();
        narf_kernel_test::kt_assert_eq!(
            i32::from_ne_bytes(
                replies[0][NLMSG_HDRLEN..NLMSG_HDRLEN + 4]
                    .try_into()
                    .unwrap()
            ),
            -EOPNOTSUPP
        );
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/netlink_netfilter", unsupported_subsystem_returns_error);

    fn batched_requests_preserve_sequences_and_ack() -> narf_kernel_test::TestResult {
        crate::netfilter::conntrack::__reset_for_test();
        let first = request();
        let mut second = request();
        second[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP | NLM_F_ACK).to_ne_bytes());
        second[8..12].copy_from_slice(&56u32.to_ne_bytes());
        let mut batch = first;
        batch.extend_from_slice(&second);
        let replies = build_replies(&batch).unwrap();
        narf_kernel_test::kt_assert_eq!(replies.len(), 3);
        narf_kernel_test::kt_assert_eq!(
            u32::from_ne_bytes(replies[0][8..12].try_into().unwrap()),
            55
        );
        narf_kernel_test::kt_assert_eq!(
            u32::from_ne_bytes(replies[1][8..12].try_into().unwrap()),
            56
        );
        narf_kernel_test::kt_assert_eq!(
            u16::from_ne_bytes(replies[2][4..6].try_into().unwrap()),
            NLMSG_ERROR
        );
        narf_kernel_test::kt_assert_eq!(
            i32::from_ne_bytes(
                replies[2][NLMSG_HDRLEN..NLMSG_HDRLEN + 4]
                    .try_into()
                    .unwrap()
            ),
            0
        );
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!(
        "net/netlink_netfilter",
        batched_requests_preserve_sequences_and_ack
    );

    fn point_query_finds_canonical_tuple_and_omits_multi_flag() -> narf_kernel_test::TestResult {
        crate::netfilter::conntrack::__reset_for_test();
        let tracked = crate::netfilter::Tuple {
            src_ip: [192, 0, 2, 1],
            dst_ip: [198, 51, 100, 2],
            src_port: 4242,
            dst_port: 443,
            proto: 6,
        };
        let now = narf_scheduler::narf_time::monotonic_ns();
        narf_kernel_test::kt_assert!(crate::netfilter::conntrack::ct()
            .insert_new(tracked, now)
            .is_some());

        let mut body = alloc::vec![AF_INET, 0, 0, 0];
        let attrs = tuple(
            tracked.src_ip,
            tracked.dst_ip,
            tracked.src_port,
            tracked.dst_port,
            tracked.proto,
        );
        push_attr(&mut body, CTA_TUPLE_ORIG | NLA_F_NESTED, &attrs);
        let query = frame(
            (NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_GET,
            NLM_F_REQUEST,
            77,
            &body,
        );
        let replies = build_replies(&query).unwrap();
        narf_kernel_test::kt_assert_eq!(replies.len(), 1);
        narf_kernel_test::kt_assert_eq!(
            u16::from_ne_bytes(replies[0][4..6].try_into().unwrap()),
            (NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_NEW
        );
        narf_kernel_test::kt_assert_eq!(
            u16::from_ne_bytes(replies[0][6..8].try_into().unwrap()) & NLM_F_MULTI,
            0
        );
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!(
        "net/netlink_netfilter",
        point_query_finds_canonical_tuple_and_omits_multi_flag
    );

    fn missing_point_query_returns_enoent() -> narf_kernel_test::TestResult {
        crate::netfilter::conntrack::__reset_for_test();
        let mut body = alloc::vec![AF_INET, 0, 0, 0];
        push_attr(&mut body, CTA_ID, &99u32.to_be_bytes());
        let query = frame(
            (NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_GET,
            NLM_F_REQUEST,
            78,
            &body,
        );
        let replies = build_replies(&query).unwrap();
        narf_kernel_test::kt_assert_eq!(
            i32::from_ne_bytes(
                replies[0][NLMSG_HDRLEN..NLMSG_HDRLEN + 4]
                    .try_into()
                    .unwrap()
            ),
            -ENOENT
        );
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/netlink_netfilter", missing_point_query_returns_enoent);
}

/// `enum nft_msg_types` beyond table/chain/gen
/// (include/uapi/linux/netfilter/nf_tables.h).
pub const NFT_MSG_NEWRULE: u16 = 6;
pub const NFT_MSG_GETRULE: u16 = 7;
pub const NFT_MSG_DELRULE: u16 = 8;
pub const NFT_MSG_NEWSET: u16 = 9;
pub const NFT_MSG_GETSET: u16 = 10;
pub const NFT_MSG_DELSET: u16 = 11;
pub const NFT_MSG_NEWSETELEM: u16 = 12;
pub const NFT_MSG_GETSETELEM: u16 = 13;
pub const NFT_MSG_DELSETELEM: u16 = 14;
pub const NFT_MSG_NEWOBJ: u16 = 17;
pub const NFT_MSG_GETOBJ: u16 = 18;
pub const NFT_MSG_DELOBJ: u16 = 19;
pub const NFT_MSG_NEWFLOWTABLE: u16 = 21;
pub const NFT_MSG_GETFLOWTABLE: u16 = 22;
pub const NFT_MSG_DELFLOWTABLE: u16 = 23;

/// Standard verdicts (`enum nft_verdicts` + `NF_*`): the values
/// an `immediate` expression's verdict register carries.
pub const NFT_CONTINUE: i32 = -1;
pub const NFT_BREAK: i32 = -2;
pub const NFT_JUMP: i32 = -3;
pub const NFT_GOTO: i32 = -4;
pub const NFT_RETURN: i32 = -5;
pub const NF_DROP: i32 = 0;
pub const NF_ACCEPT: i32 = 1;
pub const NF_QUEUE: i32 = 3;
pub const NF_REPEAT: i32 = 4;
pub const NF_STOP: i32 = 5;

/// Whether an nftables message type is one this responder
/// implements today (table/chain/gen + rule/set/elem over the
/// expression subset, #4097); object/flowtable messages are
/// recognised but refused -EOPNOTSUPP.
pub fn nft_msg_implemented(kind: u16) -> bool {
    matches!(
        kind,
        NFT_MSG_NEWTABLE
            | NFT_MSG_GETTABLE
            | NFT_MSG_DELTABLE
            | NFT_MSG_NEWCHAIN
            | NFT_MSG_GETCHAIN
            | NFT_MSG_DELCHAIN
            | NFT_MSG_NEWGEN
            | NFT_MSG_GETGEN
            | NFT_MSG_NEWRULE
            | NFT_MSG_GETRULE
            | NFT_MSG_DELRULE
            | NFT_MSG_NEWSET
            | NFT_MSG_GETSET
            | NFT_MSG_DELSET
            | NFT_MSG_NEWSETELEM
            | NFT_MSG_GETSETELEM
            | NFT_MSG_DELSETELEM
    )
}

/// Whether `kind` is a known `nft_msg_types` value at all, so
/// an unknown type can be refused differently from a known but
/// unimplemented one.
pub fn nft_msg_known(kind: u16) -> bool {
    kind <= NFT_MSG_DELFLOWTABLE && kind != 20
}

/// Expression names in the first subset the engine will accept
/// (payload/cmp/meta/immediate/counter over the existing
/// filter/conntrack datapath, per the #4097 lean); anything
/// else stays -EOPNOTSUPP rather than silently no-op.
pub const NFT_EXPR_SUBSET: &[&str] = &[
    "payload",
    "cmp",
    "meta",
    "ct",
    "bitwise",
    "range",
    "lookup",
    "immediate",
    "counter",
];

/// Whether an expression name is in the planned first subset.
pub fn nft_expr_in_subset(name: &str) -> bool {
    NFT_EXPR_SUBSET.contains(&name)
}

#[cfg(test)]
mod lanef_nft_class_tests {
    use super::*;

    #[test]
    fn nft_message_classification() {
        assert!(nft_msg_implemented(NFT_MSG_GETTABLE));
        assert!(nft_msg_implemented(NFT_MSG_NEWRULE));
        assert!(!nft_msg_implemented(NFT_MSG_NEWOBJ));
        assert!(nft_msg_known(NFT_MSG_NEWRULE));
        assert!(nft_msg_known(NFT_MSG_DELFLOWTABLE));
        assert!(!nft_msg_known(20));
        assert!(!nft_msg_known(99));
        assert!(nft_expr_in_subset("payload"));
        assert!(nft_expr_in_subset("lookup"));
        assert!(!nft_expr_in_subset("nat"));
        assert_eq!(NFT_JUMP, -3);
        assert_eq!(NF_ACCEPT, 1);
    }
}

/// `nft_cmp_ops` (`include/uapi/linux/netfilter/nf_tables.h`)
/// for the expression subset (#4097): the comparison a
/// `cmp` expression applies between a register and its
/// immediate. Decode is total and refuses unknown operators
/// rather than defaulting to equality — a rule that compares
/// differently than written is worse than no rule.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum NftCmpOp {
    Eq,
    Neq,
    Lt,
    Lte,
    Gt,
    Gte,
}

impl NftCmpOp {
    pub const fn from_u32(op: u32) -> Option<NftCmpOp> {
        match op {
            0 => Some(NftCmpOp::Eq),
            1 => Some(NftCmpOp::Neq),
            // Linux enum nft_cmp_ops: EQ NEQ LT LTE GT GTE.
            2 => Some(NftCmpOp::Lt),
            3 => Some(NftCmpOp::Lte),
            4 => Some(NftCmpOp::Gt),
            5 => Some(NftCmpOp::Gte),
            _ => None,
        }
    }

    pub const fn to_u32(self) -> u32 {
        match self {
            NftCmpOp::Eq => 0,
            NftCmpOp::Neq => 1,
            NftCmpOp::Lt => 2,
            NftCmpOp::Lte => 3,
            NftCmpOp::Gt => 4,
            NftCmpOp::Gte => 5,
        }
    }

    /// Apply the comparison to two register values.
    pub const fn apply(self, lhs: u64, rhs: u64) -> bool {
        match self {
            NftCmpOp::Eq => lhs == rhs,
            NftCmpOp::Neq => lhs != rhs,
            NftCmpOp::Lt => lhs < rhs,
            NftCmpOp::Lte => lhs <= rhs,
            NftCmpOp::Gt => lhs > rhs,
            NftCmpOp::Gte => lhs >= rhs,
        }
    }
}

#[cfg(test)]
mod w2l5_nft_cmp_tests {
    use super::NftCmpOp;

    #[test]
    fn cmp_op_decode_and_apply() {
        for op in 0..=5u32 {
            assert_eq!(NftCmpOp::from_u32(op).map(|o| o.to_u32()), Some(op));
        }
        assert_eq!(NftCmpOp::from_u32(6), None);
        assert!(NftCmpOp::Eq.apply(7, 7));
        assert!(NftCmpOp::Lt.apply(6, 7));
        assert!(!NftCmpOp::Gte.apply(6, 7));
        assert!(NftCmpOp::Neq.apply(6, 7));
    }
}
