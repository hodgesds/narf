// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux nfnetlink conntrack and nftables responder.
//!
//! `conntrack -L` sends an `IPCTNL_MSG_CT_GET` dump to
//! `NETLINK_NETFILTER`. Replies are `IPCTNL_MSG_CT_NEW` records sourced from
//! the canonical conntrack snapshot, followed by `NLMSG_DONE`.

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::netfilter::conntrack::TcpSnapshot;
use crate::netfilter::filter::{Filter, RulePlace, Ruleset, RulesetError, Update};
use crate::netfilter::rules::{BaseHook, Chain, NftSet, Rule, Table};
use crate::netfilter::{HookPoint, L4Proto};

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
const NFTA_TABLE_USERDATA: u16 = 6;
const NFTA_CHAIN_TABLE: u16 = 1;
const NFTA_CHAIN_HANDLE: u16 = 2;
const NFTA_CHAIN_NAME: u16 = 3;
const NFTA_CHAIN_HOOK: u16 = 4;
const NFTA_CHAIN_POLICY: u16 = 5;
const NFTA_CHAIN_USE: u16 = 6;
const NFTA_CHAIN_TYPE: u16 = 7;
const NFTA_CHAIN_COUNTERS: u16 = 8;
const NFTA_CHAIN_FLAGS: u16 = 10;
const NFTA_CHAIN_USERDATA: u16 = 12;
const NFTA_HOOK_HOOKNUM: u16 = 1;
const NFTA_HOOK_PRIORITY: u16 = 2;
const NFTA_HOOK_DEV: u16 = 3;
const NFTA_HOOK_DEVS: u16 = 4;
const NFT_CHAIN_BASE: u32 = 1;
/// The expected generation, in `NFNL_MSG_BATCH_BEGIN`.
const NFNL_BATCH_GENID: u16 = 1;
/// The longest name (`NFT_NAME_MAXLEN` without the terminator).
const NAME_MAX: usize = 255;
/// `NFT_USERDATA_MAXLEN`.
const USERDATA_MAX: usize = 256;
/// How long a datagram's messages are read before other tasks get their turn.
const TURN_NS: u64 = 1_000_000;
/// `NFT_RULE_MAXEXPRS`.
const EXPRESSIONS_MAX: usize = 128;
/// Set elements in one message of a dump: 16 KiB, where an attribute ends at
/// 64 KiB.
const ELEMENTS_PER_MESSAGE: usize = 1024;
/// The type of every entry of a list of expressions or set elements.
const NFTA_LIST_ELEM: u16 = 1;
const CTA_TUPLE_ORIG: u16 = 1;
const CTA_TUPLE_REPLY: u16 = 2;
const CTA_STATUS: u16 = 3;
const CTA_PROTOINFO: u16 = 4;
const CTA_TIMEOUT: u16 = 7;
const CTA_USE: u16 = 11;
const CTA_ID: u16 = 12;
const CTA_PROTOINFO_TCP: u16 = 1;
const CTA_PROTOINFO_TCP_STATE: u16 = 1;
const CTA_PROTOINFO_TCP_WSCALE_ORIGINAL: u16 = 2;
const CTA_PROTOINFO_TCP_WSCALE_REPLY: u16 = 3;
const CTA_PROTOINFO_TCP_FLAGS_ORIGINAL: u16 = 4;
const CTA_PROTOINFO_TCP_FLAGS_REPLY: u16 = 5;
const CTA_TUPLE_IP: u16 = 1;
const CTA_TUPLE_PROTO: u16 = 2;
const CTA_IP_V4_SRC: u16 = 1;
const CTA_IP_V4_DST: u16 = 2;
const CTA_PROTO_NUM: u16 = 1;
const CTA_PROTO_SRC_PORT: u16 = 2;
const CTA_PROTO_DST_PORT: u16 = 3;
const CTA_PROTO_ICMP_ID: u16 = 4;
const CTA_PROTO_ICMP_TYPE: u16 = 5;
const CTA_PROTO_ICMP_CODE: u16 = 6;
const IPS_SEEN_REPLY: u32 = 1 << 1;
const IPS_ASSURED: u32 = 1 << 2;
const IPS_CONFIRMED: u32 = 1 << 3;
const EINVAL: i32 = 22;
const ENOENT: i32 = 2;
const EPERM: i32 = 1;
const ENOMEM: i32 = 12;
const EEXIST: i32 = 17;
const EBUSY: i32 = 16;
const ENFILE: i32 = 23;
const EMLINK: i32 = 31;
const ERANGE: i32 = 34;
const ERESTART: i32 = 85;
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

/// What user space left with an object, if anything.
fn push_userdata(body: &mut Vec<u8>, kind: u16, userdata: &[u8]) {
    if !userdata.is_empty() {
        push_attr(body, kind, userdata);
    }
}

/// `ctnetlink_dump_tuples`. An ICMP tuple has the type and code of the message
/// in place of the source port and the identifier in place of the other; a
/// protocol without a tracker of its own has only its number.
fn tuple(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, proto_num: u8) -> Vec<u8> {
    let mut ip = Vec::new();
    push_attr(&mut ip, CTA_IP_V4_SRC, &src);
    push_attr(&mut ip, CTA_IP_V4_DST, &dst);
    let mut proto = Vec::new();
    push_attr(&mut proto, CTA_PROTO_NUM, &[proto_num]);
    match L4Proto::from_u8(proto_num) {
        L4Proto::Tcp | L4Proto::Udp => {
            push_attr(&mut proto, CTA_PROTO_SRC_PORT, &sport.to_be_bytes());
            push_attr(&mut proto, CTA_PROTO_DST_PORT, &dport.to_be_bytes());
        }
        L4Proto::Icmp => {
            let [kind, code] = sport.to_be_bytes();
            push_attr(&mut proto, CTA_PROTO_ICMP_ID, &dport.to_be_bytes());
            push_attr(&mut proto, CTA_PROTO_ICMP_TYPE, &[kind]);
            push_attr(&mut proto, CTA_PROTO_ICMP_CODE, &[code]);
        }
        L4Proto::Other(_) => {}
    }
    let mut out = Vec::new();
    push_attr(&mut out, CTA_TUPLE_IP | NLA_F_NESTED, &ip);
    push_attr(&mut out, CTA_TUPLE_PROTO | NLA_F_NESTED, &proto);
    out
}

/// `tcp_to_nlattr`.
fn tcp_protoinfo(tcp: &TcpSnapshot) -> Vec<u8> {
    let mut info = Vec::new();
    push_attr(&mut info, CTA_PROTOINFO_TCP_STATE, &[tcp.state]);
    let scales = [
        CTA_PROTOINFO_TCP_WSCALE_ORIGINAL,
        CTA_PROTOINFO_TCP_WSCALE_REPLY,
    ];
    for (kind, scale) in scales.into_iter().zip(tcp.scale) {
        push_attr(&mut info, kind, &[scale]);
    }
    let flags = [
        CTA_PROTOINFO_TCP_FLAGS_ORIGINAL,
        CTA_PROTOINFO_TCP_FLAGS_REPLY,
    ];
    for (kind, flags) in flags.into_iter().zip(tcp.flags) {
        // `struct nf_ct_tcp_flags`, whose mask is for changes.
        push_attr(&mut info, kind, &[flags, 0]);
    }
    let mut out = Vec::new();
    push_attr(&mut out, CTA_PROTOINFO_TCP | NLA_F_NESTED, &info);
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
    if entry.seen_reply {
        status |= IPS_SEEN_REPLY;
    }
    if entry.assured {
        status |= IPS_ASSURED;
    }
    push_attr(&mut body, CTA_STATUS, &status.to_be_bytes());
    push_attr(&mut body, CTA_TIMEOUT, &entry.timeout.to_be_bytes());
    if let Some(tcp) = &entry.tcp {
        push_attr(&mut body, CTA_PROTOINFO | NLA_F_NESTED, &tcp_protoinfo(tcp));
    }
    push_attr(&mut body, CTA_ID, &(entry.id as u32).to_be_bytes());
    // A query holds the flow that it found; a dump goes through the table and
    // holds none.
    let users = entry.use_count.saturating_sub(u32::from(multipart));
    push_attr(&mut body, CTA_USE, &users.to_be_bytes());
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
    let number = |kind: u16| Some(u16::from_be_bytes(find_attr(proto, kind)?.try_into().ok()?));
    let (src_port, dst_port) = match L4Proto::from_u8(proto_num) {
        L4Proto::Tcp | L4Proto::Udp => (number(CTA_PROTO_SRC_PORT)?, number(CTA_PROTO_DST_PORT)?),
        L4Proto::Icmp => {
            let kind = *find_attr(proto, CTA_PROTO_ICMP_TYPE)?.first()?;
            let code = *find_attr(proto, CTA_PROTO_ICMP_CODE)?.first()?;
            (u16::from_be_bytes([kind, code]), number(CTA_PROTO_ICMP_ID)?)
        }
        L4Proto::Other(_) => (0, 0),
    };
    Some(crate::netfilter::Tuple {
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        proto: proto_num,
    })
}

fn nft_table_record(table: &Table, generation: u32, seq: u32, multipart: bool) -> Vec<u8> {
    let mut body = alloc::vec![AF_INET, 0, 0, 0];
    body[2..4].copy_from_slice(&(generation as u16).to_be_bytes());
    push_string_attr(&mut body, NFTA_TABLE_NAME, &table.name);
    push_be_u32_attr(&mut body, NFTA_TABLE_FLAGS, 0);
    push_be_u32_attr(
        &mut body,
        NFTA_TABLE_USE,
        (table.chains.len() + table.sets.len()) as u32,
    );
    push_be_u64_attr(&mut body, NFTA_TABLE_HANDLE, table.handle);
    push_userdata(&mut body, NFTA_TABLE_USERDATA, &table.userdata);
    frame(
        (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWTABLE,
        if multipart { NLM_F_MULTI } else { 0 },
        seq,
        &body,
    )
}

fn nft_chain_record(
    table: &Table,
    chain: &Chain,
    generation: u32,
    seq: u32,
    multipart: bool,
) -> Vec<u8> {
    let mut body = alloc::vec![AF_INET, 0, 0, 0];
    body[2..4].copy_from_slice(&(generation as u16).to_be_bytes());
    push_string_attr(&mut body, NFTA_CHAIN_TABLE, &table.name);
    push_be_u64_attr(&mut body, NFTA_CHAIN_HANDLE, chain.handle);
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
    push_be_u32_attr(
        &mut body,
        NFTA_CHAIN_USE,
        (chain.rules.len() + table.uses(chain.handle)) as u32,
    );
    push_userdata(&mut body, NFTA_CHAIN_USERDATA, &chain.userdata);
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
            for table in ruleset.iter() {
                if requested_table.is_none_or(|name| name == table.name) {
                    out.push(nft_table_record(table, generation, seq, dump));
                }
            }
        }
        NFT_MSG_GETCHAIN => {
            for table in ruleset.iter() {
                if requested_table.is_some_and(|name| name != table.name) {
                    continue;
                }
                for chain in table.chains.values() {
                    if requested_chain.is_none_or(|name| *name == *chain.name) {
                        out.push(nft_chain_record(table, chain, generation, seq, dump));
                    }
                }
            }
        }
        NFT_MSG_GETRULE => {
            for table in ruleset.iter() {
                if requested_table.is_some_and(|name| name != table.name) {
                    continue;
                }
                for chain in table.chains.values() {
                    if requested_chain.is_some_and(|name| *name != *chain.name) {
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
                for set in table.sets.values() {
                    if requested_set.is_none_or(|name| *name == *set.name) {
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
                for set in table.sets.values() {
                    if requested_set.is_some_and(|name| *name != *set.name) {
                        continue;
                    }
                    // One message, or as many as the elements need.
                    let mut left = set.elements.keys().peekable();
                    loop {
                        let mut body = alloc::vec![AF_INET, 0, 0, 0];
                        body[2..4].copy_from_slice(&(generation as u16).to_be_bytes());
                        push_string_attr(&mut body, NFTA_SET_ELEM_LIST_TABLE, &table.name);
                        push_string_attr(&mut body, NFTA_SET_ELEM_LIST_SET, &set.name);
                        let mut elements = Vec::new();
                        for element in left.by_ref().take(ELEMENTS_PER_MESSAGE) {
                            let mut key = Vec::new();
                            push_data_value(&mut key, *element, set.key_len.clamp(1, 16) as usize);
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
        RulesetError::Full => ENFILE,
        RulesetError::NoMemory => ENOMEM,
    }
}

/// A name, which may be absent. `nla_policy`: one that is too long is
/// `ERANGE`.
fn name(attrs: &[u8], kind: u16) -> Result<Option<&str>, i32> {
    let Some(raw) = find_attr(attrs, kind) else {
        return Ok(None);
    };
    let raw = raw.strip_suffix(&[0]).unwrap_or(raw);
    if raw.len() > NAME_MAX {
        return Err(ERANGE);
    }
    match core::str::from_utf8(raw) {
        Ok(name) if !name.is_empty() => Ok(Some(name)),
        _ => Err(EINVAL),
    }
}

/// A handle, which may be absent.
fn optional_handle(attrs: &[u8], kind: u16) -> Result<Option<u64>, i32> {
    match find_attr(attrs, kind) {
        None => Ok(None),
        Some(_) => attr_be_u64(attrs, kind).map(Some).ok_or(EINVAL),
    }
}

/// `NFTA_*_USERDATA`: bytes to keep with an object for user space.
fn userdata(attrs: &[u8], kind: u16) -> Result<Vec<u8>, i32> {
    let raw = find_attr(attrs, kind).unwrap_or(&[]);
    if raw.len() > USERDATA_MAX {
        return Err(ERANGE);
    }
    Ok(raw.to_vec())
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
/// chain. A chain without `NFTA_CHAIN_HOOK` is a regular chain. One named by
/// its handle is an existing one, and a name beside the handle is its new
/// name.
fn new_chain(ruleset: &mut Ruleset, table: &str, flags: u16, attrs: &[u8]) -> Result<(), i32> {
    let in_table = ruleset.table(table).map_err(mutation_error)?;
    let name = name(attrs, NFTA_CHAIN_NAME)?;
    let handle = optional_handle(attrs, NFTA_CHAIN_HANDLE)?;
    let existing = match (handle, name) {
        (Some(handle), _) => Some(in_table.chains.get(&handle).ok_or(ENOENT)?),
        (None, Some(name)) => in_table.chain(name),
        (None, None) => return Err(EINVAL),
    }
    .map(|chain| (chain.handle, chain.base));
    let hook = find_attr(attrs, NFTA_CHAIN_HOOK);
    let policy = match find_attr(attrs, NFTA_CHAIN_POLICY) {
        None => None,
        // Only a base chain has a policy.
        Some(_) if existing.map_or(hook.is_none(), |(_, base)| base.is_none()) => {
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
    // Nor has a chain counters of its own.
    if chain_flags & !NFT_CHAIN_BASE != 0 || find_attr(attrs, NFTA_CHAIN_COUNTERS).is_some() {
        return Err(EOPNOTSUPP);
    }
    let userdata = userdata(attrs, NFTA_CHAIN_USERDATA)?;
    let Some((chain, current)) = existing else {
        let base = match hook {
            Some(hook) => Some(chain_hook(attrs, hook, None)?),
            None if chain_flags & NFT_CHAIN_BASE != 0 => return Err(EINVAL),
            None => None,
        };
        let policy = policy.unwrap_or(crate::netfilter::Verdict::Accept);
        return ruleset
            .create_chain(table, name.ok_or(EINVAL)?, base, policy)
            .and_then(|chain| ruleset.set_userdata(table, Some(chain), userdata))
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
    if let (Some(_), Some(name)) = (handle, name) {
        ruleset
            .rename_chain(table, chain, name)
            .map_err(mutation_error)?;
    }
    if let Some(policy) = policy {
        ruleset
            .set_policy(table, chain, policy)
            .map_err(mutation_error)?;
    }
    Ok(())
}

/// `nf_tables_newrule`: where the rule goes, by the message's flags and the
/// handles it names, which are of rules in `chain`.
fn rule_place(flags: u16, attrs: &[u8], chain: &Chain) -> Result<RulePlace, i32> {
    // `__nft_rule_lookup`. No rule made here has the handle 0.
    let rule = |kind: u16| -> Result<u64, i32> {
        let handle = attr_be_u64(attrs, kind).ok_or(EINVAL)?;
        if handle != 0 && chain.rules.iter().any(|rule| rule.handle == handle) {
            Ok(handle)
        } else {
            Err(ENOENT)
        }
    };
    if [NFTA_RULE_COMPAT, NFTA_RULE_POSITION_ID, NFTA_RULE_CHAIN_ID]
        .iter()
        .any(|kind| find_attr(attrs, *kind).is_some())
    {
        return Err(EOPNOTSUPP);
    }
    if find_attr(attrs, NFTA_RULE_HANDLE).is_some() {
        let handle = rule(NFTA_RULE_HANDLE)?;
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
        let handle = rule(NFTA_RULE_POSITION)?;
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
fn element_keys(elements: &[u8], key_len: u32) -> Result<Vec<u128>, i32> {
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

/// `nf_tables_newset`.
fn new_set(ruleset: &mut Ruleset, table: &str, flags: u16, attrs: &[u8]) -> Result<(), i32> {
    let name = name(attrs, NFTA_SET_NAME)?.ok_or(EINVAL)?;
    let key_type = attr_be_u32(attrs, NFTA_SET_KEY_TYPE).unwrap_or(0);
    let key_len = attr_be_u32(attrs, NFTA_SET_KEY_LEN)
        .filter(|len| *len != 0)
        .ok_or(EINVAL)?;
    // A plain set of single fields, of which only an interface's name is
    // longer than four bytes: no intervals, maps, timeouts or
    // concatenations, no set that lives and dies with one rule, and no
    // expressions run for each element.
    let set_flags = optional_be_u32(attrs, NFTA_SET_FLAGS)?.unwrap_or(0);
    let desc = find_attr(attrs, NFTA_SET_DESC).unwrap_or(&[]);
    if set_flags & !NFT_SET_CONSTANT != 0
        || (key_len > 4 && key_len != u32::from(IFNAMSIZ))
        || find_attr(attrs, NFTA_SET_EXPR).is_some()
        || find_attr(attrs, NFTA_SET_EXPRESSIONS).is_some()
        || find_attr(desc, NFTA_SET_DESC_CONCAT).is_some()
    {
        return Err(EOPNOTSUPP);
    }
    let size = optional_be_u32(desc, NFTA_SET_DESC_SIZE)?.unwrap_or(0);
    let userdata = userdata(attrs, NFTA_SET_USERDATA)?;
    if let Some(set) = ruleset.table(table).map_err(mutation_error)?.set(name) {
        if flags & NLM_F_EXCL != 0 {
            return Err(EEXIST);
        }
        if flags & NLM_F_REPLACE != 0 {
            return Err(EOPNOTSUPP);
        }
        // `nft_set_is_same`.
        if (set.key_type, set.key_len, set.flags) != (key_type, key_len, set_flags) {
            return Err(EEXIST);
        }
        if size == 0 || size == set.size {
            return Ok(());
        }
        let handle = set.handle;
        return ruleset
            .resize_set(table, handle, size)
            .map_err(mutation_error);
    }
    if flags & NLM_F_CREATE == 0 {
        return Err(ENOENT);
    }
    let set = NftSet {
        name: Arc::from(name),
        handle: 0,
        key_type,
        key_len,
        flags: set_flags,
        size,
        elements: Default::default(),
        userdata,
        _memory: Arc::default(),
    };
    ruleset
        .create_set(table, set)
        .map(|_| ())
        .map_err(mutation_error)
}

/// `nf_tables_newsetelem` / `nf_tables_delsetelem`; `may_miss` is
/// `NFT_MSG_DESTROYSETELEM`.
fn change_elements(
    ruleset: &mut Ruleset,
    message: u16,
    flags: u16,
    attrs: &[u8],
    may_miss: bool,
) -> Result<(), i32> {
    let table = name(attrs, NFTA_SET_ELEM_LIST_TABLE)?.ok_or(EINVAL)?;
    let elements = find_attr(attrs, NFTA_SET_ELEM_LIST_ELEMENTS);
    if message == NFT_MSG_NEWSETELEM && elements.is_none() {
        return Err(EINVAL);
    }
    let in_table = ruleset.table(table).map_err(mutation_error)?;
    let set = name(attrs, NFTA_SET_ELEM_LIST_SET)?.ok_or(EINVAL)?;
    let set = in_table.set(set).ok_or(ENOENT)?;
    if set.flags & NFT_SET_CONSTANT != 0 && in_table.uses(set.handle) != 0 {
        return Err(EBUSY);
    }
    let handle = set.handle;
    let Some(elements) = elements else {
        return ruleset.flush_set(table, handle).map_err(mutation_error);
    };
    let keys = element_keys(elements, set.key_len)?;
    if message == NFT_MSG_NEWSETELEM {
        ruleset.add_elements(table, handle, &keys, flags & NLM_F_EXCL != 0)
    } else {
        ruleset.delete_elements(table, handle, &keys, may_miss)
    }
    .map_err(mutation_error)
}

/// `NFT_MSG_DESTROY*` deletes as `NFT_MSG_DEL*` does, but what is not there
/// is no error.
fn destroys(message: u16) -> Option<u16> {
    match message {
        NFT_MSG_DESTROYTABLE => Some(NFT_MSG_DELTABLE),
        NFT_MSG_DESTROYCHAIN => Some(NFT_MSG_DELCHAIN),
        NFT_MSG_DESTROYRULE => Some(NFT_MSG_DELRULE),
        NFT_MSG_DESTROYSET => Some(NFT_MSG_DELSET),
        NFT_MSG_DESTROYSETELEM => Some(NFT_MSG_DELSETELEM),
        _ => None,
    }
}

/// Apply one message of a batch to `ruleset`.
fn mutate_nft(ruleset: &mut Ruleset, message: u16, flags: u16, request: &[u8]) -> Result<(), i32> {
    let attrs = &request[NLMSG_HDRLEN + 4..];
    each_attr(attrs, |_, _| Ok(()))?;
    let destroy = destroys(message);
    let message = destroy.unwrap_or(message);
    // The answer when there is no such object.
    let missing = if destroy.is_some() {
        Ok(())
    } else {
        Err(ENOENT)
    };
    // `NLM_F_NONREC`: delete an object only when it is empty.
    let only_empty = flags & NLM_F_NONREC != 0;
    if message == NFT_MSG_DELTABLE {
        let table = name(attrs, NFTA_TABLE_NAME)?;
        let handle = optional_handle(attrs, NFTA_TABLE_HANDLE)?;
        // `nf_tables_deltable`: of no family, or with neither name nor
        // handle, it is `flush ruleset`.
        if request[NLMSG_HDRLEN] == NFPROTO_UNSPEC || (table.is_none() && handle.is_none()) {
            ruleset.flush(table);
            return Ok(());
        }
        let handle = match (handle, table) {
            (None, Some(table)) => ruleset.table(table).ok().map(|table| table.handle),
            (handle, _) => {
                handle.filter(|handle| ruleset.tables().iter().any(|t| t.handle == *handle))
            }
        };
        return match handle {
            Some(handle) => ruleset
                .delete_table(handle, only_empty)
                .map_err(mutation_error),
            None => missing,
        };
    }
    if matches!(message, NFT_MSG_NEWSETELEM | NFT_MSG_DELSETELEM) {
        return change_elements(ruleset, message, flags, attrs, destroy.is_some());
    }
    // Attribute 1 of every message is the table's name.
    let table = name(attrs, NFTA_TABLE_NAME)?.ok_or(EINVAL)?;
    if message == NFT_MSG_NEWTABLE {
        // Dormant tables and tables with an owner have no support.
        if optional_be_u32(attrs, NFTA_TABLE_FLAGS)?.unwrap_or(0) != 0 {
            return Err(EOPNOTSUPP);
        }
        let userdata = userdata(attrs, NFTA_TABLE_USERDATA)?;
        // An existing table has nothing to update.
        return match ruleset.create_table(table) {
            Ok(()) => ruleset
                .set_userdata(table, None, userdata)
                .map_err(mutation_error),
            Err(_) if flags & NLM_F_EXCL != 0 => Err(EEXIST),
            Err(_) if flags & NLM_F_REPLACE != 0 => Err(EOPNOTSUPP),
            Err(_) => Ok(()),
        };
    }
    let in_table = ruleset.table(table).map_err(mutation_error)?;
    match message {
        NFT_MSG_NEWCHAIN => new_chain(ruleset, table, flags, attrs),
        NFT_MSG_DELCHAIN => {
            let chain = match optional_handle(attrs, NFTA_CHAIN_HANDLE)? {
                Some(handle) => in_table.chains.get(&handle),
                None => in_table.chain(name(attrs, NFTA_CHAIN_NAME)?.ok_or(EINVAL)?),
            };
            let Some(handle) = chain.map(|chain| chain.handle) else {
                return missing;
            };
            ruleset
                .delete_chain(table, handle, only_empty)
                .map_err(mutation_error)
        }
        NFT_MSG_NEWRULE => {
            let chain = name(attrs, NFTA_RULE_CHAIN)?.ok_or(EINVAL)?;
            let chain = in_table.chain(chain).ok_or(ENOENT)?;
            let place = rule_place(flags, attrs, chain)?;
            let chain = chain.handle;
            let userdata = userdata(attrs, NFTA_RULE_USERDATA)?;
            let exprs = parse_nft_exprs(
                find_attr(attrs, NFTA_RULE_EXPRESSIONS).unwrap_or(&[]),
                in_table,
            )?;
            ruleset
                .add_rule(table, chain, exprs, userdata, place)
                .map(|_| ())
                .map_err(mutation_error)
        }
        NFT_MSG_DELRULE => {
            let Some(chain) = name(attrs, NFTA_RULE_CHAIN)? else {
                // `flush table`.
                return ruleset.flush_table(table).map_err(mutation_error);
            };
            let Some(chain) = in_table.chain(chain) else {
                return missing;
            };
            let handle = chain.handle;
            let result = match optional_handle(attrs, NFTA_RULE_HANDLE)? {
                // No rule made here has it.
                Some(0) => return missing,
                Some(rule) => ruleset.delete_rule(table, handle, rule),
                // A rule named by its place in the batch, not the chain's
                // every rule.
                None if find_attr(attrs, NFTA_RULE_ID).is_some() => return Err(EOPNOTSUPP),
                None => ruleset.flush_chain(table, handle),
            };
            match result {
                Err(RulesetError::NotFound) => missing,
                result => result.map_err(mutation_error),
            }
        }
        NFT_MSG_NEWSET => new_set(ruleset, table, flags, attrs),
        NFT_MSG_DELSET => {
            let set = match optional_handle(attrs, NFTA_SET_HANDLE)? {
                Some(handle) => in_table.sets.get(&handle),
                None => in_table.set(name(attrs, NFTA_SET_NAME)?.ok_or(EINVAL)?),
            };
            let Some(handle) = set.map(|set| set.handle) else {
                return missing;
            };
            ruleset
                .delete_set(table, handle, only_empty)
                .map_err(mutation_error)
        }
        _ => Err(EOPNOTSUPP),
    }
}

/// Whether `admin` may change the rulesets of namespace `net_ns_id`.
fn may_change(net_ns_id: u64, admin: Option<&crate::netfilter::NetfilterAdminHandle>) -> bool {
    admin.is_some_and(|admin| {
        admin.net_ns_id() == net_ns_id
            && admin
                .check(crate::netfilter::NetfilterRights::RULESET)
                .is_ok()
    })
}

/// Answer one message, which in a batch changes the batch's `ruleset`.
fn build_one(
    net_ns_id: u64,
    filter: &Filter,
    batch: Option<&mut Ruleset>,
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
    if batch.is_some() && subsystem != NFNL_SUBSYS_NFTABLES {
        // A batch is of one subsystem.
        return Ok(alloc::vec![error(EINVAL, seq, request)]);
    }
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
        let any_family = get || matches!(message, NFT_MSG_DELTABLE | NFT_MSG_DESTROYTABLE);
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
        ) || destroys(message).is_some()
        {
            // `NFNL_CB_BATCH`: only a batch changes the ruleset, and a batch
            // reads nothing.
            let errno = match batch {
                _ if !may_change(net_ns_id, admin) => EPERM,
                None => EINVAL,
                Some(ruleset) => mutate_nft(ruleset, message, flags, request)
                    .err()
                    .unwrap_or(0),
            };
            return Ok(if errno != 0 || flags & NLM_F_ACK != 0 {
                alloc::vec![error(errno, seq, request)]
            } else {
                Vec::new()
            });
        }
        if !get && message != NFT_MSG_GETGEN {
            return Ok(alloc::vec![error(EOPNOTSUPP, seq, request)]);
        }
        if batch.is_some() {
            return Ok(alloc::vec![error(EINVAL, seq, request)]);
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
    // Only who may change a ruleset gives its namespace one.
    let namespace = if net_ns_id == 0 {
        None
    } else if may_change(net_ns_id, admin) {
        Some(crate::netfilter::namespace::get(net_ns_id))
    } else {
        crate::netfilter::namespace::lookup(net_ns_id)
    };
    let empty;
    let filter = match &namespace {
        Some(namespace) => &namespace.filter,
        None if net_ns_id == 0 => crate::netfilter::filter::filter(),
        None => {
            empty = Filter::new();
            &empty
        }
    };
    let mut offset = 0usize;
    let mut replies = Vec::new();
    let mut batch: Option<Batch<'_>> = None;
    let mut turn = narf_scheduler::narf_time::monotonic_ns();
    while offset < datagram.len() {
        let remaining = &datagram[offset..];
        if remaining.len() < NLMSG_HDRLEN {
            return Err(());
        }
        let len = u32::from_ne_bytes(remaining[0..4].try_into().map_err(|_| ())?) as usize;
        if len < NLMSG_HDRLEN || len > remaining.len() {
            return Err(());
        }
        let message = &remaining[..len];
        let kind = u16::from_ne_bytes([message[4], message[5]]);
        let flags = u16::from_ne_bytes([message[6], message[7]]);
        let seq = u32::from_ne_bytes(message[8..12].try_into().map_err(|_| ())?);
        if kind == NFNL_MSG_BATCH_BEGIN || kind == NFNL_MSG_BATCH_END {
            if kind == NFNL_MSG_BATCH_BEGIN {
                if batch.is_some() {
                    // A batch in a batch: nothing is changed, or answered.
                    replies.clear();
                    return Ok(replies);
                }
                match Batch::begin(net_ns_id, filter, message, admin) {
                    Ok(begun) => batch = Some(begun),
                    Err(errno) => {
                        replies.push(error(errno, seq, message));
                        return Ok(replies);
                    }
                }
            }
            let ack = flags & NLM_F_ACK != 0;
            if kind == NFNL_MSG_BATCH_END {
                if let Some(batch) = batch.take() {
                    // A datagram is one batch. Its end is acknowledged when
                    // the changes were made.
                    if batch.end(datagram, &mut replies) && ack {
                        replies.push(error(0, seq, message));
                    }
                    return Ok(replies);
                }
            }
            if ack {
                replies.push(error(0, seq, message));
            }
        } else {
            let ruleset = batch.as_mut().map(|batch| &mut batch.update.ruleset);
            let one = build_one(net_ns_id, filter, ruleset, message, admin)?;
            if let Some(batch) = &mut batch {
                batch.note(offset, &one);
            }
            replies.extend(one);
            // `cond_resched`. A batch keeps the right to change the ruleset;
            // packets and listings do not wait for it.
            if narf_scheduler::narf_time::monotonic_ns().saturating_sub(turn) > TURN_NS {
                let _ = narf_scheduler::cooperative_yield();
                turn = narf_scheduler::narf_time::monotonic_ns();
            }
        }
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
struct Batch<'a> {
    update: Update<'a>,
    failed: bool,
    /// Where in the datagram the message of each of [`Ruleset::new_jumps`]
    /// begins.
    jumps: Vec<usize>,
}

impl<'a> Batch<'a> {
    fn begin(
        net_ns_id: u64,
        filter: &'a Filter,
        message: &[u8],
        admin: Option<&crate::netfilter::NetfilterAdminHandle>,
    ) -> Result<Self, i32> {
        if !may_change(net_ns_id, admin) {
            return Err(EPERM);
        }
        let attrs = message.get(NLMSG_HDRLEN + 4..).ok_or(EINVAL)?;
        // `nfgenmsg.res_id` is the subsystem, from old senders in the host's
        // order.
        let subsystem = [message[NLMSG_HDRLEN + 2], message[NLMSG_HDRLEN + 3]];
        if u16::from_be_bytes(subsystem) != NFNL_SUBSYS_NFTABLES
            && u16::from_ne_bytes(subsystem) != NFNL_SUBSYS_NFTABLES
        {
            return Err(EOPNOTSUPP);
        }
        let expected = optional_be_u32(attrs, NFNL_BATCH_GENID)?.unwrap_or(0);
        let update = filter.begin();
        // `nf_tables_valid_genid`: the sender built the batch on a ruleset
        // that is gone.
        if expected != 0 && expected != filter.generation() {
            return Err(ERESTART);
        }
        Ok(Self {
            update,
            failed: false,
            jumps: Vec::new(),
        })
    }

    /// Take note of the answers to the message at `offset`.
    fn note(&mut self, offset: usize, replies: &[Vec<u8>]) {
        self.jumps.resize(self.update.ruleset.new_jumps(), offset);
        self.failed |= replies.iter().any(|reply| {
            reply.len() >= NLMSG_HDRLEN + 4
                && u16::from_ne_bytes([reply[4], reply[5]]) == NLMSG_ERROR
                && reply[16..20] != [0; 4]
        });
    }

    /// The batch's end: apply it if every message could be, and if the jumps
    /// that are left lead nowhere they must not. If they do, that is the
    /// error of the message that made it so. Returns whether it was applied.
    fn end(self, datagram: &[u8], replies: &mut Vec<Vec<u8>>) -> bool {
        if self.failed {
            return false;
        }
        let Err(at) = self.update.ruleset.validate() else {
            self.update.commit();
            return true;
        };
        let offset = at.and_then(|at| self.jumps.get(at)).copied().unwrap_or(0);
        let message = &datagram[offset..];
        let len = u32::from_ne_bytes([message[0], message[1], message[2], message[3]]) as usize;
        let seq = u32::from_ne_bytes([message[8], message[9], message[10], message[11]]);
        // In place of the message's acknowledgement.
        let ack = error(0, seq, &message[..len]);
        replies.retain(|reply| *reply != ack);
        replies.push(error(EMLINK, seq, &message[..len]));
        false
    }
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
const NFTA_RULE_USERDATA: u16 = 7;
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
const NFTA_SET_DESC: u16 = 9;
const NFTA_SET_DESC_SIZE: u16 = 1;
const NFTA_SET_DESC_CONCAT: u16 = 2;
const NFTA_SET_USERDATA: u16 = 13;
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
fn data_value(attrs: &[u8]) -> Option<u128> {
    let raw = find_attr(attrs, NFTA_DATA_VALUE)?;
    if raw.is_empty() || raw.len() > 16 {
        return None;
    }
    let mut value = 0u128;
    for byte in raw {
        value = (value << 8) | u128::from(*byte);
    }
    Some(value)
}

/// A data value `field` is compared with, which is as long as the field.
fn field_value(attrs: &[u8], field: Field) -> Result<u128, i32> {
    let value = data_value(attrs).ok_or(EINVAL)?;
    match find_attr(attrs, NFTA_DATA_VALUE) {
        Some(raw) if raw.len() == field.size() => Ok(value),
        _ => Err(EOPNOTSUPP),
    }
}

/// What a `cmp` with the operand in `attrs` compares: `field`, or as much of
/// the beginning of an interface's name as the operand is long
/// (`iifname "eth*"`).
fn compared(field: Field, attrs: &[u8]) -> Field {
    let len = find_attr(attrs, NFTA_DATA_VALUE).map_or(0, <[u8]>::len);
    let len = len.min(field.size()) as u8;
    match field {
        Field::IifName(_) => Field::IifName(len),
        Field::OifName(_) => Field::OifName(len),
        field => field,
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

use crate::nft_expr::{CmpOp, Expr, Field, IFNAMSIZ};

fn payload_field(base: u32, offset: u32, len: u32) -> Option<Field> {
    // NFT_PAYLOAD_NETWORK_HEADER=1, TRANSPORT_HEADER=2.
    match (base, offset, len) {
        (1, 12, 4) => Some(Field::Saddr4),
        (1, 16, 4) => Some(Field::Daddr4),
        (1, 12, 1..=3) => Some(Field::SaddrNet(len as u8)),
        (1, 16, 1..=3) => Some(Field::DaddrNet(len as u8)),
        (1, 9, 1) => Some(Field::Protocol),
        (2, 0, 2) => Some(Field::Sport),
        (2, 2, 2) => Some(Field::Dport),
        _ => None,
    }
}

fn meta_field(key: u32) -> Option<Field> {
    // enum nft_meta_keys: LEN=0 IIF=4 OIF=5 IIFNAME=6 OIFNAME=7,
    // L4PROTO=16. ct state arrives via the ct expression. PROTOCOL=1 is the
    // EtherType, and MARK=3 is not carried from the socket to the hooks: neither has a field to load.
    match key {
        0 => Some(Field::Len),
        16 => Some(Field::Protocol),
        4 => Some(Field::Iif),
        5 => Some(Field::Oif),
        6 => Some(Field::IifName(IFNAMSIZ)),
        7 => Some(Field::OifName(IFNAMSIZ)),
        _ => None,
    }
}

/// Parse the NFTA_RULE_EXPRESSIONS list into evaluator exprs.
/// The sets and chains they name are those of `table`. An expression that
/// cannot be evaluated exactly as written is refused.
fn parse_nft_exprs(attrs: &[u8], table: &Table) -> Result<Vec<Expr>, i32> {
    let mut exprs = Vec::new();
    let mut count = 0;
    // register -> (field, pending bitwise mask)
    let mut regs: Vec<(u32, Field, u128)> = Vec::new();
    let reg_field = |regs: &Vec<(u32, Field, u128)>, reg: u32| {
        regs.iter()
            .find(|(r, _, _)| *r == reg)
            .map(|(_, f, m)| (*f, *m))
    };
    each_attr(attrs, |kind, elem| {
        count += 1;
        if kind != NFTA_LIST_ELEM || count > EXPRESSIONS_MAX {
            return Err(EINVAL);
        }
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
                regs.push((dreg, field, u128::MAX));
            }
            "meta" => {
                let dreg = attr_be_u32(data, 1).ok_or(EINVAL)?;
                let key = attr_be_u32(data, 2).ok_or(EINVAL)?;
                let field = meta_field(key).ok_or(EOPNOTSUPP)?;
                regs.retain(|(r, _, _)| *r != dreg);
                regs.push((dreg, field, u128::MAX));
            }
            "ct" => {
                let dreg = attr_be_u32(data, 1).ok_or(EINVAL)?;
                let key = attr_be_u32(data, 2).ok_or(EINVAL)?;
                if key != 0 {
                    return Err(EOPNOTSUPP); // only NFT_CT_STATE
                }
                regs.retain(|(r, _, _)| *r != dreg);
                regs.push((dreg, Field::CtState, u128::MAX));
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
                let operand = find_attr(data, 3).ok_or(EINVAL)?;
                let field = if mask == u128::MAX {
                    compared(field, operand)
                } else {
                    field
                };
                let value = field_value(operand, field)?;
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
                if mask != u128::MAX {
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
                let set = table.set(set_name).ok_or(ENOENT)?;
                if mask != u128::MAX || set.key_len as usize != field.size() {
                    return Err(EOPNOTSUPP);
                }
                exprs.push(Expr::Lookup {
                    field,
                    set: set.handle,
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
                            // `nft_verdict_init`.
                            let chain = attr_string(verdict, NFTA_VERDICT_CHAIN).ok_or(EINVAL)?;
                            let chain = table.chain(chain).ok_or(ENOENT)?;
                            if chain.base.is_some() {
                                return Err(EOPNOTSUPP);
                            }
                            exprs.push(Expr::Jump {
                                chain: chain.handle,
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

fn push_data_value(body: &mut Vec<u8>, value: u128, len: usize) {
    let bytes = value.to_be_bytes();
    push_attr(body, NFTA_DATA_VALUE, &bytes[16 - len.min(16)..]);
}

fn field_load_expr(field: Field) -> (&'static str, Vec<u8>, usize) {
    // Returns (expr name, data attrs, value byte len for cmp data).
    let mut data = Vec::new();
    match field {
        Field::Saddr4
        | Field::Daddr4
        | Field::SaddrNet(_)
        | Field::DaddrNet(_)
        | Field::Protocol
        | Field::Sport
        | Field::Dport => {
            let (base, offset, len) = match field {
                Field::SaddrNet(bytes) => (1, 12, u32::from(bytes)),
                Field::DaddrNet(bytes) => (1, 16, u32::from(bytes)),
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
                Field::IifName(_) => 6,
                Field::OifName(_) => 7,
                _ => 5,
            };
            push_be_u32_attr(&mut data, 1, 1);
            push_be_u32_attr(&mut data, 2, key);
            ("meta", data, field.size())
        }
    }
}

/// `names` is the name of a set or chain of the rule's table, by its handle.
fn encode_expr_list(
    exprs: &[Expr],
    names: &dyn Fn(u64) -> Option<Arc<str>>,
    counter: (u64, u64),
) -> Vec<u8> {
    let name = |handle: u64| names(handle).unwrap_or_default();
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
                if *mask != u128::MAX {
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
            Expr::Lookup { field, set, invert } => {
                let (load, data, _) = field_load_expr(*field);
                push_expr(&mut list, load, data);
                let mut lookup = Vec::new();
                push_string_attr(&mut lookup, 1, &name(*set));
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
                push_string_attr(&mut verdict_data, NFTA_VERDICT_CHAIN, &name(*chain));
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
                        push_data_value(&mut v, u128::from(*addr), 4);
                        push_attr(&mut data, 5 | NLA_F_NESTED, &v);
                    }
                    if *port != 0 {
                        let mut v = Vec::new();
                        push_data_value(&mut v, u128::from(*port), 2);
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
    table: &Table,
    chain: &Chain,
    rule: &Rule,
    generation: u32,
    seq: u32,
    multipart: bool,
) -> Vec<u8> {
    let mut body = alloc::vec![AF_INET, 0, 0, 0];
    body[2..4].copy_from_slice(&(generation as u16).to_be_bytes());
    push_string_attr(&mut body, NFTA_RULE_TABLE, &table.name);
    push_string_attr(&mut body, NFTA_RULE_CHAIN, &chain.name);
    push_be_u64_attr(&mut body, NFTA_RULE_HANDLE, rule.handle);
    // Sets and chains share the table's handles.
    let names = |handle: u64| {
        let set = table.sets.get(&handle).map(|set| set.name.clone());
        set.or_else(|| table.chains.get(&handle).map(|chain| chain.name.clone()))
    };
    let exprs = encode_expr_list(&rule.exprs, &names, rule.counter.read());
    push_attr(&mut body, NFTA_RULE_EXPRESSIONS | NLA_F_NESTED, &exprs);
    push_userdata(&mut body, NFTA_RULE_USERDATA, &rule.userdata);
    frame(
        (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWRULE,
        if multipart { NLM_F_MULTI } else { 0 },
        seq,
        &body,
    )
}

fn nft_set_record(
    table: &Table,
    set: &NftSet,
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
    let mut desc = Vec::new();
    if set.size != 0 {
        push_be_u32_attr(&mut desc, NFTA_SET_DESC_SIZE, set.size);
    }
    push_attr(&mut body, NFTA_SET_DESC | NLA_F_NESTED, &desc);
    push_be_u64_attr(&mut body, NFTA_SET_HANDLE, set.handle);
    push_userdata(&mut body, NFTA_SET_USERDATA, &set.userdata);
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

    /// `NFNL_MSG_BATCH_BEGIN` or `END` of a batch of nftables messages.
    fn mark(kind: u16) -> Vec<u8> {
        frame(kind, NLM_F_REQUEST, 1, &[0, 0, 0, 10])
    }

    /// `messages` as a batch.
    fn batch(messages: &[u8]) -> Vec<u8> {
        [
            &mark(NFNL_MSG_BATCH_BEGIN)[..],
            messages,
            &mark(NFNL_MSG_BATCH_END),
        ]
        .concat()
    }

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
        filter
            .update(|ruleset| ruleset.create_table("filter"))
            .unwrap();
        narf_kernel_test::kt_assert!(filter
            .update(|ruleset| ruleset.create_table("filter"))
            .is_err());
        narf_kernel_test::kt_assert!(check(id, 2));
        let chain = filter
            .update(|ruleset| {
                ruleset.create_chain("filter", "input", None, crate::netfilter::Verdict::Accept)
            })
            .unwrap();
        let dump = frame(
            (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_GETCHAIN,
            NLM_F_REQUEST | NLM_F_DUMP,
            44,
            &[NFPROTO_UNSPEC, 0, 0, 0],
        );
        let records = build_replies_in(id, &dump).unwrap();
        narf_kernel_test::kt_assert_eq!(&records[0][18..20], &3u16.to_be_bytes());
        filter
            .update(|ruleset| ruleset.delete_chain("filter", chain, true))
            .unwrap();
        filter
            .update(|ruleset| ruleset.delete_table(1, true))
            .unwrap();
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
            build_replies_authorized(id, &batch(&request), Some(&admin)).unwrap()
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
        for port in [22u128, 443] {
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
                    set: 1,
                    invert: false,
                },
                Expr::Counter,
                Expr::Verdict(crate::nft_expr::Verdict::Drop),
            ],
            &|_| Some(Arc::from("ports")),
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
            // Every message asks for an answer; none is no errno.
            replies.last().map_or(-1, |last| {
                -i32::from_ne_bytes(last[16..20].try_into().unwrap())
            })
        }

        /// Send one message as a batch; its errno.
        fn call(&self, message: u16, flags: u16, attrs: &[u8]) -> i32 {
            self.send(&batch(&Self::message(message, flags, attrs)))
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

    /// Chains and sets that the expressions of [`rule_attrs`] refer to by
    /// their place here.
    const NAMES: [&str; 7] = ["none", "in", "a", "b", "c", "s", "names"];

    fn named(name: &str) -> u64 {
        NAMES.iter().position(|known| *known == name).unwrap_or(0) as u64
    }

    fn jump(chain: &str) -> Expr {
        Expr::Jump {
            chain: named(chain),
            goto: false,
        }
    }

    /// `NFT_MSG_NEWRULE` attributes for a chain of table "t".
    fn rule_attrs(chain: &str, exprs: &[Expr]) -> Vec<u8> {
        let mut attrs = Vec::new();
        push_string_attr(&mut attrs, NFTA_RULE_TABLE, "t");
        push_string_attr(&mut attrs, NFTA_RULE_CHAIN, chain);
        let names = |handle: u64| NAMES.get(handle as usize).map(|name| Arc::from(*name));
        let exprs = encode_expr_list(exprs, &names, (0, 0));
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
            mask: u128::MAX,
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
        let host = |value: u32| u128::from(u32::from_be_bytes(value.to_ne_bytes()));
        for (field, mask, op, value) in [
            (Field::CtState, host(8), CmpOp::Neq, 0),
            (Field::Iif, u128::MAX, CmpOp::Eq, host(3)),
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
            let table = Table::new("t".into(), 1);
            let exprs = parse_nft_exprs(&list, &table).unwrap_or_default();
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

    /// The handle of a chain or set of table "t".
    fn handle_of(nft: &Nft, name: &str) -> u64 {
        let tables = crate::netfilter::namespace::get(nft.ns).filter.snapshot();
        let Some(table) = tables.iter().find(|table| table.name == "t") else {
            return 0;
        };
        let chain = table.chain(name).map(|chain| chain.handle);
        chain
            .or_else(|| table.set(name).map(|set| set.handle))
            .unwrap_or(0)
    }

    /// `NFT_MSG_NEWSET` attributes in table "t".
    fn set_attrs(name: &str, key_len: u32, size: u32) -> Vec<u8> {
        let mut attrs = Vec::new();
        push_string_attr(&mut attrs, NFTA_SET_TABLE, "t");
        push_string_attr(&mut attrs, NFTA_SET_NAME, name);
        push_be_u32_attr(&mut attrs, NFTA_SET_KEY_LEN, key_len);
        let mut desc = Vec::new();
        push_be_u32_attr(&mut desc, NFTA_SET_DESC_SIZE, size);
        push_attr(&mut attrs, NFTA_SET_DESC | NLA_F_NESTED, &desc);
        attrs
    }

    /// `NFT_MSG_NEWSETELEM` attributes for a set of table "t".
    fn element_attrs(set: &str, keys: &[u128], key_len: usize) -> Vec<u8> {
        let mut attrs = Vec::new();
        push_string_attr(&mut attrs, NFTA_SET_ELEM_LIST_TABLE, "t");
        push_string_attr(&mut attrs, NFTA_SET_ELEM_LIST_SET, set);
        let mut elements = Vec::new();
        for key in keys {
            let mut data = Vec::new();
            push_data_value(&mut data, *key, key_len);
            let mut elem = Vec::new();
            push_attr(&mut elem, NFTA_SET_ELEM_KEY | NLA_F_NESTED, &data);
            push_attr(&mut elements, NFTA_LIST_ELEM | NLA_F_NESTED, &elem);
        }
        push_attr(
            &mut attrs,
            NFTA_SET_ELEM_LIST_ELEMENTS | NLA_F_NESTED,
            &elements,
        );
        attrs
    }

    /// `nft_chain_lookup_byhandle` and its kind: a table, chain or set can be
    /// named by its handle, a chain renamed by it, and `NFT_MSG_DESTROY*` is
    /// content when there is nothing to delete.
    fn nft_objects_by_handle() -> narf_kernel_test::TestResult {
        let nft = Nft::new(0x7566_770b);
        let make = |message: u16, attrs: &[u8]| nft.call(message, NLM_F_CREATE, attrs);
        narf_kernel_test::kt_assert_eq!(make(NFT_MSG_NEWTABLE, &table_attrs("t")), 0);
        let base = chain_attrs("in", Some((1, 0)), None);
        for attrs in [base, chain_attrs("a", None, None)] {
            narf_kernel_test::kt_assert_eq!(make(NFT_MSG_NEWCHAIN, &attrs), 0);
        }
        narf_kernel_test::kt_assert_eq!(make(NFT_MSG_NEWSET, &set_attrs("s", 2, 0)), 0);
        let to_a = rule_attrs("in", &[jump("a")]);
        narf_kernel_test::kt_assert_eq!(nft.call(NFT_MSG_NEWRULE, APPEND, &to_a), 0);

        // The rule follows its chain to the new name.
        let with_handle = |handle: u64, attrs: &[u8]| {
            let mut attrs = attrs.to_vec();
            push_be_u64_attr(&mut attrs, NFTA_CHAIN_HANDLE, handle);
            attrs
        };
        let a = handle_of(&nft, "a");
        let rename = with_handle(a, &chain_attrs("b", None, None));
        narf_kernel_test::kt_assert_eq!(nft.call(NFT_MSG_NEWCHAIN, 0, &rename), 0);
        narf_kernel_test::kt_assert_eq!(nft.call(NFT_MSG_NEWCHAIN, 0, &rename), EEXIST);
        narf_kernel_test::kt_assert_eq!((handle_of(&nft, "a"), handle_of(&nft, "b")), (0, a));
        let drop_in_b = rule_attrs("b", &[DROP]);
        narf_kernel_test::kt_assert_eq!(nft.call(NFT_MSG_NEWRULE, APPEND, &drop_in_b), 0);
        narf_kernel_test::kt_assert_eq!(
            nft.eval(HookPoint::LocalIn, crate::nft_expr::Packet::default()),
            crate::netfilter::Verdict::Drop
        );

        let mut in_t = Vec::new();
        push_string_attr(&mut in_t, NFTA_CHAIN_TABLE, "t");
        let by_handle = with_handle(a, &in_t);
        narf_kernel_test::kt_assert_eq!(nft.call(NFT_MSG_DELCHAIN, 0, &by_handle), EBUSY);
        let base = with_handle(handle_of(&nft, "in"), &in_t);
        for attrs in [&base, &by_handle] {
            narf_kernel_test::kt_assert_eq!(nft.call(NFT_MSG_DELCHAIN, 0, attrs), 0);
        }
        narf_kernel_test::kt_assert_eq!(nft.call(NFT_MSG_DELCHAIN, 0, &by_handle), ENOENT);
        narf_kernel_test::kt_assert_eq!(nft.call(NFT_MSG_DESTROYCHAIN, 0, &by_handle), 0);

        let mut set = in_t.clone();
        push_be_u64_attr(&mut set, NFTA_SET_HANDLE, handle_of(&nft, "s"));
        narf_kernel_test::kt_assert_eq!(nft.call(NFT_MSG_DELSET, 0, &set), 0);
        narf_kernel_test::kt_assert_eq!(nft.call(NFT_MSG_DELSET, 0, &set), ENOENT);
        narf_kernel_test::kt_assert_eq!(nft.call(NFT_MSG_DESTROYSET, 0, &set), 0);

        let table = |handle: u64| {
            let mut attrs = Vec::new();
            push_be_u64_attr(&mut attrs, NFTA_TABLE_HANDLE, handle);
            attrs
        };
        narf_kernel_test::kt_assert_eq!(nft.call(NFT_MSG_DELTABLE, 0, &table(2)), ENOENT);
        narf_kernel_test::kt_assert_eq!(nft.call(NFT_MSG_DELTABLE, 0, &table(1)), 0);
        narf_kernel_test::kt_assert_eq!(nft.call(NFT_MSG_DESTROYTABLE, 0, &table(1)), 0);
        // What is in a table that is not there is still an error.
        narf_kernel_test::kt_assert_eq!(nft.call(NFT_MSG_DESTROYCHAIN, 0, &by_handle), ENOENT);
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/netlink_netfilter", nft_objects_by_handle);

    /// `nft_add_set_elem`, `nft_del_setelem`: an element that is there, one
    /// that is not, and one too many.
    fn nft_set_elements_there_and_not() -> narf_kernel_test::TestResult {
        let nft = Nft::new(0x7566_770c);
        nft.call(NFT_MSG_NEWTABLE, NLM_F_CREATE, &table_attrs("t"));
        let set = set_attrs("s", 2, 3);
        narf_kernel_test::kt_assert_eq!(nft.call(NFT_MSG_NEWSET, 0, &set), ENOENT);
        narf_kernel_test::kt_assert_eq!(nft.call(NFT_MSG_NEWSET, NLM_F_CREATE, &set), 0);
        let elements = || {
            let tables = crate::netfilter::namespace::get(nft.ns).filter.snapshot();
            let set = tables.iter().find_map(|table| table.set("s"));
            set.map_or(0, |set| set.elements.len())
        };
        for (message, flags, keys, errno, left) in [
            (NFT_MSG_NEWSETELEM, 0, &[1u128, 2][..], 0, 2),
            (NFT_MSG_NEWSETELEM, 0, &[2, 3][..], 0, 3),
            (NFT_MSG_NEWSETELEM, NLM_F_EXCL, &[3][..], EEXIST, 3),
            (NFT_MSG_NEWSETELEM, 0, &[4][..], ENFILE, 3),
            (NFT_MSG_DELSETELEM, 0, &[1][..], 0, 2),
            (NFT_MSG_DELSETELEM, 0, &[2, 1][..], ENOENT, 2),
            (NFT_MSG_DESTROYSETELEM, 0, &[2, 1][..], 0, 1),
        ] {
            let attrs = element_attrs("s", keys, 2);
            narf_kernel_test::kt_assert_eq!(nft.call(message, flags, &attrs), errno);
            narf_kernel_test::kt_assert_eq!(elements(), left);
        }
        let mut whole = Vec::new();
        push_string_attr(&mut whole, NFTA_SET_ELEM_LIST_TABLE, "t");
        push_string_attr(&mut whole, NFTA_SET_ELEM_LIST_SET, "s");
        let delete = set_attrs("s", 2, 0);
        narf_kernel_test::kt_assert_eq!(nft.call(NFT_MSG_DELSET, NLM_F_NONREC, &delete), EBUSY);
        narf_kernel_test::kt_assert_eq!(nft.call(NFT_MSG_NEWSETELEM, 0, &whole), EINVAL);
        narf_kernel_test::kt_assert_eq!(nft.call(NFT_MSG_DELSETELEM, 0, &whole), 0);
        narf_kernel_test::kt_assert_eq!(elements(), 0);
        narf_kernel_test::kt_assert_eq!(nft.call(NFT_MSG_DELSET, NLM_F_NONREC, &delete), 0);
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/netlink_netfilter", nft_set_elements_there_and_not);

    /// `nft_table_validate`: jumps lead through at most `NFT_JUMP_STACK_SIZE`
    /// chains. A batch is judged by what it leaves behind, in time that does
    /// not depend on how many ways lead through the chains.
    fn nft_jumps_are_bounded() -> narf_kernel_test::TestResult {
        const REGULAR: u64 = 16;
        let nft = Nft::new(0x7566_770d);
        let namespace = crate::netfilter::namespace::get(nft.ns);
        let filter = &namespace.filter;
        let link = |ruleset: &mut Ruleset, chain: u64, to: u64| {
            let jump = Expr::Jump {
                chain: to,
                goto: false,
            };
            ruleset
                .add_rule("t", chain, alloc::vec![jump], Vec::new(), RulePlace::Tail)
                .is_ok()
        };
        // Chain 1 is a base chain; each of the others is jumped to twice from
        // the one before it, except the last.
        let valid = filter.update(|ruleset| {
            let mut made = ruleset.create_table("t").is_ok();
            let base = BaseHook {
                hook: HookPoint::LocalIn,
                priority: 0,
            };
            let accept = crate::netfilter::Verdict::Accept;
            for chain in 1..=REGULAR + 1 {
                let base = (chain == 1).then_some(base);
                let name = alloc::format!("c{chain}");
                made &= ruleset.create_chain("t", &name, base, accept) == Ok(chain);
            }
            for chain in 1..REGULAR {
                made &= link(ruleset, chain, chain + 1) && link(ruleset, chain, chain + 1);
            }
            made && ruleset.validate().is_ok()
        });
        narf_kernel_test::kt_assert!(valid);
        // One chain further is too far, and so is a circle, also when the
        // rule that makes it so is not on the first way looked at.
        for (from, to) in [(REGULAR, REGULAR + 1), (REGULAR, 2), (5, 5)] {
            let mut update = filter.begin();
            narf_kernel_test::kt_assert!(link(&mut update.ruleset, REGULAR + 1, 3));
            narf_kernel_test::kt_assert_eq!(update.ruleset.validate(), Ok(()));
            narf_kernel_test::kt_assert!(link(&mut update.ruleset, from, to));
            narf_kernel_test::kt_assert_eq!(update.ruleset.validate(), Err(Some(1)));
        }
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/netlink_netfilter", nft_jumps_are_bounded);

    /// What a batch does not change is not copied, and what it replaced is
    /// freed once nobody reads it.
    fn nft_changes_copy_what_they_touch() -> narf_kernel_test::TestResult {
        let nft = Nft::new(0x7566_770e);
        nft.call(NFT_MSG_NEWTABLE, NLM_F_CREATE, &table_attrs("t"));
        for chain in ["a", "b"] {
            let attrs = chain_attrs(chain, None, None);
            nft.call(NFT_MSG_NEWCHAIN, NLM_F_CREATE, &attrs);
            nft.call(NFT_MSG_NEWRULE, APPEND, &rule_attrs(chain, &[DROP]));
        }
        let filter = &crate::netfilter::namespace::get(nft.ns).filter;
        let old = filter.snapshot();
        nft.call(NFT_MSG_NEWRULE, APPEND, &rule_attrs("a", &[ACCEPT]));
        let new = filter.snapshot();
        let (Some(before), Some(after)) = (old.first(), new.first()) else {
            return narf_kernel_test::TestResult::Fail("no table");
        };
        let (Some(a), Some(new_a)) = (before.chain("a"), after.chain("a")) else {
            return narf_kernel_test::TestResult::Fail("no chain");
        };
        narf_kernel_test::kt_assert_eq!((a.rules.len(), new_a.rules.len()), (1, 2));
        narf_kernel_test::kt_assert!(Arc::ptr_eq(&a.rules[0], &new_a.rules[0]));
        let (Some(b), Some(new_b)) = (before.chain("b"), after.chain("b")) else {
            return narf_kernel_test::TestResult::Fail("no chain");
        };
        narf_kernel_test::kt_assert!(Arc::ptr_eq(b, new_b));

        // A reader keeps what it reads; the next change after it frees it.
        let watched = Arc::downgrade(&old);
        nft.call(NFT_MSG_NEWRULE, APPEND, &rule_attrs("b", &[ACCEPT]));
        narf_kernel_test::kt_assert_eq!(old.len(), 1);
        drop(old);
        nft.call(NFT_MSG_NEWRULE, APPEND, &rule_attrs("b", &[ACCEPT]));
        narf_kernel_test::kt_assert!(watched.upgrade().is_none());
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/netlink_netfilter", nft_changes_copy_what_they_touch);

    /// `nft_meta_store_ifname`: `iifname "eth0"`, `iifname "eth*"` and
    /// `oifname @names`, with the operands nft sends. A counter counts the
    /// packets that reach it, whatever comes after it in the rule.
    fn nft_interface_names() -> narf_kernel_test::TestResult {
        use crate::netfilter::Verdict;
        use crate::nft_expr::ifname;
        let nft = Nft::new(0x7566_770f);
        nft.call(NFT_MSG_NEWTABLE, NLM_F_CREATE, &table_attrs("t"));
        for (chain, hook) in [("in", 1), ("a", 2), ("b", 3)] {
            let attrs = chain_attrs(chain, Some((hook, 0)), None);
            narf_kernel_test::kt_assert_eq!(nft.call(NFT_MSG_NEWCHAIN, NLM_F_CREATE, &attrs), 0);
        }
        let set = set_attrs("names", 16, 0);
        narf_kernel_test::kt_assert_eq!(nft.call(NFT_MSG_NEWSET, NLM_F_CREATE, &set), 0);
        let names = element_attrs("names", &[ifname("lo"), ifname("wlan0")], 16);
        narf_kernel_test::kt_assert_eq!(nft.call(NFT_MSG_NEWSETELEM, 0, &names), 0);
        let is = |field: Field, value: u128| Expr::Cmp {
            field,
            mask: u128::MAX,
            op: CmpOp::Eq,
            value,
        };
        let whole = is(Field::IifName(IFNAMSIZ), ifname("eth0"));
        let prefix = is(Field::IifName(3), 0x0065_7468);
        let lookup = Expr::Lookup {
            field: Field::OifName(IFNAMSIZ),
            set: named("names"),
            invert: false,
        };
        for (chain, expr) in [("in", &whole), ("a", &prefix), ("b", &lookup)] {
            let attrs = rule_attrs(chain, &[Expr::Counter, expr.clone(), DROP]);
            narf_kernel_test::kt_assert_eq!(nft.call(NFT_MSG_NEWRULE, APPEND, &attrs), 0);
        }
        for (name, exact, begins, listed) in [
            ("eth0", Verdict::Drop, Verdict::Drop, Verdict::Accept),
            ("eth01", Verdict::Accept, Verdict::Drop, Verdict::Accept),
            ("wlan0", Verdict::Accept, Verdict::Accept, Verdict::Drop),
            ("", Verdict::Accept, Verdict::Accept, Verdict::Accept),
        ] {
            let packet = crate::nft_expr::Packet {
                iifname: ifname(name),
                oifname: ifname(name),
                ..Default::default()
            };
            narf_kernel_test::kt_assert_eq!(nft.eval(HookPoint::LocalIn, packet), exact);
            narf_kernel_test::kt_assert_eq!(nft.eval(HookPoint::Forward, packet), begins);
            narf_kernel_test::kt_assert_eq!(nft.eval(HookPoint::LocalOut, packet), listed);
        }
        let tables = crate::netfilter::namespace::get(nft.ns).filter.snapshot();
        for table in tables.iter() {
            for chain in table.chains.values() {
                for rule in &chain.rules {
                    narf_kernel_test::kt_assert_eq!(rule.counter.read().0, 4);
                }
            }
            // Listed as it was loaded.
            let Some(rule) = table.chain("a").and_then(|chain| chain.rules.first()) else {
                return narf_kernel_test::TestResult::Fail("no rule");
            };
            narf_kernel_test::kt_assert!(rule.exprs[1] == prefix);
        }
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/netlink_netfilter", nft_interface_names);

    /// `ip saddr 10.1.0.0/16` and `ip daddr != 192.168.7.0/24` as nft sends
    /// them: a load of the bytes the network has.
    fn nft_networks_by_whole_bytes() -> narf_kernel_test::TestResult {
        use crate::netfilter::Verdict;
        let nft = Nft::new(0x7566_7712);
        nft.call(NFT_MSG_NEWTABLE, NLM_F_CREATE, &table_attrs("t"));
        let base = chain_attrs("in", Some((1, 0)), None);
        nft.call(NFT_MSG_NEWCHAIN, NLM_F_CREATE, &base);
        let compare = |field: Field, op: CmpOp, value: u128| Expr::Cmp {
            field,
            mask: u128::MAX,
            op,
            value,
        };
        let exprs = [
            compare(Field::SaddrNet(2), CmpOp::Eq, 0x0a01),
            compare(Field::DaddrNet(3), CmpOp::Neq, 0xc0_a807),
            DROP,
        ];
        let attrs = rule_attrs("in", &exprs);
        narf_kernel_test::kt_assert_eq!(nft.call(NFT_MSG_NEWRULE, APPEND, &attrs), 0);
        for (saddr4, daddr4, verdict) in [
            (0x0a01_0203, 0xc0a8_0801, Verdict::Drop),
            (0x0a01_0203, 0xc0a8_0701, Verdict::Accept),
            (0x0a02_0203, 0xc0a8_0801, Verdict::Accept),
        ] {
            let packet = crate::nft_expr::Packet {
                saddr4,
                daddr4,
                ..Default::default()
            };
            narf_kernel_test::kt_assert_eq!(nft.eval(HookPoint::LocalIn, packet), verdict);
        }
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/netlink_netfilter", nft_networks_by_whole_bytes);

    /// `NFT_NAME_MAXLEN` and `NFT_RULE_MAXEXPRS`: names and rules have a longest.
    fn nft_names_and_rules_have_a_longest() -> narf_kernel_test::TestResult {
        let nft = Nft::new(0x7566_7710);
        nft.call(NFT_MSG_NEWTABLE, NLM_F_CREATE, &table_attrs("t"));
        for (len, errno) in [(NAME_MAX, 0), (NAME_MAX + 1, ERANGE)] {
            let name = "n".repeat(len);
            for (message, attrs) in [
                (NFT_MSG_NEWTABLE, table_attrs(&name)),
                (NFT_MSG_NEWCHAIN, chain_attrs(&name, None, None)),
                (NFT_MSG_NEWSET, set_attrs(&name, 4, 0)),
            ] {
                narf_kernel_test::kt_assert_eq!(nft.call(message, NLM_F_CREATE, &attrs), errno);
            }
        }
        nft.call(
            NFT_MSG_NEWCHAIN,
            NLM_F_CREATE,
            &chain_attrs("a", None, None),
        );
        for (len, errno) in [(EXPRESSIONS_MAX, 0), (EXPRESSIONS_MAX + 1, EINVAL)] {
            let exprs = alloc::vec![Expr::Counter; len];
            let attrs = rule_attrs("a", &exprs);
            narf_kernel_test::kt_assert_eq!(nft.call(NFT_MSG_NEWRULE, APPEND, &attrs), errno);
        }
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/netlink_netfilter", nft_names_and_rules_have_a_longest);

    /// `nf_tables_valid_genid`: a batch made for another ruleset than the one
    /// there is changes nothing.
    fn nft_batch_names_its_generation() -> narf_kernel_test::TestResult {
        let nft = Nft::new(0x7566_7711);
        let filter = &crate::netfilter::namespace::get(nft.ns).filter;
        for (ahead, errno, tables) in [(1, ERESTART, 0), (0, 0, 1)] {
            let mut begin = alloc::vec![0, 0, 0, 10];
            let expected = filter.generation() + ahead;
            push_be_u32_attr(&mut begin, NFNL_BATCH_GENID, expected);
            let datagram = [
                frame(NFNL_MSG_BATCH_BEGIN, NLM_F_REQUEST, 1, &begin),
                Nft::message(NFT_MSG_NEWTABLE, NLM_F_CREATE, &table_attrs("t")),
                mark(NFNL_MSG_BATCH_END),
            ]
            .concat();
            narf_kernel_test::kt_assert_eq!(nft.send(&datagram), errno);
            narf_kernel_test::kt_assert_eq!(filter.snapshot().len(), tables);
        }
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/netlink_netfilter", nft_batch_names_its_generation);

    /// `nf_tables_deltable`, `nf_tables_delchain`, `nf_tables_delrule`: an
    /// object goes with what it contains unless `NLM_F_NONREC` is given, and
    /// a message that names less deletes more.
    fn nft_delete_and_flush() -> narf_kernel_test::TestResult {
        let nft = Nft::new(0x7566_7709);
        let state_drop = Expr::Cmp {
            field: Field::CtState,
            mask: u128::MAX,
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
            let chains = tables.iter().flat_map(|table| table.chains.values());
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
        narf_kernel_test::kt_assert_eq!(nft.send(&batch(&cut_short)), EINVAL);
        narf_kernel_test::kt_assert_eq!(state(), (1, 2, 2, true));
        narf_kernel_test::kt_assert_eq!(nft.send(&batch(&flush)), 0);
        narf_kernel_test::kt_assert_eq!(state(), (0, 0, 0, false));
        narf_kernel_test::kt_assert_eq!(nft.send(&batch(&flush)), 0);
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/netlink_netfilter", nft_delete_and_flush);

    /// A set of any size is listed in messages whose attributes are whole.
    fn nft_large_set_is_listed_whole() -> narf_kernel_test::TestResult {
        const ELEMENTS: usize = 5000;
        let nft = Nft::new(0x7566_770a);
        {
            let namespace = crate::netfilter::namespace::get(nft.ns);
            let set = NftSet {
                name: "s".into(),
                handle: 0,
                key_type: 0,
                key_len: 4,
                flags: 0,
                size: 0,
                elements: (0..ELEMENTS as u128)
                    .map(|key| (key, Arc::default()))
                    .collect(),
                userdata: Vec::new(),
                _memory: Arc::default(),
            };
            namespace.filter.update(|ruleset| {
                ruleset.create_table("t").unwrap();
                ruleset.create_set("t", set).unwrap();
            });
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
        let table = |name: &str, flags: u16| {
            Nft::message(NFT_MSG_NEWTABLE, NLM_F_CREATE | flags, &table_attrs(name))
        };
        let state = || {
            let namespace = crate::netfilter::namespace::get(nft.ns);
            let (generation, tables) = namespace.filter.snapshot_with_generation();
            (generation, tables.len())
        };
        narf_kernel_test::kt_assert_eq!(nft.send(&batch(&table("first", 0))), 0);
        let before = state();

        // Only a batch changes the ruleset, and reads nothing.
        let get = Nft::message(NFT_MSG_GETTABLE, NLM_F_DUMP, &[]);
        for refused in [table("one", 0), batch(&get)] {
            narf_kernel_test::kt_assert_eq!(nft.send(&refused), EINVAL);
            narf_kernel_test::kt_assert_eq!(state(), before);
        }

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

        // The end is acknowledged only when the batch was applied.
        let flags = NLM_F_REQUEST | NLM_F_ACK;
        let end = frame(NFNL_MSG_BATCH_END, flags, 9, &[0, 0, 0, 10]);
        for (flags, applied) in [(NLM_F_EXCL, false), (0, true)] {
            let datagram = [
                &mark(NFNL_MSG_BATCH_BEGIN)[..],
                &table("first", flags),
                &end,
            ]
            .concat();
            let replies = build_replies_authorized(nft.ns, &datagram, Some(&nft.admin)).unwrap();
            let acknowledged = replies.contains(&error(0, 9, &end));
            narf_kernel_test::kt_assert_eq!(acknowledged, applied);
        }
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/netlink_netfilter", nft_batch_is_all_or_nothing);

    /// `nft_flush`: the tables of one name go with their base chains and the
    /// rules that need tracking; the others stay as they were.
    fn nft_flush_by_name_leaves_the_others() -> narf_kernel_test::TestResult {
        use crate::netfilter::Verdict;
        let nft = Nft::new(0x7566_7712);
        let namespace = crate::netfilter::namespace::get(nft.ns);
        let filter = &namespace.filter;
        let state_drop = Expr::Cmp {
            field: Field::CtState,
            mask: u128::MAX,
            op: CmpOp::Eq,
            value: 0,
        };
        let made = filter.update(|ruleset| {
            let base = Some(BaseHook {
                hook: HookPoint::LocalIn,
                priority: 0,
            });
            [
                ("one", Verdict::Accept),
                ("two", Verdict::Drop),
                ("three", Verdict::Accept),
            ]
            .into_iter()
            .all(|(table, policy)| {
                let exprs = alloc::vec![state_drop.clone(), DROP];
                ruleset
                    .create_table(table)
                    .and_then(|()| ruleset.create_chain(table, "in", base, policy))
                    .and_then(|chain| {
                        ruleset.add_rule(table, chain, exprs, Vec::new(), RulePlace::Tail)
                    })
                    .is_ok()
            })
        });
        narf_kernel_test::kt_assert!(made);
        let packet = crate::nft_expr::Packet {
            ct_state: 8,
            ..Default::default()
        };
        narf_kernel_test::kt_assert_eq!(nft.eval(HookPoint::LocalIn, packet), Verdict::Drop);
        filter.update(|ruleset| ruleset.flush(Some("two")));
        let generation = filter.generation();
        narf_kernel_test::kt_assert_eq!(filter.snapshot().len(), 2);
        narf_kernel_test::kt_assert_eq!(nft.eval(HookPoint::LocalIn, packet), Verdict::Accept);
        narf_kernel_test::kt_assert!(filter.uses_conntrack());
        // There is nothing left of that name to change.
        filter.update(|ruleset| ruleset.flush(Some("two")));
        narf_kernel_test::kt_assert_eq!(filter.generation(), generation);
        filter.update(|ruleset| ruleset.flush(None));
        narf_kernel_test::kt_assert!(filter.snapshot().is_empty() && !filter.uses_conntrack());
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/netlink_netfilter", nft_flush_by_name_leaves_the_others);

    /// What user space leaves with a table, chain, set or rule is listed with
    /// it, up to `NFT_USERDATA_MAXLEN`.
    fn nft_userdata_is_kept() -> narf_kernel_test::TestResult {
        let nft = Nft::new(0x7566_7713);
        let kept: Vec<u8> = (0..=255).collect();
        let too_long = alloc::vec![1u8; USERDATA_MAX + 1];
        for (make, list, kind, attrs) in [
            (
                NFT_MSG_NEWTABLE,
                NFT_MSG_GETTABLE,
                NFTA_TABLE_USERDATA,
                table_attrs("t"),
            ),
            (
                NFT_MSG_NEWCHAIN,
                NFT_MSG_GETCHAIN,
                NFTA_CHAIN_USERDATA,
                chain_attrs("a", None, None),
            ),
            (
                NFT_MSG_NEWSET,
                NFT_MSG_GETSET,
                NFTA_SET_USERDATA,
                set_attrs("s", 2, 0),
            ),
            (
                NFT_MSG_NEWRULE,
                NFT_MSG_GETRULE,
                NFTA_RULE_USERDATA,
                rule_attrs("a", &[DROP]),
            ),
        ] {
            for (userdata, errno) in [(&too_long, ERANGE), (&kept, 0)] {
                let mut attrs = attrs.clone();
                push_attr(&mut attrs, kind, userdata);
                narf_kernel_test::kt_assert_eq!(nft.call(make, APPEND, &attrs), errno);
            }
            let dump = Nft::message(list, NLM_F_DUMP, &table_attrs("t"));
            let replies = build_replies_in(nft.ns, &dump).unwrap();
            let listed = replies
                .first()
                .and_then(|reply| find_attr(&reply[NLMSG_HDRLEN + 4..], kind));
            narf_kernel_test::kt_assert_eq!(listed, Some(&kept[..]));
        }
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/netlink_netfilter", nft_userdata_is_kept);

    /// `nf_tables_newrule` looks up the rule a message names before its flags,
    /// `nf_tables_delchain` counts a chain's jumps to itself, and
    /// `nf_tables_newset` gives a set another size.
    fn nft_updates_answer_as_linux() -> narf_kernel_test::TestResult {
        let nft = Nft::new(0x7566_7714);
        nft.call(NFT_MSG_NEWTABLE, NLM_F_CREATE, &table_attrs("t"));
        let mut counters = chain_attrs("a", Some((1, 0)), None);
        push_attr(&mut counters, NFTA_CHAIN_COUNTERS | NLA_F_NESTED, &[]);
        narf_kernel_test::kt_assert_eq!(
            nft.call(NFT_MSG_NEWCHAIN, NLM_F_CREATE, &counters),
            EOPNOTSUPP
        );
        let chain = chain_attrs("a", None, None);
        narf_kernel_test::kt_assert_eq!(nft.call(NFT_MSG_NEWCHAIN, NLM_F_CREATE, &chain), 0);

        let to_itself = rule_attrs("a", &[jump("a")]);
        narf_kernel_test::kt_assert_eq!(nft.call(NFT_MSG_NEWRULE, APPEND, &to_itself), 0);
        narf_kernel_test::kt_assert_eq!(nft.call(NFT_MSG_DELCHAIN, 0, &chain), EBUSY);

        // The rule has the handle after the chain's, 2.
        for (kind, handle, flags, errno) in [
            (NFTA_RULE_HANDLE, 7, NLM_F_EXCL, ENOENT),
            (NFTA_RULE_HANDLE, 2, NLM_F_EXCL, EEXIST),
            (NFTA_RULE_HANDLE, 0, NLM_F_REPLACE, ENOENT),
            (NFTA_RULE_POSITION, 0, APPEND, ENOENT),
            (NFTA_RULE_POSITION, 2, APPEND, 0),
            (NFTA_RULE_HANDLE, 2, NLM_F_REPLACE, 0),
        ] {
            let mut attrs = rule_attrs("a", &[DROP]);
            push_be_u64_attr(&mut attrs, kind, handle);
            narf_kernel_test::kt_assert_eq!(nft.call(NFT_MSG_NEWRULE, flags, &attrs), errno);
        }
        narf_kernel_test::kt_assert_eq!(nft.call(NFT_MSG_DELCHAIN, 0, &chain), 0);

        for (size, elements, errno) in [
            (1, &[1u128][..], 0),
            (0, &[2][..], ENFILE),
            (2, &[2][..], 0),
        ] {
            let set = set_attrs("s", 2, size);
            narf_kernel_test::kt_assert_eq!(nft.call(NFT_MSG_NEWSET, NLM_F_CREATE, &set), 0);
            let elements = element_attrs("s", elements, 2);
            narf_kernel_test::kt_assert_eq!(nft.call(NFT_MSG_NEWSETELEM, 0, &elements), errno);
        }
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/netlink_netfilter", nft_updates_answer_as_linux);

    /// A namespace has no netfilter state because somebody listed its ruleset.
    fn nft_listing_creates_no_state() -> narf_kernel_test::TestResult {
        let nft = Nft::new(0x7566_7715);
        let dump = Nft::message(NFT_MSG_GETTABLE, NLM_F_DUMP, &[]);
        let replies = build_replies_in(nft.ns, &dump).unwrap();
        // An empty list and the acknowledgement.
        narf_kernel_test::kt_assert_eq!(replies.len(), 2);
        narf_kernel_test::kt_assert!(crate::netfilter::namespace::lookup(nft.ns).is_none());
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/netlink_netfilter", nft_listing_creates_no_state);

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

    /// The record of the flow that `packet` begins, as a point query for it
    /// returns it, without the headers.
    fn record_of(packet: &mut [u8], attrs: &[u8]) -> Option<Vec<u8>> {
        use crate::netfilter::{conntrack, PktCtx, Verdict};
        conntrack::__reset_for_test();
        let verdict = conntrack::conntrack_hook(&mut PktCtx::new_ipv4(
            HookPoint::LocalOut,
            "",
            "eth0",
            packet,
        ));
        let mut body = alloc::vec![AF_INET, 0, 0, 0];
        push_attr(&mut body, CTA_TUPLE_ORIG | NLA_F_NESTED, attrs);
        let kind = (NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_GET;
        let replies = build_replies(&frame(kind, NLM_F_REQUEST, 79, &body));
        conntrack::__reset_for_test();
        let reply = replies.ok()?.into_iter().next()?;
        let is_record =
            reply[4..6] == ((NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_NEW).to_ne_bytes();
        (verdict == Verdict::Accept && is_record).then(|| reply[NLMSG_HDRLEN + 4..].to_vec())
    }

    /// `ctnetlink_fill_info`: the record of a connection says how it stands,
    /// and that of a ping has the ICMP fields in its tuple.
    fn records_say_what_is_tracked() -> narf_kernel_test::TestResult {
        let (us, them) = ([192, 0, 2, 1], [198, 51, 100, 2]);
        let datagram = |proto: u8, l4: &[u8]| {
            let mut packet = alloc::vec![0u8; 20];
            packet[0] = 0x45;
            packet[3] = 20 + l4.len() as u8;
            packet[9] = proto;
            packet[12..16].copy_from_slice(&us);
            packet[16..20].copy_from_slice(&them);
            packet.extend_from_slice(l4);
            packet
        };
        // A SYN from port 4242 to port 443 that offers to scale by 7.
        let mut syn = [0u8; 24];
        syn[..2].copy_from_slice(&4242u16.to_be_bytes());
        syn[2..4].copy_from_slice(&443u16.to_be_bytes());
        syn[12] = 0x60;
        syn[13] = 0x02;
        syn[14] = 4;
        syn[20..].copy_from_slice(&[3, 3, 7, 1]);
        let attrs = tuple(us, them, 4242, 443, 6);
        let Some(record) = record_of(&mut datagram(6, &syn), &attrs) else {
            return narf_kernel_test::TestResult::Fail("no record of the connection");
        };
        narf_kernel_test::kt_assert_eq!(
            find_attr(&record, CTA_STATUS),
            Some(&IPS_CONFIRMED.to_be_bytes()[..])
        );
        let info =
            find_attr(&record, CTA_PROTOINFO).and_then(|info| find_attr(info, CTA_PROTOINFO_TCP));
        let of = |kind: u16| info.and_then(|info| find_attr(info, kind));
        narf_kernel_test::kt_assert_eq!(of(CTA_PROTOINFO_TCP_STATE), Some(&[1][..]));
        narf_kernel_test::kt_assert_eq!(of(CTA_PROTOINFO_TCP_WSCALE_ORIGINAL), Some(&[7][..]));
        narf_kernel_test::kt_assert_eq!(of(CTA_PROTOINFO_TCP_WSCALE_REPLY), Some(&[0][..]));
        narf_kernel_test::kt_assert_eq!(of(CTA_PROTOINFO_TCP_FLAGS_ORIGINAL), Some(&[1, 0][..]));
        narf_kernel_test::kt_assert_eq!(of(CTA_PROTOINFO_TCP_FLAGS_REPLY), Some(&[0, 0][..]));

        let mut ping = [8, 0, 0, 0, 0x12, 0x34, 0, 1];
        let sum = crate::pkt::ip_checksum(&ping);
        ping[2..4].copy_from_slice(&sum.to_be_bytes());
        let attrs = tuple(us, them, 0x0800, 0x1234, 1);
        let Some(record) = record_of(&mut datagram(1, &ping), &attrs) else {
            return narf_kernel_test::TestResult::Fail("no record of the ping");
        };
        narf_kernel_test::kt_assert!(find_attr(&record, CTA_PROTOINFO).is_none());
        narf_kernel_test::kt_assert_eq!(find_attr(&record, CTA_USE), Some(&2u32.to_be_bytes()[..]));
        let answer = find_attr(&record, CTA_TUPLE_REPLY)
            .and_then(|tuple| find_attr(tuple, CTA_TUPLE_PROTO))
            .unwrap_or(&[]);
        narf_kernel_test::kt_assert_eq!(find_attr(answer, CTA_PROTO_ICMP_TYPE), Some(&[0][..]));
        narf_kernel_test::kt_assert_eq!(
            find_attr(answer, CTA_PROTO_ICMP_ID),
            Some(&[0x12, 0x34][..])
        );
        narf_kernel_test::kt_assert!(find_attr(answer, CTA_PROTO_SRC_PORT).is_none());
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/netlink_netfilter", records_say_what_is_tracked);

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
pub const NFT_MSG_TRACE: u16 = 17;
pub const NFT_MSG_NEWOBJ: u16 = 18;
pub const NFT_MSG_GETOBJ: u16 = 19;
pub const NFT_MSG_DELOBJ: u16 = 20;
pub const NFT_MSG_NEWFLOWTABLE: u16 = 22;
pub const NFT_MSG_GETFLOWTABLE: u16 = 23;
pub const NFT_MSG_DELFLOWTABLE: u16 = 24;
pub const NFT_MSG_DESTROYTABLE: u16 = 26;
pub const NFT_MSG_DESTROYCHAIN: u16 = 27;
pub const NFT_MSG_DESTROYRULE: u16 = 28;
pub const NFT_MSG_DESTROYSET: u16 = 29;
pub const NFT_MSG_DESTROYSETELEM: u16 = 30;
/// `NFT_MSG_MAX`: the last of the known types.
pub const NFT_MSG_GETSETELEM_RESET: u16 = 33;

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
    ) || destroys(kind).is_some()
}

/// Whether `kind` is a known `nft_msg_types` value at all, so
/// an unknown type can be refused differently from a known but
/// unimplemented one.
pub fn nft_msg_known(kind: u16) -> bool {
    kind <= NFT_MSG_GETSETELEM_RESET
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
        assert!(nft_msg_implemented(NFT_MSG_DESTROYRULE));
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
