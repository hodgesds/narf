// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux nfnetlink conntrack and nftables responder.
//!
//! `conntrack -L` sends an `IPCTNL_MSG_CT_GET` dump to
//! `NETLINK_NETFILTER`. Replies are `IPCTNL_MSG_CT_NEW` records sourced from
//! the canonical conntrack snapshot, followed by `NLMSG_DONE`.

extern crate alloc;

use alloc::vec::Vec;

const NLMSG_HDRLEN: usize = 16;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NFNL_MSG_BATCH_BEGIN: u16 = 0x10;
const NLM_F_MULTI: u16 = 2;
const NLM_F_REQUEST: u16 = 1;
const NLM_F_ACK: u16 = 4;
const NLM_F_DUMP: u16 = 0x300;
const NLM_F_REPLACE: u16 = 0x100;
const NLM_F_EXCL: u16 = 0x200;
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
const NFT_CHAIN_BASE: u32 = 1;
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
    let mut hook = Vec::new();
    push_be_u32_attr(&mut hook, NFTA_HOOK_HOOKNUM, chain.hook as u32);
    push_be_u32_attr(&mut hook, NFTA_HOOK_PRIORITY, 0);
    push_attr(&mut body, NFTA_CHAIN_HOOK | NLA_F_NESTED, &hook);
    push_be_u32_attr(
        &mut body,
        NFTA_CHAIN_POLICY,
        match chain.policy {
            crate::netfilter::Verdict::Drop => 0,
            _ => 1,
        },
    );
    push_be_u32_attr(&mut body, NFTA_CHAIN_USE, chain.rules.len() as u32);
    push_string_attr(&mut body, NFTA_CHAIN_TYPE, "filter");
    push_be_u32_attr(&mut body, NFTA_CHAIN_FLAGS, NFT_CHAIN_BASE);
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

fn build_nft_get(net_ns_id: u64, kind: u16, flags: u16, seq: u32, request: &[u8]) -> Vec<Vec<u8>> {
    let namespace = (net_ns_id != 0).then(|| crate::netfilter::namespace::get(net_ns_id));
    let filter = namespace
        .as_ref()
        .map(|namespace| &namespace.filter)
        .unwrap_or_else(|| crate::netfilter::filter::filter());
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
    let requested_chain = attr_string(attrs, NFTA_CHAIN_NAME);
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
        _ => {}
    }
    if dump {
        out.push(frame(NLMSG_DONE, NLM_F_MULTI, seq, &0i32.to_ne_bytes()));
    } else if out.is_empty() {
        out.push(error(ENOENT, seq, request));
    }
    out
}

fn mutation_error(error: crate::netfilter::filter::RulesetError) -> i32 {
    match error {
        crate::netfilter::filter::RulesetError::AlreadyExists => EEXIST,
        crate::netfilter::filter::RulesetError::NotFound => ENOENT,
        crate::netfilter::filter::RulesetError::NotEmpty => EBUSY,
    }
}

fn mutate_nft(
    net_ns_id: u64,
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
    let table_name = match message {
        NFT_MSG_NEWTABLE | NFT_MSG_DELTABLE => attr_string(attrs, NFTA_TABLE_NAME),
        NFT_MSG_NEWCHAIN | NFT_MSG_DELCHAIN => attr_string(attrs, NFTA_CHAIN_TABLE),
        _ => None,
    };
    let Some(table_name) = table_name.filter(|name| !name.is_empty()) else {
        return EINVAL;
    };
    let namespace = (net_ns_id != 0).then(|| crate::netfilter::namespace::get(net_ns_id));
    let filter = namespace
        .as_ref()
        .map(|namespace| &namespace.filter)
        .unwrap_or_else(|| crate::netfilter::filter::filter());
    let result = match message {
        NFT_MSG_NEWTABLE => filter.create_table(table_name),
        NFT_MSG_DELTABLE => filter.delete_table(table_name),
        NFT_MSG_NEWCHAIN | NFT_MSG_DELCHAIN => {
            let Some(chain_name) =
                attr_string(attrs, NFTA_CHAIN_NAME).filter(|name| !name.is_empty())
            else {
                return EINVAL;
            };
            if message == NFT_MSG_NEWCHAIN {
                filter.create_chain(table_name, chain_name)
            } else {
                filter.delete_chain(table_name, chain_name)
            }
        }
        _ => return EOPNOTSUPP,
    };
    match result {
        Ok(()) => 0,
        // `nf_tables_newtable` / `nf_tables_newchain`: an existing object is
        // -EEXIST only under NLM_F_EXCL, -EOPNOTSUPP under NLM_F_REPLACE, and
        // otherwise an in-place update that succeeds. NARF tables and empty
        // chains carry no updatable attributes, so the update is a no-op.
        Err(crate::netfilter::filter::RulesetError::AlreadyExists)
            if matches!(message, NFT_MSG_NEWTABLE | NFT_MSG_NEWCHAIN) =>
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
    if subsystem == NFNL_SUBSYS_NFTABLES {
        // nf_tables: an unsupported `nfgen_family` is -EOPNOTSUPP
        // (`nft_supported_family`). NARF keeps one IPv4 ruleset, so only
        // NFPROTO_IPV4 is supported — plus NFPROTO_UNSPEC on GET, which
        // Linux dumps as "every family" (`nft list ruleset`).
        let get = matches!(message, NFT_MSG_GETTABLE | NFT_MSG_GETCHAIN);
        if message != NFT_MSG_GETGEN && family != AF_INET && !(get && family == NFPROTO_UNSPEC) {
            return Ok(alloc::vec![error(EOPNOTSUPP, seq, request)]);
        }
    } else if family != AF_INET {
        return Ok(alloc::vec![error(EINVAL, seq, request)]);
    }
    if subsystem == NFNL_SUBSYS_NFTABLES {
        if matches!(
            message,
            NFT_MSG_NEWTABLE | NFT_MSG_DELTABLE | NFT_MSG_NEWCHAIN | NFT_MSG_DELCHAIN
        ) {
            let errno = mutate_nft(net_ns_id, message, flags, request, admin);
            return Ok(if errno != 0 || flags & NLM_F_ACK != 0 {
                alloc::vec![error(errno, seq, request)]
            } else {
                Vec::new()
            });
        }
        if !matches!(
            message,
            NFT_MSG_GETTABLE | NFT_MSG_GETCHAIN | NFT_MSG_GETGEN
        ) {
            return Ok(alloc::vec![error(EOPNOTSUPP, seq, request)]);
        }
        let mut out = build_nft_get(net_ns_id, message, flags, seq, request);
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
    while offset < datagram.len() {
        let remaining = &datagram[offset..];
        if remaining.len() < NLMSG_HDRLEN {
            return Err(());
        }
        let len = u32::from_ne_bytes(remaining[0..4].try_into().map_err(|_| ())?) as usize;
        if len < NLMSG_HDRLEN || len > remaining.len() {
            return Err(());
        }
        // An nft transaction is one unit. Until rule expressions and commits
        // are supported, reject the envelope before applying any table edits.
        if offset == 0 && u16::from_ne_bytes([remaining[4], remaining[5]]) == NFNL_MSG_BATCH_BEGIN {
            let seq = u32::from_ne_bytes(remaining[8..12].try_into().unwrap());
            return Ok(alloc::vec![error(EOPNOTSUPP, seq, &remaining[..len])]);
        }
        replies.extend(build_one(net_ns_id, &remaining[..len], admin)?);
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
        filter.create_chain("filter", "input").unwrap();
        let dump = frame(
            (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_GETCHAIN,
            NLM_F_REQUEST | NLM_F_DUMP,
            44,
            &[NFPROTO_UNSPEC, 0, 0, 0],
        );
        let records = build_replies_in(id, &dump).unwrap();
        narf_kernel_test::kt_assert_eq!(&records[0][18..20], &3u16.to_be_bytes());
        filter.delete_chain("filter", "input").unwrap();
        filter.delete_table("filter").unwrap();
        narf_kernel_test::kt_assert!(check(id, 5) && check(other_id, 1));
        crate::netfilter::namespace::remove(id);
        crate::netfilter::namespace::remove(other_id);
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/netlink_netfilter", nft_ruleset_generation);

    fn unsupported_nft_batch_preserves_ruleset() -> narf_kernel_test::TestResult {
        let id = 0x7566_7703;
        let admin = crate::netfilter::NetfilterAdminHandle::mint(
            id,
            crate::netfilter::NetfilterRights::RULESET,
        );
        let mut transaction = frame(NFNL_MSG_BATCH_BEGIN, NLM_F_REQUEST, 10, &[0, 0, 0, 10]);
        let rejected = error(EOPNOTSUPP, 10, &transaction);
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
        narf_kernel_test::kt_assert_eq!(replies, alloc::vec![rejected]);
        narf_kernel_test::kt_assert!(crate::netfilter::namespace::get(id)
            .filter
            .snapshot()
            .is_empty());
        crate::netfilter::namespace::remove(id);
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!(
        "net/netlink_netfilter",
        unsupported_nft_batch_preserves_ruleset
    );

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
        crate::netfilter::conntrack::ct().insert_new(tracked, 0);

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
/// implements today (table/chain/gen); rule/set/object/
/// flowtable messages are recognised but refused -EOPNOTSUPP
/// until the expression engine lands (#4097).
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
/// filter/conntrack/NAT datapath, per the #4097 lean); anything
/// else stays -EOPNOTSUPP rather than silently no-op.
pub const NFT_EXPR_SUBSET: &[&str] = &["payload", "cmp", "meta", "immediate", "counter"];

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
        assert!(!nft_msg_implemented(NFT_MSG_NEWRULE));
        assert!(nft_msg_known(NFT_MSG_NEWRULE));
        assert!(nft_msg_known(NFT_MSG_DELFLOWTABLE));
        assert!(!nft_msg_known(20));
        assert!(!nft_msg_known(99));
        assert!(nft_expr_in_subset("payload"));
        assert!(!nft_expr_in_subset("lookup"));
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
