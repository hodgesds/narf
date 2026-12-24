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
    let requested_chain =
        attr_string(attrs, NFTA_CHAIN_NAME).or_else(|| attr_string(attrs, NFTA_RULE_CHAIN));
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
                    let mut body = alloc::vec![AF_INET, 0, 0, 0];
                    body[2..4].copy_from_slice(&(generation as u16).to_be_bytes());
                    push_string_attr(&mut body, NFTA_SET_ELEM_LIST_TABLE, &table.name);
                    push_string_attr(&mut body, NFTA_SET_ELEM_LIST_SET, &set.name);
                    let mut elements = Vec::new();
                    for (index, element) in set.elements.iter().enumerate() {
                        let mut key = Vec::new();
                        push_data_value(&mut key, *element, set.key_len.clamp(1, 8) as usize);
                        let mut elem = Vec::new();
                        push_attr(&mut elem, NFTA_SET_ELEM_KEY | NLA_F_NESTED, &key);
                        push_attr(&mut elements, index as u16 | NLA_F_NESTED, &elem);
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
        NFT_MSG_NEWRULE | NFT_MSG_DELRULE => attr_string(attrs, NFTA_RULE_TABLE),
        NFT_MSG_NEWSET | NFT_MSG_DELSET => attr_string(attrs, NFTA_SET_TABLE),
        NFT_MSG_NEWSETELEM | NFT_MSG_DELSETELEM => attr_string(attrs, NFTA_SET_ELEM_LIST_TABLE),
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
        NFT_MSG_NEWRULE => {
            let Some(chain_name) =
                attr_string(attrs, NFTA_RULE_CHAIN).filter(|name| !name.is_empty())
            else {
                return EINVAL;
            };
            let Some(expr_attrs) = find_attr(attrs, NFTA_RULE_EXPRESSIONS) else {
                return EINVAL;
            };
            let exprs = match parse_nft_exprs(expr_attrs, &|name| filter.set_id(table_name, name)) {
                Ok(exprs) => exprs,
                Err(errno) => return errno,
            };
            filter
                .add_nft_rule(table_name, chain_name, exprs)
                .map(|_| ())
        }
        NFT_MSG_DELRULE => {
            let Some(chain_name) =
                attr_string(attrs, NFTA_RULE_CHAIN).filter(|name| !name.is_empty())
            else {
                return EINVAL;
            };
            let handle = attr_be_u64(attrs, NFTA_RULE_HANDLE).unwrap_or(0);
            filter.delete_nft_rule(table_name, chain_name, handle)
        }
        NFT_MSG_NEWSET => {
            let Some(set_name) = attr_string(attrs, NFTA_SET_NAME).filter(|name| !name.is_empty())
            else {
                return EINVAL;
            };
            filter
                .create_set(
                    table_name,
                    set_name,
                    attr_be_u32(attrs, NFTA_SET_KEY_TYPE).unwrap_or(0),
                    attr_be_u32(attrs, NFTA_SET_KEY_LEN).unwrap_or(0),
                    attr_be_u32(attrs, NFTA_SET_FLAGS).unwrap_or(0),
                )
                .map(|_| ())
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
            let mut values = Vec::new();
            let parsed = each_attr(elements, |_, elem| {
                let key = find_attr(elem, NFTA_SET_ELEM_KEY).ok_or(EINVAL)?;
                values.push(data_value(key).ok_or(EINVAL)?);
                Ok(())
            });
            if let Err(errno) = parsed {
                return errno;
            }
            filter.set_elements(table_name, set_name, &values, message == NFT_MSG_NEWSETELEM)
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
            if matches!(
                message,
                NFT_MSG_NEWTABLE | NFT_MSG_NEWCHAIN | NFT_MSG_NEWSET
            ) =>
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
        let get = matches!(
            message,
            NFT_MSG_GETTABLE
                | NFT_MSG_GETCHAIN
                | NFT_MSG_GETRULE
                | NFT_MSG_GETSET
                | NFT_MSG_GETSETELEM
        );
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
    // Batch atomicity: snapshot the ruleset at BATCH_BEGIN and
    // roll back if any message in the batch errors (Linux
    // nf_tables batch semantics).
    let mut batch_snapshot: Option<(Vec<crate::netfilter::rules::Table>, u32, u64, u32)> = None;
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
        // nft batch envelope: atomic — snapshot at BEGIN, roll
        // back on any error reply inside the batch.
        let batch_kind = u16::from_ne_bytes([remaining[4], remaining[5]]);
        if batch_kind == NFNL_MSG_BATCH_BEGIN {
            batched = true;
            let namespace = (net_ns_id != 0).then(|| crate::netfilter::namespace::get(net_ns_id));
            let filter = namespace
                .as_ref()
                .map(|namespace| &namespace.filter)
                .unwrap_or_else(|| crate::netfilter::filter::filter());
            batch_snapshot = Some(filter.snapshot_state());
        }
        if batch_kind == NFNL_MSG_BATCH_BEGIN + 1 {
            batch_snapshot = None;
        }
        if batch_kind == NFNL_MSG_BATCH_BEGIN || batch_kind == NFNL_MSG_BATCH_BEGIN + 1 {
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
        let mut one = build_one(net_ns_id, &remaining[..len], admin)?;
        if batched {
            // `nfnetlink_rcv_batch` answers with errors and acknowledgements
            // only: a batch reads nothing. Its replies are therefore no more
            // than a small multiple of the datagram.
            one.retain(|reply| reply.get(4..6) == Some(&NLMSG_ERROR.to_ne_bytes()[..]));
        }
        if batch_snapshot.is_some() {
            let failed = one.iter().any(|reply| {
                reply.len() >= NLMSG_HDRLEN + 4
                    && u16::from_ne_bytes([reply[4], reply[5]]) == NLMSG_ERROR
                    && i32::from_ne_bytes(reply[16..20].try_into().unwrap()) != 0
            });
            if failed {
                if let Some(snapshot) = batch_snapshot.take() {
                    let namespace =
                        (net_ns_id != 0).then(|| crate::netfilter::namespace::get(net_ns_id));
                    let filter = namespace
                        .as_ref()
                        .map(|namespace| &namespace.filter)
                        .unwrap_or_else(|| crate::netfilter::filter::filter());
                    filter.restore_state(snapshot);
                }
            }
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
const NFTA_EXPR_NAME: u16 = 1;
const NFTA_EXPR_DATA: u16 = 2;
const NFTA_DATA_VALUE: u16 = 1;
const NFTA_DATA_VERDICT: u16 = 2;
const NFTA_VERDICT_CODE: u16 = 1;
const NFTA_VERDICT_CHAIN: u16 = 2;
const NFTA_SET_TABLE: u16 = 1;
const NFTA_SET_NAME: u16 = 2;
const NFTA_SET_FLAGS: u16 = 3;
const NFTA_SET_KEY_TYPE: u16 = 4;
const NFTA_SET_KEY_LEN: u16 = 5;
const NFTA_SET_ID: u16 = 10;
const NFTA_SET_HANDLE: u16 = 15;
const NFTA_SET_ELEM_LIST_TABLE: u16 = 1;
const NFTA_SET_ELEM_LIST_SET: u16 = 2;
const NFTA_SET_ELEM_LIST_ELEMENTS: u16 = 3;
const NFTA_SET_ELEM_KEY: u16 = 1;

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

/// nft data value bytes are network-order; fold to an integer.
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
    // enum nft_meta_keys: LEN=0 PROTOCOL=1 MARK=3 IIF=4 OIF=5,
    // L4PROTO=16. ct state arrives via the ct expression.
    match key {
        0 => Some(Field::Len),
        1 | 16 => Some(Field::Protocol),
        3 => Some(Field::Mark),
        4 => Some(Field::Iif),
        5 => Some(Field::Oif),
        _ => None,
    }
}

/// Parse the NFTA_RULE_EXPRESSIONS list into evaluator exprs.
/// `resolve_set` maps a set name to its id in the rule's table.
fn parse_nft_exprs(
    attrs: &[u8],
    resolve_set: &dyn Fn(&str) -> Option<u32>,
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
                let mask_data = find_attr(data, 4).ok_or(EINVAL)?;
                let mask = data_value(mask_data).ok_or(EINVAL)?;
                let xor_data = find_attr(data, 5);
                if xor_data.is_some_and(|x| data_value(x).unwrap_or(0) != 0) {
                    return Err(EOPNOTSUPP);
                }
                let (field, _) = reg_field(&regs, sreg).ok_or(EINVAL)?;
                regs.retain(|(r, _, _)| *r != dreg);
                regs.push((dreg, field, mask));
            }
            "cmp" => {
                let sreg = attr_be_u32(data, 1).ok_or(EINVAL)?;
                let op = NftCmpOp::from_u32(attr_be_u32(data, 2).ok_or(EINVAL)?).ok_or(EINVAL)?;
                let value = data_value(find_attr(data, 3).ok_or(EINVAL)?).ok_or(EINVAL)?;
                let (field, mask) = reg_field(&regs, sreg).ok_or(EINVAL)?;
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
                let lo = data_value(find_attr(data, 3).ok_or(EINVAL)?).ok_or(EINVAL)?;
                let hi = data_value(find_attr(data, 4).ok_or(EINVAL)?).ok_or(EINVAL)?;
                let (field, _) = reg_field(&regs, sreg).ok_or(EINVAL)?;
                exprs.push(Expr::Range { field, lo, hi });
            }
            "lookup" => {
                let set_name = attr_string(data, 1).ok_or(EINVAL)?;
                let sreg = attr_be_u32(data, 2).ok_or(EINVAL)?;
                let flags = attr_be_u32(data, 3).unwrap_or(0);
                let (field, _) = reg_field(&regs, sreg).ok_or(EINVAL)?;
                let set_id = resolve_set(set_name).ok_or(ENOENT)?;
                exprs.push(Expr::Lookup {
                    field,
                    set_id,
                    invert: flags & 1 != 0,
                });
            }
            "counter" => exprs.push(Expr::Counter),
            "masquerade" => exprs.push(Expr::Nat {
                kind: crate::nft_expr::NatKind::Masquerade,
                addr: 0,
                port: 0,
            }),
            "nat" => {
                // NFTA_NAT_TYPE=1 (0=snat,1=dnat), FAMILY=2,
                // ADDR_MIN=5 / PORT_MIN=7 register-or-value data.
                let nat_type = attr_be_u32(data, 1).ok_or(EINVAL)?;
                let addr = find_attr(data, 5).and_then(data_value).unwrap_or(0) as u32;
                let port = find_attr(data, 7).and_then(data_value).unwrap_or(0) as u16;
                exprs.push(Expr::Nat {
                    kind: if nat_type == 0 {
                        crate::nft_expr::NatKind::Snat
                    } else {
                        crate::nft_expr::NatKind::Dnat
                    },
                    addr,
                    port,
                });
            }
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
    let mut index = 0u16;
    let mut push_expr = |list: &mut Vec<u8>, name: &str, data: Vec<u8>| {
        let mut elem = Vec::new();
        push_string_attr(&mut elem, NFTA_EXPR_NAME, name);
        push_attr(&mut elem, NFTA_EXPR_DATA | NLA_F_NESTED, &data);
        push_attr(list, index | NLA_F_NESTED, &elem);
        index += 1;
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
                        CmpOp::Gt => 3,
                        CmpOp::Lte => 4,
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
                    push_be_u32_attr(&mut lookup, 3, 1);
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
    let exprs = encode_expr_list(
        &rule.exprs,
        &set_name,
        (rule.counter_pkts, rule.counter_bytes),
    );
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
                NLM_F_REQUEST | NLM_F_ACK,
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
        narf_kernel_test::kt_assert!(ack_ok(&send(NFT_MSG_NEWCHAIN, 2, &attrs)));
        // Set of dports {22, 443}.
        let mut attrs = Vec::new();
        push_string_attr(&mut attrs, NFTA_SET_TABLE, "filter");
        push_string_attr(&mut attrs, NFTA_SET_NAME, "ports");
        push_be_u32_attr(&mut attrs, NFTA_SET_KEY_LEN, 2);
        narf_kernel_test::kt_assert!(ack_ok(&send(NFT_MSG_NEWSET, 3, &attrs)));
        let mut elements = Vec::new();
        for (index, port) in [22u64, 443].iter().enumerate() {
            let mut key = Vec::new();
            push_data_value(&mut key, *port, 2);
            let mut elem = Vec::new();
            push_attr(&mut elem, NFTA_SET_ELEM_KEY | NLA_F_NESTED, &key);
            push_attr(&mut elements, index as u16 | NLA_F_NESTED, &elem);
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
        crate::netfilter::namespace::remove(id);
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/netlink_netfilter", nft_rule_and_set_round_trip);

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
/// filter/conntrack/NAT datapath, per the #4097 lean); anything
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
    "masquerade",
    "nat",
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
            // Linux enum nft_cmp_ops: EQ NEQ LT GT LTE GTE.
            2 => Some(NftCmpOp::Lt),
            3 => Some(NftCmpOp::Gt),
            4 => Some(NftCmpOp::Lte),
            5 => Some(NftCmpOp::Gte),
            _ => None,
        }
    }

    pub const fn to_u32(self) -> u32 {
        match self {
            NftCmpOp::Eq => 0,
            NftCmpOp::Neq => 1,
            NftCmpOp::Lt => 2,
            NftCmpOp::Gt => 3,
            NftCmpOp::Lte => 4,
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
