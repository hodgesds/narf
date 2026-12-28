// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Network namespace ids (`net->netns_ids`, `net/core/net_namespace.c`): the
//! numbers by which one namespace calls others, and `RTM_NEWNSID`,
//! `RTM_GETNSID` and `RTM_DELNSID`.
//!
//! An id belongs to the namespace that uses it, so the same number names
//! different namespaces in two of them. A process sets one with `RTM_NEWNSID`; the
//! kernel gives one when it has to name a namespace in a message
//! ([`peernet2id_alloc`]). It ends with the namespace that it names.

use alloc::vec::Vec;
use narf_lib::sync::{lock_with_room, lock_with_spare, IrqSafeSpinLock};
use narf_lib::tcb_arena::TcbVec;

use super::dump::{
    attr_u32, nlmsg_parse, ExtAck, Pol, Policy, Tb, NL_VALIDATE_DEPRECATED_STRICT,
    NL_VALIDATE_LIBERAL,
};
use super::link_ops::{LinkNet, LinkNets, NetNsRef};
use super::{
    frame_message, parse_hdr, push_rtattr, EEXIST, EINVAL, ENOENT, NLM_F_MULTI, ROUTE_EVENT_SINK,
    RTM_DELNSID, RTM_NEWNSID,
};

const EACCES: i32 = 13;

/// `NETNSA_*` (`include/uapi/linux/net_namespace.h`).
const NETNSA_NSID: usize = 1;
const NETNSA_PID: usize = 2;
const NETNSA_FD: usize = 3;
pub(super) const NETNSA_TARGET_NSID: usize = 4;
const NETNSA_CURRENT_NSID: usize = 5;
/// `NETNSA_NSID_NOT_ASSIGNED`.
pub const NOT_ASSIGNED: i32 = -1;
/// `RTNLGRP_NSID` (28) as a legacy group mask.
const NSID_GROUP: u32 = 1 << (28 - 1);
/// `sizeof(struct rtgenmsg)`.
const RTGENMSG_LEN: usize = 1;

/// `rtnl_net_policy`.
const RTNL_NET_POLICY: Policy = Policy {
    maxtype: 5,
    strict_start: 0,
    entry: |ty| match ty as usize {
        NETNSA_NSID | NETNSA_TARGET_NSID => Pol::S32,
        NETNSA_PID | NETNSA_FD => Pol::U32,
        _ => Pol::Unspec(0),
    },
};

/// The id `id` of namespace `peer` in namespace `net`.
#[derive(Clone, Copy, Debug)]
struct NsId {
    net: u64,
    id: i32,
    peer: u64,
}

/// Every id, in the order of `(net, id)`.
static IDS: IrqSafeSpinLock<TcbVec<NsId>> = IrqSafeSpinLock::new(TcbVec::new());

/// The namespaces that end: they get no id any more and give none. Taken under
/// [`IDS`].
static ENDING: IrqSafeSpinLock<TcbVec<u64>> = IrqSafeSpinLock::new(TcbVec::new());

/// The ids that namespace `net` has.
fn ids_of(ids: &[NsId], net: u64) -> &[NsId] {
    let from = ids.partition_point(|at| at.net < net);
    let to = ids.partition_point(|at| at.net <= net);
    &ids[from..to]
}

/// `__peernet2id`.
fn find(ids: &[NsId], net: u64, peer: u64) -> Option<i32> {
    ids_of(ids, net)
        .iter()
        .find(|at| at.peer == peer)
        .map(|at| at.id)
}

/// `alloc_netid`: `want`, or without one the lowest id that is free. `None` when
/// `want` is taken.
fn insert(
    ids: &mut narf_lib::tcb_arena::TcbVec<NsId>,
    net: u64,
    peer: u64,
    want: Option<i32>,
) -> Option<i32> {
    let mut id = want.unwrap_or(0);
    let mut at = ids.partition_point(|at| (at.net, at.id) < (net, id));
    while ids.get(at).is_some_and(|at| at.net == net && at.id == id) {
        if want.is_some() {
            return None;
        }
        id += 1;
        at += 1;
    }
    ids.insert(at, NsId { net, id, peer });
    Some(id)
}

/// `peernet2id(net, peer)`: the id of `peer` in `net`, or [`NOT_ASSIGNED`].
pub fn peernet2id(net: u64, peer: u64) -> i32 {
    find(&IDS.lock(), net, peer).unwrap_or(NOT_ASSIGNED)
}

/// The namespaces that `net` has an id for.
pub fn peers_of(net: u64) -> Vec<u64> {
    narf_lib::sync::snapshot_pre_reserved(
        || IDS.lock(),
        |ids| ids_of(ids, net).len(),
        |ids, peers| peers.extend(ids_of(ids, net).iter().map(|at| at.peer)),
    )
}

/// `peernet2id_alloc(net, peer)`: `peer` gets an id in `net` if it has none, which
/// `net` is told of. None is given by or to a namespace that ends.
pub fn peernet2id_alloc(net: u64, peer: u64) -> i32 {
    let (id, new) = {
        let mut ids = lock_with_spare(|| IDS.lock(), 1);
        match find(&ids, net, peer) {
            Some(id) => (id, false),
            None if ENDING.lock().iter().any(|at| *at == net || *at == peer) => {
                (NOT_ASSIGNED, false)
            }
            None => (
                insert(&mut ids, net, peer, None).unwrap_or(NOT_ASSIGNED),
                true,
            ),
        }
    };
    if new {
        notify(net, RTM_NEWNSID, id);
    }
    id
}

/// `get_net_ns_by_id(net, id)`, held; `None` for an id that names nothing.
pub(super) fn net_by_id(nets: Option<&dyn LinkNets>, net: u64, id: i32) -> Option<LinkNet> {
    let peer = {
        let ids = IDS.lock();
        let own = ids_of(&ids, net);
        let at = own.binary_search_by_key(&id, |at| at.id).ok()?;
        own[at].peer
    };
    nets?.link_net(NetNsRef::Net(peer)).ok()
}

/// `rtnl_get_net_ns_capable`: the namespace that a sender in `net` calls `id` and
/// administers; -EINVAL without one, -EACCES for another's.
pub(super) fn net_by_id_capable(
    nets: Option<&dyn LinkNets>,
    net: u64,
    id: i32,
) -> Result<LinkNet, i32> {
    let target = net_by_id(nets, net, id).ok_or(EINVAL)?;
    if target.net_admin {
        Ok(target)
    } else {
        Err(EACCES)
    }
}

/// `unhash_nsid`, the first thing that `cleanup_net` does: namespace `gone` has no
/// id any more, which the namespaces that had one for it are told, and what it
/// called others is forgotten. It gets no new one until [`removed_namespace`].
pub(crate) fn remove_namespace(gone: u64) {
    let mut told = Vec::new();
    narf_lib::sync::tcb_vec_reserve_outside_lock(&ENDING, 1);
    {
        let told_of = |at: &&NsId| at.peer == gone && at.net != gone;
        let mut ids = lock_with_room(
            || IDS.lock(),
            &mut told,
            |ids| ids.iter().filter(told_of).count(),
        );
        ENDING.lock().push(gone);
        ids.retain(|at| {
            if at.peer == gone && at.net != gone {
                told.push((at.net, at.id));
            }
            at.peer != gone && at.net != gone
        });
    }
    for (net, id) in told {
        notify(net, RTM_DELNSID, id);
    }
}

/// Nothing names the namespace `gone` any more.
pub(crate) fn removed_namespace(gone: u64) {
    let _ids = IDS.lock();
    ENDING.lock().retain(|at| *at != gone);
}

/// `rtnl_net_fill`: the id, and with `current` also that in the asker's own
/// namespace.
fn message(cmd: u16, flags: u16, seq: u32, id: i32, current: Option<i32>) -> Vec<u8> {
    // struct rtgenmsg { rtgen_family = AF_UNSPEC } and its padding.
    let mut body = alloc::vec![0u8; 4];
    push_rtattr(&mut body, NETNSA_NSID as u16, &id.to_ne_bytes());
    if let Some(current) = current {
        push_rtattr(
            &mut body,
            NETNSA_CURRENT_NSID as u16,
            &current.to_ne_bytes(),
        );
    }
    frame_message(cmd, flags, seq, 0, &body)
}

/// `rtnl_net_notifyid` for a change that the kernel made itself.
fn notify(net: u64, cmd: u16, id: i32) {
    let sink = *ROUTE_EVENT_SINK.lock();
    if let Some(sink) = sink {
        sink(net, NSID_GROUP, &message(cmd, 0, 0, id, None));
    }
}

/// The namespace that `NETNSA_PID` or `NETNSA_FD` names.
fn peer_of(
    req: &[u8],
    tb: &Tb,
    nets: Option<&dyn LinkNets>,
    msg: &mut Option<&'static str>,
) -> Option<Result<LinkNet, i32>> {
    let which = match (tb[NETNSA_PID], tb[NETNSA_FD]) {
        (Some(pid), _) => NetNsRef::Pid(attr_u32(req, pid)),
        (None, Some(fd)) => NetNsRef::Fd(attr_u32(req, fd)),
        (None, None) => return None,
    };
    let peer = nets.ok_or(EINVAL).and_then(|nets| nets.link_net(which));
    if peer.is_err() {
        *msg = Some("Peer netns reference is invalid");
    }
    Some(peer)
}

/// `rtnl_net_newid`: `NETNSA_NSID` is what the sender's namespace `net` calls the
/// namespace that the request names; a negative one is any. Returns the
/// `RTNLGRP_NSID` message.
pub(super) fn newid(
    req: &[u8],
    net: u64,
    nets: Option<&dyn LinkNets>,
    msg: &mut Option<&'static str>,
) -> Result<(u32, Vec<u8>), i32> {
    let mut extack = ExtAck::default();
    let policy = &RTNL_NET_POLICY;
    let tb = nlmsg_parse(req, RTGENMSG_LEN, policy, NL_VALIDATE_LIBERAL, &mut extack)?;
    let Some(want) = tb[NETNSA_NSID] else {
        *msg = Some("nsid is missing");
        return Err(EINVAL);
    };
    let want = attr_u32(req, want) as i32;
    let Some(peer) = peer_of(req, &tb, nets, msg) else {
        *msg = Some("Peer netns reference is missing");
        return Err(EINVAL);
    };
    let peer = peer?;
    let id = {
        let mut ids = IDS.lock();
        if find(&ids, net, peer.net_ns_id).is_some() {
            *msg = Some("Peer netns already has a nsid assigned");
            return Err(EEXIST);
        }
        insert(&mut ids, net, peer.net_ns_id, (want >= 0).then_some(want))
    };
    let Some(id) = id else {
        *msg = Some("The specified nsid is already used");
        return Err(EEXIST);
    };
    let seq = parse_hdr(req).map_or(0, |hdr| hdr.seq);
    Ok((NSID_GROUP, message(RTM_NEWNSID, 0, seq, id, None)))
}

/// `rtnl_net_getid`: the id of the namespace that the request names, by a process,
/// an open file or the sender's own id for it, in the sender's namespace `net` or
/// in the one that `NETNSA_TARGET_NSID` names.
pub(super) fn getid(
    req: &[u8],
    net: u64,
    strict: bool,
    nets: Option<&dyn LinkNets>,
    msg: &mut Option<&'static str>,
) -> Result<Vec<u8>, i32> {
    // `rtnl_net_valid_getid_req`.
    let mut extack = ExtAck::default();
    let validate = if strict {
        NL_VALIDATE_DEPRECATED_STRICT
    } else {
        NL_VALIDATE_LIBERAL
    };
    let parsed = nlmsg_parse(req, RTGENMSG_LEN, &RTNL_NET_POLICY, validate, &mut extack);
    let tb = parsed.inspect_err(|_| *msg = extack.msg)?;
    if strict && tb[NETNSA_CURRENT_NSID].is_some() {
        *msg = Some("Unsupported attribute in peer netns getid request");
        return Err(EINVAL);
    }
    let peer = match (peer_of(req, &tb, nets, msg), tb[NETNSA_NSID]) {
        (Some(peer), _) => peer?,
        (None, Some(id)) => net_by_id(nets, net, attr_u32(req, id) as i32).ok_or_else(|| {
            *msg = Some("Peer netns reference is invalid");
            ENOENT
        })?,
        (None, None) => {
            *msg = Some("Peer netns reference is missing");
            return Err(EINVAL);
        }
    };
    let (id, current) = match tb[NETNSA_TARGET_NSID] {
        None => (peernet2id(net, peer.net_ns_id), None),
        Some(target) => {
            let target = net_by_id_capable(nets, net, attr_u32(req, target) as i32);
            let target = target.inspect_err(|_| {
                *msg = Some("Target netns reference is invalid");
            })?;
            (
                peernet2id(target.net_ns_id, peer.net_ns_id),
                Some(peernet2id(net, peer.net_ns_id)),
            )
        }
    };
    let seq = parse_hdr(req).map_or(0, |hdr| hdr.seq);
    Ok(message(RTM_NEWNSID, 0, seq, id, current))
}

/// The attributes of a strict dump request (`rtnl_valid_dump_net_req`).
pub(super) fn parse_dump(req: &[u8], extack: &mut ExtAck) -> Result<Tb, i32> {
    let validate = NL_VALIDATE_DEPRECATED_STRICT;
    nlmsg_parse(req, RTGENMSG_LEN, &RTNL_NET_POLICY, validate, extack)
}

/// `rtnl_net_dumpid`: a message for each of the next few ids behind `last` of
/// `target`, which is `net` itself or a namespace that a sender in `net` asks about.
pub(super) fn dump(
    net: u64,
    target: Option<u64>,
    seq: u32,
    last: Option<i32>,
) -> Vec<(i32, Vec<u8>)> {
    const TAKEN: usize = 32;
    let of = target.unwrap_or(net);
    let ids: Vec<NsId> = {
        let ids = IDS.lock();
        let ids = ids_of(&ids, of);
        let from = ids.partition_point(|at| last.is_some_and(|last| at.id <= last));
        ids[from..].iter().take(TAKEN).copied().collect()
    };
    ids.into_iter()
        .map(|at| {
            let current = target.map(|_| peernet2id(net, at.peer));
            let message = message(RTM_NEWNSID, NLM_F_MULTI, seq, at.id, current);
            (at.id, message)
        })
        .collect()
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::super::link_ops::{self, LinkReq};
    use super::super::{
        build_replies_and_notifications_in, clear_event_sink, install_event_sink, EOPNOTSUPP,
        IFLA_IFNAME, NLMSG_DONE, NLMSG_ERROR, NLMSG_HDRLEN, NLM_F_ACK, NLM_F_CREATE, NLM_F_DUMP,
        NLM_F_EXCL, NLM_F_REQUEST, RTM_DELLINK, RTM_GETLINK, RTM_GETNSID, RTM_NEWLINK, RTM_SETLINK,
    };
    use super::*;
    use alloc::sync::Arc;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// The namespaces of these tests: that of the sender, and those that `Fd(1)`,
    /// `Fd(2)` and `Fd(3)` name.
    const NET: u64 = 0x6e73_6900;
    const FIRST: u64 = NET + 1;
    const SECOND: u64 = NET + 2;
    /// One that the sender does not administer.
    const OTHERS: u64 = NET + 3;

    #[derive(Debug)]
    struct Nets;
    impl LinkNets for Nets {
        fn link_net(&self, which: NetNsRef) -> Result<LinkNet, i32> {
            let net_ns_id = match which {
                NetNsRef::Fd(fd @ 1..=3) => NET + u64::from(fd),
                NetNsRef::Net(id) => id,
                _ => return Err(9),
            };
            Ok(LinkNet {
                net_ns_id,
                net_admin: net_ns_id != OTHERS,
                hold: Arc::new(()),
            })
        }
    }

    type Answer = (Vec<Vec<u8>>, Vec<(u32, Vec<u8>)>);

    fn ask(kind: u16, flags: u16, head: &[u8], attrs: &[(usize, i32)], strict: bool) -> Answer {
        let mut body = Vec::from(head);
        for (attr, value) in attrs {
            push_rtattr(&mut body, *attr as u16, &value.to_ne_bytes());
        }
        let request = frame_message(kind, NLM_F_REQUEST | flags, 7, 0, &body);
        let options = super::super::ReplyOptions {
            net_admin: true,
            strict_check: strict,
            nets: Some(&Nets),
            ..super::super::ReplyOptions::default()
        };
        build_replies_and_notifications_in(NET, &request, None, options).unwrap_or_default()
    }

    /// The errno (0 or negative) that answers an `RTM_*NSID` request.
    fn errno(kind: u16, attrs: &[(usize, i32)], strict: bool) -> i32 {
        let (replies, _) = ask(kind, NLM_F_ACK, &[0; 4], attrs, strict);
        match replies.last() {
            Some(reply) if kind_of(reply) == NLMSG_ERROR => {
                i32::from_ne_bytes(reply[NLMSG_HDRLEN..NLMSG_HDRLEN + 4].try_into().unwrap())
            }
            _ => i32::MIN,
        }
    }

    fn kind_of(message: &[u8]) -> u16 {
        message
            .get(4..6)
            .map_or(0, |kind| u16::from_ne_bytes([kind[0], kind[1]]))
    }

    /// Attribute `kind` of a message with a header of `head` bytes.
    fn attr(message: &[u8], head: usize, kind: usize) -> Option<i32> {
        let attrs = message.get(NLMSG_HDRLEN + head..)?;
        link_ops::find_u32(attrs, kind as u16).map(|value| value as i32)
    }

    /// `(NETNSA_NSID, NETNSA_CURRENT_NSID)` of the answer to `RTM_GETNSID`.
    fn get(attrs: &[(usize, i32)]) -> Option<(i32, Option<i32>)> {
        let (replies, _) = ask(RTM_GETNSID, 0, &[0; 4], attrs, true);
        let reply = replies
            .first()
            .filter(|reply| kind_of(reply) == RTM_NEWNSID)?;
        Some((
            attr(reply, 4, NETNSA_NSID)?,
            attr(reply, 4, NETNSA_CURRENT_NSID),
        ))
    }

    /// What the kernel told each namespace: `(namespace, message)`.
    static SEEN: IrqSafeSpinLock<Vec<(u64, Vec<u8>)>> = IrqSafeSpinLock::new(Vec::new());
    fn capture(net: u64, group: u32, message: &[u8]) {
        let nsid = matches!(kind_of(message), RTM_NEWNSID | RTM_DELNSID);
        if (NET..=OTHERS).contains(&net) && nsid == (group == NSID_GROUP) {
            SEEN.lock().push((net, message.to_vec()));
        }
    }

    fn with_namespaces(run: fn() -> Result<(), &'static str>) -> TestResult {
        for net in NET..=OTHERS {
            crate::create_network_namespace(net);
        }
        let prior = install_event_sink(capture);
        SEEN.lock().clear();
        let result = run();
        match prior {
            Some(sink) => {
                install_event_sink(sink);
            }
            None => clear_event_sink(),
        }
        for net in NET..=OTHERS {
            crate::release_network_namespace(net);
        }
        SEEN.lock().clear();
        match result {
            Ok(()) => TestResult::Pass,
            Err(e) => TestResult::Fail(e),
        }
    }

    /// `rtnl_net_newid`, `rtnl_net_getid`, `rtnl_net_dumpid` and `unhash_nsid`.
    fn smoke_namespaces_have_ids_for_others() -> TestResult {
        with_namespaces(|| {
            let (nsid, fd, target) = (NETNSA_NSID, NETNSA_FD, NETNSA_TARGET_NSID);
            let cases: [(&[(usize, i32)], i32); 6] = [
                (&[(fd, 1)], -EINVAL),
                (&[(nsid, 5)], -EINVAL),
                (&[(nsid, 5), (fd, 9)], -9),
                (&[(nsid, 5), (fd, 1)], 0),
                (&[(nsid, 6), (fd, 1)], -EEXIST),
                (&[(nsid, 5), (fd, 2)], -EEXIST),
            ];
            for (attrs, want) in cases {
                if errno(RTM_NEWNSID, attrs, false) != want {
                    return Err("RTM_NEWNSID does not answer as Linux does");
                }
            }
            // Any id is the lowest one that is free.
            let (_, told) = ask(RTM_NEWNSID, 0, &[0; 4], &[(nsid, -1), (fd, 2)], false);
            let Some((NSID_GROUP, message)) = told.first() else {
                return Err("RTNLGRP_NSID is not told of a new id");
            };
            if kind_of(message) != RTM_NEWNSID || attr(message, 4, nsid) != Some(0) {
                return Err("the message is not about the new id");
            }
            if get(&[(fd, 1)]) != Some((5, None))
                || get(&[(nsid, 0)]) != Some((0, None))
                || get(&[(fd, 3)]) != Some((NOT_ASSIGNED, None))
            {
                return Err("RTM_GETNSID gives a wrong id");
            }
            let cases: [(&[(usize, i32)], i32); 4] = [
                (&[], -EINVAL),
                (&[(nsid, 9)], -ENOENT),
                (&[(fd, 1), (NETNSA_CURRENT_NSID, 0)], -EINVAL),
                (&[(fd, 1), (target, 9)], -EINVAL),
            ];
            for (attrs, want) in cases {
                if errno(RTM_GETNSID, attrs, true) != want {
                    return Err("RTM_GETNSID does not answer as Linux does");
                }
            }
            if errno(RTM_DELNSID, &[(nsid, 0)], false) != -EOPNOTSUPP {
                return Err("a request to delete an id not -EOPNOTSUPP");
            }
            // What the first namespace calls the second one, asked from here.
            if peernet2id_alloc(FIRST, SECOND) != 0 || peernet2id_alloc(FIRST, NET) != 1 {
                return Err("the kernel did not give the lowest ids");
            }
            if get(&[(fd, 2), (target, 5)]) != Some((0, Some(0)))
                || get(&[(fd, 3), (target, 5)]) != Some((NOT_ASSIGNED, Some(NOT_ASSIGNED)))
            {
                return Err("NETNSA_TARGET_NSID gives a wrong id");
            }
            let dump = |attrs: &[(usize, i32)]| -> Vec<(i32, Option<i32>)> {
                let (replies, _) = ask(RTM_GETNSID, NLM_F_DUMP, &[0; 4], attrs, true);
                let of = |reply: &Vec<u8>| {
                    let id = attr(reply, 4, nsid)?;
                    Some((id, attr(reply, 4, NETNSA_CURRENT_NSID)))
                };
                let ids = replies.iter().filter(|reply| kind_of(reply) != NLMSG_DONE);
                ids.filter_map(of).collect()
            };
            if dump(&[]) != [(0, None), (5, None)]
                || dump(&[(target, 5)]) != [(0, Some(0)), (1, Some(NOT_ASSIGNED))]
            {
                return Err("a dump does not list the ids");
            }
            SEEN.lock().clear();
            crate::release_network_namespace(SECOND);
            // Its ids go before its devices.
            if SEEN.lock().first().map(|(_, message)| kind_of(message)) != Some(RTM_DELNSID) {
                return Err("RTM_DELNSID is not the first message about the end");
            }
            let gone: Vec<(u64, u16, Option<i32>)> = SEEN
                .lock()
                .iter()
                .filter(|(_, message)| kind_of(message) != RTM_DELLINK)
                .map(|(net, message)| (*net, kind_of(message), attr(message, 4, nsid)))
                .collect();
            if gone != [(NET, RTM_DELNSID, Some(0)), (FIRST, RTM_DELNSID, Some(0))]
                || peernet2id(NET, SECOND) != NOT_ASSIGNED
                || peernet2id(NET, FIRST) != 5
            {
                return Err("an id outlived its namespace");
            }
            Ok(())
        })
    }
    kernel_test_in!("net/netlink_route", smoke_namespaces_have_ids_for_others);

    /// `rtnl_fill_link_netnsid`, `rtmsg_ifinfo_newnet` and the ids in link requests:
    /// `IFLA_LINK_NETNSID`, `IFLA_NEW_NETNSID` and `IFLA_TARGET_NETNSID`.
    fn smoke_link_messages_name_other_namespaces() -> TestResult {
        with_namespaces(|| {
            const LINK_NETNSID: usize = link_ops::IFLA_LINK_NETNSID as usize;
            const TARGET_NETNSID: usize = link_ops::IFLA_TARGET_NETNSID as usize;
            const LINK: usize = link_ops::IFLA_LINK as usize;
            let index = |net, name| {
                crate::iface::dev_get_by_name(net, name).map_or(0, |dev| dev.ifindex as i32)
            };
            let head = |ifindex: i32| {
                let mut head = [0u8; 16];
                head[4..8].copy_from_slice(&ifindex.to_ne_bytes());
                head
            };
            let ops = link_ops::rtnl_link_ops_get("veth").ok_or("no veth kind")?;
            let pair = LinkReq {
                ifname: Some("nsidveth0"),
                net_ns_id: NET,
                ..LinkReq::default()
            };
            (ops.newlink)(&pair, None).map_err(|_| "no veth pair")?;
            let near = index(NET, "nsidveth0");
            let far = index(NET, "veth0");
            let show = |ifindex: i32, attrs: &[(usize, i32)]| {
                let (replies, _) = ask(RTM_GETLINK, 0, &head(ifindex), attrs, false);
                replies.into_iter().next().unwrap_or_default()
            };
            if far == 0 || attr(&show(near, &[]), 16, LINK_NETNSID).is_some() {
                return Err("a peer of the same namespace has an id");
            }

            // The peer moves: both ends tell where the other one is. It gets the
            // number of the request, but not that of a device there.
            let by_fd = [(link_ops::IFLA_NET_NS_FD as usize, 1)];
            let new_ifindex = super::super::IFLA_NEW_IFINDEX as usize;
            for (index, want) in [(0, -34), (1, -16)] {
                let attrs = [by_fd[0], (new_ifindex, index)];
                let (replies, _) = ask(RTM_SETLINK, 0, &head(far), &attrs, false);
                let errno = replies.first().and_then(|reply| reply.get(16..20));
                if errno != Some(&i32::to_ne_bytes(want)[..]) {
                    return Err("IFLA_NEW_IFINDEX was not refused");
                }
            }
            let move_as = [by_fd[0], (new_ifindex, 4040)];
            let (_, told) = ask(RTM_SETLINK, 0, &head(far), &move_as, false);
            let far = index(FIRST, "veth0");
            let gone = told
                .iter()
                .find(|(_, message)| kind_of(message) == RTM_DELLINK);
            let (_, gone) = gone.ok_or("no RTM_DELLINK for a device that moved")?;
            let id = attr(gone, 16, super::super::IFLA_NEW_NETNSID as usize);
            if id != Some(peernet2id(NET, FIRST))
                || id == Some(NOT_ASSIGNED)
                || attr(gone, 16, new_ifindex) != Some(far)
                || far != 4040
            {
                return Err("RTM_DELLINK does not tell where the device went");
            }
            let id = id.unwrap_or(NOT_ASSIGNED);
            let shown = show(near, &[]);
            if attr(&shown, 16, LINK_NETNSID) != Some(id) || attr(&shown, 16, LINK) != Some(far) {
                return Err("a link in another namespace has no IFLA_LINK_NETNSID");
            }

            // The namespace by its id: a device there, and none here.
            let there = [(TARGET_NETNSID, id)];
            let shown = show(far, &there);
            if kind_of(&shown) != RTM_NEWLINK || attr(&shown, 16, TARGET_NETNSID) != Some(id) {
                return Err("RTM_GETLINK does not look in the namespace of the id");
            }
            if kind_of(&show(far, &[])) != NLMSG_ERROR
                || kind_of(&show(far, &[(TARGET_NETNSID, id + 40)])) != NLMSG_ERROR
            {
                return Err("a device of another namespace found");
            }
            let (links, _) = ask(RTM_GETLINK, NLM_F_DUMP, &head(0), &there, false);
            let names = |message: &Vec<u8>| {
                let raw = message.get(NLMSG_HDRLEN + 16..)?;
                link_ops::find(raw, IFLA_IFNAME).map(Vec::from)
            };
            let names: Vec<Vec<u8>> = links.iter().filter_map(names).collect();
            if names != [&b"lo\0"[..], &b"veth0\0"[..]] {
                return Err("a dump is not of the namespace of the id");
            }

            // A move by id, and a delete there.
            let (_, told) = ask(RTM_SETLINK, 0, &head(near), &there, false);
            if told.is_empty() || index(FIRST, "nsidveth0") != near {
                return Err("IFLA_TARGET_NETNSID did not move the device");
            }
            SEEN.lock().clear();
            ask(RTM_DELLINK, 0, &head(near), &there, false);
            let told = SEEN
                .lock()
                .iter()
                .any(|(net, message)| *net == FIRST && kind_of(message) == RTM_DELLINK);
            if !told || index(FIRST, "nsidveth0") != 0 || index(FIRST, "veth0") != 0 {
                return Err("RTM_DELLINK did not delete the device there");
            }

            // A new pair there: the peer that the request says nothing of is here.
            let mut body = Vec::from(head(0));
            push_rtattr(&mut body, IFLA_IFNAME, b"nsidveth2\0");
            let mut info = Vec::new();
            push_rtattr(&mut info, link_ops::IFLA_INFO_KIND, b"veth\0");
            push_rtattr(&mut body, link_ops::IFLA_LINKINFO, &info);
            ask(RTM_NEWLINK, NLM_F_CREATE | NLM_F_EXCL, &body, &there, false);
            if index(FIRST, "nsidveth2") == 0 || index(NET, "veth0") == 0 {
                return Err("an end of the pair is in the wrong namespace");
            }
            // With a namespace for the link, the peer is there.
            let mut body = Vec::from(head(0));
            push_rtattr(&mut body, IFLA_IFNAME, b"nsidveth3\0");
            push_rtattr(&mut body, link_ops::IFLA_LINKINFO, &info);
            let by_link = [(LINK_NETNSID, id)];
            ask(
                RTM_NEWLINK,
                NLM_F_CREATE | NLM_F_EXCL,
                &body,
                &by_link,
                false,
            );
            if index(NET, "nsidveth3") == 0 || index(FIRST, "veth0") == 0 {
                return Err("the peer is not in the namespace of the link");
            }
            // The number is checked whatever else the request asks for.
            let far = index(NET, "veth0");
            let (replies, _) = ask(RTM_SETLINK, 0, &head(far), &[(new_ifindex, 0)], false);
            let errno = replies.first().and_then(|reply| reply.get(16..20));
            if errno != Some(&i32::to_ne_bytes(-34)[..]) {
                return Err("IFLA_NEW_IFINDEX without a namespace was not looked at");
            }
            Ok(())
        })
    }
    kernel_test_in!(
        "net/netlink_route",
        smoke_link_messages_name_other_namespaces
    );
}
