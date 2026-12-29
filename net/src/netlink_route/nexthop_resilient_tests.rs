// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md (`net/ipv4/nexthop.c`).

//! Resilient groups of next hop objects, as `ip nexthop add ... group ... type
//! resilient` and `ip nexthop bucket` ask for them.

use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_scheduler::narf_time::monotonic_ns;

use super::nexthop_tests::{
    add, answers, body, del, entries, CREATE, NHA_FDB, NHA_GATEWAY, NHA_GROUP, NHA_ID, REPLACE,
    ROUTER,
};
use super::tests::find_rtattr;
use super::via_nexthop_tests::told;
use super::*;
use crate::nexthop::resilient::upkeep;

const HDR: usize = nexthop::HDR_LEN;
const NESTED: u16 = 1 << 15;
const NHA_GROUP_TYPE: u16 = 3;
const NHA_RES_GROUP: u16 = 12;
const NHA_RES_BUCKET: u16 = 13;
/// What an attribute that is a flag has.
const FLAG: &[u8] = &[];
const SECOND: u64 = 1_000_000_000;

/// Attributes in one another.
fn nest(attrs: &[(u16, &[u8])]) -> Vec<u8> {
    let mut nest = Vec::new();
    for (kind, value) in attrs {
        push_rtattr(&mut nest, *kind, value);
    }
    nest
}

/// The other end of a tunnel, which needs no device.
fn end(id: u32) -> Vec<u8> {
    let attrs = [(NHA_FDB, FLAG), (NHA_GATEWAY, &ROUTER[..])];
    body(AF_INET, false, id, &attrs)
}

/// A resilient group of such ends, with what `res` says of its buckets.
fn group(id: u32, members: &[(u32, u16)], res: &[(u16, &[u8])]) -> Vec<u8> {
    let (members, res) = (entries(members), nest(res));
    let attrs = [
        (NHA_GROUP, &members[..]),
        (NHA_GROUP_TYPE, &1u16.to_ne_bytes()[..]),
        (NHA_RES_GROUP | NESTED, &res[..]),
        (NHA_FDB, FLAG),
    ];
    body(0, false, id, &attrs)
}

/// The buckets that a message shows: the group, the bucket and its member.
fn bucket_in(message: &[u8]) -> Option<(u32, u16, u32)> {
    if message[4..6] != RTM_NEWNEXTHOPBUCKET.to_ne_bytes() {
        return None;
    }
    let bucket = find_rtattr(message, HDR, NHA_RES_BUCKET | NESTED)?;
    let within = |kind: u16| {
        let mut at = 0;
        while at + 4 <= bucket.len() {
            let len = usize::from(u16::from_ne_bytes([bucket[at], bucket[at + 1]]));
            if u16::from_ne_bytes([bucket[at + 2], bucket[at + 3]]) == kind {
                return bucket.get(at + 4..at + len);
            }
            at += len.max(4).next_multiple_of(4);
        }
        None
    };
    Some((
        u32::from_ne_bytes(find_rtattr(message, HDR, NHA_ID)?.try_into().ok()?),
        u16::from_ne_bytes(within(1)?.try_into().ok()?),
        u32::from_ne_bytes(within(3)?.try_into().ok()?),
    ))
}

/// The members that the buckets of all groups lead to, of a dump with these attributes.
fn buckets(net_ns_id: u64, attrs: &[(u16, &[u8])]) -> Vec<u32> {
    let mut body = body(0, false, 0, attrs);
    body[2] = 0;
    let messages = answers(net_ns_id, RTM_GETNEXTHOPBUCKET, NLM_F_DUMP, &body);
    let shown = messages.iter().filter_map(|message| bucket_in(message));
    shown.map(|(_, _, member)| member).collect()
}

/// The errno of a request that shows something, or 0.
fn errno_of(messages: &[Vec<u8>]) -> i32 {
    let first = messages.first();
    let error = first.filter(|message| message[4..6] == NLMSG_ERROR.to_ne_bytes());
    let errno = error.and_then(|message| message.get(16..20)?.try_into().ok());
    errno.map_or(0, i32::from_ne_bytes)
}

/// Have a packet take the bucket `hash` of the group 10.
fn take(net_ns_id: u64, hash: u32) -> Option<()> {
    let shown = crate::nexthop::find(net_ns_id, 10)?;
    shown.shape.select(None, false, || hash).map(|_| ())
}

fn in_namespace(net_ns_id: u64, f: impl FnOnce() -> Result<(), &'static str>) -> TestResult {
    crate::create_network_namespace(net_ns_id);
    let result = f();
    crate::release_network_namespace(net_ns_id);
    match result {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}

/// Each member of a resilient group has as many buckets as its weight says, and a dump
/// and a request for one show them (`nh_res_group_rebalance`,
/// `rtm_dump_nexthop_bucket`, `rtm_get_nexthop_bucket`).
fn a_resilient_group_shows_its_buckets() -> TestResult {
    const NET: u64 = 0x6e73_729a;
    in_namespace(NET, || {
        if [1, 2, 3].map(|id| add(NET, CREATE, &end(id))) != [0; 3] {
            return Err("the end of a tunnel was refused");
        }
        let members = [(1, 1), (2, 3)];
        let count = |count: u16| count.to_ne_bytes();
        let raw = entries(&members);
        let plain = [(NHA_GROUP, &raw[..]), (NHA_FDB, FLAG)];
        let res = nest(&[(1, &count(8))]);
        let threshold = [
            (NHA_GROUP, &raw[..]),
            (NHA_RES_GROUP | NESTED, &res[..]),
            (NHA_FDB, FLAG),
        ];
        let refused = [
            add(NET, CREATE, &group(10, &members, &[])),
            add(NET, CREATE, &group(10, &members, &[(1, &count(0))])),
            add(NET, CREATE, &group(10, &members, &[(4, &[0; 8])])),
            add(NET, CREATE, &body(0, false, 10, &threshold)),
        ];
        if refused != [-EINVAL; 4] {
            return Err("a group without buckets, or with too much, was taken");
        }
        if add(NET, CREATE, &group(10, &members, &[(1, &count(8))])) != 0
            || add(NET, CREATE, &group(11, &[(3, 1)], &[(1, &count(300))])) != 0
        {
            return Err("a resilient group was refused");
        }
        let first = [2, 2, 2, 2, 2, 2, 1, 1];
        let of = |id: u32| id.to_ne_bytes();
        let all = buckets(NET, &[]);
        if all.len() != 308 || all[..8] != first || all[8..].iter().any(|id| *id != 3) {
            return Err("the buckets are not shared by the weights");
        }
        let member = nest(&[(3, &of(1))]);
        if buckets(NET, &[(NHA_ID, &of(10))]) != first
            || buckets(NET, &[(NHA_RES_BUCKET | NESTED, &member)]) != [1, 1]
        {
            return Err("a dump does not list the buckets that it is asked for");
        }
        let one = |id: u32, at: u16| {
            let which = nest(&[(1, &at.to_ne_bytes())]);
            let mut body = body(0, false, id, &[(NHA_RES_BUCKET | NESTED, &which)]);
            body[2] = 0;
            answers(NET, RTM_GETNEXTHOPBUCKET, 0, &body)
        };
        let shown = one(10, 7);
        if shown.first().and_then(|message| bucket_in(message)) != Some((10, 7, 1)) {
            return Err("a bucket is not shown");
        }
        if [one(10, 8), one(9, 0), one(1, 0)].map(|messages| errno_of(&messages))
            != [-ENOENT, -ENOENT, -EINVAL]
        {
            return Err("a bucket that is not there was shown");
        }
        // What a group is it stays, and it is in no other one.
        let changed = [
            add(NET, REPLACE, &group(10, &members, &[(1, &count(9))])),
            add(NET, REPLACE, &group(10, &members, &[(1, &count(8))])),
            add(NET, REPLACE, &group(10, &members, &[])),
            add(NET, CREATE, &group(12, &[(10, 1)], &[(1, &count(8))])),
            add(NET, REPLACE, &body(0, false, 10, &plain)),
        ];
        if changed != [-EINVAL, 0, 0, -EINVAL, -EINVAL] {
            return Err("a resilient group became something else");
        }
        Ok(())
    })
}
kernel_test_in!("net/nexthop", a_resilient_group_shows_its_buckets);

/// A bucket that packets use stays with its member until it was idle for long enough, or
/// the group was unbalanced for too long. The buckets of a member that is gone go to
/// the others at once (`nh_res_bucket_should_migrate`).
fn a_flow_stays_with_its_member() -> TestResult {
    const NET: u64 = 0x6e73_729b;
    in_namespace(NET, || {
        if [1, 2].map(|id| add(NET, CREATE, &end(id))) != [0; 2] {
            return Err("the end of a tunnel was refused");
        }
        let count = 8u16.to_ne_bytes();
        // In hundredths of a second.
        let (idle, never, force) = (12_000u32, 0u32, 6_000u32);
        let (idle, never, force) = (idle.to_ne_bytes(), never.to_ne_bytes(), force.to_ne_bytes());
        let res: [(u16, &[u8]); 3] = [(1, &count), (2, &idle), (3, &never)];
        if add(NET, CREATE, &group(10, &[(1, 1), (2, 3)], &res)) != 0 {
            return Err("a resilient group was refused");
        }
        let now = || buckets(NET, &[]);
        // One flow, whose bucket stays; the other buckets are idle.
        if take(NET, 8).is_none() {
            return Err("a flow found no member");
        }
        let turned = group(10, &[(1, 3), (2, 1)], &[]);
        if add(NET, REPLACE, &turned) != 0 || now() != [2, 1, 1, 1, 1, 2, 1, 1] {
            return Err("the bucket of a flow moved, or an idle one stayed");
        }
        // Flows in all of them: none moves before it is idle.
        for hash in 0..8 {
            take(NET, hash);
        }
        let busy_since = monotonic_ns();
        let back = group(10, &[(1, 1), (2, 3)], &[]);
        if add(NET, REPLACE, &back) != 0 || now() != [2, 1, 1, 1, 1, 2, 1, 1] {
            return Err("the bucket of a flow moved");
        }
        let early = told(|| upkeep(busy_since + 60 * SECOND));
        if !early.is_empty() || now() != [2, 1, 1, 1, 1, 2, 1, 1] {
            return Err("a bucket moved before it was idle for long enough");
        }
        let moved = |messages: &[Vec<u8>]| -> Vec<_> {
            let of_flags = |m: &&Vec<u8>| m[6..8] == NLM_F_REPLACE.to_ne_bytes();
            let shown = messages.iter().filter(of_flags);
            shown.filter_map(|message| bucket_in(message)).collect()
        };
        let late = told(|| upkeep(busy_since + 121 * SECOND));
        if moved(&late) != [(10, 1, 2), (10, 2, 2), (10, 3, 2), (10, 4, 2)]
            || now() != [2, 2, 2, 2, 2, 2, 1, 1]
        {
            return Err("an idle bucket did not move, or nobody was told");
        }
        // With the other timer also those that are in use.
        for hash in 0..8 {
            take(NET, hash);
        }
        let forced = group(10, &[(1, 3), (2, 1)], &[(3, &force)]);
        let unbalanced_since = monotonic_ns();
        if add(NET, REPLACE, &forced) != 0 || now() != [2, 2, 2, 2, 2, 2, 1, 1] {
            return Err("the bucket of a flow moved");
        }
        let by_force = told(|| upkeep(unbalanced_since + 100 * SECOND));
        if moved(&by_force).len() != 4 || now() != [1, 1, 1, 1, 2, 2, 1, 1] {
            return Err("a group stayed unbalanced for too long");
        }
        for hash in 0..8 {
            take(NET, hash);
        }
        let gone = told(|| {
            del(NET, 2);
        });
        if now() != [1; 8] || !moved(&gone).is_empty() {
            return Err("a bucket stayed with a member that is gone");
        }
        Ok(())
    })
}
kernel_test_in!("net/nexthop", a_flow_stays_with_its_member);
