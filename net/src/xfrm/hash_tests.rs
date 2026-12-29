// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The hash tables of SAs and policies, compared with plain lists of the same
//! entries.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};

use super::device::{DevOffload, XFRM_DEV_OFFLOAD_PACKET};
use super::hash::{Hashed, Table};
use super::output::resolve_for_test;
use super::policy::{XfrmPolicy, XfrmTmpl};
use super::selector::{addr_equal, Flow};
use super::state::*;
use super::tests::{in_ns, A, A6, B, B6, O1, O2};
use super::uapi::*;
use crate::iface::DevUid;
use crate::route_tests::Numbers;

macro_rules! check {
    ($c:expr, $m:literal) => {
        if !$c {
            return Err($m);
        }
    };
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct Entry {
    id: u32,
    key: u32,
    rank: u32,
    other: Option<u32>,
}

/// The keys differ only in bits that a small table does not look at.
fn entry_hash(key: u32) -> u32 {
    key * 16
}

/// Chain 0: by `key`, lower ranks first, equal ones in the order they came.
/// Chain 1: by `other`, the newest first.
impl Hashed<2> for Entry {
    fn hash(&self, chain: usize) -> Option<u32> {
        match chain {
            0 => Some(entry_hash(self.key)),
            _ => self.other.map(entry_hash),
        }
    }

    fn ahead_of(&self, other: &Self, chain: usize) -> bool {
        chain == 1 || self.rank < other.rank
    }
}

/// A table lists each chain as a list does that is read whole and sorted,
/// while entries come, change and go.
fn smoke_xfrm_hash_table_agrees_with_a_list() -> TestResult {
    let mut n = Numbers(0x7866_726d);
    let mut table: Table<Entry, 2> = Table::default();
    // In the order the entries came.
    let mut list: Vec<Entry> = Vec::new();
    for id in 0..1_500u32 {
        // Up to some hundreds of entries, and down to none.
        let growing = id % 750 < 500;
        if list.is_empty() || (n.below(4) == 0) != growing {
            let entry = Entry {
                id,
                key: n.below(60) as u32,
                rank: n.below(4) as u32,
                other: (n.below(3) != 0).then_some(n.below(60) as u32),
            };
            table.insert(entry);
            list.push(entry);
        } else {
            let gone = list.remove(n.below(list.len() as u64) as usize);
            let at = table
                .chain(0, entry_hash(gone.key))
                .find(|(_, e)| e.id == gone.id)
                .map(|(at, _)| at);
            if at.map(|at| table.remove(at)) != Some(gone) {
                return TestResult::Fail("an entry that was added is not found");
            }
        }
        if id % 750 == 700 {
            let odd = |e: &Entry| e.id % 2 == 1;
            let before = list.len();
            list.retain(|e| !odd(e));
            let mut taken = 0;
            table.drain(odd, |_| taken += 1);
            if taken != before - list.len() {
                return TestResult::Fail("other entries went than were named");
            }
        }
        if table.len() != list.len() {
            return TestResult::Fail("the number of entries differs");
        }
        if table.buckets() < table.len() {
            return TestResult::Fail("the chains grow with the entries");
        }
        if id % 25 != 0 {
            continue;
        }
        for key in 0..60 {
            let mut want: Vec<u32> = Vec::new();
            for rank in 0..4 {
                let of_rank = list.iter().filter(|e| e.key == key && e.rank == rank);
                want.extend(of_rank.map(|e| e.id));
            }
            let found = table.chain(0, entry_hash(key)).map(|(_, e)| e.id);
            if !found.eq(want) {
                return TestResult::Fail("the chain in order of rank differs");
            }
            let want = list.iter().rev().filter(|e| e.other == Some(key));
            let found = table.chain(1, entry_hash(key)).map(|(_, e)| e.id);
            if !found.eq(want.map(|e| e.id)) {
                return TestResult::Fail("the chain with the newest first differs");
            }
        }
        let mut all: Vec<(u64, u32)> = table.iter().map(|(at, e)| (at, e.id)).collect();
        all.sort_unstable();
        if !all.iter().map(|(_, id)| *id).eq(list.iter().map(|e| e.id)) {
            return TestResult::Fail("the entries in the order they came differ");
        }
    }
    TestResult::Pass
}
kernel_test_in!("net/ipsec", smoke_xfrm_hash_table_agrees_with_a_list);

fn x4(a: [u8; 4]) -> XAddr {
    super::selector::a4(a)
}

/// One of a few addresses of `family`, among them none.
fn some_addr(n: &mut Numbers, family: u16) -> XAddr {
    match (family, n.below(4)) {
        (_, 0) => XAddr::default(),
        (AF_INET, 1) => x4(A),
        (AF_INET, 2) => x4(B),
        (AF_INET, _) => x4(O1),
        (_, 1) => A6,
        (_, 2) => B6,
        _ => {
            let mut a = A6;
            a[15] = 0x77;
            a
        }
    }
}

/// What an SA is asked for by.
struct Key {
    family: u16,
    daddr: XAddr,
    saddr: XAddr,
    proto: u8,
    spi: u32,
    reqid: u32,
    mark: Mark,
    seq: u32,
}

fn some_key(n: &mut Numbers) -> Key {
    let family = if n.below(3) == 0 { AF_INET6 } else { AF_INET };
    let m = if n.below(2) == 0 { 0 } else { 0xff };
    Key {
        family,
        daddr: some_addr(n, family),
        saddr: some_addr(n, family),
        proto: [IPPROTO_ESP, IPPROTO_AH, IPPROTO_IPIP, IPPROTO_IPV6][n.below(4) as usize],
        spi: n.below(6) as u32,
        reqid: n.below(4) as u32,
        mark: Mark {
            v: n.below(3) as u32 & m,
            m,
        },
        seq: n.below(40) as u32,
    }
}

fn larval(ns: u64, k: &Key) -> Arc<XfrmState> {
    XfrmState::larval(
        ns,
        Selector::default(),
        XfrmId {
            daddr: k.daddr,
            spi: k.spi,
            proto: k.proto,
        },
        k.saddr,
        k.family,
        XFRM_MODE_TRANSPORT,
        k.reqid,
        k.mark,
        0,
        k.seq,
        0,
        0,
    )
}

/// Every way to ask for an SA gives the one that reading the whole SAD, newest
/// first, gives, among many SAs that share parts of their keys, before and
/// after some of them got an SPI and others went.
fn smoke_xfrm_states_are_found_as_in_a_list() -> TestResult {
    in_ns(0x90, |ns| {
        let n = super::net(ns);
        let mut numbers = Numbers(0x5341_4431);
        // Newest first.
        let mut list: Vec<Arc<XfrmState>> = Vec::new();
        for round in 0..3 {
            for _ in 0..250 {
                let x = larval(ns, &some_key(&mut numbers));
                if numbers.below(3) == 0 {
                    x.set_km_state(KM_VALID);
                }
                n.state_insert(&x);
                list.insert(0, x);
            }
            if round == 1 {
                for x in list.iter().filter(|x| x.km_state() == KM_ACQ) {
                    if x.spi() == 0 && n.alloc_spi(x, 6, 4_000).is_err() {
                        return Err("an SPI is free");
                    }
                }
                for _ in 0..200 {
                    let gone = list.remove(numbers.below(list.len() as u64) as usize);
                    check!(n.state_delete(&gone), "an SA goes");
                    check!(!n.state_delete(&gone), "and only once");
                }
            }
            check!(
                n.states()
                    .iter()
                    .map(|x| x.serial)
                    .eq(list.iter().map(|x| x.serial)),
                "all SAs, the newest first"
            );
            for proto in [IPPROTO_IPIP, IPPROTO_IPV6] {
                check!(
                    n.has_tunnel(proto) == list.iter().any(|x| x.proto == proto),
                    "whether there is a tunnel SA"
                );
            }
            compare(&n, &list, &mut numbers)?;
        }
        check!(
            n.state_flush(IPPROTO_AH) == list.iter().filter(|x| x.proto == IPPROTO_AH).count(),
            "all of one protocol go"
        );
        list.retain(|x| x.proto != IPPROTO_AH);
        compare(&n, &list, &mut numbers)
    })
}
kernel_test_in!("net/ipsec", smoke_xfrm_states_are_found_as_in_a_list);

/// The number of the first SA in `list` for which `f` holds.
fn first(list: &[Arc<XfrmState>], f: impl Fn(&XfrmState) -> bool) -> Option<u64> {
    list.iter().find(|x| f(x)).map(|x| x.serial)
}

/// Ask `n` for SAs in every way, and `list` for the same.
fn compare(
    n: &super::NetXfrm,
    list: &[Arc<XfrmState>],
    numbers: &mut Numbers,
) -> Result<(), &'static str> {
    let of = |x: Option<Arc<XfrmState>>| x.map(|x| x.serial);
    for x in list.iter().step_by(7) {
        check!(
            of(n.state_by_serial(x.serial)) == Some(x.serial),
            "by its own number"
        );
        if x.spi() != 0 {
            let found = n.state_lookup(&x.daddr, x.spi(), x.proto, x.family, x.mark.v);
            check!(found.is_some(), "an SA that is there is found");
        }
    }
    for _ in 0..150 {
        let k = some_key(numbers);
        let to = |x: &XfrmState| x.family == k.family && addr_equal(&x.daddr, &k.daddr, k.family);
        let from = |x: &XfrmState| addr_equal(&x.saddr, &k.saddr, k.family);
        let value = numbers.below(3) as u32;
        check!(
            of(n.state_lookup(&k.daddr, k.spi, k.proto, k.family, value))
                == first(list, |x| {
                    k.spi != 0
                        && x.spi() == k.spi
                        && x.proto == k.proto
                        && to(x)
                        && x.mark.matches(value)
                }),
            "by SPI"
        );
        check!(
            of(n.state_find_byaddr(&k.daddr, &k.saddr, k.family, |x| x.proto == k.proto))
                == first(list, |x| to(x) && from(x) && x.proto == k.proto),
            "by addresses"
        );
        check!(
            of(n.find_acq_byseq(value, k.seq))
                == first(list, |x| {
                    k.seq != 0
                        && x.km_seq == k.seq
                        && x.km_state() == KM_ACQ
                        && x.mark.matches(value)
                }),
            "by sequence number"
        );
        let (mode, reqid) = (XFRM_MODE_TRANSPORT, k.reqid);
        let acq = n.find_acq(
            &k.mark, mode, reqid, 0, k.proto, &k.daddr, &k.saddr, false, k.family,
        );
        check!(
            of(acq)
                == first(list, |x| {
                    to(x)
                        && from(x)
                        && x.reqid == reqid
                        && x.proto == k.proto
                        && (x.mark.v, x.mark.m) == (k.mark.v, k.mark.m)
                        && x.km_state() == KM_ACQ
                        && x.spi() == 0
                }),
            "the larval one"
        );
        output_compare(n, &k, value, list)?;
    }
    Ok(())
}

/// The SA for an outgoing packet: the newest valid one from its source, else
/// the newest valid one for any source; an SA from another source is none.
fn output_compare(
    n: &super::NetXfrm,
    k: &Key,
    mark: u32,
    list: &[Arc<XfrmState>],
) -> Result<(), &'static str> {
    let tmpl = XfrmTmpl {
        id: XfrmId {
            daddr: k.daddr,
            spi: 0,
            proto: k.proto,
        },
        encap_family: k.family,
        reqid: k.reqid,
        mode: XFRM_MODE_TRANSPORT,
        ..XfrmTmpl::default()
    };
    let fl = Flow {
        family: k.family,
        daddr: k.daddr,
        saddr: k.saddr,
        mark,
        ..Flow::default()
    };
    let pol = XfrmPolicy::new(
        &UserpolicyInfo::default(),
        &[],
        XFRM_POLICY_TYPE_MAIN,
        Mark::default(),
        0,
    );
    let fits = |x: &XfrmState, saddr: &XAddr, km: u8| {
        x.km_state() == km
            && x.family == k.family
            && x.proto == k.proto
            && x.reqid == k.reqid
            && x.mark.matches(mark)
            && addr_equal(&x.daddr, &k.daddr, k.family)
            && addr_equal(&x.saddr, saddr, k.family)
    };
    let mut want = Ok(None);
    for saddr in [k.saddr, XAddr::default()] {
        if let Some(serial) = first(list, |x| fits(x, &saddr, KM_VALID)) {
            want = Ok(Some(serial));
            break;
        }
        if first(list, |x| fits(x, &saddr, KM_ACQ)).is_some() {
            want = Err(());
            break;
        }
    }
    let found = match n.state_find(&k.daddr, &k.saddr, &fl, &tmpl, &pol, k.family, 0) {
        Found::Valid(x) => Ok(Some(x.serial)),
        Found::Pending => Err(()),
        Found::None(_) => Ok(None),
    };
    check!(found == want, "for output");
    Ok(())
}

/// A tunnel whose template names no source uses the SA from the address that
/// the route to the peer has as its source, not another one to that peer.
fn smoke_xfrm_tunnel_without_a_source_goes_by_the_route() -> TestResult {
    let r = in_ns(0x91, |ns| {
        let n = super::net(ns);
        crate::route::route_add(crate::route::Route {
            net_ns_id: ns,
            dst: crate::route::Ipv4Net {
                addr: crate::ipv4::Ipv4Addr(O2),
                prefix_len: 32,
            },
            gateway: None,
            iface: String::from("xfrmsrc0"),
            src_hint: Some(crate::ipv4::Ipv4Addr(O1)),
            metric: 0,
            scope: crate::route::Scope::Link,
            table: crate::route::TABLE_MAIN,
            protocol: crate::route::RTPROT_KERNEL,
        });
        let mut serials = Vec::new();
        for (src, spi) in [(O1, 0x9101), (B, 0x9102)] {
            let x = XfrmState::larval(
                ns,
                Selector::default(),
                XfrmId {
                    daddr: x4(O2),
                    spi,
                    proto: IPPROTO_ESP,
                },
                x4(src),
                AF_INET,
                XFRM_MODE_TUNNEL,
                1,
                Mark::default(),
                0,
                0,
                0,
                0,
            );
            x.set_km_state(KM_VALID);
            n.state_insert(&x);
            serials.push(x.serial);
        }
        let tmpl =
            super::subpolicy_tests::tmpl(AF_INET, IPPROTO_ESP, XFRM_MODE_TUNNEL, &[], &O2, 1);
        let info = UserpolicyInfo {
            sel: Selector {
                family: AF_INET,
                ..Default::default()
            },
            dir: XFRM_POLICY_OUT,
            ..Default::default()
        };
        let pol = XfrmPolicy::new(&info, &[tmpl], XFRM_POLICY_TYPE_MAIN, Mark::default(), 0);
        check!(
            n.policy_insert(XFRM_POLICY_OUT, &pol, true).is_ok(),
            "the policy"
        );
        let fl = Flow {
            family: AF_INET,
            daddr: x4(B),
            saddr: x4(A),
            ..Flow::default()
        };
        let xs = resolve_for_test(&n, &fl).map_err(|_| "an SA for the packet")?;
        check!(
            xs.len() == 1 && xs[0].serial == serials[0],
            "the SA from the route's source"
        );
        Ok(())
    });
    crate::route::remove_namespace(super::tests::NS_BASE + 0x91);
    r
}
kernel_test_in!(
    "net/ipsec",
    smoke_xfrm_tunnel_without_a_source_goes_by_the_route
);

/// An address of `family` that shares its first bits with many others.
fn near(n: &mut Numbers, family: u16) -> XAddr {
    let mut a = XAddr::default();
    let last = if family == AF_INET { 3 } else { 15 };
    for at in [0, last / 3, last / 3 * 2] {
        a[at] = (n.below(4) as u8) << 6;
    }
    a[last] = n.below(4) as u8;
    a
}

fn some_policy(n: &mut Numbers) -> (u8, Arc<XfrmPolicy>) {
    let family = if n.below(3) == 0 { AF_INET6 } else { AF_INET };
    let step = if family == AF_INET { 8 } else { 32 };
    let port = n.below(3) == 0;
    let info = UserpolicyInfo {
        sel: Selector {
            daddr: near(n, family),
            saddr: near(n, family),
            dport: n.below(2) as u16,
            dport_mask: if port { 0xffff } else { 0 },
            family,
            prefixlen_d: n.below(5) as u8 * step,
            prefixlen_s: n.below(5) as u8 * step,
            ..Selector::default()
        },
        priority: n.below(4) as u32,
        dir: n.below(3) as u8,
        ..UserpolicyInfo::default()
    };
    let m = n.below(2) as u32;
    let mark = Mark {
        v: n.below(2) as u32 & m,
        m,
    };
    let ptype = if n.below(4) == 0 {
        XFRM_POLICY_TYPE_SUB
    } else {
        XFRM_POLICY_TYPE_MAIN
    };
    let pol = XfrmPolicy::new(&info, &[], ptype, mark, n.below(2) as u32);
    if n.below(12) == 0 {
        *pol.xdo.lock() = Some(DevOffload {
            // No device has it.
            dev: DevUid::from_raw(u32::MAX - 1),
            net_ns_id: 0,
            dir: info.dir,
            ty: XFRM_DEV_OFFLOAD_PACKET,
            flags: 0,
            handle: 0,
        });
    }
    (info.dir, pol)
}

/// What comes first in a lookup.
fn order(pol: &XfrmPolicy) -> (u64, u64) {
    if pol.packet_offload() {
        (0, u64::MAX - pol.insert_pos())
    } else {
        (1 + u64::from(pol.priority), pol.insert_pos())
    }
}

/// The policy for a packet, the one with an index and the one with a selector
/// are those that reading the whole SPD gives, among many policies with
/// prefixes within each other: as they come, replace each other, go, and with
/// other thresholds for which of them are hashed.
fn smoke_xfrm_policies_are_found_as_in_a_list() -> TestResult {
    in_ns(0x92, |ns| {
        let n = super::net(ns);
        let mut numbers = Numbers(0x5350_4431);
        let mut list: Vec<(u8, Arc<XfrmPolicy>)> = Vec::new();
        for round in 0..4 {
            for _ in 0..200 {
                let (dir, pol) = some_policy(&mut numbers);
                let same = list.iter().position(|(d, p)| {
                    *d == dir
                        && p.ptype == pol.ptype
                        && p.if_id == pol.if_id
                        && p.sel == pol.sel
                        && p.mark == pol.mark
                });
                if let Some(at) = same {
                    check!(
                        matches!(n.policy_insert(dir, &pol, true), Err(EEXIST)),
                        "one like it is there"
                    );
                    let (_, old) = list.remove(at);
                    let index = old.index();
                    let replaced = n.policy_insert(dir, &pol, false);
                    check!(
                        matches!(replaced, Ok(Some(ref o)) if Arc::ptr_eq(o, &old)),
                        "it takes the place of the one like it"
                    );
                    check!(pol.index() == index, "and its index");
                } else {
                    check!(
                        matches!(n.policy_insert(dir, &pol, true), Ok(None)),
                        "a new policy"
                    );
                }
                list.push((dir, pol));
            }
            compare_policies(&n, &list, &mut numbers)?;
            for _ in 0..100 {
                let at = numbers.below(list.len() as u64) as usize;
                let (dir, old) = list[at].clone();
                if numbers.below(2) == 0 {
                    let new = old.with_tmpls(Vec::new());
                    check!(n.policy_replace(dir, &old, &new).is_ok(), "a copy goes in");
                    check!(n.policy_replace(dir, &old, &new).is_err(), "once");
                    list[at].1 = new;
                } else {
                    check!(n.policy_delete(dir, &old), "a policy goes");
                    check!(!n.policy_delete(dir, &old), "and only once");
                    list.remove(at);
                }
            }
            compare_policies(&n, &list, &mut numbers)?;
            let thresholds = [
                [(16, 8), (64, 32)],
                [(0, 32), (0, 128)],
                [(0, 0), (0, 0)],
                [(32, 32), (128, 128)],
            ][round];
            n.spd.lock().pols.set_thresholds(thresholds);
            compare_policies(&n, &list, &mut numbers)?;
        }
        let subs = |(_, p): &&(u8, Arc<XfrmPolicy>)| p.ptype == XFRM_POLICY_TYPE_SUB;
        check!(
            n.policy_flush(XFRM_POLICY_TYPE_SUB) == list.iter().filter(subs).count(),
            "all of one type go"
        );
        list.retain(|(_, p)| p.ptype != XFRM_POLICY_TYPE_SUB);
        compare_policies(&n, &list, &mut numbers)
    })
}
kernel_test_in!("net/ipsec", smoke_xfrm_policies_are_found_as_in_a_list);

/// Ask `n` for policies in every way, and `list` for the same.
fn compare_policies(
    n: &super::NetXfrm,
    list: &[(u8, Arc<XfrmPolicy>)],
    numbers: &mut Numbers,
) -> Result<(), &'static str> {
    let mut sorted: Vec<_> = list
        .iter()
        .map(|(d, p)| (*d, order(p), p.index()))
        .collect();
    sorted.sort_unstable();
    let all = n.policies();
    check!(
        all.iter()
            .map(|(d, p)| (*d, order(p), p.index()))
            .eq(sorted.iter().copied()),
        "all policies, in order"
    );
    let count = n.spd.lock().pols.count();
    for (dir, count) in (0u8..).zip(count) {
        check!(
            count == list.iter().filter(|(d, _)| *d == dir).count(),
            "how many there are for a direction"
        );
    }
    for (dir, p) in list.iter().step_by(5) {
        let found = n.policy_byid(&p.mark, p.if_id, p.ptype, *dir, p.index(), false);
        check!(found.is_ok_and(|f| Arc::ptr_eq(&f, p)), "by index");
        let found = n.policy_bysel(&p.mark, p.if_id, p.ptype, *dir, &p.sel, false);
        check!(found.is_ok_and(|f| Arc::ptr_eq(&f, p)), "by selector");
    }
    let mut hits = 0;
    for _ in 0..300 {
        let family = if numbers.below(3) == 0 {
            AF_INET6
        } else {
            AF_INET
        };
        let fl = Flow {
            family,
            daddr: near(numbers, family),
            saddr: near(numbers, family),
            dport: numbers.below(2) as u16,
            mark: numbers.below(2) as u32,
            ..Flow::default()
        };
        let (dir, if_id) = (numbers.below(3) as u8, numbers.below(2) as u32);
        for ptype in [XFRM_POLICY_TYPE_MAIN, XFRM_POLICY_TYPE_SUB] {
            let want = list
                .iter()
                .filter(|(d, p)| *d == dir && p.matches(&fl, family, ptype, if_id))
                .min_by_key(|(_, p)| order(p))
                .map(|(_, p)| p.index());
            let found = n.policy_lookup_bytype(ptype, dir, &fl, family, if_id);
            check!(found.map(|p| p.index()) == want, "for a packet");
            hits += usize::from(want.is_some());
        }
    }
    check!(hits > 50, "many packets have a policy");
    Ok(())
}
