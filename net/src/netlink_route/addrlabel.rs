// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The labels of IPv6 addresses (net/ipv6/addrlabel.c of v6.17, RFC 6724 §2.1):
//! RTM_NEWADDRLABEL, RTM_DELADDRLABEL and RTM_GETADDRLABEL, and the label that the
//! choice of a source asks for (`ip addrlabel`).
//!
//! An entry may be for one device alone. As on Linux it stays when that device goes,
//! and ends with its namespace. How many a namespace has is bounded by the memory cgroup
//! of whoever adds them. A lookup takes as many steps as there are lengths of prefixes,
//! however many entries there are.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use narf_lib::sync::SharedRegistryLock;

use super::dump::{
    nlmsg_parse, ExtAck, Pol, Policy, Tb, NL_VALIDATE_DEPRECATED_STRICT, NL_VALIDATE_LIBERAL,
};
use super::{devices, frame_message, push_rtattr, AF_INET6, EEXIST, EINVAL, ESRCH, NLMSG_HDRLEN};
use crate::ipv6::addrs::{prefix_of, LOOPBACK};
use crate::obj_memory::ObjMemory;

pub(super) const RTM_NEWADDRLABEL: u16 = 72;
pub(super) const RTM_DELADDRLABEL: u16 = 73;

const ENOMEM: i32 = narf_lib::errno::ENOMEM as i32;

/// `sizeof(struct ifaddrlblmsg)`.
const IFADDRLBLMSG_LEN: usize = 12;
const IFAL_ADDRESS: u16 = 1;
const IFAL_LABEL: u16 = 2;

/// `ifal_policy`.
const IFAL_POLICY: Policy = Policy {
    maxtype: 2, // IFAL_MAX
    strict_start: 0,
    entry: |ty| match ty {
        IFAL_ADDRESS => Pol::Unspec(16),
        IFAL_LABEL => Pol::Unspec(4),
        _ => Pol::Unspec(0),
    },
};

/// `IPV6_ADDR_LABEL_DEFAULT`: no entry has the address.
const NO_LABEL: u32 = u32::MAX;

/// Those of `IPV6_ADDR_*` that an entry can be for alone.
const IPV6_ADDR_LOOPBACK: u32 = 0x10;
const IPV6_ADDR_COMPATV4: u32 = 0x80;
const IPV6_ADDR_MAPPED: u32 = 0x1000;

/// `ipv6_addr_type`, as far as `ip6addrlbl_alloc`, `ipv6_addr_label` and
/// `ipv6_saddr_preferred` ask for it: 0 for an address without a type of its own.
pub(crate) fn special_type(addr: &[u8; 16]) -> u32 {
    if *addr == LOOPBACK {
        IPV6_ADDR_LOOPBACK
    } else if addr[..12] == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff] {
        IPV6_ADDR_MAPPED
    } else if addr[..12] == [0; 12] && addr[12..] != [0; 4] {
        IPV6_ADDR_COMPATV4
    } else {
        0
    }
}

/// `ip6addrlbl_alloc`: the type that an address must have for the entry of
/// `prefix/len`, 0 for any. EINVAL for a part of the addresses that stand for IPv4 ones.
fn type_of_entry(prefix: &[u8; 16], len: u8) -> Result<u32, i32> {
    match special_type(prefix) {
        IPV6_ADDR_MAPPED if len > 96 => Err(EINVAL),
        kind @ (IPV6_ADDR_MAPPED | IPV6_ADDR_COMPATV4) if len == 96 => Ok(kind),
        IPV6_ADDR_LOOPBACK if len == 128 => Ok(IPV6_ADDR_LOOPBACK),
        _ => Ok(0),
    }
}

/// Where an entry is in the list of its namespace (`__ip6addrlbl_add`): the longest
/// prefixes first, of one length those for a device alone in the order in which they
/// came, and then the others, the newest first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Place {
    /// 128 less the length of the prefix.
    host_bits: u8,
    for_every_device: bool,
    number: i64,
}

/// `struct ip6addrlbl_entry`.
#[derive(Debug)]
struct Entry {
    /// `prefix`, `prefixlen` and `ifindex`, 0 for every device.
    prefix: [u8; 16],
    len: u8,
    ifindex: u32,
    /// `addrtype`.
    kind: u32,
    label: u32,
    _memory: ObjMemory,
}

/// What an entry takes, in the list and by its prefix.
const ENTRY_MEMORY: usize = size_of::<(Place, Entry)>() + size_of::<ByPrefix>();

/// An entry's `host_bits`, `prefix`, `ifindex` and `number`. For a prefix that was added
/// more than once the newest is first.
type ByPrefix = (u8, [u8; 16], u32, i64);

/// `net->ipv6.ip6addrlbl_table`.
#[derive(Debug, Default)]
struct Table {
    /// How often an entry was added.
    seq: u32,
    list: BTreeMap<Place, Entry>,
    prefixes: BTreeSet<ByPrefix>,
}

/// `ip6addrlbl_init_table`, in the order that `ip6addrlbl_net_init` brings it to.
static DEFAULTS: [([u8; 16], u8, u32); 10] = {
    /// The prefix that begins with the words `a` and `b` and goes on with zeros.
    const fn of(a: u16, b: u16, len: u8, label: u32) -> ([u8; 16], u8, u32) {
        let prefix = core::net::Ipv6Addr::new(a, b, 0, 0, 0, 0, 0, 0);
        (prefix.octets(), len, label)
    }
    let v4_mapped = core::net::Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0, 0);
    [
        (LOOPBACK, 128, 0),
        of(0, 0, 96, 3), // ::/96
        (v4_mapped.octets(), 96, 4),
        of(0x2001, 0, 32, 6),      // 2001::/32
        of(0x2001, 0x0010, 28, 7), // 2001:10::/28
        of(0x3ffe, 0, 16, 12),     // 3ffe::/16
        of(0x2002, 0, 16, 2),      // 2002::/16
        of(0xfec0, 0, 10, 11),     // fec0::/10
        of(0xfc00, 0, 7, 5),       // fc00::/7
        of(0, 0, 0, 1),            // ::/0
    ]
};

impl Table {
    /// `ip6addrlbl_net_init`.
    fn with_defaults() -> Self {
        let mut table = Self::default();
        for (prefix, len, label) in DEFAULTS.iter().rev() {
            let entry = Entry {
                prefix: *prefix,
                len: *len,
                ifindex: 0,
                kind: type_of_entry(prefix, *len).unwrap_or(0),
                label: *label,
                _memory: ObjMemory::default(),
            };
            let _ = table.add(entry, false);
        }
        table
    }

    /// The first entry of exactly this prefix and device in the list.
    fn find(&self, host_bits: u8, prefix: &[u8; 16], ifindex: u32) -> Option<Place> {
        let (first, last) = (i64::MIN, i64::MAX);
        let range = (host_bits, *prefix, ifindex, first)..=(host_bits, *prefix, ifindex, last);
        let (.., number) = *self.prefixes.range(range).next()?;
        Some(Place {
            host_bits,
            for_every_device: ifindex == 0,
            number,
        })
    }

    /// `__ip6addrlbl_add`. Of the entries of one length for every device Linux compares
    /// a new one with the newest alone. EEXIST for one that is there, unless `replace`.
    /// Returns the entry whose place it takes.
    fn add(&mut self, entry: Entry, replace: bool) -> Result<Option<Entry>, i32> {
        let host_bits = 128 - entry.len;
        let place = |for_every_device: bool, number: i64| Place {
            host_bits,
            for_every_device,
            number,
        };
        let known = if entry.ifindex == 0 {
            let newest = self
                .list
                .range(place(true, i64::MIN)..=place(true, i64::MAX))
                .next();
            newest
                .filter(|(_, newest)| newest.prefix == entry.prefix)
                .map(|(place, _)| *place)
        } else {
            self.find(host_bits, &entry.prefix, entry.ifindex)
        };
        if known.is_some() && !replace {
            return Err(EEXIST);
        }
        self.seq = self.seq.wrapping_add(1);
        if let Some(place) = known {
            return Ok(self.list.insert(place, entry));
        }
        // Another for each that ever was: `seq` may start afresh, this does not.
        let last = |for_every_device: bool| {
            let range = place(for_every_device, i64::MIN)..=place(for_every_device, i64::MAX);
            let mut held = self.list.range(range);
            let found = if for_every_device {
                held.next()
            } else {
                held.next_back()
            };
            found.map_or(0, |(place, _)| place.number)
        };
        let number = match entry.ifindex {
            0 => last(true) - 1,
            _ => last(false) + 1,
        };
        self.prefixes
            .insert((host_bits, entry.prefix, entry.ifindex, number));
        self.list.insert(place(entry.ifindex == 0, number), entry);
        Ok(None)
    }

    /// `__ip6addrlbl_del`: take the first entry of this prefix and device away.
    fn del(&mut self, prefix: &[u8; 16], len: u8, ifindex: u32) -> Option<Entry> {
        let place = self.find(128 - len, prefix, ifindex)?;
        self.prefixes
            .remove(&(place.host_bits, *prefix, ifindex, place.number));
        self.list.remove(&place)
    }

    /// `__ipv6_addr_label`: the first entry in the list that has `addr`, whose type is
    /// `kind`, on the device `ifindex`.
    fn lookup(&self, addr: &[u8; 16], kind: u32, ifindex: u32) -> Option<&Entry> {
        let mut host_bits = 0;
        while host_bits <= 128 {
            let from = Place {
                host_bits,
                for_every_device: false,
                number: i64::MIN,
            };
            let (next, _) = self.list.range(from..).next()?;
            host_bits = next.host_bits;
            let prefix = prefix_of(addr, 128 - host_bits);
            let own = match ifindex {
                0 => None,
                own => self.find(host_bits, &prefix, own),
            };
            let every = self.find(host_bits, &prefix, 0);
            let mut places = own.into_iter().chain(every);
            let found = places.find_map(|place| {
                let entry = self.list.get(&place)?;
                (entry.kind == 0 || entry.kind == kind).then_some(entry)
            });
            if found.is_some() {
                return found;
            }
            host_bits += 1;
        }
        None
    }
}

/// The tables of the namespaces whose labels somebody has changed; the others have
/// [`DEFAULTS`]. Whoever changes one, every protection domain reads it: what is
/// allocated under this lock is shared.
static TABLES: SharedRegistryLock<BTreeMap<u64, Table>> = SharedRegistryLock::new(BTreeMap::new());

/// `ipv6_addr_label`: the label of the longest prefix that `addr` on the device `ifindex`
/// is in. A destination and a good source for it have the same (RFC 6724 §5).
pub(crate) fn label_of(net_ns_id: u64, addr: &[u8; 16], ifindex: u32) -> u32 {
    let kind = special_type(addr);
    let tables = TABLES.lock_without_shared_window();
    if let Some(table) = tables.get(&net_ns_id) {
        let entry = table.lookup(addr, kind, ifindex);
        return entry.map_or(NO_LABEL, |entry| entry.label);
    }
    drop(tables);
    default_of(addr, kind).map_or(NO_LABEL, |(_, _, label)| *label)
}

/// [`Table::lookup`] in [`DEFAULTS`].
fn default_of(addr: &[u8; 16], kind: u32) -> Option<&'static ([u8; 16], u8, u32)> {
    DEFAULTS.iter().find(|(prefix, len, _)| {
        prefix_of(addr, *len) == *prefix
            && type_of_entry(prefix, *len).is_ok_and(|only| only == 0 || only == kind)
    })
}

/// `ip6addrlbl_net_exit`: namespace `net_ns_id` ended.
pub(crate) fn remove_namespace(net_ns_id: u64) {
    let table = TABLES.lock().remove(&net_ns_id);
    // Freed without the lock.
    drop(table);
}

/// The bytes of attribute `kind`, whose length the policy has checked.
fn payload<'a>(req: &'a [u8], tb: &Tb, kind: u16) -> Option<&'a [u8]> {
    let (at, len) = tb[kind as usize]?;
    req.get(at..at + len)
}

fn header_word(req: &[u8], at: usize) -> u32 {
    let raw = req.get(NLMSG_HDRLEN + at..NLMSG_HDRLEN + at + 4);
    let raw = raw.and_then(|raw| raw.first_chunk::<4>());
    raw.map_or(0, |raw| u32::from_ne_bytes(*raw))
}

/// `ip6addrlbl_newdel`: RTM_NEWADDRLABEL, or RTM_DELADDRLABEL where not `add`. The
/// listeners of the namespace are not told, as on Linux.
pub(super) fn change(
    net_ns_id: u64,
    req: &[u8],
    add: bool,
    replace: bool,
    msg: &mut Option<&'static str>,
) -> Result<(), i32> {
    let mut extack = ExtAck::default();
    let hdrlen = IFADDRLBLMSG_LEN;
    let tb = nlmsg_parse(req, hdrlen, &IFAL_POLICY, NL_VALIDATE_LIBERAL, &mut extack)
        .inspect_err(|_| *msg = extack.msg)?;
    let len = req[NLMSG_HDRLEN + 2];
    if req[NLMSG_HDRLEN] != AF_INET6 || len > 128 {
        return Err(EINVAL);
    }
    let prefix = payload(req, &tb, IFAL_ADDRESS).and_then(|raw| raw.first_chunk::<16>());
    let prefix = prefix.ok_or(EINVAL)?;
    let label = payload(req, &tb, IFAL_LABEL).and_then(|raw| raw.first_chunk::<4>());
    let label = u32::from_ne_bytes(*label.ok_or(EINVAL)?);
    if label == NO_LABEL {
        return Err(EINVAL);
    }
    let ifindex = header_word(req, 4);
    let within = prefix_of(prefix, len);
    if !add {
        let gone = {
            let mut tables = TABLES.lock();
            let table = tables.entry(net_ns_id).or_insert_with(Table::with_defaults);
            table.del(&within, len, ifindex)
        };
        // Its memory is given back without the lock.
        return gone.map(drop).ok_or(ESRCH);
    }
    if ifindex != 0 && !devices::exists(net_ns_id, ifindex) {
        return Err(EINVAL);
    }
    let entry = Entry {
        prefix: within,
        len,
        ifindex,
        kind: type_of_entry(prefix, len)?,
        label,
        _memory: ObjMemory::take(ENTRY_MEMORY, ENOMEM)?,
    };
    let replaced = {
        let mut tables = TABLES.lock();
        let table = tables.entry(net_ns_id).or_insert_with(Table::with_defaults);
        table.add(entry, replace)
    };
    replaced.map(drop)
}

/// An entry as a message shows it.
#[derive(Clone, Copy, Debug)]
struct Shown {
    prefix: [u8; 16],
    len: u8,
    ifindex: u32,
    label: u32,
}

impl From<&Entry> for Shown {
    fn from(entry: &Entry) -> Self {
        Self {
            prefix: entry.prefix,
            len: entry.len,
            ifindex: entry.ifindex,
            label: entry.label,
        }
    }
}

/// `ip6addrlbl_fill`; `lseq` is the `seq` of the table.
fn fill(entry: &Shown, lseq: u32, seq: u32, flags: u16) -> Vec<u8> {
    // `ip6addrlbl_putmsg`.
    let mut body = alloc::vec![AF_INET6, 0, entry.len, 0];
    body.extend_from_slice(&entry.ifindex.to_ne_bytes());
    body.extend_from_slice(&lseq.to_ne_bytes());
    push_rtattr(&mut body, IFAL_ADDRESS, &entry.prefix);
    push_rtattr(&mut body, IFAL_LABEL, &entry.label.to_ne_bytes());
    frame_message(RTM_NEWADDRLABEL, flags, seq, 0, &body)
}

/// `ip6addrlbl_dump`: the messages of the next few entries behind `last`, or of the first
/// ones, each with its place.
pub(super) fn dumped(
    net_ns_id: u64,
    last: Option<Place>,
    seq: u32,
    flags: u16,
) -> Vec<(Place, Vec<u8>)> {
    const TAKEN: usize = 32;
    let next = |table: &Table| {
        use core::ops::Bound;
        let from = last.map_or(Bound::Unbounded, Bound::Excluded);
        let entries = table.list.range((from, Bound::Unbounded)).take(TAKEN);
        let entries = entries.map(|(place, entry)| (*place, Shown::from(entry)));
        (table.seq, entries.collect::<Vec<_>>())
    };
    let changed = TABLES.lock().get(&net_ns_id).map(next);
    let (lseq, entries) = changed.unwrap_or_else(|| next(&Table::with_defaults()));
    let message = |(place, entry)| (place, fill(&entry, lseq, seq, flags));
    entries.into_iter().map(message).collect()
}

/// `ip6addrlbl_get`: the entry that has the address of the request.
pub(super) fn get(
    net_ns_id: u64,
    req: &[u8],
    strict: bool,
    seq: u32,
    msg: &mut Option<&'static str>,
) -> Result<Vec<u8>, i32> {
    // `ip6addrlbl_valid_get_req`.
    if req.len() < NLMSG_HDRLEN + IFADDRLBLMSG_LEN {
        *msg = Some("ipv6: Invalid header for addrlabel get request");
        return Err(EINVAL);
    }
    let mut validate = NL_VALIDATE_LIBERAL;
    if strict {
        validate = NL_VALIDATE_DEPRECATED_STRICT;
        // `__ifal_reserved`, `ifal_flags` and `ifal_seq`.
        if req[NLMSG_HDRLEN + 1] != 0 || req[NLMSG_HDRLEN + 3] != 0 || header_word(req, 8) != 0 {
            *msg = Some("ipv6: Invalid values in header for addrlabel get request");
            return Err(EINVAL);
        }
    }
    let mut extack = ExtAck::default();
    let tb = nlmsg_parse(req, IFADDRLBLMSG_LEN, &IFAL_POLICY, validate, &mut extack)
        .inspect_err(|_| *msg = extack.msg)?;
    if strict && tb[IFAL_LABEL as usize].is_some() {
        *msg = Some("ipv6: Unsupported attribute in addrlabel get request");
        return Err(EINVAL);
    }
    if req[NLMSG_HDRLEN] != AF_INET6 || req[NLMSG_HDRLEN + 2] != 128 {
        return Err(EINVAL);
    }
    let ifindex = header_word(req, 4);
    if ifindex != 0 && !devices::exists(net_ns_id, ifindex) {
        return Err(EINVAL);
    }
    let addr = payload(req, &tb, IFAL_ADDRESS).and_then(|raw| raw.first_chunk::<16>());
    let addr = addr.ok_or(EINVAL)?;
    // `__ipv6_addr_label` is given all of `ipv6_addr_type` here: the entry for `::1`, and
    // that for addresses compatible with IPv4, whose type has other bits too, answer no
    // request.
    let kind = special_type(addr) & IPV6_ADDR_MAPPED;
    let found = |table: &Table| {
        let entry = table.lookup(addr, kind, ifindex).map(Shown::from);
        (table.seq, entry)
    };
    let changed = TABLES.lock().get(&net_ns_id).map(found);
    let (lseq, entry) = changed.unwrap_or_else(|| found(&Table::with_defaults()));
    let entry = entry.ok_or(ESRCH)?;
    Ok(fill(&entry, lseq, seq, 0))
}
