// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md (`net/ipv4/ip_options.c`).

//! The options of an IPv4 header (RFC 791, 3.1): what a host or a router writes into those of
//! a packet that comes in (`__ip_options_compile`), what a router adds when it passes the
//! packet on (`ip_forward_options`), and those that an answer has for them
//! (`__ip_options_echo`, `ip_options_build`), as in Linux v7.4. Where the source route leads is
//! [`crate::ip_srr`]'s, and what a socket sends is [`sent`]'s.

use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::iface;

mod sent;
pub use sent::IpOptions;

pub(crate) const IPOPT_END: u8 = 0;
pub(crate) const IPOPT_NOOP: u8 = 1;
const IPOPT_RR: u8 = 7;
const IPOPT_TIMESTAMP: u8 = 68;
const IPOPT_LSRR: u8 = 131;
const IPOPT_CIPSO: u8 = 134;
const IPOPT_SSRR: u8 = 137;
const IPOPT_RA: u8 = 148;

/// Times alone, times with addresses, and times of the hosts that the sender names.
const TS_TSONLY: u8 = 0;
const TS_TSANDADDR: u8 = 1;
const TS_PRESPEC: u8 = 3;

/// Where the options begin.
pub(crate) const OPTIONS: usize = 20;
/// `MAX_IPOPTLEN`.
pub const MAX_LEN: usize = 40;

/// `inet_current_timestamp`: the milliseconds since midnight, as the network has them.
pub(crate) fn current_timestamp() -> [u8; 4] {
    const DAY_MS: i64 = 86_400_000;
    let now = crate::sock_tstamp::now_real_ns() / 1_000_000;
    (now.rem_euclid(DAY_MS) as u32).to_be_bytes()
}

/// `inet_addr_type` with RTN_UNICAST: `ip` is of another host.
fn is_of_another(net_ns_id: u64, ip: [u8; 4]) -> bool {
    ip != [0; 4]
        && !crate::ip_local::is_multicast(ip)
        && !iface::is_local_addr_in(net_ns_id, ip)
        && !iface::is_broadcast_in(net_ns_id, ip)
}

/// The options in the header that `packet` begins with.
pub fn of(packet: &[u8]) -> &[u8] {
    packet.get(OPTIONS..header_len(packet)).unwrap_or_default()
}

/// The length of the header that `packet` begins with, which it has whole.
pub(crate) fn header_len(packet: &[u8]) -> usize {
    let len = usize::from(packet.first().copied().unwrap_or(0) & 0x0f) * 4;
    len.min(packet.len())
}

/// What `struct ip_options` says of the options of a packet that came in, for its way on.
/// The places count from the start of the header.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Compiled {
    /// Where the source route is, and whether it is a strict one.
    pub(crate) srr: Option<(usize, bool)>,
    /// Where the record of the route is, if the address there is to be that which the packet
    /// leaves by.
    rr: Option<usize>,
    /// The same of the timestamps.
    ts: Option<usize>,
    /// Routers are to look at the packet.
    pub(crate) router_alert: bool,
    pub(crate) changed: bool,
}

/// `__ip_options_compile`: look at the options of `header`, which is as long as it says, and
/// write into them that the packet was here at `now`, at the address that `here` gives. If
/// they are wrong, where.
pub(crate) fn compile(
    net_ns_id: u64,
    header: &mut [u8],
    now: [u8; 4],
    here: impl Fn() -> [u8; 4],
) -> Result<Compiled, u8> {
    let end = header.len();
    let mut found = Compiled::default();
    let (mut has_rr, mut has_ts, mut has_cipso) = (false, false, false);
    let mut at = OPTIONS;
    while at < end {
        let kind = header[at];
        match kind {
            IPOPT_END => {
                let rest = &mut header[at..];
                found.changed |= rest.iter().any(|b| *b != IPOPT_END);
                rest.fill(IPOPT_END);
                break;
            }
            IPOPT_NOOP => {
                at += 1;
                continue;
            }
            _ => {}
        }
        // The header has 60 bytes at most.
        let wrong = |byte: usize| Err((at + byte) as u8);
        let len = header.get(at + 1).map_or(0, |len| usize::from(*len));
        if len < 2 || at + len > end {
            return wrong(0);
        }
        let option = &mut header[at..at + len];
        match kind {
            IPOPT_SSRR | IPOPT_LSRR => {
                if len < 3 {
                    return wrong(1);
                }
                if option[2] < 4 {
                    return wrong(2);
                }
                // RFC 1812, 5.2.4.1: there is one at most.
                if found.srr.is_some() {
                    return wrong(0);
                }
                found.srr = Some((at, kind == IPOPT_SSRR));
            }
            IPOPT_RR => {
                if has_rr {
                    return wrong(0);
                }
                if len < 3 {
                    return wrong(1);
                }
                let slot = usize::from(option[2]);
                if slot < 4 {
                    return wrong(2);
                }
                if slot <= len {
                    if slot + 3 > len {
                        return wrong(2);
                    }
                    option[slot - 1..slot + 3].copy_from_slice(&here());
                    option[2] += 4;
                    found.changed = true;
                    found.rr = Some(at);
                }
                has_rr = true;
            }
            IPOPT_TIMESTAMP => {
                if has_ts {
                    return wrong(0);
                }
                if len < 4 {
                    return wrong(1);
                }
                let slot = usize::from(option[2]);
                if slot < 5 {
                    return wrong(2);
                }
                let flag = option[3] & 0x0f;
                if slot <= len {
                    let size = match flag {
                        TS_TSANDADDR | TS_PRESPEC => 8,
                        _ => 4,
                    };
                    if slot + size - 1 > len {
                        return wrong(2);
                    }
                    let named = option.get(slot - 1..slot + 3).unwrap_or_default();
                    let time_at = match flag {
                        TS_TSONLY => Some(slot - 1),
                        TS_TSANDADDR => {
                            option[slot - 1..slot + 3].copy_from_slice(&here());
                            found.ts = Some(at);
                            Some(slot + 3)
                        }
                        TS_PRESPEC => {
                            let named = named.try_into().unwrap_or_default();
                            (!is_of_another(net_ns_id, named)).then_some(slot + 3)
                        }
                        _ => None,
                    };
                    if let Some(time_at) = time_at {
                        option[time_at..time_at + 4].copy_from_slice(&now);
                        option[2] += size as u8;
                        found.changed = true;
                    }
                } else if flag != TS_PRESPEC {
                    // How many hosts had no room.
                    let overflow = option[3] >> 4;
                    if overflow == 15 {
                        return wrong(3);
                    }
                    option[3] = flag | ((overflow + 1) << 4);
                    found.changed = true;
                }
                has_ts = true;
            }
            IPOPT_RA => {
                if len < 4 {
                    return wrong(1);
                }
                found.router_alert |= option[2..4] == [0, 0];
            }
            IPOPT_CIPSO => {
                if has_cipso {
                    return wrong(0);
                }
                if let Err(byte) = cipso_validate(option) {
                    return wrong(byte);
                }
                has_cipso = true;
            }
            _ => {}
        }
        at += len;
    }
    Ok(found)
}

/// `cipso_v4_validate` of a kernel without NetLabel: which byte of the label is wrong.
fn cipso_validate(option: &[u8]) -> Result<(), usize> {
    if option.len() < 8 {
        return Err(1);
    }
    if option[2..6] == [0; 4] {
        return Err(2);
    }
    let mut at = 6;
    while at < option.len() {
        let Some(tag) = option.get(at + 1).map(|tag| usize::from(*tag)) else {
            return Err(at);
        };
        if tag == 0 || tag > option.len() - at {
            return Err(at + 1);
        }
        at += tag;
    }
    Ok(())
}

/// `ip_forward_options`: `packet`, whose checksum is made anew afterwards, leaves by `own`,
/// which its record of the route is to have. Of the timestamps that is so if the packet
/// goes on by its source route, as `routed` says.
pub(crate) fn go_on(packet: &mut [u8], options: Compiled, routed: bool, own: [u8; 4]) {
    let mut write = |option: usize, back: usize| {
        let slot = packet
            .get(option + 2)
            .map(|slot| option + usize::from(*slot));
        let slot = slot.and_then(|slot| slot.checked_sub(back));
        if let Some(place) = slot.and_then(|slot| packet.get_mut(slot..slot + 4)) {
            place.copy_from_slice(&own);
        }
    };
    if let Some(rr) = options.rr {
        write(rr, 5);
    }
    if let Some(ts) = options.ts.filter(|_| routed) {
        write(ts, 9);
    }
}

/// The options of a packet that came in, as its receiver sees them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RxOptions {
    /// Who sent it.
    src: [u8; 4],
    len: u8,
    data: [u8; MAX_LEN],
}

impl Default for RxOptions {
    fn default() -> Self {
        Self {
            src: [0; 4],
            len: 0,
            data: [0; MAX_LEN],
        }
    }
}

impl RxOptions {
    /// Those of a packet from `src`: `options` as they are in its header.
    pub fn new(src: [u8; 4], options: &[u8]) -> Self {
        let mut own = Self {
            src,
            ..Self::default()
        };
        if let Some(place) = own.data.get_mut(..options.len()) {
            place.copy_from_slice(options);
            own.len = options.len() as u8;
        }
        own
    }

    /// IP_RECVOPTS (`ip_cmsg_recv_opts`): the options as they are.
    pub fn raw(&self) -> &[u8] {
        &self.data[..usize::from(self.len)]
    }

    /// Those of a datagram that this host sends itself from `src` with the options `sent`, for
    /// the address beside them in the end: the packet also comes in here, at `here`.
    pub fn looped(
        net_ns_id: u64,
        sent: Option<&(Arc<IpOptions>, [u8; 4])>,
        src: [u8; 4],
        here: [u8; 4],
    ) -> Self {
        let Some((options, destination)) = sent else {
            return Self::default();
        };
        let mut header = [0; OPTIONS];
        header[12..16].copy_from_slice(&src);
        let mut header = options.insert(&header, 0, *destination);
        // What a socket sends was looked at when it was set.
        let _ = compile(net_ns_id, &mut header, current_timestamp(), || here);
        Self::new(src, header.get(OPTIONS..).unwrap_or_default())
    }

    /// Those that the answer has.
    pub(crate) fn echo(&self, net_ns_id: u64) -> Option<Echo> {
        echo(net_ns_id, self.src, self.raw())
    }

    /// IP_RETOPTS (`ip_cmsg_recv_retopts`): what a program sets as IP_OPTIONS to answer;
    /// `None` where it cannot.
    pub fn to_answer(&self, net_ns_id: u64) -> Option<Vec<u8>> {
        self.echo(net_ns_id).map(|echo| echo.undo())
    }
}

/// The options of an answer. The places count from the first of them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Echo {
    data: Vec<u8>,
    /// The first hop of the way back, and where the others are.
    srr: Option<([u8; 4], usize)>,
    /// Where the record of the route is, if it has room for the address of this host.
    rr: Option<usize>,
    ts: Option<Stamp>,
}

/// Where the timestamps of an answer are, and what this host is to write there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Stamp {
    at: usize,
    address: bool,
    time: bool,
}

/// `__ip_options_echo`: the options of the answer to a packet from `src` with `options`, for
/// which [`compile`] was run. `None` where there can be no answer.
pub(crate) fn echo(net_ns_id: u64, src: [u8; 4], options: &[u8]) -> Option<Echo> {
    let mut answer = Echo::default();
    let end = options.len();
    let [mut rr, mut ts, mut srr, mut cipso] = [None::<&[u8]>; 4];
    let mut at = 0;
    while at < end && options[at] != IPOPT_END {
        if options[at] == IPOPT_NOOP {
            at += 1;
            continue;
        }
        let len = options.get(at + 1).map_or(0, |len| usize::from(*len));
        if len < 2 || at + len > end {
            break;
        }
        let option = &options[at..at + len];
        match (option[0], len) {
            (IPOPT_RR, 3..) if option[2] >= 4 => rr = Some(option),
            (IPOPT_TIMESTAMP, 4..) if option[2] >= 5 => ts = Some(option),
            (IPOPT_LSRR | IPOPT_SSRR, 3..) if option[2] >= 4 => srr = Some(option),
            (IPOPT_CIPSO, _) => cipso = Some(option),
            _ => {}
        }
        at += len;
    }
    let data = &mut answer.data;
    if let Some(option) = rr {
        let slot = usize::from(option[2]);
        data.extend_from_slice(option);
        if slot <= option.len() {
            if slot + 3 > option.len() {
                return None;
            }
            data[2] += 4;
            answer.rr = Some(0);
        }
    }
    if let Some(option) = ts {
        let at = data.len();
        data.extend_from_slice(option);
        let (slot, len, flag) = (usize::from(option[2]), option.len(), option[3] & 0x0f);
        let mut stamp = Stamp {
            at,
            address: false,
            time: false,
        };
        let mut next = slot;
        if slot <= len {
            match flag {
                TS_TSONLY | TS_TSANDADDR => {
                    stamp.address = flag == TS_TSANDADDR;
                    stamp.time = true;
                    let size = if stamp.address { 8 } else { 4 };
                    if slot + size - 1 > len {
                        return None;
                    }
                    next += size;
                }
                TS_PRESPEC if slot + 7 <= len => {
                    let named = option[slot - 1..slot + 3].try_into().unwrap_or_default();
                    if !is_of_another(net_ns_id, named) {
                        stamp.time = true;
                        next += 8;
                    }
                }
                TS_PRESPEC if slot + 3 > len => return None,
                _ => {}
            }
        }
        data[at + 2] = next as u8;
        answer.ts = Some(stamp);
    }
    if let Some(option) = srr {
        let at = data.len();
        // The hops up to here, the last of them first.
        let mut slot = usize::from(option[2]).min(option.len() + 1) - 4;
        let mut back: Vec<[u8; 4]> = Vec::new();
        while slot > 3 {
            back.push(option[slot - 1..slot + 3].try_into().unwrap_or_default());
            slot -= 4;
        }
        // "RFC1812 requires to fix illegal source routes": the sender is not its own hop.
        if back.last() == Some(&src) {
            back.pop();
        }
        if let Some((first, others)) = back.split_first() {
            data.extend_from_slice(&[option[0], (3 + back.len() * 4) as u8, 4]);
            others.iter().for_each(|hop| data.extend_from_slice(hop));
            // Who asked is the last hop ([`Echo::build`]).
            data.extend_from_slice(&[0; 4]);
            answer.srr = Some((*first, at));
        }
    }
    if let Some(option) = cipso {
        data.extend_from_slice(option);
    }
    data.resize(data.len().next_multiple_of(4), IPOPT_END);
    (data.len() <= MAX_LEN).then_some(answer)
}

impl Echo {
    pub(crate) fn len(&self) -> usize {
        self.data.len()
    }

    /// Where the answer goes first, if it has a source route.
    pub(crate) fn first_hop(&self) -> Option<[u8; 4]> {
        self.srr.map(|(first, _)| first)
    }

    /// `ip_options_build`: the options as they leave at `now` from the address `own` to `to`.
    fn build(&self, own: [u8; 4], to: [u8; 4], now: [u8; 4]) -> Vec<u8> {
        let mut data = self.data.clone();
        let mut write = |option: usize, back: usize, what: [u8; 4]| {
            let slot = (option + usize::from(data[option + 2])).checked_sub(back);
            if let Some(place) = slot.and_then(|slot| data.get_mut(slot..slot + 4)) {
                place.copy_from_slice(&what);
            }
        };
        if let Some(rr) = self.rr {
            write(rr, 5, own);
        }
        if let Some(ts) = self.ts {
            if ts.address {
                write(ts.at, 9, own);
            }
            if ts.time {
                write(ts.at, 5, now);
            }
        }
        if let Some((_, at)) = self.srr {
            let end = at + usize::from(data[at + 1]);
            data[end - 4..end].copy_from_slice(&to);
        }
        data
    }

    /// Put the options behind the 20 bytes of `header`, which has the room for them and no
    /// more, of an answer from `own` to `to`, with the checksum of all.
    pub(crate) fn write(&self, header: &mut [u8], own: [u8; 4], to: [u8; 4]) {
        if self.len() > 0 {
            header[0] = 0x40 | (header.len() / 4) as u8;
            header[OPTIONS..].copy_from_slice(&self.build(own, to, current_timestamp()));
        }
        header[10..12].fill(0);
        let sum = crate::pkt::ip_checksum(header);
        header[10..12].copy_from_slice(&sum.to_be_bytes());
    }

    /// `ip_options_undo`: the options as a program that wants to answer sets them
    /// (IP_RETOPTS).
    pub(crate) fn undo(&self) -> Vec<u8> {
        let mut data = self.data.clone();
        if let Some((first, at)) = self.srr {
            let end = at + usize::from(data[at + 1]);
            data.copy_within(at + 3..end - 4, at + 7);
            data[at + 3..at + 7].copy_from_slice(&first);
        }
        // The last word that the option `at` has got.
        let clear = |data: &mut [u8], at: usize| {
            data[at + 2] -= 4;
            let slot = at + usize::from(data[at + 2]) - 1;
            data[slot..slot + 4].fill(0);
        };
        if let Some(rr) = self.rr {
            clear(&mut data, rr);
        }
        if let Some(ts) = self.ts {
            if ts.time {
                clear(&mut data, ts.at);
                // Of a host that the sender names, the address stays.
                if data[ts.at + 3] & 0x0f == TS_PRESPEC {
                    data[ts.at + 2] -= 4;
                }
            }
            if ts.address {
                clear(&mut data, ts.at);
            }
        }
        data
    }
}
