// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What a device tells the routers of its link: reports of the groups that it is in, of
//! those that it joins and leaves and of other sources there, and answers to queries, once
//! they are due (`igmp_ifc_timer_expire`, `igmp_gq_timer_expire`, `igmp_timer_expire`,
//! `igmp_send_report`, net/ipv4/igmp.c of v7.4).

use super::message::{old, REPORT_V1, REPORT_V2, REPORT_V3, V3_ROUTERS};
use super::{
    change, for_each_group, iface, ip_eth_mc_map, mcast, page, query, registered, Addr, Bound,
    Conf, Dev, NetIfaceSnapshot, Ordering, String, Then, Vec, ANY, AT_ONCE, DEVICES, NEVER,
    NEXT_NS, SOON,
};
use crate::ipv6::mld::Reports as AnyReports;
use crate::netfilter::Verdict;
use crate::pkt::{ETHERTYPE_IPV4, ETH_HDR_LEN};

type Reports = AnyReports<Addr>;

/// `IPPROTO_IGMP`.
pub(crate) const PROTOCOL: u8 = 2;

impl Dev {
    /// `igmp_send_report`: how `addr` is, now, in the version that the device speaks.
    pub(super) fn report(&mut self, addr: &Addr, mtu: u32, conf: &Conf, then: &mut Then) {
        let (v1, v2) = (self.is_v1(conf), self.is_v2(conf));
        let slot = self.groups.get_mut(addr);
        let Some(slot) = slot.filter(|_| !conf.is_silent(addr)) else {
            return;
        };
        if v1 || v2 {
            let kind = if v1 { REPORT_V1 } else { REPORT_V2 };
            then.send.push((*addr, old(kind, addr)));
            return;
        }
        let mut reports = Reports::new(mtu);
        let record = slot.group.filter.state().into();
        slot.group.filter.report(&mut reports, addr, record);
        reports.close();
        send_full(&mut reports, then);
    }

    /// `igmp_ifc_start_timer`, for `left` more reports.
    fn again_ns(&mut self, left: u8, conf: &Conf) -> u64 {
        if left == 0 {
            return NEVER;
        }
        let wait = self.random.below(self.interval_ns(conf));
        conf.now_ns.saturating_add(wait).saturating_add(SOON)
    }
}

/// How long a packet out of the device `name` may be. `None` where it has no IPv4.
#[inline(never)]
pub(super) fn mtu(net_ns_id: u64, name: &str) -> Option<u32> {
    registered(net_ns_id, name).map(|dev| dev.mtu)
}

/// The primary address of a device, but for one that is of this host alone.
fn address_of(dev: &NetIfaceSnapshot) -> Option<Addr> {
    let held = crate::ifaddr::held(&dev.name);
    let first = held.iter().find(|held| !held.secondary);
    let own = first.map_or(dev.ipv4, |held| held.address.addr.0);
    (own != ANY && own[0] != 127).then_some(own)
}

/// `inet_select_addr`, `igmpv3_get_srcaddr`: where a message from the device comes from: its
/// address, for versions 1 and 2 else that of another device, or none.
pub(super) fn source_of(net_ns_id: u64, dev: &NetIfaceSnapshot, old: bool) -> Addr {
    let others = || {
        let all = old.then(|| iface::snapshot_all_in(net_ns_id));
        all.and_then(|all| all.iter().find_map(address_of))
    };
    address_of(dev).or_else(others).unwrap_or(ANY)
}

/// `igmpv3_sendpack`, `igmp_send_report`: tell those on the link of the device about groups.
/// The Router Alert option has every router look at the message.
pub(super) fn send(net_ns_id: u64, name: &str, to: Addr, message: &[u8]) {
    const HEADER: usize = 24;
    const TC_PRIO_CONTROL: u32 = 7;
    let Some(dev) = iface::lookup_in(net_ns_id, name).filter(|dev| dev.link_up) else {
        return;
    };
    let Ok(total) = u16::try_from(HEADER + message.len()) else {
        return;
    };
    let source = source_of(net_ns_id, &dev, message[0] != REPORT_V3);
    let mut frame = alloc::vec![0; ETH_HDR_LEN + HEADER];
    let _ = crate::pkt::write_eth_header(&mut frame, ip_eth_mc_map(to), dev.mac, ETHERTYPE_IPV4);
    let header = &mut frame[ETH_HDR_LEN..];
    // Version 4 with one option, Internetwork Control.
    header[..2].copy_from_slice(&[0x46, 0xc0]);
    header[2..4].copy_from_slice(&total.to_be_bytes());
    // Without a number, as it is not to be fragmented; a TTL of 1.
    header[6..10].copy_from_slice(&[0x40, 0, 1, PROTOCOL]);
    header[12..16].copy_from_slice(&source);
    header[16..20].copy_from_slice(&to);
    header[20..].copy_from_slice(&[148, 4, 0, 0]);
    let sum = crate::pkt::ip_checksum(header);
    header[10..12].copy_from_slice(&sum.to_be_bytes());
    frame.extend_from_slice(message);
    let body = &mut frame[ETH_HDR_LEN + HEADER..];
    let sum = crate::pkt::ip_checksum(body);
    body[2..4].copy_from_slice(&sum.to_be_bytes());
    let verdict = crate::tcp_stack::nf_tx_filter_in(net_ns_id, name, &mut frame[ETH_HDR_LEN..]);
    if verdict != Verdict::Accept {
        return;
    }
    let info = iface::TxSkbInfo {
        priority: TC_PRIO_CONTROL,
        rx_queue: None,
        edt_ns: 0,
    };
    let _ = dev.xmit_meta_info(&frame, crate::TxMeta::plain(), info);
}

/// Reports for `reports` go to every router that knows version 3.
fn send_full(reports: &mut Reports, then: &mut Then) {
    let full = reports.take_full().into_iter();
    then.send.extend(full.map(|message| (V3_ROUTERS, message)));
}

/// Send reports of what `add` says of each group of the device that anybody is told of.
fn report_all(
    net_ns_id: u64,
    name: &str,
    mut reports: Reports,
    mut add: impl FnMut(&mut Dev, &Addr, &mut Reports),
) {
    for_each_group(net_ns_id, name, |dev, addr, conf, then| {
        if !conf.is_silent(addr) {
            add(dev, addr, &mut reports);
        }
        send_full(&mut reports, then);
    });
    reports.close();
    change(net_ns_id, name, |_, _, then| send_full(&mut reports, then));
}

/// `igmpv3_send_cr`: what has changed: the groups that the device has left, and then those
/// that it is in.
fn report_changes(net_ns_id: u64, name: &str, mut reports: Reports) {
    let mut last = None;
    loop {
        let next = change(net_ns_id, name, |dev, _, then| {
            let addrs = page(&dev.gone, last);
            for addr in &addrs {
                if let Some(gone) = dev.gone.get_mut(addr) {
                    gone.report_end(&mut reports, addr);
                }
            }
            send_full(&mut reports, then);
            addrs.last().copied()
        });
        last = next.flatten();
        if last.is_none() {
            break;
        }
    }
    change(net_ns_id, name, |dev, _, _| {
        dev.gone.retain(|_, gone| gone.is_untold());
    });
    report_all(net_ns_id, name, reports, |dev, addr, reports| {
        if let Some(slot) = dev.groups.get_mut(addr) {
            slot.group.filter.report_changes(reports, addr);
        }
    });
}

/// `igmpv3_send_report` for all groups: the answer to a general query.
fn report_state(net_ns_id: u64, name: &str, reports: Reports) {
    report_all(net_ns_id, name, reports, |dev, addr, reports| {
        if let Some(slot) = dev.groups.get_mut(addr) {
            let record = slot.group.filter.state().into();
            slot.group.filter.report(reports, addr, record);
        }
    });
}

/// `igmp_timer_expire`: the reports of single groups that are due at `now_ns`.
fn report_groups(net_ns_id: u64, name: &str, now_ns: u64, mtu: u32) {
    let mut last: Option<Addr> = None;
    loop {
        let next = change(net_ns_id, name, |dev, conf, then| {
            let interval_ns = dev.interval_ns(conf);
            let from = last.map_or(Bound::Unbounded, Bound::Excluded);
            let mut due = Vec::new();
            for (addr, slot) in dev.groups.range_mut((from, Bound::Unbounded)) {
                if slot.due_ns > now_ns {
                    dev.group_ns = dev.group_ns.min(slot.due_ns);
                    continue;
                }
                slot.due_ns = NEVER;
                let group = &mut *slot.group;
                group.unsolicited = group.unsolicited.saturating_sub(1);
                if group.unsolicited != 0 {
                    let wait = dev.random.below(interval_ns).saturating_add(SOON);
                    slot.due_ns = conf.now_ns.saturating_add(wait);
                    dev.group_ns = dev.group_ns.min(slot.due_ns);
                }
                group.reporter = true;
                due.push(*addr);
                if due.len() == AT_ONCE {
                    break;
                }
            }
            for addr in &due {
                dev.report(addr, mtu, conf, then);
            }
            due.last().copied().filter(|_| due.len() == AT_ONCE)
        });
        last = next.flatten();
        if last.is_none() {
            return;
        }
    }
}

/// What of the work of a device is due.
#[derive(Clone, Copy, Debug)]
struct Due {
    changes: bool,
    answer: bool,
    groups: bool,
}

/// The work of the device `name` that is due at `now_ns`.
pub(crate) fn run(net_ns_id: u64, name: &str, now_ns: u64) {
    query::process(net_ns_id, name);
    let Some(mtu) = mtu(net_ns_id, name) else {
        return;
    };
    let due = change(net_ns_id, name, |dev, conf, _| {
        let take = |at: &mut u64| {
            let due = *at <= now_ns;
            if due {
                *at = NEVER;
            }
            due
        };
        let due = Due {
            changes: take(&mut dev.changes_ns),
            answer: take(&mut dev.answer_ns),
            groups: take(&mut dev.group_ns),
        };
        if due.changes {
            dev.changes_left = dev.changes_left.saturating_sub(1);
            dev.changes_ns = dev.again_ns(dev.changes_left, conf);
        }
        due
    });
    let Some(due) = due else {
        return;
    };
    if due.changes {
        report_changes(net_ns_id, name, Reports::new(mtu));
    }
    if due.answer {
        report_state(net_ns_id, name, Reports::new(mtu));
    }
    if due.groups {
        report_groups(net_ns_id, name, now_ns, mtu);
    }
}

/// The work of all devices that is due: returns when the next is.
pub(crate) fn timer_pass(now_ns: u64) -> Option<u64> {
    if mcast::is_tested() {
        return None;
    }
    if NEXT_NS.load(Ordering::Acquire) <= now_ns {
        NEXT_NS.store(NEVER, Ordering::Release);
        let mut due = Vec::new();
        DEVICES.for_each(|devices| {
            for (name, dev) in devices.iter() {
                let next_ns = dev.next_ns();
                if next_ns <= now_ns {
                    due.push((dev.net_ns_id, String::from(name.as_str())));
                } else {
                    NEXT_NS.fetch_min(next_ns, Ordering::AcqRel);
                }
            }
        });
        for (net_ns_id, name) in &due {
            run(*net_ns_id, name, now_ns);
        }
    }
    let next_ns = NEXT_NS.load(Ordering::Acquire);
    (next_ns != NEVER).then_some(next_ns)
}
