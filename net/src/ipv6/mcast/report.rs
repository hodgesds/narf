// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What a device tells the routers of its link: reports of the groups that it is in, of
//! those that it joins and leaves and of other sources there, and answers to queries,
//! once they are due (`mld_ifc_work`, `mld_dad_work`, `mld_gq_work`, `mld_mca_work`,
//! net/ipv6/mcast.c of v6.17).

use super::{
    change, for_each_group, iface, is_tested, page, query, Bound, Conf, Dev, Ordering, String,
    Then, Vec, AT_ONCE, DEVICES, MAF_LAST_REPORTER, NEVER, NEXT_NS, SOON,
};
use crate::ipv6::mld::{v1_message, Reports, REPORT_V1, V2_ROUTERS};

impl Dev {
    /// `igmp6_join_group`: a report of version 1 now, and one more after a while, as the
    /// first may be lost.
    pub(super) fn report_v1(&mut self, addr: &[u8; 16], conf: &Conf, then: &mut Then) {
        then.send.push((*addr, v1_message(REPORT_V1, addr)));
        let wait = self.random.below(self.interval_ns(conf));
        let Some(slot) = self.groups.get_mut(addr) else {
            return;
        };
        if slot.due_ns == NEVER {
            slot.due_ns = conf.now_ns.saturating_add(wait);
        }
        slot.group.flags |= MAF_LAST_REPORTER;
        self.group_ns = self.group_ns.min(slot.due_ns);
    }

    /// When the next of a few reports is due (`mld_ifc_start_work`,
    /// `mld_dad_start_work`), for `left` of them.
    fn again_ns(&mut self, left: u8, conf: &Conf) -> u64 {
        if left == 0 {
            return NEVER;
        }
        let wait = self.random.below(self.interval_ns(conf));
        conf.now_ns.saturating_add(wait).saturating_add(SOON)
    }
}

/// How long a packet out of the device `name` may be.
#[inline(never)]
fn mtu(net_ns_id: u64, name: &str) -> Option<u32> {
    iface::lookup_in(net_ns_id, name).map(|dev| dev.mtu)
}

/// Reports for `reports` go to every router that knows version 2.
fn send_full(reports: &mut Reports, then: &mut Then) {
    let full = reports.take_full().into_iter();
    then.send.extend(full.map(|message| (V2_ROUTERS, message)));
}

/// Send reports of what `add` says of each group of the device.
fn report_all(
    net_ns_id: u64,
    name: &str,
    mut reports: Reports,
    mut add: impl FnMut(&mut Dev, &[u8; 16], &mut Reports),
) {
    for_each_group(net_ns_id, name, |dev, addr, _, then| {
        let known = dev.groups.get(addr).is_some_and(|slot| !slot.silent);
        if known {
            add(dev, addr, &mut reports);
        }
        send_full(&mut reports, then);
    });
    reports.close();
    change(net_ns_id, name, |_, _, then| send_full(&mut reports, then));
}

/// `mld_send_cr`: what has changed: the groups that the device has left, and then those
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

/// `mld_send_initial_cr`: every group, as if the device had just joined it.
fn report_first(net_ns_id: u64, name: &str, reports: Reports) {
    report_all(net_ns_id, name, reports, |dev, addr, reports| {
        if let Some(slot) = dev.groups.get_mut(addr) {
            let record = slot.group.filter.first_state();
            slot.group.filter.report(reports, addr, record);
        }
    });
}

/// `mld_send_report` for all groups: the answer to a general query.
fn report_state(net_ns_id: u64, name: &str, reports: Reports) {
    report_all(net_ns_id, name, reports, |dev, addr, reports| {
        if let Some(slot) = dev.groups.get_mut(addr) {
            let record = slot.group.filter.state().into();
            slot.group.filter.report(reports, addr, record);
        }
    });
}

/// `mld_mca_work`: the reports of single groups that are due at `now_ns`.
fn report_groups(net_ns_id: u64, name: &str, now_ns: u64, mtu: u32) {
    let mut last: Option<[u8; 16]> = None;
    loop {
        let next = change(net_ns_id, name, |dev, conf, then| {
            let v1 = dev.is_v1(conf);
            let from = last.map_or(Bound::Unbounded, Bound::Excluded);
            let mut reported = 0;
            let mut end = None;
            for (addr, slot) in dev.groups.range_mut((from, Bound::Unbounded)) {
                if slot.due_ns > now_ns {
                    dev.group_ns = dev.group_ns.min(slot.due_ns);
                    continue;
                }
                slot.due_ns = NEVER;
                slot.group.flags |= MAF_LAST_REPORTER;
                if v1 {
                    then.send.push((*addr, v1_message(REPORT_V1, addr)));
                } else {
                    let mut reports = Reports::new(mtu);
                    let record = slot.group.filter.state().into();
                    slot.group.filter.report(&mut reports, addr, record);
                    reports.close();
                    send_full(&mut reports, then);
                }
                reported += 1;
                if reported == AT_ONCE {
                    end = Some(*addr);
                    break;
                }
            }
            end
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
    first: bool,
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
            first: take(&mut dev.first_ns),
            answer: take(&mut dev.answer_ns),
            groups: take(&mut dev.group_ns),
        };
        if due.changes {
            dev.changes_left = dev.changes_left.saturating_sub(1);
            dev.changes_ns = dev.again_ns(dev.changes_left, conf);
        }
        if due.first {
            dev.first_left = dev.first_left.saturating_sub(1);
            dev.first_ns = dev.again_ns(dev.first_left, conf);
        }
        // `mld_send_initial_cr` does nothing in the mode of version 1.
        Due {
            first: due.first && !dev.is_v1(conf),
            ..due
        }
    });
    let Some(due) = due else {
        return;
    };
    if due.changes {
        report_changes(net_ns_id, name, Reports::new(mtu));
    }
    if due.first {
        report_first(net_ns_id, name, Reports::new(mtu));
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
    if is_tested() {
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
