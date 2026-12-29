// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What a device hears of routers that ask for its groups, and of other hosts that report
//! theirs (`igmp6_event_query`, `__mld_query_work`, `__mld_report_work`,
//! net/ipv6/mcast.c of v6.17).

use super::{
    change, for_each_group, Conf, Dev, Ordering, Random, Slot, TcbVec, Vec, MAF_LAST_REPORTER, MS,
    NEVER, QRV, SECOND, SOON,
};
use crate::ip_local::net_ratelimit;
use crate::ipv6::mld::{Query, V1_LEN, V2_QUERY_LEN};

/// `MLD_MAX_SKBS` and `MLD_MAX_QUEUE`: how many queries of a device wait at most, and how
/// many are looked at in one go.
const MOST_WAITING: usize = 32;
const MOST_AT_ONCE: usize = 8;

/// `igmp6_event_query`: `message` is a query that a router on the link of the device sent.
/// It is looked at later; where too many wait already it is not.
pub(crate) fn heard_query(net_ns_id: u64, name: &str, message: &[u8]) {
    change(net_ns_id, name, |dev, _, _| {
        if dev.up && dev.queries.len() < MOST_WAITING {
            dev.queries.push_back(TcbVec::from(message));
        }
    });
}

/// `__mld_report_work`: another host on the link has reported `group`, so that this one
/// need not.
pub(crate) fn heard_report(net_ns_id: u64, name: &str, group: &[u8; 16]) {
    change(net_ns_id, name, |dev, _, _| {
        if let Some(slot) = dev.groups.get_mut(group) {
            slot.due_ns = NEVER;
            slot.group.flags &= !MAF_LAST_REPORTER;
        }
    });
}

/// `mld_query_work`: look at some of the queries that wait.
pub(super) fn process(net_ns_id: u64, name: &str) {
    for _ in 0..MOST_AT_ONCE {
        let waiting = change(net_ns_id, name, |dev, _, _| dev.queries.pop_front());
        let Some(message) = waiting.flatten() else {
            return;
        };
        let query = Query(message.as_slice());
        // Sorted here, without the lock.
        let mut sources: Vec<[u8; 16]> = Vec::new();
        if message.len() >= V2_QUERY_LEN {
            sources = query.sources().into_iter().flatten().collect();
            sources.sort_unstable();
        }
        let heard = change(net_ns_id, name, |dev, conf, _| {
            dev.queried(&query, &sources, conf)
        });
        let heard = heard.unwrap_or_default();
        if heard.forgets_sources {
            for_each_group(net_ns_id, name, |dev, addr, _, _| {
                if let Some(slot) = dev.groups.get_mut(addr) {
                    slot.group.filter.forget_gone();
                }
            });
        }
        if let Some((said, least)) = heard.clamped.filter(|_| net_ratelimit()) {
            narf_console::klog!("IPv6: MLD: clamping QRV from {said} to {least}!");
        }
    }
}

/// What a query leaves to be done without the lock.
#[derive(Clone, Copy, Debug, Default)]
struct Heard {
    /// `mld_clear_delrec` for the sources of the groups that the device is in.
    forgets_sources: bool,
    /// The robustness that the query asks for is too small, and what it is instead.
    clamped: Option<(u8, u8)>,
}

impl Dev {
    /// `__mld_query_work`.
    fn queried(&mut self, query: &Query<'_>, sources: &[[u8; 16]], conf: &Conf) -> Heard {
        let mut heard = Heard::default();
        let len = query.0.len();
        if len < V1_LEN {
            return heard;
        }
        let group = query.group();
        let general = group == [0; 16];
        if !general && group[0] != 0xff {
            return heard;
        }
        let mut names_sources = false;
        let within_ns;
        if len == V1_LEN || self.is_v1(conf) {
            // `mld_process_v1`.
            if conf.forced == 2 {
                return heard;
            }
            let mut within_ms = query.max_delay_ms();
            if len == V1_LEN {
                // `mld_set_v1_mode`: until that router has been silent for long enough.
                let silent_ns = u64::from(self.robustness)
                    .saturating_mul(self.query_interval_ns)
                    .saturating_add(self.response_interval_ns);
                self.v1_until_ns = conf.now_ns.saturating_add(silent_ns);
            } else {
                // One of version 2: `MLDV1_MRD_MAX_COMPAT`.
                within_ms = within_ms.min(0x7fff);
            }
            within_ns = within_ms.max(1) * MS;
            self.answer_ns = NEVER;
            self.changes_ns = NEVER;
            self.gone.clear();
            heard.forgets_sources = self.names_sources;
        } else if len >= V2_QUERY_LEN {
            // `mld_process_v2`.
            within_ns = query.v2_max_delay_ms().max(1) * MS;
            heard.clamped = self.take_robustness(query.robustness());
            self.query_interval_ns = query.interval_s() * SECOND;
            self.response_interval_ns = query.v2_max_delay_ms() * MS;
            if general {
                if query.sources_said() == 0 {
                    // `mld_gq_start_work`.
                    let wait = self.random.below(within_ns).saturating_add(SOON);
                    self.answer_ns = conf.now_ns.saturating_add(wait);
                }
                return heard;
            }
            names_sources = query.sources_said() != 0;
            if sources.len() != query.sources_said() {
                return heard;
            }
        } else {
            return heard;
        }
        if general {
            for slot in self.groups.values_mut() {
                slot.asked(within_ns, conf, &mut self.random);
                self.group_ns = self.group_ns.min(slot.due_ns);
            }
            return heard;
        }
        let Some(slot) = self.groups.get_mut(&group) else {
            return heard;
        };
        let filter = &mut slot.group.filter;
        // Where all of the group is to be reported anyway, the sources do not matter.
        if slot.due_ns == NEVER {
            filter.asked = names_sources;
        } else if !names_sources {
            filter.asked = false;
        }
        if !filter.asked || filter.ask(sources) {
            slot.asked(within_ns, conf, &mut self.random);
            self.group_ns = self.group_ns.min(slot.due_ns);
        }
        heard
    }

    /// `mld_update_qrv`: no less than 2, or than `net.ipv6.mld_qrv` where that is less.
    /// Returns what it was to be and what it is, where it would have been less.
    fn take_robustness(&mut self, said: u8) -> Option<(u8, u8)> {
        if said != 0 {
            self.robustness = said;
        }
        let said = self.robustness;
        let least = if QRV.load(Ordering::Relaxed) < 2 {
            1
        } else {
            2
        };
        (said < least).then(|| {
            self.robustness = least;
            (said, least)
        })
    }
}

impl Slot {
    /// `igmp6_group_queried`: the group is reported at a random time within `within_ns`,
    /// or when it was to be anyway, if that is earlier.
    fn asked(&mut self, within_ns: u64, conf: &Conf, random: &mut Random) {
        if !self.silent && self.due_ns >= conf.now_ns.saturating_add(within_ns) {
            self.due_ns = conf.now_ns.saturating_add(random.below(within_ns));
        }
    }
}
