// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What a device hears of routers that ask for its groups, and of other hosts that report
//! theirs (`igmp_rcv`, `igmp_heard_query`, `igmp_heard_report`, net/ipv4/igmp.c of v7.4).

use super::message::{Query, OLD_LEN, QUERY, REPORT_V1, REPORT_V2, TENTH, V3_QUERY_LEN};
use super::{
    change, for_each_group, Addr, Conf, Dev, Random, Slot, TcbVec, Vec, ANY, MS, NEVER,
    QUERY_INTERVAL, RESPONSE_INTERVAL, SECOND, SOON,
};

/// How many queries of a device wait at most, and how many are looked at in one go, as for
/// IPv6 (`MLD_MAX_SKBS`, `MLD_MAX_QUEUE`): a query may be about every group of the device.
const MOST_WAITING: usize = 32;
const MOST_AT_ONCE: usize = 8;

/// `igmp_rcv`: `message` came in on the device; `for_many` says that its frame was not for
/// this host alone, and `verified` that its checksum is right.
pub(crate) fn receive(net_ns_id: u64, name: &str, for_many: bool, message: &[u8], verified: bool) {
    if message.len() < OLD_LEN || (!verified && crate::pkt::ip_checksum(message) != 0) {
        return;
    }
    match message[0] {
        QUERY => heard_query(net_ns_id, name, message),
        // What comes in on `lo` is this host's own. Routers may not hear what is sent to one
        // host.
        REPORT_V1 | REPORT_V2 if for_many && name != "lo" => {
            heard_report(net_ns_id, name, Query(message).group());
        }
        _ => {}
    }
}

/// A router on the link asks. The query is looked at later; where too many wait already it
/// is not.
fn heard_query(net_ns_id: u64, name: &str, message: &[u8]) {
    change(net_ns_id, name, |dev, _, _| {
        if dev.up && dev.queries.len() < MOST_WAITING {
            dev.queries.push_back(TcbVec::from(message));
        }
    });
}

/// `igmp_heard_report`: another host on the link has reported `group`, so that this one
/// need not.
fn heard_report(net_ns_id: u64, name: &str, group: Addr) {
    change(net_ns_id, name, |dev, conf, _| {
        if !conf.is_silent(&group) {
            dev.stop_reports(&group);
        }
    });
}

/// Look at some of the queries that wait.
pub(super) fn process(net_ns_id: u64, name: &str) {
    for _ in 0..MOST_AT_ONCE {
        let waiting = change(net_ns_id, name, |dev, _, _| dev.queries.pop_front());
        let Some(message) = waiting.flatten() else {
            return;
        };
        let query = Query(message.as_slice());
        // Sorted here, without the lock.
        let mut sources: Vec<Addr> = Vec::new();
        if message.len() >= V3_QUERY_LEN {
            sources = query.sources().into_iter().flatten().collect();
            sources.sort_unstable();
        }
        let forgets = change(net_ns_id, name, |dev, conf, _| {
            dev.queried(&query, &sources, conf)
        });
        // `igmpv3_clear_delrec` for the sources of the groups that the device is in.
        if forgets == Some(true) {
            for_each_group(net_ns_id, name, |dev, addr, _, _| {
                if let Some(slot) = dev.groups.get_mut(addr) {
                    slot.group.filter.forget_gone();
                }
            });
        }
    }
}

impl Dev {
    /// `igmp_heard_query`. Returns whether routers are to be told no more of sources that
    /// are gone.
    fn queried(&mut self, query: &Query<'_>, sources: &[Addr], conf: &Conf) -> bool {
        let len = query.0.len();
        let mut group = query.group();
        let mut names_sources = false;
        let mut forgets = false;
        let within_ns;
        if len == OLD_LEN {
            let silent_ns = u64::from(self.robustness)
                .saturating_mul(self.query_interval_ns)
                .saturating_add(self.response_interval_ns);
            let until_ns = conf.now_ns.saturating_add(silent_ns);
            if query.code() == 0 {
                // One of version 1 asks for every group.
                within_ns = RESPONSE_INTERVAL;
                self.v1_until_ns = until_ns;
                group = ANY;
            } else {
                within_ns = u64::from(query.code()) * TENTH;
                self.v2_until_ns = until_ns;
            }
            self.changes_left = 0;
            self.changes_ns = NEVER;
            self.gone.clear();
            forgets = self.names_sources;
        } else if len < V3_QUERY_LEN {
            return false;
        } else if self.is_v1(conf) {
            within_ns = RESPONSE_INTERVAL;
            group = ANY;
        } else if self.is_v2(conf) {
            within_ns = query.max_delay_ns().max(MS);
        } else {
            if sources.len() != query.sources_said() {
                return false;
            }
            within_ns = query.max_delay_ns().max(MS);
            self.robustness = match query.robustness() {
                0 => conf.robustness,
                said => said,
            };
            self.query_interval_ns = match query.interval_s() {
                0 => QUERY_INTERVAL,
                said => said * SECOND,
            };
            // It has to be less (RFC 3376 §8.3).
            if self.response_interval_ns >= self.query_interval_ns {
                self.response_interval_ns = self.query_interval_ns.saturating_sub(SECOND);
            }
            names_sources = !sources.is_empty();
            if group == ANY {
                if !names_sources {
                    // `igmp_gq_start_timer`.
                    let wait = self.random.below(within_ns).saturating_add(SOON);
                    self.answer_ns = self.answer_ns.min(conf.now_ns.saturating_add(wait));
                }
                return false;
            }
        }
        if group == ANY {
            for (addr, slot) in self.groups.iter_mut() {
                if !conf.is_silent(addr) {
                    slot.group.filter.asked = false;
                    slot.asked(within_ns, conf, &mut self.random);
                    self.group_ns = self.group_ns.min(slot.due_ns);
                }
            }
            return forgets;
        }
        let slot = self.groups.get_mut(&group);
        let Some(slot) = slot.filter(|_| !conf.is_silent(&group)) else {
            return forgets;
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
        forgets
    }
}

impl Slot {
    /// `igmp_mod_timer`: the group is reported at a random time within `within_ns`, or when
    /// it was to be anyway, if that is earlier.
    fn asked(&mut self, within_ns: u64, conf: &Conf, random: &mut Random) {
        self.group.unsolicited = 0;
        if self.due_ns.saturating_sub(conf.now_ns) >= within_ns {
            let wait = random.below(within_ns).saturating_add(SOON);
            self.due_ns = conf.now_ns.saturating_add(wait);
        }
    }
}
