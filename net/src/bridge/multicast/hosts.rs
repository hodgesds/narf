// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Which hosts behind a port want which sources of a group (`br_multicast_eht.c` of v7.4),
//! for a port with `fastleave`: with the last host that wants a source, or the group, its
//! entry goes at once.
//!
//! A host that wants everything but some sources has a wish for no source in particular too,
//! which is the address of zeros.

use alloc::vec::Vec;

use narf_lib::tcb_arena::TcbVec;

use super::state::{Mode, SOURCES_MAX, TO_EXCLUDE};
use super::Address;
use crate::tcb_map::TcbMap;

const NEVER: u64 = u64::MAX;

/// `struct net_bridge_group_eht_host`: what it wants, or does not, each with the time that
/// it does until.
#[derive(Debug)]
struct Host {
    mode: Mode,
    wishes: TcbVec<(Address, u64)>,
}

/// `struct net_bridge_group_eht_set`: a source, with how many hosts have a wish for it.
#[derive(Debug)]
struct Set {
    until: u64,
    hosts: u32,
}

#[derive(Debug)]
pub(super) struct Hosts {
    hosts: TcbMap<Address, Host>,
    sets: TcbMap<Address, Set>,
    /// Nothing is over before.
    next: u64,
}

impl Default for Hosts {
    fn default() -> Self {
        Self {
            hosts: TcbMap::new(),
            sets: TcbMap::new(),
            next: NEVER,
        }
    }
}

/// A record of a report.
#[derive(Debug)]
pub(super) struct Report<'a> {
    pub(super) kind: u8,
    /// The sender.
    pub(super) host: Address,
    pub(super) sources: &'a [Address],
    /// The sources that the port has, and whether the bridge asks who wants each.
    pub(super) asked: &'a [(Address, bool)],
    /// What is wanted now is until then.
    pub(super) until: u64,
    /// Who is asked has until then to answer.
    pub(super) soon: u64,
    /// `multicast_eht_hosts_limit`, as far as it is left for this group.
    pub(super) most: u32,
}

impl Hosts {
    pub(super) fn len(&self) -> u32 {
        self.hosts.len() as u32
    }

    pub(super) fn next(&self) -> u64 {
        self.next
    }

    /// `br_multicast_eht_handle`: the sources that no host wants any more, and whether that is
    /// a change to be told of.
    pub(super) fn heard(&mut self, report: &Report<'_>) -> (Vec<Address>, bool) {
        const IS_INCLUDE: u8 = 1;
        const TO_INCLUDE: u8 = 3;
        const ALLOW_NEW: u8 = 5;
        const BLOCK_OLD: u8 = 6;
        let mode = self.hosts.get(&report.host);
        let mode = mode.map_or(Mode::Include, |host| host.mode);
        match report.kind {
            ALLOW_NEW if mode == Mode::Exclude => (self.unwish(report), false),
            BLOCK_OLD if mode == Mode::Include => (self.unwish(report), true),
            ALLOW_NEW | BLOCK_OLD => {
                self.wish_all(report, mode);
                (Vec::new(), false)
            }
            // `br_multicast_eht_inc`, `br_multicast_eht_exc`.
            kind => {
                let wants = if matches!(kind, IS_INCLUDE | TO_INCLUDE) {
                    Mode::Include
                } else {
                    Mode::Exclude
                };
                let is_change = matches!(kind, TO_INCLUDE | TO_EXCLUDE);
                let anew = is_change || mode != wants;
                if anew {
                    self.forget(&report.host);
                }
                self.wish_all(report, wants);
                let mut gone = Vec::new();
                for (source, is_asked) in report.asked.iter().filter(|_| anew) {
                    match self.sets.get_mut(source) {
                        None => gone.push(*source),
                        Some(set) if *is_asked && kind == TO_INCLUDE => {
                            set.until = report.soon;
                            self.next = self.next.min(report.soon);
                        }
                        Some(_) => {}
                    }
                }
                // `br_eht_convert_host_filter_mode`.
                if let Some(host) = self.hosts.get_mut(&report.host) {
                    host.mode = wants;
                }
                let everything = report.host.zero();
                if wants == Mode::Include {
                    self.unwish_one(&report.host, &everything);
                } else {
                    self.wish(report, &everything, wants, true);
                }
                (gone, true)
            }
        }
    }

    /// `__eht_create_set_entries`.
    fn wish_all(&mut self, report: &Report<'_>, mode: Mode) {
        for source in report.sources.iter().filter(|source| !source.is_any()) {
            self.wish(report, source, mode, false);
        }
    }

    /// `br_multicast_create_eht_set_entry`; `is_own` for the wish that no report has, which is
    /// in no limit.
    fn wish(&mut self, report: &Report<'_>, source: &Address, mode: Mode, is_own: bool) {
        if !self.hosts.contains_key(&report.host) && self.len() >= report.most {
            return;
        }
        let host = self.hosts.entry(report.host).or_insert_with(|| Host {
            mode,
            wishes: TcbVec::new(),
        });
        let known = host.wishes.iter_mut().find(|(addr, _)| addr == source);
        let is_new = known.is_none();
        match known {
            Some((_, until)) => *until = report.until,
            None => {
                let has = host.wishes.iter().filter(|(addr, _)| !addr.is_any());
                if !is_own && has.count() >= SOURCES_MAX {
                    return;
                }
                host.wishes.push((*source, report.until));
            }
        }
        let set = self.sets.entry(*source).or_insert_with(|| Set {
            until: report.until,
            hosts: 0,
        });
        set.until = report.until;
        set.hosts += u32::from(is_new);
        self.next = self.next.min(report.until);
    }

    /// `__eht_del_set_entries`: the sources of which it was the last wish.
    fn unwish(&mut self, report: &Report<'_>) -> Vec<Address> {
        let sources = report.sources.iter().copied();
        sources
            .filter(|source| self.unwish_one(&report.host, source))
            .collect()
    }

    /// `br_multicast_del_eht_set_entry`: whether it was the last wish for `source`.
    fn unwish_one(&mut self, addr: &Address, source: &Address) -> bool {
        let Some(host) = self.hosts.get_mut(addr) else {
            return false;
        };
        let Some(at) = host.wishes.iter().position(|(addr, _)| addr == source) else {
            return false;
        };
        host.wishes.remove(at);
        if host.wishes.is_empty() {
            self.hosts.remove(addr);
        }
        self.leave_set(source)
    }

    fn leave_set(&mut self, source: &Address) -> bool {
        let Some(set) = self.sets.get_mut(source) else {
            return false;
        };
        set.hosts = set.hosts.saturating_sub(1);
        if set.hosts != 0 {
            return false;
        }
        self.sets.remove(source);
        true
    }

    /// `br_multicast_del_eht_host`.
    fn forget(&mut self, addr: &Address) {
        let host = self.hosts.remove(addr);
        for (source, _) in host.iter().flat_map(|host| host.wishes.iter()) {
            self.leave_set(source);
        }
    }

    /// `br_multicast_eht_set_expired`, `br_multicast_eht_set_entry_expired`.
    pub(super) fn run(&mut self, now: u64) {
        if self.next > now {
            return;
        }
        self.sets.retain(|_, set| set.until > now);
        let sets = &mut self.sets;
        self.hosts.retain(|_, host| {
            host.wishes.retain(|(source, until)| {
                let Some(set) = sets.get_mut(source) else {
                    return false;
                };
                if *until <= now {
                    set.hosts = set.hosts.saturating_sub(1);
                }
                *until > now
            });
            !host.wishes.is_empty()
        });
        self.sets.retain(|_, set| set.hosts != 0);
        let sets = self.sets.values().map(|set| set.until);
        let hosts = self.hosts.values();
        let wishes = hosts.flat_map(|host| host.wishes.iter().map(|(_, until)| *until));
        self.next = sets.chain(wishes).min().unwrap_or(NEVER);
    }
}
