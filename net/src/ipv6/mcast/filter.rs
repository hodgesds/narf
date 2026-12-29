// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Which sources a device hears in a group: what all that joined it there want, taken
//! together (`struct ifmcaddr6`, `struct ip6_sf_list`, `ip6_mc_add_src`,
//! `ip6_mc_del_src`, `is_in`, `add_grec`, net/ipv6/mcast.c of v7.4, and those of the like
//! names in net/ipv4/igmp.c, for the groups of [`crate::igmp`]), and what routers have yet to
//! be told of it.

use narf_lib::errno::{EINVAL, ENOBUFS, ESRCH};
use narf_lib::tcb_arena::TcbVec;

use crate::ipv6::mld::{Address, Kind, Reports};

/// `MCAST_EXCLUDE`, `MCAST_INCLUDE`: every source but those of a list, or those alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Mode {
    Exclude = 0,
    Include = 1,
}

const EXCLUDE: usize = Mode::Exclude as usize;
const INCLUDE: usize = Mode::Include as usize;

/// Of how many sources that are gone a group keeps that routers have yet to be told so. They
/// ask before they forget the others, as where Linux finds no memory (`mld_add_delrec`).
const MOST_GONE: usize = 1024;

/// `struct ip6_sf_list`.
#[derive(Clone, Debug)]
pub(crate) struct Source<A = [u8; 16]> {
    pub(crate) addr: A,
    /// How many exclude it, and how many include it (`sf_count`).
    pub(crate) counts: [u32; 2],
    /// A query asks for it (`sf_gsresp`).
    asked: bool,
    /// It was heard before the change that is under way (`sf_oldin`).
    was_heard: bool,
    /// How many reports are still to say that it is new, or gone (`sf_crcount`).
    changes: u8,
}

/// A record that is wanted: of which kind, of a group that nobody is in any more, of the
/// sources that are gone, and whether every source is in it.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Record {
    pub(crate) kind: Kind,
    pub(crate) group_gone: bool,
    pub(crate) sources_gone: bool,
    pub(crate) whole: bool,
}

impl From<Kind> for Record {
    fn from(kind: Kind) -> Self {
        Self {
            kind,
            group_gone: false,
            sources_gone: false,
            whole: false,
        }
    }
}

/// The filter of a group.
#[derive(Debug)]
pub(crate) struct Filter<A = [u8; 16]> {
    /// What routers are told (`mca_sfmode`).
    mode: Mode,
    /// How many joined it in either mode (`mca_sfcount`).
    counts: [u32; 2],
    /// How many reports are still to tell of another mode (`mca_crcount`).
    changes: u8,
    /// A query asks for some of the sources (`MAF_GSQUERY`).
    pub(crate) asked: bool,
    /// Those that somebody names, in the order in which they came.
    pub(crate) sources: TcbVec<Source<A>>,
    /// Those that routers have yet to be told the end of (`mca_tomb`).
    gone: TcbVec<Source<A>>,
}

impl<A: Address> Filter<A> {
    pub(crate) fn new(mode: Mode) -> Self {
        let mut counts = [0; 2];
        counts[mode as usize] = 1;
        Self {
            mode,
            counts,
            changes: 0,
            asked: false,
            sources: TcbVec::new(),
            gone: TcbVec::new(),
        }
    }

    /// Whether the group is heard from `source` (`ipv6_chk_mcast_addr`).
    pub(crate) fn lets_through(&self, source: &A) -> bool {
        match self.sources.iter().find(|s| s.addr == *source) {
            Some(s) => s.counts[INCLUDE] != 0 || s.counts[EXCLUDE] != self.counts[EXCLUDE],
            None => self.counts[EXCLUDE] != 0,
        }
    }

    /// `sf_markstate`: whether routers are to know of `source` as one that the mode is
    /// about.
    fn is_listed(&self, source: &Source<A>) -> bool {
        if self.counts[EXCLUDE] != 0 {
            source.counts[EXCLUDE] == self.counts[EXCLUDE] && source.counts[INCLUDE] == 0
        } else {
            source.counts[INCLUDE] != 0
        }
    }

    fn mark(&mut self) {
        let excluding = self.counts[EXCLUDE];
        for source in self.sources.as_mut_slice() {
            // [`Self::is_listed`].
            source.was_heard = if excluding != 0 {
                source.counts[EXCLUDE] == excluding && source.counts[INCLUDE] == 0
            } else {
                source.counts[INCLUDE] != 0
            };
        }
    }

    /// `sf_setstate`: what of the sources has changed since [`Self::mark`] is told
    /// `robustness` times. Returns whether anything has.
    fn settle(&mut self, robustness: u8) -> bool {
        let mut changed = false;
        for at in 0..self.sources.len() {
            let listed = self.is_listed(&self.sources[at]);
            let source = &mut self.sources.as_mut_slice()[at];
            if listed == source.was_heard {
                continue;
            }
            changed = true;
            let addr = source.addr;
            let known = self.gone.iter().position(|s| s.addr == addr);
            if listed {
                source.changes = robustness;
                if let Some(known) = known {
                    self.gone.remove(known);
                }
                continue;
            }
            source.changes = 0;
            let known = match known {
                Some(known) => known,
                None if self.gone.len() < MOST_GONE => {
                    self.gone.push(source.clone());
                    self.gone.len() - 1
                }
                None => continue,
            };
            self.gone.as_mut_slice()[known].changes = robustness;
        }
        changed
    }

    /// The mode is another now: that alone is told, `robustness` times.
    fn change_mode(&mut self, mode: Mode, robustness: u8) {
        self.mode = mode;
        self.changes = robustness;
        for source in self.sources.as_mut_slice() {
            source.changes = 0;
        }
    }

    /// `ip6_mc_add_src`: somebody wants `sources` in `mode`, and with `joins` is new in
    /// the group. Returns whether routers are to be told.
    pub(crate) fn add(
        &mut self,
        mode: Mode,
        sources: &[A],
        joins: bool,
        robustness: u8,
    ) -> Result<bool, i32> {
        self.sources
            .try_reserve(sources.len())
            .map_err(|()| ENOBUFS as i32)?;
        self.mark();
        if joins {
            self.counts[mode as usize] += 1;
        }
        for addr in sources {
            let known = self.sources.iter().position(|s| s.addr == *addr);
            let at = known.unwrap_or_else(|| {
                self.sources.push(Source {
                    addr: *addr,
                    counts: [0; 2],
                    asked: false,
                    was_heard: false,
                    changes: 0,
                });
                self.sources.len() - 1
            });
            self.sources.as_mut_slice()[at].counts[mode as usize] += 1;
        }
        let excludes = self.counts[EXCLUDE] != 0;
        if (self.mode == Mode::Exclude) == excludes {
            return Ok(self.settle(robustness));
        }
        // Without anybody the old mode stays, for the reports.
        let mode = if excludes {
            Mode::Exclude
        } else if self.counts[INCLUDE] != 0 {
            Mode::Include
        } else {
            self.mode
        };
        self.change_mode(mode, robustness);
        Ok(true)
    }

    /// `ip6_mc_del_src`: somebody wants `sources` in `mode` no longer, and with `leaves`
    /// goes from the group. `reported` says whether routers know the sources of the
    /// group. Returns whether they are to be told, and ESRCH where a source was not
    /// there; the others are gone.
    pub(crate) fn remove(
        &mut self,
        mode: Mode,
        sources: &[A],
        leaves: bool,
        robustness: u8,
        reported: bool,
    ) -> (bool, Result<(), i32>) {
        self.mark();
        if leaves {
            if self.counts[mode as usize] == 0 {
                return (false, Err(EINVAL as i32));
            }
            self.counts[mode as usize] -= 1;
        }
        let mut result = Ok(());
        let mut told = false;
        for addr in sources {
            let known = self
                .sources
                .iter()
                .position(|s| s.addr == *addr && s.counts[mode as usize] != 0);
            let Some(at) = known else {
                result = Err(ESRCH as i32);
                continue;
            };
            let source = &mut self.sources.as_mut_slice()[at];
            source.counts[mode as usize] -= 1;
            if source.counts != [0; 2] {
                continue;
            }
            let mut source = self.sources.remove(at);
            if source.was_heard && reported {
                told = true;
                if self.gone.len() < MOST_GONE {
                    source.changes = robustness;
                    self.gone.push(source);
                }
            }
        }
        if self.mode == Mode::Exclude && self.counts[EXCLUDE] == 0 && self.counts[INCLUDE] != 0 {
            self.change_mode(Mode::Include, robustness);
            return (true, result);
        }
        (self.settle(robustness) || told, result)
    }

    /// `mld_marksources`: a query asks for `sources`, which are sorted. Returns whether
    /// it is to be answered.
    pub(crate) fn ask(&mut self, sources: &[A]) -> bool {
        let mut found = 0;
        for at in 0..self.sources.len() {
            if found == sources.len() {
                break;
            }
            let source = &mut self.sources.as_mut_slice()[at];
            if sources.binary_search(&source.addr).is_err() {
                continue;
            }
            if self.mode == Mode::Include {
                source.asked = true;
                found += 1;
            } else if source.counts[INCLUDE] == 0 && source.counts[EXCLUDE] == self.counts[EXCLUDE]
            {
                found += 1;
            }
        }
        if self.mode == Mode::Include {
            self.asked = found != 0;
            return self.asked;
        }
        self.asked = false;
        // Nothing where all that it asks for are excluded.
        found != sources.len()
    }

    /// `is_in`: whether `source` belongs into `record`.
    fn belongs(&self, source: &Source<A>, record: Record) -> bool {
        let gone = record.group_gone || record.sources_gone;
        let by_all = self.counts[EXCLUDE] == source.counts[EXCLUDE];
        match record.kind {
            Kind::IsInclude | Kind::IsExclude => {
                if gone || (self.asked && !source.asked) {
                    false
                } else if self.mode == Mode::Include {
                    true
                } else if source.counts[INCLUDE] != 0 {
                    record.kind == Kind::IsInclude
                } else {
                    by_all
                }
            }
            Kind::ToInclude => !gone && source.counts[INCLUDE] != 0,
            Kind::ToExclude => {
                !gone && self.counts[EXCLUDE] != 0 && source.counts[INCLUDE] == 0 && by_all
            }
            Kind::AllowNew => {
                !record.group_gone
                    && source.changes != 0
                    && (self.mode == Mode::Include) != record.sources_gone
            }
            Kind::BlockOld if self.mode == Mode::Include => {
                record.group_gone || (source.changes != 0 && record.sources_gone)
            }
            Kind::BlockOld => source.changes != 0 && !gone,
        }
    }

    /// `add_grec`: put `record` about `group` into `reports`, as far as there is
    /// anything to say in it. Where a list that is to be known whole does not fit into a
    /// report of its own, its end is missing.
    pub(crate) fn report(&mut self, reports: &mut Reports<A>, group: &A, record: Record) {
        let record_len = Reports::<A>::RECORD;
        let kind = record.kind;
        let answers = matches!(kind, Kind::IsInclude | Kind::IsExclude);
        let in_one = matches!(kind, Kind::IsExclude | Kind::ToExclude);
        let lists = matches!(kind, Kind::AllowNew | Kind::BlockOld);
        // Another mode says it all (RFC 3810 §6.1).
        let mode_changes = if record.group_gone {
            self.mode == Mode::Exclude
        } else {
            self.changes != 0
        };
        let mut sources = core::mem::take(if record.sources_gone {
            &mut self.gone
        } else {
            &mut self.sources
        });
        if in_one && reports.is_open() {
            let n = sources.iter().filter(|s| self.belongs(s, record)).count();
            if reports.room() < record_len + n * size_of::<A>() {
                reports.close();
            }
        }
        let mut open = None;
        let mut any = false;
        for source in sources.as_mut_slice() {
            if !record.whole && !self.belongs(source, record) {
                continue;
            }
            if !(lists && mode_changes && source.changes != 0) {
                if answers {
                    source.asked = false;
                }
                let head = if open.is_none() { record_len } else { 0 };
                if reports.room() < head + size_of::<A>() {
                    if in_one && open.is_some() {
                        break;
                    }
                    reports.close();
                    open = None;
                }
                let at = *open.get_or_insert_with(|| reports.begin(kind, group));
                reports.add_source(at, &source.addr);
                any = true;
            }
            if lists {
                source.changes = source.changes.saturating_sub(1);
            }
        }
        if lists && (record.group_gone || record.sources_gone) {
            sources.retain(|s| s.changes != 0);
        }
        // Nobody hears anything in the group.
        let none = kind == Kind::IsInclude && !A::TELLS_OF_NONE;
        if !any && !lists && !none && (self.changes != 0 || answers || record.whole) {
            if reports.room() < record_len {
                reports.close();
            }
            reports.begin(kind, group);
        }
        if answers {
            self.asked = false;
        }
        if record.sources_gone {
            self.gone = sources;
        } else {
            self.sources = sources;
        }
    }

    /// `mld_send_report`: how things are.
    pub(crate) fn state(&self) -> Kind {
        if self.counts[EXCLUDE] != 0 {
            Kind::IsExclude
        } else {
            Kind::IsInclude
        }
    }

    /// `mld_send_initial_cr`: the same for one that routers may not know at all.
    pub(crate) fn first_state(&self) -> Record {
        let kind = if self.counts[EXCLUDE] != 0 {
            Kind::ToExclude
        } else {
            Kind::AllowNew
        };
        Record {
            whole: true,
            ..kind.into()
        }
    }

    /// `mld_send_cr` for a group that the device is in: what has changed.
    pub(crate) fn report_changes(&mut self, reports: &mut Reports<A>, group: &A) {
        let (here, gone) = if self.counts[EXCLUDE] != 0 {
            (Kind::BlockOld, Kind::AllowNew)
        } else {
            (Kind::AllowNew, Kind::BlockOld)
        };
        self.report(reports, group, here.into());
        let sources_gone = true;
        self.report(
            reports,
            group,
            Record {
                sources_gone,
                ..gone.into()
            },
        );
        if self.changes != 0 {
            let kind = match self.mode {
                Mode::Exclude => Kind::ToExclude,
                Mode::Include => Kind::ToInclude,
            };
            self.report(reports, group, kind.into());
            self.changes -= 1;
        }
    }

    /// The same for one that it has left ([`Self::into_gone`]).
    pub(crate) fn report_end(&mut self, reports: &mut Reports<A>, group: &A) {
        let of = |kind: Kind, sources_gone| Record {
            group_gone: true,
            sources_gone,
            ..kind.into()
        };
        if self.mode == Mode::Include {
            self.report(reports, group, of(Kind::BlockOld, false));
            self.report(reports, group, of(Kind::BlockOld, true));
        } else if self.changes != 0 {
            self.report(reports, group, of(Kind::ToInclude, false));
        }
        self.changes = self.changes.saturating_sub(1);
        if self.changes == 0 {
            // `mld_clear_zeros`.
            self.sources.retain(|s| s.changes != 0);
            self.gone.retain(|s| s.changes != 0);
        }
    }

    /// Whether routers are still to be told of the end of the group.
    pub(crate) fn is_untold(&self) -> bool {
        self.changes != 0 || !self.sources.is_empty() || !self.gone.is_empty()
    }

    /// A router of version 1 cannot be told of sources (`mld_clear_delrec`).
    pub(crate) fn forget_gone(&mut self) {
        self.gone.clear();
    }

    /// `mld_add_delrec`: the device has left the group, which is told `robustness`
    /// times.
    pub(crate) fn into_gone(mut self, robustness: u8) -> Self {
        self.changes = robustness;
        self.counts = [0; 2];
        if self.mode == Mode::Include {
            self.tell_sources(robustness);
        } else {
            self.sources.clear();
            self.gone.clear();
        }
        self
    }

    fn tell_sources(&mut self, robustness: u8) {
        for source in self.sources.as_mut_slice() {
            source.changes = robustness;
        }
    }

    /// `mld_del_delrec`: the device is in the group again, before routers have been told
    /// enough times that it has left it.
    pub(crate) fn take_back(&mut self, before: Self, robustness: u8) {
        if self.mode == Mode::Include {
            self.gone = before.gone;
            self.tell_sources(robustness);
        } else {
            self.changes = robustness;
        }
    }

    /// `igmp6_group_added`, and `mld_del_delrec` after the device was down: routers are
    /// told of the group anew.
    pub(crate) fn tell_again(&mut self, robustness: u8, was_down: bool) {
        if self.mode == Mode::Exclude {
            self.changes = robustness;
        } else if was_down {
            self.tell_sources(robustness);
        }
    }
}
