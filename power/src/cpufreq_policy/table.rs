// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2002 - 2003 Dominik Brodowski
// Linux sources for portions of this file:
// - drivers/cpufreq/freq_table.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.0/drivers/cpufreq/freq_table.c
// - include/linux/cpufreq.h (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.0/include/linux/cpufreq.h
//   Original authors: Russell King, Dominik Brodowski
// Linux kernel credits: see LICENSES.md.
// Modified for NARF, 2026-12-28. The table is always in ascending order.

//! The frequencies that a driver can set.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use crate::cpufreq_common::CpuFreqError;

/// A frequency as a driver gives it (`struct cpufreq_frequency_table`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Frequency {
    pub khz: u32,
    /// What the driver calls it (`driver_data`).
    pub data: u32,
    /// `CPUFREQ_BOOST_FREQ`: used only while boost is on.
    pub boost: bool,
}

/// Which frequency stands for one that is not in the table
/// (`CPUFREQ_RELATION_*`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Relation {
    /// The lowest one at or above the target.
    Low,
    /// The highest one at or below the target.
    High,
    /// The closest one.
    Closest,
}

struct Entry {
    frequency: Frequency,
    /// `CPUFREQ_INEFFICIENT_FREQ`: a faster one costs less.
    inefficient: AtomicBool,
}

/// The frequencies of a policy, ascending. Empty for a driver that takes any
/// frequency.
pub struct Table {
    entries: Vec<Entry>,
    /// `efficiencies_available`.
    efficiencies: AtomicBool,
}

impl core::fmt::Debug for Table {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

impl Table {
    /// `cpufreq_table_validate_and_sort`: two equal frequencies are refused.
    pub fn new(mut frequencies: Vec<Frequency>) -> Result<Self, CpuFreqError> {
        frequencies.sort_unstable_by_key(|frequency| frequency.khz);
        if frequencies
            .windows(2)
            .any(|pair| pair[0].khz == pair[1].khz)
        {
            return Err(CpuFreqError::InvalidCapabilities);
        }
        let entry = |frequency| Entry {
            frequency,
            inefficient: AtomicBool::new(false),
        };
        Ok(Self {
            entries: frequencies.into_iter().map(entry).collect(),
            efficiencies: AtomicBool::new(false),
        })
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn iter(&self) -> impl Iterator<Item = Frequency> + '_ {
        self.entries.iter().map(|entry| entry.frequency)
    }

    pub fn get(&self, at: usize) -> Option<Frequency> {
        self.entries.get(at).map(|entry| entry.frequency)
    }

    /// `cpufreq_frequency_table_get_index`.
    pub fn position(&self, khz: u32) -> Option<usize> {
        self.entries
            .binary_search_by_key(&khz, |entry| entry.frequency.khz)
            .ok()
    }

    /// `cpufreq_frequency_table_cpuinfo`: the lowest and the highest frequency,
    /// those for boost only with `boost`.
    pub fn range(&self, boost: bool) -> Option<(u32, u32)> {
        let mut used = self.iter().filter(|frequency| boost || !frequency.boost);
        let lowest = used.next()?.khz;
        Some((lowest, used.last().map_or(lowest, |highest| highest.khz)))
    }

    /// `policy_has_boost_freq`.
    pub fn has_boost(&self) -> bool {
        self.iter().any(|frequency| frequency.boost)
    }

    /// `cpufreq_table_set_inefficient`. False if the table does not have the
    /// frequency.
    pub fn set_inefficient(&self, khz: u32) -> bool {
        let Some(at) = self.position(khz) else {
            return false;
        };
        self.entries[at].inefficient.store(true, Ordering::Relaxed);
        self.efficiencies.store(true, Ordering::Release);
        true
    }

    /// `cpufreq_frequency_table_verify`: `(min, max)` within `info`, the lowest
    /// and highest frequency, and with one of the table in between.
    pub fn verify(&self, info: (u32, u32), (min, max): (u32, u32)) -> (u32, u32) {
        let (min, max) = within(info, (min, max));
        let mut below = 0;
        for khz in self.iter().map(|frequency| frequency.khz) {
            if khz > max {
                break;
            }
            if khz >= min {
                return (min, max);
            }
            below = khz;
        }
        within(info, (min, below))
    }

    /// `cpufreq_frequency_table_target`: the position of the frequency that
    /// stands for `khz` between `min` and `max`. `efficient`: not one that is
    /// marked (`CPUFREQ_RELATION_E`), unless that leaves the limits. `None` for
    /// an empty table.
    pub fn target(
        &self,
        khz: u32,
        (min, max): (u32, u32),
        relation: Relation,
        efficient: bool,
    ) -> Option<usize> {
        let khz = khz.max(min).min(max);
        if efficient && self.efficiencies.load(Ordering::Acquire) {
            let found = self.find(khz, relation, true);
            let inside = |&at: &usize| (min..=max).contains(&self.entries[at].frequency.khz);
            if let Some(at) = found.filter(inside) {
                return Some(at);
            }
        }
        self.find(khz, relation, false)
    }

    /// `cpufreq_table_find_index_al`, `_ah` and `_ac`.
    fn find(&self, khz: u32, relation: Relation, efficient: bool) -> Option<usize> {
        let mut best: Option<usize> = None;
        for (at, entry) in self.entries.iter().enumerate() {
            if efficient && entry.inefficient.load(Ordering::Relaxed) {
                continue;
            }
            let this = entry.frequency.khz;
            if this < khz {
                best = Some(at);
                continue;
            }
            if this == khz {
                return Some(at);
            }
            // The first one above.
            let Some(below) = best else {
                return Some(at);
            };
            return Some(match relation {
                Relation::Low => at,
                Relation::High => below,
                Relation::Closest => {
                    let distance = khz - self.entries[below].frequency.khz;
                    if distance > this - khz {
                        at
                    } else {
                        below
                    }
                }
            });
        }
        best
    }
}

/// `cpufreq_verify_within_limits`.
pub fn within((low, high): (u32, u32), (min, max): (u32, u32)) -> (u32, u32) {
    let max = max.max(low).min(high);
    (min.max(low).min(max), max)
}
