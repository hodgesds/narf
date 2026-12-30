// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2003-2004 Venkatesh Pallipadi <venkatesh.pallipadi@intel.com>.
// (C) 2004 Zou Nan hai <nanhai.zou@intel.com>.
// Linux sources for portions of this file:
// - drivers/cpufreq/cpufreq_stats.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4/drivers/cpufreq/cpufreq_stats.c
// Linux kernel credits: see LICENSES.md.

//! How long a policy ran at each of its frequencies, and how often it changed
//! (`cpufreq/policy<N>/stats/`).
//!
//! One change is recorded at a time: the caller has the policy's lock, or that
//! of the governor that switches from the scheduler. A reader takes no lock and
//! can see a change half recorded, as in Linux.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use narf_lib::tcb_arena::TcbArc;

use narf_filesystem::sysfs::{
    get_or_create_child, kobject_add_attr, kobject_add_attr_mode, kobject_add_fallible_attr,
    kobject_add_writable_attr, Kobject,
};
use narf_filesystem::FsError;

use super::table::Table;

/// `PAGE_SIZE`, the most that a file can show.
const PAGE_SIZE: usize = 4096;
/// `last_index` of a policy that runs at a frequency that is not in its table.
const NOWHERE: usize = usize::MAX;

/// `struct cpufreq_stats`.
pub(super) struct Stats {
    frequencies: Vec<u32>,
    time_in_state: Vec<AtomicU64>,
    /// From the row to the column.
    transitions: Vec<AtomicU32>,
    total: AtomicU32,
    last: AtomicUsize,
    last_time: AtomicU64,
    /// The next change starts all over, from the time of the request on.
    reset_pending: AtomicBool,
    reset_time: AtomicU64,
}

impl Stats {
    /// `cpufreq_stats_create_table`. A policy without a table has none.
    pub(super) fn new(table: &Table) -> Option<Self> {
        let count = table.len();
        (count != 0).then(|| Self {
            frequencies: table.iter().map(|frequency| frequency.khz).collect(),
            time_in_state: (0..count).map(|_| AtomicU64::new(0)).collect(),
            transitions: (0..count * count).map(|_| AtomicU32::new(0)).collect(),
            total: AtomicU32::new(0),
            last: AtomicUsize::new(NOWHERE),
            last_time: AtomicU64::new(narf_time::wall::local_clock()),
            reset_pending: AtomicBool::new(false),
            reset_time: AtomicU64::new(0),
        })
    }

    fn position(&self, khz: u32) -> usize {
        self.frequencies.binary_search(&khz).unwrap_or(NOWHERE)
    }

    /// The policy runs at `khz` as the statistics begin.
    pub(super) fn start(&self, khz: u32) {
        self.last_time
            .store(narf_time::wall::local_clock(), Ordering::Relaxed);
        self.last.store(self.position(khz), Ordering::Relaxed);
    }

    /// `cpufreq_stats_update`.
    fn count_time(&self, since: u64) {
        let now = narf_time::wall::local_clock();
        if let Some(time) = self.time_in_state.get(self.last.load(Ordering::Relaxed)) {
            let more = time.load(Ordering::Relaxed) + now.saturating_sub(since);
            time.store(more, Ordering::Relaxed);
        }
        self.last_time.store(now, Ordering::Relaxed);
    }

    /// `cpufreq_stats_reset_table`.
    fn reset(&self) {
        for time in &self.time_in_state {
            time.store(0, Ordering::Relaxed);
        }
        for count in &self.transitions {
            count.store(0, Ordering::Relaxed);
        }
        self.total.store(0, Ordering::Relaxed);
        self.reset_pending.store(false, Ordering::Relaxed);
        self.count_time(self.reset_time.load(Ordering::Acquire));
    }

    /// `cpufreq_stats_record_transition`. For any context.
    pub(super) fn record(&self, khz: u32) {
        if self.reset_pending.load(Ordering::Acquire) {
            self.reset();
        }
        let (old, new) = (self.last.load(Ordering::Relaxed), self.position(khz));
        if old == NOWHERE || new == NOWHERE || old == new {
            return;
        }
        self.count_time(self.last_time.load(Ordering::Relaxed));
        self.last.store(new, Ordering::Relaxed);
        self.transitions[old * self.frequencies.len() + new].fetch_add(1, Ordering::Relaxed);
        self.total.fetch_add(1, Ordering::Relaxed);
    }

    /// `show_time_in_state`: in hundredths of a second (`nsec_to_clock_t`).
    fn show_time_in_state(&self) -> String {
        const NS_PER_TICK: u64 = 10_000_000;
        let now = narf_time::wall::local_clock();
        let pending = self.reset_pending.load(Ordering::Acquire);
        let last = self.last.load(Ordering::Relaxed);
        let mut out = String::new();
        for (at, khz) in self.frequencies.iter().enumerate() {
            let since = |time: &AtomicU64| now.saturating_sub(time.load(Ordering::Relaxed));
            let ns = match (pending, at == last) {
                (true, true) => since(&self.reset_time),
                (true, false) => 0,
                (false, true) => {
                    self.time_in_state[at].load(Ordering::Relaxed) + since(&self.last_time)
                }
                (false, false) => self.time_in_state[at].load(Ordering::Relaxed),
            };
            let _ = writeln!(out, "{khz} {}", ns / NS_PER_TICK);
        }
        out
    }

    /// `show_total_trans`.
    fn show_total(&self) -> u32 {
        match self.reset_pending.load(Ordering::Acquire) {
            true => 0,
            false => self.total.load(Ordering::Relaxed),
        }
    }

    /// `show_trans_table`.
    fn show_table(&self) -> Result<String, FsError> {
        let pending = self.reset_pending.load(Ordering::Acquire);
        let mut out = String::from("   From  :    To\n         : ");
        for khz in &self.frequencies {
            let _ = write!(out, "{khz:9} ");
        }
        out.push('\n');
        let rows = self.transitions.chunks(self.frequencies.len());
        for (khz, row) in self.frequencies.iter().zip(rows) {
            let _ = write!(out, "{khz:9}: ");
            for count in row {
                let count = match pending {
                    true => 0,
                    false => count.load(Ordering::Relaxed),
                };
                let _ = write!(out, "{count:9} ");
            }
            out.push('\n');
            if out.len() >= PAGE_SIZE - 1 {
                return Err(FsError::FileTooLarge);
            }
        }
        Ok(out)
    }
}

/// `stats_attr_group`, below the directory of the policy.
pub(super) fn add_files(policy_dir: &TcbArc<Kobject>, policy: &Arc<super::CpuPolicy>) {
    if policy.stats.is_none() {
        return;
    }
    let dir = get_or_create_child(policy_dir, "stats");
    let of = policy.clone();
    kobject_add_attr(&dir, "total_trans", move || {
        let total = of.stats.as_ref().map_or(0, Stats::show_total);
        alloc::format!("{total}\n")
    });
    let of = policy.clone();
    kobject_add_attr(&dir, "time_in_state", move || {
        let shown = of.stats.as_ref().map(Stats::show_time_in_state);
        shown.unwrap_or_default()
    });
    let of = policy.clone();
    kobject_add_fallible_attr(&dir, "trans_table", move || {
        let shown = of.stats.as_ref().map(Stats::show_table);
        shown.unwrap_or(Ok(String::new()))
    });
    let of = policy.clone();
    // Whatever is written. Mode 0200.
    kobject_add_writable_attr(&dir, "reset", String::new, move |_| {
        if let Some(stats) = &of.stats {
            let now = narf_time::wall::local_clock();
            stats.reset_time.store(now, Ordering::Relaxed);
            stats.reset_pending.store(true, Ordering::Release);
        }
        Ok(())
    });
    kobject_add_attr_mode(&dir, "reset", 0o200, String::new);
}
