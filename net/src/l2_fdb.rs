// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The forwarding table a bridge or a VXLAN device learns: Linux
//! `net/bridge/br_fdb.c` (`br_fdb_update`, `br_fdb_cleanup`,
//! `fdb_max_learned`) and `drivers/net/vxlan/vxlan_core.c` (`vxlan_snoop`,
//! `vxlan_cleanup`, `addrmax`).
//!
//! An entry maps a MAC address to where frames for it go (`D`: a bridge
//! port, a tunnel endpoint). A learned entry leaves when its address was not
//! seen for the device's ageing time; an entry an administrator added stays.
//! The table is shared, not copied, by the per-frame views of its device.

extern crate alloc;

use crate::tcb_map::TcbMap;
use alloc::vec::Vec;
use core::cell::Cell;
use core::sync::atomic::{AtomicUsize, Ordering};

use narf_lib::sync::IrqSafeSpinLock;
use narf_scheduler::narf_time;
use narf_scheduler::workqueue;

/// Learned entries in all tables together. Linux sets no number (a table's
/// own limit is unlimited unless configured) and stops learning when
/// `kmem_cache_zalloc(GFP_ATOMIC)` fails; a NARF map insertion cannot fail,
/// so the memory learning may use (about 40 MiB) is bounded here. An address
/// that is not learned is flooded, as every unknown address is.
const LEARNED_CEILING: usize = 1 << 20;
/// What a table may learn at the ceiling too, however many tables there are:
/// about 40 KiB, for which its device has to be there.
const TABLE_SHARE: usize = 1024;
static LEARNED: AtomicUsize = AtomicUsize::new(0);
static TABLES: AtomicUsize = AtomicUsize::new(0);

/// Whether a table that holds `held` learned entries may learn one more when
/// `tables` tables hold `all`. No table takes the place of another: up to an
/// equal part of the ceiling each one learns whatever the others hold. All
/// together stop at twice the ceiling, but for [`TABLE_SHARE`] of each table.
fn may_learn(held: usize, all: usize, tables: usize) -> bool {
    all < LEARNED_CEILING
        || held < TABLE_SHARE
        || (all < 2 * LEARNED_CEILING && held < LEARNED_CEILING / tables.max(1))
}

/// Entries a table walk looks at while it holds the table's lock.
const WALK_BATCH: usize = 1024;

#[derive(Clone, Copy, Debug)]
pub(crate) struct FdbEntry<D> {
    pub dst: D,
    /// When the address was last seen, in monotonic milliseconds.
    updated_ms: u64,
    pub is_static: bool,
}

#[derive(Debug)]
struct Table<D> {
    entries: TcbMap<[u8; 6], FdbEntry<D>>,
    /// Entries that are not static (`br->fdb_n_learned`).
    learned: usize,
}

/// A device's limits on its table; 0 is no limit.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct FdbLimits {
    /// `IFLA_BR_FDB_MAX_LEARNED`: learned entries.
    pub learned: u32,
    /// `IFLA_VXLAN_LIMIT`: all entries.
    pub total: u32,
}

#[derive(Debug)]
pub(crate) struct Fdb<D> {
    table: IrqSafeSpinLock<Table<D>>,
}

/// The clock of [`Fdb::learn`] and [`Fdb::age`].
pub(crate) fn now_ms() -> u64 {
    narf_time::monotonic_ns() / 1_000_000
}

impl<D: Copy> Fdb<D> {
    pub(crate) fn new() -> Self {
        TABLES.fetch_add(1, Ordering::Relaxed);
        Self {
            table: IrqSafeSpinLock::new(Table {
                entries: TcbMap::new(),
                learned: 0,
            }),
        }
    }

    /// Where frames for `mac` go.
    pub(crate) fn lookup(&self, mac: &[u8; 6]) -> Option<D> {
        self.entry(mac).map(|e| e.dst)
    }

    pub(crate) fn entry(&self, mac: &[u8; 6]) -> Option<FdbEntry<D>> {
        self.table.lock().entries.get(mac).copied()
    }

    /// `mac` was seen at `dst`. A static entry stays as it is; a new address
    /// is learned while the limits allow. Returns whether the address is new or has moved.
    pub(crate) fn learn(&self, mac: [u8; 6], dst: D, now_ms: u64, limits: FdbLimits) -> bool
    where
        D: PartialEq,
    {
        let mut table = self.table.lock();
        if let Some(entry) = table.entries.get_mut(&mac) {
            if entry.is_static {
                return false;
            }
            let has_moved = entry.dst != dst;
            entry.dst = dst;
            entry.updated_ms = now_ms;
            return has_moved;
        }
        let full = |limit: u32, held: usize| limit != 0 && held >= limit as usize;
        if full(limits.learned, table.learned) || full(limits.total, table.entries.len()) {
            return false;
        }
        let all = LEARNED.load(Ordering::Relaxed);
        if !may_learn(table.learned, all, TABLES.load(Ordering::Relaxed)) {
            return false;
        }
        LEARNED.fetch_add(1, Ordering::Relaxed);
        table.learned += 1;
        table.entries.insert(
            mac,
            FdbEntry {
                dst,
                updated_ms: now_ms,
                is_static: false,
            },
        );
        true
    }

    /// `mac` was seen again, and its entry stays what it is.
    pub(crate) fn seen(&self, mac: &[u8; 6], now_ms: u64) {
        if let Some(entry) = self.table.lock().entries.get_mut(mac) {
            entry.updated_ms = now_ms;
        }
    }

    /// An administrator's entry (`bridge fdb add` / `replace`). `false` when
    /// the table is full.
    pub(crate) fn set(&self, mac: [u8; 6], dst: D, is_static: bool, limits: FdbLimits) -> bool {
        let mut table = self.table.lock();
        let old = table.entries.get(&mac).map(|e| e.is_static);
        if old.is_none() && limits.total != 0 && table.entries.len() >= limits.total as usize {
            return false;
        }
        table.entries.insert(
            mac,
            FdbEntry {
                dst,
                updated_ms: now_ms(),
                is_static,
            },
        );
        match (old == Some(false), is_static) {
            (true, true) => table.forget_learned(1),
            (false, false) => {
                table.learned += 1;
                LEARNED.fetch_add(1, Ordering::Relaxed);
            }
            _ => {}
        }
        true
    }

    /// The entry that `mac` had, which is gone now.
    pub(crate) fn remove(&self, mac: &[u8; 6]) -> Option<FdbEntry<D>> {
        let mut table = self.table.lock();
        let entry = table.entries.remove(mac)?;
        table.forget_learned(usize::from(!entry.is_static));
        Some(entry)
    }

    /// Learned entries (`IFLA_BR_FDB_N_LEARNED`).
    pub(crate) fn learned(&self) -> usize {
        self.table.lock().learned
    }

    pub(crate) fn dump(&self) -> Vec<([u8; 6], FdbEntry<D>)> {
        narf_lib::sync::snapshot_pre_reserved(
            || self.table.lock(),
            |table| table.entries.len(),
            |table, listed| listed.extend(table.entries.iter().map(|(m, e)| (*m, *e))),
        )
    }

    /// Show `visit` every entry, by their addresses, until it answers no. It runs without the
    /// lock, on copies of [`WALK_BATCH`] entries at a time.
    pub(crate) fn walk(&self, mut visit: impl FnMut(&[u8; 6], &FdbEntry<D>) -> bool) {
        let mut from = [0u8; 6];
        loop {
            let mut batch: Vec<_> = {
                let table = self.table.lock();
                let entries = table.entries.range(from..).take(WALK_BATCH + 1);
                entries.map(|(mac, entry)| (*mac, *entry)).collect()
            };
            let next = if batch.len() > WALK_BATCH {
                batch.pop()
            } else {
                None
            };
            if !batch.iter().all(|(mac, entry)| visit(mac, entry)) {
                return;
            }
            match next {
                Some((mac, _)) => from = mac,
                None => return,
            }
        }
    }

    /// Drop every entry `keep` refuses, and show it to `gone` without the lock. The lock is
    /// released between batches of [`WALK_BATCH`], as `br_fdb_cleanup` lets others run.
    pub(crate) fn retain(
        &self,
        keep: impl Fn(&FdbEntry<D>) -> bool,
        mut gone: impl FnMut([u8; 6], &FdbEntry<D>),
    ) {
        let mut from = [0u8; 6];
        loop {
            let mut table = self.table.lock();
            let mut next = None;
            let mut refused = Vec::new();
            for (seen, (mac, entry)) in table.entries.range(from..).enumerate() {
                if seen == WALK_BATCH {
                    next = Some(*mac);
                    break;
                }
                if !keep(entry) {
                    refused.push((*mac, *entry));
                }
            }
            for (mac, entry) in &refused {
                table.entries.remove(mac);
                table.forget_learned(usize::from(!entry.is_static));
            }
            drop(table);
            for (mac, entry) in &refused {
                gone(*mac, entry);
            }
            match next {
                Some(mac) => from = mac,
                None => return,
            }
        }
    }

    /// Learned addresses not seen for `ageing_ms` leave, and `gone` is shown them; 0 keeps
    /// them. Returns how long the next one has, or `ageing_ms`.
    pub(crate) fn age(
        &self,
        now_ms: u64,
        ageing_ms: u64,
        gone: impl FnMut([u8; 6], &FdbEntry<D>),
    ) -> u64 {
        if ageing_ms == 0 || self.learned() == 0 {
            return ageing_ms;
        }
        let next = Cell::new(ageing_ms);
        let keep = |e: &FdbEntry<D>| {
            if e.is_static {
                return true;
            }
            let left = ageing_ms.saturating_sub(e.age_ms(now_ms));
            if left != 0 {
                next.set(next.get().min(left));
            }
            left != 0
        };
        self.retain(keep, gone);
        next.get()
    }
}

impl<D> FdbEntry<D> {
    /// For how long the address was not seen, in milliseconds.
    pub(crate) fn age_ms(&self, now_ms: u64) -> u64 {
        now_ms.saturating_sub(self.updated_ms)
    }
}

impl<D> Table<D> {
    fn forget_learned(&mut self, n: usize) {
        self.learned -= n;
        LEARNED.fetch_sub(n, Ordering::Relaxed);
    }
}

impl<D> Drop for Table<D> {
    fn drop(&mut self) {
        self.forget_learned(self.learned);
        TABLES.fetch_sub(1, Ordering::Relaxed);
    }
}

// ── Ageing (`vxlan->age_timer`) ─────────────────────────────────────────

/// `FDB_AGE_INTERVAL` (drivers/net/vxlan/vxlan_core.c): an address of a VXLAN
/// device leaves at most this much after its ageing time. A bridge has a time
/// of its own ([`crate::bridge::gc_pass`]).
const AGE_INTERVAL_NS: u64 = 10_000_000_000;

/// Deferrable delayed work (its timer never wakes an idle CPU), re-queued
/// each pass.
// Built-in domain scoping (#4011 S4, census in
// `docs/BUILTIN_DOMAIN_SCOPING.md`): runs in DRIVER_0 ("net") with the
// neighbour GC. Audit: the pass only drops entries of FRAME-heap tables and
// re-arms itself; no driver, module or BPF callback, and it does not sleep.
static AGE_WORK: workqueue::DelayedWork = workqueue::DelayedWork::new_in_domain(
    workqueue::WorkFn::Sync(age_fn),
    true,
    narf_lib::id::DomainId::DRIVER_0,
);

fn age_fn(_: workqueue::WorkRef) {
    let _stack = crate::crossing::into_stack();
    let now = now_ms();
    crate::vxlan::vxlan_tick(now);
    start_ageing();
}

/// Start the periodic ageing (boot, once).
pub(crate) fn start_ageing() {
    let delay = narf_time::timer::ns_to_jiffies(AGE_INTERVAL_NS);
    // SAFETY: the delayed work is a static.
    unsafe {
        workqueue::queue_delayed_work(workqueue::system_power_efficient_wq(), &AGE_WORK, delay)
    };
}

#[cfg(any(test, feature = "kernel-test"))]
mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn mac(i: u16) -> [u8; 6] {
        let [hi, lo] = i.to_be_bytes();
        [0x02, 0, 0, 0xfd, hi, lo]
    }

    /// `br_fdb_cleanup`: an address not seen for the ageing time leaves, one
    /// seen since stays, and so does an administrator's entry. A table longer
    /// than one batch of the walk is aged whole.
    fn smoke_fdb_ages_learned_addresses() -> TestResult {
        let fdb: Fdb<u32> = Fdb::new();
        let none = FdbLimits::default();
        let count = 2 * WALK_BATCH as u16 + 3;
        for i in 0..count {
            fdb.learn(mac(i), 1, 1_000, none);
        }
        fdb.learn(mac(7), 2, 200_000, none);
        fdb.set(mac(count), 3, true, none);
        fdb.age(300_999, 300_000, |_, _| {});
        if fdb.learned() != usize::from(count) {
            return TestResult::Fail("an address left before the ageing time");
        }
        fdb.age(301_000, 0, |_, _| {});
        if fdb.learned() != usize::from(count) {
            return TestResult::Fail("no ageing time must keep every address");
        }
        fdb.age(301_000, 300_000, |_, _| {});
        let left: Vec<_> = fdb.dump().iter().map(|(m, e)| (*m, e.dst)).collect();
        if left != [(mac(7), 2), (mac(count), 3)] || fdb.learned() != 1 {
            return TestResult::Fail("want the address seen since and the static entry only");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/fdb", smoke_fdb_ages_learned_addresses);

    /// `br_fdb_update` with `fdb_max_learned`, and vxlan's `addrmax`: a full
    /// table learns no new address, while a known one can still move and a
    /// removed one makes room.
    fn smoke_fdb_limits() -> TestResult {
        let fdb: Fdb<u32> = Fdb::new();
        let four = FdbLimits {
            learned: 4,
            total: 0,
        };
        for i in 0..100 {
            fdb.learn(mac(i), 1, 0, four);
        }
        if fdb.learned() != 4 || fdb.lookup(&mac(4)).is_some() {
            return TestResult::Fail("the table learned more than its limit");
        }
        fdb.learn(mac(0), 2, 0, four);
        if fdb.lookup(&mac(0)) != Some(2) {
            return TestResult::Fail("a known address could not move in a full table");
        }
        if !fdb.set(mac(50), 3, true, four) || fdb.learned() != 4 {
            return TestResult::Fail("a static entry must not count as learned");
        }
        fdb.learn(mac(50), 1, 0, four);
        if fdb.lookup(&mac(50)) != Some(3) {
            return TestResult::Fail("learning replaced a static entry");
        }
        if fdb.remove(&mac(1)).is_none() || fdb.remove(&mac(1)).is_some() {
            return TestResult::Fail("remove must answer whether there was an entry");
        }
        fdb.learn(mac(60), 1, 0, four);
        if fdb.lookup(&mac(60)) != Some(1) {
            return TestResult::Fail("a removed address did not make room");
        }
        let total = FdbLimits {
            learned: 0,
            total: 5,
        };
        fdb.learn(mac(61), 1, 0, total);
        if fdb.lookup(&mac(61)).is_some() || fdb.set(mac(61), 1, true, total) {
            return TestResult::Fail("a table at its total limit took another entry");
        }
        if !fdb.set(mac(60), 4, true, total) || fdb.learned() != 3 {
            return TestResult::Fail("replacing a learned entry must work in a full table");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/fdb", smoke_fdb_limits);

    /// A table learns its part of the ceiling whatever other tables hold, and
    /// no more than that once they hold all of it.
    fn smoke_fdb_tables_do_not_crowd_each_other_out() -> TestResult {
        let part = LEARNED_CEILING / 8;
        if !may_learn(LEARNED_CEILING - 1, LEARNED_CEILING - 1, 8)
            || !may_learn(part - 1, LEARNED_CEILING, 8)
            || may_learn(part, LEARNED_CEILING, 8)
            || may_learn(part - 1, 2 * LEARNED_CEILING, 8)
        {
            return TestResult::Fail("a table's part of the ceiling is not kept for it");
        }
        if !may_learn(TABLE_SHARE - 1, 2 * LEARNED_CEILING, LEARNED_CEILING)
            || may_learn(TABLE_SHARE, 2 * LEARNED_CEILING, LEARNED_CEILING)
        {
            return TestResult::Fail("many tables leave one without its share");
        }
        // As if another table held the whole ceiling.
        LEARNED.fetch_add(LEARNED_CEILING, Ordering::Relaxed);
        let fdb: Fdb<u32> = Fdb::new();
        fdb.learn(mac(1), 5, 0, FdbLimits::default());
        let learned = fdb.lookup(&mac(1)) == Some(5);
        drop(fdb);
        LEARNED.fetch_sub(LEARNED_CEILING, Ordering::Relaxed);
        if !learned {
            return TestResult::Fail("a new table learned nothing because of another");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/fdb", smoke_fdb_tables_do_not_crowd_each_other_out);
}
