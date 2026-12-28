// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux references (v7.1-rc5, ecd997b0189a): security/keys/gc.c.

//! The removal of links to dead keys. A key without links or other users goes
//! by itself; a link in a keyring that nobody looks at would keep it.

use narf_lib::sync::IrqSafeSpinLock;
use narf_scheduler::narf_time::timer;
use narf_scheduler::workqueue::{self, DelayedWork, WorkFn, WorkRef};

use super::key::{self, NEVER};
use super::ring;

/// `key_gc_work` and `key_gc_timer`.
///
/// Built-in domain scoping (#4011 S4): the GC work declares KEYS.
/// Audit: it walks the FRAME-heap key registry, drops dead links
/// and re-arms; key payloads are FRAME heap, no driver, module or
/// BPF callback runs, and it does not sleep.
static WORK: DelayedWork =
    DelayedWork::new_in_domain(WorkFn::Sync(run), false, narf_lib::id::DomainId::KEYS);

/// `key_gc_next_run`: when the work is due, in wall-clock seconds. The work is
/// scheduled under this lock, or of two callers the one with the later time
/// could have the last word on the timer.
static NEXT: IrqSafeSpinLock<i64> = IrqSafeSpinLock::new(NEVER);

/// `key_schedule_gc`: look for dead keys at `at`, or sooner. The caller may
/// hold the lock of a key.
pub(super) fn schedule(at: i64) {
    let mut next = NEXT.lock();
    if *next <= at {
        return;
    }
    *next = at;
    let seconds = at.saturating_sub(key::now()).max(0) as u64;
    let delay = timer::ns_to_jiffies(seconds.saturating_mul(1_000_000_000));
    // SAFETY: the delayed work is a static.
    unsafe { workqueue::mod_delayed_work(workqueue::system_wq(), &WORK, delay) };
}

/// `key_garbage_collector`.
fn run(_: WorkRef) {
    // Whoever schedules from here on finds nothing scheduled.
    *NEXT.lock() = NEVER;
    let next = collect(key::now());
    if next != NEVER {
        schedule(next);
    }
}

/// Take every link to a key that is dead at `now`. Returns when the next key
/// will be.
pub(super) fn collect(now: i64) -> i64 {
    let delay = i64::from(narf_filesystem::procfs::keys::gc_delay());
    let mut next = NEVER;
    for key in key::all() {
        if key.is_ring() {
            ring::collect(&key, now);
        }
        if key.expiry() != NEVER && !key.is_dead(now) {
            next = next.min(key.expiry().saturating_add(delay));
        }
    }
    next
}
