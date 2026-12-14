// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Process OOM-kill policy — the userspace half of `narf_memory::oom`.
//!
//! `memory` defines the [`OomKiller`](narf_memory::oom::OomKiller) trait but
//! cannot enumerate tasks or deliver signals. This module supplies a
//! Linux-shaped policy (highest [`oom_badness`]) and installs it at boot with
//! [`install`]. An out-of-tree crate could register a different policy the same
//! way.

use alloc::sync::Arc;

use narf_memory::address_space::AddressSpace;
use narf_memory::oom::{OomKiller, OomVictim};
use narf_scheduler::TaskId;

/// `oom_score_adj` sentinel meaning "never OOM-kill this task" (Linux
/// `OOM_SCORE_ADJ_MIN`).
const OOM_SCORE_ADJ_MIN: i16 = -1000;

/// Uncatchable kill signal.
const SIGKILL: u32 = 9;

/// `oom_badness`: the memory that killing `task` frees, in pages, with its
/// `oom_score_adj` in thousandths of all memory. `None` for one that is not to
/// be killed: it opted out, or is in the middle of vfork. Never allocates.
pub(crate) fn oom_badness(task: u64, space: &AddressSpace, total_pages: i64) -> Option<i64> {
    let adj = crate::proc_task::oom_score_adj(task);
    if adj == OOM_SCORE_ADJ_MIN || crate::proc_task::vfork_pending(task) {
        return None;
    }
    let stats = space.memory_stats();
    let freed = stats.resident_pages + stats.swapped_pages + space.page_table_frames() as u64;
    Some(oom_badness_points(freed, adj, total_pages))
}

/// Linux `mm/oom_kill.c::oom_badness`: `points += adj * totalpages / 1000`
/// with the multiplication before the division, so a small machine
/// (`total_pages < 1000`) or a small `adj` still biases selection instead
/// of truncating to zero. Saturating: badness is a ranking, not accounting.
fn oom_badness_points(freed_pages: u64, adj: i16, total_pages: i64) -> i64 {
    let bias = i64::from(adj).saturating_mul(total_pages) / 1000;
    (freed_pages as i64).saturating_add(bias)
}

/// The default NARF OOM policy: pick the resident user process with the
/// greatest badness and SIGKILL it.
struct ProcessOomKiller;

static PROCESS_OOM_KILLER: ProcessOomKiller = ProcessOomKiller;

impl ProcessOomKiller {
    /// Pick the highest-badness eligible user process and SIGKILL it, optionally
    /// RESTRICTED to `filter` (a cgroup subtree's member pids). `None` filter
    /// considers every task (global OOM); `Some(pids)` considers only listed
    /// pids (cgroup `memory.max` OOM).
    fn select_scoped(&self, filter: Option<&[u64]>) -> Option<OomVictim> {
        let total_pages = narf_memory::frame::stats().total.max(1) as i64;
        let mut best: Option<(u64, u64, usize, i64, Arc<AddressSpace>)> = None;

        // Allocation-free batched walk: OOM selection must not ask the kernel
        // heap for a Vec precisely when userspace has exhausted memory.
        crate::task::for_each_identity(|tid, pid| {
            // Never target init (pid 1) or kernel identities (pid 0).
            if pid <= 1 {
                return true;
            }
            // A prior OOM pass may already have condemned this thread group.
            // The reap queue only deduplicates while an entry is queued; a
            // locked address space can yield `Nothing` immediately, after
            // which selecting the same still-live task again burns the
            // emergency kernel reserve on repeated reports/signals without
            // freeing a page. Linux marks an OOM victim and skips it on later
            // selection passes. Pending group SIGKILL is NARF's equivalent
            // terminal marker, so move on to another process while this one
            // reaches its exit path.
            if crate::handlers::task_fatal_signal_pending(tid) {
                return true;
            }
            // Cgroup-scoped OOM: skip anything outside the offending subtree.
            if let Some(pids) = filter {
                if !pids.contains(&pid) {
                    return true;
                }
            }
            // Only user processes have an address space to reclaim; a kernel
            // task (or an already-reaped zombie off the ready queue) resolves
            // to None and is skipped.
            let Some(address_space) = narf_scheduler::address_space_of_live(TaskId(tid)) else {
                return true;
            };
            // Badness must rank RESIDENT memory, not virtual reservations:
            // `mapped_bytes` counts region lengths, so a sparse-VA process
            // (musl mallocng keeps tens of GB of lazy anonymous mappings for
            // a few MB of touched pages) dwarfed every genuine hog and the
            // same worker was killed on every pass. Linux's badness is
            // `get_mm_rss()` — resident pages — plus the adj bias.
            let stats = address_space.memory_stats();
            let rss_pages = stats.resident_pages as usize;
            // Linux badness counts swap too: a fully swapped-out hog
            // still frees its swap slots (and page tables) when killed,
            // so resident==0 alone does not exempt it. Only a task
            // holding nothing at all is skipped.
            if rss_pages == 0 && stats.swapped_pages == 0 {
                return true;
            }
            // `None` for a task that opted out of the OOM killer.
            let Some(badness) = oom_badness(tid, &address_space, total_pages) else {
                return true;
            };
            if best.as_ref().is_none_or(|b| badness > b.3) {
                best = Some((tid, pid, rss_pages, badness, address_space));
            }
            true
        });

        let (tid, pid, rss_pages, _badness, address_space) = best?;
        report_kill(tid, pid, rss_pages);
        // Linux's __oom_kill_process also kills every task which shares the
        // selected mm, including CLONE_VM peers in a different thread group.
        // Without that walk the address-space live-task count could never reach
        // zero and the reaper would correctly—but permanently—defer this mm.
        // The first signal marks its whole group fatal; the pending check then
        // suppresses duplicate group walks for sibling threads.
        crate::task::for_each_identity(|candidate_tid, _| {
            if crate::handlers::task_fatal_signal_pending(candidate_tid) {
                return true;
            }
            let Some(candidate_mm) = narf_scheduler::address_space_of_live(TaskId(candidate_tid))
            else {
                return true;
            };
            if Arc::ptr_eq(&candidate_mm, &address_space) {
                let _ = crate::handlers::raise_group_signal(
                    candidate_tid,
                    SIGKILL,
                    crate::handlers::GroupSigInfo::Kernel,
                );
            }
            true
        });
        Some(OomVictim {
            pid,
            tid,
            rss_pages,
            address_space,
            // The reap queue seeds the retry budget on enqueue
            // (`request_oom_relief`); the policy leaves it at 0.
            retries_left: 0,
        })
    }
}

/// Linux `__oom_kill_process`'s "Out of memory: Killed process N (comm)
/// anon-rss:…" line, so a runaway process is named rather than a bare pid.
/// Allocation-free: it runs when the heap may be exhausted.
fn report_kill(tid: u64, pid: u64, rss_pages: usize) {
    use core::fmt::Write as _;
    let mut comm = [0u8; 16];
    let n = crate::handlers::proc_comm_of_task_into(tid, &mut comm);
    let comm = core::str::from_utf8(&comm[..n]).unwrap_or("?");
    let stats = narf_memory::frame::stats();
    let _ = writeln!(
        narf_console::Writer,
        "  oom: Out of memory: Killed process {pid} ({comm}) anon-rss:{}kB oom_score_adj:{} free:{}kB total:{}kB",
        rss_pages * 4,
        crate::proc_task::oom_score_adj(tid),
        stats.free * 4,
        stats.total * 4,
    );
}

impl OomKiller for ProcessOomKiller {
    fn select_victim(&self) -> Option<OomVictim> {
        self.select_scoped(None)
    }

    fn select_victim_in(&self, pids: &[u64]) -> Option<OomVictim> {
        self.select_scoped(Some(pids))
    }
}

/// Install the default process OOM policy into the memory crate. Call once at
/// boot, before user tasks run.
pub fn install() {
    narf_memory::oom::register_oom_killer(&PROCESS_OOM_KILLER);
}

mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_oom_badness_adj_scaling() -> TestResult {
        // Small machine: 500 total pages, adj +1000 must bias by the
        // whole machine (500), not truncate via total/1000 == 0.
        if oom_badness_points(10, 1000, 500) != 510 {
            return TestResult::Fail("adj bias truncated on a small machine");
        }
        // Negative adj protects proportionally; adj 0 is pure footprint,
        // including a swapped-only task (freed = swap pages).
        if oom_badness_points(10, -500, 2000) != -990 {
            return TestResult::Fail("negative adj bias wrong");
        }
        if oom_badness_points(42, 0, 2000) != 42 {
            return TestResult::Fail("zero adj must be pure footprint");
        }
        TestResult::Pass
    }
    kernel_test_in!("userspace/oom", smoke_oom_badness_adj_scaling);
}
