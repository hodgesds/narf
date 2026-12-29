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

use alloc::sync::{Arc, Weak};

use narf_lib::sync::IrqSafeSpinLock;
use narf_memory::address_space::AddressSpace;
use narf_memory::oom::{OomKiller, OomVictim, VICTIM_NS};
use narf_memory::reclaim::Constraint;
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

/// A process that was killed for memory.
#[derive(Clone)]
struct Victim {
    space: Weak<AddressSpace>,
    /// The task that was picked.
    tid: u64,
    /// Until when its exit is waited for.
    until: u64,
}

impl Victim {
    /// Whether it still has memory.
    fn has_memory(&self) -> bool {
        (self.space.upgrade()).is_some_and(|space| gives_memory_back(&space))
    }
}

/// Whether there is more to come from `space`, whose tasks were killed. As long as one of
/// them lives there is: page tables and swap at least. Its pages come back after the last
/// has left, and are not counted any more while they do (`MMF_OOM_SKIP`).
fn gives_memory_back(space: &AddressSpace) -> bool {
    if space.scheduler_user_tasks() != 0 || narf_memory::address_space::exits_underway() {
        return true;
    }
    let stats = space.memory_stats();
    stats.resident_pages + stats.swapped_pages != 0
}

/// The process killed last because the machine was out of memory.
static LAST_VICTIM: IrqSafeSpinLock<Option<Victim>> = IrqSafeSpinLock::new(None);

/// Whether the memory of the last victim is about to come back at `now`, and a
/// shortage with `constraint` can use it: `oom_evaluate_task` ends the selection at
/// such a process, so that one shortage costs one process.
fn victim_is_exiting(now: u64, constraint: Constraint) -> bool {
    let last = LAST_VICTIM.lock().clone();
    last.is_some_and(|victim| {
        now < victim.until && victim.has_memory() && may_use_nodes(victim.tid, constraint)
    })
}

/// Whether a process that was killed, by whomever, still has memory: a task of it lives,
/// or the machine's last victim is not gone yet. Never allocates.
fn has_killed_process() -> bool {
    let last = LAST_VICTIM.lock().clone();
    if last.is_some_and(|victim| victim.has_memory()) {
        return true;
    }
    let mut found = false;
    crate::task::for_each_identity(|tid, pid| {
        found = pid > 1
            && crate::handlers::task_fatal_signal_pending(tid)
            && narf_scheduler::address_space_of_live(TaskId(tid))
                .is_some_and(|space| gives_memory_back(&space));
        !found
    });
    found
}

/// `oom_cpuset_eligible`: whether `task` can have memory on the nodes that are full.
/// For a policy's nodes the cpuset does not matter, and the other way round.
pub(crate) fn may_use_nodes(task: u64, constraint: Constraint) -> bool {
    match constraint {
        Constraint::None => true,
        Constraint::Cpuset(nodes) => crate::handlers::cpuset_nodes(task) & nodes != 0,
        Constraint::MemoryPolicy(nodes) => {
            crate::handlers::bound_nodes(task).is_none_or(|bound| bound & nodes != 0)
        }
    }
}

fn note_victim(victim: &OomVictim, now: u64) {
    let last = Victim {
        space: Arc::downgrade(&victim.address_space),
        tid: victim.tid,
        until: now.saturating_add(VICTIM_NS),
    };
    // The old one is dropped outside the lock.
    let old = LAST_VICTIM.lock().replace(last);
    drop(old);
}

/// `check_panic_on_oom`: `vm.panic_on_oom` asks for a panic instead of a kill; at
/// a memory cgroup's limit and for some full nodes (`constrained`) only with the
/// value 2.
fn check_panic_on_oom(constrained: bool, constraint: Constraint) {
    let which = match narf_filesystem::procfs::sys_vm::panic_on_oom() {
        2 => "compulsory",
        1 if !constrained => "system-wide",
        _ => return,
    };
    crate::alloc_report::report_oom(constraint);
    panic!("Out of memory: {which} panic_on_oom is enabled");
}

/// How many kills the log is told of with the state of memory in so much time
/// (`DEFAULT_RATELIMIT_BURST` and `_INTERVAL`, of `oom_rs`).
const REPORTS: u32 = 10;
const REPORTS_NS: u64 = 5_000_000_000;

/// When the time began that is counted in, and how many reports there were since.
static REPORTED: IrqSafeSpinLock<(u64, u32)> = IrqSafeSpinLock::new((0, 0));

/// Whether the log may have one more of them at `now`.
fn may_report(reported: &IrqSafeSpinLock<(u64, u32)>, now: u64) -> bool {
    let mut reported = reported.lock();
    let (began, count) = &mut *reported;
    if *count == 0 || now.saturating_sub(*began) >= REPORTS_NS {
        (*began, *count) = (now, 0);
    }
    *count += 1;
    *count <= REPORTS
}

/// The pages of files that are dirty or being written, and the pages written since
/// boot. What is written can be freed, so kswapd waits for it before it asks for a
/// kill.
pub fn unwritten_file_pages() -> (usize, u64) {
    crate::mapped_file::unwritten_pages()
}

static PROCESS_OOM_KILLER: ProcessOomKiller = ProcessOomKiller;

impl ProcessOomKiller {
    /// Kill the process of `task`, which asks for the memory, if it may be killed
    /// (`vm.oom_kill_allocating_task`).
    fn take_allocating(&self, task: u64, constraint: Constraint) -> Option<OomVictim> {
        let mut process = None;
        crate::task::for_each_identity(|tid, pid| {
            if tid == task {
                process = Some(pid);
            }
            process.is_none()
        });
        self.select_scoped(Some(&[process?]), constraint, true)
    }

    /// Pick the highest-badness eligible user process and SIGKILL it, optionally
    /// RESTRICTED to `filter` (a cgroup subtree's member pids). `None` filter
    /// considers every task (global OOM); `Some(pids)` considers only listed
    /// pids (cgroup `memory.max` OOM). `constraint`: the nodes that are full, whose
    /// memory is then what `oom_score_adj` counts in. `global`: the machine is short of
    /// memory, and not a cgroup at its limit.
    fn select_scoped(
        &self,
        filter: Option<&[u64]>,
        constraint: Constraint,
        global: bool,
    ) -> Option<OomVictim> {
        let total_pages = match constraint.nodes() {
            None => narf_memory::frame::stats().total,
            Some(nodes) => (0..narf_memory::FRAME_MAX_NUMA_NODES)
                .filter(|node| (nodes >> node) & 1 != 0)
                .map(narf_memory::frame::node_total)
                .sum(),
        };
        let total_pages = total_pages.max(1) as i64;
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
            // freeing a page. One that has not left after `VICTIM_NS` is
            // passed over, as Linux does with `MMF_OOM_SKIP`.
            if crate::handlers::task_fatal_signal_pending(tid) {
                return true;
            }
            // Cgroup-scoped OOM: skip anything outside the offending subtree.
            if let Some(pids) = filter {
                if !pids.contains(&pid) {
                    return true;
                }
            }
            if !may_use_nodes(tid, constraint) {
                return true;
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
            // Linux badness counts swap and page tables too: a fully swapped-out hog
            // still frees its swap slots when killed. One that has next to nothing is
            // taken when there is no other (`oom_evaluate_task`).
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
        // `oom_kill_process`. A memory cgroup's limit says nothing of the machine's memory.
        if global && may_report(&REPORTED, narf_time::monotonic_ns()) {
            crate::alloc_report::report_oom(constraint);
        }
        report_kill(tid, pid, rss_pages);
        // Linux's __oom_kill_process also kills every task which shares the
        // selected mm, including CLONE_VM peers in a different thread group.
        // Without that walk the address-space live-task count could never reach
        // zero and the reaper would correctly—but permanently—defer this mm.
        // The first signal marks its whole group fatal; the pending check then
        // suppresses duplicate group walks for sibling threads.
        // `init` stays, whose address space it may be (`is_global_init`).
        crate::task::for_each_identity(|candidate_tid, candidate_pid| {
            if candidate_pid <= 1 || crate::handlers::task_fatal_signal_pending(candidate_tid) {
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
        self.select_victim_on(Constraint::None)
    }

    fn select_victim_on(&self, constraint: Constraint) -> Option<OomVictim> {
        check_panic_on_oom(constraint != Constraint::None, constraint);
        let now = narf_time::monotonic_ns();
        if narf_filesystem::procfs::sys_vm::oom_kill_allocating_task() {
            let task = crate::alloc_report::asking_task(narf_memory::oom::request());
            if let Some(victim) = self.take_allocating(task, constraint) {
                note_victim(&victim, now);
                return Some(victim);
            }
        }
        if victim_is_exiting(now, constraint) {
            return None;
        }
        let victim = self.select_scoped(None, constraint, true)?;
        note_victim(&victim, now);
        Some(victim)
    }

    fn waits_for_victim(&self) -> bool {
        victim_is_exiting(narf_time::monotonic_ns(), Constraint::None)
    }

    fn has_victim(&self) -> bool {
        has_killed_process()
    }

    fn select_victim_in(&self, pids: &[u64]) -> Option<OomVictim> {
        check_panic_on_oom(true, Constraint::None);
        let victim = self.select_scoped(Some(pids), Constraint::None, false)?;
        let now = narf_time::monotonic_ns();
        // The machine's OOM killer waits for this one as well, unless it waits for
        // one of its own.
        if !victim_is_exiting(now, Constraint::None) {
            note_victim(&victim, now);
        }
        Some(victim)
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

    /// A task that asks for memory is not killed for it if it is one of the kernel, or gone.
    fn smoke_oom_spares_an_allocating_kernel_task() -> TestResult {
        for task in [narf_scheduler::current_task_id().raw(), u64::MAX] {
            let mut process = 0;
            crate::task::for_each_identity(|tid, pid| {
                if tid == task {
                    process = pid;
                }
                true
            });
            if process > 1 {
                return TestResult::Skip("the tests run in a process");
            }
            if PROCESS_OOM_KILLER
                .take_allocating(task, Constraint::None)
                .is_some()
            {
                return TestResult::Fail("a task of the kernel was killed for memory");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("userspace/oom", smoke_oom_spares_an_allocating_kernel_task);

    /// The state of memory goes into the log with ten kills in five seconds, and with
    /// others only after that.
    fn smoke_oom_reports_are_limited() -> TestResult {
        let reported = IrqSafeSpinLock::new((0, 0));
        let start = 7 * REPORTS_NS;
        let at = |now, asked: u32| (0..asked).filter(|_| may_report(&reported, now)).count();
        let counts = [
            at(start, REPORTS + 3),
            at(start + REPORTS_NS - 1, 1),
            at(start + REPORTS_NS, REPORTS + 1),
        ];
        if counts != [REPORTS as usize, 0, REPORTS as usize] {
            return TestResult::Fail("the wrong number of reports in five seconds");
        }
        TestResult::Pass
    }
    kernel_test_in!("userspace/oom", smoke_oom_reports_are_limited);

    /// While the last victim still has memory no other process is taken; not for
    /// ever, and not once its memory is back.
    fn smoke_oom_waits_for_its_victim() -> TestResult {
        use narf_memory::{Region, RegionPerms, VirtAddr};

        const BASE: u64 = 0x0000_0080_0000_0000;
        // SAFETY: kernel tests run with paging and the frame allocator live; the
        // space is never activated.
        let Ok(space) = (unsafe { AddressSpace::new_for_user() }) else {
            return TestResult::Skip("no address space");
        };
        let space = Arc::new(space);
        let Ok(frame) = narf_memory::alloc_frame() else {
            return TestResult::Skip("no page");
        };
        let mapped = space.map_region(Region {
            base: VirtAddr::new(BASE),
            len: 4096,
            perms: RegionPerms::READ | RegionPerms::WRITE,
            phys: alloc::vec![frame.start_address()].into(),
        });
        if mapped.is_err() {
            narf_memory::free_frame(frame);
            return TestResult::Fail("could not map a page");
        }
        let saved = LAST_VICTIM.lock().take();
        let victim = OomVictim {
            pid: 0,
            tid: 0,
            rss_pages: 1,
            address_space: space,
            retries_left: 0,
        };
        note_victim(&victim, 1000);
        let waits = victim_is_exiting(1001, Constraint::None);
        // It is not gone, however long that takes.
        let gives_up =
            !victim_is_exiting(1000 + VICTIM_NS, Constraint::None) && has_killed_process();
        drop(victim);
        let gone = !victim_is_exiting(1001, Constraint::None);
        *LAST_VICTIM.lock() = saved;
        match (waits, gives_up, gone) {
            (true, true, true) => TestResult::Pass,
            (false, ..) => TestResult::Fail("the victim's exit is not waited for"),
            (_, false, _) => TestResult::Fail("a victim that does not exit is waited for forever"),
            _ => TestResult::Fail("a victim that is gone is waited for"),
        }
    }
    kernel_test_in!("userspace/oom", smoke_oom_waits_for_its_victim);

    /// A process that was killed is waited for until its last task has left, also if none of
    /// its pages is in memory: page tables and swap come back too.
    fn smoke_oom_waits_for_a_victim_without_pages() -> TestResult {
        // SAFETY: kernel tests run with paging and the frame allocator live; the
        // space is never activated.
        let Ok(space) = (unsafe { AddressSpace::new_for_user() }) else {
            return TestResult::Skip("no address space");
        };
        if narf_memory::address_space::exits_underway() {
            return TestResult::Skip("a program ends");
        }
        let before = gives_memory_back(&space);
        space.scheduler_attach_user_task();
        let lives = gives_memory_back(&space);
        let was_last = space.scheduler_detach_user_task();
        let after = gives_memory_back(&space);
        if (before, lives, was_last, after) != (false, true, true, false) {
            return TestResult::Fail("not waited for a victim while a task of it lives");
        }
        TestResult::Pass
    }
    kernel_test_in!("userspace/oom", smoke_oom_waits_for_a_victim_without_pages);
}
