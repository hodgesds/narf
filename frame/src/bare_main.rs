// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Bare-metal kernel content for `narf-frame`. Included from
//! `main.rs` as a module gated on `target_os = "none"`. Crate-
//! level attributes (`#![no_std]`, `#![no_main]`, lint flags)
//! live in `main.rs` so they aren't re-applied here.
//!
//! Contains `_start`, BSP bring-up, and the panic path. Spec:
//! `frame/specification/spec.md`. Full BSP responsibilities
//! (GDT/IDT/TSS with IST slots on x86_64, EL1 vector table on
//! aarch64, trap-prologue PKRS save scaffolding) land alongside
//! Wave 2's memory bring-up.

extern crate alloc;

// Force-link crates whose only public surface is kernel tests
// registered via `#[link_section = "narf.tests"]`. Without an
// explicit `extern crate`, rustc would not pull the rlib into the
// link, and the linker's `KEEP(*(narf.tests))` would never see the
// crate's test entries. (Crates that the kernel actually uses by
// name pick themselves up — these are the test-only ones.)
extern crate narf_bluetooth as _;
extern crate narf_drivers_crypto;
extern crate narf_drivers_dma as _;
extern crate narf_drivers_fs_9p as _;
extern crate narf_drivers_fs_btrfs;
extern crate narf_drivers_fs_exfat as _;
extern crate narf_drivers_fs_ext2;
extern crate narf_drivers_fs_fat;
extern crate narf_drivers_fs_iso9660 as _;
extern crate narf_drivers_fs_jffs2 as _;
extern crate narf_drivers_fs_minix as _;
extern crate narf_drivers_fs_squashfs;
extern crate narf_drivers_fs_ubifs as _;
extern crate narf_drivers_fs_udf as _;
extern crate narf_drivers_psp as _;
extern crate narf_edid as _;
extern crate narf_efi as _;
extern crate narf_hid as _;
extern crate narf_pinctrl as _;
extern crate narf_security as _;

use core::fmt::Write;
use core::panic::PanicInfo;

use narf_boot::{BootInfo, RawBootInfo};
use narf_console::{self as console, UartKind};
use narf_memory::BumpAllocator;

static mut RAW_BOOT_INFO: Option<RawBootInfo> = None;
static mut BOOT_INFO: Option<BootInfo> = None;

#[global_allocator]
static GLOBAL_ALLOC: BumpAllocator = BumpAllocator;

/// Pages kswapd reclaims per online CPU per wake, as a floor. More CPUs
/// means more concurrent allocators building pressure, so kswapd must
/// shed a bigger batch to keep ahead of them.
// Used only by `kswapd_kthread`, which is spawned only from `run_async_demo`
// (the real boot path); the `kernel-test`/`boot-smoke`/`idt-selftest` configs
// don't compile that path, so gate this to match and stay warning-clean.
#[cfg(not(any(
    feature = "kernel-test",
    feature = "boot-smoke",
    feature = "idt-selftest"
)))]
const KSWAPD_PAGES_PER_CPU: usize = 64;

/// Parallel kswapd workers per node (slice D, #3822): worker 0 is
/// the leader (`kswapd<node>.0`, consumes requests, publishes pass
/// goals, owns OOM/ticket completion); helpers
/// (`kswapd<node>.<worker>`) claim goal chunks and reclaim disjoint
/// hash-bucket partitions. Count is configurable: build-time TOML
/// `[mm] kswapd_threads_per_node`, boot cmdline `kswapd_threads=N`,
/// runtime `vm.kswapd_threads_per_node` (live resize: spawn on
/// grow, park on shrink). Default min(node CPUs, 8), cap 16.
const KSWAPD_MAX_WORKERS: usize = narf_memory::reclaim::KSWAPD_THREADS_MAX;

static KSWAPD_WORK: [[core::sync::atomic::AtomicBool; KSWAPD_MAX_WORKERS];
    narf_memory::frame::MAX_NUMA_NODES] =
    [const { [const { core::sync::atomic::AtomicBool::new(false) }; KSWAPD_MAX_WORKERS] };
        narf_memory::frame::MAX_NUMA_NODES];

static KSWAPD_WAKER: [[narf_lib::sync::IrqSafeSpinLock<Option<core::task::Waker>>;
    KSWAPD_MAX_WORKERS]; narf_memory::frame::MAX_NUMA_NODES] =
    [const { [const { narf_lib::sync::IrqSafeSpinLock::new(None) }; KSWAPD_MAX_WORKERS] };
        narf_memory::frame::MAX_NUMA_NODES];

/// Workers spawned so far per node (resize grows this; never shrinks).
// Used only by the spawn/resize path, which is gated out of the
// kernel-test/boot-smoke/idt-selftest configs; gate to match.
#[cfg(not(any(
    feature = "kernel-test",
    feature = "boot-smoke",
    feature = "idt-selftest"
)))]
static KSWAPD_SPAWNED: [core::sync::atomic::AtomicUsize; narf_memory::frame::MAX_NUMA_NODES] =
    [const { core::sync::atomic::AtomicUsize::new(0) }; narf_memory::frame::MAX_NUMA_NODES];

fn kswapd_wake_worker(node: usize, worker: usize) {
    use core::sync::atomic::Ordering;
    let Some(work) = KSWAPD_WORK.get(node).and_then(|w| w.get(worker)) else {
        return;
    };
    work.store(true, Ordering::Release);
    let waker = KSWAPD_WAKER[node][worker].lock().clone();
    if let Some(w) = waker {
        w.wake();
    }
}

/// Wake NUMA `node`'s kswapd leader. Installed into
/// `narf_memory::reclaim` as the wake hook; helpers are woken by
/// the leader when it publishes a pass goal. Cheap, any context.
fn kswapd_wake(node: usize) {
    kswapd_wake_worker(node, 0);
}

/// Online CPUs belonging to `node` (unknown topology: all on node 0).
#[cfg(not(any(
    feature = "kernel-test",
    feature = "boot-smoke",
    feature = "idt-selftest"
)))]
fn kswapd_node_cpus(node: usize) -> alloc::vec::Vec<u32> {
    let online = narf_scheduler::online_cpu_set();
    let mut cpus: alloc::vec::Vec<u32> = online
        .iter()
        .map(|c| c.0)
        .filter(|cpu| narf_acpi::cpu_node(*cpu).unwrap_or(0) as usize == node)
        .collect();
    if cpus.is_empty() && node == 0 {
        cpus = online.iter().map(|c| c.0).collect();
    }
    cpus
}

/// Effective worker count for `node` right now.
#[cfg(not(any(
    feature = "kernel-test",
    feature = "boot-smoke",
    feature = "idt-selftest"
)))]
fn kswapd_effective_workers(node: usize) -> usize {
    narf_memory::reclaim::kswapd_threads_effective(kswapd_node_cpus(node).len())
}

/// Spawn workers for `node` up to `want` (idempotent, grow-only).
/// Node-local affinity: allowed = node CPUs, preferred rotates
/// across them so workers spread instead of stacking on one CPU.
/// Normal class/priority like Linux kswapd (SCHED_NORMAL, nice 0);
/// goal claiming, not priority, bounds their total work.
#[cfg(not(any(
    feature = "kernel-test",
    feature = "boot-smoke",
    feature = "idt-selftest"
)))]
fn kswapd_spawn_workers(node: usize, want: usize) {
    use core::sync::atomic::Ordering;
    let want = want.min(KSWAPD_MAX_WORKERS);
    let cpus = kswapd_node_cpus(node);
    loop {
        let spawned = KSWAPD_SPAWNED[node].load(Ordering::Acquire);
        if spawned >= want {
            return;
        }
        if KSWAPD_SPAWNED[node]
            .compare_exchange(spawned, spawned + 1, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            continue;
        }
        let worker = spawned;
        let mut spec = narf_scheduler::TaskSpec::kernel_any();
        if !cpus.is_empty() {
            let mut allowed = narf_scheduler::affinity::CpuSet::EMPTY;
            for cpu in &cpus {
                allowed.insert(narf_scheduler::affinity::CpuId(*cpu));
            }
            spec.affinity.allowed = allowed;
            spec.affinity.preferred =
                Some(narf_scheduler::affinity::CpuId(cpus[worker % cpus.len()]));
        }
        let tid = if worker == 0 {
            narf_scheduler::spawn_stackful_with_spec(
                as_kswapd(kswapd_kthread(node)),
                spec,
                narf_scheduler::StackfulOptions::default(),
            )
        } else {
            narf_scheduler::spawn_stackful_with_spec(
                as_kswapd(kswapd_helper_kthread(node, worker)),
                spec,
                narf_scheduler::StackfulOptions::default(),
            )
        };
        narf_userspace::handlers::set_proc_comm(
            tid.raw(),
            &alloc::format!("kswapd{node}.{worker}"),
        );
    }
}

/// Runtime-resize hook (`vm.kswapd_threads_per_node`): spawn any
/// newly-needed workers on every node and wake pools so the new
/// count applies from the next pass. Shrinking spawns nothing;
/// excess helpers park after their current claim.
#[cfg(not(any(
    feature = "kernel-test",
    feature = "boot-smoke",
    feature = "idt-selftest"
)))]
fn kswapd_resize_hook() {
    for node in narf_memory::frame::online_nodes() {
        kswapd_spawn_workers(node, kswapd_effective_workers(node));
        for worker in 0..KSWAPD_SPAWNED[node].load(core::sync::atomic::Ordering::Acquire) {
            kswapd_wake_worker(node, worker);
        }
    }
}

/// One claimed chunk of a pass goal, reclaimed by `worker` over its
/// hash-bucket partition (anon ranges + frame LRU + shrinker slots).
#[cfg(not(any(
    feature = "kernel-test",
    feature = "boot-smoke",
    feature = "idt-selftest"
)))]
fn kswapd_reclaim_chunk(node: usize, worker: usize, workers: usize, chunk: usize) -> usize {
    // kswapd's own allocations may draw the reserve
    // and must not request reclaim/OOM, wake kswapd, or compact. What it waits for is
    // what every allocation may wait for (`balance_pgdat`).
    narf_memory::slowpath::as_reclaim(true, || {
        // Split the chunk between anonymous (swap) and file-cache reclaim
        // per `vm.swappiness`; both arms carry this node's ReclaimCtx
        // (slice B) and run over this worker's hash partition (slice D).
        let ctx = narf_memory::reclaim::ReclaimCtx::for_node(node, chunk);
        let (anon_share, file_share) =
            narf_memory::reclaim::split_reclaim_target(chunk, narf_memory::reclaim::swappiness());
        let anon_freed = narf_memory::reclaim::reclaim_anon_pages_worker(
            &ctx.with_target(anon_share),
            worker,
            workers,
        );
        let file_freed =
            narf_memory::reclaim::try_to_free_worker(&ctx.with_target(file_share), worker, workers);
        // Spill undershoot to the other source, same partition: whichever
        // source undershot its share, redirect the shortfall to the other
        // (swappiness=0 still swaps once the file cache is exhausted).
        let mut spill = 0;
        let file_short = file_share - file_freed.min(file_share);
        if file_short > 0 {
            spill += narf_memory::reclaim::reclaim_anon_pages_worker(
                &ctx.with_target(file_short),
                worker,
                workers,
            );
        }
        let anon_short = anon_share - anon_freed.min(anon_share);
        if anon_short > 0 {
            spill += narf_memory::reclaim::try_to_free_worker(
                &ctx.with_target(anon_short),
                worker,
                workers,
            );
        }
        anon_freed.saturating_add(file_freed).saturating_add(spill)
    })
}

/// Everything a thread allocates that frees memory comes out of the reserve, and waits for
/// nobody (`PF_MEMALLOC` of `kswapd` and `oom_reaper`).
#[cfg(not(any(
    feature = "kernel-test",
    feature = "boot-smoke",
    feature = "idt-selftest"
)))]
fn as_kswapd<F: core::future::Future>(thread: F) -> narf_memory::context::Scoped<F> {
    narf_memory::context::scoped(narf_memory::context::AllocFlags::MEMALLOC, thread)
}

/// Claim-and-reclaim loop shared by leader and helpers for one
/// published goal generation. Chunk size balances claim overhead
/// against load balance; dynamic claiming means a parked/slow
/// worker never strands a static share.
#[cfg(not(any(
    feature = "kernel-test",
    feature = "boot-smoke",
    feature = "idt-selftest"
)))]
async fn kswapd_work_goal(node: usize, worker: usize, workers: usize, goal: usize) {
    if worker >= workers {
        return;
    }
    let chunk = (goal / workers.max(1)).clamp(64, 4096);
    loop {
        let granted = narf_memory::reclaim::kswapd_claim_goal(node, chunk);
        if granted == 0 {
            return;
        }
        let freed = kswapd_reclaim_chunk(node, worker, workers, granted);
        narf_memory::reclaim::kswapd_finish_claim(node, freed);
        narf_scheduler::yield_now().await;
    }
}

/// Helper worker: parks until the leader publishes a goal (or a
/// resize wakes it), then claims chunks under the generation's
/// worker-count snapshot. Workers at/above the effective count
/// park without claiming (live shrink).
#[cfg(not(any(
    feature = "kernel-test",
    feature = "boot-smoke",
    feature = "idt-selftest"
)))]
async fn kswapd_helper_kthread(node: usize, worker: usize) {
    use core::sync::atomic::Ordering;
    loop {
        core::future::poll_fn(|cx| {
            if KSWAPD_WORK[node][worker].swap(false, Ordering::AcqRel) {
                return core::task::Poll::Ready(());
            }
            *KSWAPD_WAKER[node][worker].lock() = Some(cx.waker().clone());
            if KSWAPD_WORK[node][worker].swap(false, Ordering::AcqRel) {
                core::task::Poll::Ready(())
            } else {
                core::task::Poll::Pending
            }
        })
        .await;
        let workers = narf_memory::reclaim::kswapd_goal_workers(node)
            .min(kswapd_effective_workers(node).max(1));
        if worker >= workers {
            continue;
        }
        // Join the current generation if it still has unclaimed goal.
        kswapd_work_goal(node, worker, workers, usize::MAX / 4).await;
    }
}

/// Work signal for the persistent RCU reclaim kthread. The worker and its
/// stack are allocated at boot, before userspace can drive the system into
/// memory pressure; a reclaim kick itself must never allocate.
#[cfg(not(any(
    feature = "kernel-test",
    feature = "boot-smoke",
    feature = "idt-selftest"
)))]
#[repr(align(64))]
struct RcuReclaimWorker {
    work: core::sync::atomic::AtomicBool,
    waker: narf_lib::sync::IrqSafeSpinLock<Option<core::task::Waker>>,
}

#[cfg(not(any(
    feature = "kernel-test",
    feature = "boot-smoke",
    feature = "idt-selftest"
)))]
impl RcuReclaimWorker {
    const NEW: Self = Self {
        work: core::sync::atomic::AtomicBool::new(false),
        waker: narf_lib::sync::IrqSafeSpinLock::new(None),
    };
}

#[cfg(not(any(
    feature = "kernel-test",
    feature = "boot-smoke",
    feature = "idt-selftest"
)))]
static RCU_RECLAIM_WORKERS: [RcuReclaimWorker; narf_lib::percpu::MAX_CPUS] =
    [const { RcuReclaimWorker::NEW }; narf_lib::percpu::MAX_CPUS];

/// RCU reclaim offload hook (`narf_rcu::set_reclaim_offload`). Called by the
/// QSBR drain when it hands grace-period-expired destructors off, at most once
/// per batch (the drain coalesces). It only signals the boot-preallocated
/// worker: the destructors then run in that task — interrupts enabled, no
/// caller's driver gate or lock held, and with its own stack, so a destructor
/// that finds a device gate busy can `cooperative_yield` until the holder
/// finishes. Linux runs RCU callbacks from softirq / the rcuo kthreads for the
/// same reason.
#[cfg(not(any(
    feature = "kernel-test",
    feature = "boot-smoke",
    feature = "idt-selftest"
)))]
fn rcu_reclaim_kick(worker: usize) {
    use core::sync::atomic::Ordering;
    let state = &RCU_RECLAIM_WORKERS[worker];
    state.work.store(true, Ordering::Release);
    let waker = state.waker.lock().clone();
    if let Some(w) = waker {
        w.wake();
    }
}

/// Persistent RCU callback worker. Its register-then-recheck park protocol
/// closes both sides of the wake race: a kick before waker installation leaves
/// the worker's work bit set, and a kick after installation wakes the task.
#[cfg(not(any(
    feature = "kernel-test",
    feature = "boot-smoke",
    feature = "idt-selftest"
)))]
async fn rcu_reclaim_kthread(worker: usize) {
    use core::sync::atomic::Ordering;
    let state = &RCU_RECLAIM_WORKERS[worker];
    loop {
        core::future::poll_fn(|cx| {
            if state.work.swap(false, Ordering::AcqRel) {
                return core::task::Poll::Ready(());
            }
            *state.waker.lock() = Some(cx.waker().clone());
            if state.work.swap(false, Ordering::AcqRel) {
                core::task::Poll::Ready(())
            } else {
                core::task::Poll::Pending
            }
        })
        .await;

        // `run_offloaded_reclaim_for` runs for a few milliseconds at most. It
        // invokes the hook again if callbacks are left, and so does a publisher
        // that comes while it runs, which leaves this worker's work bit set for
        // the next loop.
        let _ = narf_rcu::run_offloaded_reclaim_for(worker);
        // Under sustained publication the work bit can stay set indefinitely.
        // Finish this poll so the CPU can report a real QSBR boundary between
        // batches, rather than relying on timer preemption (not quiescent).
        narf_scheduler::yield_now().await;
    }
}

/// Work signal and parked waker for the single persistent OOM reaper. The task
/// and its stack are allocated at boot; enqueue/final-task-detach kicks are
/// therefore allocation-free even when the heap reserve is exhausted.
#[cfg(not(any(
    feature = "kernel-test",
    feature = "boot-smoke",
    feature = "idt-selftest"
)))]
static OOM_REAPER_WORK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

#[cfg(not(any(
    feature = "kernel-test",
    feature = "boot-smoke",
    feature = "idt-selftest"
)))]
static OOM_REAPER_WAKER: narf_lib::sync::IrqSafeSpinLock<Option<core::task::Waker>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);

#[cfg(not(any(
    feature = "kernel-test",
    feature = "boot-smoke",
    feature = "idt-selftest"
)))]
fn oom_reaper_kick() {
    use core::sync::atomic::Ordering;
    OOM_REAPER_WORK.store(true, Ordering::Release);
    let waker = OOM_REAPER_WAKER.lock().clone();
    if let Some(w) = waker {
        w.wake();
    }
}

/// Event-driven OOM reaper. A live victim is visited once and then waits for
/// its address space's final scheduler detach. Only a post-quiescence region-
/// lock collision requests a cooperative yield/retry, so a task which is slow
/// to observe SIGKILL cannot turn this worker into a busy loop.
#[cfg(not(any(
    feature = "kernel-test",
    feature = "boot-smoke",
    feature = "idt-selftest"
)))]
async fn oom_reaper_kthread() {
    use core::sync::atomic::Ordering;
    loop {
        core::future::poll_fn(|cx| {
            if OOM_REAPER_WORK.swap(false, Ordering::AcqRel) {
                return core::task::Poll::Ready(());
            }
            *OOM_REAPER_WAKER.lock() = Some(cx.waker().clone());
            if OOM_REAPER_WORK.swap(false, Ordering::AcqRel) {
                core::task::Poll::Ready(())
            } else {
                core::task::Poll::Pending
            }
        })
        .await;

        loop {
            let _ = narf_memory::oom::reap_all();
            if !narf_memory::oom::take_reap_retry_request() {
                break;
            }
            narf_scheduler::yield_now().await;
        }
    }
}

/// Between two rounds of reclaim that free nothing: wait until `constraint` has
/// memory, more than `written` pages were written, or nothing is left to write; for
/// at most a tenth of a second (Linux `reclaim_throttle` with
/// `VMSCAN_THROTTLE_WRITEBACK`).
#[cfg(not(any(
    feature = "kernel-test",
    feature = "boot-smoke",
    feature = "idt-selftest"
)))]
async fn kswapd_wait_for_writes(constraint: narf_memory::reclaim::Constraint, written: u64) {
    const STEP_MS: u64 = 5;
    for _ in 0..100 / STEP_MS {
        narf_time::sleep_ms(STEP_MS).await;
        let (unwritten, now) = narf_userspace::oom::unwritten_file_pages();
        if unwritten == 0
            || now != written
            || !narf_memory::reclaim::user_memory_is_short(constraint)
        {
            return;
        }
    }
}

/// A round of reclaim was in vain, and tasks that can use the nodes of
/// `constraint` alone still wait for memory: give pages time to be written, and
/// after enough such rounds have a process killed (`__alloc_pages_may_oom`). With nobody
/// left to kill for them the kernel panics; `waiter` is one of them, if there is any.
#[cfg(not(any(
    feature = "kernel-test",
    feature = "boot-smoke",
    feature = "idt-selftest"
)))]
async fn kswapd_out_of_memory(
    constraint: narf_memory::reclaim::Constraint,
    waiter: Option<u64>,
    retries: &mut narf_memory::oom::ReclaimRetries,
) {
    use narf_memory::slowpath::{Request, Trouble};

    let short = narf_memory::reclaim::user_memory_is_short;
    let (unwritten, written) = narf_userspace::oom::unwritten_file_pages();
    let worth_it = narf_memory::reclaim::could_reclaim_enough(constraint, unwritten);
    if retries.again(worth_it, written) {
        // Whoever waits tries again after this, and asks again if there is still
        // nothing.
        kswapd_wait_for_writes(constraint, written).await;
        return;
    }
    // The OOM helper serializes policy across all node workers, then re-checks the
    // same predicate that refused the allocation. It reaps the selected victim
    // before another node may select one.
    let request = Request {
        task: waiter.unwrap_or(0),
        ..Request::default()
    };
    let relief = narf_memory::oom::out_of_memory(constraint, request, || short(constraint));
    reclaim_wait::say_if_killed(relief);
    if relief == narf_memory::oom::Relief::NoVictim && waiter.is_some() {
        narf_userspace::alloc_report::report(Trouble::Deadlock, request);
    }
    // Give the victim time to exit before the waiters try again (Linux
    // `schedule_timeout_killable(1)`).
    if short(constraint) {
        narf_time::sleep_ms(1).await;
    }
}

/// The per-node kswapd kthread (kswapd0, kswapd1, …) — the wakeable reclaimer NARF's watermarks
/// launch. Linux's kswapd is event-driven: the allocator wakes it when a zone
/// falls below its low watermark, and it reclaims until the zone is balanced at
/// the high watermark, then sleeps. This is the faithful shape (superseding the
/// old `sleep_pumps` poll): the kthread PARKS until `kswapd_wake` signals it,
/// then:
///
/// * reclaims toward the `high` watermark (in-kernel shrinkers);
/// * if it cannot lift free off the emergency `min` floor, the remaining
///   pressure is anonymous userspace memory, so it OOM-kills the
///   highest-badness process and wakes the dedicated OOM reaper, which frees
///   the victim's pages as soon as its final task becomes quiescent;
/// * parks again once balanced.
///
/// Runs in cooperative executor (task, NOT IRQ) context, so taking the buddy
/// lock, the victim region locks, and issuing TLB shootdowns are all sound.
/// Lives here (not in `memory`) because the wake, clock, and CPU count come
/// from `narf_scheduler`, which the low-level `memory` crate cannot depend on.
// Spawned only from `run_async_demo`; gated to match so the non-boot configs
// (`kernel-test`/`boot-smoke`/`idt-selftest`) that omit that path don't warn.
#[cfg(not(any(
    feature = "kernel-test",
    feature = "boot-smoke",
    feature = "idt-selftest"
)))]
async fn kswapd_kthread(node: usize) {
    use core::sync::atomic::Ordering;
    use narf_memory::memcg::MemcgStep;
    use narf_memory::reclaim::Constraint;
    // Bound the passes per wake so a persistently-unbalanced node can't spin
    // the kthread; a still-pressured node re-wakes it on the next allocation.
    const MAX_PASSES: usize = 64;
    let mut retries = narf_memory::oom::ReclaimRetries::new();
    // The same for tasks that a policy or a cpuset keeps to some nodes, and the
    // nodes that were short last.
    let mut bound_retries = narf_memory::oom::ReclaimRetries::new();
    let mut bound_to = Constraint::None;
    let mut freed_nothing = false;
    reclaim_wait::kswapd_runs();
    loop {
        let settled = freed_nothing || narf_memory::reclaim::reclaim_goal_node(node) == 0;
        let asleep_since = narf_time::monotonic_ns();
        // Park until the allocator signals work for THIS node. Register-then-
        // recheck closes the wake/park race (a wake between the swap and the
        // store still runs).
        core::future::poll_fn(|cx| {
            if KSWAPD_WORK[node][0].swap(false, Ordering::AcqRel) {
                return core::task::Poll::Ready(());
            }
            *KSWAPD_WAKER[node][0].lock() = Some(cx.waker().clone());
            if KSWAPD_WORK[node][0].swap(false, Ordering::AcqRel) {
                core::task::Poll::Ready(())
            } else {
                core::task::Poll::Pending
            }
        })
        .await;
        let slept = narf_time::monotonic_ns().saturating_sub(asleep_since);
        narf_memory::reclaim::count_kswapd_sleep(settled, slept);

        // Consume explicit allocation-failure work once per wake. A request is
        // serviced even if the node is above its low watermark; allocation
        // failure can come from fragmentation or reclaimable slab/cache state
        // that the aggregate free-page watermark does not expose.
        let request = narf_memory::reclaim::take_reclaim_request(node);
        let requested = request.target_pages;
        let oom_requested = request.oom_authorized;
        let oom_requires_waiter = request.oom_requires_waiter;
        let request_ticket = request.ticket;
        let mut explicit_remaining = requested;

        // Memory cgroups at a limit first: the ticket completed below tells
        // the task whose charge was refused to try again.
        let mut requests = narf_memory::memcg::take_requests(node);
        let mut total_freed = 0usize;
        loop {
            // One synchronous memcg step under the memalloc scope; the
            // awaits below run outside it.
            let step = {
                let _scope = narf_memory::context::MemallocScope::reclaim();
                requests.step()
            };
            // The node's own shortage does not wait for them.
            if step != MemcgStep::Done && narf_memory::reclaim::under_low_watermark_node(node) {
                let goal = narf_memory::reclaim::reclaim_goal_node(node).clamp(64, 1024);
                total_freed = total_freed.saturating_add(kswapd_reclaim_chunk(node, 0, 1, goal));
                narf_scheduler::yield_now().await;
            }
            match step {
                MemcgStep::Done => break,
                MemcgStep::Freed => narf_scheduler::yield_now().await,
                MemcgStep::Wait(ms) => narf_time::sleep_ms(ms).await,
            }
        }

        // Batch floor scales with the online CPU count (concurrent allocators);
        // the low-watermark target also tracks the free-memory deficit.
        let cpu_floor =
            (narf_scheduler::online_cpu_set().len() as usize).saturating_mul(KSWAPD_PAGES_PER_CPU);

        // Reclaim toward the `high` watermark while pressured. This runs on
        // EVERY wake and only sheds reclaimable (clean cache) pages — it never
        // kills, so it is safe to run freely under the routine transient dips a
        // fork/vmalloc storm produces.
        let mut pass = 0;
        let mut zero_progress_passes = 0usize;
        // Once a node crosses low, keep balancing against its actual free-page
        // deficit until high. Gross eviction is not the stop condition because
        // compressed swap payload and metadata consume part of every batch.
        let mut balance_to_high = narf_memory::reclaim::under_low_watermark_node(node);
        if explicit_remaining > 0 || balance_to_high {
            narf_memory::vmstat::count_event(narf_memory::vmstat::VmEvent::Pageoutrun, 1);
        }
        while pass < MAX_PASSES
            && (explicit_remaining > 0
                || (balance_to_high && narf_memory::reclaim::reclaim_goal_node(node) > 0))
        {
            let under_low = narf_memory::reclaim::under_low_watermark_node(node);
            balance_to_high |= under_low;
            let target = if balance_to_high {
                narf_memory::reclaim::reclaim_goal_node(node)
                    .max(cpu_floor)
                    .max(explicit_remaining)
            } else {
                explicit_remaining
            };

            // Publish the pass goal and work it in parallel: leader
            // + helpers claim chunks and reclaim disjoint hash
            // partitions. Snapshot the worker count for this
            // generation; a resize applies from the next pass.
            let workers = kswapd_effective_workers(node);
            kswapd_spawn_workers(node, workers);
            narf_memory::reclaim::kswapd_publish_goal(node, target, workers);
            for helper in 1..workers {
                kswapd_wake_worker(node, helper);
            }
            kswapd_work_goal(node, 0, workers, target).await;
            // Leader barrier: OOM/ticket completion and the next
            // generation wait until every claim finishes.
            while !narf_memory::reclaim::kswapd_goal_drained(node) {
                narf_scheduler::yield_now().await;
            }
            let freed = narf_memory::reclaim::kswapd_goal_freed(node);

            if freed == 0 {
                // A CLOCK pass may only clear accessed bits. Give it one
                // allocation-free second-chance pass before treating the
                // cycle as genuinely unable to reclaim anything.
                pass += 1;
                if zero_progress_passes != 0 {
                    break;
                }
                zero_progress_passes += 1;
                narf_scheduler::yield_now().await;
                continue;
            }
            zero_progress_passes = 0;
            total_freed = total_freed.saturating_add(freed);
            explicit_remaining = explicit_remaining.saturating_sub(freed);
            balance_to_high |= narf_memory::reclaim::under_low_watermark_node(node);
            // Keep reserve-pressure fault waiters parked until this bounded
            // balancing cycle finishes. `freed` is gross reclaim progress:
            // swap metadata and compressed payload allocations can consume
            // some of it before the buddy reserve rises. Waking after the
            // first positive batch lets the fault's single retry race kswapd
            // while the reserve is still blocked and turns recoverable
            // pressure into SIGSEGV.
            pass += 1;
            narf_scheduler::yield_now().await;
        }

        // OOM-kill ONLY after a genuine exhaustion signal was paired with an
        // explicit pass on this node and that pass reclaimed nothing. A pass
        // that made progress consumes the signal but defers killing; a later
        // failed allocation can request another bounded pass. Non-requested
        // nodes cannot consume this node-scoped signal before the failing node
        // has had its reclaim opportunity.
        // A task that may use some nodes only can be short of memory although the
        // machine is not, and what was freed elsewhere is no help to it.
        let short = narf_memory::reclaim::user_memory_is_short;
        let shortage = if !oom_requested {
            None
        } else if !oom_requires_waiter && short(Constraint::None) {
            Some(Constraint::None)
        } else {
            request_ticket.and_then(|ticket| reclaim_wait::shortage_of_waiters(ticket, short))
        };
        let waiter = |constraint| {
            request_ticket.and_then(|ticket| reclaim_wait::waiter_for(ticket, constraint))
        };
        match shortage {
            Some(Constraint::None) => {
                if total_freed == 0 {
                    // The allocation could have used the memory of any node, and
                    // pages in active use as well, so none may have some to give
                    // back (Linux goes through the whole zonelist, down to
                    // priority 0, first).
                    total_freed = narf_memory::reclaim::reclaim_last_try(Constraint::None, 64);
                }
                if total_freed == 0 && short(Constraint::None) {
                    let waiter = waiter(Constraint::None);
                    kswapd_out_of_memory(Constraint::None, waiter, &mut retries).await;
                } else {
                    retries.restart();
                }
            }
            Some(constraint) => {
                bound_to = constraint;
                let freed = narf_memory::reclaim::reclaim_last_try(constraint, 64);
                if freed == 0 && short(constraint) {
                    kswapd_out_of_memory(constraint, waiter(constraint), &mut bound_retries).await;
                } else {
                    bound_retries.restart();
                }
            }
            None => {
                if total_freed != 0 || !short(Constraint::None) {
                    retries.restart();
                }
                // No waiter was found short. The request can come from one who does
                // not wait, or not yet: a page of a file is refused inside the
                // filesystem, and once more before the wait. So only room on the
                // nodes ends the count.
                if !short(bound_to) {
                    bound_retries.restart();
                }
                if (oom_requested || short(Constraint::None)) && total_freed == 0 {
                    // Refused without a shortage that shows, or by one for whom nobody is
                    // killed: the waiters try again, but not without a pause.
                    narf_time::sleep_ms(1).await;
                }
            }
        }
        freed_nothing = total_freed == 0;

        // Complete only the allocation-pressure requests this cycle consumed.
        // A proactive/background cycle has no ticket and cannot wake a fault
        // that raced it; that request remains queued for the next cycle.
        if let Some(ticket) = request_ticket {
            reclaim_wait::notify_reclaim_progress(ticket);
        }

        // Do not compact merely because order-0 reclaim ran. Linux keeps
        // kcompactd separate from kswapd, ignores order-0 wake requests, and
        // suppresses proactive compaction while kswapd is active. NARF's
        // higher-order allocator already invokes bounded direct compaction on
        // failure; running the dual scanner here makes every demand-fault
        // reclaim cycle migrate unrelated live pages.
    }
}

#[cfg(target_arch = "x86_64")]
pub mod x86_64;

#[cfg(target_arch = "aarch64")]
pub mod aarch64;

mod canary;
#[cfg(feature = "kernel-test")]
mod census;
mod cross_crate_init;
mod init_depth;
pub(crate) mod kstack_overflow;
mod measure;
mod reclaim_wait;
mod secure_boot;
/// SMP exercise for the JIT-text W^X seal. Lives here rather than in
/// `memory/` because it needs to pin a task to a peer CPU and the scheduler
/// sits above `narf-memory` in the dependency graph.
#[cfg(feature = "kernel-test")]
mod wx_smp;

/// AF_BLUETOOTH L2CAP socket over the real pump (issue #814). Lives
/// here rather than in `userspace/` because the fixture needs the
/// real narf-bluetooth stack too, and only `frame/` depends on both.
#[cfg(feature = "kernel-test")]
mod bt_l2cap_socket_e2e;

/// Called from the arch-specific boot stub once the CPU is in a state
/// capable of executing Rust: stack set up, appropriate privilege level,
/// long mode (on x86_64), and a `RawBootInfo` packed from the bootloader's
/// handoff registers.
///
/// # Safety
/// - `raw` must describe a real bootloader handoff (the arch stub
///   constructed it from the machine registers, so this holds by
///   construction).
/// - MMU / TLB / interrupt controller are in the bootloader-documented
///   state.
// ── NUMA topology hooks for narf-memory's frame allocator ──────────
//
// `narf-memory` declares these as `extern "Rust"` so it doesn't take
// a circular dependency on `narf-acpi`. We bridge here, since
// `narf-frame` is the only crate that links both.
#[unsafe(no_mangle)]
pub fn narf_phys_to_node(addr: u64) -> u32 {
    narf_memory::hotplug_node_for_phys(addr)
        .map(|node| node as u32)
        .unwrap_or_else(|| narf_acpi::memory_node(addr).unwrap_or(0))
}
#[unsafe(no_mangle)]
pub fn narf_cpu_to_node(cpu: u32) -> u32 {
    narf_acpi::cpu_node(cpu).unwrap_or(0)
}
#[unsafe(no_mangle)]
pub fn narf_node_distance(from: u32, to: u32) -> u32 {
    narf_acpi::node_distance(from, to) as u32
}
/// Online NUMA node count for sysfs/procfs/mempolicy consumers that
/// reach it through a weak hook (keeping filesystem/userspace off a
/// direct narf-acpi dep). Always >= 1.
#[unsafe(no_mangle)]
pub fn narf_numa_node_count() -> u32 {
    narf_acpi::numa_node_count().max(narf_memory::online_node_count())
}
/// CPU → NUMA node, returning `u32::MAX` when the CPU has no SRAT
/// proximity entry (so sysfs cpulist can distinguish "node 0" from
/// "unknown"). The `narf_cpu_to_node` hook above collapses that to 0.
#[unsafe(no_mangle)]
pub fn narf_cpu_node_opt(cpu: u32) -> u32 {
    narf_acpi::cpu_node(cpu).unwrap_or(u32::MAX)
}

/// Install the framebuffer console early (right after MMU init)
/// so subsequent kernel logs and panics paint to the laptop
/// screen rather than only to serial. Best-effort: skips with a
/// diagnostic line on serial if the FB phys is above the 4 GiB
/// identity map, the pixel format isn't packed RGB, or the FB
/// driver layer isn't ready.
///
/// On success, every later `console::Writer` write fans out to
/// both UART and the FB via the hook installed in
/// `narf_graphics::console::install_hooks`. The Stage::Late `fb-console-install`
/// initcall remains in place; it re-binds the hook to whichever
/// scanout `narf_fb::select_active()` picks (potentially a real
/// GPU driver instead of the bootloader-supplied generic FB).
#[allow(dead_code)] // TODO(narf): unused — reserved for a not-yet-wired path
fn try_install_early_fb_console(fb_info: narf_boot::info::FramebufferInfo) {
    use narf_graphics::{FbConsole, Pixel32};

    let phys = fb_info.addr.raw();
    let end = phys.saturating_add(fb_info.height as u64 * fb_info.pitch as u64);

    // The bootloader gave us an FB. Wrap it in a generic scanout
    // and ask narf_fb to surface it. select_active() then returns
    // the generic-fb scanout (we registered it earlier).
    let scanout = match narf_fb::select_active() {
        Some(s) => s,
        None => {
            let _ = writeln!(
                console::Writer,
                "  early-fb: skipping — no scanout registered"
            );
            return;
        }
    };
    // Mark the FB phys range Write-Combining via MTRR so the
    // memmove on scroll (one full screen worth of u32 writes per
    // newline) doesn't run at uncached-MMIO speed (~150 ns/write,
    // ~1 row per second on real-HW UEFI GOP). WC turns those
    // writes into burst transactions and shaves the scroll cost
    // by ~10×.
    //
    // The variable-MTRR window must be a power of two ≥ FB size,
    // aligned to its own size. The FB phys (UEFI GOP) is
    // typically already aligned to 64 KiB or better; we round
    // the size up to the next power-of-two ≥ end-phys. The MTRR
    // may then cover ~2× the FB extent — benign because the post-
    // FB phys is OS-reserved memory we manage.
    let fb_size = end.saturating_sub(phys);
    let pow2 = fb_size.next_power_of_two().max(0x100_000); // ≥ 1 MiB
                                                           // Align phys down to the pow2 boundary so the MTRR window
                                                           // fully covers the FB. The slop below `phys` is also OS-
                                                           // managed reserved.
    let mtrr_phys = phys & !(pow2 - 1);
    // SAFETY: CPL=0; phys + size point at a UEFI-claimed GOP FB.
    // The MTRR program runs before any cacheable mapping spans
    // this window (we're pre-MMU-rebind here in the early-FB
    // path).
    #[cfg(target_arch = "x86_64")]
    // SAFETY: Valid memory or trusted environment
    let wc_slot = unsafe { narf_arch::x86_64::mtrr::set_write_combining(mtrr_phys, pow2) };
    #[cfg(not(target_arch = "x86_64"))]
    let wc_slot: Option<u32> = None;
    let _ = mtrr_phys;

    // Map the framebuffer before the console writes a single pixel.
    //
    // This used to install the console straight onto the FB's *physical*
    // address and rely on PML4[0] covering 0..4 GiB — which is why the only
    // guard here was a "skip FBs above 4 GiB" check. The kernel no longer
    // identity-maps anything, so a UEFI GOP framebuffer at 0x8000_0000 sailed
    // through that check and then #PF'd on the first glyph. BIOS boot never
    // reaches this path (it uses bochs/virtio-gpu), so no local suite saw it.
    //
    // Mapping also removes the 4 GiB ceiling: an `ioremap`'d FB is reachable
    // wherever firmware put it.
    let fb_attrs = narf_memory::ioremap::MmioAttrs::WriteCombining;
    // SAFETY: the FB region was published by the bootloader and is owned
    // exclusively kernel-side.
    let mapped = match unsafe { narf_memory::ioremap::ioremap(phys, end - phys, fb_attrs) } {
        Ok(m) => m.va(),
        Err(_) => {
            // ioremap may not be serviceable this early on some paths; the
            // Late `fb-console-install` step maps it and installs there.
            let _ = writeln!(
                console::Writer,
                "  early-fb: deferring — could not map FB at {phys:#x} yet"
            );
            return;
        }
    };
    narf_fb::rebase_generic(mapped);

    // SAFETY: BSP, no concurrent draw; the scanout now points at the mapped
    // window installed just above.
    // SAFETY: Valid memory or trusted environment
    let fb = unsafe { scanout.framebuffer() };
    let con = FbConsole::new(fb, Pixel32::NARF_FG, Pixel32::NARF_BG);
    let (cols, rows) = (con.cols(), con.rows());
    // The installed grid can be smaller: a registered status-panel
    // footer shrinks it on install.
    let (cols, rows) = narf_graphics::install_fb_console(con).unwrap_or((cols, rows));
    narf_graphics::console::install_hooks();
    let _ = writeln!(
        console::Writer,
        "  early-fb: console installed via {} ({}x{} → {}x{} chars; wc-mtrr={:?})",
        scanout.name(),
        fb_info.width,
        fb_info.height,
        cols,
        rows,
        wc_slot,
    );
}

/// The git commit this kernel was built from, NUL-padded, for the boot
/// header. `cargo narf` writes it into the linked image
/// (`build/cargo-narf/src/dev/build_commit.rs`); a plain `cargo build`
/// leaves `unknown`, which also keeps it out of `.bss`.
#[cfg(target_arch = "x86_64")]
#[unsafe(no_mangle)]
static NARF_BUILD_COMMIT: [u8; 24] = *b"unknown\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";

/// End-of-boot splash. Pins a header to the top of the framebuffer
/// console (title bar with the kernel's at-a-glance facts, then one
/// sloth per CPU) and leaves the boot log scrolling below it. Visible when QEMU runs
/// with a display backend (`-display gtk` / `-vnc :1`); under
/// `-display none` it still paints into FB memory but isn't
/// rendered to a host window. On real hardware the panel lands on
/// the display only once the console is re-pointed at the GPU-lit
/// scanout (see `sync_fb_console_to_active_scanout`); otherwise
/// it paints into the retired GOP buffer the display no longer
/// scans out.
///
/// Its own function so its locals stay out of `_start_rust`'s frame.
#[cfg(target_arch = "x86_64")]
#[inline(never)]
fn pin_boot_header() {
    // The GPU driver may have adopted a native scanout after
    // the console was installed: re-point the console at the
    // display before painting, or the panel lands in the
    // retired GOP buffer and the sloths never appear.
    sync_fb_console_to_active_scanout();
    let backend = match narf_arch::effective_backend() {
        narf_arch::DomainBackend::Pks => "pks",
        narf_arch::DomainBackend::Mte => "mte",
        narf_arch::DomainBackend::Pcid => "pcid",
        narf_arch::DomainBackend::Sfi => "sfi",
        narf_arch::DomainBackend::Unenforced => "none",
    };
    let cpu_count = narf_lib::smp::cpu_count();
    let numa_nodes = if narf_memory::is_numa_aware() {
        (0..narf_memory::FRAME_MAX_NUMA_NODES)
            .filter(|&i| narf_memory::node_free(i) > 0)
            .count() as u32
    } else {
        1
    };
    let bound = narf_drivers::bound_drivers().len() as u32;
    // Drivers that took a device on and failed, plus boot steps that
    // reported an error. Hardware that is not there is neither, and nor is
    // a device narf leaves alone on purpose. The boot log names each one
    // ("probe: ... -> err", "init: ... -> error").
    let step_errors: u32 = narf_init::Stage::ALL
        .iter()
        .map(|&stage| narf_init::stats(stage).error)
        .sum();
    let problems = narf_bus::failed_pci_devices() as u32 + step_errors;
    // SAFETY: reads a live static. Volatile, because the bytes were patched
    // after the compiler saw them.
    let commit = unsafe { core::ptr::read_volatile(&raw const NARF_BUILD_COMMIT) };
    let commit = core::str::from_utf8(&commit)
        .ok()
        .map(|commit| commit.trim_end_matches('\0'))
        .filter(|commit| !commit.is_empty());
    let cpu = narf_arch::x86_64::ident::read();
    let info = narf_graphics::BootInfo {
        arch: "x86_64",
        version: env!("CARGO_PKG_VERSION"),
        commit,
        cpu_count,
        numa_nodes,
        bound_drivers: bound,
        backend,
        cpu_model: narf_arch::x86_64::ident::brand_str(&cpu),
        // `/proc/meminfo`'s MemTotal.
        mem_bytes: narf_memory::frame::stats().total as u64 * 4096,
        problems,
    };
    if narf_graphics::render_splash(&info) {
        let _ = writeln!(
            console::Writer,
            "  splash: end-of-boot header pinned ({} drivers, {} cpus, {} nodes, {} problems)",
            bound,
            cpu_count,
            numa_nodes,
            problems
        );
    }
}

/// Re-point the installed framebuffer console at the scanout the
/// display is actually showing, if it isn't already there.
///
/// The console is installed early on the bootloader GOP buffer, and
/// the only rebase (`fb-wc-remap`) runs before the GPU driver lights
/// its native scanout: adoption (`narf_fb::adopt`) moves the
/// registry's scanout record but never the installed console, so
/// after native modeset the console — and the end-of-boot splash
/// painted through it — lands in a buffer the display no longer
/// scans out. The sloths never appear.
///
/// Called right before the end-of-boot splash, when the GPU drivers
/// have finished their boot modesets and any console pause has been
/// resumed. A no-op when the console already matches the active
/// scanout (same base + geometry), and a no-op when no console is
/// installed or no scanout is active.
///
/// Same geometry, different mapping: rebase in place, preserving
/// scrollback. Different geometry: reinstall on the active scanout;
/// `FbConsole::new` clears only the text region (the top beacon band
/// is preserved) and the splash repaints the screen anyway.
#[cfg(target_arch = "x86_64")]
fn sync_fb_console_to_active_scanout() {
    use narf_graphics::{FbConsole, Pixel32};

    let Some(scanout) = narf_fb::select_active() else {
        return;
    };
    // SAFETY: BSP, no concurrent draw; `framebuffer()` wraps the
    // live mapping the active scanout publishes.
    // SAFETY: Valid memory or trusted environment
    let fb = unsafe { scanout.framebuffer() };
    // Read the installed console's geometry, then drop the lock:
    // both `rebase_installed` and `install_fb_console` take the
    // lock themselves.
    enum Action {
        None,
        Rebase,
        Reinstall,
    }
    let action = {
        let mut g = narf_graphics::console::GLOBAL_FB_CONSOLE.lock();
        let Some(con) = g.as_mut() else {
            return;
        };
        let cur = con.fb_mut();
        if cur.base() == fb.base()
            && cur.width == fb.width
            && cur.height == fb.height
            && cur.stride == fb.stride
        {
            Action::None
        } else if cur.width == fb.width && cur.height == fb.height && cur.stride == fb.stride {
            Action::Rebase
        } else {
            Action::Reinstall
        }
    };
    match action {
        Action::None => {}
        Action::Rebase => {
            // SAFETY: `fb.base()` is the active scanout's mapped
            // virt, covering stride*height*4 bytes; the mapping
            // outlives the console (adopted scanouts are never
            // unmapped). Rebase is in place: no clear, scrollback
            // and cursor preserved.
            // SAFETY: Valid memory or trusted environment
            unsafe { narf_graphics::console::rebase_installed(fb.base()) };
        }
        Action::Reinstall => {
            let con = FbConsole::new(fb, Pixel32::NARF_FG, Pixel32::NARF_BG);
            narf_graphics::install_fb_console(con);
        }
    }
}

/// `_OSC` for every present ACPI PCI root (Linux `negotiate_os_control`):
/// ask each root's firmware which PCIe features NARF may take over and
/// record the answer in `narf_bus::pci_osc`, which the `pcieport`
/// driver, the AER and hot-plug interrupt walks and ASPM/LTR setup
/// follow. A refusal, an error or no `_OSC` leaves AER, native hot-plug
/// and DPC with firmware on that root. Under `pcie_ports=compat` the
/// roots are still queried, asking for nothing, as Linux does to report
/// support; `native` / `dpc-native` override firmware for the port
/// services.
fn negotiate_pci_osc() {
    use narf_aml::pci_osc::OscOutcome;
    let over = narf_bus::pci_osc::apply_cmdline_override();
    let request = if over.compat {
        0
    } else {
        narf_aml::pci_osc::NARF_REQUEST
    };
    let note = if over.compat {
        ", port services off (pcie_ports=compat)"
    } else if over.native {
        ", port services overridden by pcie_ports=native"
    } else if over.dpc_native {
        ", except DPC (pcie_ports=dpc-native)"
    } else {
        ""
    };
    for root in narf_aml::pci_osc::pci_roots() {
        let Some(osc) = narf_aml::pci_osc::negotiate_root(&root, request) else {
            let _ = writeln!(
                console::Writer,
                "  acpi: {root}: can't evaluate _SEG or _BBN, root skipped"
            );
            continue;
        };
        narf_bus::pci_osc::record_root(narf_bus::pci_osc::RootGrant {
            segment: osc.segment,
            bus_start: osc.bus_start,
            bus_end: osc.bus_end,
            control: osc.outcome.control(),
            os_controls: matches!(osc.outcome, OscOutcome::Granted(_)),
        });
        let _ = match osc.outcome {
            OscOutcome::Granted(mask) => writeln!(
                console::Writer,
                "  acpi: {root} _OSC: OS controls {mask:#x} \
                 (domain {:04x} buses {:02x}-{:02x}){note}",
                osc.segment,
                osc.bus_start,
                osc.bus_end
            ),
            other => writeln!(
                console::Writer,
                "  acpi: {root} _OSC: platform retains control of PCIe features ({other:?}){note}"
            ),
        };
    }
}

/// Parse `stop_at=<stage>` and `safe_mode[=...]` from the structured
/// kernel command-line ([`narf_boot::args`]). Returns the highest stage
/// that should run; defaults to `Stage::Late` (run everything). Unknown
/// stage names are ignored with no error — diagnostics-only. Multiple
/// `stop_at=` tokens take the earliest (lowest) stage.
fn parse_stop_at(args: &narf_boot::KernelCmdline) -> narf_init::Stage {
    use narf_init::Stage;
    let mut last = Stage::Late;
    for val in args.values("stop_at") {
        let s = match val {
            "early" => Stage::Early,
            "core" => Stage::Core,
            "postcore" => Stage::PostCore,
            "arch" => Stage::Arch,
            "subsys" => Stage::Subsys,
            "fs" => Stage::Fs,
            "device" => Stage::Device,
            "late" => Stage::Late,
            _ => continue,
        };
        if (s as u8) < (last as u8) {
            last = s;
        }
    }
    // Stop after Subsys: the kernel core, drivers registry, ACPI, MMU +
    // heap are up; PCI probe, FS mount, FB-console, and userspace spawn
    // are all skipped. `safe_mode` accepts a bare flag or `safe_mode=N`.
    if args.has_key("safe_mode") && (Stage::Subsys as u8) < (last as u8) {
        last = Stage::Subsys;
    }
    last
}

/// PCID domain-enforcer setup: snapshot the kernel bootstrap PML4 and
/// allocate + register one private PML4 (with its
/// per-domain PDPT) for each of the 16 domains.
///
/// This MUST run AFTER the MMU handoff (`init_mmu` installs the final
/// kernel PML4 and rewrites CR3) and AFTER the buddy allocator is
/// populated from the memory map (`init_from_map`): `pcid::init`
/// snapshots CR3 as the bootstrap PML4, and `new_user_pml4_on` both
/// reads CR3 to clone the kernel half AND needs a live buddy to get
/// frames. Running it in the early-features block (before the handoff)
/// snapshotted the bootloader's stale PML4 and hit an empty buddy, so
/// every clone failed → 0 domains registered → strict isolation silently
/// degraded to the shared-bootstrap fallback (only observable under PCID,
/// i.e. KVM / real silicon — TCG CI never enables it).
#[cfg(target_arch = "x86_64")]
fn setup_pcid_domains() {
    // The caller has already attempted to enable PCIDE for process contexts.
    // `enable_pcide` declines on a CPU whose CPUID does not advertise PCID,
    // and without CR4.PCIDE `pcid::enter_domain` returns an inert guard: every
    // crossing it is supposed to confine runs on the kernel's own CR3. Naming
    // that state beats selecting an enforcer that enforces nothing, which
    // reads as protection both in the boot log and in `effective_backend()`.
    //
    // Only the BSP has run yet, so this catches "no CPU can enforce". The
    // mixed case (BSP can, some AP cannot) is not knowable here and is
    // reported after AP bring-up instead.
    if !narf_arch::x86_64::pcid::pcide_enabled() {
        narf_arch::set_effective_backend(narf_arch::DomainBackend::Unenforced);
        let _ = writeln!(
            console::Writer,
            "  domain enforcer: NONE — no PKS and CR4.PCIDE unavailable; \
             driver domains are NOT isolated"
        );
        // Skip the 16 per-domain PML4 clones and their private PDPTs. Nothing
        // will switch to them, so building them only spends frames.
        return;
    }
    // SAFETY: PCIDE is on, so a PCID-tagged CR3 is meaningful.
    unsafe {
        narf_arch::x86_64::pcid::init();
    }
    // Spread domain D's PML4 onto NUMA node (D % num_nodes) for locality.
    let num_nodes = if narf_memory::is_numa_aware() {
        let mut n = 0usize;
        for i in 0..narf_memory::FRAME_MAX_NUMA_NODES {
            if narf_memory::node_free(i) > 0 {
                n = i + 1;
            }
        }
        n.max(1)
    } else {
        1
    };
    narf_memory::asid_alloc::allocator_init();
    narf_memory::per_domain_root::init();
    let mut registered = 0u8;
    for domain in 0u8..16 {
        let node = (domain as usize) % num_nodes;
        // SAFETY: paging on, buddy populated, identity map covers low frames.
        match unsafe { narf_memory::paging::new_user_pml4_on(node) } {
            Ok(phys) => {
                // SAFETY: domain<16; phys is a valid 4 KiB frame.
                unsafe {
                    narf_arch::x86_64::pcid::set_domain_pml4(domain, phys.raw());
                }
                let _ = narf_memory::per_domain_root::register_root(
                    narf_lib::id::DomainId::new(domain),
                    phys.raw(),
                );
                registered += 1;
            }
            Err(_) => break,
        }
    }
    // SAFETY: pcid::init has run; PML4s are registered; identity map covers
    // low frames.
    let private_pdpts = unsafe { narf_memory::domain::init_per_domain_pdpts() }.unwrap_or_default();
    narf_arch::set_effective_backend(narf_arch::DomainBackend::Pcid);
    // Report the CR4.PCIDE the BSP actually has, not a literal. This used to
    // print "CR4.PCIDE=1" unconditionally, which is exactly wrong on a host
    // where `enable_pcide` declined: the banner announced an enforcer that
    // cannot enforce. `pcide_enabled` reads the cached CR4 for this CPU.
    let _ = writeln!(
        console::Writer,
        "  domain enforcer: pcid (CR4.PCIDE={}, {} PML4 clones, \
         {} private PDPTs at slots 256..=271; cross-domain \
         access to private VAs faults at PML4 level)",
        u8::from(narf_arch::x86_64::pcid::pcide_enabled()),
        registered,
        private_pdpts
    );
    // Confine the shared upper-half slots the clone snapshot pulled in.
    // `init_per_domain_pdpts` above confines 256..=271; this handles the slots
    // that live outside the private range but still must not be visible to
    // every domain. Today that is BPF's text/stack and arena windows, which
    // `reserve_kernel_slots` deliberately installs BEFORE the clones exist so
    // the snapshot captures them -- correct for task address spaces, too broad
    // for the domain clones. Under PKS these regions are confined by their PTE
    // keys; slot presence is the only granularity PCID has.
    //
    // See `narf_memory::domain::CONFINED_SLOTS` for the policy table and for
    // why FRAME (loads and JITs) and BPF (the CR3 current during a program
    // run) keep their entries.
    // SAFETY: the clones were registered above, this is the BSP, and no CPU
    // can switch to a clone before the enforcer is announced.
    let confined = unsafe { narf_memory::domain::confine_shared_slots() };
    let _ = writeln!(
        console::Writer,
        "  domain enforcer: pcid confined {} shared PML4 {} outside the \
         private range (BPF text/stack slot {}, arena slot {}) to FRAME+BPF",
        confined,
        if confined == 1 { "entry" } else { "entries" },
        narf_memory::bpf_text::BPF_TEXT_PML4_SLOT,
        narf_memory::bpf_text::BPF_ARENA_PML4_SLOT
    );
}

/// Log the boot CPU's flaws, one line each with what is done about it, as
/// Linux's `cpu_select_mitigations` does. Speculative Store Bypass, and a
/// Spectre v2 mitigation that was deselected, are logged where they are
/// selected; a selected one that this CPU does not have is logged here, once
/// the CPU's policy is applied.
///
/// Its own frame: `_start_rust`'s stays on the boot stack.
#[cfg(target_arch = "x86_64")]
#[inline(never)]
fn log_cpu_flaws() {
    use narf_arch::x86_64::{
        cpu_bugs::{CpuBug, CpuFacts},
        spec_ctrl,
    };
    let facts = CpuFacts::read();
    // A CPU without any speculation control publishes none.
    let controls =
        narf_arch::speculation::x86_controls(narf_arch::narf_arch_cpu_id()).unwrap_or_default();
    if facts.bugs().has(CpuBug::SpectreV2)
        && spec_ctrl::spectre_v2_status().kernel
        && !controls.auto_ibrs
        && (!controls.ibrs || facts.legacy_ibrs())
    {
        let _ = writeln!(console::Writer, "Spectre V2 : Vulnerable");
    }
    for (flaw, status) in facts.boot_report(controls.ibrs) {
        let _ = writeln!(console::Writer, "{flaw}: {status}");
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn _start_rust(raw: RawBootInfo) -> ! {
    // Status-panel diag: first non-firmware phase. set_phase is a
    // single atomic store — safe from very-early boot before any
    // allocator is alive.
    narf_memory::diag::set_phase(narf_memory::diag::BootPhase::StartRust);
    #[cfg(target_arch = "x86_64")]
    let _early_fb: Option<narf_boot::info::FramebufferInfo> = {
        if raw.magic == narf_boot::x86_64::multiboot2::BOOT_MAGIC {
            let info_ptr = raw.payload.raw() as usize;
            // SAFETY: `raw.magic` just matched `BOOT_MAGIC`, so the
            // bootloader contract guarantees `payload` points at the
            // multiboot2 info struct that `framebuffer` walks.
            // SAFETY: Valid memory or trusted environment
            unsafe { narf_boot::x86_64::multiboot2::framebuffer(info_ptr) }
        } else {
            None
        }
    };

    // Step 1: bring up the early serial console before doing anything else,
    // so any failure from here on is visible.
    #[cfg(target_arch = "x86_64")]
    {
        // 16550A COM1 at I/O port 0x3F8 — hard-coded default. Real detection
        // lands with the ACPI/FDT parse in Wave 2.
        console::early_init(narf_memory::PhysAddr::new(0x3F8), UartKind::Uart16550);
    }
    #[cfg(target_arch = "aarch64")]
    {
        // The UART the devicetree names (the Pi 4's PL011 uart0 at
        // 0xfe20_1000, or its mini-UART at 0xfe21_5040 when firmware
        // routes stdout-path there), or QEMU virt's PL011 at
        // 0x0900_0000 when it names none the boot page tables map.
        // SAFETY: boot CPU, boot identity map still installed, the loader's
        // devicetree untouched.
        let (console_base, console_clock_hz, console_kind) =
            unsafe { narf_boot::aarch64::select_console(&raw, crate::aarch64::loaded_low()) };
        let uart_kind = match console_kind {
            narf_firmware_fdt::console::ConsoleKind::Pl011 => UartKind::Pl011,
            narf_firmware_fdt::console::ConsoleKind::Bcm2835Aux => UartKind::Bcm2835Aux,
        };
        console::early_init_with_clock(console_base, uart_kind, console_clock_hz);

        // Physical relocation must move the active BSP stack with the image.
        // Catch a stale direct-map alias before the source image is donated to
        // the buddy and turns the failure into a much later ELR=0 crash.
        let sp: u64;
        // SAFETY: reading SP at EL1 has no side effects.
        unsafe {
            core::arch::asm!("mov {sp}, sp", sp = out(reg) sp, options(nomem, nostack));
        }
        let stack_phys = sp
            .checked_sub(narf_memory::KERNEL_PHYS_OFFSET)
            .expect("aarch64 BSP stack is outside the direct map");
        let (image_start, image_end) = narf_memory::kaslr::image_phys_bounds();
        assert!(
            (image_start..image_end).contains(&stack_phys),
            "aarch64 BSP stack was not physically relocated"
        );
    }

    if let Some(level) = narf_boot::args().console_loglevel() {
        console::klog::set_console_loglevel(level);
    }
    // From here on a panic knows whether `panic=` wants a restart, and how.
    console::panic_setup(narf_boot::args().tokens());
    narf_power::reboot::install_panic_restart();

    let _ = writeln!(
        console::Writer,
        "NARF Stage 1 Wave 1 — hello from a bare kernel."
    );
    let arch_name = if cfg!(target_arch = "x86_64") {
        "x86_64"
    } else if cfg!(target_arch = "aarch64") {
        "aarch64"
    } else {
        "unknown"
    };
    let _ = writeln!(
        console::Writer,
        "  arch: {} | backend: {:?}",
        arch_name,
        narf_arch::BACKEND
    );

    // Install the IDT so any exception from here on becomes a structured
    // panic instead of a silent triple-fault. Wave 2 will extend this
    // with GDT/TSS and per-IST stacks for NMI, #DF, #MC, #DB.
    #[cfg(target_arch = "x86_64")]
    {
        // SAFETY: first call, BSP, pre-AP.
        unsafe {
            x86_64::init_traps();
        }
        let _ = writeln!(
            console::Writer,
            "  idt: loaded — 32 CPU-exception vectors routed"
        );

        // EFER.NXE — make PTE bit 63 mean "no execute" instead of
        // reserved. Defensive against firmware paths (some real
        // Phoenix/Renoir UEFI fast-paths) that skip Limine's NXE
        // setup. Without this, every user data/stack PTE with
        // NO_EXEC=1 triggers a reserved-bit #PF on first access
        // (QEMU TCG is lax about this; real silicon isn't).
        // SAFETY: CPL=0, pre-userspace, idempotent if already set.
        unsafe {
            narf_arch::x86_64::msr::enable_nxe();
        }

        // PAT — Linux `pat_bp_init` + the boot CPU's `pat_cpu_init`: choose
        // the layout (WB, WC, UC-, UC, WB, WP, UC-, WT), fill the cache-mode
        // table the page-table encoders consult, and program this CPU under
        // the SDM cache-disable sequence. Every AP programs the same value
        // in `_ap_start_rust`; S3 resume reprograms the boot CPU.
        //
        // Report a failure rather than discarding it: with PAT disabled the
        // cache-mode table degrades every WC request to UC-, which is
        // correct, just slow, so nothing else would notice.
        // SAFETY: CPL=0, single-threaded boot (no AP started yet), IDT live
        // for the recoverable WRMSR, and no mapping selects a non-zero PAT
        // slot before this point.
        if let Err(error) = unsafe { narf_arch::x86_64::pat::bp_init() } {
            assert!(
                error == narf_arch::x86_64::pat::PatError::Disabled,
                "PAT layout could not be established: {:?}",
                error
            );
            let _ = writeln!(
                console::Writer,
                "  pat: {:?} — write-combining requests degrade to UC-",
                error
            );
        }

        // Baseline CPU validation. Reads CPUID + CR4 + EFER and
        // refuses to proceed only if a TRULY required bit is off
        // (long-mode, NX, EFER.LME/NXE, CR4.PAE). Other bits get
        // logged + beacon-painted but don't gate boot — they're
        // useful diagnostics, not preconditions. The narrower
        // gate avoids halting on kernel-test QEMU profiles that
        // don't expose Invariant TSC or some CR4 enables.
        // SAFETY: CPL=0; validate() reads CPUID + RDMSR.
        let cpuval = unsafe { narf_arch::x86_64::cpu_validate::validate() };
        let fatal: Option<&'static str> = if !cpuval.long_mode {
            Some("CPUID: Long Mode missing")
        } else if !cpuval.nx {
            Some("CPUID: NX missing")
        } else if !cpuval.efer_lme_on {
            Some("EFER.LME not enabled")
        } else if !cpuval.efer_nxe_on {
            Some("EFER.NXE not enabled (after enable_nxe — wrmsr was rejected?)")
        } else if !cpuval.cr4_pae_on {
            Some("CR4.PAE not enabled")
        } else {
            None
        };
        let _ = writeln!(
            console::Writer,
            "  cpu-validate: NX={} SMEP={}/{} SMAP={}/{} OSXSAVE={}/{} \
             EFER.LME={} EFER.NXE={} CR4.PAE={} fsgsbase={} invariant_tsc={}",
            cpuval.nx,
            cpuval.smep,
            cpuval.cr4_smep_on,
            cpuval.smap,
            cpuval.cr4_smap_on,
            cpuval.xsave,
            cpuval.cr4_osxsave_on,
            cpuval.efer_lme_on,
            cpuval.efer_nxe_on,
            cpuval.cr4_pae_on,
            cpuval.cr4_fsgsbase_on,
            cpuval.invariant_tsc,
        );
        match fatal {
            None => {}
            Some(why) => {
                let _ = writeln!(console::Writer, "  cpu-validate: FATAL — {}", why);
                // Halt with CLI+HLT loop so the operator sees the
                // message instead of crashing into a userspace
                // fault five stages later.
                #[allow(clippy::empty_loop)]
                loop {
                    // SAFETY: CLI + HLT at CPL=0 is the canonical
                    // "stop here, IRQ-quiet" idle.
                    // SAFETY: Valid memory or trusted environment
                    unsafe {
                        core::arch::asm!("cli; hlt", options(nomem, nostack));
                    }
                }
            }
        }
    }

    // `mitigations=` (Linux `mitigations_parse_cmdline`): the global switch
    // the selections below start from. Recorded before any of them reads it.
    {
        use narf_arch::mitigations;
        let selection = mitigations::parse_cmdline(
            narf_boot::args().tokens(),
            mitigations::ARCH_HAS_ATTACK_VECTORS,
            |unsupported| {
                let _ = writeln!(console::Writer, "{unsupported}");
            },
        );
        mitigations::select(selection);
        // Linux `cpu_print_attack_vectors`, which only x86 has.
        #[cfg(target_arch = "x86_64")]
        {
            let _ = writeln!(console::Writer, "{selection}");
        }
        // NARF's only arm64 mitigation is SSBS, always on. Linux would turn
        // it off here; NARF has no arm64 mode that runs tasks without it.
        #[cfg(target_arch = "aarch64")]
        if selection.off() {
            let _ = writeln!(
                console::Writer,
                "mitigations=off: the Spectre-v4 (SSBS) mitigation stays on"
            );
        }
    }

    // Spectre v2: whether the baseline protects the kernel (Automatic IBRS
    // or IBRS) and sets STIBP, from `mitigations=` (Linux
    // `spectre_v2_select_mitigation`, `spectre_v2_user_select_mitigation`).
    // A deselected half is logged with Linux's line for it
    // (`spectre_v2_strings[SPECTRE_V2_NONE]`,
    // `spectre_v2_user_strings[SPECTRE_V2_USER_NONE]`).
    #[cfg(target_arch = "x86_64")]
    {
        use narf_arch::x86_64::spec_ctrl;
        let spectre_v2 = spec_ctrl::select_spectre_v2_mitigation();
        if spec_ctrl::spectre_v2_bug_present() {
            if !spectre_v2.kernel {
                let _ = writeln!(console::Writer, "Spectre V2 : Vulnerable");
            }
            // Linux says nothing about user space on a CPU without STIBP.
            if !spectre_v2.stibp && spec_ctrl::features().stibp {
                let _ = writeln!(console::Writer, "Spectre V2 : User space: Vulnerable");
            }
        }
    }

    // Speculative Store Bypass: one mode for the system, selected here from
    // `spec_store_bypass_disable=` / `nospec_store_bypass_disable`,
    // `mitigations=` and the boot CPU, before any CPU applies its policy
    // (Linux `ssb_select_mitigation`). The default is per-task control
    // through prctl; the line below is the one Linux logs.
    #[cfg(target_arch = "x86_64")]
    {
        use narf_arch::x86_64::spec_ctrl;
        let selection = spec_ctrl::parse_ssb_cmdline(narf_boot::args().tokens());
        if let Some(value) = selection.ignored {
            let _ = writeln!(
                console::Writer,
                "Speculative Store Bypass: Ignoring unknown spec_store_bypass_disable option ({value})."
            );
        }
        let ssb = spec_ctrl::select_ssb_mitigation(selection.cmd);
        if ssb.bug {
            let _ = writeln!(
                console::Writer,
                "Speculative Store Bypass: {}",
                ssb.mode.as_str()
            );
        }
    }

    // Apply the protected boot policy on the BSP itself. The API is
    // current-CPU scoped so future per-core policy changes cannot silently
    // weaken siblings. APs repeat this before becoming scheduler-visible.
    // SAFETY: privileged boot context; no untrusted task can run yet.
    let speculation_state = unsafe {
        narf_arch::speculation::configure_current_cpu(narf_arch::speculation::Policy::Protected)
    };
    assert!(
        speculation_state != narf_arch::speculation::State::Failed,
        "speculation-control transition failed on BSP"
    );

    // PaX-style security init — runs before any user-mode entry and
    // before the first task spawn. Order is sensitive: SMEP/SMAP both
    // depend on CR4 being writable (CPL=0, post-paging), KPTI detect
    // depends on CPUID + IA32_ARCH_CAPABILITIES, canary depends on the
    // RDRAND/RDSEED probe. Doing it here (post cpu_validate, pre
    // Features::probe / domain bring-up) gives all of those a stable
    // foundation. Per security-hardening doctrine: do not gate behind
    // a runtime knob — SMEP/SMAP are mandatory floors.
    #[cfg(target_arch = "x86_64")]
    {
        use narf_arch::x86_64::{kpti, smap, smep};

        // SMEP — fault on instruction fetch from a U=1 page at CPL=0.
        // No-op if CPU doesn't advertise; otherwise flip CR4.20.
        if smep::supported() {
            // SAFETY: SMEP supported; flipping CR4.20 has no other
            // prerequisite at CPL=0 post-paging.
            // SAFETY: Valid memory or trusted environment
            unsafe {
                smep::enable();
            }
        }
        // SMAP — fault on data access to a U=1 page from CPL=0 outside
        // an EFLAGS.AC bracket. Same shape.
        if smap::supported() {
            // SAFETY: SMAP supported; CR4.21 flip is benign here.
            unsafe {
                smap::enable();
            }
        }
        // SSE / FXSR — required for SSE2 instruction execution. SSE2
        // is architectural on x86_64 so no CPUID gate; CR4.OSFXSR
        // (bit 9) is the OS opt-in that makes `movq %xmm0` etc.
        // legal. Without it, a musl-static binary's TLS init memcpy
        // (`movq %rbx, %xmm0`) raises #UD and the task dies with
        // SIGILL before reaching main. The same call has unmasked x87
        // and SIMD exceptions reported as #MF and #XM, which are the
        // task's SIGFPE.
        // SAFETY: CPL=0; SSE2 is architectural.
        unsafe {
            narf_arch::x86_64::sse::enable();
            // Linux enables FSGSBASE on every supporting CPU and uses
            // WRFSBASE/RDFSBASE for task TLS switches. Besides avoiding an
            // intercepted WRMSR on every pthread handoff, this completes the
            // CR4 enable matrix required by arch/security-hardening.md §3.2.
            narf_arch::x86_64::user_mode::enable_fsgsbase();
            let mut cr4 = narf_arch::x86_64::cr::read_cr4();
            cr4 |= narf_arch::x86_64::cr::CR4_OSXSAVE;
            narf_arch::x86_64::cr::write_cr4(cr4);
            narf_arch::x86_64::xsave::enable_default();
            // Select the per-task FPU save method now that XCR0 is set:
            // XSAVE/XRSTOR of the full enabled state (AVX/AVX-512) when the
            // CPU supports it, else the FXSAVE fallback. Without this, AVX-512
            // (zmm) state is lost across a context switch — glibc, which uses
            // zmm in startup, then faults on a corrupted pointer.
            narf_arch::x86_64::xsave::init_task_fpu();
            // Probe memcpy/memset/memmove dispatch capabilities now
            // that XCR0 is set, so the first large copy does not pay
            // CPUID and AVX/AVX-512 selection is confirmed against
            // the live XCR0. Vector paths stay dormant until the
            // kernel SIMD guard registers (see x86_64::memops).
            narf_arch::x86_64::memops::init();

            let c = narf_arch::x86_64::xsave::caps();
            let enabled = narf_arch::x86_64::xsave::read_xcr0();
            let _ = core::fmt::Write::write_fmt(
                &mut console::Writer,
                core::format_args!(
                    "  xsave: supported={:x} enabled={:x} avx={} avx512={}\n",
                    c.xcr0_supported,
                    enabled,
                    enabled & narf_arch::x86_64::xsave::XSAVE_AVX != 0,
                    enabled & narf_arch::x86_64::xsave::XSAVE_AVX512_GROUP
                        == narf_arch::x86_64::xsave::XSAVE_AVX512_GROUP
                ),
            );
        }
        // Meltdown: Renoir + Phoenix come back Posture::Native. There is no
        // page-table isolation, so a CPU with the flaw is Vulnerable.
        let pti = kpti::detect();
        let _ = writeln!(
            console::Writer,
            "  hardening: SMEP={} SMAP={} FSGSBASE={} KPTI={:?} SPEC={:?}",
            smep::is_enabled(),
            smap::is_enabled(),
            narf_arch::x86_64::cr::cached_cr4() & narf_arch::x86_64::cr::CR4_FSGSBASE != 0,
            pti,
            speculation_state,
        );
        log_cpu_flaws();

        // Initialise the global stack canary from RDRAND/RDSEED.
        // Subsequent stack-protected functions will see a real value
        // instead of the static-init sentinel.
        canary::init_global_canary();

        // Populate the global PostureReport so observability has a
        // single source of truth for "which hardening knobs are live".
        {
            use core::sync::atomic::Ordering;
            let p = &narf_security::posture::REPORT;
            p.smep.store(smep::is_enabled(), Ordering::Release);
            p.smap.store(smap::is_enabled(), Ordering::Release);
            p.kpti.store(
                match pti {
                    kpti::Posture::Native => narf_security::posture::Posture::Native.as_byte(),
                    kpti::Posture::Vulnerable => {
                        narf_security::posture::Posture::Vulnerable.as_byte()
                    }
                },
                Ordering::Release,
            );
            // KASLR and canary always ran. W^X is enforced by the
            // mmap/mprotect layer (compile-time / runtime). ro_after_init
            // is set once we cross mark_init_complete().
            p.kaslr.store(true, Ordering::Release);
            p.canary.store(true, Ordering::Release);
            p.w_xor_x.store(true, Ordering::Release);
        }
    }

    // The same canary on arm64, from RNDR where the CPU has it. Only the boot
    // CPU runs, and this function, which never returns, is the only one with
    // the initial value in its frame.
    #[cfg(target_arch = "aarch64")]
    {
        canary::init_global_canary();
        narf_security::posture::REPORT
            .canary
            .store(true, core::sync::atomic::Ordering::Release);
    }

    // Stage 2 feature probe. Print what the CPU supports; gate
    // per-feature enables on explicit CPUID presence so the kernel
    // boots on pre-PKS / pre-UIPI hardware (with degraded behaviour
    // in later stages rather than a boot panic).
    #[cfg(target_arch = "x86_64")]
    {
        // SAFETY: CPUID is always legal at CPL=0.
        let feats = unsafe { narf_arch::x86_64::Features::probe() };
        let _ = writeln!(
            console::Writer,
            "  features: nx={} tsc_inv={} pku={} pks={} uipi={} rdseed={} rdrand={} hybrid={}",
            feats.nx,
            feats.invariant_tsc,
            feats.pku,
            feats.pks,
            feats.uipi,
            feats.rdseed,
            feats.rdrand,
            feats.hybrid
        );

        // PKU is separate from PKS: it exposes the user-mode PKRU register,
        // while PKS keeps enforcing framekernel domains through IA32_PKRS.
        // Modern Linux userspace (notably Chromium) legitimately executes
        // RDPKRU, so advertising CPUID.PKU without CR4.PKE would make a valid
        // instruction #UD. CR4 is per-CPU; AP bring-up mirrors this below.
        if feats.pku {
            // SAFETY: CPUID confirmed PKE support and no userspace has run.
            unsafe {
                narf_arch::x86_64::pku::enable_current_cpu();
            }
            let _ = writeln!(console::Writer, "  pku: enabled (CR4.PKE=1)");
        }

        // Record the BSP's hybrid CPU type. CPUID leaf 0x1A
        // EAX[31:24] is per-LP — APs populate their own slots
        // during _ap_start_rust. Gated on the Hybrid feature bit so
        // we don't read leaf 0x1A on silicon that doesn't define
        // it (returns zero anyway, which decodes to Unknown — the
        // gate is purely to skip the extra CPUID for the AMD /
        // pre-Alder-Lake common case).
        //
        // SAFETY: BSP logical id is 0 (TSC_AUX defaults to 0 and
        // we don't write it on the BSP). CPUID at CPL=0 is always
        // legal. The set_cpu_type / read_hybrid_cpu_type pair is
        // documented as "must run on the CPU whose slot you're
        // writing" — we're on the BSP writing slot 0.
        let bsp_cpu_type = if feats.hybrid {
            // SAFETY: CPUID legal at CPL=0.
            let raw = unsafe { narf_arch::x86_64::cpuid::read_hybrid_cpu_type() };
            narf_lib::percpu::CpuType::from_raw(raw)
        } else {
            narf_lib::percpu::CpuType::Unknown
        };
        narf_lib::percpu::set_cpu_type(0, bsp_cpu_type);

        // Domain-enforcer selection. PKS is the fast path (single
        // WRMSR per crossing); when it's absent — typically AMD
        // silicon or pre-SPR Intel — fall back to the PCID enforcer:
        // CR3 swap with PCID-preserve, plus per-domain PML4 *divergence*
        // (strict isolation) wired in `setup_pcid_domains()` after the MMU
        // handoff. PKS is armed here; PCID is deferred (see below).
        if feats.pks {
            // SAFETY: CPUID confirmed PKS support.
            unsafe {
                let cr4 = narf_arch::x86_64::cr::read_cr4();
                narf_arch::x86_64::cr::write_cr4(cr4 | narf_arch::x86_64::cr::CR4_PKS);
                narf_arch::x86_64::msr::wrmsr(
                    narf_arch::x86_64::msr::IA32_PKRS,
                    narf_arch::x86_64::pks::pkrs_for_neutral_frame(),
                );
            }
            narf_arch::x86_64::pks::mark_active();
            narf_arch::set_effective_backend(narf_arch::DomainBackend::Pks);
            let _ = writeln!(
                console::Writer,
                "  domain enforcer: pks (CR4.PKS=1, IA32_PKRS=neutral FRAME+TCB)"
            );
        }
        // PCID enforcer setup (the !PKS fallback) is DEFERRED to
        // `setup_pcid_domains()`, called AFTER the MMU handoff + buddy
        // populate further down. Doing it here snapshotted the stale
        // bootloader PML4 and hit an empty buddy → 0 domains registered.
        // See setup_pcid_domains() for the full ordering rationale.

        // NX enable. PTE bit 63 (NO_EXEC) is reserved-zero unless
        // IA32_EFER.NXE=1. Flipping the bit at boot makes subsequent
        // `PtFlags::NO_EXEC` mappings actually block execution.
        if feats.nx {
            // SAFETY: CPUID confirmed NX support.
            unsafe {
                use narf_arch::x86_64::msr::{rdmsr, wrmsr, IA32_EFER, IA32_EFER_NXE};
                let efer = rdmsr(IA32_EFER);
                wrmsr(IA32_EFER, efer | IA32_EFER_NXE);
            }
            let _ = writeln!(
                console::Writer,
                "  nx: enabled (IA32_EFER.NXE=1, PTE NO_EXEC active)"
            );
        } else {
            let _ = writeln!(console::Writer, "  nx: unavailable");
        }

        // CPU identification + per-silicon errata application.
        // Errata table covers Zen 1 1474, Zen 2 Zenbleed
        // (CVE-2023-20593), Zen 4 1485, plus a Zen 5 detection
        // marker. apply_for_current_cpu walks the table and
        // applies every entry whose vendor/family/model/stepping
        // match the BSP. Idempotent — APs call the same function
        // from `_ap_start_rust`.
        let cpu = narf_arch::x86_64::ident::read();
        let brand = narf_arch::x86_64::ident::brand_str(&cpu);
        let _ = writeln!(
            console::Writer,
            "  cpu: {} (vendor {:?}, family {:#x}, model {:#x}, stepping {})",
            brand,
            cpu.vendor,
            cpu.family,
            cpu.model,
            cpu.stepping
        );
        // SAFETY: CPL=0; per-entry SAFETY notes apply; gated by
        // vendor/family/model match.
        // SAFETY: Valid memory or trusted environment
        let (applied, n) = unsafe { narf_arch::x86_64::errata::apply_for_current_cpu() };
        if n == 0 {
            let _ = writeln!(console::Writer, "  errata: no entries matched this CPU");
        } else {
            let _ = writeln!(console::Writer, "  errata: applied {} entries:", n);
            for e in &applied[..n] {
                let _ = writeln!(console::Writer, "    - {}", e);
            }
        }

        // LAPIC init — always runs. `init_bsp` first tries x2APIC
        // mode (MSR-based access); on platforms where the BIOS
        // refuses the IA32_APIC_BASE.EXTD bit (some AMD silicon,
        // QEMU TCG without explicit `+x2apic`) it falls back to
        // xAPIC MMIO mode. Either path leaves the LAPIC in a known
        // state with SIVR enabled, every LVT masked except
        // LVT_ERROR, and the diagnostic handlers installed — all
        // load-bearing for the first `sti` not delivering a
        // BIOS-time stale-vector IRQ into an unhandled slot and
        // cascading into #DF.
        //
        // The previous gate (`if feats.x2apic`) skipped the entire
        // block on TCG / non-x2APIC hosts, leaving the LAPIC in
        // its BIOS-default state — CI's #DF after `tsc: calibrated`
        // was the consequence.
        //
        // SAFETY: CPL=0; LAPIC is always present on long-mode
        // x86_64 silicon; init_bsp handles both x2APIC and xAPIC
        // paths internally.
        // SAFETY: Valid memory or trusted environment
        unsafe {
            narf_interrupts::x86_64::apic::init_bsp();
        }
        let x2apic_active = narf_interrupts::x86_64::apic::X2APIC_ACTIVE
            .load(core::sync::atomic::Ordering::Acquire);
        let _ = writeln!(
            console::Writer,
            "  apic: {} active, 8259 PICs masked",
            if x2apic_active { "x2APIC" } else { "xAPIC" }
        );

        // KVM paravirt: one-hypercall IPI broadcasts and preempted-vCPU
        // TLB-flush elision. Detection is signature-gated, so this is a
        // no-op on bare metal / TCG / non-KVM hypervisors. The BSP's
        // steal-time area registers here; each AP registers its own in
        // `_ap_start_rust`.
        let (pv_send_ipi_supported, pv_tlb) = narf_memory::kvm_pv::detect();
        narf_memory::kvm_pv::register_steal_time_current_cpu();
        // kvmclock guest side (#3549): BSP registers its pvclock
        // area plus the global wall-clock area; APs register
        // their own pvclock areas in `_ap_start_rust`. All
        // feature-gated no-ops off KVM.
        narf_memory::kvm_pv::register_kvmclock_current_cpu();
        narf_memory::kvm_pv::register_wall_clock();
        let _ = writeln!(
            console::Writer,
            "  kvm-pv: send_ipi=off (supported={}) tlb_flush={} kvmclock={}",
            pv_send_ipi_supported,
            pv_tlb,
            narf_memory::kvm_pv::kvmclock_available()
        );

        // Per-task kernel-stack retargeting is independent of the LAPIC
        // access mode. Both x2APIC and the xAPIC fallback run user tasks on
        // their own kernel stacks, so both must update TSS.rsp0 and the
        // SYSCALL gs:[8] stack pointer on every task handoff. Keeping these
        // hooks inside the x2APIC-only IPI block left the xAPIC path using the
        // shared executor stack; a cooperative yield then saved a task
        // continuation over the executor continuation and crashed nightly
        // OCI during fork/exec.
        narf_scheduler::set_kernel_stack_hook(super::x86_64::gdt::set_task_kernel_stack);
        // Reader counterpart: nested polls restore the outer task's stack top
        // rather than the per-CPU baseline.
        narf_scheduler::set_get_kernel_stack_hook(super::x86_64::percpu::kernel_stack_top);

        // TLB-shootdown IPI fan-out. This used to be gated on
        // `x2apic_active`, because `send_fixed_ipi` had no xAPIC path and
        // there was genuinely no way to interrupt a peer without the ICR
        // MSR. The comment described the consequence as cross-CPU
        // invalidation falling "back to the per-CPU INVLPG only" — i.e. in
        // xAPIC mode a shootdown silently left stale TLB entries live on
        // every other CPU, which is a correctness hole, not a degradation.
        // It also meant the handler below was never installed, so a peer
        // that did receive a shootdown IPI had nothing to ACK it and the
        // sender's ack-wait (documented as one that must not time out)
        // spun forever.
        //
        // `send_fixed_ipi` now programs the xAPIC ICR over MMIO, so every
        // hook here works in both APIC modes and the gate is gone. The
        // TSC-deadline hook is fine either way: it branches on
        // X2APIC_ACTIVE internally, and IA32_TSC_DEADLINE is an ordinary
        // MSR gated on CPUID.01H:ECX[24], not an x2APIC register.
        {
            // Install the TLB-shootdown IPI handler now — APs may
            // call shoot_va once they come up, and the handler must
            // be live before the first IPI lands.
            narf_interrupts::x86_64::ipi::install();
            // Reschedule IPI: notification-only handler (being interrupted is
            // the point) plus the scheduler's sender hook. The target drains
            // its cross-core wake inbox at the next executor round boundary,
            // outside hard-IRQ context where queue growth is permitted.
            narf_interrupts::install_resched_ipi();
            // Remote earlier hrtimer (`trigger_dyntick_cpu`): the same IPI,
            // whose handler re-programs the target's clockevent.
            narf_scheduler::narf_time::hrtimer::set_remote_kick(|cpu| {
                narf_interrupts::x86_64::apic::send_fixed_ipi_cpu(
                    cpu as usize,
                    narf_interrupts::VECTOR_RESCHED,
                );
            });
            narf_scheduler::set_resched_ipi_hook(|cpu| {
                narf_interrupts::x86_64::apic::send_fixed_ipi_cpu(
                    cpu as usize,
                    narf_interrupts::VECTOR_RESCHED,
                );
            });
            // Scheduler clockevents: execution/replenishment deadlines and
            // periodic-tick restart after tickless idle. The hook retains its
            // historical name; idle no longer arms a recovery timer.
            // `arm_tsc_deadline_if_earlier` only pulls the deadline IN, never
            // pushes it out, so it can't delay a sooner real wake.
            narf_scheduler::set_idle_backstop_hook(|deadline| {
                narf_interrupts::x86_64::apic::arm_tsc_deadline_if_earlier(deadline);
            });
            // Wire the memory subsystem's `invlpg_global` to
            // broadcast through this IPI surface. After this call,
            // every unmap_4kb fans out to peer CPUs.
            narf_memory::paging::set_shootdown_hook(|va| {
                // SAFETY: x2APIC online, IPI handler installed.
                // tag=0 → handler uses plain INVLPG (this hook fires
                // from kernel-side mapping mutations that don't know
                // which PCID owns the entry).
                // SAFETY: Valid memory or trusted environment
                unsafe {
                    narf_interrupts::x86_64::ipi::shoot_va(va, 0);
                }
            });
            // Range hook: one IPI for a contiguous run of pages.
            narf_memory::paging::set_range_shootdown_hook(|va, pages| {
                // SAFETY: x2APIC online, IPI handler installed.
                unsafe {
                    narf_interrupts::x86_64::ipi::shoot_range(va, pages, 0);
                }
            });
            // Full-flush hook: one IPI for a whole-address-space batch
            // invalidation (fork COW WRITE-strip, exit teardown) — the
            // Linux flush_tlb_mm shape. Without it those paths paid a
            // per-page broadcast + ack-wait, which made every fork of a
            // large process take ~0.5 s (stress-ng --sigrt's "hang").
            narf_memory::paging::set_full_shootdown_hook(|| {
                // SAFETY: x2APIC online, IPI handler installed.
                unsafe {
                    narf_interrupts::x86_64::ipi::shoot_full();
                }
            });
            // Install the unified `narf_memory::tlb_shootdown::shootdown`
            // → IPI fan-out hook so the asid/pcid-isolation surface
            // also benefits from cross-CPU dispatch.
            narf_interrupts::install_tlb_shootdown_bridge();
            // membarrier(2)'s expedited commands: a real cross-CPU barrier
            // rendezvous, not a notification. Gated on x2APIC for the same
            // reason as the shootdown bridge — without it there is no way to
            // interrupt a peer, and `remote_barrier` then reports itself
            // unavailable so the syscall stops advertising those commands.
            narf_interrupts::install_membarrier_ipi();
            // Let a CPU spinning on an IrqSafeSpinLock (IRQs masked) drain a
            // shootdown a peer published to it — otherwise the peer's ack-wait
            // would spin to its cap and give up, stranding a stale TLB on a
            // shared address space. Only meaningful with the IPI surface live
            // (i.e. x2APIC), which is exactly this block.
            narf_lib::sync::set_lock_spin_hook(|| {
                // SAFETY: CPL=0; poll_pending_shootdown only consumes this
                // CPU's pending shootdown cells and INVLPGs.
                unsafe {
                    narf_interrupts::x86_64::ipi::poll_pending_shootdown();
                }
            });
        }
    }

    // A debug kernel says when locks are taken in an order that can deadlock.
    // In the kernel-test image the harness asks after each test.
    #[cfg(not(feature = "kernel-test"))]
    narf_lib::lockdep::set_report_hook(|report| {
        let _ = writeln!(console::Writer, "WARNING: {report}");
    });

    // aarch64 feature probe — mirrors the x86_64 block above. Gates
    // the MTE/GICv3/PAC enable on actual silicon support so the same
    // kernel image boots across CPU variants.
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: MRS of ID_AA64* is always legal at EL1.
        let feats = unsafe { narf_arch::aarch64::Features::probe() };
        // SAFETY: CNTFRQ_EL0 is always readable.
        let hz = unsafe { narf_arch::aarch64::cpuid::generic_timer_hz() };
        let _ = writeln!(
            console::Writer,
            "  features: mte={} pauth={} bti={} gicv3_sr={} cntfrq={}Hz",
            feats.mte,
            feats.pauth,
            feats.bti,
            feats.gicv3_sysreg,
            hz
        );

        // Calibrate the counter scale from CNTFRQ_EL0 (issue #2654):
        // without this the kernel runs on the identity fallback
        // (`mult = 1, shift = 0`), under which NTP steering cannot be
        // expressed at all. The kernel-test boot runs through here too,
        // so the kt suite gets the calibrated scale as well.
        let cntfrq_hz = narf_time::calibrate_clocks();
        if cntfrq_hz != 0 {
            let _ = writeln!(
                console::Writer,
                "  time: counter calibrated to {} Hz via CNTFRQ_EL0",
                cntfrq_hz
            );
        }

        // Domain-enforcer selection.
        //
        // `Mte` at last, and only because the claim is now true end to end.
        // For most of this backend's life it reported an enforcer that never
        // flipped `SCTLR_EL1.TCF`; then it honestly reported `Unenforced`
        // while MTE guarded the BPF arena but nothing guarded driver domains.
        // Both halves now hold: module images are mapped `ATTR_TAGGED` with
        // one tag per domain, the loader relocates them at a tagged VA so
        // their own accesses match, and `modules::domain::enter` flips TCF, so
        // a pointer into another domain's image faults. Pinned by
        // `smoke_module_domain_untagged_access_faults_in_scope`.
        if feats.mte >= 2 {
            narf_arch::set_effective_backend(narf_arch::DomainBackend::Mte);
            let _ = writeln!(
                console::Writer,
                "  domain enforcer: mte (SCTLR_EL1.TCF=Sync inside domain \
                 scopes; module images Tagged Normal, one tag per domain)"
            );
            // Say what it does not cover, in the same breath. MTE has 16 tags
            // and NARF has 16 domains, but tag 15 is what every untagged
            // kernel pointer already reads as, so fifteen usable tags must
            // cover sixteen domains and one goes untagged. FRAME is the one:
            // it is the TCB, its memory is not Tagged Normal anyway, and
            // `enter_domain` leaves it reachable from everywhere by design.
            // An operator should not have to read the source to learn that
            // one domain is exempt.
            let _ = writeln!(
                console::Writer,
                "  mte: FRAME (domain 0) is untagged by design — 15 usable \
                 tags cover 16 domains, and the TCB is the one given up"
            );
        } else {
            narf_arch::set_effective_backend(narf_arch::DomainBackend::Unenforced);
            let _ = writeln!(
                console::Writer,
                "  domain enforcer: NONE — no MTE and no fallback; \
                 driver domains are NOT isolated"
            );
        }

        // Install EL1 vector table so exceptions route through Rust
        // handlers instead of whatever default state the bootloader
        // left.
        // SAFETY: first call, BSP, IRQs masked (DAIF left as boot
        // defaults; we'll explicitly unmask later).
        // SAFETY: Valid memory or trusted environment
        unsafe {
            aarch64::init_traps();
        }
        // Dynamic TCB arena installs after the MMU handoff and
        // kernel-slot reservation below: before that, Tcb*
        // allocations are early-pool storage (never heap),
        // adopted and tagged at install.
        let _ = writeln!(
            console::Writer,
            "  vbar_el1: loaded — 16 EL1 vectors routed"
        );

        // ACPI-preferred firmware discovery (#3222): record the EFI
        // handoff early and parse MADT/GTDT/SPCR before the GIC probe,
        // so a valid ACPI description drives the interrupt controller,
        // timer PPI and console UART live — not merely published for
        // later consumers. Any refusal leaves the DT description
        // authoritative wholesale (Daniel, 2026-12-10; Linux arm64
        // `acpi_disabled` fallback shape).
        // SAFETY: pre-MMU boot environment, single-threaded, the same
        // environment `parse_raw` below reads the DTB/EFI handoff in.
        let early_rsdp = unsafe { narf_boot::aarch64::early_efi_rsdp(&raw) };
        let acpi_gic = early_rsdp.and_then(|rsdp| {
            // SAFETY: RSDP + table chain in the direct map (checked in
            // `early_efi_rsdp`); checksums verified inside the walk.
            match unsafe { narf_acpi::parse_madt_gic_tables(rsdp) } {
                Ok(d) => {
                    let _ = writeln!(
                        console::Writer,
                        "  acpi: early MADT GIC discovery ({} CPU(s), {} redistributor range(s), {} ITS, GTDT {})",
                        d.cpus, d.redistributor_ranges, d.translators, d.gtdt
                    );
                    // GTDT timer PPI replaces the architectural default.
                    if let Some(gtdt) = narf_acpi::madt_gic::discovered_gtdt() {
                        if narf_interrupts::aarch64::set_timer_ppi_from_gtdt(
                            gtdt.non_secure_el1_interrupt,
                        ) {
                            let _ = writeln!(
                                console::Writer,
                                "  acpi: GTDT timer PPI {}",
                                gtdt.non_secure_el1_interrupt
                            );
                        }
                    }
                    // SPCR PL011 becomes the boot console when the boot
                    // page tables map it Device.
                    if let Some(spcr) = narf_acpi::spcr_info() {
                        if spcr.iface == 3
                            && spcr.addr_space_id == 0
                            && narf_boot::aarch64::select_spcr_console(
                                spcr.base,
                                crate::aarch64::loaded_low(),
                            )
                        {
                            console::early_init(
                                narf_memory::PhysAddr::new(spcr.base),
                                console::UartKind::Pl011,
                            );
                            let _ = writeln!(
                                console::Writer,
                                "  acpi: SPCR PL011 console at {:#x}",
                                spcr.base
                            );
                        }
                    }
                    narf_interrupts::aarch64::gic::probe_acpi(feats.gicv3_sysreg)
                }
                Err(e) => {
                    let _ = writeln!(
                        console::Writer,
                        "  acpi: early MADT GIC discovery refused: {e:?} (DT GIC description stands)"
                    );
                    None
                }
            }
        });

        // GIC bring-up. ACPI MADT first (above); otherwise version
        // (v2 / v3) and register windows come from the devicetree, and
        // `probe` falls back to the QEMU virt GICv3 bases only when
        // the tree has no GIC node and the v3 sysreg interface exists.
        // Selecting the backend here, once, before any IRQ is
        // unmasked, is what lets the trap path branch on a boot constant.
        // SAFETY: pre-MMU, low RAM identity-mapped (the same environment
        // `parse_raw` below reads the DTB in).
        let dtb = unsafe { narf_boot::aarch64::locate_dtb(&raw) };
        let gic = match acpi_gic {
            Some(desc) => Ok((desc, narf_interrupts::aarch64::gic::ProbeSource::Acpi)),
            // SAFETY: BSP, IRQs masked, before init_bsp; the DTB pointer
            // is identity-reachable and header-validated inside `probe`.
            None => unsafe {
                narf_interrupts::aarch64::gic::probe(dtb.map(|p| p.raw()), feats.gicv3_sysreg)
            },
        };
        match gic {
            Ok((desc, source)) => {
                // SAFETY: probe selected a backend; still at EL1 with IRQs
                // masked.
                unsafe {
                    narf_interrupts::aarch64::init_bsp();
                }
                let _ = writeln!(
                    console::Writer,
                    "  gic: {:?} enabled (dist {:#x}, {} {:#x}, {:?}), timer PPI {} unmasked",
                    desc.version,
                    desc.dist.base,
                    if narf_interrupts::aarch64::gic::is_v2() {
                        "cpu-if"
                    } else {
                        "redist"
                    },
                    desc.cpu.base,
                    source,
                    narf_interrupts::aarch64::timer_ppi()
                );
                // membarrier(2)'s cross-CPU barrier SGI. A TLB shootdown needs
                // none on aarch64: inner-shareable TLBI broadcasts in hardware,
                // a peer's memory barrier does not.
                narf_interrupts::install_membarrier_ipi();
            }
            Err(e) => {
                let _ = writeln!(
                    console::Writer,
                    "  gic: no usable interrupt controller ({e:?}) — IRQs stay masked"
                );
            }
        }
    }

    // Boot-time domain enumeration — STAGE1.md exit-gate #5. Confirm the
    // authoritative DomainId table from security-model/ §4.1 is the one
    // `narf_lib::id` declares at compile time.
    {
        use narf_lib::id::DomainId;
        const DOMAINS: &[(DomainId, &str)] = &[
            (DomainId::FRAME, "FRAME"),
            (DomainId::CAPS, "CAPS"),
            (DomainId::MEMORY_MGR, "MEMORY_MGR"),
            (DomainId::SCHED, "SCHED"),
            (DomainId::HOST, "HOST"),
            (DomainId::TRACER, "TRACER"),
            (DomainId::KEYS, "KEYS"),
            (DomainId::ACPI, "ACPI"),
            (DomainId::USERSPACE_K, "USERSPACE_K"),
            (DomainId::DRIVER_0, "DRIVER_0"),
            (DomainId::DRIVER_1, "DRIVER_1"),
            (DomainId::DRIVER_2, "DRIVER_2"),
            (DomainId::DRIVER_3, "DRIVER_3"),
            (DomainId::DRIVER_4, "DRIVER_4"),
            (DomainId::BPF, "BPF"),
            (DomainId::SCRATCH, "SCRATCH"),
        ];
        let _ = writeln!(
            console::Writer,
            "  domains: {} declared (Stage 1 all PKS/MTE-off, rights = all-allow)",
            DOMAINS.len()
        );
    }

    // Step 2: parse the bootloader handoff into a validated BootInfo.
    // SAFETY: the raw struct came from the arch stub; bootloader contract.
    let boot_result = unsafe {
        #[cfg(target_arch = "x86_64")]
        {
            narf_boot::x86_64::parse_raw(&raw)
        }
        #[cfg(target_arch = "aarch64")]
        {
            narf_boot::aarch64::parse_raw(&raw, crate::aarch64::loaded_low())
        }
    };

    match boot_result {
        Ok(info) => {
            // SAFETY: Single-threaded boot path.
            unsafe {
                RAW_BOOT_INFO = Some(raw);
                BOOT_INFO = Some(info.clone());
            }
            let _ = writeln!(
                console::Writer,
                "  boot info: {} memory region(s), uart_phys={:?}",
                info.memory_map.len(),
                info.uart_phys
            );
            let mut usable_bytes: u64 = 0;
            for r in info.memory_map {
                if r.kind == narf_boot::MemRegionKind::Usable {
                    usable_bytes = usable_bytes.saturating_add(r.len);
                }
            }
            let _ = writeln!(
                console::Writer,
                "  usable RAM: {} MiB",
                usable_bytes / (1024 * 1024)
            );

            // Stage the bootloader-supplied initramfs (if any) so
            // Stage::Late consumers (firmware scanner, /boot mount,
            // userspace init binary loader) can borrow it. Done
            // BEFORE the frame allocator goes live so the
            // bootloader's reserved phys range is still
            // unambiguously identity-mapped readable.
            if let Some(region) = info.initramfs {
                // SAFETY: bootloader contract — the region is reserved
                // memory of exactly `region.len` bytes carrying a CPIO
                // newc archive. `narf-initramfs` parses + leaks the
                // result so the lifetime extends to kernel shutdown.
                //
                // Pass the DIRECT-MAP address, not the raw physical one.
                // The archive slice is `&'static` and is read long after
                // boot -- every `exec` of a staged binary walks it -- so it
                // must stay reachable once a user CR3 is live, and user
                // address spaces no longer carry the low identity map.
                // SAFETY: Valid memory or trusted environment
                let staged = unsafe {
                    narf_initramfs::stage_from_phys(
                        "boot-initramfs",
                        region.start.kernel_ptr::<u8>() as u64,
                        region.len,
                        false,
                    )
                };
                match staged {
                    Ok(()) => {
                        let _ = writeln!(
                            console::Writer,
                            "  initramfs: staged {} byte(s) at phys {:#x}",
                            region.len,
                            region.start.raw()
                        );
                    }
                    Err(e) => {
                        let _ = writeln!(console::Writer, "  initramfs: parse rejected ({:?})", e);
                    }
                }
            }

            // Bring the frame allocator online. Exclude the kernel image
            // itself so we don't hand out our own code/data as free frames.
            // Physical bounds from the linker-populated high-half word, not
            // from the addresses of `__kernel_start` / `__kernel_end`: those
            // symbols hold physical values, and referencing them from
            // kernel-half code needs a PC-relative page reference across
            // ~512 GiB, which aarch64 ADRP cannot make.
            let (kstart, kend) = narf_memory::kaslr::image_phys_bounds();

            // Cache-alias policy must know reserved RAM as well as pages
            // donated to the allocator. A bootloader's undifferentiated
            // Reserved entries may include PCI MMIO and cannot be called RAM.
            let mut known_ram: alloc::vec::Vec<narf_memory::UsableRegion> = info
                .memory_map
                .iter()
                .filter(|r| {
                    matches!(
                        r.kind,
                        narf_boot::MemRegionKind::Usable
                            | narf_boot::MemRegionKind::AcpiReclaimable
                            | narf_boot::MemRegionKind::AcpiNvs
                            | narf_boot::MemRegionKind::Kernel
                    )
                })
                .map(|r| narf_memory::UsableRegion {
                    start: r.start,
                    len: r.len,
                })
                .collect();
            known_ram.push(narf_memory::UsableRegion {
                start: narf_memory::PhysAddr::new(kstart),
                len: kend - kstart,
            });
            // SAFETY: validated boot map, once on the BSP before allocator
            // donation; the explicit final range is this kernel's RAM image.
            unsafe { narf_memory::frame::register_boot_ram(&known_ram) };

            let regions: alloc::vec::Vec<narf_memory::UsableRegion> = info
                .memory_map
                .iter()
                .filter(|r| r.kind == narf_boot::MemRegionKind::Usable)
                .map(|r| narf_memory::UsableRegion {
                    start: r.start,
                    len: r.len,
                })
                .collect();
            // aarch64: the TTBR1 linear map is a fixed window ending at
            // `direct_map_phys_end` (2 GiB), so RAM above it cannot be
            // reached through `kernel_ptr`. Drop it here, before the
            // hugepage and KASAN carves below place anything in it, and
            // say how much was left out (Linux's arm64 memblock init also
            // drops memory its linear region cannot cover).
            #[cfg(target_arch = "aarch64")]
            let regions = {
                let limit = narf_memory::direct_map_phys_end();
                let (kept, dropped) = narf_memory::frame::clip_regions_below(&regions, limit);
                if dropped != 0 {
                    let _ = writeln!(
                        console::Writer,
                        "  memory: ignoring {} MiB of RAM at or above {:#x} (outside the linear map)",
                        dropped / (1024 * 1024),
                        limit
                    );
                }
                kept
            };

            // Hugepage pre-reservation: parse cmdline `hugepages_2m=N`
            // and `hugepages_1g=N`; carve naturally-aligned chunks
            // out of the usable regions BEFORE the buddy gets them.
            // Whatever's left (head misalignment + tail of each
            // region) is donated to the buddy via init_from_map.
            let want_2m = narf_boot::args()
                .parse_value::<usize>("hugepages_2m")
                .unwrap_or(0);
            let want_1g = narf_boot::args()
                .parse_value::<usize>("hugepages_1g")
                .unwrap_or(0);
            // The kernel window maps whole 2 MiB leaves over
            // `[delta, delta + window bytes)`, but only `[kstart, kend)`
            // inside that span IS the image. Every other window-mapped frame
            // — the pre-image leaves when the image is physically relocated,
            // the low-RAM span below a non-relocated image's 1 MiB load
            // address, and the 2 MiB rounding tail past `kend` — aliases
            // ordinary RAM under a writable higher-half VA. Handing any of
            // them to the buddy is exactly what
            // `smoke_kernel_window_does_not_alias_buddy_frames` forbids: a
            // frame later given to user memory would stay reachable through
            // a second kernel mapping. (The non-relocated low-RAM case was
            // the one this exclusion used to miss — the window covers
            // phys 0 upward, the sub-1 MiB usable chunk went to the buddy,
            // and the smoke failed on every boot.)
            //
            // Reserve those frames rather than declining to map them:
            // `text_poke` relies on the window aliasing this span, and
            // dropping the leaves costs ~50 tests (BPF pack sealing, module
            // loading). See the window loop in `x86_64/mmu.rs`. Cost: the
            // sub-image span (≤ 1 MiB unrelocated) plus the rounding tail
            // (< 2 MiB).
            let phys_delta = narf_memory::kaslr::image_phys_delta();
            #[cfg(target_arch = "x86_64")]
            let window_end = phys_delta
                .saturating_add(narf_memory::x86_64::mmu::kernel_window_leaves() << 21)
                .max(kend);
            #[cfg(not(target_arch = "x86_64"))]
            let window_end = kend;
            let window_start = narf_memory::mmu::KERNEL_WINDOW_PHYS_BASE.saturating_add(phys_delta);
            // The relocation stub rebases the BSP's direct-map stack alias by
            // the physical delta before entering Rust, so no execution state
            // remains in the source image.  Only the relocated image/window is
            // excluded; the source copy is ordinary reclaimable RAM.
            #[cfg(target_arch = "aarch64")]
            let exclude_buf = [(window_start.min(kstart), window_end)];
            #[cfg(target_arch = "aarch64")]
            let kernel_exclude: &[(u64, u64)] = &exclude_buf;
            #[cfg(not(target_arch = "aarch64"))]
            let exclude_buf = [(window_start.min(kstart), window_end)];
            #[cfg(not(target_arch = "aarch64"))]
            let kernel_exclude: &[(u64, u64)] = &exclude_buf;
            let huge_excludes = if want_2m > 0 || want_1g > 0 {
                // SAFETY: `regions` is the bootloader's usable-RAM map, the
                // loaded kernel is explicitly protected, and this one-shot
                // call runs before `init_from_map` donates the same RAM to the
                // buddy. Firmware and boot metadata are non-usable map entries.
                unsafe {
                    narf_memory::hugepage::reserve_from_regions(
                        &regions,
                        kernel_exclude,
                        want_2m,
                        want_1g,
                    )
                }
            } else {
                alloc::vec::Vec::new()
            };
            let mut excludes: alloc::vec::Vec<(u64, u64)> =
                alloc::vec::Vec::with_capacity(1 + huge_excludes.len());
            excludes.extend_from_slice(kernel_exclude);
            excludes.extend(huge_excludes.iter().copied());

            // Keep the initramfs out of the buddy.
            //
            // `narf_initramfs` parses the CPIO in place and leaks a `&'static`
            // view of it: every entry's name AND contents are borrowed from
            // these physical frames for the life of the kernel. Nothing was
            // reserving them, so the buddy handed them out and the archive was
            // overwritten under us. The corruption is size-dependent, which is
            // why it hid for so long -- a small archive can survive by luck,
            // while a larger one loses pages. Symptoms were a staged binary
            // that boot-time enumeration listed correctly but `execve` could
            // not find (clobbered name), and a large binary that loaded and ran
            // but whose .data read back as zeroes (clobbered mid-file page) --
            // the latter looked exactly like a loader bug.
            if let Some(r) = info.initramfs {
                let lo = r.start.raw() & !0xFFF;
                let hi = (r.start.raw() + r.len + 0xFFF) & !0xFFF;
                if hi > lo {
                    excludes.push((lo, hi));
                }
            }

            // KASAN: reserve a flat shadow byte-array (1 byte / 8 memory
            // bytes) covering [0, ram_top) out of the buddy, so the software
            // outline check (memory/src/kasan.rs) can poison freed slab
            // blocks. Carved from a usable region's tail and kept
            // out of the buddy via `excludes`; it is reached through the
            // direct map once the MMU comes up below, then zeroed + armed.
            // `init`/`arm` run after `release_early_ceiling` so the
            // mapping is guaranteed live.
            #[cfg(feature = "kasan")]
            let kasan_shadow: Option<(u64, u64)> = {
                let ram_top = regions
                    .iter()
                    .map(|r| r.start.raw() + r.len)
                    .max()
                    .unwrap_or(0);
                let ps = narf_memory::PAGE_SIZE;
                let shadow_len = ((ram_top >> 3) + ps - 1) & !(ps - 1);
                // Carve from the LOWEST-start region that fits, not the
                // largest: on a 2-node machine the largest region is the high
                // NUMA node, and gutting its tail starves that node's local
                // allocations (SRAT setup then OOMs with GiB still free). The
                // low region is node 0, which the kernel already lives in.
                //
                // Placement must ALSO avoid every range already in
                // `excludes` — above all the relocated kernel image + its
                // window span. That span sits inside a Usable region (the
                // boot map's Kernel entry names the ORIGINAL load address),
                // and on a high KASLR slide it reaches into the region's
                // tail, exactly where a naive tail carve lands; zeroing the
                // shadow there would memset the kernel's own .bss — live
                // page tables included — mid-boot. Step the candidate span
                // down below each intersecting exclusion until it is clear;
                // the common no-overlap case keeps the historical tail spot.
                let mut placed: Option<u64> = None;
                if shadow_len > 0 {
                    let mut candidates: alloc::vec::Vec<&narf_memory::UsableRegion> =
                        regions.iter().filter(|r| r.len >= shadow_len).collect();
                    candidates.sort_by_key(|r| r.start.raw());
                    'regions: for r in candidates {
                        let region_start = r.start.raw();
                        let mut cand_end = region_start + r.len;
                        while cand_end >= region_start + shadow_len {
                            let cand_start = cand_end - shadow_len;
                            let blocker = excludes
                                .iter()
                                .filter(|b| b.0 < cand_end && b.1 > cand_start)
                                .map(|b| b.0)
                                .min();
                            match blocker {
                                None => {
                                    placed = Some(cand_start);
                                    break 'regions;
                                }
                                Some(bstart) => cand_end = bstart & !(ps - 1),
                            }
                        }
                    }
                }
                match placed {
                    Some(shadow_phys) => {
                        excludes.push((shadow_phys, shadow_phys + shadow_len));
                        let _ = writeln!(
                            console::Writer,
                            "  kasan: shadow {} MiB reserved @ {:#x} (ram_top {:#x})",
                            shadow_len / (1024 * 1024),
                            shadow_phys,
                            ram_top
                        );
                        Some((ram_top, shadow_phys))
                    }
                    _ => {
                        let _ = writeln!(
                            console::Writer,
                            "  kasan: DISABLED — no region fits {} MiB shadow",
                            shadow_len / (1024 * 1024)
                        );
                        None
                    }
                }
            };

            // SAFETY: first call, BSP, memory map came from parse_raw
            // which validated magic + min-RAM.
            // SAFETY: Valid memory or trusted environment
            unsafe {
                narf_memory::init_from_map(&regions, &excludes);
            }

            // Register the generic framebuffer if provided by the bootloader.
            if let Some(fb_info) = info.framebuffer {
                let fb = narf_graphics_driver::generic::GenericFb::new(
                    fb_info.addr.raw(),
                    fb_info.width,
                    fb_info.height,
                    fb_info.pitch,
                    fb_info.bpp,
                );
                narf_fb::register_generic(fb);
                let _ = writeln!(
                    console::Writer,
                    "  generic-fb: registered {}x{} at {:#x}",
                    fb_info.width,
                    fb_info.height,
                    fb_info.addr.raw()
                );
            }

            let s = narf_memory::frame_stats();
            let _ = writeln!(
                console::Writer,
                "  frames: total {} / free {} / reserved {} ({} MiB usable)",
                s.total,
                s.free,
                s.reserved,
                (s.free as u64) * narf_memory::PAGE_SIZE / (1024 * 1024)
            );

            // Size the file page-cache reclaim from RAM (Linux-shaped): let
            // the cache grow to ~half of RAM as a hard backstop, but reclaim
            // clean pages once free memory falls below ~3% of total so the
            // *watermark*, not a fixed cap, is the primary limiter. Sized here
            // because total RAM is only known after the frame allocator inits.
            narf_filesystem::page_cache::set_default_capacity_pages(s.total / 2);
            narf_filesystem::page_cache::set_low_watermark_pages(s.total / 32);

            // Install the central reclaim watermarks (min/low/high) — the
            // single free-memory pressure signal the reclaim subsystem
            // (direct reclaim, future kswapd) keys off. See
            // memory/src/reclaim.rs. The watermarks are per address zone
            // (Dma32/Normal) since Phase 1; `init_watermarks_from_allocator`
            // also installs the auto-sized lowmem reserve
            // (max(64 MiB, Dma32/256)). Sized from the allocator's live
            // per-zone totals (managed pages only), not from `s.total`,
            // which includes reserved frames that are not in any zone.
            narf_memory::reclaim::init_watermarks_from_allocator();
            // Lowmem-reserve override: `lowmem_reserve=<MiB>` on the kernel
            // command line replaces the auto-sized Dma32 reserve; `0` or
            // absent keeps the auto size. See memory/src/reclaim.rs.
            if let Some(mib) = narf_boot::args()
                .parse_value::<u64>(narf_memory::reclaim::LOWMEM_RESERVE_CMDLINE_KEY)
            {
                narf_memory::reclaim::set_lowmem_reserve_mib(mib);
            }
            // Start the kswapd-analogue: proactive background reclaim on the
            // cooperative executor (sleep_pumps), rate-limited to ~100 ms, so
            // memory pressure is relieved BEFORE an allocation fails rather
            // than only reactively in the alloc-failure path.
            // Wire the wakeable kswapd/OOM-reaper kthread's wake hook now (a
            // plain fn-pointer store). The allocator calls it when a userspace
            // allocation pushes against the `min` reserve. The kthread itself
            // is SPAWNED later (in `run_async_demo`), once the scheduler's ready
            // queues exist — `spawn` here, before `scheduler::init`, would panic.
            narf_memory::reclaim::set_kswapd_wake_hook(kswapd_wake);
            narf_memory::reclaim::set_limit_wait_hook(reclaim_wait::wait_at_limit);
            let _ = narf_memory::direct_reclaim::set_in_place_hook(reclaim_wait::reclaim_in_place);
            narf_filesystem::show_mem::note_present();
            let _ = narf_memory::slowpath::install_waiter(Some(&reclaim_wait::KERNEL_MEMORY));
            narf_memory::slowpath::install_reclaim_class(
                &narf_scheduler::lock_order::RECLAIM_CLASS,
            );
            let _ = narf_memory::reclaim::set_make_room_hook(reclaim_wait::make_room_on_own_node);
            // Frees that cross a node back above its high watermark
            // wake its allocation waiters through deferred work.
            narf_lib::deferred_wake::set_work(
                narf_lib::deferred_wake::Work::AllocWaiters,
                reclaim_wait::wake_waiters_above_high,
            );

            // The image's placement is NOT printed here.
            //
            // This block used to log the slide, the slid base and the physical
            // delta on every boot. That is the KASLR secret, handed to anyone
            // who can read the kernel log or the serial console — Linux never
            // prints it at boot for that reason, only in panic output. NARF now
            // matches: the panic and fatal-exception printers report it
            // (`narf_memory::kaslr::KernelOffset`, "Kernel Offset: ..."), and a
            // CAP_SYSLOG reader gets the slid addresses from /proc/kallsyms once
            // `kernel.kptr_restrict` allows it.
            //
            // What the line was also for: telling "slid" from "computed but
            // never applied" is `smoke_kaslr_kernel_image_is_slid`'s job, which
            // checks the recorded slide and delta against where the image
            // really is rather than leaving it to a reader of the log; and a
            // layout-dependent crash still gets both values, in its report.
            {
                // Every page of the image must be mapped at this slide: a hole
                // faults only when something there first runs or is read.
                #[cfg(target_arch = "aarch64")]
                {
                    // SAFETY: the stub's tables are live; RAM is reachable
                    // through them (the console already runs on the image).
                    let hole = unsafe { narf_memory::kaslr::first_unmapped_image_page() };
                    if let Some((va, got)) = hole {
                        panic!(
                            "kaslr: image page {va:#x} is mapped to {got:#x?}, not {:#x}, \
                             at slide {:#x}",
                            narf_memory::kaslr::image_virt_to_phys(va),
                            narf_memory::kaslr::KERNEL_SLIDE
                                .load(core::sync::atomic::Ordering::Relaxed)
                        );
                    }
                }
            }

            // MMU handoff per console/ §3.1. The three-step sequence
            // (print, swap, remap) is orchestrated here because
            // memory/ can't depend on console/ without creating a
            // crate cycle. Closes Stage 1 exit-gate #2.
            #[cfg(target_arch = "x86_64")]
            {
                let _ = writeln!(console::Writer, "  mmu: handoff...");
                // Top of installed RAM — the high-half kernel direct map
                // is sized to cover [0, max_ram_phys) so frames above
                // 512 GiB (which the low identity map can't reach) are
                // still accessible via PhysAddr::kernel_mut_ptr.
                let max_ram_phys = info
                    .memory_map
                    .iter()
                    .filter(|r| r.kind == narf_boot::MemRegionKind::Usable)
                    .map(|r| r.start.raw() + r.len)
                    .max()
                    .unwrap_or(0);
                // EFI Runtime Services: perform SetVirtualAddressMap
                // while boot.S's executable 0..4 GiB identity map is
                // still live. Failure is non-fatal — the runtime
                // simply stays unavailable, as on a non-EFI boot.
                if let Err(e) = crate::efi_runtime::enter_virtual_mode() {
                    crate::efi_runtime::log_fail("enter_virtual_mode", e);
                }
                // SAFETY: BSP, interrupts disabled (boot.S CLI + IDT
                // doesn't unmask), allocator populated above.
                // SAFETY: Valid memory or trusted environment
                match unsafe { narf_memory::mmu::init_mmu(max_ram_phys) } {
                    Ok(pml4) => {
                        // The new PML4 identity-maps 0..512 GiB, so the
                        // UART (I/O port on x86_64) is reachable and
                        // console::remap_to_virtual with an identity
                        // address is correct.
                        narf_console::remap_to_virtual(info.uart_virt);
                        let _ = writeln!(
                            console::Writer,
                            "  mmu: installed, PML4 @ {:?}, console remapped",
                            pml4
                        );
                        // Show the direct map's base so a boot log says
                        // whether the slot was actually randomized — a silent
                        // fallback to the fixed base looks identical otherwise.
                        let _ = writeln!(
                            console::Writer,
                            "  mmu: direct map at PML4[{}] ({:#018x})",
                            narf_memory::direct_map_base() >> 39 & 0x1FF,
                            narf_memory::direct_map_base()
                        );
                        // Supervisor stores ignore the read-only bit unless
                        // CR0.WP is set (Intel SDM Vol 3 §4.6.1), and boot.S
                        // only ever set CR0.PG — measured CR0 at this point
                        // was 0x80000011, WP=0. Every read-only kernel
                        // mapping in this tree was therefore advisory. Set it
                        // here, on the BSP, immediately after the CR3 handoff
                        // and while the console is live, so a latent write
                        // through a read-only mapping surfaces as a
                        // diagnosable fault rather than silent corruption.
                        // `_ap_start_rust` does the same for each AP — WP is
                        // per-CPU state.
                        // SAFETY: CPL=0, on the BSP, single-threaded.
                        unsafe {
                            narf_memory::text_poke::enable_write_protect();
                        }

                        // Move the LAPIC onto an ioremap window now that the
                        // final tables are live. In xAPIC mode (no x2APIC, or
                        // firmware refused IA32_APIC_BASE.EXTD — common on
                        // Renoir/Phoenix) every LAPIC access is MMIO, and it
                        // has been reaching its registers at their PHYSICAL
                        // base through boot.S's identity window. That window
                        // is not in the tables just installed, so without this
                        // the next LAPIC touch #PFs on 0xFEE0_0020. Same move
                        // aarch64 makes for the GIC below. No-op under x2APIC.
                        narf_interrupts::x86_64::apic::remap_mmio();
                        if narf_interrupts::x86_64::apic::mmio_remapped() {
                            let _ = writeln!(console::Writer, "  apic: xAPIC MMIO remapped");
                        }

                        // The kernel direct map now covers all installed
                        // RAM (the low 512 GiB identity window), so the
                        // frame allocator may hand out frames above 4 GiB.
                        // Drop the early phys ceiling that kept pre-MMU
                        // allocations inside boot.S's 4 GiB identity map;
                        // without this, RAM relocated above the q35 PCI
                        // hole (QEMU -m ≥ 4G, real 16 GiB laptops) stays
                        // permanently unusable.
                        narf_memory::release_early_ceiling();

                        // EFI Runtime Services: map the firmware's
                        // runtime regions into the dedicated firmware
                        // window and install the table at its window
                        // address, so efivarfs can serve real variables.
                        if let Err(e) = crate::efi_runtime::install_runtime_window_and_table() {
                            crate::efi_runtime::log_fail("install_runtime_window_and_table", e);
                        }

                        // Re-stage the initramfs against the direct map.
                        //
                        // The first staging ran before `init_mmu`, so
                        // `kernel_ptr` correctly fell back to identity and the
                        // archive slice holds low physical addresses. That was
                        // fine for the parse (it happened right then, on the
                        // boot CR3) but the slice is `&'static` and is read on
                        // every later `exec` -- with a user CR3 live, where the
                        // low identity map no longer exists. Re-parse against
                        // the direct-map view now that it is active; `install`
                        // replaces the earlier instance.
                        if let Some(region) = info.initramfs {
                            // SAFETY: same bootloader contract as the first
                            // staging; the direct map is live as of the CR3
                            // swap above, so this address is valid in every
                            // address space.
                            let restaged = unsafe {
                                narf_initramfs::stage_from_phys(
                                    "boot-initramfs",
                                    region.start.kernel_ptr::<u8>() as u64,
                                    region.len,
                                    true,
                                )
                            };
                            match restaged {
                                Ok(()) => {
                                    let n = narf_initramfs::staged()
                                        .map(|f| f.iter_files().count())
                                        .unwrap_or(0);
                                    let _ = writeln!(
                                        console::Writer,
                                        "  initramfs: re-staged via direct map, {n} file(s)"
                                    );
                                }
                                Err(e) => {
                                    let _ = writeln!(
                                        console::Writer,
                                        "  initramfs: direct-map re-stage FAILED: {e:?}"
                                    );
                                }
                            }
                        }

                        let s = narf_memory::frame_stats();
                        let _ = writeln!(
                            console::Writer,
                            "  frames: ceiling released, {} MiB free now allocatable",
                            (s.free as u64) * narf_memory::PAGE_SIZE / (1024 * 1024)
                        );

                        // KASAN: the reserved shadow span is now covered
                        // by the direct map (init_mmu maps [0, max_ram_phys)
                        // there and has activated it). Zero it and arm
                        // poisoning so freed slab blocks start being
                        // tracked from here on.
                        #[cfg(feature = "kasan")]
                        if let Some((ram_top, shadow_phys)) = kasan_shadow {
                            // SAFETY: [shadow_phys, shadow_phys + ram_top/8) was
                            // reserved out of the buddy above and is direct-
                            // mapped RW by init_mmu.
                            unsafe { narf_memory::kasan::init(ram_top, shadow_phys) };
                            narf_memory::kasan::arm();
                            let _ = writeln!(console::Writer, "  kasan: armed");
                        }

                        // Real-HW bring-up aid: install the FB
                        // console NOW, not at Stage::Late. Without
                        // this, a boot hang anywhere between MMU
                        // init and Late shows nothing on the laptop
                        // screen (only on serial) — a black screen
                        // is the worst possible bring-up signal.
                        // The Late `fb-console-install` call will
                        // re-bind to the active scanout (potentially
                        // virtio-gpu / amdgpu) once those drivers
                        // attach, but for now we want anything that
                        // panics during ACPI/SMP/PCI to land on
                        // screen via the bootloader-provided generic
                        // FB.
                        if let Some(fb_info) = info.framebuffer {
                            try_install_early_fb_console(fb_info);
                        }
                    }
                    Err(e) => {
                        let _ = writeln!(console::Writer, "  mmu: init failed: {e:?}");
                    }
                }

                // BPF kernel-VA windows. MUST run here: after the MMU handoff
                // (CR3 is the final kernel PML4) and BEFORE the first
                // `new_user_pml4`, which `setup_pcid_domains()` immediately
                // below is. `new_user_pml4_on` snapshot-copies PML4[256..511]
                // BY VALUE and nothing propagates later changes, so a BPF slot
                // first populated after a user address space exists leaves
                // that AS's CR3 holding a zero entry — and the first BPF
                // access taken while that task is current triple-faults. This
                // is a direct call rather than a staged initcall precisely
                // because the ordering is too load-bearing to delegate.
                // `bpf/specification/spec.md` §4.1.
                // Choose the text window's base before reserving the slots: the pack
                // cursor and every range check are relative to it. The ARENA base
                // stays fixed — `bpf_arena.rs` requires it at its slot boundary so
                // an undershoot lands in the guard slot.
                narf_memory::bpf_text::randomize_window();
                narf_memory::kstack::randomize_window();
                match narf_memory::bpf_text::reserve_kernel_slots() {
                    Ok(()) => {
                        let _ = writeln!(
                            console::Writer,
                            "  bpf: kernel VA slots reserved (text {:#x}, arena {:#x})",
                            narf_memory::bpf_text::bpf_text_base(),
                            narf_memory::bpf_text::BPF_ARENA_BASE
                        );
                    }
                    Err(e) => {
                        let _ = writeln!(console::Writer, "  bpf: slot reservation failed: {e:?}");
                    }
                }
                // The kernel-stack slot exists now: move the BSP's hardirq
                // stack off its unguarded .bss static.
                crate::x86_64::percpu::guard_irq_stack();
                crate::x86_64::gdt::guard_ist_stacks();
                crate::x86_64::gdt::guard_rsp0_stack();
                // Tag the IDT/GDT/TSS pages FRAME_TCB (#4011 S5)
                // now that the kernel root + direct map are live
                // for the alias walk; the guarded stacks above are
                // already TCB-keyed. No-op with
                // `frame_confinement=off`.
                crate::x86_64::tcb::tag_bsp_trap_tables();

                // Pre-populate the vmalloc window's kernel PML4 slot in the
                // live kernel root, BEFORE the per-domain PML4 clones and any
                // user address space copy the kernel half by value. Without
                // this, a frame-backed vmalloc mapping created later would live
                // only in the AS that faulted it in, and a kernel access from
                // another AS's CPU would hit an empty slot (cross-AS #PF).
                // Choose the window's base before reserving its slot: the bump
                // cursor and the valloc bitmap are both relative to it, and an
                // ioremap already handed out at the old base would be stranded.
                narf_memory::vmalloc::randomize_window();
                match narf_memory::vmalloc::reserve_kernel_slot() {
                    Ok(()) => {
                        let _ = writeln!(
                            console::Writer,
                            "  vmalloc: window at {:#018x} (slot {})",
                            narf_memory::vmalloc::vmalloc_base(),
                            narf_memory::vmalloc::KERNEL_PML4_SLOT
                        );
                    }
                    Err(e) => {
                        let _ =
                            writeln!(console::Writer, "  vmalloc: slot reservation failed: {e:?}");
                    }
                }

                // Same for the loadable-module image window. On x86_64 it
                // lives under PML4[511], which `init_mmu` already built, so
                // this is a no-op; on aarch64 it is a fresh L0 entry that
                // must exist before the first `insmod` walks it.
                // Choose the window's base before reserving its slot: the
                // reservation and every later accessor read the chosen base,
                // and a module mapped at the default would be stranded.
                narf_memory::module_text::randomize_window();
                match narf_memory::module_text::reserve_kernel_slot() {
                    Ok(()) => {
                        let _ = writeln!(
                            console::Writer,
                            "  module_text: window at {:#018x} (slot {})",
                            narf_memory::module_text::module_va_base(),
                            narf_memory::module_text::kernel_top_slot()
                        );
                    }
                    Err(e) => {
                        let _ = writeln!(
                            console::Writer,
                            "  module_text: slot reservation failed: {e:?}"
                        );
                    }
                }

                // Enable process PCIDs independently of the selected domain
                // enforcer. The post-handoff CR3 is PCID 0, as required when
                // setting CR4.PCIDE; unsupported CPUs retain the flushing path.
                // SAFETY: enable_pcide performs its own CPUID gate.
                unsafe { narf_arch::x86_64::pcid::enable_pcide() };

                // Per-domain PCID PML4s — deferred here, AFTER the MMU
                // handoff (CR3 is now the final kernel PML4) and the buddy
                // populate, so the clones snapshot the right PML4 from a live
                // allocator. PKS systems already armed their enforcer in the
                // features block above; only the PCID fallback needs this.
                // SAFETY: a single CPUID read, legal at CPL=0.
                if !unsafe { narf_arch::x86_64::Features::probe() }.pks {
                    setup_pcid_domains();
                }

                // ACPI tables (RSDP → XSDT → SRAT/MADT/MCFG). PVH
                // bootloaders may or may not populate `rsdp_paddr`;
                // QEMU's `-kernel` path leaves it zero even when ACPI
                // is present. Fall back to a 0xE_0000..0x10_0000
                // BIOS-area scan for the "RSD PTR " signature.
                // ACPI parsing precedes bus init so MCFG can supply
                // the PCIe ECAM base, and precedes SMP discovery so
                // MADT can provide the CPU count.
                let rsdp = info
                    .acpi_rsdp_phys
                    // SAFETY: identity-mapped low ROM scan.
                    .or_else(|| unsafe { narf_acpi::scan_bios_for_rsdp() });
                match rsdp {
                    Some(p) => {
                        // SAFETY: RSDP is in identity-mapped RAM /
                        // ROM; the XSDT chain it leads to lives in
                        // ACPI-reclaimable RAM the boot map listed.
                        // SRAT is informational (NUMA topology) — its
                        // absence is *normal* for single-socket boxes
                        // (most laptops, including the UM425I bring-up
                        // target). Slab promotion must NOT be gated on
                        // it; otherwise a no-SRAT host runs the whole
                        // boot on the 8 MiB bootstrap arena and panics
                        // with a 16-byte alloc failure once the AML
                        // walk + Stage::Device probes catch up.
                        // SAFETY: Valid memory or trusted environment
                        match unsafe { narf_acpi::parse_srat(p) } {
                            Ok(n) => {
                                let _ = writeln!(
                                    console::Writer,
                                    "  acpi: SRAT parsed, {} entries, {} NUMA node(s)",
                                    n,
                                    narf_acpi::node_count()
                                );
                                // Redistribute the frame allocator's
                                // free pool by NUMA node now that
                                // memory_node() is populated. Subsequent
                                // alloc_frame() calls honour locality.
                                narf_memory::rebalance_to_topology();
                                // SLIT is the distance matrix; parse it
                                // alongside SRAT so node_distance() reflects
                                // the firmware-advertised locality costs.
                                // Absence is normal (Linux falls back to
                                // 10/20); only log on success.
                                // SAFETY: same validated RSDP as parse_srat.
                                match unsafe { narf_acpi::parse_slit(p) } {
                                    Ok(loc) => {
                                        let _ = writeln!(
                                            console::Writer,
                                            "  acpi: SLIT parsed, {} localities (d(0,1)={})",
                                            loc,
                                            narf_acpi::node_distance(0, 1)
                                        );
                                    }
                                    Err(e) => {
                                        let _ = writeln!(
                                            console::Writer,
                                            "  acpi: SLIT parse skipped: {:?} (10/20 distance fallback)",
                                            e
                                        );
                                    }
                                }
                            }
                            Err(e) => {
                                let _ = writeln!(
                                    console::Writer,
                                    "  acpi: SRAT parse skipped: {:?} (single-NUMA-node fallback)",
                                    e
                                );
                            }
                        }
                        // Slab promotion runs unconditionally — it
                        // only needs the buddy alive (init_from_map
                        // already ran), not NUMA topology.
                        {
                            narf_memory::reserve_for_slab_promotion();
                            let (spill_regions, spill_bytes) = narf_memory::heap_spill_stats();
                            let _ = writeln!(
                                console::Writer,
                                "  heap: promoting bump→slab (bootstrap used: {} / {} bytes, \
                                 spill: {} region(s) / {} KiB)",
                                narf_memory::heap::used_bytes(),
                                narf_memory::heap::capacity_bytes(),
                                spill_regions,
                                spill_bytes / 1024,
                            );
                            narf_memory::heap::promote_to_slab();
                            // Status-panel diag: heap is live; mark
                            // the phase so the bare-metal status
                            // panel transitions out of StartRust.
                            narf_memory::diag::set_phase(narf_memory::diag::BootPhase::HeapUp);
                            let _ = writeln!(
                                console::Writer,
                                "  heap: {} is live",
                                narf_memory::current_heap_backend_name().unwrap_or("no backend")
                            );
                            // `setup_log_buf`: honour `log_buf_len=` now that
                            // the rings it asks for can be allocated.
                            if let Some(v) = narf_boot::args().value("log_buf_len") {
                                console::klog::log_buf_len_setup(v);
                            }
                            console::klog::setup_log_buf();
                            let n_nodes = narf_acpi::node_count().max(1) as usize;
                            let mut totals = 0usize;
                            for i in 0..n_nodes.min(narf_memory::FRAME_MAX_NUMA_NODES) {
                                let f = narf_memory::node_free(i);
                                totals += f;
                                let _ =
                                    writeln!(console::Writer, "    node {}: {} free frames", i, f);
                            }
                            let _ = writeln!(
                                console::Writer,
                                "  frames: {} per-node total; slab live",
                                totals
                            );
                            // Flat COW refcount table: heap + vmalloc are
                            // live and no user address space exists yet
                            // (its precondition).
                            narf_memory::frame::cow::init_flat_table();
                        }
                        // SAFETY: same RSDP, validated above.
                        match unsafe { narf_acpi::parse_madt(p) } {
                            Ok(n) => {
                                let _ =
                                    writeln!(console::Writer,
                                    "  acpi: MADT parsed, {} entries, {} CPU(s), LAPIC base {:#x}",
                                    n, narf_acpi::cpu_count_from_madt(),
                                    narf_acpi::lapic_base().unwrap_or(0));
                                // Park inherited IOAPIC redirection
                                // entries before any route is
                                // programmed (#4268): entries survive
                                // a kexec handoff naming the source
                                // kernel's (Linux's or an earlier
                                // NARF's) vectors, and an asserted INTx
                                // line would deliver into them. Every
                                // route this kernel wants is
                                // reprogrammed whole before unmasking.
                                // SAFETY: MADT just published the IOAPIC
                                // list; no route is live yet.
                                #[cfg(target_arch = "x86_64")]
                                let parked = unsafe { narf_acpi::ioapic::park_inherited() };
                                #[cfg(not(target_arch = "x86_64"))]
                                let parked = 0;
                                if parked != 0 {
                                    let _ = writeln!(
                                        console::Writer,
                                        "  acpi: parked {} inherited IOAPIC redirection entries",
                                        parked
                                    );
                                }
                            }
                            Err(e) => {
                                let _ = writeln!(
                                    console::Writer,
                                    "  acpi: MADT parse skipped: {:?}",
                                    e
                                );
                            }
                        }
                        // aarch64 ACPI interrupt/timer discovery
                        // (#3222): MADT GIC subtables + GTDT + SPCR,
                        // ACPI-preferred with DT fallback. The early
                        // boot arm already consumed this discovery
                        // live (GIC probe, GTDT timer PPI, SPCR
                        // console); re-parsing here is idempotent
                        // publication for the later consumers (SMP
                        // CPU discovery from GICC, ITS, PSCI conduit
                        // from FADT), and a refused publication
                        // leaves the DT description authoritative.
                        #[cfg(target_arch = "aarch64")]
                        // SAFETY: same RSDP, validated above.
                        match unsafe { narf_acpi::parse_madt_gic_tables(p) } {
                            Ok(d) => {
                                let gicd =
                                    narf_acpi::madt_gic::discovered().and_then(|m| m.distributor());
                                let _ = writeln!(
                                    console::Writer,
                                    "  acpi: MADT GIC discovered ({} CPU(s), {} redistributor range(s), {} ITS, GTDT {}, GICD {:?})",
                                    d.cpus,
                                    d.redistributor_ranges,
                                    d.translators,
                                    d.gtdt,
                                    gicd
                                );
                                if let Some(spcr) = narf_acpi::spcr_info() {
                                    let _ = writeln!(
                                        console::Writer,
                                        "  acpi: SPCR console UART iface={} base={:#x} gsi={}",
                                        spcr.iface,
                                        spcr.base,
                                        spcr.gsi
                                    );
                                }
                            }
                            Err(e) => {
                                let _ = writeln!(
                                    console::Writer,
                                    "  acpi: MADT GIC discovery skipped: {:?} (DT GIC description stands)",
                                    e
                                );
                            }
                        }
                        // PPTT (CPU/cache topology) + IORT (SMMU/ITS
                        // ID mappings): the remaining ARM tables the
                        // ACPI boot path consumes (#3222). IORT feeds
                        // ITS DeviceID translation via discovery;
                        // PPTT publication is what topology consumers
                        // read. Absence is normal on DT-shaped boots.
                        #[cfg(target_arch = "aarch64")]
                        {
                            // SAFETY: same validated RSDP.
                            match unsafe { narf_acpi::parse_pptt(p) } {
                                Ok(n) => {
                                    let _ = writeln!(
                                        console::Writer,
                                        "  acpi: PPTT parsed, {n} topology node(s)"
                                    );
                                }
                                Err(e) => {
                                    let _ = writeln!(
                                        console::Writer,
                                        "  acpi: PPTT parse skipped: {e:?}"
                                    );
                                }
                            }
                            // SAFETY: same validated RSDP.
                            match unsafe { narf_acpi::parse_iort(p) } {
                                Ok(n) => {
                                    let _ = writeln!(
                                        console::Writer,
                                        "  acpi: IORT parsed, {n} node(s)"
                                    );
                                }
                                Err(e) => {
                                    let _ = writeln!(
                                        console::Writer,
                                        "  acpi: IORT parse skipped: {e:?}"
                                    );
                                }
                            }
                        }
                        // SAFETY: same.
                        match unsafe { narf_acpi::parse_mcfg(p) } {
                            Ok(base) => {
                                let _ =
                                    writeln!(console::Writer, "  acpi: MCFG ECAM base {:#x}", base);
                            }
                            Err(e) => {
                                let _ = writeln!(
                                    console::Writer,
                                    "  acpi: MCFG parse skipped: {:?}",
                                    e
                                );
                            }
                        }
                        // FADT power-management surface — needed for
                        // ACPI reboot (RESET_REG) + S5 power-off
                        // (PM1a/b CNT). Parsing here populates the
                        // narf_acpi::FADT_PM cache that
                        // narf_power::system::reboot/power_off
                        // consult.
                        // SAFETY: same.
                        match unsafe { narf_acpi::parse_fadt_pm(p) } {
                            Ok(pm) => {
                                let _ =
                                    writeln!(
                                    console::Writer,
                                    "  acpi: FADT PM parsed (RESET {:#x} = {:#x}, PM1a_CNT {:#x})",
                                    pm.reset_reg_addr, pm.reset_value, pm.pm1a_cnt
                                );
                                // Arm the power-button enable bit so
                                // PM1.PWRBTN sets reliably when the
                                // user presses the chassis power
                                // switch. Polling-side handler
                                // installed below picks up the
                                // status bit.
                                if narf_acpi::power_button_arm() {
                                    let _ = writeln!(
                                        console::Writer,
                                        "  acpi: power-button armed (PM1_EN.PWRBTN set)"
                                    );
                                }
                            }
                            Err(e) => {
                                let _ = writeln!(
                                    console::Writer,
                                    "  acpi: FADT PM parse skipped: {:?}",
                                    e
                                );
                            }
                        }
                        // FACS — Firmware ACPI Control Structure.
                        // Reached via FADT.firmware_ctrl /
                        // X_FirmwareCtrl. Required for S3 suspend so
                        // `arm_s3_waking_vector` has a phys to write
                        // the resume vector into. Absence is normal
                        // on hypervisor-only platforms that don't
                        // expose S-state firmware (QEMU `-machine pc`
                        // for example).
                        // SAFETY: same.
                        match unsafe { narf_acpi::parse_facs(p) } {
                            Ok(()) => {
                                if let Some(fi) = narf_acpi::facs_info() {
                                    let _ = writeln!(
                                        console::Writer,
                                        "  acpi: FACS parsed (v{}, hw-sig {:#x})",
                                        fi.version,
                                        fi.hardware_signature,
                                    );
                                }
                            }
                            Err(e) => {
                                let _ = writeln!(
                                    console::Writer,
                                    "  acpi: FACS parse skipped: {:?}",
                                    e
                                );
                            }
                        }
                        // PCCT: PCC subspaces for the PCC OpRegion handler
                        // (Linux `acpi_pcc_probe`). Most machines have none.
                        // SAFETY: same.
                        if let Ok(n) = unsafe { narf_acpi::parse_pcct(p) } {
                            let _ =
                                writeln!(console::Writer, "  acpi: PCCT parsed, {} subspaces", n);
                        }
                        // SAFETY: same.
                        match unsafe { narf_acpi::parse_hmat(p) } {
                            Ok(n) => {
                                let _ =
                                    writeln!(console::Writer, "  acpi: HMAT parsed, {} entries", n);
                                for node in 0..narf_acpi::numa_node_count()
                                    .min(narf_memory::FRAME_MAX_NUMA_NODES as u32)
                                {
                                    let bandwidth = narf_acpi::hmat_value(
                                        narf_acpi::HmatLatBwKind::AccessBandwidth,
                                        0,
                                        node,
                                        node,
                                    )
                                    .or_else(|| {
                                        let read = narf_acpi::hmat_value(
                                            narf_acpi::HmatLatBwKind::ReadBandwidth,
                                            0,
                                            node,
                                            node,
                                        )?;
                                        let write = narf_acpi::hmat_value(
                                            narf_acpi::HmatLatBwKind::WriteBandwidth,
                                            0,
                                            node,
                                            node,
                                        )?;
                                        Some(read.min(write))
                                    })
                                    .unwrap_or(0);
                                    if bandwidth != 0 {
                                        let _ = narf_memory::set_interleave_bandwidth(
                                            node as usize,
                                            bandwidth,
                                        );
                                    }
                                    let latency = narf_acpi::hmat_value(
                                        narf_acpi::HmatLatBwKind::AccessLatency,
                                        0,
                                        node,
                                        node,
                                    )
                                    .unwrap_or(0);
                                    if bandwidth != 0 || latency != 0 {
                                        let _ = narf_memory::set_node_performance(
                                            node as usize,
                                            bandwidth,
                                            latency,
                                        );
                                    }
                                }
                            }
                            Err(e) => {
                                let _ = writeln!(
                                    console::Writer,
                                    "  acpi: HMAT parse skipped: {:?}",
                                    e
                                );
                            }
                        }
                        // IOMMU topology: IVRS (AMD-Vi) + DMAR
                        // (Intel VT-d). Either one being present
                        // is enough for narf_io::iommu::init below
                        // to pick a backend.
                        // SAFETY: same.
                        match unsafe { narf_acpi::parse_ivrs(p) } {
                            Ok(n) => {
                                let _ = writeln!(
                                    console::Writer,
                                    "  acpi: IVRS parsed, {} IOMMU(s)",
                                    n
                                );
                            }
                            Err(e) => {
                                let _ = writeln!(
                                    console::Writer,
                                    "  acpi: IVRS parse skipped: {:?}",
                                    e
                                );
                            }
                        }
                        // SAFETY: same.
                        match unsafe { narf_acpi::parse_dmar(p) } {
                            Ok(n) => {
                                let _ =
                                    writeln!(console::Writer, "  acpi: DMAR parsed, {} DRHD(s)", n);
                            }
                            Err(e) => {
                                let _ = writeln!(
                                    console::Writer,
                                    "  acpi: DMAR parse skipped: {:?}",
                                    e
                                );
                            }
                        }
                        let _ = writeln!(console::Writer, "  aml: parsing namespace...");
                        // SAFETY: same.
                        match unsafe { narf_aml::parse_namespace(p) } {
                            Ok(n) => {
                                let mut devs = 0u32;
                                narf_aml::for_each_device(|_| {
                                    devs += 1;
                                });
                                let _ = writeln!(
                                    console::Writer,
                                    "  aml: namespace built, {} nodes ({} devices)",
                                    n,
                                    devs
                                );
                                if let Some((a, b)) = narf_aml::evaluate_s5() {
                                    let _ = writeln!(
                                        console::Writer,
                                        "  aml: \\_S5 → SLP_TYPa={} SLP_TYPb={}",
                                        a,
                                        b
                                    );
                                }
                                // Snapshot — later tests that mutate
                                // the live namespace can still consult
                                // the boot-time numbers.
                                narf_aml::capture_boot_snapshot();

                                // _PIC(1) — flip ACPI's interrupt mode
                                // to APIC. ACPI defaults to PIC mode
                                // (0); without this the firmware's
                                // `_PRT` packages still describe
                                // PIC-routed IRQs and the IOAPIC
                                // tables we install below would race
                                // the firmware. Many DSDTs simply
                                // don't define `\_PIC` (QEMU's q35
                                // does); a missing method is fine
                                // and silently skipped.
                                let pic = narf_aml::eval::evaluate_method(
                                    "\\_PIC",
                                    &[narf_aml::Value::Integer(1)],
                                );
                                match pic {
                                    Ok(_) => {
                                        let _ = writeln!(
                                            console::Writer,
                                            "  acpi: \\_PIC(1) — APIC mode declared"
                                        );
                                    }
                                    Err(narf_aml::AmlError::MethodNotFound) => {
                                        let _ = writeln!(
                                            console::Writer,
                                            "  acpi: \\_PIC absent — firmware doesn't \
                                             distinguish PIC/APIC routing"
                                        );
                                    }
                                    Err(e) => {
                                        let _ = writeln!(
                                            console::Writer,
                                            "  acpi: \\_PIC(1) failed: {:?}",
                                            e
                                        );
                                    }
                                }

                                // For every PCIe root bridge (`_HID`
                                // matches PNP0A03 PCI / PNP0A08 PCIe),
                                // evaluate `_PRT` to learn the
                                // per-slot/pin → GSI map. Stash the
                                // result in `narf_aml::irq_routing`'s
                                // global registry so the future
                                // IOAPIC programmer (and PCI driver
                                // bind path) can route legacy INTx
                                // through the right vector.
                                let mut prt_total = 0usize;
                                let mut bridges = 0usize;
                                narf_aml::for_each_device(|n| {
                                    let hid = narf_aml::device_hid(&n.path).unwrap_or_default();
                                    if hid != "PNP0A03" && hid != "PNP0A08" {
                                        return;
                                    }
                                    bridges += 1;
                                    match narf_aml::prt_crs::evaluate_prt_for(&n.path) {
                                        Ok(entries) => {
                                            prt_total += entries.len();
                                            narf_aml::irq_routing::register_bridge(
                                                &n.path, &entries,
                                            );
                                        }
                                        Err(narf_aml::prt_crs::BridgeError::MethodNotFound) => {
                                            // Some bridges have a
                                            // Name(_PRT, ...) instead
                                            // of Method — the bridge
                                            // module flags those as
                                            // MethodNotFound for
                                            // now. Skip silently.
                                        }
                                        Err(e) => {
                                            let _ = writeln!(
                                                console::Writer,
                                                "  acpi: _PRT eval at {} failed: {:?}",
                                                n.path,
                                                e
                                            );
                                        }
                                    }
                                });
                                if bridges > 0 {
                                    let _ = writeln!(
                                        console::Writer,
                                        "  acpi: walked {} PCIe root bridge(s), \
                                         {} _PRT entries indexed",
                                        bridges,
                                        prt_total
                                    );
                                }
                                // _OSC per PCI root, before `pcieport`
                                // probes at Stage::Device.
                                negotiate_pci_osc();
                                // Diagnostic 2: dump first few device
                                // paths to see what we have.
                                let mut shown = 0u32;
                                narf_aml::for_each_device(|n| {
                                    if shown < 12 {
                                        let hid = narf_aml::device_hid(&n.path).unwrap_or_default();
                                        let _ = writeln!(
                                            console::Writer,
                                            "    dev: {} (HID={:?})",
                                            n.path,
                                            hid
                                        );
                                        shown += 1;
                                    }
                                });
                            }
                            Err(e) => {
                                let _ = writeln!(
                                    console::Writer,
                                    "  aml: namespace build skipped: {:?}",
                                    e
                                );
                            }
                        }
                        // SAFETY: same RSDP, validated above.
                        let _ = unsafe { narf_acpi::parse_ecdt(p) };
                        // SAFETY: `p` is the same validated RSDP pointer
                        // accepted by `parse_ecdt` just above.
                        // SAFETY: Valid memory or trusted environment
                        let _ = unsafe { narf_acpi::parse_gpe_blocks(p) };
                        // SAFETY: same RSDP, validated above. Best
                        // effort like the ECDT/GPE parses: a missing
                        // WDDT simply leaves wddt_info() empty and
                        // the watchdog probe reports NotPresent.
                        let _ = unsafe { narf_acpi::parse_wddt(p) };
                        let n = narf_aml::gpe::install_aml_handlers();
                        let _ = writeln!(
                            console::Writer,
                            "  acpi: GPE blocks parsed, {} AML handler(s)",
                            n
                        );
                        // SAFETY: same RSDP, validated above. Best
                        // effort: no NHLT simply means no DSP-owned
                        // links are known, and Intel DSP selection
                        // (#869) decides on class + PCI id alone.
                        let _ = unsafe { narf_acpi::parse_nhlt(p) };
                        // SAFETY: same.
                        match unsafe { narf_acpi::parse_pmtt(p) } {
                            Ok(n) => {
                                let (s, c, d) = narf_acpi::pmtt_counts();
                                let _ = writeln!(console::Writer,
                                    "  acpi: PMTT parsed, {} structures ({} socket, {} ctrl, {} dimm)",
                                    n, s, c, d);
                            }
                            Err(e) => {
                                let _ = writeln!(
                                    console::Writer,
                                    "  acpi: PMTT parse skipped: {:?}",
                                    e
                                );
                            }
                        }
                    }
                    None => {
                        let _ = writeln!(console::Writer, "  acpi: no RSDP found; running flat");
                    }
                }

                // PCIe enumeration only when ACPI's MCFG actually
                // tells us where ECAM lives. On hosts without MCFG
                // (e.g. QEMU `-machine pc` / i440fx without
                // explicit PCIe wiring) we used to fall back to the
                // q35 hardcoded base 0xb000_0000 — which is
                // unmapped or backed by random RAM there, so the
                // walker would return phantom devices and any
                // subsequent driver probe could hang.
                //
                // No-MCFG → skip enumeration. No PCIe devices, no
                // probes. Drivers' Stage::Device initcalls then
                // see nothing registered and return NotPresent, per
                // the no-block-on-missing-hardware rule.
                if let Some(ecam_phys) = narf_acpi::mcfg_ecam_base() {
                    let ecam = narf_memory::PhysAddr::new(ecam_phys);
                    // SAFETY: `ecam_phys` is the ECAM base reported by the
                    // ACPI MCFG table; the frame allocator is online and
                    // the bootloader handoff invariants hold at this point.
                    // SAFETY: Valid memory or trusted environment
                    let n_dev = unsafe { narf_bus::init(ecam) };
                    let _ = writeln!(
                        console::Writer,
                        "  bus: PCIe ECAM walk @ {:?} found {} function(s)",
                        ecam,
                        n_dev
                    );
                } else {
                    let _ = writeln!(
                        console::Writer,
                        "  bus: PCIe enumeration skipped — no ACPI MCFG (legacy host?)"
                    );
                }

                // SMP CPU count: prefer MADT (canonical APIC
                // enumeration), then SRAT (covers multi-socket
                // configs), then CPUID leaf 0xB sub-1 (per-core
                // count, only correct on single-socket configs).
                let n_madt = narf_acpi::cpu_count_from_madt();
                let n_srat = narf_acpi::cpu_count_from_srat();
                let (n, src) = if n_madt > 0 {
                    (n_madt, "MADT")
                } else if n_srat > 0 {
                    (n_srat, "SRAT")
                } else {
                    // SAFETY: CPUID is always legal at CPL=0.
                    (
                        // SAFETY: Valid memory or trusted environment
                        unsafe { narf_lib::smp::count_x86_64_cpus_via_cpuid() },
                        "CPUID",
                    )
                };
                if n > 0 {
                    narf_lib::smp::set_cpu_count(n);
                }
                let _ = writeln!(
                    console::Writer,
                    "  smp: {} CPU(s) advertised (source: {})",
                    narf_lib::smp::cpu_count(),
                    src
                );
                // Sized from the count just recorded, before any AP ticks.
                #[cfg(feature = "stall-watchdog")]
                x86_64::trap::stall_watchdog_init();

                // Choose the boot default scheduler policy from the
                // `sched_policy=<eevdf|boost|class|fifo|priority>` cmdline arg, BEFORE
                // `init` installs the default. Unknown/absent leaves the staged
                // default. Runtime swaps go through `install_scheduler`.
                if let Some(name) = narf_boot::args().value("sched_policy") {
                    if narf_scheduler::set_default_policy(name) {
                        let _ = writeln!(console::Writer, "  sched_policy: {name}");
                    }
                }
                // Initialise per-CPU scheduler queues *before* AP
                // bring-up — APs jump straight into the scheduler
                // run loop and need their own queue ready.
                if let Some(name) = narf_boot::args().value("steal_policy") {
                    if narf_scheduler::set_default_steal_policy(name) {
                        let _ = writeln!(console::Writer, "  steal_policy: {name}");
                    }
                }
                init_kthreads_default();
                narf_scheduler::init();
                // Explicit boot delegation: Linux RT syscalls spend these
                // bounded per-CPU grants; they never mint runtime authority.
                let rt_budgets = (0..narf_lib::percpu::MAX_CPUS)
                    .map(|_| {
                        narf_capabilities::Cap::<
                                narf_scheduler::CpuBudget,
                                narf_capabilities::Spend,
                            >::bootstrap_with(&crate::creator::creator())
                            .expect("creator-gated mint (#1538)")
                    })
                    .collect();
                narf_userspace::handlers::install_user_scheduling_authority(
                    narf_lib::tcb_arena::TcbArc::new(narf_scheduler::UserSchedulingAuthority::new(
                        rt_budgets,
                    )),
                );

                // AP bring-up via INIT-SIPI-SIPI. Trampoline lands at
                // phys 0x8000; APs enter `_ap_start_rust` after the
                // 16→32→64 mode walk.
                //
                // `nosmp` cmdline flag skips the AP-bringup path
                // entirely. Useful for QEMU TCG (whose x2APIC ICR
                // emulation is incomplete and #GPs the BSP
                // mid-IPI), and as a fallback on real silicon
                // when SMP isn't a critical-path requirement.
                let nosmp = narf_boot::args().has_flag("nosmp");
                if nosmp {
                    let _ = writeln!(
                        console::Writer,
                        "  smp: SKIPPED via nosmp cmdline (BSP only)"
                    );
                    // BSP-only topology summary. Same as the SMP
                    // path below but with no APs to count.
                    let bsp_ty = narf_lib::percpu::cpu_type(0);
                    let n_p = narf_lib::percpu::count_cpu_type(narf_lib::percpu::CpuType::Core);
                    let n_e = narf_lib::percpu::count_cpu_type(narf_lib::percpu::CpuType::Atom);
                    let _ = writeln!(
                        console::Writer,
                        "  cpu-topology: BSP={}, {} P-core(s) + {} E-core(s)",
                        bsp_ty.as_str(),
                        n_p,
                        n_e
                    );
                } else {
                    // SAFETY: memory + LAPIC + IDT/GDT all initialised
                    // above; PML4[0] still maps the trampoline at 0x8000.
                    // SAFETY: Valid memory or trusted environment
                    let started = unsafe { x86_64::smp::start_aps() };
                    let _ = writeln!(
                        console::Writer,
                        "  smp: started {} AP(s); {} CPU(s) online",
                        started,
                        narf_lib::smp::online_count()
                    );

                    // Say so when the PCID enforcer is selected but some CPU
                    // could not enable CR4.PCIDE. `enter_domain` correctly
                    // declines there, which means domain-confined code — BPF
                    // programs, driver domains — runs on the kernel's own CR3
                    // with no confinement at all. Silence made that look
                    // identical to a working enforcer; the boot banner already
                    // printed "domain enforcer: pcid".
                    if narf_arch::effective_backend() == narf_arch::DomainBackend::Pcid {
                        let missing = narf_arch::x86_64::pcid::cpus_without_pcide();
                        if !missing.is_empty() {
                            let _ = writeln!(
                                console::Writer,
                                "  domain enforcer: WARNING — {} CPU(s) lack CR4.PCIDE \
                                 (CPUs {}); domain confinement is NOT enforced on them",
                                missing.count(),
                                missing.list()
                            );
                        }
                    }

                    // Every AP is past the trampoline by the time this
                    // returns — `start_aps` spins on online flags the APs
                    // set from high-half code — so the window has no users
                    // left. Drop it: those two pages are RWX and, since the
                    // kernel stopped identity-mapping RAM, the only thing in
                    // the low half.
                    // SAFETY: `start_aps` has returned.
                    unsafe { narf_memory::mmu::drop_ap_trampoline_window() };
                    let _ = writeln!(
                        console::Writer,
                        "  smp: AP trampoline window unmapped (low half empty)"
                    );

                    // Hybrid-CPU topology summary. Counts P-cores
                    // (Core, 0x40) and E-cores (Atom, 0x20) across
                    // the now-online set. AMD silicon and pre-12th-
                    // gen Intel report BSP=Unknown and zero P/E
                    // counts — that's the correct answer for
                    // uniform-core parts, not a regression. Intel
                    // Alder Lake / Raptor Lake / Meteor Lake report
                    // the real split (e.g. 12 P-cores + 4 E-cores
                    // on a 12700K). This line is informational
                    // only — the scheduler doesn't yet consult
                    // cpu_type; affinity-hinting is follow-up
                    // work.
                    let bsp_ty = narf_lib::percpu::cpu_type(0);
                    let n_p = narf_lib::percpu::count_cpu_type(narf_lib::percpu::CpuType::Core);
                    let n_e = narf_lib::percpu::count_cpu_type(narf_lib::percpu::CpuType::Atom);
                    let _ = writeln!(
                        console::Writer,
                        "  cpu-topology: BSP={}, {} P-core(s) + {} E-core(s)",
                        bsp_ty.as_str(),
                        n_p,
                        n_e
                    );

                    // APs idle in run_forever until work-stealing
                    // lets them pull from BSP's queue. Gated out
                    // of kernel-test because the existing smokes
                    // call sync run_until_empty + assume BSP-only
                    // execution — APs stealing in-flight test
                    // tasks races the smoke's assertion. SMP-safing
                    // the test harness is a separate effort.
                    #[cfg(not(feature = "kernel-test"))]
                    if started > 0 {
                        narf_scheduler::enable_work_stealing();
                        let _ = writeln!(console::Writer, "  smp: work-stealing enabled");
                        // User-task SMP migration — gated on the
                        // `user-task-smp` feature (in frame's default set).
                        // The per-CPU AP hardware setup is unconditional; this
                        // gate is only the runtime *migration* enable.
                        // The dynamic-linker / shootdown deadlock + AP
                        // EFER/CR4 gaps are fixed, so we actually enable
                        // migration here. This was additionally gated on
                        // x2APIC, because the cross-CPU TLB-shootdown hook was
                        // only wired in that mode: under the xAPIC fallback
                        // unmap/mprotect could not invalidate peer TLBs, so a
                        // thread group sharing an address space across cores
                        // would use-after-unmap, and tasks were left
                        // BOOT-pinned to one CPU to stay safe. The shootdown
                        // hooks are now wired in both APIC modes (see the
                        // `set_shootdown_hook` block above), so the pin — and
                        // with it single-CPU userspace on every machine whose
                        // firmware refuses x2APIC — is no longer needed.
                        #[cfg(feature = "user-task-smp")]
                        {
                            narf_scheduler::enable_user_task_smp();
                            let _ = writeln!(
                                console::Writer,
                                "  smp: user-task SMP enabled (TLB shootdown wired)"
                            );
                        }
                    }
                }
                // Issue nonzero process PCIDs only when every online CPU can
                // both install them and retire an inactive tag with INVPCID.
                // This gate closes before any user AddressSpace is created.
                let online_mask = narf_lib::smp::online_bitmap();
                let online = online_mask.count() as u64;
                narf_arch::x86_64::pcid::finalize_process_pcid(&online_mask);
                let capable = narf_arch::x86_64::pcid::process_pcid_cpu_count();
                let _ = writeln!(
                    console::Writer,
                    "  process-pcid: {} ({}/{online} CPU(s) PCIDE+INVPCID)",
                    if narf_arch::x86_64::pcid::process_pcid_ready() {
                        "enabled"
                    } else {
                        "disabled — flushing fallback"
                    },
                    capable,
                );
            }
            // aarch64 ACPI consumption (#3222): the shared ACPI
            // parse block above sits inside the x86_64 arm, so on
            // this arch only the early MADT/GIC discovery ever ran
            // — FADT was never parsed (PSCI conduit selection below
            // fell back to the DT/default source, `method=Default`)
            // and the AML namespace was never built. Parse the
            // ARM-relevant tables here, before the MMU handoff:
            // the boot identity window and the 4 GiB early ceiling
            // still bound the table-window check, exactly as for
            // the early MADT parse, whereas after
            // `release_early_ceiling` the aarch64 window ends at
            // the top of usable RAM and tables in ACPI-reclaim
            // memory above it would be refused. Absence/refusal
            // leaves the DT description authoritative, as early.
            #[cfg(target_arch = "aarch64")]
            if let Some(p) = info.acpi_rsdp_phys {
                // SAFETY: RSDP from the EFI configuration table the
                // loader handed over; table chain identity-mapped
                // and window-checked inside each parser.
                match unsafe { narf_acpi::parse_fadt_pm(p) } {
                    Ok(pm) => {
                        let _ = writeln!(
                            console::Writer,
                            "  acpi: FADT PM parsed (ARM_BOOT_ARCH {:#x})",
                            pm.arm_boot_arch
                        );
                    }
                    Err(e) => {
                        let _ = writeln!(console::Writer, "  acpi: FADT PM parse skipped: {e:?}");
                    }
                }
                // SAFETY: same validated RSDP.
                match unsafe { narf_acpi::parse_pptt(p) } {
                    Ok(n) => {
                        let _ =
                            writeln!(console::Writer, "  acpi: PPTT parsed, {n} topology node(s)");
                    }
                    Err(e) => {
                        let _ = writeln!(console::Writer, "  acpi: PPTT parse skipped: {e:?}");
                    }
                }
                // SAFETY: same validated RSDP.
                match unsafe { narf_acpi::parse_iort(p) } {
                    Ok(n) => {
                        let _ = writeln!(console::Writer, "  acpi: IORT parsed, {n} node(s)");
                    }
                    Err(e) => {
                        let _ = writeln!(console::Writer, "  acpi: IORT parse skipped: {e:?}");
                    }
                }
                // SAFETY: same validated RSDP.
                match unsafe { narf_acpi::parse_mcfg(p) } {
                    Ok(base) => {
                        let _ = writeln!(console::Writer, "  acpi: MCFG ECAM base {base:#x}");
                    }
                    Err(e) => {
                        let _ = writeln!(console::Writer, "  acpi: MCFG parse skipped: {e:?}");
                    }
                }
                let _ = writeln!(console::Writer, "  aml: parsing namespace...");
                // SAFETY: same validated RSDP.
                match unsafe { narf_aml::parse_namespace(p) } {
                    Ok(n) => {
                        let mut devs = 0u32;
                        narf_aml::for_each_device(|_| {
                            devs += 1;
                        });
                        let _ = writeln!(
                            console::Writer,
                            "  aml: namespace built, {n} nodes ({devs} devices)"
                        );
                        // Snapshot — later tests that mutate the
                        // live namespace can still consult the
                        // boot-time numbers.
                        narf_aml::capture_boot_snapshot();
                        // _OSC per PCI root, as on x86_64, before
                        // `pcieport` probes at Stage::Device.
                        negotiate_pci_osc();
                    }
                    Err(e) => {
                        let _ = writeln!(console::Writer, "  aml: namespace parse failed: {e:?}");
                    }
                }
            }
            #[cfg(target_arch = "aarch64")]
            {
                let _ = writeln!(console::Writer, "  mmu: handoff...");
                // SAFETY: BSP, interrupts disabled, allocator populated.
                match unsafe { narf_memory::mmu::init_mmu() } {
                    Ok(ttbr0) => {
                        narf_console::remap_to_virtual(info.uart_virt);
                        let _ = writeln!(
                            console::Writer,
                            "  mmu: installed, TTBR0 @ {:?}, console remapped",
                            ttbr0
                        );
                        // Move the GIC onto ioremap windows before the
                        // identity block goes: it was brought up long before
                        // the handoff, when `ioremap` did not yet exist, so
                        // until now it has been reaching its registers at
                        // their physical bases through that block.
                        narf_interrupts::aarch64::gic::remap_mmio(0);
                        narf_interrupts::aarch64::its::remap_mmio();
                        let _ = writeln!(
                            console::Writer,
                            "  gic: distributor + redistributor remapped"
                        );
                        // The kernel direct map (TTBR1 linear map) is live
                        // and RAM is reachable through `kernel_ptr`, so the
                        // frame allocator may hand out frames above 4 GiB.
                        // Drop the early phys ceiling that kept pre-MMU
                        // allocations inside boot.S's identity window;
                        // without this, the ceiling stays in force for the
                        // whole boot, `effective_zone` remaps every Normal
                        // request to Dma32, and explicit Normal requests
                        // silently serve sub-4 GiB frames
                        // (`smoke_zone_isolation`). Same release the x86_64
                        // arm makes after `init_mmu`.
                        narf_memory::release_early_ceiling();

                        let s = narf_memory::frame_stats();
                        let _ = writeln!(
                            console::Writer,
                            "  frames: ceiling released, {} MiB free now allocatable",
                            (s.free as u64) * narf_memory::PAGE_SIZE / (1024 * 1024)
                        );

                        // EFI Runtime Services: perform
                        // SetVirtualAddressMap through the TTBR0
                        // identity map, then map the firmware window
                        // and install the table, so efivarfs can
                        // serve real variables.
                        if let Err(e) = crate::efi_runtime::enter_virtual_mode() {
                            crate::efi_runtime::log_fail("enter_virtual_mode", e);
                        }
                        if let Err(e) = crate::efi_runtime::install_runtime_window_and_table() {
                            crate::efi_runtime::log_fail("install_runtime_window_and_table", e);
                        }
                    }
                    Err(e) => {
                        let _ = writeln!(console::Writer, "  mmu: init failed: {e:?}");
                    }
                }

                // BPF kernel-VA windows — same call as the x86_64 arm above.
                // aarch64 does not have the PML4-snapshot hazard (user space
                // lives in TTBR0, the kernel in TTBR1, separate roots), but the
                // windows still have to exist before anything maps into them,
                // and keeping one call site shape across arches means the
                // ordering rule is stated once.
                // Choose the text window's base before reserving the slots: the pack
                // cursor and every range check are relative to it. The ARENA base
                // stays fixed — `bpf_arena.rs` requires it at its slot boundary so
                // an undershoot lands in the guard slot.
                narf_memory::bpf_text::randomize_window();
                narf_memory::kstack::randomize_window();
                match narf_memory::bpf_text::reserve_kernel_slots() {
                    Ok(()) => {
                        let _ = writeln!(
                            console::Writer,
                            "  bpf: kernel VA slots reserved (text {:#x}, arena {:#x})",
                            narf_memory::bpf_text::bpf_text_base(),
                            narf_memory::bpf_text::BPF_ARENA_BASE
                        );
                    }
                    Err(e) => {
                        let _ = writeln!(console::Writer, "  bpf: slot reservation failed: {e:?}");
                    }
                }
                // Dynamic TCB arena (cap-table slots, registries):
                // frame confinement reclaims tag 14 (SCRATCH's)
                // for the TCB, so arena pages map Tagged Normal
                // in the TCB window with tag-14 pointers and
                // their direct-map blocks are retyped Tagged
                // Normal too (alias closure); with
                // `frame_confinement=off` or no MTE they stay
                // untagged dedicated pages — reachable like
                // FRAME, never tagged to a registering domain
                // either way. Installed here, after the MMU
                // handoff and slot reservation, so the provider
                // can map and tag immediately; pre-install
                // allocations are early-pool storage adopted
                // and tagged by this install, never heap.
                narf_memory::tcb_arena::install({
                    let mut on = true;
                    for token in narf_boot::cmdline().split_whitespace() {
                        if token == "frame_confinement" {
                            on = true;
                        } else if let Some(v) = token
                            .strip_prefix("frame_confinement")
                            .and_then(|r| r.strip_prefix('='))
                        {
                            on = !matches!(v, "off" | "0" | "no" | "false");
                        }
                    }
                    on
                });
                // The kernel-stack slot is reserved now; give the boot CPU its
                // overflow and IRQ stacks before the first task stack exists.
                crate::aarch64::trap::init_percpu_stacks();

                // vmalloc window: same treatment, and it was not reserved on
                // aarch64 either — only the x86_64 path called it, so the
                // slot's top-level entry was created lazily by the first
                // `ioremap`. With a randomized base the ordering matters:
                // the bump cursor and the valloc bitmap are relative to it.
                narf_memory::vmalloc::randomize_window();
                match narf_memory::vmalloc::reserve_kernel_slot() {
                    Ok(()) => {
                        let _ = writeln!(
                            console::Writer,
                            "  vmalloc: window at {:#018x} (slot {})",
                            narf_memory::vmalloc::vmalloc_base(),
                            narf_memory::vmalloc::KERNEL_PML4_SLOT
                        );
                    }
                    Err(e) => {
                        let _ =
                            writeln!(console::Writer, "  vmalloc: slot reservation failed: {e:?}");
                    }
                }

                // Module window: choose its base, then reserve the top-level
                // entry for it.
                //
                // Neither ran on aarch64 before. `reserve_kernel_slot`'s own
                // doc says it should — "creating the entry once, at a known
                // point, is still preferable to doing it under whatever lock
                // and context the first `insmod` happens to arrive with" — but
                // only the x86_64 path called it, so the entry was created
                // lazily by the first module load. With a randomized base the
                // ordering also matters for correctness: every accessor must
                // see the chosen base before anything maps into the window.
                narf_memory::module_text::randomize_window();
                match narf_memory::module_text::reserve_kernel_slot() {
                    Ok(()) => {
                        let _ = writeln!(
                            console::Writer,
                            "  module_text: window at {:#018x} (slot {})",
                            narf_memory::module_text::module_va_base(),
                            narf_memory::module_text::kernel_top_slot()
                        );
                    }
                    Err(e) => {
                        let _ = writeln!(
                            console::Writer,
                            "  module_text: slot reservation failed: {e:?}"
                        );
                    }
                }

                // Bus enumeration. The DTB pointer comes through
                // `BootInfo`; if QEMU's `-kernel` path didn't supply
                // one, the walker falls back to the QEMU virt
                // virtio-mmio defaults.
                // SAFETY: DTB blob is in identity-mapped low RAM;
                // reads validate magic before trusting offsets.
                // SAFETY: Valid memory or trusted environment
                let n_dev = unsafe { narf_bus::init(info.dtb_phys) };
                let devs = narf_bus::devices();
                let n_pcie = devs
                    .iter()
                    .filter(|d| matches!(d.kind, narf_bus::BusKind::Pcie { .. }))
                    .count();
                let n_mmio = devs
                    .iter()
                    .filter(|d| matches!(d.kind, narf_bus::BusKind::VirtioMmio { .. }))
                    .count();
                let _ = writeln!(
                    console::Writer,
                    "  bus: dtb={:?} → {} dev ({} pcie, {} virtio-mmio)",
                    info.dtb_phys,
                    n_dev,
                    n_pcie,
                    n_mmio
                );
                // PCIe BAR self-allocator. NARF on QEMU virt boots
                // via `-kernel` without firmware, so PCIe BARs come
                // up unassigned (read as 0). Initialise the MMIO
                // pool with the QEMU virt PCIe MMIO low window
                // (0x1000_0000 .. 0x3eff_0000 = ~750 MiB) and walk
                // every device to assign + enable BARs before
                // drivers probe.
                narf_bus::init_mmio_pool(0x1000_0000, 0x3eff_0000 - 0x1000_0000);
                let mut bar_assigned_total = 0u32;
                for dev in &devs {
                    if !matches!(dev.kind, narf_bus::BusKind::Pcie { .. }) {
                        continue;
                    }
                    // SAFETY: BSP, exclusive cfg-space access here.
                    if let Ok(n) = unsafe { narf_bus::assign_unprogrammed_bars(dev) } {
                        bar_assigned_total += n;
                    }
                }
                if bar_assigned_total > 0 {
                    let _ = writeln!(
                        console::Writer,
                        "  bus: assigned {} unprogrammed BAR(s) from MMIO pool",
                        bar_assigned_total
                    );
                }

                // GIC ITS bring-up. Memory is online, GICv3 is up
                // (gic::init_bsp ran above). Programs the device /
                // collection / command-queue tables, sets
                // GICR_PROPBASER / GICR_PENDBASER, enables LPIs, then
                // submits MAPC for collection 0 → CPU 0. Idempotent.
                // SAFETY: GICv3 distributor + CPU 0 redistributor are
                // enabled; allocator is online; QEMU virt's ITS lives
                // at the documented MMIO base.
                // SAFETY: Valid memory or trusted environment
                match unsafe { narf_interrupts::aarch64::its::init_bsp() } {
                    Ok(()) => {
                        let _ = writeln!(
                            console::Writer,
                            "  its: GICv3 ITS up, doorbell @ {:#x}",
                            narf_interrupts::aarch64::its::doorbell_pa()
                        );
                    }
                    Err(e) => {
                        let _ = writeln!(console::Writer, "  its: bring-up failed: {e:?}");
                    }
                }
                // BSP's default SGI handlers (PANIC_HALT, RESCHED).
                narf_interrupts::aarch64::sgi::install_defaults();

                // SMP discovery, ACPI-preferred (#3222 P3): enabled
                // GICC MPIDRs (capped at the 64-CPU landing cap) set
                // the CPU count and the logical map AP `CPU_ON`
                // targets, boot CPU logical 0, the rest in MADT
                // order. Only when the boot CPU is among them —
                // otherwise the table does not describe this machine
                // and DT discovery below decides wholesale.
                let acpi_cpus = narf_acpi::madt_gic::discovered().and_then(|madt| {
                    let mpidrs = madt.enabled_mpidrs(narf_acpi::madt_gic::ACPI_BOOT_CPU_CAP);
                    let boot = narf_arch::aarch64::cpu::mpidr_aff();
                    mpidrs
                        .iter()
                        .any(|&m| narf_arch::aarch64::cpu::aff_of_mpidr(m) == boot)
                        .then_some(mpidrs)
                });
                if let Some(mpidrs) = acpi_cpus {
                    narf_lib::smp::set_cpu_count(mpidrs.len() as u32);
                    let boot = narf_arch::aarch64::cpu::mpidr_aff();
                    narf_arch::aarch64::cpu::set_cpu_logical_map(0, boot);
                    let mut next = 1u32;
                    for &mpidr in &mpidrs {
                        let aff = narf_arch::aarch64::cpu::aff_of_mpidr(mpidr);
                        if aff != boot {
                            narf_arch::aarch64::cpu::set_cpu_logical_map(next, aff);
                            next += 1;
                        }
                    }
                    let _ = writeln!(
                        console::Writer,
                        "  smp: {} CPU(s) advertised (source: ACPI GICC)",
                        narf_lib::smp::cpu_count()
                    );
                } else if let Some(p) = info.dtb_phys {
                    // SAFETY: DTB validated by boot/aarch64.
                    let n = unsafe { narf_lib::smp::count_aarch64_cpus_in_dtb(p.raw()) };
                    if n > 0 {
                        narf_lib::smp::set_cpu_count(n);
                    }
                    // Linux `smp_init_cpus`: the boot CPU is logical 0 and the
                    // rest follow in devicetree order. Record each one's
                    // MPIDR so `CPU_ON` and the GIC redistributor lookup name
                    // the real core. Only when every node has a `reg` and one
                    // of them is the boot CPU; otherwise the logical ids stay
                    // the MPIDRs, as before.
                    let boot = narf_arch::aarch64::cpu::mpidr_aff();
                    let (mut listed, mut valid, mut boot_listed) = (0u32, 0u32, false);
                    // SAFETY: DTB validated by boot/aarch64.
                    unsafe {
                        narf_lib::smp::for_each_aarch64_cpu_in_dtb(p.raw(), |reg| {
                            listed += 1;
                            if let Some(mpidr) = reg {
                                valid += 1;
                                boot_listed |= narf_arch::aarch64::cpu::aff_of_mpidr(mpidr) == boot;
                            }
                        })
                    };
                    if listed == n && valid == n && boot_listed {
                        narf_arch::aarch64::cpu::set_cpu_logical_map(0, boot);
                        let mut next = 1u32;
                        // SAFETY: as above.
                        unsafe {
                            narf_lib::smp::for_each_aarch64_cpu_in_dtb(p.raw(), |reg| {
                                let aff = reg.map_or(boot, narf_arch::aarch64::cpu::aff_of_mpidr);
                                if aff != boot {
                                    narf_arch::aarch64::cpu::set_cpu_logical_map(next, aff);
                                    next += 1;
                                }
                            })
                        };
                    }
                    let _ = writeln!(
                        console::Writer,
                        "  smp: {} CPU(s) advertised",
                        narf_lib::smp::cpu_count()
                    );
                }

                // PSCI conduit selection, ACPI-preferred (#3222):
                // FADT `ARM_BOOT_ARCH` when the ACPI boot path won
                // (MADT published + FADT parsed), else the DT
                // `/psci` `method` ("hvc" / "smc"). Must run before
                // `start_aps` — CPU_ON follows the selected conduit
                // — and before the scheduler goes idle.
                let arm_boot_arch = narf_acpi::madt_gic::discovered()
                    .and_then(|_| narf_acpi::fadt_pm())
                    .map(|pm| pm.arm_boot_arch);
                // SAFETY: DTB validated by boot/aarch64.
                let psci = unsafe {
                    aarch64::psci::init_acpi_or_dtb(info.dtb_phys.map(|p| p.raw()), arm_boot_arch)
                };
                let _ = writeln!(
                    console::Writer,
                    "  psci: conduit={:?} method={:?} present={} version={}.{} cpu_suspend={} cpu_on={}",
                    psci.conduit,
                    psci.source,
                    psci.present,
                    psci.version.0,
                    psci.version.1,
                    psci.cpu_suspend,
                    psci.cpu_on,
                );
                // DT-board idle: when firmware negotiates CPU_SUSPEND,
                // register the PSCI standby state so the executor's
                // idle path can park a CPU in it instead of WFI.
                if psci.cpu_suspend {
                    match narf_power::psci::register_standby_state(
                        &narf_power::bootstrap_power_authority(),
                    ) {
                        Ok(()) => {
                            let _ =
                                writeln!(console::Writer, "  psci: standby idle state registered");
                        }
                        Err(e) => {
                            let _ = writeln!(
                                console::Writer,
                                "  psci: standby idle state not registered: {e:?}"
                            );
                        }
                    }
                }

                // Choose the boot default scheduler policy from the
                // `sched_policy=<eevdf|boost|class|fifo|priority>` cmdline arg, BEFORE
                // `init` installs the default. Unknown/absent leaves the staged
                // default. Runtime swaps go through `install_scheduler`.
                if let Some(name) = narf_boot::args().value("sched_policy") {
                    if narf_scheduler::set_default_policy(name) {
                        let _ = writeln!(console::Writer, "  sched_policy: {name}");
                    }
                }
                // Initialise per-CPU scheduler queues *before* AP
                // bring-up — APs jump straight into the scheduler
                // run loop and need their own queue ready.
                if let Some(name) = narf_boot::args().value("steal_policy") {
                    if narf_scheduler::set_default_steal_policy(name) {
                        let _ = writeln!(console::Writer, "  steal_policy: {name}");
                    }
                }
                init_kthreads_default();
                narf_scheduler::init();
                // Explicit boot delegation: Linux RT syscalls spend these
                // bounded per-CPU grants; they never mint runtime authority.
                let rt_budgets = (0..narf_lib::percpu::MAX_CPUS)
                    .map(|_| {
                        narf_capabilities::Cap::<
                                narf_scheduler::CpuBudget,
                                narf_capabilities::Spend,
                            >::bootstrap_with(&crate::creator::creator())
                            .expect("creator-gated mint (#1538)")
                    })
                    .collect();
                narf_userspace::handlers::install_user_scheduling_authority(
                    narf_lib::tcb_arena::TcbArc::new(narf_scheduler::UserSchedulingAuthority::new(
                        rt_budgets,
                    )),
                );

                // AP bring-up via PSCI CPU_ON. Each AP runs through
                // smp_entry.S → _ap_start_rust which marks itself
                // online via narf_lib::smp::mark_online.
                // SAFETY: memory + GIC + DTB-supplied topology
                // already initialised above.
                //
                // Each secondary starts the way its `/cpus` node says: PSCI
                // CPU_ON, or (the Raspberry Pi 4, which has no PSCI) a
                // release from the firmware's spin table.
                // SAFETY: memory, GIC and the boot identity map are up; the
                // DTB was validated by boot/aarch64.
                let started = unsafe {
                    aarch64::smp::start_aps(psci.present, info.dtb_phys.map(|p| p.raw()))
                };
                narf_arch::aarch64::cache::settle_system_ctr();
                // SAFETY: the DTB was validated by boot/aarch64.
                let kdump =
                    unsafe { aarch64::smp::is_kdump_kernel(info.dtb_phys.map(|p| p.raw())) };
                if narf_memory::aarch64::cnp::settle(kdump) {
                    let _ = writeln!(
                        console::Writer,
                        "  mmu: detected: Common not Private translations"
                    );
                }
                let _ = writeln!(
                    console::Writer,
                    "  smp: started {} AP(s); {} CPU(s) online",
                    started,
                    narf_lib::smp::online_count()
                );
                // The PMUs, once each CPU type can be asked what it has.
                // SAFETY: BSP, GIC up, `start_aps` has returned; the DTB was
                // validated by boot/aarch64.
                let _ = unsafe {
                    narf_interrupts::aarch64::pmu_probe::probe(info.dtb_phys.map(|p| p.raw()))
                };
                for pmu in narf_arch::aarch64::pmu::pmus() {
                    let _ = writeln!(
                        console::Writer,
                        "  pmu: {} on CPUs {}, {} event counters{}",
                        pmu.name,
                        pmu.cpus.list(),
                        pmu.caps.counters,
                        if pmu.has_irq { "" } else { ", no interrupt" }
                    );
                }
                // `boot.S` leaves a 2 GiB identity window in TTBR0 (Device at
                // 0x0, Normal RAM at 0x4000_0000) that nothing replaces
                // outside a user address space or a domain root, so
                // kernel-context code can still dereference physical
                // addresses — the hazard the x86_64 side removed.
                //
                // It has to survive until here, not just to the MMU handoff:
                // APs come up via PSCI with the MMU off and reach `.boot`
                // data (`AP_STACKS`) at its physical address, exactly as the
                // x86_64 trampoline window must outlive `start_aps`. By now
                // every AP is online and on high-half addresses.
                // SAFETY: `start_aps` has returned; RAM reaches TTBR1 through
                // `kernel_ptr` and MMIO is behind `ioremap`.
                unsafe {
                    narf_memory::mmu::drop_boot_identity_map();
                }
                let _ = writeln!(
                    console::Writer,
                    "  mmu: boot identity window dropped from TTBR0"
                );
                #[cfg(not(feature = "kernel-test"))]
                if started > 0 {
                    narf_scheduler::enable_work_stealing();
                    let _ = writeln!(console::Writer, "  smp: work-stealing enabled");
                }

                // Promote bump arena to slab allocator so allocations/deallocations
                // are managed dynamically and avoid static bump arena exhaustion.
                {
                    narf_memory::reserve_for_slab_promotion();
                    let _ = writeln!(
                        console::Writer,
                        "  heap: promoting bump→slab (bootstrap used: {} / {} bytes)",
                        narf_memory::heap::used_bytes(),
                        narf_memory::heap::capacity_bytes()
                    );
                    narf_memory::heap::promote_to_slab();
                    narf_memory::diag::set_phase(narf_memory::diag::BootPhase::HeapUp);
                    let _ = writeln!(
                        console::Writer,
                        "  heap: {} is live",
                        narf_memory::current_heap_backend_name().unwrap_or("no backend")
                    );
                    // `setup_log_buf`: honour `log_buf_len=` now that the
                    // rings it asks for can be allocated.
                    if let Some(v) = narf_boot::args().value("log_buf_len") {
                        console::klog::log_buf_len_setup(v);
                    }
                    console::klog::setup_log_buf();
                    // Flat COW refcount table: heap + vmalloc are live and
                    // no user address space exists yet (its precondition).
                    narf_memory::frame::cow::init_flat_table();
                }
            }

            // ── PCIe driver registration + dispatch ───────────────
            // Register every in-tree PCIe driver with the bus
            // match table, then walk the registry binding each
            // discovered device to its driver. Keeps boot-time
            // driver dispatch in one place (kernel-test harness
            // re-runs this per smoke; the boot path establishes
            // the canonical set of drivers).
            // ── Staged init: Linux-style *_initcall registry ────
            //
            // Each subsystem crate exposes `register_initcalls()`
            // which adds its driver bring-ups to the appropriate
            // stage. Frame's role here is just to enumerate the
            // crates once + run every stage in order.
            //
            //   Subsys: input event ring + register_pci_driver chain.
            //   Device: probe_all_pci (binds drivers to discovered
            //           PCIe devices), best-effort PS/2 init.
            //   Late:   FB console install, virtio-gpu splash,
            //           end-of-boot panel.
            // Verbose initcall trace — emits "init: <stage>/<name>
            // ..." before each call and "-> ok|not-present|error"
            // after. Diagnoses kernel hangs that swallow all
            // output by surfacing the *last* initcall name
            // before silence.
            fn _init_log(line: &str) {
                let _ = writeln!(console::Writer, "  {}", line);
            }
            narf_init::set_log_hook(_init_log);
            narf_init::set_verbose_log(true);
            // Per-driver probe trace — same shape as init-log but
            // for the bus walker's per-device dispatch. Surfaces a
            // hung probe by name + (vendor:device) before silence.
            narf_bus::set_probe_log_hook(_init_log);
            narf_bus::set_probe_log(true);

            // Loadable modules: register the kernel ABI surface with
            // KSYMTAB, install the driver-domain name table, and derive the
            // ABI hash from the surface. Until this runs KSYMTAB is empty,
            // so a module can be relocated but cannot call anything.
            narf_modules::register_initcalls();
            // Opt-in PKS hardware verification (`pks_verify` boot
            // flag, docs/PKS_VERIFICATION.md). Diagnostics, so
            // default-off: a boot without the flag executes none of
            // it. Placed here because every precondition holds by
            // now — APs online (their CR4 cache is one of the
            // checks), IDT live, domain heap mappable — and no
            // initcall has run yet, so no driver state can be
            // disturbed by the deliberate faults. On silicon
            // without PKS the verdict line is SKIP, never PASS.
            #[cfg(target_arch = "x86_64")]
            if narf_boot::args().has_flag("pks_verify_perf") {
                let _ = narf_modules::pks_verify::run_with_perf();
            } else if narf_boot::args().has_flag("pks_verify") {
                let _ = narf_modules::pks_verify::run();
            }
            // Stack-protector runtime pair for loadable modules:
            // every .ko is built with -Z stack-protector=strong and
            // references these symbols; resolve them to the kernel's
            // guard so modules check against the same canary.
            narf_modules::symbols::export(
                "__stack_chk_guard",
                core::ptr::addr_of!(canary::__stack_chk_guard) as usize,
                narf_modules::kabi::STACK_CHK_GUARD_CRC,
            );
            narf_modules::symbols::export(
                "__stack_chk_fail",
                canary::__stack_chk_fail as usize,
                narf_modules::kabi::STACK_CHK_FAIL_CRC,
            );
            #[cfg(feature = "external-composition")]
            crate::external_composition::register_initcalls();

            // BPF: collect and validate the `narf.kfuncs` link section.
            // `Subsys` because collection allocates; the boot-order
            // constraint that actually matters for BPF — reserving the
            // kernel-VA slots *before* the first user address space
            // (`bpf/specification/spec.md` §4.1) — is a direct call, not an
            // initcall, and arrives with the arena work.
            narf_bpf::register_initcalls();
            // The BPF idle governor (a struct_ops consumer). Force-link anchor
            // for its `narf.structops` descriptor; the governor itself is
            // installed at runtime by a BPF program, not at boot.
            #[cfg(feature = "bpf-idle")]
            narf_bpf_idle::register_initcalls();
            // The BPF LED-control kfunc + its engine worker (blink ticks +
            // command drain). Force-link anchor for the `narf_led_submit`
            // `narf.kfuncs` entry.
            #[cfg(feature = "bpf-leds")]
            narf_bpf_leds::register_initcalls();
            narf_input::register_initcalls();
            #[cfg(feature = "drivers-nvme")]
            narf_drivers_nvme::register_initcalls();
            narf_drivers_virtio::register_initcalls();
            #[cfg(feature = "drivers-net")]
            narf_drivers_net::register_initcalls();
            narf_drivers_wireless::register_initcalls();
            narf_drivers_i3c::register_initcalls();
            narf_drivers_gpio::register_initcalls();
            narf_drivers_i2c::register_initcalls();
            narf_drivers_usbpd::register_initcalls();
            #[cfg(feature = "drivers-storage")]
            narf_drivers_storage::register_initcalls();
            narf_drivers_usb::register_initcalls();
            narf_drivers_bluetooth_btusb::register_initcalls();
            narf_drivers_video::register_initcalls();
            narf_drivers_media::register_initcalls();
            narf_drivers_thunderbolt::register_initcalls();
            narf_drivers_wwan::register_initcalls();
            narf_drivers_fingerprint::register_initcalls();
            narf_drivers_fs_ext2::register_initcalls();
            narf_drivers_fs_ext4::register_initcalls();
            narf_drivers_fs_fat::register_initcalls();
            narf_drivers_fs_squashfs::register_initcalls();
            narf_drivers_fs_btrfs::register_initcalls();
            narf_drivers_platform::register_initcalls();
            narf_drivers_hwmon::register_initcalls();
            narf_drivers_watchdog::register_initcalls();
            narf_drivers_crypto::register_initcalls();
            // Backlight subsystem: panel registry + single-owner
            // arbitration + /sys/class/backlight. Until #947 nothing
            // called this, so the crate's Stage::Device initcalls
            // never ran in a production boot and the class did not
            // exist. Sysfs publication is dynamic (register /
            // unregister hooks in narf-drivers-backlight), so this
            // needs no ordering against probe_all_pci: devices the
            // GPU probes register afterwards publish themselves.
            narf_drivers_backlight::register_initcalls();
            // LED class: registry + /sys/class/leds. Until #956
            // nothing called this, so the class never populated in
            // a production boot and the keyboard backlight (which
            // registers into the LED registry) was unreachable.
            // Publication is dynamic (register/unregister hooks in
            // narf-drivers-leds), so this needs no ordering against
            // probe_all_pci.
            narf_drivers_leds::register_initcalls();
            narf_drivers_serial::register_initcalls();
            narf_drivers_spi::register_initcalls();
            // Bridge: ACPI power-button events (delivered by the
            // SCI dispatcher in narf-drivers-platform::ec) into
            // the input layer, as Linux `acpi_button_notify` does:
            // the press is reported as KEY_POWER on the "Power
            // Button" input device and logind performs the orderly
            // shutdown. With no reader on that device (no logind),
            // narf_power queues an orderly kernel power-off that a
            // task-context worker runs (sync every filesystem, then
            // the device shutdown hooks). Never a power-off from the
            // notifying context: it runs under the subscriber lock.
            #[cfg(target_arch = "x86_64")]
            narf_drivers_platform::ec::subscribe_platform_event(|event| {
                if event == narf_drivers_platform::ec::PlatformEvent::PowerButton {
                    let _ = narf_power::button::report_power_button();
                }
            });
            narf_graphics_driver::register_initcalls();
            narf_drivers_gpu::register_initcalls();
            narf_drivers_nvidia::register_initcalls();
            narf_input_driver::register_initcalls();
            narf_fb::register_initcalls();
            narf_audio::register_initcalls();
            narf_bluetooth::register_initcalls();
            // One `hciN` rfkill switch per Bluetooth controller, so
            // `/dev/rfkill`, the sysfs class and the airplane key power
            // controllers off (Linux hci_core's rfkill).
            narf_bluetooth::rfkill::install(narf_bluetooth::rfkill::Backend {
                register: |name| {
                    narf_drivers_platform::rfkill::register_radio_indexed(
                        name,
                        narf_drivers_platform::rfkill::RadioType::Bluetooth,
                        narf_bluetooth::rfkill::set_soft_blocked,
                    )
                },
                unregister: narf_drivers_platform::rfkill::unregister_radio,
            });
            narf_drivers_bluetooth_btintel_pcie::register_initcalls();
            narf_power::register_initcalls();
            narf_wireless::register_initcalls();
            narf_accel::register_initcalls();
            narf_tpm::register_initcalls();
            narf_i3c::register_initcalls();
            narf_pwm::register_initcalls();
            narf_clk::register_initcalls();
            narf_regulator::register_initcalls();
            // Intel LPSS PWM controller (#1699): the first production
            // `PwmDevice` implementor. Registers its PCI match entries
            // at Stage::Subsys; the bus probe_all walk binds matched
            // functions after this stage. DT-phandle registration of
            // probed controllers waits on the #1700 registry (see the
            // REBASE NOTE in narf-drivers-pwm-lpss).
            narf_drivers_pwm_lpss::register_initcalls();
            narf_pmbus::register_initcalls();
            narf_spdm::register_initcalls();
            narf_scmi::register_initcalls();
            narf_shmem::register_initcalls();
            narf_initramfs::register_initcalls();
            narf_filesystem::register_initcalls();
            narf_firmware::register_initcalls();
            narf_firmware_fw_cfg::register_initcalls();
            narf_firmware_smbios::register_initcalls();
            narf_firmware_fdt::register_initcalls();
            // Stage the trusted-loader authority so the
            // `sys_firmware_install` syscall can hot-install blobs
            // from a privileged userspace daemon. The Read half is
            // dropped because the registry's `open()` path is
            // currently in-kernel only; once a per-task cap-table
            // for firmware lookups lands (Stage-7), the Read cap
            // moves into the daemon's bootstrap kit.
            {
                let (write, _read) = narf_firmware::bootstrap_authority();
                narf_firmware::install_trusted_loader_authority(write);
                // Grant task 0 (the kernel boot identity) a per-
                // task firmware-registry authority cap. The
                // sys_firmware_install trap handler picks this
                // cap up via firmware_authority_of(pid). A
                // userspace firmware-load daemon would receive
                // its own grant — typically from this same boot
                // path once the daemon's pid is known, or from
                // a privileged spawn helper.
                let _ = narf_firmware::grant_firmware_authority(0);
            }

            // Seed the ChaCha20 CSPRNG that backs /dev/random, /dev/urandom
            // and getrandom(2). `csprng::try_fill` seeds on demand so nothing
            // can be served the unseeded keystream, but doing it here pins
            // WHEN it happens: once, early, off the first reader's latency,
            // and before anything that draws entropy runs. Since #1026 the
            // seed can REFUSE — hardware with no RNG source leaves the pool
            // unseeded and its consumers take EAGAIN — so the console line
            // reports the pool's actual state and seed class rather than
            // claiming a seed that may not have happened.
            narf_init::register(narf_init::Stage::Subsys, "csprng-seed", || {
                narf_filesystem::csprng::init_csprng();
                match narf_filesystem::csprng::seed_class() {
                    Some(narf_filesystem::csprng::SeedClass::SeedGrade) => {
                        let src = narf_filesystem::csprng::last_entropy_source();
                        let _ = writeln!(
                            console::Writer,
                            "  csprng: seeded (seed-grade, source: {:?})",
                            src
                        );
                    }
                    Some(narf_filesystem::csprng::SeedClass::Conditioned) => {
                        let _ = writeln!(
                            console::Writer,
                            "  csprng: seeded DEGRADED (RDRAND conditioned output; no seed-grade source)"
                        );
                    }
                    // Unreachable at Subsys time today — hwrng sources
                    // probe at Stage::Device, after this line — but the
                    // match must stay exhaustive over SeedClass, and the
                    // arm keeps the line truthful if ordering ever changes.
                    Some(narf_filesystem::csprng::SeedClass::HwRng) => {
                        let _ = writeln!(
                            console::Writer,
                            "  csprng: seeded DEGRADED (hardware RNG device via hwrng; no architectural source)"
                        );
                    }
                    None => {
                        let _ = writeln!(
                            console::Writer,
                            "  csprng: NOT SEEDED (no hardware entropy source; getrandom and /dev/random will fail EAGAIN)"
                        );
                    }
                }
                narf_init::InitResult::Ok
            });

            // Broadcom STB PCIe host (Pi 4 `brcm,bcm2711-pcie`,
            // #3565 item 9): register the DT match and probe the
            // host node at Stage::Device, ahead of pci-probe-all
            // below, so the functions behind the host bridge (the
            // Pi 4's USB xHCI) are in the registry when the PCI
            // walk binds drivers. On DTB-less boots (x86_64, QEMU
            // -kernel) this is a no-op.
            narf_init::register(narf_init::Stage::Device, "brcmstb-pcie", || {
                narf_bus::brcmstb::register_dt_driver();
                let _ = narf_bus::brcmstb::probe_boot_dt();
                narf_init::InitResult::Ok
            });

            // PCIe port services (#3828): register the `pcieport`
            // class match (AER + native hot-plug MSI wiring for
            // root/downstream ports) and install the hot-plug
            // default dispatcher its ISR feeds, ahead of
            // pci-probe-all below. Exact-match bridge drivers
            // still win by specificity.
            narf_init::register(narf_init::Stage::Device, "pcieport", || {
                narf_bus::pcie_port::register_pci_driver();
                let _ = narf_bus::hotplug::install_default_dispatcher();
                narf_init::InitResult::Ok
            });

            // PCI probe lives in Stage::Device — it binds every
            // driver registered by Subsys above.
            narf_init::register(narf_init::Stage::Device, "pci-probe-all", || {
                // Resolve (and log) `narf.disks=` before any storage driver
                // binds and registers a disk. The block layer would resolve
                // it lazily on first use anyway; this pins the console line.
                narf_block::disk_policy::init_from_cmdline();
                let auth = narf_bus::bootstrap_registry_authority();
                match narf_bus::probe_all_pci(&auth) {
                    Ok(n) => {
                        let bound = narf_drivers::bound_drivers();
                        let _ = writeln!(
                            console::Writer,
                            "  drivers: bound {} PCIe device(s); inventory={}",
                            n,
                            bound.len()
                        );
                        for b in &bound {
                            let _ = writeln!(
                                console::Writer,
                                "    {} ({:?}) {:04x}:{:04x}",
                                b.name,
                                b.kind,
                                b.pci_vid.unwrap_or(0),
                                b.pci_did.unwrap_or(0)
                            );
                        }
                        narf_init::InitResult::Ok
                    }
                    Err(_) => narf_init::InitResult::Error("probe_all_pci failed"),
                }
            });

            // Pi firmware framebuffer (Stage::Device, after the DT
            // probe walk bound the mailbox): allocate over the
            // VideoCore property interface and register as the
            // generic scanout, so the fb console here and
            // simpledrm at Stage::Late consume it exactly as a
            // bootloader simplefb. No VC4/HVS driver exists yet;
            // this is the firmware-display path Linux's
            // bcm2708_fb uses. NotPresent wherever no mailbox
            // bound (x86_64, QEMU virt) or a bootloader FB is
            // already registered.
            #[cfg(target_arch = "aarch64")]
            narf_init::register(narf_init::Stage::Device, "pi-firmware-fb", || {
                use narf_graphics::{FbConsole, Pixel32};
                if narf_fb::generic_phys().is_some() {
                    return narf_init::InitResult::Ok;
                }
                // Mailbox allocation as a tuple matching the DT
                // node's shape, so both sources share the
                // map/register/console path below.
                type FbTuple = (u64, u32, u32, u32, u8, u64, &'static str);
                let mailbox_fb = || -> Result<FbTuple, narf_init::InitResult> {
                    match narf_drivers_platform::bcm2835_mbox::allocate_firmware_framebuffer() {
                        Ok(fb) => Ok((
                            fb.phys,
                            fb.width,
                            fb.height,
                            fb.pitch,
                            fb.bpp as u8,
                            u64::from(fb.size),
                            "firmware mailbox",
                        )),
                        Err(narf_drivers_platform::bcm2835_mbox::Error::NotBound) => {
                            Err(narf_init::InitResult::NotPresent)
                        }
                        Err(error) => {
                            let _ = writeln!(
                                console::Writer,
                                "  pi-firmware-fb: allocation failed: {error:?}"
                            );
                            Err(narf_init::InitResult::Error("pi firmware fb"))
                        }
                    }
                };
                // A firmware-described simple-framebuffer node
                // (#3681) wins over allocating a second display
                // over the mailbox: firmware already owns that
                // scanout. Only presentable formats with valid
                // geometry register; anything else is named and
                // the mailbox path decides.
                let dt_fb = narf_bus::boot_dtb().and_then(|phys| {
                    // SAFETY: boot DTB reserved in direct-mapped
                    // RAM; `discover` bounds by totalsize.
                    let blob = unsafe {
                        narf_firmware_fdt::discover(phys.raw() as usize, 4 * 1024 * 1024)
                    }?;
                    narf_firmware_fdt::simplefb::simple_framebuffer_node(blob)
                });
                let (fb_phys, fb_width, fb_height, fb_pitch, fb_bpp, fb_size, fb_source) =
                    match dt_fb {
                        Some(node) if node.format.presentable() && node.geometry_valid() => (
                            node.base,
                            node.width,
                            node.height,
                            node.stride,
                            node.format.bpp(),
                            node.size,
                            "simple-framebuffer DT node",
                        ),
                        Some(node) => {
                            let _ = writeln!(
                                console::Writer,
                                "  pi-firmware-fb: simplefb {:?} {}x{} stride {} size {:#x} not presentable; mailbox decides",
                                node.format, node.width, node.height, node.stride, node.size
                            );
                            match mailbox_fb() {
                                Ok(fb) => fb,
                                Err(result) => return result,
                            }
                        }
                        None => match mailbox_fb() {
                            Ok(fb) => fb,
                            Err(result) => return result,
                        },
                    };
                let len = (fb_size + 0xfff) & !0xfff;
                // SAFETY: the framebuffer memory is firmware-owned
                // for the boot (mailbox allocation geometry-checked
                // in its driver, or the DT node's validated reg
                // window) and never released; the mapping is kept
                // for good.
                let mapped = match unsafe {
                    narf_memory::ioremap::ioremap(
                        fb_phys,
                        len,
                        narf_memory::ioremap::MmioAttrs::WriteCombining,
                    )
                } {
                    Ok(m) => m.va(),
                    Err(_) => {
                        let _ = writeln!(
                            console::Writer,
                            "  pi-firmware-fb: could not map {:#x}",
                            fb_phys
                        );
                        return narf_init::InitResult::Error("pi firmware fb map");
                    }
                };
                narf_fb::register_generic(narf_graphics_driver::generic::GenericFb::new(
                    fb_phys, fb_width, fb_height, fb_pitch, fb_bpp,
                ));
                narf_fb::rebase_generic(mapped);
                if !narf_graphics::console::is_installed() {
                    // SAFETY: BSP initcall, no concurrent draw;
                    // the scanout points at the WC mapping above.
                    let scanout = match narf_fb::select_active() {
                        Some(s) => s,
                        None => return narf_init::InitResult::Error("pi firmware fb scanout"),
                    };
                    // SAFETY: as above; generic scanout over the
                    // mapped firmware allocation.
                    let view = unsafe { scanout.framebuffer() };
                    let con = FbConsole::new(view, Pixel32::NARF_FG, Pixel32::NARF_BG);
                    let _ = narf_graphics::install_fb_console(con);
                    narf_graphics::console::install_hooks();
                }
                let _ = writeln!(
                    console::Writer,
                    "  pi-firmware-fb: {}x{} pitch {} at {:#x} ({})",
                    fb_width,
                    fb_height,
                    fb_pitch,
                    fb_phys,
                    fb_source
                );
                narf_init::InitResult::Ok
            });

            // The PMU drivers' device_initcall: every CPU is up, and
            // Stage::Fs has made /sys/bus/event_source.
            narf_init::register(narf_init::Stage::Late, "perf-pmus", || {
                narf_userspace::perf_event::register_perf_pmus();
                narf_init::InitResult::Ok
            });

            // Stage::Late initcalls: FB console + virtio-gpu splash.
            narf_init::register(narf_init::Stage::Late, "measured-boot", || {
                narf_scheduler::spawn(async move {
                    // Firmware TCG event-log ingest (#1071): replay
                    // the firmware's measurements into the shadow
                    // and the head of the log FIRST, before the
                    // hooks publish the log and before this pass's
                    // own extends run. A missing log is not fatal
                    // (non-EFI boot, or firmware that does not
                    // publish one) — the cross-check below surfaces
                    // the resulting gap instead of assuming a log
                    // exists; a malformed log fails closed (nothing
                    // replayed) and is reported.
                    // What efi_tpm_eventlog_init reported at handoff.
                    if let Some(note) = narf_boot::tpm_eventlog::note() {
                        let _ = writeln!(console::Writer, "  measured-boot: {}", note);
                    }
                    match measure::ingest_firmware_event_log() {
                        Ok(ingest) => {
                            let _ = writeln!(
                                console::Writer,
                                "  measured-boot: firmware event log ingested: {} main + {} final events",
                                ingest.main_events,
                                ingest.final_events
                            );
                        }
                        Err(measure::FirmwareIngestError::NoFirmwareLog) => {
                            let _ = writeln!(
                                console::Writer,
                                "  measured-boot: no firmware event log published (non-EFI or no TPM event log table)"
                            );
                        }
                        Err(e) => {
                            let _ = writeln!(
                                console::Writer,
                                "  measured-boot: firmware event log ingest failed: {:?}",
                                e
                            );
                        }
                    }
                    // Attestation hooks (#945): publish the
                    // measurement log + extend-observed flag to
                    // `narf_tpm::attest` before this pass's own
                    // extends run, so the quote composition and
                    // the sysfs event-log node consult live state.
                    measure::install_attestation_hooks();
                    let _ = writeln!(
                        console::Writer,
                        "  measured-boot: starting hardware attestation..."
                    );

                    // SAFETY: `_start_rust` wrote both once, long before the
                    // initcalls; since then they are only read, on any CPU.
                    #[allow(static_mut_refs)]
                    // TODO(narf): migrate this boot-time static to addr_of!/OnceCell
                    // SAFETY: Valid memory or trusted environment
                    let (raw, info) = unsafe { (RAW_BOOT_INFO.as_ref(), BOOT_INFO.as_ref()) };

                    // PCR 0 is for FIRMWARE measurement per TCG PC Client
                    // Platform Firmware Profile §3.3 — owned by UEFI /
                    // coreboot, NOT by the kernel. The bootloader is what
                    // extends our kernel hash into PCR 4 ("boot loader
                    // code"). Kernel self-measuring into PCR 0 is wrong
                    // and (until just now) crashed boot because the
                    // `__kernel_start` / `__kernel_end` linker symbols
                    // are in different address spaces — `__kernel_end =
                    // . - KERNEL_VIRT_BASE` gives a phys-equivalent
                    // offset, so `kend - kstart` underflows wildly when
                    // treated as a virtual-range length. The frame
                    // allocator (bare_main.rs:851) uses the same symbols
                    // for their intended phys-range purpose.

                    // PCR 4: Bootloader handoff.
                    if let Some(r) = raw {
                        // SAFETY: `r` is the live `&RawBootInfo` handed in
                        // by the bootloader; the slice spans exactly its
                        // `size_of::<RawBootInfo>()` bytes for measuring.
                        // SAFETY: Valid memory or trusted environment
                        if let Err(e) = measure::measure(4, "raw_boot_info", unsafe {
                            core::slice::from_raw_parts(
                                r as *const _ as *const u8,
                                core::mem::size_of::<RawBootInfo>(),
                            )
                        })
                        .await
                        {
                            let _ = writeln!(
                                console::Writer,
                                "  measured-boot: PCR 4 extend failed: {:?}",
                                e
                            );
                        }
                    }

                    // PCR 5: Kernel command-line. Extends with the
                    // EV_IPL_PARTITION_DATA tag so userspace attestation
                    // tools can byte-match against the boot-cmdline.
                    if let Some(i) = info {
                        if let Err(e) = measure::measure_cmdline(i.cmdline).await {
                            let _ = writeln!(
                                console::Writer,
                                "  measured-boot: PCR 5 cmdline extend failed: {:?}",
                                e
                            );
                        }
                    }

                    // PCR 6: Initramfs. PC Client Spec recommends PCR 6
                    // for OEM-specific boot artifacts; the Linux IMA +
                    // measurement convention also lands the initramfs
                    // there. The bootloader-supplied region is identity-
                    // mapped at this point.
                    if let Some(r) = info.and_then(|i| i.initramfs) {
                        // SAFETY: BootInfo::initramfs is the bootloader-
                        // staged identity-mapped initramfs region.
                        // SAFETY: Valid memory or trusted environment
                        let res = unsafe { measure::measure_initramfs(r.start.raw(), r.len).await };
                        if let Err(e) = res {
                            let _ = writeln!(
                                console::Writer,
                                "  measured-boot: PCR 6 initramfs extend failed: {:?}",
                                e
                            );
                        }
                    }

                    // PCR 9: Driver-firmware blobs. Walk the registry's
                    // snapshot at this point and extend a per-blob entry
                    // (path, hash, length). Subsequent hot-installs
                    // extend incrementally as they land.
                    for ident in narf_firmware::snapshot() {
                        if let Err(e) = measure::measure_firmware_blob(
                            ident.name,
                            &ident.sha256,
                            ident.size as u64,
                        )
                        .await
                        {
                            let _ = writeln!(
                                console::Writer,
                                "  measured-boot: PCR 9 firmware extend failed for {}: {:?}",
                                ident.name,
                                e
                            );
                        }
                    }

                    // PCR 10: Peripheral Firmware (SPDM).
                    let spdm_devices = narf_spdm::registry::list();
                    for device in spdm_devices {
                        if let Err(e) =
                            measure::measure_device(10, "spdm_device", device.as_ref()).await
                        {
                            let _ = writeln!(
                                console::Writer,
                                "  measured-boot: SPDM attestation failed: {:?}",
                                e
                            );
                        }
                    }

                    // PCR 0–7 read-back cross-check (#1071): compare
                    // the replayed shadow against the hardware PCRs
                    // and report the outcome before the summary. A
                    // mismatch is a WARNING, not a silent gap — the
                    // quote composition refuses quotes over PCRs
                    // 0–7 while it is set.
                    if measure::hardware_dispatch_active() {
                        let check = measure::cross_check_pcrs_0_7().await;
                        if check.checked {
                            if check.mismatched.iter().any(|&m| m) {
                                let _ = writeln!(
                                    console::Writer,
                                    "  measured-boot: WARNING firmware replay mismatch — quotes over PCRs 0-7 refused"
                                );
                                for (i, &m) in check.mismatched.iter().enumerate() {
                                    if m {
                                        let _ = writeln!(
                                            console::Writer,
                                            "    PCR {} disagrees with hardware",
                                            i
                                        );
                                    }
                                }
                            } else {
                                let _ = writeln!(
                                    console::Writer,
                                    "  measured-boot: firmware replay matches hardware PCRs 0-7"
                                );
                            }
                        } else if check.read_failed {
                            let _ = writeln!(
                                console::Writer,
                                "  measured-boot: PCR 0-7 cross-check inconclusive (PCR read failed)"
                            );
                        }
                    } else {
                        let _ = writeln!(
                            console::Writer,
                            "  measured-boot: PCR 0-7 cross-check not run (no TPM registered)"
                        );
                    }

                    // Log completion. Report the actual dispatch
                    // state: the extends above reached hardware PCRs
                    // only if a TPM registered itself (the platform
                    // probe at Stage::Subsys); otherwise every
                    // measurement lives in the software shadow alone
                    // and the summary must say so instead of claiming
                    // hardware anchoring that never happened.
                    let log = measure::get_log();
                    if measure::hardware_dispatch_active() {
                        let _ = writeln!(
                            console::Writer,
                            "  measured-boot: {} components extended into hardware TPM PCRs",
                            log.len()
                        );
                    } else {
                        let _ = writeln!(
                            console::Writer,
                            "  measured-boot: {} components recorded in software shadow only (no TPM registered)",
                            log.len()
                        );
                    }
                    // Snapshot SecureBoot / SetupMode / db / dbx from
                    // the firmware (#3103) so the Secure Boot policy —
                    // including the self-update payload check — sees
                    // the real platform state instead of "unknown".
                    let sb_mode = secure_boot::snapshot_firmware_state();
                    let _ = writeln!(
                        console::Writer,
                        "  secure-boot: firmware mode {}",
                        sb_mode.as_str()
                    );
                    let _ = writeln!(
                        console::Writer,
                        "  measured-boot: secure-boot enabled={}",
                        secure_boot::enabled()
                    );
                });
                narf_init::InitResult::Ok
            });

            #[cfg(target_arch = "x86_64")]
            narf_init::register(narf_init::Stage::Late, "fb-console-install", || {
                use narf_graphics::{FbConsole, Pixel32};
                // Skip if the early-FB install already wired a
                // working console. Re-installing would call
                // FbConsole::new → fb.clear() and wipe all the
                // boot-time output (beacons, build stripe, init
                // log). The early install only succeeds when the
                // bootloader-supplied FB is below 4 GiB; if it was
                // skipped (deferred-to-late path), is_installed()
                // returns false and we proceed.
                if narf_graphics::console::is_installed() {
                    let _ = writeln!(
                        console::Writer,
                        "  splash: fb-console already installed by early-fb path — skipping re-install"
                    );
                    return narf_init::InitResult::Ok;
                }
                // Pick the active scanout: bochs / virtio-gpu / amdgpu
                // / generic. Generic is what Limine + UEFI hand us via
                // the multiboot2 framebuffer tag — it has no doorbell,
                // so writes land in pixels directly. The picker also
                // covers the bochs path that QEMU `-kernel` lights up.
                let scanout = match narf_fb::select_active() {
                    Some(s) => s,
                    None => {
                        let _ = writeln!(
                            console::Writer,
                            "  splash: no active scanout — fb-console install skipped"
                        );
                        return narf_init::InitResult::NotPresent;
                    }
                };
                // SAFETY: BSP, no concurrent draw. Each scanout's
                // `framebuffer()` returns a Framebuffer wrapping a
                // live identity-mapped pixel buffer; the bochs branch
                // additionally requires `fb_reachable()`, so guard
                // that one explicitly.
                if scanout.name() == "bochs" {
                    let reachable =
                        narf_graphics_driver::bochs::with_controller(|d| d.fb_reachable())
                            .unwrap_or(false);
                    if !reachable {
                        let phys = narf_graphics_driver::bochs::with_controller(|d| d.fb_phys())
                            .unwrap_or(0);
                        let _ = writeln!(
                            console::Writer,
                            "  splash: bochs framebuffer at {:#x} above 4 GiB \
                             identity map; deferred until ioremap lands",
                            phys
                        );
                        return narf_init::InitResult::NotPresent;
                    }
                }
                // SAFETY: running on the BSP with no concurrent draw, and
                // the bochs guard above ensured the pixel buffer is
                // reachable; `framebuffer()` wraps that live mapping.
                // SAFETY: Valid memory or trusted environment
                let fb = unsafe { scanout.framebuffer() };
                let (fb_w, fb_h) = (fb.width, fb.height);
                let con = FbConsole::new(fb, Pixel32::NARF_FG, Pixel32::NARF_BG);
                let (cols, rows) = (con.cols(), con.rows());
                let backend = scanout.name();
                // The installed grid can be smaller: the status
                // panel's footer shrinks it on install.
                let (cols, rows) = narf_graphics::install_fb_console(con).unwrap_or((cols, rows));
                narf_graphics::console::install_hooks();
                let _ = writeln!(
                    console::Writer,
                    "  splash: {}x{} {} framebuffer console installed \
                     ({} cols x {} rows of 8x8 glyphs)",
                    fb_w,
                    fb_h,
                    backend,
                    cols,
                    rows
                );
                narf_init::InitResult::Ok
            });

            // FB write-combining remap. After `fb-console-install`
            // wired the boot-time path through the early identity
            // map (uncached MMIO — ~75 ns/pixel-write, glacial on
            // real silicon), re-map the FB phys at a fresh kernel
            // virt with PAT=WC. Subsequent writes coalesce into
            // burst transactions, ~10× faster.
            //
            // The existing FbConsole holds a Framebuffer over the
            // OLD (uncached) virt. We update GenericFb so future
            // scanout consumers (cursor pump, status panel, beacon
            // re-registration) hit WC; the running FbConsole is
            // not re-installed (would wipe scrollback). The next
            // boot's early-fb install would happen pre-MMU and
            // still be uncached — only post-Stage::Late activity
            // benefits.
            narf_init::register(narf_init::Stage::Late, "fb-wc-remap", || {
                use narf_memory::ioremap::{ioremap, MmioAttrs};
                let info = match narf_fb::info() {
                    Some(i) => i,
                    None => return narf_init::InitResult::NotPresent,
                };
                // GenericFb's stride is in pixels; pitch in bytes
                // = stride * 4 (XRGB8888). FB byte-length =
                // height * pitch, rounded up to page granularity
                // for ioremap.
                let phys = match narf_fb::generic_phys() {
                    Some(p) => p,
                    None => return narf_init::InitResult::NotPresent,
                };
                let pitch_bytes = info.stride as u64 * 4;
                let raw_len = info.height as u64 * pitch_bytes;
                let len = (raw_len + 0xFFF) & !0xFFFu64;
                let attrs = MmioAttrs::WriteCombining;
                // SAFETY: `phys`/`len` cover the FB region registered by
                // Limine/UEFI and owned exclusively kernel-side; ioremap
                // maps it into a fresh vmalloc range with `attrs`.
                // SAFETY: Valid memory or trusted environment
                let m = match unsafe { ioremap(phys, len, attrs) } {
                    Ok(m) => m,
                    Err(_) => {
                        let _ = writeln!(
                            console::Writer,
                            "  fb-wc-remap: ioremap-WC failed; FB writes stay uncached"
                        );
                        return narf_init::InitResult::Error("ioremap-WC failed");
                    }
                };
                narf_fb::rebase_generic(m.virt);
                // Rebase the installed FbConsole's internal
                // Framebuffer to the WC virt. Without this the
                // FbConsole keeps writing to the old uncached
                // identity-mapped phys — text scroll stays
                // glacial. The rebase is in-place, doesn't
                // wipe scrollback, doesn't move the cursor.
                // SAFETY: WC virt covers stride*height*4 bytes
                // (ioremap rounded `len` to that); the mapping
                // lives until iounmap which we never call.
                // SAFETY: Valid memory or trusted environment
                unsafe {
                    narf_graphics::console::rebase_installed(m.virt as *mut u32);
                }
                let _ = writeln!(
                    console::Writer,
                    "  fb-wc-remap: FB ioremap'd at {:#x} ({} KiB, WC); console rebased",
                    m.virt,
                    len / 1024,
                );
                narf_init::InitResult::Ok
            });

            // Auto-mount root if a known FS lives on any probed
            // block device. Two paths, in order:
            //
            // 1. Initramfs (RAM-staged CPIO from the bootloader) —
            //    tried first so a freshly-built initramfs always
            //    beats a stale on-disk image. Used on real hardware
            //    when there's no mountable disk yet (USB stick that
            //    is purely an initramfs delivery vehicle), and so
            //    userspace binaries iterate without rebuilding the
            //    kernel.
            //
            // 2. fs-factory registry walk — every FS driver
            //    (ext2/3/4, FAT, future) registers an
            //    `TcbArc<dyn BlockDeviceSync> -> TcbArc<dyn FsInstance>`
            //    factory at `Stage::Subsys`. `try_mount_root` walks
            //    `narf_block::block_devices()`, runs
            //    `detect_filesystem` on each, looks up the matching
            //    factory, and mounts the first hit. NVMe / AHCI /
            //    RamBlockDevice / virtio-blk-as-sync all funnel
            //    through this one path — no driver-specific code
            //    here.
            narf_init::register(narf_init::Stage::Late, "root-mount-auto", || {
                let auth = narf_filesystem::bootstrap_mount_authority();

                // Boot ordering:
                //   1. If the cmdline carries root=, honour it strictly:
                //      try_mount_root picks the named partition / FS.
                //      Refuse silent fallback when root= misses — wrong
                //      disk + right shell is worse than a broken boot.
                //   2. Otherwise, prefer initramfs when staged (the
                //      ISO-on-USB path NARF has shipped with). The
                //      initramfs always works + is small, so it's the
                //      safe default.
                //   3. Final fallback: walk the block registry via
                //      try_mount_root and mount whatever ext / FAT
                //      filesystem the fs-factory registry finds.
                let cmdline = narf_boot::cmdline();
                let has_root_eq =
                    narf_filesystem::root_selector::RootSelector::from_cmdline(cmdline).is_some();

                if has_root_eq {
                    match narf_filesystem::root_mount::try_mount_root(&auth) {
                        Ok(report) => {
                            let _ = writeln!(
                                console::Writer,
                                "  root-mount: {:?} on {} mounted at \"/\" (cmdline root= selector)",
                                report.fs_type, report.device_name
                            );
                            return narf_init::InitResult::Ok;
                        }
                        Err(e) => {
                            let _ = writeln!(
                                console::Writer,
                                "  root-mount: cmdline root= selector failed: {:?}",
                                e
                            );
                            // `narf.disks=root-ro|root-rw` boots exactly the
                            // installed root or nothing: a refused designation
                            // or a btrfs write-safety refusal must stop the
                            // boot visibly, never degrade to another root.
                            let policy = narf_block::disk_policy::policy();
                            if policy.is_root_policy() {
                                let rule = "  root-mount: ==========================================================";
                                let _ = writeln!(console::Writer, "{rule}");
                                let _ = writeln!(
                                    console::Writer,
                                    "  root-mount: narf.disks={} ROOT MOUNT FAILED: {:?}; NOT falling back",
                                    policy.as_str(),
                                    e
                                );
                                if let Some(why) = narf_filesystem::rw_refusal::last() {
                                    let _ = writeln!(console::Writer, "  root-mount: {why}");
                                }
                                let _ = writeln!(console::Writer, "{rule}");
                                return narf_init::InitResult::Error(
                                    "narf.disks root policy: installed root not mounted",
                                );
                            }
                            // Fall through to initramfs/walk fallbacks
                            // so a typoed root= still boots into a shell
                            // rather than panicking the kernel.
                        }
                    }
                }

                if narf_initramfs::is_staged() {
                    match narf_initramfs::mount_at_path(&auth, "/") {
                        Ok(()) => {
                            let _ = writeln!(
                                console::Writer,
                                "  root-mount: initramfs mounted at \"/\""
                            );
                            return narf_init::InitResult::Ok;
                        }
                        Err(()) => {
                            let _ = writeln!(
                                console::Writer,
                                "  root-mount: initramfs mount at \"/\" rejected"
                            );
                        }
                    }
                }

                match narf_filesystem::root_mount::try_mount_root(&auth) {
                    Ok(report) => {
                        let _ = writeln!(
                            console::Writer,
                            "  root-mount: {:?} on {} mounted at \"/\" via fs-factory walk",
                            report.fs_type,
                            report.device_name
                        );
                        return narf_init::InitResult::Ok;
                    }
                    Err(e) => {
                        let _ = writeln!(
                            console::Writer,
                            "  root-mount: fs-factory walk found nothing mountable: {:?}",
                            e
                        );
                    }
                }
                narf_init::InitResult::NotPresent
            });

            // Runs right after root-mount-auto, whatever it returned: under
            // `narf.disks=root-ro|root-rw` the boot log waits for this before
            // probing its USB stick, so the stick's I/O never delays the root.
            narf_init::register(narf_init::Stage::Late, "root-mount-settled", || {
                narf_block::disk_policy::mark_root_mount_settled();
                narf_init::InitResult::Ok
            });

            // Rootfs firmware scan must execute AFTER the root filesystem is mounted
            // by root-mount-auto so /lib/firmware/ exists.
            narf_firmware::register_rootfs_scan_initcall();
            // The opt-in Phoenix display handoff, when its firmware was not
            // in the initramfs, requests it from /lib/firmware here.
            narf_drivers_gpu::register_rootfs_firmware_initcalls();
            narf_drivers_bluetooth_btintel_pcie::register_firmware_initcalls();
            // Bluetooth bring-up runs AFTER the btintel PCIe
            // firmware download registers its transport (Stage::Late
            // runs in registration order), so bring_up_all finds a
            // transport to bring up.
            narf_init::register(narf_init::Stage::Late, "bluetooth-bringup", || {
                let cap = narf_bluetooth::bootstrap_bluetooth_authority();
                let outcomes = narf_bluetooth::controller::bring_up_all(&cap);
                if outcomes.is_empty() {
                    return narf_init::InitResult::NotPresent;
                }
                for o in &outcomes {
                    match &o.result {
                        Ok(info) => {
                            let _ = writeln!(
                                console::Writer,
                                "  bluetooth: {} ready — BD_ADDR {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}, \
                                 HCI v{:#04x} rev {:#06x}, manufacturer {:#06x}, \
                                 ACL {}x{} SCO {}x{}",
                                o.transport,
                                info.bd_addr[5],
                                info.bd_addr[4],
                                info.bd_addr[3],
                                info.bd_addr[2],
                                info.bd_addr[1],
                                info.bd_addr[0],
                                info.hci_version,
                                info.hci_revision,
                                info.manufacturer,
                                info.acl_total_num,
                                info.acl_data_mtu,
                                info.sco_total_num,
                                info.sco_data_mtu,
                            );
                        }
                        Err(e) => {
                            let _ = writeln!(
                                console::Writer,
                                "  bluetooth: {} bring-up failed: {:?}",
                                o.transport,
                                e
                            );
                        }
                    }
                }
                // Report the stage honestly: a pass where every
                // controller refused is a failure, not a success with
                // a few log lines.
                if outcomes.iter().any(|o| o.result.is_ok()) {
                    narf_init::InitResult::Ok
                } else {
                    narf_init::InitResult::Error("no Bluetooth controller completed bring-up")
                }
            });
            #[cfg(feature = "drivers-net")]
            narf_drivers_net::register_late_firmware_initcalls();
            // GSP firmware acquisition (Turing+). Registered here, after the
            // firmware scans, so the registry is populated when the Late pass
            // runs (registration order is execution order within a stage).
            narf_drivers_nvidia::register_gsp_firmware_pass();

            // Test vehicle for `cargo narf smoke btrfs-rootrw-interop`: systemd-
            // and pacman-shaped writes on the mounted root, run only when the
            // harness passes `narf.rootrw_interop=<mode>` together with
            // `narf.disks=root-rw` against its own disposable image (the
            // workload refuses any other root). Inert otherwise.
            narf_init::register_with_budget(
                narf_init::Stage::Late,
                "btrfs-rootrw-interop",
                || match narf_boot::args().value("narf.rootrw_interop") {
                    Some(mode) => narf_drivers_fs_btrfs::interop::run(mode),
                    None => narf_init::InitResult::NotPresent,
                },
                300_000,
            );
            // The same for `cargo narf smoke ext4-rootrw-interop`: a LUKS + ext4
            // root. Inert without `narf.ext4_interop=<mode>`; refuses any
            // root but the harness image.
            narf_init::register_with_budget(
                narf_init::Stage::Late,
                "ext4-rootrw-interop",
                || match narf_boot::args().value("narf.ext4_interop") {
                    Some(mode) => narf_drivers_fs_ext2::interop::run(mode),
                    None => narf_init::InitResult::NotPresent,
                },
                300_000,
            );

            // Mount the UEFI EFI System Partition before PID 1 starts.  This
            // is selected from the GPT ESP type GUID, never from a volatile
            // device name or an image-specific FAT UUID.  Systemd then sees
            // the already-mounted fstab target through /proc/self/mountinfo.
            narf_init::register(narf_init::Stage::Late, "efi-system-partition-mount", || {
                let auth = narf_filesystem::bootstrap_mount_authority();
                match narf_filesystem::root_mount::try_mount_efi_system_partition(&auth) {
                    Ok(report) => {
                        let _ = writeln!(
                            console::Writer,
                            "  efi-mount: {:?} ESP on {} mounted at \"/boot\"",
                            report.fs_type,
                            report.device_name,
                        );
                        narf_init::InitResult::Ok
                    }
                    Err(narf_filesystem::root_mount::RootMountError::NoMountable) => {
                        narf_init::InitResult::NotPresent
                    }
                    Err(narf_filesystem::root_mount::RootMountError::BootOnly) => {
                        let _ = writeln!(
                            console::Writer,
                            "  efi-mount: skipped: narf.disks=boot-only and no ESP on the boot medium",
                        );
                        narf_init::InitResult::NotPresent
                    }
                    Err(error) => {
                        let _ = writeln!(
                            console::Writer,
                            "  efi-mount: ESP mount failed: {:?}",
                            error,
                        );
                        narf_init::InitResult::Error("EFI System Partition mount failed")
                    }
                }
            });

            // Wave-50: secondary mount at /mnt. Walks the block
            // registry, skipping the device root-mount-auto already
            // consumed (FAT-on-nvme0 in QEMU), and mounts the first
            // ext-family filesystem it finds via the registered
            // ext factory. Lets us demonstrate persistent ext2
            // alongside the existing FAT root.
            narf_init::register(narf_init::Stage::Late, "mnt-mount-ext2", || {
                use narf_block::fs_detect::{detect_filesystem, FsType};
                let auth = narf_filesystem::bootstrap_mount_authority();

                // A distro PID-1 boot with an explicit root selector must
                // stage that exact filesystem at /mnt. In particular, a
                // removable-media boot must not pick the first ext volume
                // observed after the selected root has mounted at /: on real
                // laptops that is commonly the internal disk. A bind mount
                // captures the selected session root before boot-init overlays
                // native fallback filesystems at /bin, /etc, /lib and
                // /usr/lib; the init process sees the selected distro tree through
                // its existing /mnt root.
                if narf_boot::args().distro_init().is_some()
                    && narf_filesystem::root_selector::RootSelector::from_cmdline(
                        narf_boot::cmdline(),
                    )
                    .is_some()
                {
                    return match narf_filesystem::registry().bind_mount(&auth, "/", "/mnt") {
                        Ok(_) => {
                            let _ = writeln!(
                                console::Writer,
                                "  mnt-mount-ext2: bound cmdline-selected root at \"/mnt\""
                            );
                            narf_init::InitResult::Ok
                        }
                        Err(error) => {
                            let _ = writeln!(
                                console::Writer,
                                "  mnt-mount-ext2: selected-root bind at \"/mnt\" failed: {:?}",
                                error
                            );
                            narf_init::InitResult::Error("selected root staging failed")
                        }
                    };
                }

                let session_writable_root = narf_boot::args().distro_init().is_some();
                // `narf.disks=boot-only`: never mount a disk other than the
                // identified boot medium (on a laptop the first ext volume is
                // typically the internal disk).
                let (devices, skipped_by_policy) = narf_filesystem::root_mount::automount_devices();
                let mut mounted = false;
                for entry in &devices {
                    let dev = entry.dev.clone();
                    let detect = match detect_filesystem(&dev) {
                        Ok(Some(FsType::Ext)) => FsType::Ext,
                        _ => continue,
                    };
                    let factory = match narf_filesystem::root_mount::lookup_factory(detect) {
                        Some(f) => f,
                        None => continue,
                    };
                    let fs = match factory(dev) {
                        Ok(f) => f,
                        Err(e) => {
                            let _ = writeln!(
                                console::Writer,
                                "  mnt-mount-ext2: factory failed on {}: {:?}",
                                entry.name,
                                e
                            );
                            continue;
                        }
                    };
                    // Without an explicit root= selector the installed distro
                    // is staged here, at /mnt, rather than by root-mount-auto.
                    // Its ext root is presently immutable, so construct the
                    // same lower-ext + tmpfs-upper OverlayFS view that the
                    // selected-root path uses. This must happen before PID 1's
                    // rooted task is published; mounting a plain tmpfs later
                    // would hide the installed files instead of copy-on-write
                    // layering them.
                    let fs = if session_writable_root {
                        match narf_filesystem::root_mount::tmpfs_overlay_root(fs) {
                            Ok(fs) => fs,
                            Err(e) => {
                                let _ = writeln!(
                                    console::Writer,
                                    "  mnt-mount-ext2: tmpfs overlay construction failed on {}: {:?}",
                                    entry.name,
                                    e
                                );
                                return narf_init::InitResult::Error(
                                    "installed root tmpfs overlay setup failed",
                                );
                            }
                        }
                    } else {
                        fs
                    };
                    match narf_filesystem::registry().mount_arc(&auth, "/mnt", fs) {
                        Ok(_) => {
                            let _ = writeln!(
                                console::Writer,
                                "  mnt-mount-ext2: ext on {} mounted at \"/mnt\"{}",
                                entry.name,
                                if session_writable_root {
                                    " with tmpfs overlay"
                                } else {
                                    ""
                                },
                            );
                            mounted = true;
                            break;
                        }
                        Err(e) => {
                            let _ = writeln!(
                                console::Writer,
                                "  mnt-mount-ext2: mount_arc(/mnt) failed: {:?}",
                                e
                            );
                        }
                    }
                }
                if mounted {
                    narf_init::InitResult::Ok
                } else {
                    if skipped_by_policy != 0 {
                        let _ = writeln!(
                            console::Writer,
                            "  mnt-mount-ext2: skipped {} device(s): narf.disks=boot-only",
                            skipped_by_policy
                        );
                    }
                    narf_init::InitResult::NotPresent
                }
            });

            // btrfs read smoke: if any registered block device holds a btrfs
            // filesystem (the kernel-test run attaches a real laptop-style btrfs
            // image on nvme0), mount its volume via the registered factory and
            // read a file straight off the hardware — proving the whole
            // detect -> factory -> mount -> read path works on a real disk, not
            // just the in-kernel RamBlockDevice tests. NotPresent (harmless) when
            // no btrfs device is attached, e.g. interactive/distro boots.
            narf_init::register(narf_init::Stage::Late, "btrfs-disk-smoke", || {
                // Test-only: never mount a btrfs volume the harness did not
                // provide (a bare-metal host's root is commonly btrfs).
                if !narf_boot::args().has_flag("narf.btrfs_smoke") {
                    return narf_init::InitResult::NotPresent;
                }
                use narf_block::fs_detect::{detect_filesystem, FsType};
                for entry in &narf_block::block_devices() {
                    let dev = entry.dev.clone();
                    if !matches!(detect_filesystem(&dev), Ok(Some(FsType::Btrfs))) {
                        continue;
                    }
                    // Only cargo narf's own fixture, and never the cmdline root.
                    if !narf_drivers_fs_btrfs::harness::device_is_disposable(
                        &dev,
                        "btrfs-disk-smoke",
                        false,
                    ) {
                        continue;
                    }
                    let factory = match narf_filesystem::root_mount::lookup_factory(FsType::Btrfs) {
                        Some(f) => f,
                        None => break,
                    };
                    let fs = match factory(dev) {
                        Ok(fs) => fs,
                        Err(e) => {
                            let _ = writeln!(
                                console::Writer,
                                "  btrfs-disk-smoke: mount failed on {}: {:?}",
                                entry.name,
                                e
                            );
                            return narf_init::InitResult::Error("btrfs mount failed");
                        }
                    };
                    let root = fs.root();
                    // Read a file straight off the disk.
                    let read = narf_scheduler::block_on(alloc::boxed::Box::pin(async {
                        let file = root.lookup_async("big.dat").await?;
                        let mut buf = [0u8; 24];
                        let n = file.read(0, &mut buf).await?;
                        Ok::<_, narf_filesystem::FsError>((buf, n))
                    }));
                    match read {
                        Ok((buf, n)) => {
                            let _ = writeln!(
                                console::Writer,
                                "  btrfs-disk-smoke: {} mounted, read big.dat ({} bytes): {:?}",
                                entry.name,
                                n,
                                core::str::from_utf8(&buf[..n]).unwrap_or("<non-utf8>")
                            );
                            return narf_init::InitResult::Ok;
                        }
                        Err(e) => {
                            let _ = writeln!(
                                console::Writer,
                                "  btrfs-disk-smoke: {} mounted but read failed: {:?}",
                                entry.name,
                                e
                            );
                            return narf_init::InitResult::Error("btrfs read failed");
                        }
                    }
                }
                narf_init::InitResult::NotPresent
            });

            // btrfs WRITE smoke: exercise the COW write path against real block
            // hardware (QEMU NVMe). Write a marker into big.dat, then read it
            // back through a fresh mount of the on-disk image. Because the write
            // path now updates data checksums and tree-root generations, the
            // resulting image is mountable + readable by a real Linux kernel
            // (verify after the run with: `mount -o ro,loop
            // target/narf-nvme-btrfs.img /mnt && head -c 17 /mnt/big.dat`).
            // NotPresent when no btrfs disk is attached, so distro boots are
            // unaffected.
            // This is an on-disk interop stress, not a normal device probe. Under
            // QEMU TCG the deliberate multi-tree split workload takes about a
            // minute, so give it a verification-sized budget instead of emitting
            // the 500 ms default-probe warning on every successful run.
            let btrfs_write_smoke = || {
                // Test-only: this grows and rewrites the first btrfs volume it
                // finds. Run it only against cargo narf's own disposable image.
                if !narf_boot::args().has_flag("narf.btrfs_smoke") {
                    return narf_init::InitResult::NotPresent;
                }
                use narf_block::fs_detect::{detect_filesystem, FsType};
                const MARKER: &[u8] = b"NARF-WROTE-THIS!\n";
                for entry in &narf_block::block_devices() {
                    let dev = entry.dev.clone();
                    if !matches!(detect_filesystem(&dev), Ok(Some(FsType::Btrfs))) {
                        continue;
                    }
                    // This grows and rewrites the filesystem: only cargo narf's
                    // own fixture (harness fsid), never the cmdline root.
                    if !narf_drivers_fs_btrfs::harness::device_is_disposable(
                        &dev,
                        "btrfs-write-smoke",
                        false,
                    ) {
                        continue;
                    }
                    let factory = match narf_filesystem::root_mount::lookup_factory(FsType::Btrfs) {
                        Some(f) => f,
                        None => break,
                    };
                    let name = entry.name;
                    let ok = narf_scheduler::block_on(alloc::boxed::Box::pin(async {
                        // Grow the filesystem by a few chunks up front, while its
                        // extent/free-space trees are still single leaves (chunk
                        // growth requires that). This exercises per-block-group
                        // accounting and leaves room for the multi-leaf churn below —
                        // which never reuses freed space — to split the extent tree
                        // without needing a further grow (validated by host `btrfs
                        // check`).
                        {
                            // Through the registry, never a bare
                            // `BtrfsVolume::mount`: the registry hands out
                            // views over one shared core per fsid (Linux's
                            // one `btrfs_fs_info` per filesystem), while a
                            // bare mount is a second independent writer
                            // whose commits clobber the first mount's trees
                            // (#3267).
                            let gvol = narf_drivers_fs_btrfs::registry::mount(
                                &dev,
                                alloc::vec![narf_block::SyncBlock::new(dev.clone())],
                                None,
                                false,
                            )
                            .await
                            .map_err(|_| ())?;
                            for _ in 0..3 {
                                narf_drivers_fs_btrfs::write::grow_add_chunk(&gvol)
                                    .await
                                    .map_err(|_| ())?;
                            }
                        }
                        let fs = factory(dev.clone()).map_err(|_| ())?;
                        let root = fs.root();
                        let file = root.lookup_async("big.dat").await.map_err(|_| ())?;
                        file.write(0, MARKER).await.map_err(|_| ())?;
                        // Namespace mutations: create a file and write to it (its
                        // first data extent), plus a scratch file created then
                        // unlinked (all validated by the post-boot host `btrfs
                        // check`).
                        let created = root.create("narf-created.txt").await.map_err(|_| ())?;
                        created.write(0, MARKER).await.map_err(|_| ())?;
                        // A file larger than one data extent (MAX_WRITE_EXTENT is
                        // 128 KiB), tiled into several extents and then overwritten
                        // — validated on-disk by the post-boot host `btrfs check`.
                        let big2 = root.create("narf-multi.dat").await.map_err(|_| ())?;
                        let mut wide = alloc::vec![0u8; 300 * 1024];
                        for (i, b) in wide.iter_mut().enumerate() {
                            *b = (i as u8) ^ (i >> 8) as u8;
                        }
                        big2.write(0, &wide).await.map_err(|_| ())?;
                        wide[0] ^= 0xff; // change it, then rewrite the whole file
                        big2.write(0, &wide).await.map_err(|_| ())?;
                        // A victim file that the rename atomically replaces (its
                        // data extent + csum are freed) — the QSaveFile pattern.
                        let victim = root.create("narf-renamed.txt").await.map_err(|_| ())?;
                        victim
                            .write(0, b"OLD-VICTIM-DATA!!")
                            .await
                            .map_err(|_| ())?;
                        root.rename("narf-created.txt", "narf-renamed.txt")
                            .await
                            .map_err(|_| ())?;
                        root.create("narf-scratch.tmp").await.map_err(|_| ())?;
                        root.unlink("narf-scratch.tmp").await.map_err(|_| ())?;
                        // Directories: one that persists, one created then removed.
                        root.mkdir("narf-dir").await.map_err(|_| ())?;
                        root.mkdir("narf-tmpdir").await.map_err(|_| ())?;
                        root.rmdir("narf-tmpdir").await.map_err(|_| ())?;
                        // A symlink and a char device node (/dev/null, 1:3).
                        root.symlink("narf-link", "narf-renamed.txt")
                            .await
                            .map_err(|_| ())?;
                        root.mknod(
                            "narf-null",
                            narf_filesystem::FileType::Special,
                            (1u64 << 8) | 3,
                        )
                        .await
                        .map_err(|_| ())?;
                        // Cross-directory move: a file created at the root is moved
                        // into narf-dir under a new name.
                        root.create("narf-mover.txt").await.map_err(|_| ())?;
                        let ndir = root.lookup_dir_async("narf-dir").await.map_err(|_| ())?;
                        root.rename_to("narf-mover.txt", &*ndir, "narf-moved.txt", 0)
                            .await
                            .map_err(|_| ())?;
                        // A hard link aliasing narf-renamed.txt (nlink becomes 2).
                        root.link("narf-renamed.txt", "narf-hardlink.txt")
                            .await
                            .map_err(|_| ())?;
                        // Hard-link then unlink one name: the survivor drops to
                        // nlink 1 and keeps the inode (hardlink-aware unlink).
                        let hlt = root.create("narf-hltest.txt").await.map_err(|_| ())?;
                        hlt.write(0, MARKER).await.map_err(|_| ())?;
                        root.link("narf-hltest.txt", "narf-hlalias.txt")
                            .await
                            .map_err(|_| ())?;
                        root.unlink("narf-hltest.txt").await.map_err(|_| ())?;
                        // An extended attribute on an existing file (no new inode,
                        // to spare this small fixture's single leaf).
                        let xf = root
                            .lookup_async("narf-renamed.txt")
                            .await
                            .map_err(|_| ())?;
                        xf.set_xattr("user.narf", b"kilroy", 0)
                            .await
                            .map_err(|_| ())?;
                        // Create enough files — each with its own data extent — that
                        // not only the fs tree but also the EXTENT and CSUM trees
                        // overflow one leaf and split under an internal root. This
                        // exercises the multi-leaf commit path (extent-tree
                        // self-reference resolved by a fixed point) on-disk, validated
                        // by the post-boot host `btrfs check`.
                        for i in 0..64u32 {
                            let name = alloc::format!("narf-split-{i:03}");
                            let f = root.create(&name).await.map_err(|_| ())?;
                            // A multi-sector payload so each file's csum item is large
                            // enough that 64 of them overflow a single csum leaf.
                            let payload = alloc::vec![i as u8 ^ 0x5a; 8192];
                            f.write(0, &payload).await.map_err(|_| ())?;
                        }
                        // The extent tree is now multi-leaf; grow the filesystem once
                        // more to exercise chunk growth on a multi-leaf filesystem
                        // (validated on-disk by the post-boot host `btrfs check`).
                        //
                        // Grow through the registry: it returns another view
                        // over this mount's shared core, so the grow syncs
                        // this handle's batch first (`grow_add_chunk` flushes
                        // before rewriting the trees) and this handle's later
                        // commits build on the grown trees. A bare second
                        // mount here was a second independent writer: it grew
                        // from the on-disk image, and this handle's next
                        // commit then published a root tree built from the
                        // pre-grow parent over it — the grown chunks kept
                        // their chunk items but lost their block-group and
                        // dev-extent companions (#3267). Note `fsync` alone
                        // would not have ordered this either: it may only
                        // write the tree log and leave the batch uncommitted.
                        file.fsync(false).await.map_err(|_| ())?;
                        {
                            let gvol = narf_drivers_fs_btrfs::registry::mount(
                                &dev,
                                alloc::vec![narf_block::SyncBlock::new(dev.clone())],
                                None,
                                false,
                            )
                            .await
                            .map_err(|_| ())?;
                            narf_drivers_fs_btrfs::write::grow_add_chunk(&gvol)
                                .await
                                .map_err(|_| ())?;
                        }
                        // Commits are batched, so the tree is durable only once
                        // synced — a real unmount would flush here. fsync commits
                        // the open batch and pushes the staged superblock out;
                        // without it the remount below reads the last synced
                        // state and every check that follows is testing the
                        // wrong image.
                        file.fsync(false).await.map_err(|_| ())?;
                        // Re-mount the on-disk image and verify the marker read-back,
                        // the renamed file's content, the scratch file's removal, the
                        // persistent directory, the removed directory, the symlink
                        // target, the device node, and the cross-directory move.
                        let fs2 = factory(dev).map_err(|_| ())?;
                        let root2 = fs2.root();
                        let f2 = root2.lookup_async("big.dat").await.map_err(|_| ())?;
                        let mut buf = [0u8; MARKER.len()];
                        let n = f2.read(0, &mut buf).await.map_err(|_| ())?;
                        let cf = root2
                            .lookup_async("narf-renamed.txt")
                            .await
                            .map_err(|_| ())?;
                        let mut cbuf = [0u8; MARKER.len()];
                        let cn = cf.read(0, &mut cbuf).await.map_err(|_| ())?;
                        root2.lookup_dir_async("narf-dir").await.map_err(|_| ())?;
                        let link = root2.lookup_async("narf-link").await.map_err(|_| ())?;
                        let mut lbuf = [0u8; 16];
                        let ln = link.read(0, &mut lbuf).await.map_err(|_| ())?;
                        root2.lookup_async("narf-null").await.map_err(|_| ())?;
                        // The last data file created after the trees split is present
                        // and its data extent reads back through the split trees.
                        let sf = root2.lookup_async("narf-split-063").await.map_err(|_| ())?;
                        let mut sbuf = [0u8; 8192];
                        let sn = sf.read(0, &mut sbuf).await.map_err(|_| ())?;
                        if sn != 8192 || sbuf.iter().any(|&b| b != (63u8 ^ 0x5a)) {
                            return Err(());
                        }
                        // The multi-extent file reads back its rewritten content.
                        let mf = root2.lookup_async("narf-multi.dat").await.map_err(|_| ())?;
                        let mut mbuf = [0u8; 4096];
                        mf.read(0, &mut mbuf).await.map_err(|_| ())?;
                        if mbuf[0] != 0xff || mbuf[1] != 1u8 {
                            return Err(());
                        }
                        // The moved file left the root and landed in narf-dir.
                        let ndir2 = root2.lookup_dir_async("narf-dir").await.map_err(|_| ())?;
                        ndir2.lookup_async("narf-moved.txt").await.map_err(|_| ())?;
                        // The hard link aliases the renamed file's content.
                        let hl = root2
                            .lookup_async("narf-hardlink.txt")
                            .await
                            .map_err(|_| ())?;
                        let mut hbuf = [0u8; MARKER.len()];
                        let hn = hl.read(0, &mut hbuf).await.map_err(|_| ())?;
                        // The hard-link-unlink survivor still holds the content.
                        let alias = root2
                            .lookup_async("narf-hlalias.txt")
                            .await
                            .map_err(|_| ())?;
                        let mut abuf = [0u8; MARKER.len()];
                        let an = alias.read(0, &mut abuf).await.map_err(|_| ())?;
                        // The extended attribute reads back.
                        let xv = cf.get_xattr("user.narf").await.map_err(|_| ())?;
                        if xv != b"kilroy" {
                            return Err(());
                        }
                        if root2.lookup_async("narf-scratch.tmp").await.is_ok()
                            || root2.lookup_dir_async("narf-tmpdir").await.is_ok()
                            || root2.lookup_async("narf-created.txt").await.is_ok()
                            || root2.lookup_async("narf-mover.txt").await.is_ok()
                            || root2.lookup_async("narf-hltest.txt").await.is_ok()
                            || &lbuf[..ln] != b"narf-renamed.txt"
                            || hn != MARKER.len()
                            || hbuf != *MARKER
                            || an != MARKER.len()
                            || abuf != *MARKER
                        {
                            return Err(());
                        }
                        if n == MARKER.len()
                            && buf == *MARKER
                            && cn == MARKER.len()
                            && cbuf == *MARKER
                        {
                            Ok(())
                        } else {
                            Err(())
                        }
                    }));
                    return match ok {
                        Ok(()) => {
                            let _ = writeln!(
                                console::Writer,
                                "  btrfs-write-smoke: big.dat write + create/unlink on {}",
                                name
                            );
                            narf_init::InitResult::Ok
                        }
                        Err(()) => {
                            let _ = writeln!(
                                console::Writer,
                                "  btrfs-write-smoke: write/read-back failed on {}",
                                name
                            );
                            narf_init::InitResult::Error("btrfs write smoke failed")
                        }
                    };
                }
                narf_init::InitResult::NotPresent
            };
            narf_init::register_with_budget(
                narf_init::Stage::Late,
                "btrfs-write-smoke",
                btrfs_write_smoke,
                120_000,
            );

            // Populate /sys/class/input/event<N> from the live evdev router.
            // The early filesystem populate_all() ran before the virtio
            // keyboard/tablet drivers probed (ROUTER was empty), so re-run it
            // at Stage::Late once the devices are registered. Idempotent
            // (get_or_create_child). libudev/libinput enumerate input here.
            narf_init::register(narf_init::Stage::Late, "sysfs-input-class", || {
                narf_filesystem::sysfs::populate_input_class();
                narf_init::InitResult::Ok
            });

            // /sys/class/tty/tty0/active — logind reads this to learn the active
            // VT on seat0 and thereby which session is active. Without it logind
            // "cannot determine the active graphical session", refuses
            // TakeDevice, and the compositor cannot open /dev/dri/card0.
            narf_init::register(narf_init::Stage::Late, "sysfs-tty-class", || {
                narf_filesystem::sysfs::populate_tty_class();
                narf_filesystem::sysfs::populate_fbcon();
                narf_init::InitResult::Ok
            });

            // The early SysFs population happens before PCI probing, so it
            // cannot see virtio-blk's GPT children. Re-populate the block
            // class after all drivers have registered; systemd-udevd's
            // coldplug then sees `/sys/class/block/vblk0p1/uevent` with
            // DEVTYPE=partition and can satisfy fstab UUID .device units.
            narf_init::register(narf_init::Stage::Late, "sysfs-block-class", || {
                // `zram_init`: the disks userspace expects to find, of size 0
                // until it configures them.
                let zram_disks = narf_boot::args()
                    .value("zram.num_devices")
                    .and_then(|value| value.parse().ok())
                    .unwrap_or(1);
                narf_filesystem::devfs_zram::init(zram_disks);
                narf_filesystem::sysfs::populate_block_class();
                // Only the finished block projection is replayable. Earlier
                // bring-up uevents can predate their completed sysfs object.
                narf_filesystem::uevent::begin_boot_udevd_replay();
                let events = narf_filesystem::sysfs::emit_block_device_add_events();
                let _ = writeln!(
                    console::Writer,
                    "  sysfs-block-class: queued {} canonical block ADD event(s)",
                    events,
                );
                narf_init::InitResult::Ok
            });

            // The early SysFs population happens before PCI probing, so it
            // cannot see any driver bindings (`bound_devices` is empty until
            // `Stage::Device` runs `probe_all`). Publish the generic
            // driver-bind projection now that probing has bound drivers:
            // `/sys/bus/pci/drivers/<driver>/` + each device's `driver`
            // symlink, which `lspci -k` reads as "Kernel driver in use".
            // Idempotent; `populate_pci_devices` calls the same publisher
            // on every re-run.
            narf_init::register(narf_init::Stage::Late, "sysfs-pci-driver-bindings", || {
                narf_filesystem::sysfs::publish_pci_driver_bindings();
                narf_init::InitResult::Ok
            });

            // Make NARF's /dev reachable inside a chrooted /mnt rootfs, so a
            // real distro booted from the virtio-blk image (see distro_init /
            // distro_desktop) can open device files — /dev/fb0, /dev/dri,
            // /dev/uinput — from within chroot("/mnt"). Best-effort: only acts
            // when both /dev and /mnt are mounted and /mnt/dev isn't already
            // bound. Mirrors a container runtime bind-mounting /dev.
            narf_init::register(narf_init::Stage::Late, "mnt-dev-bind", || {
                let mounts = narf_filesystem::registry().list();
                let have_dev = mounts.iter().any(|m| m == "/dev");
                let have_mnt = mounts.iter().any(|m| m == "/mnt");
                let already = mounts.iter().any(|m| m == "/mnt/dev");
                if have_dev && have_mnt && !already {
                    let auth = narf_filesystem::bootstrap_mount_authority();
                    match narf_filesystem::registry().bind_mount(&auth, "/dev", "/mnt/dev") {
                        Ok(_) => {
                            let _ = writeln!(
                                console::Writer,
                                "  mnt-dev-bind: /dev bound at /mnt/dev (distro device access)"
                            );
                            // Bind /sys and /proc into the chroot too — libudev/
                            // libinput enumerate devices via /sys/class/*, and
                            // most Linux software pokes /proc. Best-effort.
                            for (src, dst) in [("/sys", "/mnt/sys"), ("/proc", "/mnt/proc")] {
                                if mounts.iter().any(|m| m == src)
                                    && !mounts.iter().any(|m| m == dst)
                                    && narf_filesystem::registry()
                                        .bind_mount(&auth, src, dst)
                                        .is_ok()
                                {
                                    let _ = writeln!(
                                        console::Writer,
                                        "  mnt-dev-bind: {} bound at {}",
                                        src,
                                        dst
                                    );
                                }
                            }
                            // The /sys bind above does NOT carry the nested
                            // cgroup-v2 mount at /sys/fs/cgroup, so a chrooted
                            // session manager (elogind/logind/systemd) statfs'ing
                            // the chroot's /sys/fs/cgroup finds nothing and
                            // exit(1)s. Mount a fresh cgroup-v2 hierarchy at the
                            // chroot path so it sees CGROUP2_SUPER_MAGIC and can
                            // create its own child cgroups there.
                            #[cfg(feature = "cgroup")]
                            if !mounts.iter().any(|m| m == "/mnt/sys/fs/cgroup") {
                                let cg = narf_filesystem::cgroupfs::CgroupFs::new();
                                if narf_filesystem::registry()
                                    .mount(&auth, "/mnt/sys/fs/cgroup", cg)
                                    .is_ok()
                                {
                                    let _ = writeln!(
                                        console::Writer,
                                        "  mnt-dev-bind: cgroup2 mounted at /mnt/sys/fs/cgroup"
                                    );
                                }
                            }
                            narf_init::InitResult::Ok
                        }
                        Err(e) => {
                            let _ = writeln!(
                                console::Writer,
                                "  mnt-dev-bind: bind /dev -> /mnt/dev failed: {:?}",
                                e
                            );
                            narf_init::InitResult::NotPresent
                        }
                    }
                } else {
                    narf_init::InitResult::NotPresent
                }
            });

            narf_init::register(narf_init::Stage::Late, "virtio-gpu-splash", || {
                // `probed_device` avoids holding the IRQ-masking
                // controller lock across the init/flush round-trips;
                // the device's request gate serialises submitters.
                let painted = narf_drivers_virtio::gpu_pci::probed_device().map(|d| {
                    if !d.is_ready() {
                        if let Err(e) = d.init_scanout() {
                            let _ = writeln!(
                                console::Writer,
                                "  splash: virtio-gpu init_scanout failed: {:?}",
                                e
                            );
                            return (0u32, 0u32);
                        }
                    }
                    // SAFETY: BSP, no concurrent draw.
                    let mut fb = unsafe { d.framebuffer() };
                    // The lying sloth, centered on the (initially black)
                    // scanout, which shows through around it.
                    narf_graphics::logo::blit_centered(&mut fb, &narf_graphics::logo::SPLASH_SLOTH);
                    let _ = d.flush();
                    let mode = d.mode();
                    (mode.width, mode.height)
                });
                match painted {
                    Some((w, h)) if w > 0 => {
                        let _ = writeln!(
                            console::Writer,
                            "  splash: {}x{} virtio-gpu scanout painted (narf logo)",
                            w,
                            h
                        );
                        narf_init::InitResult::Ok
                    }
                    _ => narf_init::InitResult::NotPresent,
                }
            });

            // Run every stage in order, then print the per-stage
            // summary (call counts + cycles) to console + (after
            // Stage::Late, since fb-console-install lives there)
            // the framebuffer.
            //
            // The cmdline `stop_at=<stage>` flag (see narf_boot::
            // cmdline) caps the run, e.g. `stop_at=device` halts
            // before Late so the FB-console + virtio-gpu splash
            // don't run. `safe_mode` is shorthand for
            // `stop_at=subsys`. Useful for narrowing real-HW
            // bring-up failures: each stage that completes prints
            // a summary line, the next stage is the suspect.
            let last_stage = parse_stop_at(&narf_boot::args());
            if last_stage != narf_init::Stage::Late {
                let _ = writeln!(
                    console::Writer,
                    "  cmdline: stop_at={} (stages after this will be skipped)",
                    last_stage.name()
                );
            }
            // HPET bring-up and TSC calibration before IOMMU probe and initcall
            // stages, so all driver probes, delays, and timeouts (e.g. Wi-Fi
            // driver ownership, link training, IOMMU completion) measure true
            // wall-clock time rather than running 4.7x fast on high-frequency CPUs.
            #[cfg(all(
                target_arch = "x86_64",
                any(
                    feature = "kernel-test",
                    not(any(feature = "boot-smoke", feature = "idt-selftest"))
                )
            ))]
            {
                // Before the first driver asks for a port.
                narf_memory::ioport::note_standard();
                narf_memory::ioport::note_fixed(0xCF8, 8, "PCI conf1");
                init_hpet_and_calibrate_tsc();

                // Anchor CLOCK_REALTIME to CMOS RTC now that the TSC timebase is
                // calibrated. Must run single-threaded before SMP wake-ups
                // (CMOS ports 0x70/0x71 unsynchronised).
                // SAFETY: CPL=0, single-threaded boot context; CMOS ports 0x70/0x71 unowned.
                match unsafe { narf_arch::x86_64::rtc::read_now() } {
                    Ok(rtc) => {
                        let unix_secs = rtc.to_unix_seconds();
                        if unix_secs > 0 {
                            let target_ns = (unix_secs as i128) * 1_000_000_000;
                            let mono_ns = narf_time::monotonic_ns() as i128;
                            let offset_ns = (target_ns - mono_ns) as i64;
                            narf_time::set_wall_offset_uncapped(offset_ns);
                            let _ = writeln!(
                                console::Writer,
                                "  rtc: wall clock anchored to CMOS (unix {unix_secs}s, offset {offset_ns}ns)"
                            );
                        } else {
                            let _ = writeln!(
                                console::Writer,
                                "  rtc: CMOS epoch <= 0 ({unix_secs}); wall clock left boot-relative"
                            );
                        }
                    }
                    Err(e) => {
                        let _ = writeln!(
                            console::Writer,
                            "  rtc: CMOS read failed ({e:?}); wall clock left boot-relative"
                        );
                    }
                }
            }
            // IOMMU probe before any initcall probes a driver, so no device
            // holds a physical DMA address yet and translated-by-default
            // can enter PerDomain (narf_io::iommu::init docs). ACPI
            // IVRS/DMAR were parsed above; an uncalibrated TSC only
            // shortens the AMD-Vi completion timeout (cycles_to_ns is
            // identity until calibration). DMA entry is fail-closed:
            // bring-up failure / no backend enters Blocked (no device
            // may DMA) unless the operator opted into identity with
            // `iommu=pt`; init logs that loudly and names the escape.
            // aarch64 SMMUv3 discovery (DT) must register before init.
            let _ = narf_bus::smmu_dt::discover();
            match narf_io::iommu::init() {
                Ok(mode) => {
                    let caps = narf_io::iommu::caps();
                    let _ = writeln!(
                        console::Writer,
                        "  iommu: {} initialised in {:?} mode ({} unit(s), max_iova_bits {}, IR {}, opt-in {:?})",
                        narf_io::iommu::vendor(),
                        mode,
                        narf_io::iommu::unit_count(),
                        caps.max_iova_bits,
                        if caps.interrupt_remap { "supported" } else { "absent" },
                        narf_io::iommu::per_domain_opt_in(),
                    );
                }
                Err(e) => {
                    // Only reachable under the `iommu=pt` opt-in:
                    // the default policy fails closed instead.
                    let _ = writeln!(
                        console::Writer,
                        "  iommu: init skipped ({:?}) — iommu=pt opt-in, drivers use identity-equivalence",
                        e
                    );
                }
            }
            // Run the initcalls on a kernel init stack, not on the boot
            // stack: Linux runs `do_initcalls` in the `kernel_init` kthread.
            // The boot stack is fixed and, on aarch64, sits next to the boot
            // page tables; the init stack is an ordinary kernel-task stack
            // with its canary (and the guard page once task stacks are
            // vmapped), its depth measured. Still synchronous: the stages run
            // on this CPU, in order, before boot continues.
            const INIT_STACK_BYTES: usize = 128 * 1024;
            if narf_boot::args().has_flag("narf.rootlog") {
                narf_init::set_initcall_hook(|stage, name, entering| {
                    if entering {
                        narf_filesystem::root_bootlog::checkpoint();
                    }
                    init_depth::hook(stage, name, entering);
                });
            } else {
                narf_init::set_initcall_hook(init_depth::hook);
            }
            #[cfg(target_arch = "x86_64")]
            x86_64::boot_stack::register();
            #[cfg(target_arch = "aarch64")]
            aarch64::boot_stack::register();
            let init_depth =
                narf_scheduler::stackful::run_on_kernel_stack(INIT_STACK_BYTES, move || {
                    // Run stages one at a time.
                    for s in narf_init::Stage::ALL {
                        if (s as u8) > (last_stage as u8) {
                            break;
                        }
                        let _ = narf_init::run_stage(s);
                        // The boot stack runs every initcall. One that reached past its
                        // bottom is named here, before what lies below is relied on.
                        #[cfg(target_arch = "x86_64")]
                        {
                            let stack = x86_64::boot_stack::usage();
                            if stack.guard_written != 0 {
                                panic!(
                                    "boot stack overflow in init stage {}: {} of {} bytes used, \
                             {} guard words written, lowest at phys {:#x?}",
                                    s.name(),
                                    stack.used,
                                    stack.size,
                                    stack.guard_written,
                                    stack.lowest_written
                                );
                            }
                        }
                        #[cfg(target_arch = "aarch64")]
                        {
                            let stack = aarch64::boot_stack::usage();
                            if stack.guard_written != 0 {
                                panic!(
                                    "boot stack overflow in init stage {}: {} of {} bytes used, \
                             {} guard words written, lowest at phys {:#x?}",
                                    s.name(),
                                    stack.used,
                                    stack.size,
                                    stack.guard_written,
                                    stack.lowest_written
                                );
                            }
                        }
                    }
                });
            let _ = writeln!(
                console::Writer,
                "  init stack: {} of {INIT_STACK_BYTES} bytes used by the initcalls",
                init_depth.max(init_depth::peak_from_top())
            );
            init_depth::print_top(&mut console::Writer);
            let _ = narf_init::print_summary(&mut console::Writer);
            #[cfg(target_arch = "x86_64")]
            {
                let stack = x86_64::boot_stack::usage();
                let _ = writeln!(
                    console::Writer,
                    "  boot stack: {} of {} bytes used after init ({} byte guard intact)",
                    stack.used,
                    stack.size,
                    stack.guard
                );
            }
            #[cfg(target_arch = "aarch64")]
            {
                let stack = aarch64::boot_stack::usage();
                let _ = writeln!(
                    console::Writer,
                    "  boot stack: {} of {} bytes used after init ({} byte guard intact)",
                    stack.used,
                    stack.size,
                    stack.guard
                );
            }
            // Status-panel diag: initcalls done; flip the phase to
            // Userspace so the panel shows the kernel reached its
            // final boot phase (scheduler, executors, sleep_pumps).
            narf_memory::diag::set_phase(narf_memory::diag::BootPhase::Userspace);

            // AMD-specific amd-pstate active-mode bring-up. Sibling
            // of narf_power::pstate (which handled Intel HWP /
            // SpeedStep / AMD HwPstate during the Subsys initcall
            // above). amd_pstate gates itself on CPUID — AMD Family
            // 0x17 Models 0x30..=0xAF (Zen2 Renoir / Lucienne /
            // Matisse) — so this is a clean no-op on Intel, on QEMU
            // `-cpu max`, and on AMD parts outside the Zen2 window.
            // Touches MSR_AMD_CPPC_CAP1 (0xC001_02B0) +
            // MSR_AMD_CPPC_REQ (0xC001_02B1); writes use the GP-safe
            // wrmsr_or_gp so BIOS-locked CPPC MSRs surface in the
            // status line instead of wedging boot.
            #[cfg(target_arch = "x86_64")]
            {
                use narf_arch::x86_64::amd_pstate::{boot_init, BootInitOutcome};
                let outcome = boot_init();
                let line = match outcome {
                    BootInitOutcome::NotZen2 => "amd-pstate: skipped (not Zen2)",
                    BootInitOutcome::Cap1Gp => {
                        "amd-pstate: CAP1 #GP — firmware-locked, default left in place"
                    }
                    BootInitOutcome::ReqGp => {
                        "amd-pstate: REQ #GP — firmware-locked, default left in place"
                    }
                    BootInitOutcome::Programmed { .. } => {
                        "amd-pstate: programmed (min=lo_nonlin, max=hi, des=nom, EPP=bal-perf)"
                    }
                };
                let _ = writeln!(console::Writer, "  {}", line);
            }
        }
        Err(e) => {
            // Name the handoff that failed: magic + payload are the
            // two facts that distinguish a lost register magic from
            // a loader-built page the parser rejected (kexec-guest
            // run 50388929838 printed only `BadMagic` here, then
            // panicked later with no memory map donated).
            let _ = writeln!(
                console::Writer,
                "  boot parse failed: {e:?} (magic={:#x} payload={:#x})",
                raw.magic,
                raw.payload.raw()
            );
            // For a bzImage handoff, name the zero-page header fields
            // the parser judged: a present-but-wrong mark vs a page
            // that is not boot_params at all look identical in the
            // error alone (kexec-guest 50397490037 still BadMagic
            // with the right magic and payload).
            #[cfg(target_arch = "x86_64")]
            if raw.magic == narf_boot::x86_64::bzimage::BOOT_MAGIC {
                // SAFETY: the shim contract guarantees a readable
                // zero page at payload; the copy stays inside it.
                let hdr: [u8; 0x270] =
                    unsafe { core::ptr::read_unaligned(raw.payload.kernel_ptr::<[u8; 0x270]>()) };
                let rd16 = |at: usize| u16::from_le_bytes([hdr[at], hdr[at + 1]]);
                let rd32 = |at: usize| {
                    u32::from_le_bytes([hdr[at], hdr[at + 1], hdr[at + 2], hdr[at + 3]])
                };
                let _ = writeln!(
                    console::Writer,
                    "  boot_params hdr: setup_sects={} boot_flag={:#06x} \
                     magic={:02x}{:02x}{:02x}{:02x} version={:#06x} \
                     xloadflags={:#06x} cmd_line_ptr={:#x} \
                     ramdisk={:#x}+{:#x} e820_entries={}",
                    hdr[0x1f1],
                    rd16(0x1fe),
                    hdr[0x202],
                    hdr[0x203],
                    hdr[0x204],
                    hdr[0x205],
                    rd16(0x206),
                    rd16(0x236),
                    rd32(0x228),
                    rd32(0x218),
                    rd32(0x21c),
                    hdr[0x1e8],
                );
            }
        }
    }

    // Quick self-test: trigger a #UD (invalid-opcode) to prove the IDT
    // actually dispatches. The handler prints the trap frame and calls
    // exit_kernel(42). If the IDT weren't installed this would
    // triple-fault into a reset loop (blocked by `-no-reboot`).
    #[cfg(all(target_arch = "x86_64", feature = "idt-selftest"))]
    {
        let _ = writeln!(console::Writer, "  self-test: triggering #UD ...");
        // SAFETY: `ud2` is an intentional fault; our handler catches it
        // and calls exit_kernel(42), so this asm never returns.
        // SAFETY: Valid memory or trusted environment
        unsafe {
            core::arch::asm!("ud2", options(noreturn));
        }
    }

    #[cfg(target_arch = "x86_64")]
    pin_boot_header();

    // Boot-coldplug replay health, once. `systemd-udevd` starts from the
    // replay boundary, and if the ring has already evicted part of that
    // window the daemon resumes at the oldest survivor without any error —
    // it looks exactly like a correctly idle udevd that simply has no work.
    // That ambiguity is unresolvable from inside the guest (journald may not
    // even be up to record it), so the count is published here where the
    // serial log always captures it.
    {
        let (replay_start, seqnum, ring, overrun) = narf_filesystem::uevent::boot_replay_health();
        let _ = writeln!(
            console::Writer,
            "  uevent: seqnum={} ring={}/{} replay_start={} coldplug_overrun={}",
            seqnum,
            ring,
            narf_filesystem::uevent::UEVENT_RING_N,
            replay_start,
            overrun
        );
        for (seq, action, subsystem, devpath) in narf_filesystem::uevent::boot_replay_dump(32) {
            let _ = writeln!(
                console::Writer,
                "  uevent:   #{} {}@{} SUBSYSTEM={}",
                seq,
                action,
                devpath,
                subsystem
            );
        }
    }

    // Shared VMA lifetime accounting is required by both the production
    // userspace path and kernel tests which exercise mmap directly. Install
    // it in the common post-init path: putting this only in `run_async_demo`
    // left kernel-test mappings unretained, so their canonical file-cache
    // frame could be returned to the allocator while the VMA still named it.
    narf_memory::install_shared_frame_hooks(
        narf_userspace::retain_external_shared_frame,
        narf_userspace::release_external_shared_frame,
    );
    narf_memory::install_address_space_drop_hook(narf_userspace::drop_mapped_file_address_space);
    narf_memory::install_address_space_unused_hook(narf_userspace::release_mapped_file_writers);
    narf_memory::install_address_space_fork_hook(narf_userspace::fork_mapped_file_address_space);

    // Let a filesystem driver ask Linux's `capable()` about the calling
    // process — the handful of checks Linux makes inside a driver rather than
    // at the syscall boundary, such as btrfs's `quota_override`. Installed
    // HERE, in the common path, and not in `install_all_hooks` below: that
    // runs only on the boot-smoke path, because `run_all_and_exit` never
    // returns, so a kernel test would see the query permanently uninstalled.
    // It fails closed, so the symptom would not be a crash but an enforcement
    // that silently never relaxes — exactly the kind of thing a test is
    // supposed to catch and would instead have been asserting.
    //
    // Same reasoning as `install_shared_frame_hooks` above.
    narf_filesystem::install_caller_capable_hook(narf_userspace::handlers::caller_capable);
    narf_filesystem::install_in_group_hook(narf_userspace::handlers::caller_in_group_or_capable);
    narf_filesystem::install_caller_file_hook(narf_userspace::handlers::caller_file);
    narf_userspace::commit_log::install();
    if let Some(pages) = narf_boot::args().parse_value::<u64>("stack_guard_gap") {
        narf_memory::set_stack_guard_gap(pages);
    }

    // Run the kernel-test harness instead of the async demo when the
    // `kernel-test` feature is on. `run_all_and_exit` never returns.
    #[cfg(feature = "kernel-test")]
    {
        narf_scheduler::release_boot_tasks();
        narf_lib::sysctl::tcp::configure_for_tests();
        // IPv4 and IPv6 hear of devices from here on. `install_all_hooks`, which
        // does this on other boots, is behind this block.
        cross_crate_init::start_net_events();
        cross_crate_init::install_net_settings();
        // The application processors started their ticks before the TSC was
        // calibrated, from a fixed LAPIC count that is 160 us on QEMU: each
        // took over 6000 timer interrupts a second for the whole suite.
        // `run_async_demo` gives them HZ; this boot never reaches it.
        #[cfg(target_arch = "x86_64")]
        {
            let retuned = narf_interrupts::x86_64::apic::retune_local_ticks(1000);
            let _ = writeln!(
                console::Writer,
                "  clockevent: {} AP tick(s) set to 1000 Hz",
                retuned
            );
        }
        // Snapshot the composed initcall registry before any smoke
        // can add registrations of its own (configurable-drivers
        // census fixture, frame/src/census.rs).
        census::capture();
        // `test_subsystem=a,b,c` selects those subsystems (prefix-matched:
        // `filesystem` selects `filesystem/page_cache` too). This is the
        // change-based CI path — `cargo narf ci affected` computes the
        // affected set and CI threads it here. Absent/empty ⇒ run all.
        //
        // `test_subsystem_exclude=a,b,c` removes subsystems from whatever
        // the selection (or the whole suite) would have run, with the
        // same prefix matching. CI's primary kernel-test invocation
        // always excludes `drivers/gpu`: the GPU fixtures run in a
        // dedicated job instead, so an intermittent GPU-fixture hang
        // (issue #879) cannot hold the whole suite hostage. Absent/empty
        // ⇒ exclude nothing (the historical behaviour).
        let selected = narf_boot::args().value("test_subsystem");
        let wanted: alloc::vec::Vec<&str> = match selected {
            Some(list) if !list.is_empty() => list.split(',').filter(|s| !s.is_empty()).collect(),
            _ => alloc::vec::Vec::new(),
        };
        let excluded: alloc::vec::Vec<&str> = match narf_boot::args()
            .value("test_subsystem_exclude")
        {
            Some(list) if !list.is_empty() => list.split(',').filter(|s| !s.is_empty()).collect(),
            _ => alloc::vec::Vec::new(),
        };
        match (wanted.is_empty(), excluded.is_empty()) {
            (false, false) => narf_verification::run_subsystems_except_and_exit(&wanted, &excluded),
            (false, true) => narf_verification::run_subsystems_and_exit(&wanted),
            (true, false) => narf_verification::run_all_except_and_exit(&excluded),
            (true, true) => narf_verification::run_all_and_exit(),
        }
    }

    // Boot-smoke: real init flow + a real platform power-off.
    // Lets the tasks of the initcalls (measured-boot) run for ~2 s so
    // the boot log surfaces, then enters ACPI S5 on x86_64 or invokes
    // PSCI SYSTEM_OFF on aarch64. The cargo narf `boot-smoke` subcommand
    // waits for QEMU to power off naturally + checks stdout for panic
    // markers, rather than killing the child after a wall-clock timeout.
    #[cfg(feature = "boot-smoke")]
    {
        let _ = writeln!(console::Writer, "  boot-smoke: draining tasks...");
        narf_scheduler::release_boot_tasks();
        // Same async-runtime spin pattern as run_async_demo, capped
        // at ~2 seconds so the boot log is fully emitted.
        let deadline = narf_time::Deadline::after_ms(2_000);
        narf_scheduler::responsive_spin_until(|| deadline.expired(), deadline);
        let _ = writeln!(
            console::PriorityWriter::<3>,
            "  boot-smoke: clean exit; requesting platform power-off"
        );
        narf_power::system::power_off();
    }

    // ─── Stage 1 exit-gate demo: async executor + timer-driven yield ──
    #[cfg(not(any(
        feature = "kernel-test",
        feature = "boot-smoke",
        feature = "idt-selftest"
    )))]
    run_async_demo()
}

/// Bring up the HPET and calibrate the TSC timebase (x86_64).
///
/// Shared by the real boot path and the kernel-test boot. The kernel-test
/// harness used to skip it, so `monotonic_ns` there counted raw TSC cycles
/// and every test `Deadline` scaled with the host TSC frequency (a "3 s"
/// bound was ~0.64 s of real time at 4.7 GHz).
#[cfg(all(
    target_arch = "x86_64",
    any(
        feature = "kernel-test",
        not(any(feature = "boot-smoke", feature = "idt-selftest"))
    )
))]
fn init_hpet_and_calibrate_tsc() {
    // ioremap the HPET register block and hand `narf_time` the VIRTUAL
    // base. The driver dereferences whatever base it is given, and it
    // used to be given the raw physical address -- fine only while every
    // address space carried the low identity map. HPET sits in the
    // legacy MMIO hole below 4 GiB, i.e. squarely in PML4[0], which is
    // user space now; a timer write taken while a user CR3 was live
    // #PF'd on 0xfed00xxx. `ioremap` puts it in the vmalloc window,
    // which IS shared into every address space, and maps it Device
    // (uncached) -- correct for MMIO, unlike the write-back direct map.
    //
    // 1 KiB covers the general block plus 32 comparators
    // (0x100 + 0x20*32 = 0x500).
    // SAFETY: HPET's ACPI-declared register block, owned by us.
    match unsafe {
        narf_memory::ioremap::ioremap(
            narf_time::hpet::base_phys_for_ioremap(),
            0x1000,
            narf_memory::ioremap::MmioAttrs::Device,
        )
    } {
        Ok(m) => {
            narf_memory::iomem::note_fixed(m.phys, m.len, "HPET 0");
            narf_time::hpet::set_base_phys(m.virt);
        }
        Err(e) => {
            let _ = writeln!(console::Writer, "  hpet: ioremap failed: {e:?}");
        }
    }
    // SAFETY: BSP, single-threaded boot context.
    match unsafe { narf_time::hpet::init() } {
        Ok(()) => {
            let hz = narf_time::hpet::frequency_hz();
            let n = narf_time::hpet::num_comparators();
            let _ = writeln!(
                console::Writer,
                "  hpet: enabled @ {} MHz, {} comparators",
                hz / 1_000_000,
                n,
            );
            // Per-comparator caps — surfaces whether MSI-FSB
            // delivery and periodic mode are actually available
            // on this chipset. Critical diagnostic for boot
            // failures where 'hpet armed but probe fired 0 ticks'
            // — tells us which path was tried.
            for i in 0..n {
                let periodic = narf_time::hpet::comparator_supports_periodic(i);
                let fsb = narf_time::hpet::comparator_supports_fsb(i);
                let route_cap = narf_time::hpet::timer_route_cap(i);
                let _ = writeln!(
                    console::Writer,
                    "  hpet:   comp{} periodic={} fsb={} route_cap={:#010x}",
                    i,
                    periodic,
                    fsb,
                    route_cap,
                );
            }
            // LAPIC MMIO base from IA32_APIC_BASE MSR — Linux
            // honors BIOS relocation via this MSR rather than
            // hardcoding 0xFEE0_0000. If our hardcoded base
            // doesn't match, MMIO writes go nowhere and MSI
            // delivery (targeted at 0xFEE0_0000) won't reach
            // the LAPIC.
            // SAFETY: `rdmsr` of IA32_APIC_BASE (0x1B) — an
            // architectural MSR present on every long-mode CPU — at
            // CPL0, so the privileged `rdmsr` is permitted here.
            // SAFETY: Valid memory or trusted environment
            let apic_base = unsafe { narf_arch::x86_64::msr::rdmsr(0x0000_001B) };
            let lapic_phys = apic_base & 0x0000_000F_FFFF_F000;
            let _ = writeln!(
                console::Writer,
                "  apic: IA32_APIC_BASE={:#018x} (LAPIC phys={:#010x}, en={}, extd={})",
                apic_base,
                lapic_phys,
                (apic_base >> 11) & 1,
                (apic_base >> 10) & 1,
            );
        }
        Err(e) => {
            let _ = writeln!(console::Writer, "  hpet: probe failed: {e:?}");
        }
    }
    let (tsc_hz, tsc_src) = narf_time::calibrate_clocks_with_source();
    if tsc_hz != 0 {
        // Timestamp kernel log records from here on (Linux's records are
        // `[    0.000000]` until `sched_clock` is up). Installing before
        // calibration would stamp early records in raw TSC cycles, which
        // are larger than — and so out of order with — the ns that
        // follow. `local_clock`, as printk: a record may come from an NMI or
        // a panic, and NTP must not steer it.
        console::klog::set_clock(narf_time::local_clock);
        let _ = writeln!(
            console::Writer,
            "  tsc: calibrated to {} MHz ({} cyc/ns) via {}",
            tsc_hz / 1_000_000,
            (tsc_hz / 1_000_000_000).max(1),
            tsc_src.name(),
        );
    } else {
        let _ = writeln!(
            console::Writer,
            "  tsc: calibration failed — running in raw-tick units"
        );
    }
}

/// `kthreads=any|boot`: where a kernel task runs whose spawner names no CPU
/// ([`narf_scheduler::set_kthreads_default`]). To be read before the first
/// spawn.
///
/// A kernel-test boot takes `boot` unless told otherwise. Tests run their own
/// CPU's queue by hand and look at what they spawned there, also where they
/// turn work stealing on, and none of them expects the tasks that the drivers
/// spawned at boot to run on another CPU meanwhile.
#[inline(never)]
fn init_kthreads_default() {
    let default = if cfg!(feature = "kernel-test") {
        "boot"
    } else {
        "any"
    };
    let name = narf_boot::args().value("kthreads").unwrap_or(default);
    if narf_scheduler::set_kthreads_default(name) {
        if name != default {
            let _ = writeln!(console::Writer, "  kthreads: {name}");
        }
    } else {
        let _ = writeln!(console::Writer, "  kthreads: unknown value {name}");
        let _ = narf_scheduler::set_kthreads_default(default);
    }
}

#[cfg(not(any(
    feature = "kernel-test",
    feature = "boot-smoke",
    feature = "idt-selftest"
)))]
fn run_async_demo() -> ! {
    // aarch64 timer start. GICv3 + vector table already installed
    // earlier; this starts the generic-timer PPI and unmasks IRQs
    // in DAIF.
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: GIC is up (or the feature check in _start_rust
        // skipped init_bsp, in which case timer IRQs fire but are
        // never delivered — still safe, just silent).
        // SAFETY: Valid memory or trusted environment
        unsafe {
            narf_interrupts::aarch64::start_timer(aarch64::trap::TIMER_TVAL_DEFAULT);
            narf_arch::enable_interrupts();
        }
        let _ = writeln!(
            console::Writer,
            "  gic: generic timer started, IRQs unmasked"
        );
        console::klog::set_clock(narf_time::local_clock);
    }

    // Stage 2 Barrier: LAPIC timer IRQs are now live. `init_bsp`
    // masks both legacy 8259 PICs so their BIOS-default vectors
    // can't land on ours. Start a periodic timer and enable CPU
    // IRQs — the async demo below runs with real timer-driven
    // interrupts visible through `timer_ticks()`.
    // Candidate tick sources: LAPIC primary, HPET fallback.
    #[cfg(target_arch = "x86_64")]
    {
        // Register candidate tick sources. LAPIC first (highest
        // preference — per-CPU, low resolution_ns, no shared
        // device contention). HPET second, as fallback: it owns
        // comparator 1+ exclusively (comparator 0 is reserved
        // for `narf_interrupts::x86_64::timer_pump`'s oneshot
        // wheel arming). `select_primary` calls arm_periodic +
        // probes each in registry order, picks the first that
        // delivers ticks. So on Renoir-style platforms where the
        // LAPIC timer arms but never delivers IRQs, the HPET
        // backend is the canonical Linux-style fallback.
        narf_time::clockevent::register(&narf_interrupts::x86_64::apic::LAPIC_CLOCKEVENT);
        narf_time::clockevent::register(&narf_interrupts::x86_64::hpet_clockevent::HPET_CLOCKEVENT);

        // Enable CPU-side IRQ delivery BEFORE select_primary so
        // the probe can actually observe ticks. Without this the
        // probe always fails (arm programs the device, but IF=0
        // → no delivery → tick_count stuck at 0 → probe fails).
        // SAFETY: APIC + IDT live; PIC masked.
        unsafe {
            narf_arch::enable_interrupts();
        }

        let selected = narf_time::clockevent::select_primary(
            1000, // 1000 Hz tick — 1 ms period (match Linux CONFIG_HZ_1000)
            narf_interrupts::VECTOR_TIMER,
        );
        match selected {
            Some(dev) => {
                let _ = writeln!(
                    console::Writer,
                    "  clockevent: selected '{}' on vector {} (probe: {} ticks)",
                    dev.name(),
                    narf_interrupts::VECTOR_TIMER,
                    dev.tick_count(),
                );
                // The APs started their ticks before calibration; give
                // them the same 1000 Hz as this CPU.
                let retuned = narf_interrupts::x86_64::apic::retune_local_ticks(1000);
                let _ = writeln!(
                    console::Writer,
                    "  clockevent: {} AP tick(s) set to 1000 Hz",
                    retuned
                );
            }
            None => {
                // No backend's probe passed. The trap-handler
                // fail-safe (fire_due on every IRQ) keeps the
                // wheel advancing off whatever IRQs the platform
                // does deliver (xHCI, NIC, ACPI SCI, etc.).
                // Degraded but not wedged.
                let _ = writeln!(
                    console::Writer,
                    "  clockevent: NO BACKEND PASSED PROBE — degraded mode (opportunistic fire_due)"
                );
            }
        }
        let tickless = narf_boot::args().value("nohz") != Some("off");
        narf_time::set_nohz_idle_enabled(tickless);
        let _ = writeln!(console::Writer, "  tickless idle: {}", tickless);
        // Linux `noirqdebug`: no unhandled-IRQ ("nobody cared") detection,
        // so no vector is ever disabled for want of a handler claiming it.
        if narf_boot::args().has_flag("noirqdebug") {
            narf_interrupts::dispatch::set_irqdebug(false);
            let _ = writeln!(
                console::Writer,
                "  noirqdebug: unhandled-IRQ detection DISABLED"
            );
        }
        // Latency-first virtio-net TX: kick the device for a lone frame instead
        // of letting EVENT_IDX suppression defer it (redis PING p99 tail).
        if narf_boot::args().has_flag("tx_always_kick") {
            narf_drivers_virtio::net_pci::set_tx_always_kick(true);
            let _ = writeln!(
                console::Writer,
                "  tx_always_kick: latency-first TX ENABLED"
            );
        }
        // NAPI RX interrupt suppression during sustained poll (concurrent
        // throughput: cut the MSI-per-frame VM-exit + host irqfd crossing).
        if narf_boot::args().has_flag("rx_napi") {
            narf_drivers_virtio::net_pci::set_rx_napi(true);
            let _ = writeln!(
                console::Writer,
                "  rx_napi: NAPI RX IRQ suppression ENABLED"
            );
        }
        // Narrow directed wake for I/O owners only (redis p99 ordering tail):
        // dispatch a just-woken socket owner ahead of queued maintenance tasks,
        // without the generic every-wake next-buddy thrash.
        if narf_boot::args().has_flag("io_next") {
            narf_scheduler::enable_io_next();
            let _ = writeln!(
                console::Writer,
                "  io_next: narrow I/O directed wake ENABLED"
            );
        }
        // Wake-preemption (Linux `wakeup_preempt`/`resched_curr`): a wake asks
        // the running task to cede at its next syscall exit so the wakee runs
        // promptly instead of after a fair quantum. Collapses producer/consumer
        // handoff latency — stress-ng --futex's spinning FUTEX_WAKE loop
        // otherwise monopolizes a single vCPU and the wait/wake handoff costs a
        // whole quantum (~ms) instead of ~µs. Also flippable at runtime via
        // debugfs `sched/wake_preempt`.
        if narf_boot::args().has_flag("wake_preempt") {
            narf_scheduler::enable_wake_preempt();
            let _ = writeln!(console::Writer, "  wake_preempt: wake-preemption ENABLED");
        }
        // Diagnostic: wake→run race — is a woken task's dispatch delayed by a
        // lost-wakeup (executor HLTed with it runnable) or pure round-robin
        // ordering? Prints a latency×halted histogram to serial periodically.
        if narf_boot::args().has_flag("wake_race") {
            narf_scheduler::enable_wake_race();
            let _ = writeln!(
                console::Writer,
                "  wake_race: wake→run race instrument ENABLED"
            );
        }
        // Diagnostic: RX→TX in-guest latency histogram (localizes the redis p99
        // tail to NARF-inbound vs host-side). Prints to serial periodically.
        if narf_boot::args().has_flag("rxtx_hist") {
            narf_net::tcp::core::set_rxtx_hist(true);
            let _ = writeln!(
                console::Writer,
                "  rxtx_hist: RX→TX latency histogram ENABLED"
            );
        }
    }

    // Bring up the HPET timer-wheel pump now that HPET, IDT, and
    // the IOAPIC are all live. Future `SleepUntil` registrations
    // arm HPET via this pump rather than busy-polling the
    // executor. Failure is non-fatal — sleep_cycles falls back
    // to self-wake busy-poll when no arm callback is installed.
    #[cfg(target_arch = "x86_64")]
    {
        match narf_interrupts::x86_64::timer_pump::init() {
            Ok(()) => {
                let backend = if narf_interrupts::x86_64::timer_pump::uses_hpet_fallback() {
                    "HPET fallback"
                } else {
                    "TSC-deadline"
                };
                let _ = writeln!(console::Writer, "  timer_pump: {backend} wheel armed");
            }
            Err(e) => {
                let _ = writeln!(
                    console::Writer,
                    "  timer_pump: init failed ({:?}) — sleeps will busy-poll",
                    e
                );
            }
        }
    }

    // IOMMU init moved before the initcall stages (see "IOMMU probe
    // before any initcall" above) so no driver holds a physical DMA
    // address when translated-by-default is evaluated.

    // NOTE: do NOT call narf_scheduler::init() here. It already
    // ran before AP bring-up (line ~1247) and the queues survive.
    // A second init() unconditionally wipes every per-CPU
    // VecDeque, dropping any task spawned by Stage::Late
    // initcalls (cursor pump, USB HID supervisor, FB drain task,
    // anything else that spawns long-running work). That was a
    // silent kill — tasks vanished without a panic and the
    // affected subsystems just stopped working on real HW.
    let _ = writeln!(
        console::Writer,
        "  scheduler: ready queues already live (no re-init)"
    );

    // RCU reclaim offload: allocate one persistent worker per online CPU while
    // boot still has memory headroom, then install the allocation-free wake
    // hook. From here on, grace-period-expired destructors run in those workers,
    // never inline at the quiescent point that found them (which may sit inside
    // a driver wait holding its gate). Before this point — early boot, before
    // the ready queues — drains stay inline. Spawning before hook installation
    // is safe even though the worker has not polled yet: an early kick leaves
    // its work bit set for the worker's first poll.
    let rcu_cpus = narf_scheduler::online_cpu_set().mask().with(0);
    let rcu_workers = rcu_cpus.count();
    for (worker, cpu) in rcu_cpus.iter().enumerate() {
        let cpu = cpu as u32;
        // Prefer separate CPUs without pinning callback progress to a CPU
        // that may later go offline. Queue identity belongs to the worker.
        let mut spec = narf_scheduler::TaskSpec::kernel_any();
        spec.affinity.preferred = Some(narf_scheduler::affinity::CpuId(cpu));
        let tid = narf_scheduler::spawn_stackful_with_spec(
            // What it frees may be what the others wait for.
            narf_memory::context::scoped(
                narf_memory::context::AllocFlags::NO_WAIT,
                rcu_reclaim_kthread(worker),
            ),
            spec,
            narf_scheduler::StackfulOptions::default(),
        );
        narf_userspace::handlers::set_proc_comm(tid.raw(), &alloc::format!("rcuo{worker}"));
    }
    narf_rcu::set_reclaim_offload(rcu_workers, rcu_reclaim_kick);

    // The OOM reaper is likewise persistent and boot-preallocated. Enqueue and
    // final address-space task detach only set a bit and wake this task; they
    // never allocate a fresh kernel stack while the reserve is exhausted.
    //
    // It runs on any CPU, as in Linux, so that a boot CPU that is stuck cannot
    // keep a victim's memory. The kswapd workers make the same `reap_all` pass
    // on their CPUs, and `reap_all` lets one pass run at a time.
    let oom_reaper_tid = narf_scheduler::spawn_stackful_with_spec(
        as_kswapd(oom_reaper_kthread()),
        narf_scheduler::TaskSpec::kernel_any(),
        narf_scheduler::StackfulOptions::default(),
    );
    narf_userspace::handlers::set_proc_comm(oom_reaper_tid.raw(), "oom_reaper");
    narf_memory::oom::set_reaper_wake_hook(oom_reaper_kick);

    // Spawn parallel kswapd workers per online NUMA node
    // (`kswapd<node>.<worker>`): leader + helpers reclaiming
    // disjoint hash partitions. Count: build-time TOML default,
    // overridden by boot cmdline `kswapd_threads=N` (0 = auto:
    // min(node CPUs, 8)), live-resizable via
    // `vm.kswapd_threads_per_node`.
    {
        if let Some(n) = narf_boot::args().parse_value::<usize>("kswapd_threads") {
            narf_memory::reclaim::set_kswapd_threads_per_node(n);
        }
        narf_memory::reclaim::set_kswapd_resize_hook(kswapd_resize_hook);
        for node in narf_memory::frame::online_nodes() {
            kswapd_spawn_workers(node, kswapd_effective_workers(node));
        }
    }

    #[cfg(feature = "boot-init")]
    boot_userspace_init();

    // Spawn the cursor pump *before* run_until_empty so it's in the
    // queue when the executor starts. With boot-init the user task
    // futures (init / shell) loop forever, so run_until_empty never
    // returns; if we waited until after to spawn the pump, the
    // mouse would never move.
    // Cursor pump + USB HID supervisor are spawned by their own
    // Stage::Late initcalls — no manual re-spawn needed now that
    // the redundant scheduler::init() above is gone.
    if narf_fb::info().is_some() {
        let cap = narf_fb::bootstrap_writer();
        if let Ok(panel_writer) = narf_fb::FbWriter::new(cap) {
            narf_fb::status::paint(&panel_writer);
        }
    }
    // FB up implies the cursor-pump task was spawned by the
    // fb-cursor-pump initcall (and the USB HID supervisor by
    // its own initcall). Used as the gate for run_forever
    // below — when there's an interactive surface, we don't
    // exit after the demo.
    let interactive = narf_fb::info().is_some();

    let _ = writeln!(
        console::Writer,
        "  scheduler: spawning 1 task, running to completion"
    );
    // The initcalls and all that a task may count on after them are done, also
    // where one failed: from here on this CPU serves its queue, and the others
    // take a share of it.
    narf_scheduler::release_boot_tasks();
    narf_scheduler::run_until_empty();

    let _ = writeln!(
        console::Writer,
        "  heap used: {} / {} bytes",
        narf_memory::heap::used_bytes(),
        narf_memory::heap::capacity_bytes()
    );
    #[cfg(target_arch = "x86_64")]
    {
        let ticks = narf_interrupts::x86_64::apic::timer_ticks();
        let _ = writeln!(console::Writer, "  timer IRQs delivered: {} ticks", ticks);
    }
    #[cfg(target_arch = "aarch64")]
    {
        let ticks = narf_interrupts::aarch64::timer_ticks();
        let _ = writeln!(console::Writer, "  timer IRQs delivered: {} ticks", ticks);
    }

    // `run_until_empty` returns when nothing is left on THIS CPU. The tasks
    // of a running system (init, drivers, reclaim workers) may all live on
    // others just now, so go on as Linux's `cpu_startup_entry` does while any
    // task lives, and wait for work here. Only a boot without any falls
    // through to the 5 s pause and `exit_kernel`.
    if interactive || narf_scheduler::total_task_count() > 0 {
        let _ = writeln!(
            console::Writer,
            "  Stage 1 exit-gate demo complete; entering interactive run_forever"
        );
        narf_scheduler::run_forever();
    }

    let _ = writeln!(
        console::Writer,
        "  halting — Stage 1 exit-gate demo complete. (5s pause so the screen can be read)"
    );

    // TSC-based busy-wait: synchronous (we're at end-of-boot,
    // executor not running for an async sleep). 5 GHz × 5s =
    // 2.5e10 cycles is the pad — runs faster on slower CPUs,
    // never longer than ~5s on a 5 GHz core.
    #[cfg(target_arch = "x86_64")]
    {
        // SAFETY: `_rdtsc` (RDTSC) is unprivileged and always available
        // in long mode; it only reads the time-stamp counter.
        // SAFETY: Valid memory or trusted environment
        let start = unsafe { core::arch::x86_64::_rdtsc() };
        let target = start.wrapping_add(25_000_000_000u64);
        // SAFETY: same as above — RDTSC just samples the TSC each spin.
        while unsafe { core::arch::x86_64::_rdtsc() } < target {
            core::hint::spin_loop();
        }
    }

    // SAFETY: exit_kernel is infallible; on QEMU it exits cleanly via
    // the isa-debug-exit device (x86_64) or semihosting (aarch64); on
    // real hardware it falls back to a quiet halt.
    // SAFETY: Valid memory or trusted environment
    unsafe { narf_arch::exit_kernel(0) }
}

/// Production boot of `userspace/init`. Sets up the syscall surface,
/// the per-task subsystem stores, the address-space lookup the
/// in-syscall handlers consult, then loads the verified
/// `NARF_INIT_ELF` and spawns it on the scheduler as a
/// `UserTaskFuture`.
///
/// Called from `run_async_demo` only when the `boot-init` feature
/// is enabled. `kernel-test` builds route through
/// `narf_verification::run_all_and_exit()` instead, so this fn
/// never fires under `cargo narf test test`.
#[cfg(all(feature = "boot-init", target_arch = "x86_64"))]
#[allow(dead_code)] // TODO(narf): unused — reserved for a not-yet-wired path
fn boot_userspace_init() {
    use core::fmt::Write as _;
    use narf_userspace::{
        bootstrap_init, cwd_init, install_address_space_lookup, install_all_address_spaces_lookup,
        install_core_syscalls, install_global, install_task_id_lookup, install_user_task_hooks,
        load_user_process_with, sigaction_init, signal_init, SyscallTable,
    };

    let bytes = narf_verification::NARF_INIT_ELF;
    if bytes.is_empty() {
        // No baked init (built without musl-gcc, as the kexec-guest
        // bzImage is): the syscall surface and the rootfs init
        // spawn below still run — an `init=` path from the
        // initramfs/root does not need the baked ELF. Only the
        // baked init/getty spawns skip, via `spawn_one`'s own
        // empty check.
        let _ = writeln!(
            console::Writer,
            "  boot-init: NARF_INIT_ELF is empty — baked init skipped, rootfs init still honored"
        );
    }

    // Per-task subsystem stores. Idempotent — fine to call once.
    bootstrap_init();
    cwd_init();
    sigaction_init();
    signal_init();
    narf_userspace::handlers::init_per_task_state();
    // Alt+Fn, and ^C on a console, act when the key arrives.
    let keyboard = narf_filesystem::console_tty::spawn_keyboard_task();
    narf_userspace::handlers::set_proc_comm(keyboard.raw(), "kbd");
    let blank = narf_filesystem::vt_blank::spawn_task();
    narf_userspace::handlers::set_proc_comm(blank.raw(), "consoleblank");
    let cursor = narf_fb::vt_cursor::spawn();
    narf_userspace::handlers::set_proc_comm(cursor.raw(), "fbcon_cursor");
    // Install the process OOM policy so the kswapd pump can kill the
    // highest-badness process (and the reaper reclaim it) once in-kernel
    // reclaim can no longer hold the free pool above the emergency watermark.
    narf_userspace::oom::install();
    // Linux boots without swap until userspace explicitly enables an area.
    // The bare `zram` boot flag is an opt-in for memory's built-in
    // compressed-RAM backend, for a boot without a swapon(8).
    if narf_boot::args().has_flag("zram") {
        narf_memory::install_default_swap_if_unset();
    }
    // Install the anon-reclaim policy so kswapd can swap out cold private
    // anonymous pages once clean caches + shrinkers no longer cover the
    // watermark deficit (before resorting to the OOM killer).
    narf_userspace::anon_reclaim::install();
    // Install the root→AddressSpace resolver so physical-frame migration
    // (compaction) can map a frame's rmap owners back to their address spaces.
    narf_userspace::migrate::install();
    // `trace_comm=<prefix>[,<prefix>...]` retargets the syscall-trace feature's
    // comm filter without a rebuild (default `systemd-executo`). No-op unless
    // the kernel was built with `--features syscall-trace`.
    #[cfg(feature = "syscall-trace")]
    if let Some(prefix) = narf_boot::args().value("trace_comm") {
        narf_userspace::syscall::set_trace_comm(prefix);
        let _ = writeln!(
            console::Writer,
            "  boot-init: syscall-trace comm='{prefix}'"
        );
    }
    // `trace_errors_only` (bare flag) restricts the syscall trace to calls that
    // FAIL with a reportable errno — light enough to reach a late boot phase
    // that the full trace's serial flood would never let the boot reach.
    #[cfg(feature = "syscall-trace")]
    if narf_boot::args().has_flag("trace_errors_only") {
        narf_userspace::syscall::set_trace_errors_only(true);
        let _ = writeln!(console::Writer, "  boot-init: syscall-trace errors-only");
    }
    // `cgevt_trace` (bare flag): print every cgroup.events `populated`
    // transition so a service whose start job hangs on the cgroup settling
    // (e.g. a Type=oneshot in a fresh user slice) can be pinned.
    #[cfg(feature = "cgroup")]
    if narf_boot::args().has_flag("cgevt_trace") {
        narf_filesystem::cgroupfs::set_cgevt_trace(true);
        let _ = writeln!(console::Writer, "  boot-init: cgroup events trace");
    }
    // Build the shared vDSO + vvar pages now that the TSC/counter scale is
    // calibrated; every process maps them and gets AT_SYSINFO_EHDR.
    narf_userspace::vdso::register_vdso_image(
        narf_verification::NARF_VDSO_ELF,
        narf_scheduler::narf_time::cycles_per_ns(),
    );
    // Cross-crate fn-pointer wiring (console signal hook, /proc
    // per-pid hooks, kernel-side TCP stack + RX pump). One call
    // covers everything that used to be inline here.
    cross_crate_init::install_all_hooks();

    // Syscall table.
    let mut t = SyscallTable::new();
    install_core_syscalls(&mut t);
    install_global(t);

    // The handlers reach `current_task_id()` then look up its address space.
    // The by-task-id resolver, for syscalls that act on a target named by a
    // pidfd rather than on the caller. No `current_address_space()`
    // short-circuit here: that would answer for the CALLER whenever the
    // target happened not to be on the run queue.
    // Use the lifetime registry, not only the ready-queue scan: a task is
    // absent from every ready queue while an executor is polling it. In
    // particular, process-exit observers run in that window and must still be
    // able to retire the dying task's mappings before waking its parent.
    narf_userspace::install_address_space_for_task_lookup(|task| {
        narf_scheduler::address_space_of_live(narf_scheduler::TaskId(task))
    });
    install_address_space_lookup(|| {
        // Prefer the executor-published "currently-polling AS". The
        // fallback resolves by id through the live registry, which also
        // covers a task staged in a wake inbox or parked, not only one
        // sitting on a ready queue.
        if let Some(a) = narf_scheduler::current_address_space() {
            return Some(a);
        }
        let id = narf_scheduler::current_task_id();
        narf_scheduler::address_space_of_live(id)
    });
    install_all_address_spaces_lookup(narf_scheduler::all_address_spaces);
    // Make `gettid` (and any handler that calls
    // `current_task_id`) report the scheduler's TaskId rather
    // than 0. Required for `sys_clone` to be observable from user
    // code via `gettid()` returning distinct values per thread.
    install_task_id_lookup(|| narf_scheduler::current_task_id().raw());

    // Hooks the trap path needs to longjmp from int 0x80 back into
    // the cooperative executor.
    install_user_task_hooks();

    // Register a scheduler-step pump so the cooperative executor
    // keeps draining its run-queue while a user task is parked in
    // `sys_sleep` or while a sync driver path is busy-waiting
    // inside `responsive_spin_until`. Without this, kernel async
    // tasks that don't have their own dedicated sleep_pump (USB-HID
    // supervisor, virtio-input pump, TCPM task, ...) stop making
    // forward progress during long busy-waits, so e.g. typing
    // through a USB-kbd into a userspace `sleep 5` would have keys
    // queued in the kbd report ring but never drained because the
    // supervisor task wasn't polled.
    //
    // Re-entrancy: `poll_one_round` re-enters here every time the
    // task it polls calls into a sync path that ticks sleep_pumps.
    // A per-CPU recursion guard breaks the chain — only the
    // outermost call drives `poll_one_round`; nested calls see
    // the flag set and skip. The skip is correct because the
    // outermost call is already round-robining tasks; nested
    // calls would just visit the same queue position twice.
    fn scheduler_step_pump() {
        use core::sync::atomic::{AtomicBool, Ordering};
        // Never poll the executor recursively from inside an active task poll.
        // Polled sync I/O calls `sleep_pumps::run()` while holding its driver
        // lock; a nested user task can enter the same driver and spin forever
        // on that lock (observed during startplasma DSO fault-in). The normal
        // per-CPU executor loop already advances peers at the next yield.
        // A kernel task the timer moves during the lookup could find the CPU it
        // left without a task, and take itself for none.
        let in_task = {
            let _stay = narf_scheduler::stackful::preempt_disable();
            narf_scheduler::current_task_id().raw() != 0
        };
        if in_task {
            return;
        }
        // Per-CPU "currently inside scheduler_step_pump" flag.
        // SMP scaling: BSP only for now (boot-init runs on the
        // BSP); when AP-side run_forever loops also call into
        // sleep_pumps the flag should be promoted to a per-CPU
        // array. Guarding only the BSP is safe because nested
        // sync waits on APs can still tick sleep_pumps without
        // reaching this fn — they fire OTHER pumps (FB drain,
        // cursor) but skip the scheduler step.
        static IN_FLIGHT: AtomicBool = AtomicBool::new(false);
        if IN_FLIGHT
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        let _ = narf_scheduler::poll_one_round_nested();
        IN_FLIGHT.store(false, Ordering::Release);
    }
    // Nested-only: the executor-step pump advances spawned tasks when a
    // boot-init / syscall sync-wait blocks the executor loop. Registered
    // nested-only so it does NOT run from `run_until_empty`'s own idle/busy
    // pump path (where its `poll_one_round` is redundant with the loop and its
    // cost was the redis PING p99 tail).
    narf_userspace::handlers::sleep_pumps::register_nested_only(scheduler_step_pump);

    // NOTE: the serial-input sleep-pump backstop was removed. It read the UART
    // LSR via `inb(0x3FD)` on every idle park — a userspace PIO VM-exit taking
    // QEMU's BQL, which was the dominant redis PING p99 tail. IRQ 4 (installed
    // below) is the reliable primary serial-RX path, so the pump backstop is
    // unnecessary (it existed as a defence against unreliable IRQ4 routing).

    // Real IRQ-driven serial RX: install a handler at ISA IRQ 4
    // (COM1's standard line), route the GSI through the IOAPIC,
    // then enable the 16550A's IER.RDA bit so the chipset
    // asserts the line when bytes arrive. Failure leaves the
    // pump as the only delivery path; success makes typing on
    // the console latency-free instead of bounded by the
    // ~10-50 ms scheduler tick the pump rides.
    #[cfg(target_arch = "x86_64")]
    {
        // The handler drains the FIFO into the byte ring, up to 256
        // bytes per IRQ like Linux `serial8250_rx_chars`. Flow control:
        // `fill_byte_ring` never pulls a byte the ring cannot hold, and
        // checks room, reads and pushes under the ring lock so this
        // handler and the reader's `refill_byte_ring` on another CPU
        // cannot overfill it (which evicted a queued byte). Bytes left
        // behind stay in the UART FIFO until the reader refills.
        fn serial_isr() {
            narf_input::fill_byte_ring(narf_console::try_read_byte, 256);
        }
        // ISA IRQ 4 → GSI (with ISO override resolution) →
        // IOAPIC. PC AT default for IRQ 4 is edge-triggered
        // active-high, but ACPI may override — copied from the
        // pattern in drivers/input/lib.rs::install_isa_irq.
        let mut overrides = [narf_acpi::IsaOverride::default(); narf_acpi::MAX_ISA_OVERRIDES];
        let n = narf_acpi::copy_isa_overrides(&mut overrides);
        let (gsi, flags) = overrides[..n]
            .iter()
            .find(|ov| ov.bus == 0 && ov.source == 4)
            .map(|ov| {
                let pol = match ov.flags & 0b11 {
                    0b11 => narf_acpi::ioapic::POLARITY_LOW,
                    _ => narf_acpi::ioapic::POLARITY_HIGH,
                };
                let trig = match (ov.flags >> 2) & 0b11 {
                    0b11 => narf_acpi::ioapic::TRIGGER_LEVEL,
                    _ => narf_acpi::ioapic::TRIGGER_EDGE,
                };
                (ov.gsi, pol | trig)
            })
            .unwrap_or((
                4,
                narf_acpi::ioapic::POLARITY_HIGH | narf_acpi::ioapic::TRIGGER_EDGE,
            ));
        if let Ok(v) = narf_interrupts::vector::alloc() {
            narf_interrupts::install_handler(v, serial_isr);
            // SAFETY: vector + handler installed before
            // unmasking the IOAPIC entry + enabling IER.
            // SAFETY: Valid memory or trusted environment
            let routed = unsafe { narf_acpi::ioapic::route_gsi_to_vector(gsi, v, 0, flags) };
            if routed {
                narf_console::enable_rx_irq();
                let _ = writeln!(
                    console::Writer,
                    "  serial: IRQ 4 → GSI {} → vec {} (RX IRQ enabled)",
                    gsi,
                    v
                );
            }
        }
    }

    // Helper: load + spawn one user binary. Both init and shell go
    // through the same path; the only difference is the argv[0]
    // string (which `__libc_start_main` consumes) and the binary
    // bytes. SysV-AMD64 demands a non-empty argv so the stack frame
    // (`argc | argv[0] | NULL | NULL | AT_NULL`) is well-formed —
    // the bare `load_user_process` shape leaves rsp past the mapped
    // stack and traps on the first `read [rsp]`.
    //
    // SAFETY: low-4-GiB identity map is live, frame allocator
    // initialised in `_start_rust`.
    fn spawn_one(name: &'static str, bytes: &[u8]) -> bool {
        spawn_one_argv(name, bytes, &[name])
    }

    // Like `spawn_one` but with an explicit argv (argv[0] should be the
    // program name). Lets a boot-spawned daemon receive flags — e.g.
    // redis-server needs `--bind 0.0.0.0 --protected-mode no` to serve
    // off-box.
    fn spawn_one_argv(name: &'static str, bytes: &[u8], argv: &[&str]) -> bool {
        if bytes.is_empty() {
            let _ = writeln!(
                console::Writer,
                "  boot-init: {name}: ELF is empty — skipping"
            );
            return false;
        }
        // SAFETY: Valid memory or trusted environment
        let proc = match unsafe { load_user_process_with(bytes, argv, &[], &[]) } {
            Ok(p) => p,
            Err(e) => {
                let _ = writeln!(
                    console::Writer,
                    "  boot-init: {name}: load_user_process_with failed: {e:?}"
                );
                return false;
            }
        };
        let pid = proc.pid;
        let entry = proc.entry.0.as_u64();
        let _ = writeln!(
            console::Writer,
            "  boot-init: spawning {name} pid={} entry={:#x}",
            pid.raw(),
            entry
        );
        // On the boot CPU, which is still in this function: the task must not
        // run before its pid, cgroup and name are registered below, and the
        // in-tree init has to have printed its report before getty prints the
        // prompt that `smoke musl-demo` waits for on the same serial line. An
        // installed init has neither need and runs on any CPU
        // (`spawn_rooted_pid1`), and so do the children of these tasks
        // (`do_clone3`, `sys_fork`).
        let tid = narf_userspace::user_task::spawn_user_process(
            proc,
            narf_scheduler::TaskSpec::boot_cpu(),
        );
        // Register PID <-> TID mapping so syscalls like kill(pid) work.
        narf_userspace::handlers::register_pid_task_mapping(pid.raw(), tid.raw());

        // Place the boot-spawned process into the root cgroup so it
        // appears in /sys/fs/cgroup/cgroup.procs. Children inherit
        // this at fork/clone.
        #[cfg(feature = "cgroup")]
        narf_filesystem::cgroupfs::attach_to_root(pid.raw());

        // /proc/[pid]/cmdline + comm seed for the boot-spawned
        // process. argv = ["init"] / ["shell"] is the convention
        // load_user_process_with uses above.
        narf_userspace::handlers::set_proc_argv(tid.raw(), argv);
        narf_userspace::handlers::set_proc_comm(tid.raw(), name);
        true
    }

    /// Demand-page the installed init and set its filesystem root before
    /// publishing the task to the scheduler.
    fn spawn_rooted_pid1(
        name: &'static str,
        path: &str,
        root: &str,
        argv: &[&str],
        envp: &[&str],
    ) -> bool {
        // SAFETY: boot has the loader's identity mapping and frame allocator.
        let proc = match unsafe {
            narf_userspace::process::load_user_process_from_path(
                path,
                argv,
                envp,
                &[],
                Some(root),
                narf_userspace::alloc_pid(),
            )
        } {
            Ok(p) => p,
            Err(e) => {
                let _ = writeln!(
                    console::Writer,
                    "  boot-init: {name}: direct load failed: {e:?} ({path})"
                );
                return false;
            }
        };
        let pid = proc.pid;
        // PID 1 runs on any CPU, as Linux's init does (`init_task_spec`).
        let pending = narf_userspace::user_task::prepare_user_process_initial(
            proc,
            narf_userspace::user_task::init_task_spec(),
        );
        let tid = pending.task_id();
        if !narf_userspace::handlers::install_root_dir(tid.raw(), root) {
            let _ = writeln!(
                console::Writer,
                "  boot-init: {name}: could not install root {root}"
            );
            let _ = narf_userspace::task::release_task(tid.raw());
            return false;
        }
        narf_filesystem::registry().leave_outside(root);
        narf_userspace::handlers::register_pid_task_mapping(pid.raw(), tid.raw());
        #[cfg(feature = "cgroup")]
        narf_filesystem::cgroupfs::attach_to_root(pid.raw());
        narf_userspace::handlers::set_proc_exe_at(tid.raw(), path);
        narf_userspace::handlers::set_proc_argv(tid.raw(), argv);
        narf_userspace::handlers::set_proc_comm(tid.raw(), name);
        let _ = writeln!(
            console::Writer,
            "  boot-init: starting {path} as PID {}",
            pid.raw()
        );
        if narf_boot::args().has_flag("narf.rootlog") {
            narf_filesystem::root_bootlog::checkpoint();
        }
        pending.spawn();
        true
    }

    // Try to load `/{name}` from whatever root filesystem is
    // mounted at "/". Returns the file's bytes (heap-allocated, the
    // caller hands them to `load_user_process_with` which copies
    // into the new AS), or None if the file is missing / the read
    // path errored / no root mount is present.
    //
    // The walk: registry().resolve_absolute strips the matching
    // mount prefix and hands the FsInstance + the rest of the path
    // to the closure; we then resolve_async against the FS root,
    // stat for the size, and read the body in one shot. Capped at
    // 16 MiB to bound the kernel-heap allocation in case the disk
    // returns a huge stat.
    async fn try_load_from_root(name: &'static str) -> Option<alloc::vec::Vec<u8>> {
        use narf_filesystem::{registry, resolve_async, DirOps};
        use narf_lib::tcb_arena::TcbArc;

        let abs = alloc::format!("/{}", name);
        // Pull `(root_dir, rel_path)` out under the registry lock so
        // we don't hold it across awaits.
        let pair: Option<(TcbArc<dyn DirOps>, alloc::string::String)> = registry()
            .resolve_absolute(&abs, |fs, rel| {
                (fs.root(), alloc::string::String::from(rel))
            });
        let (root, rel) = pair?;
        let file = resolve_async(root, &rel).await.ok()?;
        let stat = file.stat_async().await.ok()?;
        let size = stat.size as usize;
        const MAX_BIN: usize = 16 * 1024 * 1024;
        if size == 0 || size > MAX_BIN {
            return None;
        }
        let mut out = alloc::vec![0u8; size];
        // Loop until EOF or buf full — FileOps::read may return
        // short on cross-cluster boundaries.
        let mut filled = 0usize;
        while filled < size {
            let n = file.read(filled as u64, &mut out[filled..]).await.ok()?;
            if n == 0 {
                break;
            }
            filled += n;
        }
        out.truncate(filled);
        Some(out)
    }

    // Init is the canonical first user process; shell runs as a
    // peer (no fork/execve yet). Both reach `__libc_start_main`
    // now that `process::load_user_process_with` always stages a
    // synthetic TLS region for binaries without PT_TLS — the
    // previous startup `#PF` came from `mov %fs:[0]` against
    // `FS_BASE = 0`. Shell is still gated behind the
    // `boot-init` cargo feature.
    //
    // Spawn a kernel async task to do the FAT-root resolution +
    // user-task spawn. Prefer disk-loaded /init + /shell so the
    // binaries can be iterated without rebuilding the kernel; fall
    // back to the baked `narf_verification::*_ELF` blobs when the
    // disk version is missing (smoke-test images that haven't been
    // populated, real-HW first boot before initramfs lands).
    let baked_init: &'static [u8] = bytes;
    let baked_shell: &'static [u8] = narf_verification::NARF_SHELL_ELF;
    // Disk-load path (`try_load_from_root`) is skipped on real
    // silicon — it wedges in block-device I/O waiting for IRQs the
    // laptop isn't delivering. Baked ELF goes straight in. Re-wire
    // disk-load once the storage IRQ path is healthy on Zen2 FCH.
    let _ = try_load_from_root; // keep symbol referenced

    // A generic `init=<path>` that already resolves in the root
    // filesystem (the initramfs at `/`) owns that rootfs: the demo
    // MemFs mounts below would shadow its /bin, /etc and /lib —
    // kexec-guest 50408003426 mounted /bin over the initramfs
    // busybox, then reported init=/bin/busybox unavailable and
    // fell back to the baked getty. Skip the demo mounts then;
    // the rootfs init sees the filesystem it was shipped in.
    let rootfs_init = narf_boot::args()
        .init_path()
        .is_some_and(|path| narf_userspace::process::resolve_exec_file(path).is_some());
    if rootfs_init {
        let _ = writeln!(
            console::Writer,
            "  boot-init: init={} resolves in rootfs; demo mounts skipped",
            narf_boot::args().init_path().unwrap_or("")
        );
    }

    // Wave-49: mount a MemFs at /bin and seed it with the baked
    // coreutil ELFs. The shell's fork+exec resolves /bin/<name>
    // through libc::execve → posix_open(path, O_RDONLY) → kernel
    // VFS, so this single mount is the whole story for shipping
    // pwd / cat / ls / ps under `qemu -kernel` (no Limine
    // initramfs CPIO module is delivered there).
    if !rootfs_init {
        use narf_filesystem::{bootstrap_mount_authority, registry, MemFs};
        let auth = bootstrap_mount_authority();
        let fs = MemFs::with_programs(
            "bin",
            &[
                ("echo", narf_verification::NARF_COREUTIL_ECHO_ELF),
                ("pwd", narf_verification::NARF_COREUTIL_PWD_ELF),
                ("cat", narf_verification::NARF_COREUTIL_CAT_ELF),
                ("ls", narf_verification::NARF_COREUTIL_LS_ELF),
                ("ps", narf_verification::NARF_COREUTIL_PS_ELF),
                // The login shell, seeded so getty can `execve("/bin/shell")`
                // after it establishes the session + controlling tty.
                ("shell", narf_verification::NARF_SHELL_ELF),
                // Wave-78: linux-compat demo binary. Direct-syscall
                // hello-world built with stock binutils (no libc, no
                // PT_INTERP). Type `hello` at the `narf>` shell
                // prompt; the exec path goes through posix_open +
                // execve and the binary issues raw Linux x86_64
                // syscalls (write=1, exit_group=231).
                ("hello", narf_verification::NARF_HELLO_STATIC_ELF),
                // IA-32 compat: an i386 static ELF32 (`hello_i386.S`,
                // assembled at build time) making `write`/`exit_group`
                // through the i386 `int 0x80` gate after a
                // compatibility-mode entry.
                ("hello_i386", narf_verification::NARF_HELLO_I386_ELF),
                // Wave-78 follow-up 2: real musl-static binary built
                // with musl-gcc. Exercises the actual musl init path
                // (set_tid_address / rt_sigaction / brk / ...). Caveat:
                // musl uses the `syscall` instruction internally, and
                // NARF's current `syscall` dispatch doesn't reach the
                // raw handlers (see verification/data/musl-demo/
                // hello_musl_x86_64.c). The binary loads + enters
                // user mode cleanly; whether `write` prints depends
                // on the syscall-dispatch convergence sub-wave.
                ("hello_musl", narf_verification::NARF_HELLO_MUSL_ELF),
                // Wave-78 follow-up 3: dynamic-linked musl-static
                // binary. PT_INTERP points at
                // `/lib/ld-musl-x86_64.so.1`, which we stage as a
                // sibling MemFs below. Exercises Wave-75's
                // FS-backed PT_INTERP + R_X86_64_TPOFF64 /
                // DTPOFF64 / GLOB_DAT / JUMP_SLOT relocation
                // processing end-to-end.
                ("hello_musl_dyn", narf_verification::NARF_HELLO_MUSL_DYN_ELF),
                // pthread demo — exercises clone3 +
                // CLONE_THREAD/VM/SETTLS, per-thread TLS, futex
                // FUTEX_WAIT/WAKE for pthread_join, and stdio
                // from both threads.
                ("hello_pthread", narf_verification::NARF_HELLO_PTHREAD_ELF),
                // Wave-PTY: PTY smoke — open /dev/ptmx, allocate
                // a slave via TIOCSPTLCK + TIOCGPTN, open
                // /dev/pts/N, round-trip "ping" / "pong" across
                // the master/slave pair. Success token "pty-ok".
                ("pty_smoke", narf_verification::NARF_PTY_SMOKE_ELF),
                // VirGL 3D smoke — hand-rolled virgl command stream
                // through renderD128 (surface + framebuffer + clear on
                // the HOST GPU), pixels transferred back and verified.
                // Success: `virgl3d-ok`; skips on a 2D-only host.
                ("virgl3d_smoke", narf_verification::NARF_VIRGL3D_SMOKE_ELF),
                // Framebuffer smoke — opens /dev/fb0, mmaps it
                // MAP_SHARED, draws + reads back. Proves the
                // device-mmap keystone end-to-end. Success: `fb-ok`.
                ("fb_smoke", narf_verification::NARF_FB_SMOKE_ELF),
                ("scm_smoke", narf_verification::NARF_SCM_SMOKE_ELF),
                // DRM/KMS dumb-buffer smoke — opens /dev/dri/card0,
                // GET_CAP(DUMB_BUFFER), CREATE_DUMB, MAP_DUMB, mmap
                // MAP_SHARED, ADDFB2, SETCRTC. Success: `drm-ok`.
                ("drm_smoke", narf_verification::NARF_DRM_SMOKE_ELF),
                // dma-buf implicit sync from ring 3: SYNC(START) over a
                // pending vblank fence restarts under SA_RESTART and EINTRs
                // without it. Success: `dmabuf-sync-ok`.
                (
                    "dmabuf_sync_smoke",
                    narf_verification::NARF_DMABUF_SYNC_SMOKE_ELF,
                ),
                (
                    "tfd_epoll_smoke",
                    narf_verification::NARF_TFD_EPOLL_SMOKE_ELF,
                ),
                // Pure-timeout poll/epoll park hammer (slab-canary
                // false-positive regression pin). Success: `polltmo-ok`.
                ("polltmo_hammer", narf_verification::NARF_POLLTMO_HAMMER_ELF),
                (
                    "unix_epoll_smoke",
                    narf_verification::NARF_UNIX_EPOLL_SMOKE_ELF,
                ),
                // modetest — real libdrm KMS client (Rung 4 DRM probe).
                ("modetest", narf_verification::NARF_MODETEST_ELF),
                ("wl_handshake", narf_verification::NARF_WL_HANDSHAKE_ELF),
                ("wl_shm", narf_verification::NARF_WL_SHM_ELF),
                (
                    "mini_compositor",
                    narf_verification::NARF_MINI_COMPOSITOR_ELF,
                ),
                ("wl_2proc", narf_verification::NARF_WL_2PROC_ELF),
                ("wl_multi", narf_verification::NARF_WL_MULTI_ELF),
                ("wl_xdg", narf_verification::NARF_WL_XDG_ELF),
                ("wl_input", narf_verification::NARF_WL_INPUT_ELF),
                ("wl_kms", narf_verification::NARF_WL_KMS_ELF),
                ("wl_evdev", narf_verification::NARF_WL_EVDEV_ELF),
                ("simple_shm", narf_verification::NARF_SIMPLE_SHM_ELF),
                ("wl_app", narf_verification::NARF_WL_APP_ELF),
                ("distro_init", narf_verification::NARF_DISTRO_INIT_ELF),
                ("distro_desktop", narf_verification::NARF_DISTRO_DESKTOP_ELF),
                ("distro_kde", narf_verification::NARF_DISTRO_KDE_ELF),
                // Fedora 43 + KDE Plasma 6 (glibc). Needs the rootfs built by
                // REGEN_fedora_kde_rootfs.sh mounted at /mnt — boot with
                // NARF_VBLK_IMG=target/narf-fedora-vblk.img.
                ("distro_fedora", narf_verification::NARF_DISTRO_FEDORA_ELF),
                ("chroot_run", narf_verification::NARF_CHROOT_RUN_ELF),
                ("shmfork_smoke", narf_verification::NARF_SHMFORK_SMOKE_ELF),
                ("net_smoke", narf_verification::NARF_NET_SMOKE_ELF),
                ("net6_smoke", narf_verification::NARF_NET6_SMOKE_ELF),
                ("unix_smoke", narf_verification::NARF_UNIX_SMOKE_ELF),
                (
                    "fork_pipe_smoke",
                    narf_verification::NARF_FORK_PIPE_SMOKE_ELF,
                ),
                ("popenw_smoke", narf_verification::NARF_POPENW_SMOKE_ELF),
                ("wlserve_smoke", narf_verification::NARF_WLSERVE_SMOKE_ELF),
                (
                    "fork_exec_burst_smoke",
                    narf_verification::NARF_FORK_EXEC_BURST_SMOKE_ELF,
                ),
                (
                    "sched_affinity_smp_smoke",
                    narf_verification::NARF_SCHED_AFFINITY_SMP_SMOKE_ELF,
                ),
                ("epoll_smoke", narf_verification::NARF_EPOLL_SMOKE_ELF),
                ("signal_smoke", narf_verification::NARF_SIGNAL_SMOKE_ELF),
                ("df_trap_smoke", narf_verification::NARF_DF_TRAP_SMOKE_ELF),
                ("sigrcx_smoke", narf_verification::NARF_SIGRCX_SMOKE_ELF),
                ("pipeblk_smoke", narf_verification::NARF_PIPEBLK_SMOKE_ELF),
                ("sigrt_smoke", narf_verification::NARF_SIGRT_SMOKE_ELF),
                ("strace_smoke", narf_verification::NARF_STRACE_SMOKE_ELF),
                // Remote memory access from ring 3: PEEK/POKE, process_vm_*
                // and /proc/<pid>/mem against a forked COW tracee.
                // Success: `remotevm-ok`.
                ("remotevm_smoke", narf_verification::NARF_REMOTEVM_SMOKE_ELF),
                (
                    "uaccessfile_smoke",
                    narf_verification::NARF_UACCESSFILE_SMOKE_ELF,
                ),
                ("proctid_smoke", narf_verification::NARF_PROCTID_SMOKE_ELF),
                (
                    "procstate_smoke",
                    narf_verification::NARF_PROCSTATE_SMOKE_ELF,
                ),
                (
                    "killstopped_smoke",
                    narf_verification::NARF_KILLSTOPPED_SMOKE_ELF,
                ),
                ("seccomp_smoke", narf_verification::NARF_SECCOMP_SMOKE_ELF),
                (
                    "ptracefork_smoke",
                    narf_verification::NARF_PTRACEFORK_SMOKE_ELF,
                ),
                (
                    "prctlinherit_smoke",
                    narf_verification::NARF_PRCTLINHERIT_SMOKE_ELF,
                ),
                ("jitrwx_smoke", narf_verification::NARF_JITRWX_SMOKE_ELF),
                ("fs_smoke", narf_verification::NARF_FS_SMOKE_ELF),
                // Linux-compat round: eventfd2 / getrandom / socketpair
                // / accept4 exercised end-to-end by real musl binaries.
                ("eventfd_smoke", narf_verification::NARF_EVENTFD_SMOKE_ELF),
                (
                    "getrandom_smoke",
                    narf_verification::NARF_GETRANDOM_SMOKE_ELF,
                ),
                ("sockpair_smoke", narf_verification::NARF_SOCKPAIR_SMOKE_ELF),
                // socketpair(2) across fork(2): the child writes, the PARENT
                // waits with poll/epoll — dbus-daemon's babysitter protocol.
                (
                    "sockpairfork_smoke",
                    narf_verification::NARF_SOCKPAIRFORK_SMOKE_ELF,
                ),
                // Unlinked-but-open file: bash builds EVERY here-document
                // this way, so losing the data with the name blanks them.
                (
                    "unlinkopen_smoke",
                    narf_verification::NARF_UNLINKOPEN_SMOKE_ELF,
                ),
                // Pipe hangup when the last writer EXITS without close():
                // how dbus-daemon learns an activated service died.
                ("pipehup_smoke", narf_verification::NARF_PIPEHUP_SMOKE_ELF),
                ("accept4_smoke", narf_verification::NARF_ACCEPT4_SMOKE_ELF),
                // The terminal chain end to end. Shipped in the KDE image
                // since 6-Aug with nothing running it; staged here so
                // `cargo narf smoke musl-demo` gates on it every run.
                ("ptyspawn_smoke", narf_verification::NARF_PTYSPAWN_SMOKE_ELF),
                // Linux-compat round 2: mremap / sendfile / creds / waitid.
                ("mremap_smoke", narf_verification::NARF_MREMAP_SMOKE_ELF),
                ("sendfile_smoke", narf_verification::NARF_SENDFILE_SMOKE_ELF),
                ("creds_smoke", narf_verification::NARF_CREDS_SMOKE_ELF),
                ("userns_smoke", narf_verification::NARF_USERNS_SMOKE_ELF),
                ("waitid_smoke", narf_verification::NARF_WAITID_SMOKE_ELF),
                // Linux-compat round 3: ppoll / sysinfo / splice / membarrier+clock_getres.
                ("ppoll_smoke", narf_verification::NARF_PPOLL_SMOKE_ELF),
                ("sysinfo_smoke", narf_verification::NARF_SYSINFO_SMOKE_ELF),
                ("splice_smoke", narf_verification::NARF_SPLICE_SMOKE_ELF),
                ("barrier_smoke", narf_verification::NARF_BARRIER_SMOKE_ELF),
                // Linux-compat round 4: close_range / sched-policy / msync+mincore / sync+syncfs+personality.
                (
                    "closerange_smoke",
                    narf_verification::NARF_CLOSERANGE_SMOKE_ELF,
                ),
                (
                    "fd_cloexec_exec_smoke",
                    narf_verification::NARF_FD_CLOEXEC_EXEC_SMOKE_ELF,
                ),
                (
                    "exec_threads_smoke",
                    narf_verification::NARF_EXEC_THREADS_SMOKE_ELF,
                ),
                (
                    "process_timers_smoke",
                    narf_verification::NARF_PROCESS_TIMERS_SMOKE_ELF,
                ),
                (
                    "proc_task_smoke",
                    narf_verification::NARF_PROC_TASK_SMOKE_ELF,
                ),
                (
                    "requeue_pi_smoke",
                    narf_verification::NARF_REQUEUE_PI_SMOKE_ELF,
                ),
                (
                    "futex_order_smoke",
                    narf_verification::NARF_FUTEX_ORDER_SMOKE_ELF,
                ),
                ("sched_smoke", narf_verification::NARF_SCHED_SMOKE_ELF),
                ("mcore_smoke", narf_verification::NARF_MCORE_SMOKE_ELF),
                ("sync_smoke", narf_verification::NARF_SYNC_SMOKE_ELF),
                // Linux-compat round 5: dup3+fadvise64+mlock2 / robust lists / renameat2 / pidfd_send_signal.
                ("dup3fam_smoke", narf_verification::NARF_DUP3FAM_SMOKE_ELF),
                ("robust_smoke", narf_verification::NARF_ROBUST_SMOKE_ELF),
                (
                    "renameat2_smoke",
                    narf_verification::NARF_RENAMEAT2_SMOKE_ELF,
                ),
                ("pidfdsig_smoke", narf_verification::NARF_PIDFDSIG_SMOKE_ELF),
                // Linux-compat round 6: sethostname+setdomainname / sendmmsg+recvmmsg / openat2 / preadv+pwritev.
                ("host_smoke", narf_verification::NARF_HOST_SMOKE_ELF),
                ("mmsg_smoke", narf_verification::NARF_MMSG_SMOKE_ELF),
                ("openat2_smoke", narf_verification::NARF_OPENAT2_SMOKE_ELF),
                ("pv_smoke", narf_verification::NARF_PV_SMOKE_ELF),
                // Linux-compat round 7: capget+capset / setitimer+getitimer+alarm / xattr / readahead+sync_file_range.
                ("cap_smoke", narf_verification::NARF_CAP_SMOKE_ELF),
                ("itimer_smoke", narf_verification::NARF_ITIMER_SMOKE_ELF),
                ("xattr_smoke", narf_verification::NARF_XATTR_SMOKE_ELF),
                ("perf_smoke", narf_verification::NARF_PERF_SMOKE_ELF),
                ("fhint_smoke", narf_verification::NARF_FHINT_SMOKE_ELF),
                // Linux-compat round 8: mq_* / inotify / pkey_* / process_vm_*.
                ("mq_smoke", narf_verification::NARF_MQ_SMOKE_ELF),
                ("inotify_smoke", narf_verification::NARF_INOTIFY_SMOKE_ELF),
                ("pkey_smoke", narf_verification::NARF_PKEY_SMOKE_ELF),
                ("pvm_smoke", narf_verification::NARF_PVM_SMOKE_ELF),
                // Linux-compat round 9: mempolicy / sched_attr / adjtimex / introspection.
                (
                    "mempolicy_smoke",
                    narf_verification::NARF_MEMPOLICY_SMOKE_ELF,
                ),
                (
                    "schedattr_smoke",
                    narf_verification::NARF_SCHEDATTR_SMOKE_ELF,
                ),
                ("adjtimex_smoke", narf_verification::NARF_ADJTIMEX_SMOKE_ELF),
                (
                    "introspect_smoke",
                    narf_verification::NARF_INTROSPECT_SMOKE_ELF,
                ),
                // Linux-compat round 10: vectored + extended I/O.
                ("vio_smoke", narf_verification::NARF_VIO_SMOKE_ELF),
                // Linux-compat round 11: System V semaphores + message queues.
                ("sysvipc_smoke", narf_verification::NARF_SYSVIPC_SMOKE_ELF),
                // Linux-compat round 12: System V shared memory.
                ("shm_smoke", narf_verification::NARF_SHM_SMOKE_ELF),
                // Linux-compat round 13: xattr l*/f*/remove variants.
                ("xattr2_smoke", narf_verification::NARF_XATTR2_SMOKE_ELF),
                // Linux-compat round 14: filesystem misc (creat/lchown/utime/utimes).
                ("fsmisc_smoke", narf_verification::NARF_FSMISC_SMOKE_ELF),
                // Linux-compat round 15: credential gaps (real/effective/fs ids).
                ("creds2_smoke", narf_verification::NARF_CREDS2_SMOKE_ELF),
                // Linux-compat round 16: signal queueing + signalfd4.
                ("sig2_smoke", narf_verification::NARF_SIG2_SMOKE_ELF),
                // Linux-compat round 18: mlockall/memfd_secret/NUMA/process_madvise.
                ("mem2_smoke", narf_verification::NARF_MEM2_SMOKE_ELF),
                // Linux-compat round 19: process & scheduling.
                ("psched_smoke", narf_verification::NARF_PSCHED_SMOKE_ELF),
                // Linux-compat round 20: futex2 wait/wake/requeue/waitv.
                ("futex2_smoke", narf_verification::NARF_FUTEX2_SMOKE_ELF),
                // Contended futex: N-thread mutex + join + condvar ping-pong.
                (
                    "futex_contend_smoke",
                    narf_verification::NARF_FUTEX_CONTEND_SMOKE_ELF,
                ),
                // FUTEX_WAKE_OP's read-modify-write on `uaddr2`. Asserts an
                // exact arithmetic invariant rather than watching for a hang:
                // a lost update is a number, and a hang would only show up
                // much later as a condvar that never wakes.
                (
                    "futex_wakeop_smoke",
                    narf_verification::NARF_FUTEX_WAKEOP_SMOKE_ELF,
                ),
                // Condvar broadcast handoff: the FUTEX_REQUEUE path.
                (
                    "condbcast_smoke",
                    narf_verification::NARF_CONDBCAST_SMOKE_ELF,
                ),
                // fork() racing condvar handoffs to file-I/O worker threads.
                ("forkcond_smoke", narf_verification::NARF_FORKCOND_SMOKE_ELF),
                // set*id broadcast to parked threads (musl + static glibc).
                (
                    "setxid_threads_smoke",
                    narf_verification::NARF_SETXID_THREADS_SMOKE_ELF,
                ),
                (
                    "setxid_threads_glibc",
                    narf_verification::NARF_SETXID_THREADS_SMOKE_GLIBC_ELF,
                ),
                (
                    "forkcond_glibc",
                    narf_verification::NARF_FORKCOND_SMOKE_GLIBC_ELF,
                ),
                // Cross-thread readiness wake matrix (eventfd/pipe/socketpair x
                // poll/ppoll/select/pselect/epoll), musl + static glibc.
                (
                    "xthread_wake_smoke",
                    narf_verification::NARF_XTHREAD_WAKE_SMOKE_ELF,
                ),
                (
                    "xthread_wake_glibc",
                    narf_verification::NARF_XTHREAD_WAKE_SMOKE_GLIBC_ELF,
                ),
                (
                    "procsig_thread_smoke",
                    narf_verification::NARF_PROCSIG_THREAD_SMOKE_ELF,
                ),
                (
                    "procsig_thread_glibc",
                    narf_verification::NARF_PROCSIG_THREAD_SMOKE_GLIBC_ELF,
                ),
                // A caught signal wakes a parked wait and SA_RESTART re-runs it
                // (fish: sem_wait woken by SIGCHLD), musl + static glibc.
                (
                    "sigwake_wait_smoke",
                    narf_verification::NARF_SIGWAKE_WAIT_SMOKE_ELF,
                ),
                (
                    "sigwake_wait_glibc",
                    narf_verification::NARF_SIGWAKE_WAIT_SMOKE_GLIBC_ELF,
                ),
                // SA_RESTART for a wait for a child, and sa_mask.
                (
                    "sigaction_wait_smoke",
                    narf_verification::NARF_SIGACTION_WAIT_SMOKE_ELF,
                ),
                (
                    "sigaction_wait_glibc",
                    narf_verification::NARF_SIGACTION_WAIT_SMOKE_GLIBC_ELF,
                ),
                // flock(2) release on last close / exec CLOEXEC / fork share,
                // per-inode conflicts (fish's history lock), musl + glibc.
                (
                    "flock_release_smoke",
                    narf_verification::NARF_FLOCK_RELEASE_SMOKE_ELF,
                ),
                (
                    "flock_release_glibc",
                    narf_verification::NARF_FLOCK_RELEASE_SMOKE_GLIBC_ELF,
                ),
                // Every file kind has a Linux-shaped (st_dev, st_ino): pipefs,
                // sockfs, the shared anon inode, pidfs, memfd, procfs/sysfs/devfs.
                (
                    "inode_identity_smoke",
                    narf_verification::NARF_INODE_IDENTITY_SMOKE_ELF,
                ),
                (
                    "inode_identity_glibc",
                    narf_verification::NARF_INODE_IDENTITY_SMOKE_GLIBC_ELF,
                ),
                // poll/select/epoll on a raw-mode pty + inotify honour the
                // timeout (fish's terminal-query wait), musl + glibc.
                (
                    "tty_poll_timeout_smoke",
                    narf_verification::NARF_TTY_POLL_TIMEOUT_SMOKE_ELF,
                ),
                (
                    "tty_poll_timeout_glibc",
                    narf_verification::NARF_TTY_POLL_TIMEOUT_SMOKE_GLIBC_ELF,
                ),
                // A write to one side of a pty wakes a reader parked on the
                // other (fish's query -> konsole's master poll), musl + glibc.
                ("pty_wake_smoke", narf_verification::NARF_PTY_WAKE_SMOKE_ELF),
                (
                    "pty_wake_glibc",
                    narf_verification::NARF_PTY_WAKE_SMOKE_GLIBC_ELF,
                ),
                // Writes to a pty that wait for room, until all is written.
                (
                    "pty_write_smoke",
                    narf_verification::NARF_PTY_WRITE_SMOKE_ELF,
                ),
                // /proc/self/fd/N magic link to an O_PATH fd, incl. a symlink
                // opened O_NOFOLLOW (systemd's /etc/localtime watch).
                (
                    "proc_fd_magiclink_smoke",
                    narf_verification::NARF_PROC_FD_MAGICLINK_SMOKE_ELF,
                ),
                (
                    "proc_fd_magiclink_glibc",
                    narf_verification::NARF_PROC_FD_MAGICLINK_SMOKE_GLIBC_ELF,
                ),
                // pthread_create with explicit sched attrs (glibc applies them
                // with sched_setscheduler(new_tid)) + sibling-tid sched_* calls,
                // also inside a new PID namespace (Qt's QThread::start).
                (
                    "pthread_sched_smoke",
                    narf_verification::NARF_PTHREAD_SCHED_SMOKE_ELF,
                ),
                (
                    "pthread_sched_glibc",
                    narf_verification::NARF_PTHREAD_SCHED_SMOKE_GLIBC_ELF,
                ),
                // A connect() to a listening AF_UNIX socket (path and abstract)
                // wakes its poller: kwin's on-demand Xwayland start.
                (
                    "unix_listen_wake_smoke",
                    narf_verification::NARF_UNIX_LISTEN_WAKE_SMOKE_ELF,
                ),
                (
                    "unix_listen_wake_glibc",
                    narf_verification::NARF_UNIX_LISTEN_WAKE_SMOKE_GLIBC_ELF,
                ),
                // Firefox's wayland-proxy shape: recvmsg(4096 + 28 fds) →
                // one non-blocking sendmsg between two AF_UNIX stream pairs,
                // under a slow reader. A short send or merged rights batch
                // desyncs the stream ("Message length N exceeds limit").
                (
                    "wlproxy_sockpair_smoke",
                    narf_verification::NARF_WLPROXY_SOCKPAIR_SMOKE_ELF,
                ),
                (
                    "wlproxy_sockpair_glibc",
                    narf_verification::NARF_WLPROXY_SOCKPAIR_SMOKE_GLIBC_ELF,
                ),
                // A blocking stream send larger than the send buffer waits
                // for the reader and returns the whole length; signal,
                // SO_SNDTIMEO and peer close return Linux's prefix / errno.
                (
                    "sockpair_block_smoke",
                    narf_verification::NARF_SOCKPAIR_BLOCK_SMOKE_ELF,
                ),
                (
                    "sockpair_block_glibc",
                    narf_verification::NARF_SOCKPAIR_BLOCK_SMOKE_GLIBC_ELF,
                ),
                // A dup()'d socketpair end survives fork/vfork/posix_spawn +
                // execve without FD_CLOEXEC: kwin's WAYLAND_SOCKET handoff to
                // Xwayland.
                (
                    "fd_inherit_exec_smoke",
                    narf_verification::NARF_FD_INHERIT_EXEC_SMOKE_ELF,
                ),
                (
                    "fd_inherit_exec_glibc",
                    narf_verification::NARF_FD_INHERIT_EXEC_SMOKE_GLIBC_ELF,
                ),
                // epoll wakes an X server's clients the way os/ospoll.c arms
                // them (ADD with an empty mask, then MOD EPOLLIN|EPOLLET).
                (
                    "xserver_epoll_wake_smoke",
                    narf_verification::NARF_XSERVER_EPOLL_WAKE_SMOKE_ELF,
                ),
                (
                    "xserver_epoll_wake_glibc",
                    narf_verification::NARF_XSERVER_EPOLL_WAKE_SMOKE_GLIBC_ELF,
                ),
                // A blocking read of /dev/tty waits for the line (sudo / su
                // password prompts), independent of another fd's O_NONBLOCK.
                (
                    "dev_tty_read_smoke",
                    narf_verification::NARF_DEV_TTY_READ_SMOKE_ELF,
                ),
                (
                    "dev_tty_read_glibc",
                    narf_verification::NARF_DEV_TTY_READ_SMOKE_GLIBC_ELF,
                ),
                // A blocking read on an empty pty / eventfd / timerfd /
                // signalfd waits for data; only O_NONBLOCK gets EAGAIN.
                (
                    "blocking_read_waits_smoke",
                    narf_verification::NARF_BLOCKING_READ_WAITS_SMOKE_ELF,
                ),
                (
                    "blocking_read_waits_glibc",
                    narf_verification::NARF_BLOCKING_READ_WAITS_SMOKE_GLIBC_ELF,
                ),
                // TIOCGPTPEER (Linux `_IO('T', 0x41)`) opens a master's slave,
                // as openpty() and sudo's use_pty do.
                (
                    "tiocgptpeer_smoke",
                    narf_verification::NARF_TIOCGPTPEER_SMOKE_ELF,
                ),
                (
                    "tiocgptpeer_glibc",
                    narf_verification::NARF_TIOCGPTPEER_SMOKE_GLIBC_ELF,
                ),
                // A pty slave's owner and mode can be changed (sudo's
                // get_pty chowns the slave it just opened).
                (
                    "pts_chown_smoke",
                    narf_verification::NARF_PTS_CHOWN_SMOKE_ELF,
                ),
                (
                    "pts_chown_glibc",
                    narf_verification::NARF_PTS_CHOWN_SMOKE_GLIBC_ELF,
                ),
                // A pty between sessions: who has it as controlling terminal,
                // and who hears of a hangup.
                (
                    "pty_session_smoke",
                    narf_verification::NARF_PTY_SESSION_SMOKE_ELF,
                ),
                // devpts mounts are independent instances with their own
                // uid/gid/mode/ptmxmode/max options (Linux 4.7+).
                (
                    "devpts_instances_smoke",
                    narf_verification::NARF_DEVPTS_INSTANCES_SMOKE_ELF,
                ),
                (
                    "devpts_instances_glibc",
                    narf_verification::NARF_DEVPTS_INSTANCES_SMOKE_GLIBC_ELF,
                ),
                // A second mount of a pseudo filesystem on an occupied
                // mountpoint stacks a new mount (tmpfs, devpts).
                (
                    "overmount_pseudo_smoke",
                    narf_verification::NARF_OVERMOUNT_PSEUDO_SMOKE_ELF,
                ),
                (
                    "overmount_pseudo_glibc",
                    narf_verification::NARF_OVERMOUNT_PSEUDO_SMOKE_GLIBC_ELF,
                ),
                // execve of a set-user-ID / set-group-ID binary: the
                // credential transition, AT_SECURE, dumpability, and every
                // guard (nosuid, no_new_privs, chroot), musl + glibc.
                (
                    "setuid_exec_smoke",
                    narf_verification::NARF_SETUID_EXEC_SMOKE_ELF,
                ),
                (
                    "setuid_exec_glibc",
                    narf_verification::NARF_SETUID_EXEC_SMOKE_GLIBC_ELF,
                ),
                // The setsockopt/getsockopt sequences systemd-resolved,
                // avahi-daemon and systemd-userdbd run at startup, plus the
                // Linux errno contract and SO_RCVTIMEO/IP_MULTICAST_LOOP
                // behaviour, musl + glibc.
                (
                    "sockopt_daemon_smoke",
                    narf_verification::NARF_SOCKOPT_DAEMON_SMOKE_ELF,
                ),
                (
                    "sockopt_daemon_glibc",
                    narf_verification::NARF_SOCKOPT_DAEMON_SMOKE_GLIBC_ELF,
                ),
                // `mount -o remount` through libmount's new-API sequence and
                // mount(2) MS_REMOUNT; flags land in mountinfo (systemd-remount-fs).
                ("remount_smoke", narf_verification::NARF_REMOUNT_SMOKE_ELF),
                (
                    "remount_glibc",
                    narf_verification::NARF_REMOUNT_SMOKE_GLIBC_ELF,
                ),
                // systemd-update-utmp's pututxline + updwtmpx syscall
                // sequence, with systemd's errno-after-updwtmpx check.
                ("utmp_smoke", narf_verification::NARF_UTMP_SMOKE_ELF),
                ("utmp_glibc", narf_verification::NARF_UTMP_SMOKE_GLIBC_ELF),
                // tmpfiles' `w!` writes to the THP sysfs knobs.
                ("thp_smoke", narf_verification::NARF_THP_SMOKE_ELF),
                ("thp_glibc", narf_verification::NARF_THP_SMOKE_GLIBC_ELF),
                // systemd-vconsole-setup's VT probe + loadkeys' KD* ioctls.
                ("vconsole_smoke", narf_verification::NARF_VCONSOLE_SMOKE_ELF),
                (
                    "vconsole_glibc",
                    narf_verification::NARF_VCONSOLE_SMOKE_GLIBC_ELF,
                ),
                // tmpfiles' ACL path (/proc/self/fd/N xattrs), default-ACL
                // inheritance and chmod mask sync.
                ("acl_smoke", narf_verification::NARF_ACL_SMOKE_ELF),
                ("acl_glibc", narf_verification::NARF_ACL_SMOKE_GLIBC_ELF),
                (
                    "nice_thread_smoke",
                    narf_verification::NARF_NICE_THREAD_SMOKE_ELF,
                ),
                (
                    "nice_thread_glibc",
                    narf_verification::NARF_NICE_THREAD_SMOKE_GLIBC_ELF,
                ),
                (
                    "setxid_busy_smoke",
                    narf_verification::NARF_SETXID_BUSY_SMOKE_ELF,
                ),
                (
                    "setxid_busy_glibc",
                    narf_verification::NARF_SETXID_BUSY_SMOKE_GLIBC_ELF,
                ),
                // Systemd-style READY=1 datagram: a CPU-1 service wakes the
                // CPU-0 manager's blocking epoll_wait and supplies SCM_CREDENTIALS.
                (
                    "notify_epoll_smp_smoke",
                    narf_verification::NARF_NOTIFY_EPOLL_SMP_SMOKE_ELF,
                ),
                // Linux-compat round 21: keyrings (add_key/request_key/keyctl).
                ("keyring_smoke", narf_verification::NARF_KEYRING_SMOKE_ELF),
                // Linux-compat round 22: inotify real event delivery.
                ("inotify2_smoke", narf_verification::NARF_INOTIFY2_SMOKE_ELF),
                // Linux-compat round 23: fanotify (init/mark + fd events).
                ("fanotify_smoke", narf_verification::NARF_FANOTIFY_SMOKE_ELF),
                // Linux-compat round 24: Landlock path-rule enforcement.
                ("landlock_smoke", narf_verification::NARF_LANDLOCK_SMOKE_ELF),
                // Linux-compat round 25: generic LSM self-attr syscalls.
                ("lsm_smoke", narf_verification::NARF_LSM_SMOKE_ELF),
                // vDSO: real fast-path linux-vdso.so.1 (clock_gettime).
                ("vdso_smoke", narf_verification::NARF_VDSO_SMOKE_ELF),
                // New mount API round 1: file handles.
                ("fhandle_smoke", narf_verification::NARF_FHANDLE_SMOKE_ELF),
                // New mount API round 2: fsopen/fsconfig/fsmount/move_mount.
                ("mountapi_smoke", narf_verification::NARF_MOUNTAPI_SMOKE_ELF),
                // Job control + termios: pty termios round-trip + SIGTTIN.
                ("jobctl_smoke", narf_verification::NARF_JOBCTL_SMOKE_ELF),
                // Job control stop/resume: SIGSTOP stop + SIGCONT resume,
                // observed through wait4 WUNTRACED/WCONTINUED.
                ("jobctl2_smoke", narf_verification::NARF_JOBCTL2_SMOKE_ELF),
                // Filesystem navigation: chdir + getcwd + opendir/getdents64
                // (directory fds) — what makes `cd` and `ls` work.
                ("navfs_smoke", narf_verification::NARF_NAVFS_SMOKE_ELF),
                // OCI container: minimal runtime that reads the /oci
                // bundle, unshares namespaces, chroots into the bundle
                // rootfs, and execs the contained entrypoint.
                ("oci_smoke", narf_verification::NARF_OCI_SMOKE_ELF),
                // Off-box network serving: TCP echo server bound to
                // 0.0.0.0, reached from the host via QEMU hostfwd.
                ("netserve_smoke", narf_verification::NARF_NETSERVE_SMOKE_ELF),
                // Unmodified redis-server (7.2.x, musl) — a real server
                // daemon, run off-box via the qemu-net + hostfwd harness.
                ("redis-server", narf_verification::NARF_REDIS_SERVER_ELF),
                // Pipe blocking-read + EOF on writer exit (fd teardown on
                // exit) — the mechanism behind shell `$(...)` substitution.
                ("pipeof_smoke", narf_verification::NARF_PIPEOF_SMOKE_ELF),
                // Relative-path *at resolution: mkdir/rename/symlink/unlink/
                // rmdir against the cwd — `mkdir foo`/`mv a b`/`rm foo` work.
                ("relpaths_smoke", narf_verification::NARF_RELPATHS_SMOKE_ELF),
                // Console is a tty: isatty + cooked tcgetattr + tcsetattr
                // round-trip, so an interactive shell line-edits + prompts.
                (
                    "consoletty_smoke",
                    narf_verification::NARF_CONSOLETTY_SMOKE_ELF,
                ),
                // (a) Preemptive SIGALRM: alarm()/setitimer fires on a
                // CPU-bound task that never parks (raised from the timer
                // ISR, delivered on the IRQ return to user).
                (
                    "alarmloop_smoke",
                    narf_verification::NARF_ALARMLOOP_SMOKE_ELF,
                ),
                // Blocking FIFO open is signal-interruptible (-EINTR), and
                // the writer/reader rendezvous still completes when the
                // peer is present.
                (
                    "fifoeintr_smoke",
                    narf_verification::NARF_FIFOEINTR_SMOKE_ELF,
                ),
                // CPU itimers: SIGPROF/SIGVTALRM fire preemptively into a
                // CPU-bound spin once enough CPU time is consumed.
                ("profloop_smoke", narf_verification::NARF_PROFLOOP_SMOKE_ELF),
                // (b) Preemptive scheduling: a CPU-bound child is time-
                // sliced so the parent's timed sleep returns on time.
                (
                    "preemptsched_smoke",
                    narf_verification::NARF_PREEMPTSCHED_SMOKE_ELF,
                ),
                (
                    "fpu_preempt_smoke",
                    narf_verification::NARF_FPU_PREEMPT_SMOKE_ELF,
                ),
                (
                    "fpu_zmm_preempt_smoke",
                    narf_verification::NARF_FPU_ZMM_PREEMPT_SMOKE_ELF,
                ),
                // procfs breadth: /proc/stat + fuller /proc/<pid>/status.
                ("procfs2_smoke", narf_verification::NARF_PROCFS2_SMOKE_ELF),
                // NUMA sysfs: /sys/devices/system/node/{online,nodeN/distance,meminfo}.
                ("numa_smoke", narf_verification::NARF_NUMA_SMOKE_ELF),
                // multi-DSO dynamic linking: main -> libb -> liba -> libc.
                ("dso_smoke", narf_verification::NARF_DSO_SMOKE_ELF),
                // per-DSO TLS: thread-locals in a shared library (libtls).
                ("tls_smoke", narf_verification::NARF_TLS_SMOKE_ELF),
                // Wave-79: BusyBox static, built at workspace
                // build time by `verification/busybox/build.rs`.
                // Empty slice when the host lacked musl-gcc — the
                // resulting zero-byte /bin/busybox file is harmless
                // (exec fails on an empty ELF) and the demo just
                // doesn't work until musl is installed.
                ("busybox", narf_verification::NARF_BUSYBOX),
            ],
        );
        let count = fs.file_count();
        let _ = registry().mount(&auth, "/bin", fs);
        let _ = writeln!(
            console::Writer,
            "  boot-init: mounted /bin (memfs) with {} coreutils",
            count,
        );

        // /etc/passwd + /etc/shadow — getty's credential store. passwd is
        // the 7-field record with `x` in field 2 (password is shadowed);
        // shadow holds the salted SHA-256 hash `$n1$<salt>$<hexhash>` of the
        // password (user `root`, password `narf`; salt `n4rf`). No plaintext
        // on disk. NARF has no crypt(3) and a capability-based authority
        // model (uids are cosmetic), so this gates the login flow rather than
        // enforcing a security boundary. The hash is verified by login-core
        // (host-unit-tested); regenerate it there if you change the password.
        const ETC_PASSWD: &[u8] = b"root:x:0:0:root:/root:/bin/shell\n";
        const ETC_SHADOW: &[u8] =
            b"root:$n1$n4rf$366fcdb3a40735e32d92d92d11fe1b9593d98d7e7546262e66cfeb72bd07ddec:0:0:99999:7:::\n";
        // /etc/os-release — the freedesktop os-release(5) identity file.
        // systemd (booting as PID 1) reads it at startup to name the OS in
        // its logs; a missing file makes `read_os_release_at` fail. VERSION_ID
        // tracks the kernel's `uname -r` release (sys_uname reports 7.0.0-narf).
        // Linux convention makes /etc/os-release a symlink to
        // ../usr/lib/os-release; NARF has no symlink-across-mount support here,
        // so it's a plain file at /etc/os-release and mirrored at
        // /usr/lib/os-release (below) for readers that consult that path.
        const ETC_OS_RELEASE: &[u8] = b"NAME=\"NARF\"\n\
PRETTY_NAME=\"NARF 7.0.0-narf\"\n\
ID=narf\n\
VERSION_ID=7.0.0\n\
VERSION=\"7.0.0-narf\"\n\
ANSI_COLOR=\"0;36\"\n\
HOME_URL=\"https://github.com/dhodges-daniel/narf\"\n\
BUG_REPORT_URL=\"https://github.com/dhodges-daniel/narf/issues\"\n";
        let etc_fs = MemFs::with_seeds(
            "etc",
            &[
                ("passwd", ETC_PASSWD),
                ("shadow", ETC_SHADOW),
                ("os-release", ETC_OS_RELEASE),
            ],
        );
        // DAC: /etc/shadow holds password hashes and must be a real
        // root-only secret — 0600 owned by (0, 0). getty reads it as
        // uid 0 at boot (it setsid's but never setuid's before the
        // read), so the owner-rw bits suffice for it; any process that
        // has dropped privilege is now denied by posix_access_ok. passwd
        // stays world-readable 0o666 (the default).
        if !etc_fs.set_file_perms_owner("shadow", 0o600, 0, 0) {
            let _ = writeln!(
                console::Writer,
                "  boot-init: WARNING failed to tighten /etc/shadow perms"
            );
        }
        let _ = registry().mount(&auth, "/etc", etc_fs);
        let _ = writeln!(
            console::Writer,
            "  boot-init: mounted /etc (memfs) with passwd + shadow + os-release"
        );

        // /usr/lib/os-release — the canonical location os-release(5) lives at
        // on a stock Linux (with /etc/os-release a symlink to it). systemd and
        // other readers fall back to this path, so mirror the same content
        // here as a real file.
        let usrlib_fs = MemFs::with_seeds("usrlib", &[("os-release", ETC_OS_RELEASE)]);
        let _ = registry().mount(&auth, "/usr/lib", usrlib_fs);
        let _ = writeln!(
            console::Writer,
            "  boot-init: mounted /usr/lib (memfs) with os-release"
        );

        // Wave-78 follow-up 3: /lib MemFs carrying the ld-musl
        // interpreter. NARF_LD_MUSL is empty (0 bytes) when the
        // host build didn't have musl installed — in that case
        // skip the mount so the loader's PT_INTERP lookup falls
        // through to its existing error path instead of seeding
        // /lib/ with a zero-byte file the user might try to exec.
        if !narf_verification::NARF_LD_MUSL.is_empty() {
            // ld-musl plus the multi-DSO test libraries (empty placeholders
            // when musl-gcc was absent at build time). liba/libb let
            // dso_smoke exercise a real DT_NEEDED chain (main → libb → liba
            // → libc), loaded by ld-musl via file-backed mmap.
            let lib_fs = MemFs::with_programs(
                "lib",
                &[
                    ("ld-musl-x86_64.so.1", narf_verification::NARF_LD_MUSL),
                    ("liba.so", narf_verification::NARF_LIBA_SO),
                    ("libb.so", narf_verification::NARF_LIBB_SO),
                    ("libtls.so", narf_verification::NARF_LIBTLS_SO),
                ],
            );
            let lib_count = lib_fs.file_count();
            let _ = registry().mount(&auth, "/lib", lib_fs);
            let _ = writeln!(
                console::Writer,
                "  boot-init: mounted /lib (memfs) with {} interpreter ({} bytes)",
                lib_count,
                narf_verification::NARF_LD_MUSL.len(),
            );
        } else {
            let _ = writeln!(
                console::Writer,
                "  boot-init: /lib mount skipped (no ld-musl at build time; \
                 dynamic-linked binaries will fail to exec)"
            );
        }

        // ── OCI container bundle ────────────────────────────────────
        // Seed a minimal OCI bundle at /oci so the `oci_smoke` runtime
        // has a real bundle to launch: a `config.json` runtime-spec
        // subset (hostname / root.path / namespaces / process), plus a
        // `rootfs/` holding the static entrypoint at /oci/rootfs/init
        // and the container's own /etc/os-release. Three nested MemFs
        // mounts — the registry's longest-prefix resolver routes
        // /oci/config.json, /oci/rootfs/init and /oci/rootfs/etc/os-release
        // to the right mount, and after the runtime chroots to
        // /oci/rootfs the entrypoint's "/init" + "/etc/os-release"
        // resolve under it. Only seeded when the entrypoint was actually
        // built (musl-gcc present); an empty placeholder would just fail
        // to exec, so we skip it like the /lib mount above.
        if !narf_verification::NARF_OCI_SMOKE_ELF.is_empty() {
            const OCI_CONFIG_JSON: &[u8] = br#"{
  "ociVersion": "1.0.2",
  "hostname": "narfbox",
  "root": { "path": "/oci/rootfs", "readonly": false },
  "process": {
    "cwd": "/",
    "args": ["/init", "--contained"],
    "env": ["PATH=/bin", "OCI_CONTAINER=1"]
  },
  "linux": {
    "namespaces": [
      { "type": "pid" },
      { "type": "uts" },
      { "type": "ipc" },
      { "type": "mount" },
      { "type": "network" }
    ]
  }
}
"#;
            const OCI_OS_RELEASE: &[u8] =
                b"NAME=\"NARF-Container\"\nID=narf-container\nPRETTY_NAME=\"NARF OCI Container\"\n";
            let oci_fs = MemFs::with_seeds("oci", &[("config.json", OCI_CONFIG_JSON)]);
            let _ = registry().mount(&auth, "/oci", oci_fs);
            let rootfs = MemFs::with_programs(
                "ocirootfs",
                &[("init", narf_verification::NARF_OCI_SMOKE_ELF)],
            );
            let _ = registry().mount(&auth, "/oci/rootfs", rootfs);
            let etc = MemFs::with_seeds("ocietc", &[("os-release", OCI_OS_RELEASE)]);
            let _ = registry().mount(&auth, "/oci/rootfs/etc", etc);
            // The entrypoint is a dynamic-PIE musl binary, so the bundle
            // rootfs carries its own copy of the loader at
            // /oci/rootfs/lib/ld-musl-x86_64.so.1. The execve loader
            // resolves PT_INTERP under the container's chroot (see
            // process.rs), so the contained process loads *this* loader,
            // not the host's /lib — the container is self-contained.
            if !narf_verification::NARF_LD_MUSL.is_empty() {
                let lib = MemFs::with_programs(
                    "ocilib",
                    &[("ld-musl-x86_64.so.1", narf_verification::NARF_LD_MUSL)],
                );
                let _ = registry().mount(&auth, "/oci/rootfs/lib", lib);
            }
            let _ = writeln!(
                console::Writer,
                "  boot-init: seeded OCI bundle at /oci ({} byte entrypoint)",
                narf_verification::NARF_OCI_SMOKE_ELF.len(),
            );
        }
    }

    if let Some(init) = narf_boot::args().distro_init() {
        use narf_boot::args::DistroInit;
        const PATH: &str = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

        match init {
            DistroInit::Installed => {
                spawn_rooted_pid1("init", "/mnt/sbin/init", "/mnt", &["init"], &[PATH]);
            }
            DistroInit::OpenRc => {
                spawn_rooted_pid1(
                    "openrc-init",
                    "/mnt/sbin/openrc-init",
                    "/mnt",
                    &["openrc-init"],
                    &[PATH],
                );
            }
            DistroInit::Systemd => {
                // Container-mode systemd reads ConditionKernelCommandLine from
                // PID 1's argv. Give it the actual command line for unit selection.
                let cmdline = alloc::format!("SYSTEMD_PROC_CMDLINE={}", narf_boot::cmdline());
                let env = [PATH, cmdline.as_str(), "container=narf"];
                let env = if narf_block::disk_policy::policy().is_root_policy() {
                    &env[..2]
                } else {
                    &env[..]
                };
                let path = "/mnt/usr/lib/systemd/systemd";
                if narf_userspace::process::resolve_exec_file(path).is_none() {
                    let _ = writeln!(
                        console::Writer,
                        "  boot-init: init=/usr/lib/systemd/systemd requested but {path} is unavailable"
                    );
                } else {
                    spawn_rooted_pid1("systemd", path, "/mnt", &["systemd"], env);
                }
            }
        }
        return;
    }

    // Generic `init=<path>` (Linux parity): exec that path as PID 1
    // from the root filesystem — the initramfs mounted at `/`, or a
    // mounted root — with the cmdline's init argv after it
    // (`init=/bin/busybox -- sh /uname.sh` is the kexec-guest
    // uname test). The distro paths above keep their /mnt-rooted
    // launch; any other absolute path lands here instead of being
    // silently ignored.
    if let Some(path) = narf_boot::args().init_path() {
        const PATH: &str = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
        let mut argv: alloc::vec::Vec<&str> = alloc::vec![path];
        // Bare kernel flags before `--` are consumed by the kernel,
        // not init argv (Linux subtracts its own params); everything
        // after `--` passes verbatim.
        argv.extend(narf_boot::args().init_argv().filter(|tok| {
            !matches!(
                *tok,
                "quiet" | "debug" | "nosmp" | "no_redis" | "safe_mode" | "stop_at"
            )
        }));
        if narf_userspace::process::resolve_exec_file(path).is_none() {
            let _ = writeln!(
                console::Writer,
                "  boot-init: init={path} requested but {path} is unavailable"
            );
        } else {
            spawn_rooted_pid1("init", path, "/", &argv, &[PATH]);
            return;
        }
    }

    spawn_one("init", baked_init);
    // Spawn getty in place of the shell: it sets up a login session
    // (setsid → controlling tty → foreground pgrp) and then execs
    // `/bin/shell`, so the shell runs with real job control. `baked_shell`
    // is seeded at `/bin/shell` (above) for getty's execve.
    let _ = baked_shell;
    spawn_one("getty", narf_verification::NARF_GETTY_ELF);

    // Off-box network serving smoke (opt-in `qemu-net`): auto-spawn the
    // TCP echo server alongside getty. The kernel statically configured
    // the virtio NIC with the SLIRP lease (cross_crate_init), and QEMU forwards a
    // host port to guest :7777, so the host-side `cargo narf smoke net-smoke`
    // harness can connect and round-trip without driving the console.
    #[cfg(feature = "qemu-net")]
    {
        if !narf_verification::NARF_NETSERVE_SMOKE_ELF.is_empty() {
            spawn_one("netserve", narf_verification::NARF_NETSERVE_SMOKE_ELF);
        }
        // Unmodified redis-server, bound off-box on 0.0.0.0:6379. Args
        // skip IPv6 + RDB/AOF persistence so it serves from RAM only; the
        // host-side `cargo narf smoke redis-smoke` harness then does SET/GET
        // over the hostfwd port. Suppressed under `mt-echo`, which
        // dedicates the box to the multithreaded benchmark workload — and
        // under the `no_redis` cmdline flag, which `cargo narf smoke net-smoke`
        // sets so redis's heavy startup can't starve netserve's RX path on
        // a single CI vcpu past the host deadline (the net-smoke flake).
        #[cfg(not(feature = "mt-echo"))]
        if !narf_boot::args().has_flag("no_redis")
            && !narf_verification::NARF_REDIS_SERVER_ELF.is_empty()
        {
            spawn_one_argv(
                "redis-server",
                narf_verification::NARF_REDIS_SERVER_ELF,
                &[
                    "redis-server",
                    "--bind",
                    "0.0.0.0",
                    "--protected-mode",
                    "no",
                    "--save",
                    "",
                    "--appendonly",
                    "no",
                ],
            );
        }
        // mt-echo: multithreaded SO_REUSEPORT echo server — the
        // multi-queue/RSS benchmark workload. One listener (== one kernel
        // Listen TCB) per worker thread on 0.0.0.0:7000; the stack steers
        // distinct flows to distinct workers (add_to_listener_accept_queue)
        // so RX is consumed in parallel across cores. Thread count from
        // the kernel cmdline `mt_echo_threads=N` (default = CPU count) so
        // the harness can sweep it without rebuilding the kernel.
        #[cfg(feature = "mt-echo")]
        if !narf_verification::NARF_MT_ECHO_ELF.is_empty() {
            let n = narf_boot::args()
                .parse_value::<usize>("mt_echo_threads")
                .unwrap_or(0);
            let threads = if n == 0 {
                (narf_lib::smp::cpu_count() as usize).max(1)
            } else {
                n
            };
            let threads_str = alloc::format!("{threads}");
            spawn_one_argv(
                "mt-echo",
                narf_verification::NARF_MT_ECHO_ELF,
                &["mt-echo", "7000", &threads_str],
            );
        }
    }
}

/// aarch64 boot-init stub.
///
/// All the underlying primitives are now in place — `AddressSpace::activate`
/// issues the architected `MSR TTBR0_EL1` sequence,
/// `narf_arch::aarch64::user_mode::{enter_user_mode, enter_user_mode_resume}`
/// drop into EL0 via `eret`, the EL1 vector table routes synchronous /
/// IRQ / data-abort traps back through `frame::aarch64::trap`, and
/// `UserTaskFuture` polls the EL0↔EL1 round-trip. What's missing is
/// the plumbing wiring `userspace::loader::load_user_process_with` to
/// the aarch64 init/shell ELFs (the loader's PT_LOAD segment-walker is
/// arch-neutral, but the init/shell crates currently link against the
/// x86_64 testbin layout). Until that ELF-side work lands the boot-init
/// path stays a no-op so `cargo narf run run --arch=aarch64
/// --features boot-init` still links and boots the kernel proper.
#[cfg(all(feature = "boot-init", not(target_arch = "x86_64")))]
#[allow(dead_code)] // TODO(narf): aarch64 boot-init stub; its caller is cfg'd out under kernel-test
fn boot_userspace_init() {
    use core::fmt::Write as _;
    let _ = writeln!(
        console::Writer,
        "  boot-init: aarch64 ELF wiring pending (kernel EL0 path is live)"
    );
}

#[panic_handler]
fn panic(info: &PanicInfo<'_>) -> ! {
    console::panic_sink(info)
}
