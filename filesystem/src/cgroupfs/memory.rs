// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `memory` controller — memory accounting + limits.
//!
//! Real charge/uncharge accounting wired to the page/frame allocator
//! (`narf-memory`) through hooks this module installs the first time a
//! `memory` cgroup state is created. User pages — anonymous memory, page
//! cache a task brings in, tmpfs/shmem — are charged to the allocating task's
//! cgroup chain; the allocator records the cgroup's `MemcgId` on the frame and
//! the frame's final free uncharges that cgroup, whoever frees it. The kernel's
//! allocators charge nothing by themselves (Linux charges kernel memory only
//! with `__GFP_ACCOUNT`): an object that a task has the kernel make is charged
//! by its owner (`narf_memory::kmem`).
//!
//! # What is enforced vs accounting-only
//!
//! * **`memory.max` — ENFORCED for user memory.** A charge that would push
//!   any level over its `memory.max` bumps that level's `max` event and is
//!   refused. For a user page kswapd then reclaims from that cgroup and those
//!   below it, and the faulting task waits for that and retries. Only when
//!   nothing can be reclaimed is a memory-cgroup OOM queued, run by the OOM
//!   reaper with no lock held, which kills a process of the cgroup's subtree
//!   (or the task whose charge was refused) and bumps `oom`/`oom_kill`. A
//!   copy-on-write break is force-charged. Writing a `memory.max` below the
//!   usage reclaims, then kills, before the write returns.
//! * **`memory.high` — reclaim trigger.** A charge that pushes a level over
//!   `high` is made, bumps the `high` event counter and has kswapd reclaim
//!   from the cgroup; the faulting task waits for one cycle of that. Writing
//!   `memory.high` reclaims before the write returns.
//! * **`memory.reclaim`** reclaims in the writer's context.
//!
//! ## Reclaim scope + limitations
//!
//! `narf_memory::memcg` has the engine. Each cgroup has lists of its pages for each
//! node, in the order of their last use (`narf_memory::lru`), and reclaim takes from the
//! old end of those of the cgroup and of the ones below it: anonymous and shared memory,
//! which goes to swap, and the pages of files. When a cgroup is removed, its pages go to
//! the lists of its parent.
//! LINUX-GAP: a cgroup over `memory.high` or `memory.swap.high` is not
//! throttled further when reclaim does not help.
//! * **`memory.current` / `memory.peak` — REAL.** Live charged-byte
//!   totals, summed from actual frame allocations attributed to the
//!   cgroup's tasks (no fabricated numbers).
//! * **`memory.min` / `memory.low` — reclaim protection.** What of it a
//!   cgroup has is as much as those above it have for it: siblings that use
//!   more protection than the one above them has get it in proportion
//!   (`mm/page_counter.c`, `effective_protection`), and with
//!   `memory_recursiveprot` what they do not claim goes to all of them.
//!   Reclaim for a cgroup above, or for the whole machine, takes
//!   nothing from a cgroup within its `min`, and from one within its `low`
//!   only when no other has anything left to give (`narf_memory::vmscan`).
//! * **`memory.stat` / `memory.numa_stat` — REAL page split.** The frame
//!   records what kind of user page it is beside its cgroup id: anonymous
//!   memory (`anon`), page cache (`file`) or tmpfs/shared-anonymous memory
//!   (`file` and `shmem`, as in Linux), counted per NUMA node and moved with
//!   a page that migrates between nodes. `kernel` is what else is charged
//!   (what `narf_memory::kmem` is asked to charge), and `sock` what the buffers of sockets hold (`narf_memory::SockMemcg`).
//!   The lists that reclaim takes pages from (`inactive_anon` to `unevictable`) are
//!   those of `narf_memory::lru`, and a page counts there once it left the batch of
//!   its CPU. Per node and cgroup count too the pages of files that a program has mapped, that are dirty, and
//!   that are being written (`file_mapped`, `file_dirty`, `file_writeback`).
//!   The locked ones are `unevictable`, beside shared memory without swap.
//!   Keys of what NARF does not have (those of zswap) read `0`, in Linux's order. The pages that reclaim looks at (`pgscan`) and
//!   takes (`pgsteal`) count in the cgroup they are charged to and its
//!   ancestors, by who reclaims: kswapd, a task that needs the memory or
//!   lowers a limit (`direct`), or `memory.reclaim` (`proactive`). So do those
//!   that become active or inactive (`pgactivate`, `pgdeactivate`, `pgrefill`),
//!   that come back after reclaim took them (`workingset_*`), that go to
//!   swap and come from there (`pswpout`, `pswpin`), and that a program gives
//!   up with `MADV_FREE` and reclaim takes then (`pglazyfree`, `pglazyfreed`).
//!   Page faults (`pgfault`, `pgmajfault`) count for the cgroup of the process.
//! * **`memory.events` / `memory.events.local` — Linux split.** An event
//!   counts in `.local` of the cgroup it happened in and in `memory.events`
//!   of that cgroup and every ancestor (`memcg_memory_event`). `oom_kill`
//!   counts on the victim's own cgroup. `low` counts how often reclaim
//!   took pages that `memory.low` would protect; `oom_group_kill` counts
//!   group kills under `memory.oom.group=1`, which the memcg
//!   OOM hook acts on by queueing every member for the reaper.
//! * **`memory.swap.*` — REAL.** A page that is swapped out counts in
//!   `memory.swap.current` of the cgroup it was charged to and of its
//!   ancestors until its slot is freed; read back, it is charged to that
//!   cgroup again. A page that would exceed `memory.swap.max` stays in memory
//!   and counts as `max` and `fail` in `memory.swap.events`. Going over
//!   `memory.swap.high` counts as `high` and has no other effect.
//! * **zswap — accounting-only zero.** No swap area is put behind
//!   `narf_memory::zswap`, so `memory.zswap.current` stays `0` and
//!   `memory.zswap.max` stores its limit without effect. (They are present so
//!   systemd and container runtimes can read the knobs back rather than
//!   seeing ENOENT.)
//! * **`memory.peak` — not resettable.** Linux 6.12 lets a writer reset the
//!   peak for its own open file; cgroupfs files keep no per-open state, so
//!   the file stays read-only.
//!
//! Linux ref: `mm/memcontrol.c`,
//! `Documentation/admin-guide/cgroup-v2.rst` §"Memory".

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::any::Any;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use narf_lib::tcb_arena::TcbVec;
use narf_lib::tcb_arena::{TcbArc, TcbWeak};

use narf_lib::sync::IrqSafeSpinLock;
use narf_memory::frame::MAX_NUMA_NODES;
use narf_memory::kmem::KernelItem;
use narf_memory::lru::Lru;
use narf_memory::memcg::{FileUse, MemcgOps, MemcgUsage, MAX_RECLAIM_RETRIES};
use narf_memory::vmstat::VmEvent;
use narf_memory::MemcgPageKind;

use super::controller::{Controller, ControllerState};
use super::{memory_notify, root_flags, Css, CssRef};
use crate::killable::SignalWatch;
use crate::FsError;

const FILES: &[&str] = &[
    "memory.current",
    "memory.peak",
    "memory.min",
    "memory.low",
    "memory.high",
    "memory.max",
    "memory.events",
    "memory.events.local",
    "memory.stat",
    "memory.numa_stat",
    "memory.oom.group",
    "memory.reclaim",
    "memory.swap.current",
    "memory.swap.high",
    "memory.swap.max",
    "memory.swap.peak",
    "memory.swap.events",
    "memory.zswap.current",
    "memory.zswap.max",
    "memory.zswap.writeback",
];

/// `memory.stat` keys after `shmem` that NARF does not track per cgroup (Linux
/// `memory_stats[]`).
const STAT_ZERO_MID: &[&str] = &["zswap", "zswapped", "zswap_incomp"];

/// What is done with the pages of files, and what the swap cache has
/// ([`MemoryState::file_uses`]), in the order of [`FileUse`], for `memory.stat` and
/// `memory.numa_stat`.
const FILE_USES: [&str; 4] = ["file_mapped", "file_dirty", "file_writeback", "swapcached"];
/// [`FileUse`] has one more, which has no row of its own: pages of the swap cache that
/// nobody has mapped are not `anon` (`NR_ANON_MAPPED`).
const FILE_USES_COUNTED: usize = FileUse::ShmemStays as usize + 1;

/// Memory of the kernel ([`MemoryState::kernel`]), in the order of [`KernelItem`].
const KERNEL_ROWS: [&str; KernelItem::COUNT] = [
    "kernel_stack",
    "pagetables",
    "sec_pagetables",
    "percpu",
    "vmalloc",
    "slab_reclaimable",
    "slab_unreclaimable",
];

/// The keys of the lists of pages, in the order of `enum lru_list`.
const LISTS: [(&str, Lru); 5] = [
    ("inactive_anon", Lru::InactiveAnon),
    ("active_anon", Lru::ActiveAnon),
    ("inactive_file", Lru::InactiveFile),
    ("active_file", Lru::ActiveFile),
    ("unevictable", Lru::Unevictable),
];

/// The keys after these, before the LRU lists. There is no huge page of a program.
const NO_SUCH_PAGES: &[&str] = &["anon_thp", "file_thp", "shmem_thp"];

/// A counter of what happened to pages: its key, and the event that counts there. `None`
/// is not tracked.
type EventRow = (&'static str, Option<VmEvent>);

/// The rest of `memory_stats[]`, which counts by node, for `memory.stat` and
/// `memory.numa_stat`. All count pages and not bytes (`memcg_page_state_output_unit`).
const NODE_EVENTS: [EventRow; 21] = [
    (
        "workingset_refault_anon",
        Some(VmEvent::WorkingsetRefaultAnon),
    ),
    (
        "workingset_refault_file",
        Some(VmEvent::WorkingsetRefaultFile),
    ),
    (
        "workingset_activate_anon",
        Some(VmEvent::WorkingsetActivateAnon),
    ),
    (
        "workingset_activate_file",
        Some(VmEvent::WorkingsetActivateFile),
    ),
    (
        "workingset_restore_anon",
        Some(VmEvent::WorkingsetRestoreAnon),
    ),
    (
        "workingset_restore_file",
        Some(VmEvent::WorkingsetRestoreFile),
    ),
    ("workingset_nodereclaim", None),
    ("pgdemote_kswapd", None),
    ("pgdemote_direct", None),
    ("pgdemote_khugepaged", None),
    ("pgdemote_proactive", None),
    ("pgsteal_kswapd", Some(VmEvent::PgstealKswapd)),
    ("pgsteal_direct", Some(VmEvent::PgstealDirect)),
    ("pgsteal_khugepaged", None),
    ("pgsteal_proactive", Some(VmEvent::PgstealProactive)),
    ("pgscan_kswapd", Some(VmEvent::PgscanKswapd)),
    ("pgscan_direct", Some(VmEvent::PgscanDirect)),
    ("pgscan_khugepaged", None),
    ("pgscan_proactive", Some(VmEvent::PgscanProactive)),
    ("pgrefill", Some(VmEvent::Pgrefill)),
    ("pgpromote_success", None),
];

/// `memcg_vm_event_stat`, which ends `memory.stat`.
const VM_EVENTS: [EventRow; 20] = [
    ("pswpin", Some(VmEvent::Pswpin)),
    ("pswpout", Some(VmEvent::Pswpout)),
    ("pgfault", Some(VmEvent::Pgfault)),
    ("pgmajfault", Some(VmEvent::Pgmajfault)),
    ("pgactivate", Some(VmEvent::Pgactivate)),
    ("pgdeactivate", Some(VmEvent::Pgdeactivate)),
    ("pglazyfree", Some(VmEvent::Pglazyfree)),
    ("pglazyfreed", Some(VmEvent::Pglazyfreed)),
    ("swpin_zero", None),
    ("swpout_zero", None),
    ("zswpin", None),
    ("zswpout", None),
    ("zswpwb", None),
    ("thp_fault_alloc", None),
    ("thp_collapse_alloc", None),
    ("thp_swpout", None),
    ("thp_swpout_fallback", None),
    ("numa_pages_migrated", None),
    ("numa_pte_updates", None),
    ("numa_hint_faults", None),
];

/// Guards the one-time install of the allocator charge hook. Set the
/// first time any `memory` cgroup state is created (`new_state`), so no
/// external boot wiring is required.
static HOOK_INSTALLED: AtomicBool = AtomicBool::new(false);

// Charge-hook recursion is local to the CPU executing the allocator. A
// process on another CPU must still be accounted while this CPU is walking
// its cgroup chain. The old single AtomicBool made every concurrent charge a
// false "recursive" entry and silently let it through unaccounted.
static IN_CHARGE: [AtomicBool; narf_lib::percpu::MAX_CPUS] =
    [const { AtomicBool::new(false) }; narf_lib::percpu::MAX_CPUS];

// Cgroup membership bookkeeping is kernel metadata, and mutating its
// BTreeMap can itself allocate or free a slab page. The allocator charge hook
// resolves membership through that same map, so charging while its lock is
// held would recursively acquire the lock with IRQs disabled. This per-CPU
// nesting count lets the narrow mutation helper in the parent module suppress
// only those metadata charges. Its guard is entered after the IRQ-safe map
// lock is acquired, so the CPU cannot migrate before it is dropped.
static BYPASS_CHARGE: [AtomicUsize; narf_lib::percpu::MAX_CPUS] =
    [const { AtomicUsize::new(0) }; narf_lib::percpu::MAX_CPUS];

/// Bound one memcg pressure publication to 16 MiB of base pages. Requests
/// coalesce by maximum in `narf-memory`, so a burst cannot accumulate an
/// unbounded kswapd debt.
const BACKGROUND_RECLAIM_MAX_PAGES: usize = 4096;

/// How many milliseconds apart a `memory.max` write looks whether the process
/// it had killed has gone.
const OOM_PAUSE_MS: u64 = 10;
/// How long a cgroup's OOM killer waits for its victim to exit before it takes
/// another process. Linux gives up on a victim after the OOM reaper has tried
/// for a second (`MAX_OOM_REAP_RETRIES`); here nothing is freed before the exit.
const OOM_VICTIM_NS: u64 = 2_000_000_000;

pub(super) struct ChargeBypassGuard {
    cpu: usize,
}

impl Drop for ChargeBypassGuard {
    fn drop(&mut self) {
        let previous = BYPASS_CHARGE[self.cpu].fetch_sub(1, Ordering::Release);
        debug_assert!(previous != 0, "unbalanced cgroup charge bypass");
    }
}

pub(super) fn bypass_charge() -> ChargeBypassGuard {
    let cpu = narf_lib::percpu::current_cpu();
    BYPASS_CHARGE[cpu].fetch_add(1, Ordering::AcqRel);
    ChargeBypassGuard { cpu }
}

fn charge_hook(pid: u64, delta_bytes: i64) -> bool {
    let cpu = narf_lib::percpu::current_cpu();
    if BYPASS_CHARGE[cpu].load(Ordering::Acquire) != 0 {
        return true;
    }
    if IN_CHARGE[cpu].swap(true, Ordering::AcqRel) {
        return true;
    }
    struct Guard(usize);
    impl Drop for Guard {
        fn drop(&mut self) {
            IN_CHARGE[self.0].store(false, Ordering::Release);
        }
    }
    let _guard = Guard(cpu);

    if delta_bytes < 0 {
        let amount = delta_bytes.unsigned_abs();
        // Final-owner frame return can run from allocator teardown, so this
        // branch must not allocate or it recursively re-enters GlobalAlloc.
        // Walk only an existing membership chain (no
        // allocating root fallback), clone one already-owned Arc at a time,
        // and perform the atomic uncharge inline. An exited/unplaced pid is a
        // documented best-effort miss, not a reason to construct cgroup state.
        super::with_existing_chain_states(pid, "memory", |s| {
            if let Some(m) = s.as_any().downcast_ref::<MemoryState>() {
                m.uncharge(amount);
            }
        });
        return true;
    }

    if delta_bytes == 0 {
        return true;
    }

    struct ChargeLevel {
        state: TcbArc<dyn ControllerState>,
        reserved_current: u64,
    }

    // Collect the hierarchy once, then reserve each level with a CAS. If an
    // ancestor rejects the charge, roll back every descendant already
    // reserved. This is the page_counter_try_charge shape: concurrent callers
    // cannot both pass a detached load/check and overrun memory.max.
    let mut states: Vec<ChargeLevel> = Vec::new();
    super::with_chain_states(pid, "memory", |state| {
        states.push(ChargeLevel {
            state: state.clone(),
            reserved_current: 0,
        });
    });

    let amount = delta_bytes as u64;

    for index in 0..states.len() {
        let Some(m) = states[index].state.as_any().downcast_ref::<MemoryState>() else {
            continue;
        };
        match m.try_reserve_charge(amount) {
            Ok(now) => states[index].reserved_current = now,
            Err(deficit) => {
                for reserved in &states[..index] {
                    if reserved.reserved_current == 0 {
                        continue;
                    }
                    if let Some(previous) = reserved.state.as_any().downcast_ref::<MemoryState>() {
                        previous.uncharge(amount);
                    }
                }
                queue_background_reclaim(deficit);
                m.note_max_event();
                return false;
            }
        }
    }

    // All levels are committed now. Only a successful charge may generate
    // memory.high pressure; publishing it before max validation would reclaim
    // unrelated caches for a hypothetical charge that never landed.
    let mut high_deficit = 0u64;
    for level in &states {
        if let Some(m) = level.state.as_any().downcast_ref::<MemoryState>() {
            high_deficit = high_deficit.max(m.finish_reserved_charge(level.reserved_current));
        }
    }
    queue_background_reclaim(high_deficit);
    true
}

/// Publish a capped page target to the local node's kswapd. This is bounded,
/// allocation-free, and does not authorize the global OOM killer.
fn queue_background_reclaim(deficit: u64) {
    if deficit == 0 {
        return;
    }
    let pages = deficit
        .div_ceil(narf_memory::PAGE_SIZE)
        .min(BACKGROUND_RECLAIM_MAX_PAGES as u64) as usize;
    narf_memory::reclaim::request_reclaim(narf_memory::frame::local_node(), pages);
}

/// Test-only seam: drive the chain-walking [`charge_hook`] directly
/// (the allocator normally invokes it via the installed fn-pointer).
/// Lets the cgroupfs tests exercise the re-entrancy guard and the
/// hierarchical `memory.max` reservation over a real cgroup chain without a
/// live frame allocation.
#[doc(hidden)]
pub fn charge_hook_for_test(pid: u64, delta_bytes: i64) -> bool {
    charge_hook(pid, delta_bytes)
}

/// Test-only seam: is a charge currently in progress on this path? Lets
/// a test observe the re-entrancy guard's state to synthesise a nested
/// entry deterministically.
#[doc(hidden)]
pub fn in_charge_for_test() -> bool {
    IN_CHARGE[narf_lib::percpu::current_cpu()].load(Ordering::Acquire)
}

/// Test-only seam: raise/lower the re-entrancy guard so a test can
/// simulate a nested `charge_hook` entry (the real nesting arises when
/// the charge path itself allocates). Returns the previous value.
#[doc(hidden)]
pub fn set_in_charge_for_test(v: bool) -> bool {
    IN_CHARGE[narf_lib::percpu::current_cpu()].swap(v, Ordering::AcqRel)
}

/// Install the allocator charge plumbing exactly once.
///
/// DOCUMENTED LAZY INSTALL: called from `MemoryController::new_state`
/// the first time any `memory` cgroup acquires state, so cgroup memory
/// accounting comes online with no external boot wiring. Two halves:
///
///   * the **charge hook** (this module's [`charge_hook`]) — the
///     allocator calls it on every user-facing frame alloc/free;
///   * the **charge-PID provider** — installed via
///     [`narf_scheduler::install_memory_pid_provider`], which answers
///     "which task is allocating now" from the scheduler's current-task
///     register (the allocator has no per-task context of its own).
///
/// With both installed, `memory.max` enforcement is live end-to-end: a
/// frame allocation by a task whose cgroup chain is at its limit is
/// charged, rejected, and failed back to the caller as ENOMEM.
fn ensure_hook_installed() {
    if HOOK_INSTALLED
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
    {
        init_memcg_ids();
        memory_notify::init();
        narf_memory::install_cgroup_charge_hook(charge_hook);
        narf_memory::install_page_charge_hooks(
            charge_page_hook,
            uncharge_page_hook,
            memcg_oom_hook,
        );
        narf_memory::install_page_stat_hook(page_stat_hook);
        narf_memory::memcg::install_memcg_ops(&MEMCG_OPS);
        narf_scheduler::install_memory_pid_provider();
    }
}

// ── Memory-cgroup ids and per-page charging ──────────────────────────────
//
// Every memory cgroup state gets a `MemcgId` (Linux `mem_cgroup_id`,
// 1..=MEMCG_ID_MAX). The frame allocator records that id on each user page it
// charges, and the page's final free uncharges the id's cgroup and its
// ancestors — never whichever task happens to be running then.
//
// A cgroup that is removed (rmdir, or `memory` disabled in its parent's
// `cgroup.subtree_control`) while pages are still charged to it goes
// offline but keeps its id and counters until its `memory.current` and
// `memory.swap.current` reach 0, so late uncharges land on it and on its
// ancestors exactly as the charges did. Linux reparents the dying cgroup's
// objcg to the parent; the ancestors' counters come out the same either way,
// because a charge is accounted at every level of the chain.

/// Linux `MEM_CGROUP_ID_MAX`.
const MEMCG_ID_MAX: usize = 65535;

#[derive(Debug)]
struct MemcgEntry {
    state: TcbArc<dyn ControllerState>,
    /// Id of the nearest ancestor with a memory state; 0 for the top.
    parent: narf_memory::MemcgId,
    /// The cgroup is gone.
    offline: bool,
    /// Its pages are on the lists of the one above it: release the id once nothing is charged
    /// to it.
    unlisted: bool,
}

#[derive(Debug)]
struct MemcgSlot {
    entry: IrqSafeSpinLock<Option<MemcgEntry>>,
}

/// Slot `id - 1` describes memory cgroup `id`. Allocated with the first
/// memory cgroup; per-slot locks, so uncharges of different cgroups never
/// meet on one lock.
static MEMCG_SLOTS: narf_lib::sync::OnceLock<alloc::boxed::Box<[MemcgSlot]>> =
    narf_lib::sync::OnceLock::new();
/// Ids returned by released cgroups. Capacity for every id is reserved up
/// front, so a release (which runs on the frame-free path) never allocates.
static MEMCG_FREE_IDS: IrqSafeSpinLock<TcbVec<narf_memory::MemcgId>> =
    IrqSafeSpinLock::new(TcbVec::new());
/// Next never-used id.
static MEMCG_NEXT_ID: AtomicU32 = AtomicU32::new(1);

fn memcg_slots() -> Option<&'static [MemcgSlot]> {
    MEMCG_SLOTS.get().map(|slots| &slots[..])
}

/// Allocate the id table. Runs once, from `ensure_hook_installed`, in the
/// context of creating a cgroup, where allocation is fine.
fn init_memcg_ids() {
    let mut slots = Vec::with_capacity(MEMCG_ID_MAX);
    slots.resize_with(MEMCG_ID_MAX, || MemcgSlot {
        entry: IrqSafeSpinLock::new(None),
    });
    let _ = MEMCG_SLOTS.set(slots.into_boxed_slice());
    let mut free = TcbVec::new();
    free.reserve(MEMCG_ID_MAX);
    core::mem::swap(&mut *MEMCG_FREE_IDS.lock(), &mut free);
}

/// Give `state` an id. `parent` is the nearest ancestor's memory state. A
/// full table, or no memory for its lists of pages, leaves the state with id 0: its pages are then charged to the
/// nearest ancestor that has an id (see `charge_page_hook`).
fn register_memcg(
    state: &TcbArc<dyn ControllerState>,
    parent: Option<&TcbArc<dyn ControllerState>>,
) {
    let Some(slots) = memcg_slots() else {
        return;
    };
    let Some(memory) = state.as_any().downcast_ref::<MemoryState>() else {
        return;
    };
    let parent_id = parent
        .and_then(|p| p.as_any().downcast_ref::<MemoryState>())
        .map_or(0, MemoryState::memcg_id);
    let id = {
        let reused = {
            let mut free = MEMCG_FREE_IDS.lock();
            // Reclaim may still stand where the last cgroup with the number was.
            let at = (free.iter()).rposition(|id| !narf_memory::lru::is_walked(*id));
            at.map(|at| free.swap_remove(at))
        };
        match reused {
            Some(id) => id,
            None => {
                let id = MEMCG_NEXT_ID.fetch_add(1, Ordering::Relaxed);
                if id as usize > MEMCG_ID_MAX {
                    MEMCG_NEXT_ID.store(MEMCG_ID_MAX as u32 + 1, Ordering::Relaxed);
                    return;
                }
                id
            }
        }
    };
    // The lists that its pages will be on (`alloc_mem_cgroup_per_node_info`).
    if !narf_memory::lru::memcg_online(id, parent_id) {
        let mut free = MEMCG_FREE_IDS.lock();
        if free.len() < free.capacity() {
            free.push(id);
        }
        return;
    }
    *slots[id as usize - 1].entry.lock() = Some(MemcgEntry {
        state: state.clone(),
        parent: parent_id,
        offline: false,
        unlisted: false,
    });
    memory.id.store(id, Ordering::Release);
}

/// Take `state`'s cgroup offline: it has been removed from the hierarchy.
/// Its id is released now if nothing is charged to it, else by the uncharge
/// that brings it to zero.
///
/// `css` says that the cgroup is dying and not gone. The sockets that are charged to it
/// keep that so (`mem_cgroup_sk_alloc`). The pages do not: on Linux they are its parent's
/// from now on (`memcg_reparent_objcgs`), which counts them already.
pub(super) fn offline_memcg(state: &TcbArc<dyn ControllerState>, css: Option<Arc<Css>>) {
    let Some(memory) = state.as_any().downcast_ref::<MemoryState>() else {
        return;
    };
    {
        *memory.dying.lock() = css;
    }
    memory.gone_without_sockets();
    let id = memory.memcg_id();
    let Some(slots) = memcg_slots() else {
        return;
    };
    if id == 0 {
        return;
    }
    if let Some(entry) = slots[id as usize - 1].entry.lock().as_mut() {
        entry.offline = true;
    }
    // `mem_cgroup_css_offline`
    memory.set_protection(MIN, 0);
    memory.set_protection(LOW, 0);
    // Its pages are on the lists of its parent from now on (`memcg_reparent_objcgs`).
    narf_memory::lru::memcg_offline(id);
    crate::pathwalk::reparent_names(id);
    // Not before: the number may be another cgroup's from then on.
    if let Some(entry) = slots[id as usize - 1].entry.lock().as_mut() {
        entry.unlisted = true;
    }
    narf_memory::sock_memcg::drain(id);
    release_if_drained(id);
}

/// Release `id` if [`offline_memcg`] is done with its cgroup and nothing is charged
/// to it any more. Allocation-free: the free-id list has room for every id, and the
/// final `Arc` of the state, if this is it, is dropped after every lock is
/// released.
fn release_if_drained(id: narf_memory::MemcgId) {
    let Some(slots) = memcg_slots() else {
        return;
    };
    let released = {
        let mut entry = slots[id as usize - 1].entry.lock();
        let drained = entry.as_ref().is_some_and(|e| {
            e.unlisted
                && e.state
                    .as_any()
                    .downcast_ref::<MemoryState>()
                    .is_some_and(MemoryState::is_drained)
        });
        if drained {
            entry.take()
        } else {
            None
        }
    };
    if let Some(entry) = released {
        if let Some(memory) = entry.state.as_any().downcast_ref::<MemoryState>() {
            memory.id.store(0, Ordering::Release);
        }
        let mut free = MEMCG_FREE_IDS.lock();
        if free.len() < free.capacity() {
            free.push(id);
        }
        drop(free);
        drop(entry);
    }
}

/// `narf_memory` page-charge hook: charge `bytes` to `pid`'s memory cgroup
/// chain and return the id the frame records. `Ok(0)` when nothing was
/// charged; `Err(id)` names the cgroup whose `memory.max` refused it.
fn charge_page_hook(
    pid: u64,
    bytes: u64,
    force: bool,
) -> Result<narf_memory::MemcgId, narf_memory::MemcgId> {
    if bytes == 0 {
        return Ok(0);
    }
    let cpu = narf_lib::percpu::current_cpu();
    if BYPASS_CHARGE[cpu].load(Ordering::Acquire) != 0 {
        return Ok(0);
    }
    if IN_CHARGE[cpu].swap(true, Ordering::AcqRel) {
        return Ok(0);
    }
    struct Guard(usize);
    impl Drop for Guard {
        fn drop(&mut self) {
            IN_CHARGE[self.0].store(false, Ordering::Release);
        }
    }
    let _guard = Guard(cpu);

    let mut levels: Vec<TcbArc<dyn ControllerState>> = Vec::new();
    super::with_chain_states(pid, "memory", |state| levels.push(state.clone()));
    // The id the page records: the nearest level that has one. Every level
    // from it up is charged, and its uncharge walks the same levels.
    let Some(first) = levels.iter().position(|state| {
        state
            .as_any()
            .downcast_ref::<MemoryState>()
            .is_some_and(|m| m.memcg_id() != 0)
    }) else {
        return Ok(0);
    };
    let levels = &levels[first..];
    let leaf = levels[0]
        .as_any()
        .downcast_ref::<MemoryState>()
        .map_or(0, MemoryState::memcg_id);

    let mut reserved = 0usize;
    let mut breach = None;
    for (index, state) in levels.iter().enumerate() {
        let Some(m) = state.as_any().downcast_ref::<MemoryState>() else {
            reserved = index + 1;
            continue;
        };
        match m.try_reserve_charge(bytes) {
            Ok(_) => {}
            Err(_) if force => {
                m.charge_past_max(bytes);
                m.note_max_event();
                narf_memory::memcg::request_overrun_reclaim(m.memcg_id());
            }
            // The allocator asks for reclaim there.
            Err(_) => {
                m.note_max_event();
                breach = Some(m.memcg_id());
                break;
            }
        }
        reserved = index + 1;
    }
    if let Some(breach) = breach {
        for state in &levels[..reserved] {
            if let Some(m) = state.as_any().downcast_ref::<MemoryState>() {
                m.uncharge(bytes);
            }
        }
        // A breach at a level with no id (table full) is scoped to the leaf.
        return Err(if breach == 0 { leaf } else { breach });
    }
    for state in levels {
        if let Some(m) = state.as_any().downcast_ref::<MemoryState>() {
            finish_charge(m, pid);
        }
    }
    Ok(leaf)
}

/// A charge for `pid` that every level took: the peak, and what going over
/// `memory.high` leads to. Not before, or a charge that an ancestor refuses would
/// count.
fn finish_charge(m: &MemoryState, pid: u64) {
    over_high(m, pid, m.finish_reserved_charge(m.current_bytes()));
}

/// A charge for `pid` left `m` `deficit` bytes over what `memory.high` lets it
/// keep; 0 when it is not.
fn over_high(m: &MemoryState, pid: u64, deficit: u64) {
    if deficit != 0 {
        let pages = deficit.div_ceil(narf_memory::PAGE_SIZE);
        narf_memory::memcg::request_high_reclaim(m.memcg_id(), pid, pages);
    }
}

/// Visit memory cgroup `id` and its ancestors, bottom up, until `visit` returns
/// `false`. No lock is held while it runs, and an offline cgroup that it leaves
/// with nothing charged is released. Allocation-free.
fn walk_levels(id: narf_memory::MemcgId, mut visit: impl FnMut(&MemoryState) -> bool) {
    let Some(slots) = memcg_slots() else {
        return;
    };
    let mut next = id;
    // Bounded by the hierarchy depth; the extra bound only guards a corrupted
    // parent link from looping.
    for _ in 0..MEMCG_ID_MAX {
        if next == 0 || next as usize > MEMCG_ID_MAX {
            break;
        }
        let (state, parent, offline) = {
            let entry = slots[next as usize - 1].entry.lock();
            match entry.as_ref() {
                Some(e) => (e.state.clone(), e.parent, e.offline),
                None => break,
            }
        };
        let more = state
            .as_any()
            .downcast_ref::<MemoryState>()
            .is_none_or(&mut visit);
        drop(state);
        if offline {
            release_if_drained(next);
        }
        if !more {
            break;
        }
        next = parent;
    }
}

/// The state of memory cgroup `id`, and whether the cgroup is gone.
fn memcg_by_id(id: narf_memory::MemcgId) -> Option<(TcbArc<dyn ControllerState>, bool)> {
    let slot = memcg_slots()?.get((id as usize).checked_sub(1)?)?;
    let entry = slot.entry.lock();
    entry.as_ref().map(|e| (e.state.clone(), e.offline))
}

// ── Reclaim and swap accounting (`narf_memory::memcg`) ───────────────────

static MEMCG_OPS: MemcgOps = MemcgOps {
    within: memcg_within,
    member: memcg_has_member,
    usage: memcg_usage,
    charge: charge_memcg,
    full: full_memcg,
    swap_charge: charge_swap,
    swap_uncharge: uncharge_swap,
    swap_room,
    swap_full,
    swap_failed,
    sock_get,
    sock_put,
    sock_charge: charge_sock,
    sock_refused,
    sock_uncharge: uncharge_sock,
    sock_pressure,
    note_sock_pressure,
    count_event,
    count_task_event,
    count_file_use,
    kernel_of,
    kernel_charge,
    kernel_uncharge,
    count_kernel,
    protection: memcg_protection,
    note_low,
};

/// `mem_cgroup_is_descendant`.
fn memcg_within(inner: u32, outer: u32) -> bool {
    let mut found = false;
    walk_levels(inner, |m| {
        found = m.memcg_id() == outer;
        !found
    });
    found
}

fn memcg_has_member(pid: u64, id: u32) -> bool {
    let mut found = false;
    super::with_existing_chain_states(pid, "memory", |state| {
        found |= state
            .as_any()
            .downcast_ref::<MemoryState>()
            .is_some_and(|m| m.memcg_id() == id);
    });
    found
}

fn memcg_usage(id: u32) -> Option<MemcgUsage> {
    let (state, _) = memcg_by_id(id)?;
    let m = state.as_any().downcast_ref::<MemoryState>()?;
    let high = *m.high.lock();
    let max = *m.max.lock();
    Some(MemcgUsage {
        current: m.current_bytes(),
        high: high.unwrap_or(u64::MAX),
        max: max.unwrap_or(u64::MAX),
        file: m.total_pages(MemcgPageKind::File),
    })
}

/// Charge `bytes` of user memory to memory cgroup `id` and its ancestors, for a
/// page that process `pid` has read back from swap. A cgroup that is gone is not
/// charged any more; the caller charges the current task's instead
/// (`css_tryget_online`).
fn charge_memcg(id: u32, bytes: u64, pid: u64) -> Result<u32, u32> {
    match memcg_by_id(id) {
        Some((_, false)) => {}
        _ => return Ok(0),
    }
    let mut charged = 0usize;
    let mut breach = None;
    walk_levels(id, |m| match m.try_reserve_charge(bytes) {
        Ok(_) => {
            charged += 1;
            true
        }
        Err(_) => {
            m.note_max_event();
            breach = Some(m.memcg_id());
            false
        }
    });
    if let Some(breach) = breach {
        undo_levels(id, charged, |m| m.uncharge(bytes));
        return Err(breach);
    }
    if charged == 0 {
        return Ok(0);
    }
    walk_levels(id, |m| {
        finish_charge(m, pid);
        true
    });
    Ok(id)
}

/// The cgroup of `pid`, or above it, that has no room for another page.
fn full_memcg(pid: u64) -> u32 {
    let mut full = 0;
    super::with_existing_chain_states(pid, "memory", |state| {
        let Some(m) = state.as_any().downcast_ref::<MemoryState>() else {
            return;
        };
        let max = *m.max.lock();
        let then = m.current_bytes().saturating_add(narf_memory::PAGE_SIZE);
        if full == 0 && max.is_some_and(|max| then > max) {
            full = m.memcg_id();
        }
    });
    full
}

/// Undo a charge on the first `levels` levels from `id` up.
fn undo_levels(id: u32, mut levels: usize, mut undo: impl FnMut(&MemoryState)) {
    if levels == 0 {
        return;
    }
    walk_levels(id, |m| {
        undo(m);
        levels -= 1;
        levels != 0
    });
}

/// `mem_cgroup_try_charge_swap` for `pages` pages of cgroup `id`: how many of
/// them fit under every `memory.swap.max` up the hierarchy.
fn charge_swap(id: u32, pages: u64) -> u64 {
    let mut fits = pages;
    while fits != 0 {
        let bytes = fits * narf_memory::PAGE_SIZE;
        let mut charged = 0usize;
        let mut room = None;
        walk_levels(id, |m| match m.try_charge_swap(bytes) {
            Ok(()) => {
                charged += 1;
                true
            }
            Err(left) => {
                room = Some(left / narf_memory::PAGE_SIZE);
                false
            }
        });
        let Some(room) = room else {
            break;
        };
        undo_levels(id, charged, |m| m.uncharge_swap(bytes));
        fits = room.min(fits - 1);
    }
    if fits != 0 {
        walk_levels(id, |m| {
            m.note_swap_charged();
            true
        });
    }
    if fits < pages {
        if let Some((state, _)) = memcg_by_id(id) {
            if let Some(m) = state.as_any().downcast_ref::<MemoryState>() {
                m.memory_events(MemoryEvent::SwapMax, pages - fits);
                m.memory_events(MemoryEvent::SwapFail, pages - fits);
            }
        }
    }
    fits
}

/// `mem_cgroup_uncharge_swap`. Runs with any lock held.
fn uncharge_swap(id: u32, pages: u64) {
    walk_levels(id, |m| {
        m.uncharge_swap(pages * narf_memory::PAGE_SIZE);
        true
    });
}

/// `mem_cgroup_get_nr_swap_pages`: the pages cgroup `id` may still swap out.
fn swap_room(id: u32) -> u64 {
    let mut room = u64::MAX;
    walk_levels(id, |m| {
        let max = *m.swap_max.lock();
        if let Some(max) = max {
            let left = max.saturating_sub(m.swap_current.load(Ordering::Acquire));
            room = room.min(left / narf_memory::PAGE_SIZE);
        }
        room != 0
    });
    room
}

/// `mem_cgroup_swap_full`: whether cgroup `id`, or one above it, has used half of the swap
/// that it may.
fn swap_full(id: u32) -> bool {
    let mut full = false;
    walk_levels(id, |m| {
        let used = m.swap_current.load(Ordering::Acquire);
        let high = *m.swap_high.lock();
        let max = *m.swap_max.lock();
        full = [high, max]
            .into_iter()
            .flatten()
            .any(|limit| used.saturating_mul(2) >= limit);
        !full
    });
    full
}

fn swap_failed(id: u32, pages: u64) {
    if let Some((state, _)) = memcg_by_id(id) {
        if let Some(m) = state.as_any().downcast_ref::<MemoryState>() {
            m.memory_events(MemoryEvent::SwapFail, pages);
        }
    }
}

/// `count_memcg_events` and `mod_memcg_lruvec_state`. Runs with any lock held.
fn count_event(id: u32, node: usize, event: VmEvent, pages: u64) {
    let row_in = |rows: &[EventRow]| rows.iter().position(|row| row.1 == Some(event));
    let (of_node, of_all) = (row_in(&NODE_EVENTS), row_in(&VM_EVENTS));
    let node = node.min(MAX_NUMA_NODES - 1);
    walk_levels(id, |m| {
        if let Some(row) = of_node {
            m.node_events[node][row].fetch_add(pages, Ordering::Relaxed);
        }
        if let Some(row) = of_all {
            m.vm_events[row].fetch_add(pages, Ordering::Relaxed);
        }
        true
    });
}

/// `count_memcg_event_mm`, for the cgroup of `pid` and those above it. Runs with any lock
/// held but those of who is in which cgroup.
fn count_task_event(pid: u64, event: VmEvent, n: u64) {
    let Some(row) = VM_EVENTS.iter().position(|row| row.1 == Some(event)) else {
        return;
    };
    super::with_existing_chain_states(pid, "memory", |state| {
        if let Some(m) = state.as_any().downcast_ref::<MemoryState>() {
            m.vm_events[row].fetch_add(n, Ordering::Relaxed);
        }
    });
}

/// `mem_cgroup_calculate_protection`.
fn memcg_protection(root: u32, id: u32) -> Option<narf_memory::memcg::Protection> {
    let (state, _) = memcg_by_id(id)?;
    let memory = state.as_any().downcast_ref::<MemoryState>()?;
    let usage = memory.current_bytes();
    let kept = memory.effective_protection_below((root != 0).then_some(root));
    let pages = |bytes: u64| bytes / narf_memory::PAGE_SIZE;
    Some(narf_memory::memcg::Protection {
        usage: pages(usage),
        min: pages(kept.min),
        low: pages(kept.low),
    })
}

/// `memcg_memory_event` of `MEMCG_LOW`.
fn note_low(id: u32) {
    if let Some((state, _)) = memcg_by_id(id) {
        if let Some(memory) = state.as_any().downcast_ref::<MemoryState>() {
            memory.memory_event(MemoryEvent::Low);
        }
    }
}

/// `mod_memcg_lruvec_state` for the rows of [`FILE_USES`]. Runs with any lock held.
fn count_file_use(id: u32, node: usize, file_use: FileUse, pages: i64) {
    let node = node.min(MAX_NUMA_NODES - 1);
    // Negative ones wrap round, and so does the sum, back to what it is.
    let bytes = (pages as u64).wrapping_mul(narf_memory::PAGE_SIZE);
    walk_levels(id, |m| {
        m.file_uses[node][file_use as usize].fetch_add(bytes, Ordering::Relaxed);
        true
    });
}

// ── Socket memory (`narf_memory::sock_memcg`) ────────────────────────────

/// `mem_cgroup_sk_alloc`: the memory cgroup of `pid` for a socket to be charged
/// to, 0 in the root cgroup. The cgroup and those above it keep their ids until
/// `sock_put`, removed or not.
fn sock_get(pid: u64) -> u32 {
    let mut leaf = None;
    super::with_existing_chain_states(pid, "memory", |state| {
        leaf.get_or_insert_with(|| state.clone());
    });
    let Some(leaf) = leaf else {
        return 0;
    };
    let Some(leaf) = leaf.as_any().downcast_ref::<MemoryState>() else {
        return 0;
    };
    // Only the root cgroup has none above it.
    if leaf.parent.is_none() {
        return 0;
    }
    let id = leaf.memcg_id();
    let mut pinned = 0usize;
    let mut level = Some(leaf);
    while let Some(m) = level {
        if !pin_level(m) {
            // Removed just now.
            undo_levels(id, pinned, MemoryState::unpin);
            return 0;
        }
        pinned += 1;
        level = m.parent.as_deref();
    }
    id
}

/// Keep the id of `m` from being released. `false` if it has none.
fn pin_level(m: &MemoryState) -> bool {
    let Some(slot) = (m.memcg_id() as usize)
        .checked_sub(1)
        .and_then(|index| memcg_slots()?.get(index))
    else {
        return false;
    };
    // An id is released with this lock held.
    let entry = slot.entry.lock();
    let here = entry
        .as_ref()
        .and_then(|e| e.state.as_any().downcast_ref::<MemoryState>())
        .is_some_and(|held| core::ptr::eq(held, m));
    if here {
        m.pins.fetch_add(1, Ordering::AcqRel);
    }
    here
}

fn sock_put(id: u32) -> bool {
    walk_levels(id, |m| {
        m.unpin();
        true
    });
    memcg_by_id(id).is_some_and(|(_, offline)| offline)
}

/// Charge `bytes` of memory of the kernel to `id` and those above it, removed or not. With
/// `force` past any `memory.max`. Returns how many levels there are.
fn charge_levels(id: u32, bytes: u64, force: bool) -> Result<usize, u32> {
    let mut charged = 0usize;
    let mut breach = None;
    walk_levels(id, |m| {
        if m.try_reserve_charge(bytes).is_err() {
            if !force {
                breach = Some(m.memcg_id());
                return false;
            }
            m.note_max_event();
            m.charge_past_max(bytes);
            narf_memory::memcg::request_overrun_reclaim(m.memcg_id());
        }
        charged += 1;
        true
    });
    if let Some(breach) = breach {
        undo_levels(id, charged, |m| m.uncharge(bytes));
        return Err(breach);
    }
    Ok(charged)
}

/// `mem_cgroup_sk_charge`, without the stock of the CPU.
fn charge_sock(id: u32, bytes: u64, force: bool) -> Result<(), u32> {
    charge_levels(id, bytes, force)?;
    walk_levels(id, |m| {
        m.sock.fetch_add(bytes, Ordering::AcqRel);
        finish_charge(m, 0);
        true
    });
    Ok(())
}

/// The memory cgroup that `pid` is in, for memory of the kernel; 0 in the root cgroup.
/// Runs with any lock held but those of who is in which cgroup.
fn kernel_of(pid: u64) -> u32 {
    let mut id = None;
    super::with_existing_chain_states(pid, "memory", |state| {
        if let Some(m) = state.as_any().downcast_ref::<MemoryState>() {
            // Only the root cgroup has none above it.
            id.get_or_insert(if m.parent.is_some() { m.memcg_id() } else { 0 });
        }
    });
    id.unwrap_or(0)
}

/// `__obj_cgroup_charge`, without the stock of the CPU: whole pages are charged.
fn kernel_charge(id: u32, bytes: u64, force: bool) -> Result<bool, u32> {
    let pages = bytes.next_multiple_of(narf_memory::PAGE_SIZE);
    if id == 0 || charge_levels(id, pages, force)? == 0 {
        return Ok(false);
    }
    walk_levels(id, |m| {
        finish_charge(m, 0);
        true
    });
    if pages != bytes {
        kernel_uncharge(id, pages - bytes);
    }
    Ok(true)
}

/// `obj_cgroup_uncharge_pages`, for what `drain_obj_stock_slot` has: whole pages go back,
/// and the bytes that do not make one wait in the cgroup for others that do. Runs with any
/// lock held.
fn kernel_uncharge(id: u32, bytes: u64) {
    const PAGE: u64 = narf_memory::PAGE_SIZE;
    let mut pages = bytes - bytes % PAGE;
    if bytes % PAGE != 0 {
        let Some((state, _)) = memcg_by_id(id) else {
            return;
        };
        if let Some(m) = state.as_any().downcast_ref::<MemoryState>() {
            let before = m
                .loose
                .fetch_update(Ordering::AcqRel, Ordering::Acquire, |loose| {
                    Some((loose + bytes % PAGE) % PAGE)
                });
            // It always succeeds.
            if before.is_ok_and(|loose| loose + bytes % PAGE >= PAGE) {
                pages += PAGE;
            }
        }
    }
    if pages != 0 {
        walk_levels(id, |m| {
            m.uncharge(pages);
            true
        });
    }
}

/// `mod_lruvec_page_state` for the rows of [`KERNEL_ROWS`]. Runs with any lock held.
fn count_kernel(id: u32, node: usize, item: KernelItem, bytes: i64) {
    if item == KernelItem::Other {
        return;
    }
    let node = node.min(MAX_NUMA_NODES - 1);
    walk_levels(id, |m| {
        // As in `count_file_use`.
        m.kernel[node][item as usize].fetch_add(bytes as u64, Ordering::Relaxed);
        true
    });
}

fn sock_refused(id: u32) {
    if let Some((state, _)) = memcg_by_id(id) {
        if let Some(m) = state.as_any().downcast_ref::<MemoryState>() {
            m.note_max_event();
        }
    }
}

fn uncharge_sock(id: u32, bytes: u64) {
    walk_levels(id, |m| {
        // First: what is charged as socket memory is charged.
        m.sock.fetch_sub(bytes, Ordering::AcqRel);
        m.uncharge(bytes);
        true
    });
}

/// How long the sockets of a cgroup keep their buffers small after reclaim got
/// little from it (`vmpressure`: `jiffies + HZ`).
const SOCK_PRESSURE_NS: u64 = 1_000_000_000;

/// The latest `sock_pressure_until` of any cgroup, so that a socket asks its
/// own only while one is short of memory.
static SOCK_PRESSURE_UNTIL: AtomicU64 = AtomicU64::new(0);

/// `mem_cgroup_under_socket_pressure`.
fn sock_pressure(id: u32) -> bool {
    let until = SOCK_PRESSURE_UNTIL.load(Ordering::Relaxed);
    if until == 0 {
        return false;
    }
    let now = narf_time::monotonic_ns();
    if now >= until {
        return false;
    }
    let mut pressure = false;
    walk_levels(id, |m| {
        pressure = now < m.sock_pressure_until.load(Ordering::Relaxed);
        !pressure
    });
    pressure
}

fn note_sock_pressure(id: u32) {
    if let Some((state, _)) = memcg_by_id(id) {
        if let Some(m) = state.as_any().downcast_ref::<MemoryState>() {
            let until = narf_time::monotonic_ns().saturating_add(SOCK_PRESSURE_NS);
            m.sock_pressure_until.store(until, Ordering::Relaxed);
            SOCK_PRESSURE_UNTIL.fetch_max(until, Ordering::Relaxed);
        }
    }
}

/// Tell the watchers of the event files of cgroup `id` that have changed. With no lock held.
pub(super) fn tell_of_events(id: u32) {
    if let Some((state, _)) = memcg_by_id(id) {
        if let Some(m) = state.as_any().downcast_ref::<MemoryState>() {
            for file in m.changed.take() {
                m.css.notify(file);
            }
        }
    }
}

/// `narf_memory` page-uncharge hook: return `bytes` to memory cgroup `id` and
/// each ancestor it was charged through. Runs on frame-free paths with any
/// lock held: allocation-free, per-slot locks only, no lock held across the
/// counter updates.
fn uncharge_page_hook(id: narf_memory::MemcgId, bytes: u64) {
    walk_levels(id, |m| {
        m.uncharge(bytes);
        true
    });
}

/// `narf_memory` memcg-OOM hook, run by the OOM reaper with no allocator or
/// address-space lock held (Linux `mem_cgroup_out_of_memory`): kill one
/// process inside memory cgroup `id`'s subtree, chosen by the OOM policy; if
/// none is eligible, the task whose charge was refused. Returns whether a
/// victim was queued.
fn memcg_oom_hook(id: narf_memory::MemcgId, pid: u64) -> bool {
    let state = memcg_by_id(id).map(|(state, _)| state);
    let members = state.as_ref().and_then(super::memcg_member_pids);
    if let (Some(m), Some(pids)) = (
        state
            .as_ref()
            .and_then(|s| s.as_any().downcast_ref::<MemoryState>()),
        members.as_deref(),
    ) {
        // Its memory is about to be free: `oom_evaluate_task` ends the selection.
        let victim = *m.oom_victim.lock();
        if victim.is_some_and(|(victim, until)| {
            narf_time::monotonic_ns() < until && pids.contains(&victim)
        }) {
            return true;
        }
    }
    if let Some(m) = state
        .as_ref()
        .and_then(|s| s.as_any().downcast_ref::<MemoryState>())
    {
        m.memory_event(MemoryEvent::Oom);
    }
    // `memory.oom.group=1` (Linux `mem_cgroup_out_of_memory` with
    // `memcg->oom_group`): the cgroup is an indivisible workload,
    // so queue every member for the reaper instead of picking
    // one victim, and count one `oom_group_kill` on this cgroup
    // when at least one member was queued. Per-victim `oom_kill`
    // counting below runs for each queued member. Eligibility
    // still goes through the OOM policy per pid, so a protected
    // task (oom_score_adj -1000 shape) is skipped, not forced.
    let group = state
        .as_ref()
        .and_then(|s| s.as_any().downcast_ref::<MemoryState>())
        .is_some_and(|m| m.oom_group.load(Ordering::Acquire));
    let mut victims: Vec<u64> = Vec::new();
    if group {
        if let Some(pids) = members.as_deref() {
            for member in pids {
                if let Some(victim) = narf_memory::oom::request_oom_relief_in(&[*member]) {
                    victims.push(victim);
                }
            }
        }
        if !victims.is_empty() {
            if let Some(m) = state
                .as_ref()
                .and_then(|s| s.as_any().downcast_ref::<MemoryState>())
            {
                m.memory_event(MemoryEvent::OomGroupKill);
            }
        }
    }
    if victims.is_empty() {
        if let Some(victim) = members
            .as_deref()
            .filter(|pids| !pids.is_empty())
            .and_then(narf_memory::oom::request_oom_relief_in)
            .or_else(|| {
                // Never a process of another cgroup, which only touched a page
                // that is charged here.
                memcg_has_member(pid, id)
                    .then(|| narf_memory::oom::request_oom_relief_in(&[pid]))
                    .flatten()
            })
        {
            victims.push(victim);
        }
    }
    let killed_any = !victims.is_empty();
    for victim in victims {
        // Linux counts `oom_kill` on the victim's own memory cgroup (and so on
        // every ancestor up through the one that ran out). A victim that has
        // already left every cgroup is counted where the OOM ran.
        let mut victim_state = None;
        let until = narf_time::monotonic_ns().saturating_add(OOM_VICTIM_NS);
        super::with_existing_chain_states(victim, "memory", |s| {
            if let Some(m) = s.as_any().downcast_ref::<MemoryState>() {
                *m.oom_victim.lock() = Some((victim, until));
            }
            if victim_state.is_none() {
                victim_state = Some(s.clone());
            }
        });
        let counted = victim_state.as_ref().or(state.as_ref());
        if let Some(m) = counted.and_then(|s| s.as_any().downcast_ref::<MemoryState>()) {
            m.memory_event(MemoryEvent::OomKill);
        }
    }
    killed_any
}

/// Test seams for the per-page charge hooks.
#[doc(hidden)]
pub fn charge_page_for_test(pid: u64, bytes: u64) -> Result<u32, u32> {
    charge_page_hook(pid, bytes, false)
}

#[doc(hidden)]
pub fn uncharge_page_for_test(id: u32, bytes: u64) {
    uncharge_page_hook(id, bytes);
}

/// Test seam: `mem_cgroup_calculate_protection` for cgroup `id` in a pass for `root`, 0 for all.
/// Its `memory.min` and `memory.low` in pages.
#[doc(hidden)]
pub fn protection_for_test(root: u32, id: u32) -> Option<[u64; 2]> {
    memcg_protection(root, id).map(|kept| [kept.min, kept.low])
}

/// Test seams for the swap accounting.
#[doc(hidden)]
pub fn charge_swap_for_test(id: u32, pages: u64) -> u64 {
    charge_swap(id, pages)
}

#[doc(hidden)]
pub fn uncharge_swap_for_test(id: u32, pages: u64) {
    uncharge_swap(id, pages);
}

#[doc(hidden)]
pub fn swap_room_for_test(id: u32) -> u64 {
    swap_room(id)
}

#[derive(Debug)]
pub struct MemoryController;

impl Controller for MemoryController {
    fn name(&self) -> &'static str {
        "memory"
    }

    fn new_state(
        &self,
        parent: Option<TcbArc<dyn ControllerState>>,
    ) -> TcbArc<dyn ControllerState> {
        ensure_hook_installed();
        let above = parent
            .as_ref()
            .and_then(|p| p.as_any().downcast_ref::<MemoryState>())
            .and_then(|p| p.me.upgrade());
        let state: TcbArc<dyn ControllerState> =
            TcbArc::new_cyclic(|me: &TcbWeak<MemoryState>| MemoryState {
                css: CssRef::new(),
                id: AtomicU32::new(0),
                me: me.clone(),
                parent: above,
                current: AtomicU64::new(0),
                peak: AtomicU64::new(0),
                swap_current: AtomicU64::new(0),
                swap_peak: AtomicU64::new(0),
                sock: AtomicU64::new(0),
                pins: AtomicU64::new(0),
                dying: IrqSafeSpinLock::new(None),
                sock_pressure_until: AtomicU64::new(0),
                zswap_current: AtomicU64::new(0),
                protection: [const { AtomicU64::new(0) }; 2],
                protected: [const { AtomicU64::new(0) }; 2],
                children_protected: [const { AtomicU64::new(0) }; 2],
                high: IrqSafeSpinLock::new(None),
                max: IrqSafeSpinLock::new(None),
                swap_high: IrqSafeSpinLock::new(None),
                swap_max: IrqSafeSpinLock::new(None),
                zswap_max: IrqSafeSpinLock::new(None),
                events: [const { AtomicU64::new(0) }; MEMORY_EVENTS],
                events_local: [const { AtomicU64::new(0) }; MEMORY_EVENTS],
                pages: [const { [const { AtomicU64::new(0) }; PAGE_KINDS] }; MAX_NUMA_NODES],
                node_events: by_node(),
                file_uses: by_node(),
                kernel: by_node(),
                loose: AtomicU64::new(0),
                vm_events: [const { AtomicU64::new(0) }; VM_EVENTS.len()],
                changed: memory_notify::Changed::new(),
                oom_group: AtomicBool::new(false),
                oom_victim: IrqSafeSpinLock::new(None),
                zswap_writeback: AtomicBool::new(true),
            });
        register_memcg(&state, parent.as_ref());
        state
    }
}

/// `ROWS` counters for each node, of a new cgroup.
fn by_node<const ROWS: usize>() -> TcbVec<[AtomicU64; ROWS]> {
    let mut nodes = TcbVec::new();
    nodes.reserve(MAX_NUMA_NODES);
    nodes.resize_with(MAX_NUMA_NODES, || [const { AtomicU64::new(0) }; ROWS]);
    nodes
}

/// The rows of [`MemoryState::protection`].
const MIN: usize = 0;
const LOW: usize = 1;

#[derive(Debug)]
pub struct MemoryState {
    css: CssRef,
    /// This cgroup's `MemcgId` (0 = none: id table full, or released).
    id: AtomicU32,
    /// This state, for a child that is made to refer to it.
    me: TcbWeak<MemoryState>,
    /// The nearest ancestor's memory state; events propagate up through it.
    parent: Option<TcbArc<MemoryState>>,
    /// `memory.current` — live charged bytes for this level.
    current: AtomicU64,
    /// `memory.peak` — high-water mark of `current`.
    peak: AtomicU64,
    swap_current: AtomicU64,
    /// `memory.swap.peak` — high-water mark of `swap_current`.
    swap_peak: AtomicU64,
    /// Bytes of `current` charged for sockets, with what CPUs keep in stock.
    sock: AtomicU64,
    /// Sockets charged here or below, each of which keeps the id
    /// (`css_tryget`).
    pins: AtomicU64,
    /// Once the cgroup was removed: that these sockets keep it from being gone.
    dying: IrqSafeSpinLock<Option<Arc<Css>>>,
    /// `memcg->socket_pressure` (`CLOCK_MONOTONIC`, ns).
    sock_pressure_until: AtomicU64,
    /// `memory.zswap.current` — accounting-only (no zswap seam in the
    /// allocator), so this stays 0 like `swap_current`.
    zswap_current: AtomicU64,
    /// `memory.min` and `memory.low`, by [`MIN`] and [`LOW`]; `u64::MAX` for `max`.
    protection: [AtomicU64; 2],
    /// `min_usage`, `low_usage`: how much of these is in use here.
    protected: [AtomicU64; 2],
    /// `children_min_usage`, `children_low_usage`: the sums of `protected` of the cgroups
    /// right below.
    children_protected: [AtomicU64; 2],
    /// `None` = "max".
    high: IrqSafeSpinLock<Option<u64>>,
    max: IrqSafeSpinLock<Option<u64>>,
    /// `memory.swap.high` — going over it only counts an event.
    swap_high: IrqSafeSpinLock<Option<u64>>,
    swap_max: IrqSafeSpinLock<Option<u64>>,
    /// `memory.zswap.max` — stored limit, accounting-only (no effect),
    /// mirroring `swap_max`. Present so systemd can read it back rather
    /// than seeing ENOENT and logging a spurious debug error.
    zswap_max: IrqSafeSpinLock<Option<u64>>,
    zswap_writeback: AtomicBool,
    /// `memory.events` and `memory.swap.events`: this cgroup's events and
    /// every descendant's (Linux `memory_events`).
    events: [AtomicU64; MEMORY_EVENTS],
    /// `memory.events.local`: this cgroup's own events only.
    events_local: [AtomicU64; MEMORY_EVENTS],
    /// Charged user-page bytes by node and [`MemcgPageKind`], this cgroup's
    /// and every descendant's: `memory.stat` and `memory.numa_stat`.
    pages: [[AtomicU64; PAGE_KINDS]; MAX_NUMA_NODES],
    /// Bytes of `pages` by what is done with them, by node and by the row of
    /// [`FILE_USES`].
    file_uses: TcbVec<[AtomicU64; FILE_USES_COUNTED]>,
    /// Bytes of memory of the kernel charged here and below, by node and by the row of
    /// [`KERNEL_ROWS`].
    kernel: TcbVec<[AtomicU64; KERNEL_ROWS.len()]>,
    /// `nr_charged_bytes`: bytes of `current` that no object has and no CPU keeps, less than
    /// a page, since only whole pages are charged and given back.
    loose: AtomicU64,
    /// What happened to pages charged here and below, by node and by the row of
    /// [`NODE_EVENTS`].
    node_events: TcbVec<[AtomicU64; NODE_EVENTS.len()]>,
    /// The same on all nodes, by the row of [`VM_EVENTS`].
    vm_events: [AtomicU64; VM_EVENTS.len()],
    /// The event files whose watchers are yet to be told.
    changed: memory_notify::Changed,
    /// `memory.oom.group` — kill the cgroup as a unit on OOM
    /// (systemd `OOMPolicy=kill`). Acted on in
    /// [`memcg_oom_hook`]: every member is queued for the OOM
    /// reaper and `oom_group_kill` counts the group kill.
    oom_group: AtomicBool,
    /// The last process killed here or below for lack of memory, and until when
    /// (`CLOCK_MONOTONIC`, ns) its exit is waited for before another is.
    oom_victim: IrqSafeSpinLock<Option<(u64, u64)>>,
}

impl Drop for MemoryState {
    /// Runs where the last page of a removed cgroup is freed: no allocation,
    /// and no call per level.
    #[inline(never)]
    fn drop(&mut self) {
        super::drop_parents_tcb(self.parent.take(), |state| state.parent.take());
    }
}

/// Linux `enum memcg_memory_event`.
#[derive(Clone, Copy, Debug)]
#[repr(usize)]
enum MemoryEvent {
    Low,
    High,
    Max,
    Oom,
    OomKill,
    OomGroupKill,
    SwapHigh,
    SwapMax,
    SwapFail,
}

const MEMORY_EVENTS: usize = MemoryEvent::SwapFail as usize + 1;

/// [`MemcgPageKind`] values, as indexes into `MemoryState::pages`.
const PAGE_KINDS: usize = 3;

fn kind_index(kind: MemcgPageKind) -> usize {
    match kind {
        MemcgPageKind::Anon => 0,
        MemcgPageKind::File => 1,
        MemcgPageKind::Shmem => 2,
    }
}

/// `narf_memory` page-statistics hook: a charged user page of `kind` on
/// `node` came (`delta > 0`) or went for memory cgroup `id`. Walks the same
/// id chain as `uncharge_page_hook`; allocation-free.
fn page_stat_hook(id: narf_memory::MemcgId, node: usize, kind: MemcgPageKind, delta: i64) {
    let node = node.min(MAX_NUMA_NODES - 1);
    walk_levels(id, |m| {
        m.add_pages(node, kind, delta);
        true
    });
}

fn max_line(v: &Option<u64>) -> String {
    match v {
        None => "max\n".into(),
        Some(n) => format!("{n}\n"),
    }
}

/// Snapshot a limit while its IRQ-safe lock is held, then run all callbacks
/// and formatting after releasing the guard. Allocator charging re-enters the
/// memory controller's `high`/`max` locks, so even a tiny `format!` under one
/// of these guards can self-deadlock on a slab refill.
fn locked_max_line_with(
    limit: &IrqSafeSpinLock<Option<u64>>,
    after_snapshot: impl FnOnce(),
) -> String {
    let value = *limit.lock();
    after_snapshot();
    max_line(&value)
}

fn locked_max_line(limit: &IrqSafeSpinLock<Option<u64>>) -> String {
    locked_max_line_with(limit, || {})
}

fn protection_line(value: &AtomicU64) -> String {
    match value.load(Ordering::Relaxed) {
        u64::MAX => "max\n".into(),
        value => format!("{value}\n"),
    }
}

fn parse_limit(buf: &[u8]) -> Result<Option<u64>, FsError> {
    let t = core::str::from_utf8(buf)
        .map_err(|_| FsError::InvalidData)?
        .trim();
    if t == "max" {
        Ok(None)
    } else {
        memory_parse_limit(t).map(Some).ok_or(FsError::InvalidData)
    }
}

/// A round of reclaim for a task that lowered a limit of cgroup `id`, which has `pages` pages
/// more than that: all of them are asked for. Returns how many went, and `None` if the cgroup
/// is gone. Lets other tasks have the CPU after it.
fn reclaim_round(id: u32, pages: usize) -> Option<usize> {
    let freed = narf_memory::memcg::reclaim_over_limit(id, pages)?;
    crate::wait_sync(narf_scheduler::yield_now());
    Some(freed)
}

impl MemoryState {
    /// The id user pages charged to this cgroup record; 0 if it has none.
    pub fn memcg_id(&self) -> narf_memory::MemcgId {
        self.id.load(Ordering::Acquire)
    }

    /// `memory.current`, in bytes.
    pub fn current_bytes(&self) -> u64 {
        self.current.load(Ordering::Acquire)
    }

    /// Deterministically inject allocator charging between taking a locked
    /// limit snapshot and formatting it. This shares the production helper,
    /// so regressing the guard lifetime makes the test self-deadlock.
    #[doc(hidden)]
    pub fn limit_read_charge_reentry_for_test(
        &self,
        file: &str,
        pid: u64,
        delta_bytes: i64,
    ) -> bool {
        let mut allowed = false;
        let inject = || {
            allowed = charge_hook_for_test(pid, delta_bytes);
        };
        match file {
            "memory.high" => {
                let _ = locked_max_line_with(&self.high, inject);
            }
            "memory.max" => {
                let _ = locked_max_line_with(&self.max, inject);
            }
            _ => return false,
        }
        allowed
    }

    /// Atomically reserve `amount` against this level's current max. The limit
    /// lock serializes a concurrent limit write with the CAS, while the CAS
    /// serializes concurrent charges without holding a hierarchy-wide lock.
    fn try_reserve_charge(&self, amount: u64) -> Result<u64, u64> {
        self.try_reserve_charge_with(amount, || {})
    }

    fn try_reserve_charge_with(
        &self,
        amount: u64,
        after_initial_load: impl FnOnce(),
    ) -> Result<u64, u64> {
        let limit = self.max.lock();
        let mut current = self.current.load(Ordering::Acquire);
        after_initial_load();
        loop {
            let Some(next) = current.checked_add(amount) else {
                return Err(u64::MAX);
            };
            if let Some(max) = *limit {
                if next > max {
                    return Err(next - max);
                }
            }
            match self.current.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    self.note_protected(next);
                    return Ok(next);
                }
                Err(actual) => current = actual,
            }
        }
    }

    /// Complete telemetry for an already-reserved hierarchy charge and return
    /// its high-pressure deficit from the same limit snapshot used for the
    /// event decision.
    fn finish_reserved_charge(&self, now: u64) -> u64 {
        self.peak.fetch_max(now, Ordering::AcqRel);
        let high = *self.high.lock();
        if let Some(high) = high {
            if now > high {
                // high is a throttle, not a wall: record only.
                self.memory_event(MemoryEvent::High);
                // Against its own limit nothing protects it (`reclaim_high`).
                return now - high;
            }
        }
        0
    }

    /// `page_counter_charge`: past `memory.max`, for what cannot wait.
    fn charge_past_max(&self, amount: u64) {
        let before = self.current.fetch_add(amount, Ordering::AcqRel);
        self.note_protected(before.wrapping_add(amount));
    }

    /// `propagate_protected_usage`: `usage` bytes are charged here now. For any context.
    fn note_protected(&self, usage: u64) {
        let Some(parent) = self.parent.as_deref() else {
            return;
        };
        for kind in [MIN, LOW] {
            let protected = usage.min(self.protection[kind].load(Ordering::Relaxed));
            if self.protected[kind].load(Ordering::Relaxed) != protected {
                let before = self.protected[kind].swap(protected, Ordering::Relaxed);
                // A smaller one wraps round, and so does the sum, back to what it is.
                let more = protected.wrapping_sub(before);
                parent.children_protected[kind].fetch_add(more, Ordering::Relaxed);
            }
        }
    }

    /// `page_counter_set_min`, `page_counter_set_low`: `kind` is [`MIN`] or [`LOW`].
    fn set_protection(&self, kind: usize, bytes: u64) {
        self.protection[kind].store(bytes, Ordering::Relaxed);
        for level in self.up() {
            level.note_protected(level.current_bytes());
        }
    }

    /// This cgroup and those above it, up to the root.
    fn up(&self) -> impl Iterator<Item = &Self> {
        core::iter::successors(Some(self), |level| level.parent.as_deref())
    }

    /// `page_counter_calculate_protection` for each level below `root`, or below the root
    /// of all, from the top down: what of this cgroup reclaim for `root` leaves alone. That
    /// is nothing if it is `root` itself. Runs in reclaim, so it allocates nothing.
    fn effective_protection_below(&self, root: Option<u32>) -> MemoryProtection {
        /// Levels found by one way up.
        const STEP: usize = 16;
        let levels = || {
            self.up().take_while(move |level| {
                level.parent.is_some() && root.is_none_or(|root| level.memcg_id() != root)
            })
        };
        let recursive = root_flags::flags() & root_flags::MEMORY_RECURSIVE_PROT != 0;
        // Those above the ones that are yet to come, and what the lowest of them has.
        let mut above: Option<(&Self, [u64; 2])> = None;
        let mut left = levels().count();
        while left != 0 {
            let first = left.saturating_sub(STEP);
            let mut part: [Option<&Self>; STEP] = [None; STEP];
            for (place, level) in part.iter_mut().zip(levels().skip(first).take(left - first)) {
                *place = Some(level);
            }
            for level in part.into_iter().rev().flatten() {
                let kept = [MIN, LOW].map(|kind| {
                    let own = level.protection[kind].load(Ordering::Relaxed);
                    let Some((parent, parent_has)) = above else {
                        return own;
                    };
                    let siblings = parent.children_protected[kind].load(Ordering::Relaxed);
                    let usage = [level, parent].map(Self::current_bytes);
                    effective_protection(usage, own, parent_has[kind], siblings, recursive)
                });
                above = Some((level, kept));
            }
            left = first;
        }
        let [min, low] = above.map_or([0; 2], |(_, kept)| kept);
        MemoryProtection { min, low }
    }

    /// Deterministically place a competing current update after this caller's
    /// initial load. The CAS must observe it and refuse a stale max decision.
    #[doc(hidden)]
    pub fn reservation_interleaving_for_test(&self, amount: u64) -> bool {
        let result = self.try_reserve_charge_with(amount, || {
            self.charge_past_max(amount);
        });
        let current = self.current.load(Ordering::Acquire);
        self.uncharge(amount);
        result.is_err() && current == amount
    }

    /// Uncharge `amount` bytes, saturating at 0 so a free that races a
    /// fresh/zeroed state can never underflow.
    fn uncharge(&self, amount: u64) {
        let before = self
            .current
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |now| {
                Some(now.saturating_sub(amount))
            });
        let (Ok(before) | Err(before)) = before;
        self.note_protected(before.saturating_sub(amount));
    }

    /// Nothing is charged here any more, in memory or in swap, and no socket
    /// will be.
    fn is_drained(&self) -> bool {
        self.current.load(Ordering::Acquire) == 0
            && self.swap_current.load(Ordering::Acquire) == 0
            && self.pins.load(Ordering::Acquire) == 0
    }

    fn unpin(&self) {
        self.pins.fetch_sub(1, Ordering::AcqRel);
        self.gone_without_sockets();
    }

    /// Nothing says any more that a removed cgroup is dying, unless sockets are charged
    /// to it. Asked after either has changed, so that the later one finds it.
    fn gone_without_sockets(&self) {
        if self.pins.load(Ordering::Acquire) == 0 {
            let css = { self.dying.lock().take() };
            drop(css);
        }
    }

    /// Charge `amount` bytes of swap to this level, or return how many still
    /// fit. The limit's lock keeps a new limit out until the charge is made.
    fn try_charge_swap(&self, amount: u64) -> Result<(), u64> {
        let max = self.swap_max.lock();
        let max_bytes = max.unwrap_or(u64::MAX);
        self.swap_current
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |now| {
                now.checked_add(amount).filter(|then| *then <= max_bytes)
            })
            .map(|_| ())
            .map_err(|now| max_bytes.saturating_sub(now))
    }

    /// A charge of swap that every level took: the peak, and the event for
    /// going over `memory.swap.high`.
    fn note_swap_charged(&self) {
        let now = self.swap_current.load(Ordering::Acquire);
        self.swap_peak.fetch_max(now, Ordering::AcqRel);
        let high = *self.swap_high.lock();
        if high.is_some_and(|high| now > high) {
            self.memory_event(MemoryEvent::SwapHigh);
        }
    }

    fn uncharge_swap(&self, amount: u64) {
        let _ = self
            .swap_current
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |now| {
                Some(now.saturating_sub(amount))
            });
    }

    /// `memory_max_write`: set the limit, then reclaim, and once [`MAX_RECLAIM_RETRIES`] rounds
    /// freed nothing kill, until the usage is below it, another limit is written or a signal
    /// arrives.
    fn write_max(&self, max: Option<u64>) {
        *self.max.lock() = max;
        let id = self.memcg_id();
        let Some(limit) = max.filter(|_| id != 0) else {
            return;
        };
        if self.current_bytes() > limit {
            narf_memory::sock_memcg::drain(id);
        }
        let signals = SignalWatch::new();
        let over = || {
            let over = self.current_bytes().saturating_sub(limit);
            let now = *self.max.lock();
            let stops = signals.interrupted() || signals.freezing();
            let go_on = over != 0 && now == max && !stops;
            go_on.then(|| over.div_ceil(narf_memory::PAGE_SIZE) as usize)
        };
        let mut retries = MAX_RECLAIM_RETRIES;
        while let Some(pages) = over() {
            if retries != 0 {
                if retries == 1 {
                    // Nobody is killed for what is in the batches of the CPUs.
                    narf_memory::lru::drain_all();
                }
                match reclaim_round(id, pages) {
                    Some(0) => retries -= 1,
                    Some(_) => {}
                    None => return,
                }
                continue;
            }
            // While the last victim exits this says yes and kills no other one. The reaper
            // frees its memory.
            if !memcg_oom_hook(id, 0) {
                return;
            }
            crate::wait_sync(narf_time::sleep_ms(OOM_PAUSE_MS));
        }
    }

    /// `memory_high_write`: set the mark, then reclaim until the usage is below it, or
    /// [`MAX_RECLAIM_RETRIES`] rounds and one more freed nothing.
    fn write_high(&self, high: Option<u64>) {
        *self.high.lock() = high;
        let id = self.memcg_id();
        let Some(mark) = high.filter(|_| id != 0) else {
            return;
        };
        if self.current_bytes() > mark {
            narf_memory::sock_memcg::drain(id);
        }
        let signals = SignalWatch::new();
        let mut retries = MAX_RECLAIM_RETRIES;
        loop {
            let over = self.current_bytes().saturating_sub(mark);
            let now = *self.high.lock();
            let stops = signals.interrupted() || signals.freezing();
            if over == 0 || now != high || stops {
                return;
            }
            let pages = over.div_ceil(narf_memory::PAGE_SIZE) as usize;
            match reclaim_round(id, pages) {
                Some(0) if retries == 0 => return,
                Some(0) => retries -= 1,
                Some(_) => {}
                None => return,
            }
        }
    }

    /// `memory_reclaim` ([`crate::proactive_reclaim`]). `EAGAIN` when less
    /// than what was asked for could be reclaimed, or the cgroup goes.
    fn write_reclaim(&self, buf: &[u8]) -> Result<(), FsError> {
        let (pages, swappiness) = crate::proactive_reclaim::parse(buf)?;
        crate::proactive_reclaim::reclaim_in_portions(pages, |pages| {
            narf_memory::memcg::reclaim_proactively(self.memcg_id(), pages, swappiness)
                .ok_or(FsError::TryAgain)
        })
    }

    /// Record that a charge was ultimately rejected for exceeding
    /// `memory.max`. Only `max` advances: Linux's `oom` counter means OOM
    /// policy was considered, which this arbitrary-context hook forbids.
    fn note_max_event(&self) {
        self.memory_event(MemoryEvent::Max);
    }

    /// Count `event` here (`memory.events.local`) and on this cgroup and
    /// every ancestor (`memory.events`), as Linux `memcg_memory_event` does.
    /// Allocation-free and lock-free.
    fn memory_event(&self, event: MemoryEvent) {
        self.memory_events(event, 1);
    }

    /// `count` of [`Self::memory_event`].
    fn memory_events(&self, event: MemoryEvent, count: u64) {
        let file = match event {
            MemoryEvent::SwapHigh | MemoryEvent::SwapMax | MemoryEvent::SwapFail => {
                memory_notify::SWAP
            }
            _ => memory_notify::EVENTS,
        };
        let event = event as usize;
        self.events_local[event].fetch_add(count, Ordering::Relaxed);
        if file == memory_notify::EVENTS {
            self.changed.note(self.memcg_id(), memory_notify::LOCAL);
        }
        let mut level = Some(self);
        while let Some(m) = level {
            m.events[event].fetch_add(count, Ordering::Relaxed);
            m.changed.note(m.memcg_id(), file);
            level = m.parent.as_deref();
        }
    }

    fn add_pages(&self, node: usize, kind: MemcgPageKind, delta: i64) {
        let counter = &self.pages[node][kind_index(kind)];
        if delta >= 0 {
            counter.fetch_add(delta as u64, Ordering::AcqRel);
        } else {
            let amount = delta.unsigned_abs();
            let _ = counter.fetch_update(Ordering::AcqRel, Ordering::Acquire, |v| {
                Some(v.saturating_sub(amount))
            });
        }
    }

    /// Charged user-page bytes of `kind` on `node`.
    fn node_pages(&self, node: usize, kind: MemcgPageKind) -> u64 {
        self.pages[node][kind_index(kind)].load(Ordering::Acquire)
    }

    fn total_pages(&self, kind: MemcgPageKind) -> u64 {
        (0..MAX_NUMA_NODES)
            .map(|node| self.node_pages(node, kind))
            .sum()
    }

    /// The bytes on list `lru` of the cgroup and those below it on `node`
    /// (`lruvec_page_state`).
    fn node_list(&self, node: usize, lru: Lru) -> u64 {
        match self.memcg_id() {
            // Its pages are its parent's.
            0 => 0,
            id => narf_memory::lru::pages_within(id, node, lru) * narf_memory::PAGE_SIZE,
        }
    }

    /// Charge (`delta > 0`) or uncharge (`delta < 0`) this single level,
    /// enforcing `memory.max` on a positive delta. Returns `false` iff a
    /// positive delta is rejected for exceeding `max`. Exposed for tests
    /// and direct accounting; the allocator hook drives the chain-wide
    /// hierarchy-reservation path in `charge_hook`.
    pub fn charge(&self, delta: i64) -> bool {
        if delta < 0 {
            self.uncharge(delta.unsigned_abs());
            return true;
        }
        if delta == 0 {
            return true;
        }
        let amount = delta as u64;
        match self.try_reserve_charge(amount) {
            Ok(now) => {
                self.finish_reserved_charge(now);
                true
            }
            Err(_) => {
                self.note_max_event();
                false
            }
        }
    }

    fn events_block(events: &[AtomicU64; MEMORY_EVENTS]) -> String {
        let get = |event: MemoryEvent| events[event as usize].load(Ordering::Acquire);
        format!(
            "low {}\nhigh {}\nmax {}\noom {}\noom_kill {}\noom_group_kill {}\n",
            get(MemoryEvent::Low),
            get(MemoryEvent::High),
            get(MemoryEvent::Max),
            get(MemoryEvent::Oom),
            get(MemoryEvent::OomKill),
            get(MemoryEvent::OomGroupKill),
        )
    }

    /// `memory.stat`, in Linux `memory_stats[]` order followed by its event
    /// counters. Values NARF does not track per cgroup read 0.
    fn stat_block(&self) -> String {
        let anon = self.total_pages(MemcgPageKind::Anon);
        let file_only = self.total_pages(MemcgPageKind::File);
        let shmem = self.total_pages(MemcgPageKind::Shmem);
        let file = file_only + shmem;
        let current = self.current.load(Ordering::Acquire);
        let all_sock = self.sock.load(Ordering::Acquire);
        // `MEMCG_KMEM`, in whole pages: what is charged but is neither a user page nor
        // socket memory, and not kept ready by a CPU. That is stacks, page tables and
        // what a `KernelCharge` holds.
        let (kernel_on, ready) = self.kernel_on_nodes();
        let kernel = current
            .saturating_sub(anon + file + all_sock + ready)
            .next_multiple_of(narf_memory::PAGE_SIZE);
        let of_kernel = |item: KernelItem| -> u64 {
            let sum: i64 = kernel_on.iter().map(|rows| rows[item as usize]).sum();
            sum.max(0) as u64
        };
        // `MEMCG_SOCK`: what sockets have, without what CPUs keep for them.
        let stocked = narf_memory::sock_memcg::stocked(self.memcg_id());
        let sock = all_sock.saturating_sub(stocked * narf_memory::PAGE_SIZE);
        let mut s = String::new();
        let mut line = |key: &str, value: u64| {
            s.push_str(key);
            s.push(' ');
            s.push_str(&format!("{value}\n"));
        };
        let cache_only: u64 = (0..MAX_NUMA_NODES)
            .map(|nid| self.swap_cache_only(nid))
            .sum();
        line("anon", anon.saturating_sub(cache_only));
        line("file", file);
        line("kernel", kernel);
        for item in [
            KernelItem::Stack,
            KernelItem::PageTables,
            KernelItem::SecPageTables,
            KernelItem::Percpu,
        ] {
            line(KERNEL_ROWS[item as usize], of_kernel(item));
        }
        line("sock", sock);
        line("vmalloc", of_kernel(KernelItem::Vmalloc));
        line("shmem", shmem);
        for key in STAT_ZERO_MID {
            line(key, 0);
        }
        for (row, key) in FILE_USES.iter().enumerate() {
            line(
                key,
                (0..MAX_NUMA_NODES).map(|nid| self.file_use(nid, row)).sum(),
            );
        }
        for key in NO_SUCH_PAGES {
            line(key, 0);
        }
        for (key, lru) in LISTS {
            let on = |nid| self.node_list(nid, lru);
            line(key, (0..MAX_NUMA_NODES).map(on).sum());
        }
        // `hugetlb` is a key only with the mount option `memory_hugetlb_accounting`
        // (`memcg_accounts_hugetlb`), which there is not.
        let reclaimable = of_kernel(KernelItem::SlabReclaimable);
        let unreclaimable = of_kernel(KernelItem::SlabUnreclaimable);
        line("slab_reclaimable", reclaimable);
        line("slab_unreclaimable", unreclaimable);
        line("slab", reclaimable + unreclaimable);
        for (row, (key, _)) in NODE_EVENTS.iter().enumerate() {
            line(key, self.node_event(row));
        }
        line("pgscan", self.node_events_of("pgscan_"));
        line("pgsteal", self.node_events_of("pgsteal_"));
        for ((key, _), count) in VM_EVENTS.iter().zip(&self.vm_events) {
            line(key, count.load(Ordering::Relaxed));
        }
        s
    }

    /// The bytes that `row` of [`FILE_USES`] has on `node`. While some come and go on
    /// different CPUs their sum can be below 0 for a moment.
    fn file_use(&self, node: usize, row: usize) -> u64 {
        let bytes = self.file_uses[node][row].load(Ordering::Relaxed);
        (bytes as i64).max(0) as u64
    }

    /// The bytes of the swap cache on `node` that nobody has mapped.
    fn swap_cache_only(&self, node: usize) -> u64 {
        self.file_use(node, FileUse::SwapCacheOnly as usize)
    }

    /// The bytes of memory of the kernel, by node and by the row of [`KERNEL_ROWS`], with
    /// what the CPUs have not told `kernel` yet, and how many bytes they keep ready.
    fn kernel_on_nodes(&self) -> (Vec<[i64; KERNEL_ROWS.len()]>, u64) {
        let mut nodes: Vec<[i64; KERNEL_ROWS.len()]> = (self.kernel.iter())
            .map(|rows| core::array::from_fn(|row| rows[row].load(Ordering::Relaxed) as i64))
            .collect();
        let ready = narf_memory::kmem::stocked(self.memcg_id(), |node, item, bytes| {
            nodes[node][item as usize] += bytes;
        });
        (nodes, ready)
    }

    /// What `row` of [`NODE_EVENTS`] counts on all nodes.
    fn node_event(&self, row: usize) -> u64 {
        let nodes = self.node_events.iter();
        nodes.map(|rows| rows[row].load(Ordering::Relaxed)).sum()
    }

    /// The sum of the rows of [`NODE_EVENTS`] whose keys begin with `prefix`.
    fn node_events_of(&self, prefix: &str) -> u64 {
        (0..NODE_EVENTS.len())
            .filter(|row| NODE_EVENTS[*row].0.starts_with(prefix))
            .map(|row| self.node_event(row))
            .sum()
    }

    /// `memory.numa_stat`: each node-level `memory.stat` key, one ` N<nid>=`
    /// value per memory node, in bytes.
    fn numa_stat_block(&self) -> String {
        let nodes = narf_memory::hugetlb::memory_nodes();
        let online: Vec<usize> = (0..MAX_NUMA_NODES.min(64))
            .filter(|nid| nodes & (1 << nid) != 0)
            .collect();
        let mut s = String::new();
        let mut line = |key: &str, value: &dyn Fn(usize) -> u64| {
            s.push_str(key);
            for &nid in &online {
                s.push_str(&format!(" N{nid}={}", value(nid)));
            }
            s.push('\n');
        };
        let anon = |nid| self.node_pages(nid, MemcgPageKind::Anon);
        let file_only = |nid| self.node_pages(nid, MemcgPageKind::File);
        let shmem = |nid| self.node_pages(nid, MemcgPageKind::Shmem);
        let (kernel_on, _) = self.kernel_on_nodes();
        let of_kernel = |nid: usize, item: KernelItem| kernel_on[nid][item as usize].max(0) as u64;
        line("anon", &|nid| {
            anon(nid).saturating_sub(self.swap_cache_only(nid))
        });
        line("file", &|nid| file_only(nid) + shmem(nid));
        for item in [
            KernelItem::Stack,
            KernelItem::PageTables,
            KernelItem::SecPageTables,
            KernelItem::Vmalloc,
        ] {
            line(KERNEL_ROWS[item as usize], &|nid| of_kernel(nid, item));
        }
        line("shmem", &shmem);
        for (row, key) in FILE_USES.iter().enumerate() {
            line(key, &|nid| self.file_use(nid, row));
        }
        for key in NO_SUCH_PAGES {
            line(key, &|_| 0);
        }
        for (key, lru) in LISTS {
            line(key, &|nid| self.node_list(nid, lru));
        }
        for item in [KernelItem::SlabReclaimable, KernelItem::SlabUnreclaimable] {
            line(KERNEL_ROWS[item as usize], &|nid| of_kernel(nid, item));
        }
        line("hugetlb", &|_| 0);
        for (row, (key, _)) in NODE_EVENTS.iter().enumerate() {
            line(key, &|nid: usize| {
                self.node_events[nid][row].load(Ordering::Relaxed)
            });
        }
        s
    }
}

impl ControllerState for MemoryState {
    fn files(&self) -> &'static [&'static str] {
        FILES
    }

    fn read(&self, file: &str) -> String {
        match file {
            "memory.current" => format!("{}\n", self.current.load(Ordering::Acquire)),
            "memory.peak" => format!("{}\n", self.peak.load(Ordering::Acquire)),
            "memory.min" => protection_line(&self.protection[MIN]),
            "memory.low" => protection_line(&self.protection[LOW]),
            "memory.high" => locked_max_line(&self.high),
            "memory.max" => locked_max_line(&self.max),
            "memory.swap.current" => format!("{}\n", self.swap_current.load(Ordering::Acquire)),
            "memory.swap.high" => locked_max_line(&self.swap_high),
            "memory.swap.max" => locked_max_line(&self.swap_max),
            "memory.swap.peak" => format!("{}\n", self.swap_peak.load(Ordering::Acquire)),
            "memory.swap.events" => {
                let get = |event: MemoryEvent| self.events[event as usize].load(Ordering::Acquire);
                format!(
                    "high {}\nmax {}\nfail {}\n",
                    get(MemoryEvent::SwapHigh),
                    get(MemoryEvent::SwapMax),
                    get(MemoryEvent::SwapFail),
                )
            }
            "memory.oom.group" => format!("{}\n", u8::from(self.oom_group.load(Ordering::Acquire))),
            // memory.reclaim is write-only on Linux (0200); render
            // empty for a read that slips through.
            "memory.reclaim" => String::new(),
            "memory.zswap.current" => format!("{}\n", self.zswap_current.load(Ordering::Acquire)),
            "memory.zswap.max" => locked_max_line(&self.zswap_max),
            "memory.zswap.writeback" => {
                format!(
                    "{}\n",
                    u8::from(self.zswap_writeback.load(Ordering::Acquire))
                )
            }
            "memory.events" => Self::events_block(&self.events),
            "memory.events.local" => Self::events_block(&self.events_local),
            "memory.stat" => self.stat_block(),
            "memory.numa_stat" => self.numa_stat_block(),
            _ => String::new(),
        }
    }

    /// With `O_NONBLOCK` a limit is only set: neither `memory_high_write` nor
    /// `memory_max_write` reclaims then.
    fn write_nonblocking(&self, file: &str, buf: &[u8]) -> Result<(), FsError> {
        match file {
            "memory.high" => *self.high.lock() = parse_limit(buf)?,
            "memory.max" => *self.max.lock() = parse_limit(buf)?,
            _ => return self.write(file, buf),
        }
        Ok(())
    }

    fn write(&self, file: &str, buf: &[u8]) -> Result<(), FsError> {
        match file {
            "memory.min" => {
                self.set_protection(MIN, parse_limit(buf)?.unwrap_or(u64::MAX));
                Ok(())
            }
            "memory.low" => {
                self.set_protection(LOW, parse_limit(buf)?.unwrap_or(u64::MAX));
                Ok(())
            }
            "memory.high" => {
                self.write_high(parse_limit(buf)?);
                Ok(())
            }
            "memory.max" => {
                self.write_max(parse_limit(buf)?);
                Ok(())
            }
            "memory.swap.high" => {
                *self.swap_high.lock() = parse_limit(buf)?;
                Ok(())
            }
            "memory.swap.max" => {
                *self.swap_max.lock() = parse_limit(buf)?;
                Ok(())
            }
            "memory.oom.group" => {
                match core::str::from_utf8(buf)
                    .map_err(|_| FsError::InvalidData)?
                    .trim()
                {
                    "0" => self.oom_group.store(false, Ordering::Release),
                    "1" => self.oom_group.store(true, Ordering::Release),
                    _ => return Err(FsError::InvalidData),
                }
                Ok(())
            }
            "memory.reclaim" => self.write_reclaim(buf),
            "memory.zswap.max" => {
                *self.zswap_max.lock() = parse_limit(buf)?;
                Ok(())
            }
            "memory.zswap.writeback" => {
                match core::str::from_utf8(buf)
                    .map_err(|_| FsError::InvalidData)?
                    .trim()
                {
                    "0" => self.zswap_writeback.store(false, Ordering::Release),
                    "1" => self.zswap_writeback.store(true, Ordering::Release),
                    _ => return Err(FsError::InvalidData),
                }
                Ok(())
            }
            _ => Err(FsError::ReadOnly),
        }
    }

    fn writable(&self, file: &str) -> bool {
        matches!(
            file,
            "memory.min"
                | "memory.low"
                | "memory.high"
                | "memory.max"
                | "memory.swap.high"
                | "memory.swap.max"
                | "memory.oom.group"
                | "memory.reclaim"
                | "memory.zswap.max"
                | "memory.zswap.writeback"
        )
    }

    fn css(&self) -> Option<&CssRef> {
        Some(&self.css)
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// How much of a cgroup reclaim leaves alone (`mem_cgroup_protection`): `min` always, `low` as
/// long as other cgroups have pages to give.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct MemoryProtection {
    min: u64,
    low: u64,
}

/// `effective_protection` of `mm/page_counter.c`: what a cgroup has of the protection
/// `setting`, if the one above it has `parent_has` for all of its children, and these use
/// `siblings` of their own settings. `usage` is that of the cgroup and of the one above it.
fn effective_protection(
    [usage, parent_usage]: [u64; 2],
    setting: u64,
    parent_has: u64,
    siblings: u64,
    recursive: bool,
) -> u64 {
    // `mul_u64_u64_div_u64`. No share is larger than the whole.
    let share = |of: u64, part: u64, whole: u64| {
        let share = u128::from(of) * u128::from(part) / u128::from(whole);
        u64::try_from(share).unwrap_or(u64::MAX)
    };
    let protected = usage.min(setting);
    if siblings > parent_has {
        return share(protected, parent_has, siblings);
    }
    if !(recursive && parent_has > siblings && parent_usage > siblings && usage > protected) {
        return protected;
    }
    // What the children do not claim goes to their other memory, in proportion.
    let parent_unprotected = parent_usage - siblings;
    let unprotected = (usage - protected).min(parent_unprotected);
    protected + share(parent_has - siblings, unprotected, parent_unprotected)
}

/// `memory.oom.group` decision: when set, the OOM killer kills the
/// whole cgroup (all processes) rather than one victim, but only if
/// the cgroup is not the root and has more than one process;
/// otherwise single-victim selection stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemoryOomGroupVerdict {
    KillWholeGroup,
    KillSingleVictim,
}

pub fn memory_oom_group_verdict(
    oom_group_set: bool,
    is_root: bool,
    process_count: u32,
) -> MemoryOomGroupVerdict {
    if oom_group_set && !is_root && process_count > 1 {
        MemoryOomGroupVerdict::KillWholeGroup
    } else {
        MemoryOomGroupVerdict::KillSingleVictim
    }
}

/// Parse a `memory.min`/`memory.low`/`memory.high`/`memory.max`
/// write: a byte count, a `K/M/G/T` suffixed count (Linux
/// `memparse` shape), or `max`. Returns `u64::MAX` for `max`.
pub fn memory_parse_limit(text: &str) -> Option<u64> {
    let text = text.trim();
    if text == "max" {
        return Some(u64::MAX);
    }
    let (digits, mult) = match text.as_bytes().last() {
        Some(b'K' | b'k') => (&text[..text.len() - 1], 1u64 << 10),
        Some(b'M' | b'm') => (&text[..text.len() - 1], 1u64 << 20),
        Some(b'G' | b'g') => (&text[..text.len() - 1], 1u64 << 30),
        Some(b'T' | b't') => (&text[..text.len() - 1], 1u64 << 40),
        _ => (text, 1),
    };
    digits.parse::<u64>().ok()?.checked_mul(mult)
}

#[cfg(test)]
mod wave3_cgroup_memory_protection_tests {
    use super::*;

    #[test]
    fn protection_is_shared_by_use() {
        // Within what the parent has, each has what it claims and uses.
        assert_eq!(effective_protection([50, 90], 80, 100, 50, false), 50);
        assert_eq!(effective_protection([100, 150], 80, 100, 100, false), 80);
        // Beyond that, in proportion.
        assert_eq!(effective_protection([100, 400], 100, 100, 400, false), 25);
        assert_eq!(effective_protection([10, 10], u64::MAX, 0, 10, false), 0);
        // The rest goes to those that claim nothing only if the hierarchy says so.
        assert_eq!(effective_protection([60, 100], 0, 40, 0, false), 0);
        assert_eq!(effective_protection([60, 100], 0, 40, 0, true), 24);
        assert_eq!(effective_protection([200, 100], 0, 40, 0, true), 40);
    }

    #[test]
    fn oom_group_matrix() {
        assert_eq!(
            memory_oom_group_verdict(true, false, 4),
            MemoryOomGroupVerdict::KillWholeGroup
        );
        assert_eq!(
            memory_oom_group_verdict(true, true, 4),
            MemoryOomGroupVerdict::KillSingleVictim
        );
        assert_eq!(
            memory_oom_group_verdict(false, false, 4),
            MemoryOomGroupVerdict::KillSingleVictim
        );
    }

    #[test]
    fn limit_parse() {
        assert_eq!(memory_parse_limit("max"), Some(u64::MAX));
        assert_eq!(memory_parse_limit("1048576"), Some(1_048_576));
        assert_eq!(memory_parse_limit("512M"), Some(512 << 20));
        assert_eq!(memory_parse_limit("2G"), Some(2 << 30));
        assert_eq!(memory_parse_limit("-1"), None);
        assert_eq!(memory_parse_limit("lots"), None);
    }
}
