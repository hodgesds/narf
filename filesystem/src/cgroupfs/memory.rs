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
//! the frame's final free uncharges that cgroup, whoever frees it. Kernel
//! memory is never charged (Linux charges it only with `__GFP_ACCOUNT`).
//! A pid-keyed charge hook remains for BPF maps and zswap payloads.
//!
//! # What is enforced vs accounting-only
//!
//! * **`memory.max` — ENFORCED for user memory.** A charge that would push
//!   any level over its `memory.max` publishes a capped background-reclaim
//!   request, bumps that level's `max` event and is refused. A refused user
//!   page queues a memory-cgroup OOM, run by the OOM reaper with no lock
//!   held, which kills a process of the cgroup's subtree (or the task whose
//!   charge was refused) and bumps `oom`/`oom_kill`; the faulting task waits
//!   on a reclaim cycle and retries. A copy-on-write break is force-charged.
//! * **`memory.high` — deferred reclaim trigger.** v2 `memory.high` is a
//!   throttle/reclaim trigger, never a hard wall. A positive charge that
//!   would push a level over `high` publishes the same kind of background
//!   request, commits the charge, and bumps the `high` event counter.
//!
//! ## Reclaim scope + limitations
//!
//! Background work enters the global kswapd reclaim engines rather than a
//! per-cgroup LRU, so a cgroup at `memory.max` is relieved by its OOM kill,
//! not by reclaiming its own pages.
//! * **`memory.current` / `memory.peak` — REAL.** Live charged-byte
//!   totals, summed from actual frame allocations attributed to the
//!   cgroup's tasks (no fabricated numbers).
//! * **`memory.min` / `memory.low` — reclaim protection.** The
//!   effective protection (own value capped by ancestors and by
//!   usage) bounds the background-reclaim deficit a charge may
//!   publish: reclaim stops at `low` under normal pressure. They are accepted
//!   and echoed back but have no runtime effect.
//! * **`memory.stat` / `memory.numa_stat` — REAL page split.** The frame
//!   records what kind of user page it is beside its cgroup id: anonymous
//!   memory (`anon`), page cache (`file`) or tmpfs/shared-anonymous memory
//!   (`file` and `shmem`, as in Linux), counted per NUMA node and moved with
//!   a page that migrates between nodes. `kernel` is what else is charged
//!   (the pid-keyed BPF-map and zswap-payload charges). With no per-cgroup
//!   LRU aging every page reads as active. Keys NARF does not track per
//!   cgroup (dirty/writeback, THP, slab, workingset, reclaim and fault
//!   counters) read `0`, in Linux's order.
//! * **`memory.events` / `memory.events.local` — Linux split.** An event
//!   counts in `.local` of the cgroup it happened in and in `memory.events`
//!   of that cgroup and every ancestor (`memcg_memory_event`). `oom_kill`
//!   counts on the victim's own cgroup. `low` stays 0
//!   (`memory.low` is not acted on); `oom_group_kill` counts
//!   group kills under `memory.oom.group=1`, which the memcg
//!   OOM hook acts on by queueing every member for the reaper.
//! * **swap / zswap — accounting-only zero.** No swap/zswap accounting
//!   seam exists in the allocator; `memory.swap.current`,
//!   `memory.swap.peak`, `memory.swap.events` and `memory.zswap.current`
//!   stay `0` and `memory.swap.high`, `memory.swap.max` and
//!   `memory.zswap.max` store their limits without effect. (They are
//!   present so systemd and container runtimes can read the knobs back
//!   rather than seeing ENOENT.)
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

use narf_lib::sync::IrqSafeSpinLock;
use narf_memory::frame::MAX_NUMA_NODES;
use narf_memory::MemcgPageKind;

use super::controller::{Controller, ControllerState};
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

/// `memory.stat` keys between `shmem` and the LRU lists that NARF does not
/// track per cgroup (Linux `memory_stats[]`).
const STAT_ZERO_MID: &[&str] = &[
    "zswap",
    "zswapped",
    "file_mapped",
    "file_dirty",
    "file_writeback",
    "swapcached",
    "anon_thp",
    "file_thp",
    "shmem_thp",
];

/// `memory.stat` keys after the LRU lists: untracked state, then the event
/// counters Linux appends (`memcg_vm_event_stat`).
const STAT_ZERO_TAIL: &[&str] = &[
    "unevictable",
    "slab_reclaimable",
    "slab_unreclaimable",
    "slab",
    "hugetlb",
    "workingset_refault_anon",
    "workingset_refault_file",
    "workingset_activate_anon",
    "workingset_activate_file",
    "workingset_restore_anon",
    "workingset_restore_file",
    "workingset_nodereclaim",
    "pgdemote_kswapd",
    "pgdemote_direct",
    "pgdemote_khugepaged",
    "pgpromote_success",
    "pgscan",
    "pgsteal",
    "pgscan_kswapd",
    "pgscan_direct",
    "pgscan_khugepaged",
    "pgsteal_kswapd",
    "pgsteal_direct",
    "pgsteal_khugepaged",
    "pgfault",
    "pgmajfault",
    "pgrefill",
    "pgactivate",
    "pgdeactivate",
    "pglazyfree",
    "pglazyfreed",
    "zswpin",
    "zswpout",
    "zswpwb",
    "thp_fault_alloc",
    "thp_collapse_alloc",
    "thp_swpout",
    "thp_swpout_fallback",
];

/// `memory.numa_stat` keys between `shmem` and the LRU lists (node-level
/// entries of `memory_stats[]` only).
const NUMA_ZERO_MID: &[&str] = &[
    "file_mapped",
    "file_dirty",
    "file_writeback",
    "swapcached",
    "anon_thp",
    "file_thp",
    "shmem_thp",
];

/// `memory.numa_stat` keys after the LRU lists.
const NUMA_ZERO_TAIL: &[&str] = &[
    "unevictable",
    "slab_reclaimable",
    "slab_unreclaimable",
    "hugetlb",
    "workingset_refault_anon",
    "workingset_refault_file",
    "workingset_activate_anon",
    "workingset_activate_file",
    "workingset_restore_anon",
    "workingset_restore_file",
    "workingset_nodereclaim",
    "pgdemote_kswapd",
    "pgdemote_direct",
    "pgdemote_khugepaged",
    "pgpromote_success",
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
        state: Arc<dyn ControllerState>,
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
        narf_memory::install_cgroup_charge_hook(charge_hook);
        narf_memory::install_page_charge_hooks(
            charge_page_hook,
            uncharge_page_hook,
            memcg_oom_hook,
        );
        narf_memory::install_page_stat_hook(page_stat_hook);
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
// offline but keeps its id and counters until its `memory.current` reaches
// 0, so late uncharges land on it and on its ancestors exactly as the charges
// did. Linux reparents the dying cgroup's objcg to the parent; the
// ancestors' counters come out the same either way, because a charge is
// accounted at every level of the chain.

/// Linux `MEM_CGROUP_ID_MAX`.
const MEMCG_ID_MAX: usize = 65535;

#[derive(Debug)]
struct MemcgEntry {
    state: Arc<dyn ControllerState>,
    /// Id of the nearest ancestor with a memory state; 0 for the top.
    parent: narf_memory::MemcgId,
    /// The cgroup is gone; release the id once nothing is charged to it.
    offline: bool,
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
static MEMCG_FREE_IDS: IrqSafeSpinLock<Vec<narf_memory::MemcgId>> =
    IrqSafeSpinLock::new(Vec::new());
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
    let mut free = Vec::with_capacity(MEMCG_ID_MAX);
    core::mem::swap(&mut *MEMCG_FREE_IDS.lock(), &mut free);
}

/// Give `state` an id. `parent` is the nearest ancestor's memory state. A
/// full table leaves the state with id 0: its pages are then charged to the
/// nearest ancestor that has an id (see `charge_page_hook`).
fn register_memcg(state: &Arc<dyn ControllerState>, parent: Option<&Arc<dyn ControllerState>>) {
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
        let reused = MEMCG_FREE_IDS.lock().pop();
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
    *slots[id as usize - 1].entry.lock() = Some(MemcgEntry {
        state: state.clone(),
        parent: parent_id,
        offline: false,
    });
    memory.id.store(id, Ordering::Release);
}

/// Take `state`'s cgroup offline: it has been removed from the hierarchy.
/// Its id is released now if nothing is charged to it, else by the uncharge
/// that brings it to zero.
pub(super) fn offline_memcg(state: &Arc<dyn ControllerState>) {
    let Some(memory) = state.as_any().downcast_ref::<MemoryState>() else {
        return;
    };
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
    release_if_drained(id);
}

/// Release `id` if its cgroup is offline and nothing is charged to it any
/// more. Allocation-free: the free-id list has room for every id, and the
/// final `Arc` of the state, if this is it, is dropped after every lock is
/// released.
fn release_if_drained(id: narf_memory::MemcgId) {
    let Some(slots) = memcg_slots() else {
        return;
    };
    let released = {
        let mut entry = slots[id as usize - 1].entry.lock();
        let drained = entry.as_ref().is_some_and(|e| {
            e.offline
                && e.state
                    .as_any()
                    .downcast_ref::<MemoryState>()
                    .is_some_and(|m| m.current.load(Ordering::Acquire) == 0)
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

    let mut levels: Vec<Arc<dyn ControllerState>> = Vec::new();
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
            Ok(now) => {
                m.finish_reserved_charge(now);
            }
            Err(deficit) if force => {
                let now = m.current.fetch_add(bytes, Ordering::AcqRel) + bytes;
                m.peak.fetch_max(now, Ordering::AcqRel);
                m.note_max_event();
                queue_background_reclaim(deficit);
            }
            Err(deficit) => {
                m.note_max_event();
                queue_background_reclaim(deficit);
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
    Ok(leaf)
}

/// `narf_memory` page-uncharge hook: return `bytes` to memory cgroup `id` and
/// each ancestor it was charged through. Runs on frame-free paths with any
/// lock held: allocation-free, per-slot locks only, no lock held across the
/// counter updates.
fn uncharge_page_hook(id: narf_memory::MemcgId, bytes: u64) {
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
        let current = next;
        let (state, parent, offline) = {
            let entry = slots[current as usize - 1].entry.lock();
            match entry.as_ref() {
                Some(e) => (e.state.clone(), e.parent, e.offline),
                None => break,
            }
        };
        if let Some(m) = state.as_any().downcast_ref::<MemoryState>() {
            m.uncharge(bytes);
        }
        drop(state);
        if offline {
            release_if_drained(current);
        }
        next = parent;
    }
}

/// `narf_memory` memcg-OOM hook, run by the OOM reaper with no allocator or
/// address-space lock held (Linux `mem_cgroup_out_of_memory`): kill one
/// process inside memory cgroup `id`'s subtree, chosen by the OOM policy; if
/// none is eligible, the task whose charge was refused. Returns whether a
/// victim was queued.
fn memcg_oom_hook(id: narf_memory::MemcgId, pid: u64) -> bool {
    let state = memcg_slots().and_then(|slots| {
        if id == 0 || id as usize > MEMCG_ID_MAX {
            return None;
        }
        slots[id as usize - 1]
            .entry
            .lock()
            .as_ref()
            .map(|e| e.state.clone())
    });
    let members = state.as_ref().and_then(super::memcg_member_pids);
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
                (pid != 0)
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
        super::with_existing_chain_states(victim, "memory", |s| {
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

#[derive(Debug)]
pub struct MemoryController;

impl Controller for MemoryController {
    fn name(&self) -> &'static str {
        "memory"
    }

    fn new_state(&self, parent: Option<Arc<dyn ControllerState>>) -> Arc<dyn ControllerState> {
        ensure_hook_installed();
        let state: Arc<dyn ControllerState> = Arc::new(MemoryState {
            id: AtomicU32::new(0),
            parent: parent.clone(),
            current: AtomicU64::new(0),
            peak: AtomicU64::new(0),
            swap_current: AtomicU64::new(0),
            swap_peak: AtomicU64::new(0),
            zswap_current: AtomicU64::new(0),
            min: IrqSafeSpinLock::new(0),
            low: IrqSafeSpinLock::new(0),
            high: IrqSafeSpinLock::new(None),
            max: IrqSafeSpinLock::new(None),
            swap_high: IrqSafeSpinLock::new(None),
            swap_max: IrqSafeSpinLock::new(None),
            zswap_max: IrqSafeSpinLock::new(None),
            events: [const { AtomicU64::new(0) }; MEMORY_EVENTS],
            events_local: [const { AtomicU64::new(0) }; MEMORY_EVENTS],
            pages: [const { [const { AtomicU64::new(0) }; PAGE_KINDS] }; MAX_NUMA_NODES],
            oom_group: AtomicBool::new(false),
            zswap_writeback: AtomicBool::new(true),
        });
        register_memcg(&state, parent.as_ref());
        state
    }
}

#[derive(Debug)]
pub struct MemoryState {
    /// This cgroup's `MemcgId` (0 = none: id table full, or released).
    id: AtomicU32,
    /// The nearest ancestor's memory state; events propagate up through it.
    parent: Option<Arc<dyn ControllerState>>,
    /// `memory.current` — live charged bytes for this level.
    current: AtomicU64,
    /// `memory.peak` — high-water mark of `current`.
    peak: AtomicU64,
    swap_current: AtomicU64,
    /// `memory.swap.peak` — high-water mark of `swap_current`.
    swap_peak: AtomicU64,
    /// `memory.zswap.current` — accounting-only (no zswap seam in the
    /// allocator), so this stays 0 like `swap_current`.
    zswap_current: AtomicU64,
    min: IrqSafeSpinLock<u64>,
    low: IrqSafeSpinLock<u64>,
    /// `None` = "max".
    high: IrqSafeSpinLock<Option<u64>>,
    max: IrqSafeSpinLock<Option<u64>>,
    /// `memory.swap.high` — stored; swap is not charged to cgroups yet.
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
    /// `memory.oom.group` — kill the cgroup as a unit on OOM
    /// (systemd `OOMPolicy=kill`). Acted on in
    /// [`memcg_oom_hook`]: every member is queued for the OOM
    /// reaper and `oom_group_kill` counts the group kill.
    oom_group: AtomicBool,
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
    kind as usize
}

/// `narf_memory` page-statistics hook: a charged user page of `kind` on
/// `node` came (`delta > 0`) or went for memory cgroup `id`. Walks the same
/// id chain as `uncharge_page_hook`; allocation-free.
fn page_stat_hook(id: narf_memory::MemcgId, node: usize, kind: MemcgPageKind, delta: i64) {
    let Some(slots) = memcg_slots() else {
        return;
    };
    let node = node.min(MAX_NUMA_NODES - 1);
    let mut next = id;
    for _ in 0..MEMCG_ID_MAX {
        if next == 0 || next as usize > MEMCG_ID_MAX {
            break;
        }
        let (state, parent) = {
            let entry = slots[next as usize - 1].entry.lock();
            match entry.as_ref() {
                Some(e) => (e.state.clone(), e.parent),
                None => break,
            }
        };
        if let Some(m) = state.as_any().downcast_ref::<MemoryState>() {
            m.add_pages(node, kind, delta);
        }
        drop(state);
        next = parent;
    }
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

fn locked_u64_line(value: &IrqSafeSpinLock<u64>) -> String {
    let value = *value.lock();
    format!("{value}\n")
}

fn parse_limit(buf: &[u8]) -> Result<Option<u64>, FsError> {
    let t = core::str::from_utf8(buf)
        .map_err(|_| FsError::InvalidData)?
        .trim();
    if t == "max" {
        Ok(None)
    } else {
        t.parse::<u64>().map(Some).map_err(|_| FsError::InvalidData)
    }
}

fn parse_u64(buf: &[u8]) -> Result<u64, FsError> {
    core::str::from_utf8(buf)
        .map_err(|_| FsError::InvalidData)?
        .trim()
        .parse::<u64>()
        .map_err(|_| FsError::InvalidData)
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
                Ok(_) => return Ok(next),
                Err(actual) => current = actual,
            }
        }
    }

    /// Complete telemetry for an already-reserved hierarchy charge and return
    /// its high-pressure deficit from the same limit snapshot used for the
    /// event decision.
    fn finish_reserved_charge(&self, now: u64) -> u64 {
        self.peak.fetch_max(now, Ordering::AcqRel);
        if let Some(high) = *self.high.lock() {
            if now > high {
                // high is a throttle, not a wall: record only.
                self.memory_event(MemoryEvent::High);
                // memory.min/low protection (#4117): background
                // reclaim may only take what is above the
                // effective low floor, so the published deficit
                // is capped at the reclaimable bytes.
                let reclaimable =
                    memory_reclaimable(now, self.effective_protection(now), MemoryPressure::Normal);
                return (now - high).min(reclaimable);
            }
        }
        0
    }

    /// Effective `memory.min`/`memory.low` protection for this
    /// level at `usage`: own values capped by every ancestor's
    /// effective protection and by usage (Linux
    /// `effective_protection`).
    fn effective_protection(&self, usage: u64) -> MemoryProtection {
        let own = MemoryProtection {
            min: *self.min.lock(),
            low: *self.low.lock(),
        };
        let parent = match self.parent.as_ref() {
            Some(parent) => match parent.as_any().downcast_ref::<MemoryState>() {
                Some(parent) => parent.effective_protection(usage),
                None => MemoryProtection {
                    min: u64::MAX,
                    low: u64::MAX,
                },
            },
            None => MemoryProtection {
                min: u64::MAX,
                low: u64::MAX,
            },
        };
        memory_effective_protection(own, parent, usage)
    }

    /// Deterministically place a competing current update after this caller's
    /// initial load. The CAS must observe it and refuse a stale max decision.
    #[doc(hidden)]
    pub fn reservation_interleaving_for_test(&self, amount: u64) -> bool {
        let result = self.try_reserve_charge_with(amount, || {
            self.current.fetch_add(amount, Ordering::AcqRel);
        });
        let current = self.current.load(Ordering::Acquire);
        self.uncharge(amount);
        result.is_err() && current == amount
    }

    /// Uncharge `amount` bytes, saturating at 0 so a free that races a
    /// fresh/zeroed state can never underflow.
    fn uncharge(&self, amount: u64) {
        let mut cur = self.current.load(Ordering::Acquire);
        loop {
            let next = cur.saturating_sub(amount);
            match self
                .current
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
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
        let event = event as usize;
        self.events_local[event].fetch_add(1, Ordering::Relaxed);
        let mut level = Some(self);
        while let Some(m) = level {
            m.events[event].fetch_add(1, Ordering::Relaxed);
            level = m
                .parent
                .as_ref()
                .and_then(|p| p.as_any().downcast_ref::<MemoryState>());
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
        // What is charged but is not a user page: the pid-keyed charges (BPF
        // maps, zswap payloads), which Linux charges as kernel memory.
        let kernel = current.saturating_sub(anon + file);
        let mut s = String::new();
        let mut line = |key: &str, value: u64| {
            s.push_str(key);
            s.push(' ');
            s.push_str(&format!("{value}\n"));
        };
        line("anon", anon);
        line("file", file);
        line("kernel", kernel);
        for key in [
            "kernel_stack",
            "pagetables",
            "sec_pagetables",
            "percpu",
            "sock",
            "vmalloc",
        ] {
            line(key, 0);
        }
        line("shmem", shmem);
        for key in STAT_ZERO_MID {
            line(key, 0);
        }
        // No per-cgroup LRU aging: every charged page reads as active, so the
        // working set (usage minus inactive_file) stays the usage. Shmem is
        // swap-backed and sits on the anon lists, as in Linux.
        line("inactive_anon", 0);
        line("active_anon", anon + shmem);
        line("inactive_file", 0);
        line("active_file", file_only);
        for key in STAT_ZERO_TAIL {
            line(key, 0);
        }
        s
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
        line("anon", &anon);
        line("file", &|nid| file_only(nid) + shmem(nid));
        for key in ["kernel_stack", "pagetables", "sec_pagetables"] {
            line(key, &|_| 0);
        }
        line("shmem", &shmem);
        for key in NUMA_ZERO_MID {
            line(key, &|_| 0);
        }
        line("inactive_anon", &|_| 0);
        line("active_anon", &|nid| anon(nid) + shmem(nid));
        line("inactive_file", &|_| 0);
        line("active_file", &file_only);
        for key in NUMA_ZERO_TAIL {
            line(key, &|_| 0);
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
            "memory.min" => locked_u64_line(&self.min),
            "memory.low" => locked_u64_line(&self.low),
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

    fn write(&self, file: &str, buf: &[u8]) -> Result<(), FsError> {
        match file {
            "memory.min" => {
                *self.min.lock() = parse_u64(buf)?;
                Ok(())
            }
            "memory.low" => {
                *self.low.lock() = parse_u64(buf)?;
                Ok(())
            }
            "memory.high" => {
                *self.high.lock() = parse_limit(buf)?;
                Ok(())
            }
            "memory.max" => {
                *self.max.lock() = parse_limit(buf)?;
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
            "memory.reclaim" => {
                // "<bytes>[ swappiness=<n>]". Parsed for validity;
                // NARF has no reclaim path, so accepting the request
                // is a no-op (the charged pages stay). Linux returns
                // success for whatever it managed to reclaim.
                let text = core::str::from_utf8(buf).map_err(|_| FsError::InvalidData)?;
                let mut it = text.split_whitespace();
                let amount = it.next().ok_or(FsError::InvalidData)?;
                amount.parse::<u64>().map_err(|_| FsError::InvalidData)?;
                for tok in it {
                    let (key, val) = tok.split_once('=').ok_or(FsError::InvalidData)?;
                    if key != "swappiness" {
                        return Err(FsError::InvalidData);
                    }
                    val.parse::<u64>().map_err(|_| FsError::InvalidData)?;
                }
                Ok(())
            }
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

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// cgroup-v2 `memory.min` / `memory.low` reclaim protection
/// (#4117; Linux memcg `mem_cgroup_protection` / `effective_protection`,
/// mm/memcontrol.c): min is hard protection (reclaim only if nothing
/// else can be reclaimed), low is best-effort. A child's effective
/// protection is bounded by its parent's: protection cannot be
/// created by nesting. This is the computation reclaim must consult;
/// storing the values without it is the current gap.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MemoryProtection {
    pub min: u64,
    pub low: u64,
}

/// Effective protection of a node given its parent's effective
/// protection and the node's current usage: Linux caps each level at
/// `min(own, parent_effective)` and never protects more than is in
/// use. `low` is additionally capped at `min`'s level semantics:
/// effective low is at least effective min.
pub fn memory_effective_protection(
    own: MemoryProtection,
    parent_effective: MemoryProtection,
    usage: u64,
) -> MemoryProtection {
    let min = own.min.min(parent_effective.min).min(usage);
    let low = own
        .low
        .min(parent_effective.low.max(parent_effective.min))
        .min(usage)
        .max(min);
    MemoryProtection { min, low }
}

/// Reclaim pressure classification for a cgroup at `usage` bytes:
/// below min is protected, between min and low is best-effort
/// protected, above low is fully reclaimable. When the whole system
/// is under pressure and nothing unprotected remains, Linux reclaims
/// past low, then past min as a last resort.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemoryReclaimClass {
    BelowMin,
    BelowLow,
    AboveLow,
}

pub fn memory_reclaim_class(usage: u64, effective: MemoryProtection) -> MemoryReclaimClass {
    if usage <= effective.min {
        MemoryReclaimClass::BelowMin
    } else if usage <= effective.low {
        MemoryReclaimClass::BelowLow
    } else {
        MemoryReclaimClass::AboveLow
    }
}

/// Bytes reclaim may take from this cgroup in one pass given the
/// pressure level: normal reclaim stops at low, forced reclaim
/// (nothing else left) stops at min, emergency reclaim takes all.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemoryPressure {
    Normal,
    Forced,
    Emergency,
}

pub fn memory_reclaimable(
    usage: u64,
    effective: MemoryProtection,
    pressure: MemoryPressure,
) -> u64 {
    let floor = match pressure {
        MemoryPressure::Normal => effective.low,
        MemoryPressure::Forced => effective.min,
        MemoryPressure::Emergency => 0,
    };
    usage.saturating_sub(floor)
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
    fn effective_protection_capped_by_parent_and_usage() {
        let own = MemoryProtection { min: 500, low: 800 };
        let parent = MemoryProtection { min: 300, low: 400 };
        let eff = memory_effective_protection(own, parent, 1000);
        assert_eq!(eff.min, 300);
        assert_eq!(eff.low, 400);
        let eff = memory_effective_protection(own, parent, 200);
        assert_eq!(eff, MemoryProtection { min: 200, low: 200 });
    }

    #[test]
    fn reclaim_classes_and_amounts() {
        let eff = MemoryProtection { min: 100, low: 200 };
        assert_eq!(memory_reclaim_class(50, eff), MemoryReclaimClass::BelowMin);
        assert_eq!(memory_reclaim_class(150, eff), MemoryReclaimClass::BelowLow);
        assert_eq!(memory_reclaim_class(250, eff), MemoryReclaimClass::AboveLow);
        assert_eq!(memory_reclaimable(250, eff, MemoryPressure::Normal), 50);
        assert_eq!(memory_reclaimable(250, eff, MemoryPressure::Forced), 150);
        assert_eq!(memory_reclaimable(250, eff, MemoryPressure::Emergency), 250);
        assert_eq!(memory_reclaimable(50, eff, MemoryPressure::Normal), 0);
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
