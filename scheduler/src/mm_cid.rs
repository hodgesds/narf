// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Per-mm concurrency ids: Linux v7.1 `CONFIG_SCHED_MM_CID`
//! (`kernel/sched/sched.h` `mm_cid_*`, `kernel/sched/core.c`
//! `sched_mm_cid_*` / `mm_cid_fixup_*`, `include/linux/rseq_types.h`).
//!
//! Each thread that runs in an address space has a concurrency id (CID),
//! unique among the threads of that address space running at the same time
//! and smaller than the number of possible CPUs. `rseq(2)` publishes it as
//! `struct rseq::mm_cid`, and user space indexes per-CPU-like data with it.
//!
//! The allocation follows Linux's two modes. While the address space has no
//! more users than CIDs worth keeping (`max_cids`), every thread owns one CID
//! from fork to exit. When it has more, CIDs are owned by CPUs, and a thread
//! takes the one of the CPU it is switched in on. A mode switch walks the
//! threads (to CPU mode) or the CPUs (to task mode) and marks the CIDs still
//! in use with `MM_CID_TRANSIT`; such a CID is dropped when its holder is
//! switched out, so the walk never needs to stop a running thread.
//!
//! Linux serialises the walks against `mm_cid_switch_to` with the runqueue
//! lock of the CPU concerned, and `task_rq_lock` (the task's `pi_lock` and
//! its runqueue's lock) pins a task for a walk. NARF's switch path
//! (`cputime::transition`) holds no runqueue lock, so this module keeps one
//! lock per CPU, [`CPU_LOCKS`], which the switch path takes whenever the task
//! leaving or arriving takes part in CIDs, and a walk takes for the CPU it
//! examines; and one lock per task, `TaskCid::pin`, under which a task's
//! `TaskCputime::cpu` changes when it arrives on another CPU. Holding the
//! lock of a task's CPU and the task's own pins it: it cannot be switched in
//! or out anywhere while the walk looks at it. The task lock always nests
//! inside a CPU lock, and no path holds two CPU locks, so the CID allocator's
//! wait for a CID in transit, under one CPU lock, cannot block the switch
//! that frees it.

use alloc::boxed::Box;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{fence, AtomicPtr, AtomicU32, AtomicU64, Ordering};

use narf_lib::cpumask::CpuMask;
use narf_lib::percpu::MAX_CPUS;
use narf_lib::sync::IrqSafeSpinLock;

use crate::cputime::TaskCputime;

/// The task has no CID (`MM_CID_UNSET`).
pub const MM_CID_UNSET: u32 = 1 << 31;
/// The CID is owned by a CPU (`MM_CID_ONCPU`); in `mode`, CPU mode.
pub const MM_CID_ONCPU: u32 = 1 << 30;
/// The CID is dropped at the next switch-out (`MM_CID_TRANSIT`); in `mode`,
/// a mode switch is in progress.
pub const MM_CID_TRANSIT: u32 = 1 << 29;

#[inline]
const fn cid_on_cpu(cid: u32) -> bool {
    cid & MM_CID_ONCPU != 0
}

#[inline]
const fn cid_in_transit(cid: u32) -> bool {
    cid & MM_CID_TRANSIT != 0
}

#[inline]
const fn cpu_cid_to_cid(cid: u32) -> u32 {
    cid & !MM_CID_ONCPU
}

#[inline]
const fn cid_to_cpu_cid(cid: u32) -> u32 {
    cid | MM_CID_ONCPU
}

#[inline]
const fn cid_to_transit_cid(cid: u32) -> u32 {
    cid | MM_CID_TRANSIT
}

#[inline]
const fn cid_from_transit_cid(cid: u32) -> u32 {
    cid & !MM_CID_TRANSIT
}

/// None of `MM_CID_ONCPU`, `MM_CID_TRANSIT`, `MM_CID_UNSET` is set.
#[inline]
const fn cid_on_task(cid: u32) -> bool {
    cid < MM_CID_TRANSIT
}

/// `num_possible_cpus()`: the hard upper bound of every CID.
#[inline]
fn possible_cpus() -> u32 {
    narf_lib::smp::cpu_count().clamp(1, MAX_CPUS as u32)
}

/// A task's half (`struct sched_mm_cid`).
pub struct TaskCid {
    /// The address space whose CIDs the task uses, one strong reference
    /// leaked from an `Arc<MmCid>`; null while inactive (`active == 0`).
    mm: AtomicPtr<MmCid>,
    /// `sched_mm_cid::cid`.
    cid: AtomicU32,
    /// Held while the task's CPU changes, and by a walk that pins the task
    /// (Linux `pi_lock`'s part in `task_rq_lock`); see the module note.
    pin: IrqSafeSpinLock<()>,
}

impl TaskCid {
    pub const fn new() -> Self {
        Self {
            mm: AtomicPtr::new(core::ptr::null_mut()),
            cid: AtomicU32::new(MM_CID_UNSET),
            pin: IrqSafeSpinLock::new(()),
        }
    }

    /// `task_mm_cid`: the CID without its mode bits.
    #[inline]
    pub fn get(&self) -> u32 {
        self.cid.load(Ordering::Relaxed) & !(MM_CID_ONCPU | MM_CID_TRANSIT)
    }

    /// The raw `sched_mm_cid::cid`, with its mode bits.
    #[inline]
    pub fn raw(&self) -> u32 {
        self.cid.load(Ordering::Relaxed)
    }

    /// Whether the task takes part in an address space's CIDs.
    #[inline]
    pub fn active(&self) -> bool {
        !self.mm.load(Ordering::Acquire).is_null()
    }

    #[inline]
    pub(crate) fn mm_ptr(&self) -> *const MmCid {
        self.mm.load(Ordering::Acquire)
    }
}

impl Default for TaskCid {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for TaskCid {
    fn drop(&mut self) {
        // A task leaves through `detach` (exit, exec, the slot's end), which
        // releases this reference; this only covers a task that never did.
        let mm = *self.mm.get_mut();
        if !mm.is_null() {
            // SAFETY: a non-null `mm` is one reference leaked by `attach`.
            drop(unsafe { Arc::from_raw(mm) });
        }
    }
}

impl core::fmt::Debug for TaskCid {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TaskCid")
            .field("active", &self.active())
            .field("cid", &self.raw())
            .finish()
    }
}

/// Index of the lock that pins a task whose `TaskCputime::cpu` is `cpu`:
/// the CPU's own, or [`UNPLACED`] before the task's first run.
#[inline]
fn lock_index(cpu: u32) -> usize {
    if (cpu as usize) < MAX_CPUS {
        cpu as usize
    } else {
        UNPLACED
    }
}

/// The lock of tasks that have not run yet (`TaskCputime::cpu == u32::MAX`).
const UNPLACED: usize = MAX_CPUS;

#[repr(align(64))]
struct CacheLine<T>(T);

/// The runqueue locks Linux holds around `mm_cid_switch_to` and takes for a
/// remote fixup, and one for the tasks that have not run yet; see the
/// module note.
static CPU_LOCKS: [CacheLine<IrqSafeSpinLock<()>>; MAX_CPUS + 1] =
    [const { CacheLine(IrqSafeSpinLock::new(())) }; MAX_CPUS + 1];

/// What `mm_mm_cid::lock` protects.
struct Users {
    /// `mm_mm_cid::users`.
    users: u32,
    /// `mm_mm_cid::nr_cpus_allowed`: weight of `cpus_allowed`.
    nr_cpus_allowed: u32,
    /// `mm_mm_cid::pcpu_thrs`: below this many users, back to task mode;
    /// 0 while in task mode.
    pcpu_thrs: u32,
    /// `mm_mm_cid::update_deferred`.
    update_deferred: bool,
    /// `mm_cpus_allowed(mm)`: the union of its threads' affinities.
    cpus_allowed: CpuMask,
    /// `mm_mm_cid::user_list`.
    members: Vec<Weak<TaskCputime>>,
}

/// An address space's half (`struct mm_mm_cid` and `mm_cidmask`).
pub struct MmCid {
    /// `mm_mm_cid::mode`: 0 (task mode) or [`MM_CID_ONCPU`] (CPU mode), with
    /// [`MM_CID_TRANSIT`] while a fixup walks.
    mode: AtomicU32,
    /// `mm_mm_cid::max_cids`.
    max_cids: AtomicU32,
    /// `mm_mm_cid::pcpu[cpu].cid`.
    pcpu: Box<[AtomicU32]>,
    /// `mm_cidmask`: the CIDs in use.
    cidmask: [AtomicU64; MAX_CPUS / 64],
    /// `mm_mm_cid::lock`.
    lock: IrqSafeSpinLock<Users>,
    /// `mm_mm_cid::mutex`: one fork, exit or affinity fixup at a time. A
    /// spin lock that masks interrupts, so that the slot-drop and exec paths
    /// can reach it under the scheduler's queue locks; a fixup is bounded by
    /// the CPUs and the threads it walks.
    mutex: IrqSafeSpinLock<()>,
}

impl core::fmt::Debug for MmCid {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MmCid")
            .field("mode", &self.mode.load(Ordering::Relaxed))
            .field("max_cids", &self.max_cids.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl MmCid {
    /// `mm_alloc_cid` + `mm_init_cid`: a new address space whose creator may
    /// run on `cpus_allowed`.
    pub fn new(cpus_allowed: CpuMask) -> Arc<Self> {
        let slots = narf_lib::smp::cpu_id_bound().max(possible_cpus() as usize);
        Arc::new(Self {
            mode: AtomicU32::new(0),
            max_cids: AtomicU32::new(0),
            pcpu: (0..slots).map(|_| AtomicU32::new(0)).collect(),
            cidmask: [const { AtomicU64::new(0) }; MAX_CPUS / 64],
            lock: IrqSafeSpinLock::new(Users {
                users: 0,
                nr_cpus_allowed: cpus_allowed.count() as u32,
                pcpu_thrs: 0,
                update_deferred: false,
                cpus_allowed,
                members: Vec::new(),
            }),
            mutex: IrqSafeSpinLock::new(()),
        })
    }

    #[inline]
    fn pcp(&self, cpu: usize) -> Option<&AtomicU32> {
        self.pcpu.get(cpu)
    }

    /// `mm_drop_cid`.
    #[inline]
    fn drop_cid(&self, cid: u32) {
        let cid = cid as usize;
        if let Some(word) = self.cidmask.get(cid / 64) {
            word.fetch_and(!(1u64 << (cid % 64)), Ordering::Release);
        }
    }

    /// `__mm_get_cid`: the first free CID below `max_cids`, or
    /// [`MM_CID_UNSET`] when there is none or another CPU took it first.
    fn try_get_cid(&self, max_cids: u32) -> u32 {
        let max = (max_cids as usize).min(MAX_CPUS);
        for (index, word) in self.cidmask.iter().enumerate().take(max.div_ceil(64)) {
            let base = index * 64;
            let valid = if max - base >= 64 {
                u64::MAX
            } else {
                (1u64 << (max - base)) - 1
            };
            let free = !word.load(Ordering::Relaxed) & valid;
            if free == 0 {
                continue;
            }
            let bit = free.trailing_zeros();
            if word.fetch_or(1u64 << bit, Ordering::AcqRel) & (1u64 << bit) != 0 {
                return MM_CID_UNSET;
            }
            return (base as u32) + bit;
        }
        MM_CID_UNSET
    }

    /// `mm_get_cid`: there is always one below the possible CPUs once the
    /// CIDs in transit have been dropped.
    fn get_cid(&self) -> u32 {
        let mut cid = self.try_get_cid(self.max_cids.load(Ordering::Acquire));
        while cid == MM_CID_UNSET {
            core::hint::spin_loop();
            cid = self.try_get_cid(possible_cpus());
        }
        cid
    }

    /// `mm_cid_converge`: move `orig_cid` below `max_cids` if a CID is free
    /// there, keeping its CPU-ownership bit.
    fn converge(&self, orig_cid: u32, max_cids: u32) -> u32 {
        let cid = cpu_cid_to_cid(orig_cid);
        if cid < max_cids {
            return orig_cid;
        }
        let new_cid = self.try_get_cid(max_cids);
        if new_cid != MM_CID_UNSET {
            self.drop_cid(cid);
            return new_cid | (orig_cid & MM_CID_ONCPU);
        }
        orig_cid
    }

    /// `mm_drop_cid_on_cpu`: the CPU gives its CID back to the pool. The
    /// slot keeps the number without the ONCPU bit, as Linux keeps it.
    fn drop_cid_on_cpu(&self, pcp: &AtomicU32) {
        let cid = pcp.load(Ordering::Relaxed);
        if cid_on_cpu(cid) {
            let cid = cpu_cid_to_cid(cid);
            pcp.store(cid, Ordering::Relaxed);
            self.drop_cid(cid);
        }
    }

    /// The mode and its CID bound, for tests and `/proc`-style inspection.
    pub fn mode(&self) -> (u32, u32) {
        (
            self.mode.load(Ordering::Acquire),
            self.max_cids.load(Ordering::Acquire),
        )
    }

    /// `mm_mm_cid::users`.
    pub fn users(&self) -> u32 {
        self.lock.lock().users
    }
}

/// `mm_unset_cid_on_task`.
fn unset_cid_on_task(t: &TaskCputime, mm: &MmCid) {
    let cid = t.mm_cid.cid.swap(MM_CID_UNSET, Ordering::Relaxed);
    if cid_on_task(cid) {
        mm.drop_cid(cid);
    }
}

/// `mm_cid_update_task_cid`: a new CID is a new id for rseq.
#[inline]
fn update_task_cid(t: &TaskCputime, cid: u32) {
    if t.mm_cid.cid.load(Ordering::Relaxed) != cid {
        t.mm_cid.cid.store(cid, Ordering::Relaxed);
        t.rseq.set_ids_changed();
    }
}

/// `mm_cid_update_pcpu_cid`, which Linux runs at every switch-in. The store
/// is skipped when it would not change the value, which keeps the threads
/// of one address space on different CPUs from writing a shared line.
#[inline]
fn update_pcpu_cid(pcp: &AtomicU32, cid: u32) {
    if pcp.load(Ordering::Relaxed) != cid {
        pcp.store(cid, Ordering::Relaxed);
    }
}

/// `mm_cid_from_cpu`: CPU mode.
fn from_cpu(t: &TaskCputime, mm: &MmCid, pcp: &AtomicU32, mut cpu_cid: u32, mode: u32) {
    let tcid = t.mm_cid.cid.load(Ordering::Relaxed);
    let max_cids = mm.max_cids.load(Ordering::Acquire);
    if cid_on_cpu(cpu_cid & tcid) {
        if cpu_cid_to_cid(cpu_cid) < max_cids {
            update_task_cid(t, cpu_cid);
            return;
        }
        cpu_cid = mm.converge(cpu_cid, max_cids);
    } else {
        // Hand over or drop the task-owned CID.
        if cid_on_task(tcid) {
            if cid_on_cpu(cpu_cid) {
                unset_cid_on_task(t, mm);
            } else {
                cpu_cid = cid_to_cpu_cid(tcid);
            }
        }
        if !cid_on_cpu(cpu_cid) {
            cpu_cid = cid_to_cpu_cid(mm.get_cid());
        }
        if mode & MM_CID_TRANSIT != 0 {
            cpu_cid = cpu_cid_to_cid(cpu_cid) | MM_CID_TRANSIT;
        }
    }
    update_pcpu_cid(pcp, cpu_cid);
    update_task_cid(t, cpu_cid);
}

/// `mm_cid_from_task`: task mode.
fn from_task(t: &TaskCputime, mm: &MmCid, pcp: &AtomicU32, cpu_cid: u32, mode: u32) {
    let mut tcid = t.mm_cid.cid.load(Ordering::Relaxed);
    let max_cids = mm.max_cids.load(Ordering::Acquire);
    if cid_on_task(tcid | cpu_cid) {
        if tcid < max_cids {
            update_pcpu_cid(pcp, tcid);
            return;
        }
        tcid = mm.converge(tcid, max_cids);
    } else {
        // Hand over or drop the CPU-owned CID.
        if cid_on_cpu(cpu_cid) {
            if cid_on_task(tcid) {
                mm.drop_cid_on_cpu(pcp);
            } else {
                tcid = cpu_cid_to_cid(cpu_cid);
            }
        }
        if !cid_on_task(tcid) {
            tcid = mm.get_cid();
        }
        tcid |= mode & MM_CID_TRANSIT;
    }
    update_pcpu_cid(pcp, tcid);
    update_task_cid(t, tcid);
}

/// `mm_cid_schedin`.
fn schedin(next: &TaskCputime, mm: &MmCid, cpu: usize) {
    let Some(pcp) = mm.pcp(cpu) else {
        return;
    };
    let cpu_cid = pcp.load(Ordering::Relaxed);
    let mode = mm.mode.load(Ordering::Acquire);
    if !cid_on_cpu(mode) {
        from_task(next, mm, pcp, cpu_cid, mode);
    } else {
        from_cpu(next, mm, pcp, cpu_cid, mode);
    }
}

/// `mm_cid_schedout`: a CID in transit goes back, or to the CPU when the
/// mode switch has finished and it is in range.
fn schedout(prev: &TaskCputime, mm: &MmCid, cpu: usize) {
    let tcid = prev.mm_cid.cid.load(Ordering::Relaxed);
    if !cid_in_transit(tcid) {
        return;
    }
    let mode = mm.mode.load(Ordering::Acquire);
    let mut cid = cid_from_transit_cid(tcid);
    if !cid_in_transit(mode) && cid < mm.max_cids.load(Ordering::Acquire) {
        if cid_on_cpu(mode) {
            cid = cid_to_cpu_cid(cid);
        }
        if let Some(pcp) = mm.pcp(cpu) {
            update_pcpu_cid(pcp, cid);
        }
        prev.mm_cid.cid.store(cid, Ordering::Relaxed);
    } else {
        mm.drop_cid(cid);
        prev.mm_cid.cid.store(MM_CID_UNSET, Ordering::Relaxed);
    }
}

/// What [`switch_to`] found for the task arriving on the CPU.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Arrival {
    /// The CPU it had: `u32::MAX` before its first run, and the switching
    /// CPU itself when there is no arriving task.
    pub(crate) from: u32,
    /// Its CID changed hands here (`mm_cid_update_task_cid`, which marks
    /// the ids changed).
    pub(crate) cid_changed: bool,
}

/// `mm_cid_switch_to` for the switch on `cpu` from `prev` to `next` (either
/// null), with `install` publishing `next` as the CPU's current task.
/// Records `next`'s CPU and reports the one it had and whether its CID
/// changed.
///
/// Linux runs this only for a real context switch, so a CID never changes
/// without `rseq_sched_switch_event` following. NARF's switch point also
/// sees a task leave for the executor and come back with nothing run in
/// between, where a fixup made meanwhile can hand it another CID; the
/// caller treats such an arrival as a switch.
///
/// # Safety
/// Interrupts masked on `cpu`, the calling CPU; `prev` and `next` are null
/// or live `TaskCputime`s, `prev` the task leaving this CPU and `next` the
/// one arriving, which runs nowhere else.
#[inline]
pub(crate) unsafe fn switch_to(
    cpu: usize,
    prev: *const TaskCputime,
    next: *const TaskCputime,
    install: impl FnOnce(),
) -> Arrival {
    // SAFETY: caller contract.
    let prev = unsafe { prev.as_ref() };
    // SAFETY: caller contract.
    let next = unsafe { next.as_ref() };
    let prev_mm = prev.map_or(core::ptr::null(), |p| p.mm_cid.mm_ptr());
    let next_mm = next.map_or(core::ptr::null(), |n| n.mm_cid.mm_ptr());
    let here = cpu as u32;
    if prev_mm.is_null() && next_mm.is_null() {
        install();
        return Arrival {
            from: next.map_or(here, |n| n.cpu_swap(here)),
            cid_changed: false,
        };
    }
    let _rq = CPU_LOCKS[cpu].0.lock();
    let from = match next {
        // Only this CPU changes the CPU of the task it installs; a walk that
        // pinned the task where it was finishes first (module note).
        Some(n) if !next_mm.is_null() && n.cpu_load() != here => {
            let _pin = n.mm_cid.pin.lock();
            n.cpu_swap(here)
        }
        Some(n) => n.cpu_swap(here),
        None => here,
    };
    install();
    if let Some(p) = prev.filter(|_| !prev_mm.is_null()) {
        // SAFETY: a member's `mm` holds a reference until `detach`, which
        // runs in its own context or after its last run, never while it is
        // being switched.
        schedout(p, unsafe { &*prev_mm }, cpu);
    }
    let mut cid_changed = false;
    if let Some(n) = next.filter(|_| !next_mm.is_null()) {
        // Only this CPU changes the CID of the task it holds the lock of and
        // has just made current (module note), so the comparison is exact.
        let before = n.mm_cid.raw();
        // SAFETY: as for `prev`.
        schedin(n, unsafe { &*next_mm }, cpu);
        cid_changed = n.mm_cid.raw() != before;
    }
    Arrival { from, cid_changed }
}

/// `__mm_update_max_cids`.
fn update_max_cids_raw(mm: &MmCid, st: &Users) {
    let opt = st.nr_cpus_allowed.min(st.users);
    let max = (opt + opt / 4).min(possible_cpus());
    mm.max_cids.store(max, Ordering::Release);
}

/// `mm_cid_calc_pcpu_thrs`.
fn calc_pcpu_thrs(st: &Users) -> u32 {
    let opt = st.nr_cpus_allowed.min(st.users);
    (opt - opt / 4).min(possible_cpus() / 2).max(1)
}

/// `mm_update_max_cids`: whether the mode must flip; if so it is flipped,
/// with `MM_CID_TRANSIT` set for the fixup to clear.
fn update_max_cids(mm: &MmCid, st: &mut Users) -> bool {
    let mode = mm.mode.load(Ordering::Relaxed);
    let percpu = cid_on_cpu(mode);
    st.update_deferred = false;
    update_max_cids_raw(mm, st);
    let max = mm.max_cids.load(Ordering::Relaxed);
    if !percpu {
        if st.users > max {
            st.pcpu_thrs = calc_pcpu_thrs(st);
        }
    } else if st.users < st.pcpu_thrs {
        st.pcpu_thrs = 0;
    }
    if percpu == (st.pcpu_thrs != 0) {
        return false;
    }
    mm.mode
        .store(mode ^ (MM_CID_TRANSIT | MM_CID_ONCPU), Ordering::Release);
    fence(Ordering::SeqCst);
    true
}

/// `mm_cid_complete_transit`.
fn complete_transit(mm: &MmCid, mode: u32) {
    fence(Ordering::SeqCst);
    mm.mode.store(mode, Ordering::Release);
}

/// `mm_cid_transit_to_task`.
fn transit_to_task(t: &TaskCputime, pcp: &AtomicU32) {
    let tcid = t.mm_cid.cid.load(Ordering::Relaxed);
    if cid_on_cpu(tcid) {
        let cid = cid_to_transit_cid(cpu_cid_to_cid(tcid));
        t.mm_cid.cid.store(cid, Ordering::Relaxed);
        pcp.store(cid, Ordering::Relaxed);
    }
}

/// `mm_cid_transit_to_cpu`.
fn transit_to_cpu(t: &TaskCputime, pcp: &AtomicU32) {
    let tcid = t.mm_cid.cid.load(Ordering::Relaxed);
    if cid_on_task(tcid) {
        let cid = cid_to_transit_cid(tcid);
        t.mm_cid.cid.store(cid, Ordering::Relaxed);
        pcp.store(cid, Ordering::Relaxed);
    }
}

/// The members of `mm`, by address, for a walk that must recognise a CPU's
/// current task without touching a task that may not be one of them.
/// Stable for the walk: members change only under `mutex`, which it holds.
fn member_addrs(st: &Users) -> Vec<usize> {
    let mut addrs: Vec<usize> = st.members.iter().map(|w| w.as_ptr() as usize).collect();
    addrs.sort_unstable();
    addrs
}

/// `mm_cid_fixup_cpus_to_tasks`: back to task mode. A CPU-owned CID goes to
/// the task running there with the transit bit set, or back to the pool.
fn fixup_cpus_to_tasks(mm: &MmCid, members: &[usize]) {
    for (cpu, pcp) in mm.pcpu.iter().enumerate() {
        let _rq = CPU_LOCKS[cpu].0.lock();
        let curr = crate::cputime::cpu_current_task(cpu);
        let curr = if members.binary_search(&(curr as usize)).is_ok() {
            // SAFETY: a member installed on `cpu` stays installed, and so
            // live, while the CPU's lock is held (see the module note).
            unsafe { curr.as_ref() }
        } else {
            None
        };
        if cid_on_cpu(pcp.load(Ordering::Relaxed)) {
            match curr {
                Some(t) => transit_to_task(t, pcp),
                None => mm.drop_cid_on_cpu(pcp),
            }
        } else if let Some(t) = curr {
            let cid = t.mm_cid.cid.load(Ordering::Relaxed);
            if !cid_in_transit(cid) {
                let cid = cid_to_transit_cid(cid);
                t.mm_cid.cid.store(cid, Ordering::Relaxed);
                pcp.store(cid, Ordering::Relaxed);
            }
        }
    }
    complete_transit(mm, 0);
}

/// `mm_cid_fixup_task_to_cpu`: to CPU mode, for one task. Holding the locks
/// of the task's CPU and of the task pins it (module note); a task running
/// there puts its CID in transit, any other gives it back.
fn fixup_task_to_cpu(t: &TaskCputime, mm: &MmCid) {
    loop {
        let cpu = t.cpu_load();
        let index = lock_index(cpu);
        let _rq = CPU_LOCKS[index].0.lock();
        let _pin = t.mm_cid.pin.lock();
        if t.cpu_load() != cpu {
            continue;
        }
        if cid_on_task(t.mm_cid.cid.load(Ordering::Relaxed)) {
            let running =
                index != UNPLACED && core::ptr::eq(crate::cputime::cpu_current_task(index), t);
            match mm.pcp(index).filter(|_| running) {
                Some(pcp) => transit_to_cpu(t, pcp),
                None => unset_cid_on_task(t, mm),
            }
        }
        return;
    }
}

/// `mm_cid_fixup_tasks_to_cpus`, `current` excepted (it has already handed
/// its CID over).
fn fixup_tasks_to_cpus(mm: &MmCid, members: Vec<Weak<TaskCputime>>, current: *const TaskCputime) {
    for t in members.iter().filter_map(Weak::upgrade) {
        if !core::ptr::eq(Arc::as_ptr(&t), current) {
            fixup_task_to_cpu(&t, mm);
        }
    }
    complete_transit(mm, MM_CID_ONCPU);
}

/// `sched_mm_cid_add_user`.
fn add_user(t: &Arc<TaskCputime>, mm: &Arc<MmCid>, st: &mut Users) -> bool {
    t.mm_cid
        .mm
        .store(Arc::into_raw(mm.clone()).cast_mut(), Ordering::Release);
    st.members.push(Arc::downgrade(t));
    st.users += 1;
    update_max_cids(mm, st)
}

/// The running task when it uses `mm`, else null.
fn current_in(mm: &MmCid) -> *const TaskCputime {
    let current = crate::cputime::current_task();
    // SAFETY: the running task's TaskCputime lives while it runs.
    match unsafe { current.as_ref() } {
        Some(c) if core::ptr::eq(c.mm_cid.mm_ptr(), mm) => current,
        _ => core::ptr::null(),
    }
}

/// `sched_mm_cid_fork` (and, for a task that has just exec'd,
/// `sched_mm_cid_after_execve`): `t` starts using `mm`'s CIDs. Called by
/// the creating task, or by `t` itself after an exec.
pub fn attach(t: &Arc<TaskCputime>, mm: &Arc<MmCid>) {
    if t.mm_cid.active() {
        return;
    }
    let _serial = mm.mutex.lock();
    let percpu;
    let current;
    {
        let mut st = mm.lock.lock();
        let cpu = narf_lib::percpu::current_cpu();
        if st.users == 0 {
            add_user(t, mm, &mut st);
            let cid = mm.get_cid();
            t.mm_cid.cid.store(cid, Ordering::Relaxed);
            // Linux: "Required for execve()".
            if let Some(pcp) = mm.pcp(cpu) {
                pcp.store(cid, Ordering::Relaxed);
            }
            return;
        }
        if !add_user(t, mm, &mut st) {
            if !cid_on_cpu(mm.mode.load(Ordering::Relaxed)) {
                t.mm_cid.cid.store(mm.get_cid(), Ordering::Relaxed);
            }
            return;
        }
        // The mode flipped: the creator hands its own CID over first.
        percpu = cid_on_cpu(mm.mode.load(Ordering::Relaxed));
        current = current_in(mm);
        // SAFETY: the running task, which only this CPU switches, with
        // interrupts masked under `lock`.
        if let (Some(c), Some(pcp)) = (unsafe { current.as_ref() }, mm.pcp(cpu)) {
            if percpu {
                transit_to_cpu(c, pcp);
            } else {
                transit_to_task(c, pcp);
            }
        }
        if !percpu {
            let members = member_addrs(&st);
            drop(st);
            fixup_cpus_to_tasks(mm, &members);
            t.mm_cid.cid.store(mm.get_cid(), Ordering::Relaxed);
            return;
        }
    }
    let members = mm.lock.lock().members.clone();
    fixup_tasks_to_cpus(mm, members, current);
}

/// `sched_mm_cid_remove_user`.
fn remove_user(t: &TaskCputime, mm: &MmCid, st: &mut Users) -> bool {
    let cid = cid_from_transit_cid(t.mm_cid.cid.load(Ordering::Relaxed));
    t.mm_cid.cid.store(cid, Ordering::Relaxed);
    unset_cid_on_task(t, mm);
    let me = t as *const TaskCputime;
    st.members.retain(|w| !core::ptr::eq(w.as_ptr(), me));
    st.users = st.users.saturating_sub(1);
    update_max_cids(mm, st)
}

/// `sched_mm_cid_exit` (and `sched_mm_cid_before_execve`): `t` stops using
/// its address space's CIDs. Run by `t` on its way out, or for a task that
/// never ran again (its scheduler slot's end).
pub fn detach(t: &TaskCputime) {
    let mm_ptr = t.mm_cid.mm_ptr();
    if mm_ptr.is_null() {
        return;
    }
    // SAFETY: `t`'s own reference, released at the end of this function.
    let mm = unsafe { &*mm_ptr };
    let is_current = core::ptr::eq(crate::cputime::current_task(), t);
    {
        let _serial = mm.mutex.lock();
        let users = mm.lock.lock().users;
        if users > 1 {
            let members = {
                let mut st = mm.lock.lock();
                if !remove_user(t, mm, &mut st) || cid_on_cpu(mm.mode.load(Ordering::Relaxed)) {
                    // No mode change, or (as Linux warns) not one an exit
                    // can cause.
                    None
                } else {
                    // The CID this CPU owns for `t` is not needed any more.
                    if is_current {
                        if let Some(pcp) = mm.pcp(narf_lib::percpu::current_cpu()) {
                            mm.drop_cid_on_cpu(pcp);
                        }
                    }
                    Some(member_addrs(&st))
                }
            };
            if let Some(members) = members {
                // Linux runs this only from the exiting task itself; the
                // walk does not depend on that, so a slot's end runs it too
                // rather than leave the mode in transit.
                fixup_cpus_to_tasks(mm, &members);
            }
        } else {
            let mut st = mm.lock.lock();
            // Linux: "Required across execve()".
            if is_current {
                if let Some(pcp) = mm.pcp(narf_lib::percpu::current_cpu()) {
                    transit_to_task(t, pcp);
                }
            }
            remove_user(t, mm, &mut st);
        }
    }
    let mm_ptr = t.mm_cid.mm.swap(core::ptr::null_mut(), Ordering::AcqRel);
    if !mm_ptr.is_null() {
        // SAFETY: the reference `add_user` leaked, taken back once.
        drop(unsafe { Arc::from_raw(mm_ptr) });
    }
}

/// `mm_update_cpus_allowed`: a thread of `mm` may now run on `allowed`. The
/// address space's mask only grows. A switch back to task mode that this
/// makes due runs here, after the update: Linux queues it to a workqueue
/// because its caller holds a runqueue lock, which this one does not. A
/// fork or exit that comes first does it instead, as in Linux.
pub fn update_cpus_allowed(mm: &MmCid, allowed: CpuMask) {
    {
        let mut st = mm.lock.lock();
        if st.users == 0 {
            return;
        }
        let union = st.cpus_allowed | allowed;
        st.cpus_allowed = union;
        let weight = union.count() as u32;
        if weight == st.nr_cpus_allowed {
            return;
        }
        st.nr_cpus_allowed = weight;
        update_max_cids_raw(mm, &st);
        if !cid_on_cpu(mm.mode.load(Ordering::Relaxed)) {
            return;
        }
        st.pcpu_thrs = calc_pcpu_thrs(&st);
        if st.users >= st.pcpu_thrs || st.update_deferred {
            return;
        }
        st.update_deferred = true;
    }
    deferred_update(mm);
}

/// `mm_cid_work_fn`.
fn deferred_update(mm: &MmCid) {
    let _serial = mm.mutex.lock();
    let members = {
        let mut st = mm.lock.lock();
        if st.users == 0 || !st.update_deferred || !update_max_cids(mm, &mut st) {
            return;
        }
        if cid_on_cpu(mm.mode.load(Ordering::Relaxed)) {
            return;
        }
        member_addrs(&st)
    };
    fixup_cpus_to_tasks(mm, &members);
}

/// Test-only: the CIDs in use, as a bit set.
#[doc(hidden)]
pub fn __test_cidmask(mm: &MmCid) -> u64 {
    mm.cidmask[0].load(Ordering::Acquire)
}

/// Test-only: `cpu`'s slot.
#[doc(hidden)]
pub fn __test_pcpu(mm: &MmCid, cpu: usize) -> Option<u32> {
    mm.pcp(cpu).map(|p| p.load(Ordering::Acquire))
}

/// Test-only: switch `next` in on `cpu` (and `prev` out) as the switch path
/// does, without touching the CPU's context word.
///
/// # Safety
/// Interrupts masked; `cpu` is the calling CPU; `prev` and `next` are live
/// and run nowhere else.
#[doc(hidden)]
pub unsafe fn __test_switch(cpu: usize, prev: Option<&TaskCputime>, next: Option<&TaskCputime>) {
    let prev = prev.map_or(core::ptr::null(), |p| p as *const _);
    let next = next.map_or(core::ptr::null(), |n| n as *const _);
    // SAFETY: caller contract.
    unsafe { switch_to(cpu, prev, next, || {}) };
}

mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// Switch `prev` out and `next` in on this CPU, as the switch path does.
    fn switch(prev: Option<&TaskCputime>, next: Option<&TaskCputime>) -> usize {
        narf_lib::sync::without_interrupts(|| {
            let cpu = narf_lib::percpu::current_cpu();
            // SAFETY: interrupts masked on this CPU; the tasks are the
            // test's own and run nowhere.
            unsafe { __test_switch(cpu, prev, next) };
            cpu
        })
    }

    /// Task mode (`mm_cid_from_task`): each thread owns one CID from fork to
    /// exit, distinct from its siblings', and the CPU it runs on mirrors it.
    fn smoke_mm_cid_task_mode_one_cid_per_thread() -> TestResult {
        let mm = MmCid::new(CpuMask::first_n(MAX_CPUS));
        let first = Arc::new(TaskCputime::new());
        attach(&first, &mm);
        if mm.mode().0 != 0 || first.mm_cid.get() != 0 || __test_cidmask(&mm) != 1 {
            return TestResult::Fail("the first user takes CID 0 in task mode");
        }
        if possible_cpus() >= 2 {
            let second = Arc::new(TaskCputime::new());
            attach(&second, &mm);
            if mm.mode().0 != 0 || second.mm_cid.get() != 1 || __test_cidmask(&mm) != 0b11 {
                return TestResult::Fail("a second thread takes its own CID");
            }
            let cpu = switch(None, Some(&second));
            if __test_pcpu(&mm, cpu) != Some(1) || second.cpu_load() != cpu as u32 {
                return TestResult::Fail("switch-in mirrors the task's CID on its CPU");
            }
            switch(Some(&second), None);
            detach(&second);
            if second.mm_cid.raw() != MM_CID_UNSET || __test_cidmask(&mm) != 1 {
                return TestResult::Fail("exit gives the thread's CID back");
            }
        }
        detach(&first);
        if mm.users() != 0 || __test_cidmask(&mm) != 0 || first.mm_cid.active() {
            return TestResult::Fail("the last exit leaves no CID in use");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/mm_cid",
        smoke_mm_cid_task_mode_one_cid_per_thread
    );

    /// More threads than allowed CPUs switch the address space to CPU mode
    /// (`mm_update_max_cids`): a thread that is not running gives its CID
    /// back, and threads take the CID of the CPU they run on, which a rseq
    /// registration sees as a changed id.
    fn smoke_mm_cid_cpu_mode_follows_the_cpu() -> TestResult {
        let mm = MmCid::new(CpuMask::single(0));
        let first = Arc::new(TaskCputime::new());
        let second = Arc::new(TaskCputime::new());
        attach(&first, &mm);
        attach(&second, &mm);
        if mm.mode() != (MM_CID_ONCPU, 1) {
            return TestResult::Fail("two threads on one allowed CPU are in CPU mode");
        }
        if first.mm_cid.raw() != MM_CID_UNSET || second.mm_cid.raw() != MM_CID_UNSET {
            return TestResult::Fail("threads that are not running hold no CID in CPU mode");
        }
        crate::rseq::set(&first, crate::rseq::HAS_V2);
        let cpu = switch(None, Some(&first));
        if first.mm_cid.get() != 0 || __test_pcpu(&mm, cpu) != Some(MM_CID_ONCPU) {
            return TestResult::Fail("the CPU owns the CID its thread runs with");
        }
        if first.rseq.load() & crate::rseq::IDS_CHANGED == 0 {
            return TestResult::Fail("a new CID is a changed id for rseq");
        }
        switch(Some(&first), Some(&second));
        if second.mm_cid.get() != 0 || first.mm_cid.get() != 0 {
            return TestResult::Fail("threads on one CPU share its CID");
        }
        switch(Some(&second), None);
        detach(&second);
        detach(&first);
        if mm.users() != 0 {
            return TestResult::Fail("both threads left");
        }
        TestResult::Pass
    }
    kernel_test_in!("scheduler/mm_cid", smoke_mm_cid_cpu_mode_follows_the_cpu);

    /// A task's first switch-in records its CPU, and a later one on another
    /// CPU reports where it came from: what `rseq_sched_set_ids_changed`
    /// keys on.
    fn smoke_mm_cid_switch_reports_migration() -> TestResult {
        let mm = MmCid::new(CpuMask::first_n(MAX_CPUS));
        let task = Arc::new(TaskCputime::new());
        attach(&task, &mm);
        let first = narf_lib::sync::without_interrupts(|| {
            let cpu = narf_lib::percpu::current_cpu();
            // SAFETY: interrupts masked; the task is the test's own.
            unsafe { switch_to(cpu, core::ptr::null(), &*task, || {}) }.from
        });
        let again = narf_lib::sync::without_interrupts(|| {
            let cpu = narf_lib::percpu::current_cpu();
            // SAFETY: as above.
            unsafe {
                switch_to(cpu, &*task, core::ptr::null(), || {});
                switch_to(cpu, core::ptr::null(), &*task, || {}).from
            }
        });
        switch(Some(&task), None);
        detach(&task);
        if first != u32::MAX {
            return TestResult::Fail("a first run comes from no CPU");
        }
        if again != task.cpu_load() {
            return TestResult::Fail("a switch back on the same CPU is not a migration");
        }
        TestResult::Pass
    }
    kernel_test_in!("scheduler/mm_cid", smoke_mm_cid_switch_reports_migration);

    /// A thread that leaves its CPU and comes back with nothing run in
    /// between keeps its CID, and the switch says so; but if a mode change
    /// took its CID back while it was away, the switch reports the CID it
    /// is handed, which `transition` raises as a switch for rseq (Linux
    /// changes a CID only in a context switch).
    fn smoke_mm_cid_return_reports_a_new_cid() -> TestResult {
        let mm = MmCid::new(CpuMask::single(0));
        let first = Arc::new(TaskCputime::new());
        let second = Arc::new(TaskCputime::new());
        let (kept, taken, handed) = narf_lib::sync::without_interrupts(|| {
            let cpu = narf_lib::percpu::current_cpu();
            let none = core::ptr::null();
            attach(&first, &mm);
            // SAFETY: interrupts masked on `cpu`; the tasks are the test's
            // own and run nowhere.
            unsafe {
                switch_to(cpu, none, &*first, || {});
                switch_to(cpu, &*first, none, || {});
                let kept = switch_to(cpu, none, &*first, || {});
                switch_to(cpu, &*first, none, || {});
                // A second thread on the one allowed CPU turns the space to
                // CPU mode, which takes the absent thread's CID back.
                attach(&second, &mm);
                let taken = first.mm_cid.raw();
                let handed = switch_to(cpu, none, &*first, || {});
                switch_to(cpu, &*first, none, || {});
                (kept, taken, handed)
            }
        });
        detach(&second);
        detach(&first);
        if kept.cid_changed || kept.from == u32::MAX {
            return TestResult::Fail("a thread back with its own CID reports no change");
        }
        if taken != MM_CID_UNSET {
            return TestResult::Fail("the switch to CPU mode takes back an absent thread's CID");
        }
        if !handed.cid_changed || handed.from != kept.from {
            return TestResult::Fail("a CID handed over on return is reported, without a move");
        }
        if mm.users() != 0 {
            return TestResult::Fail("both threads left");
        }
        TestResult::Pass
    }
    kernel_test_in!("scheduler/mm_cid", smoke_mm_cid_return_reports_a_new_cid);
}
