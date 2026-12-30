// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - include/linux/sched.h and kernel/sched/fair.c (GPL-2.0), struct
//   sched_cache_group, struct sched_cache_time and mm_init_sched
//   Derived work from Linux: https://github.com/torvalds/linux/blob/master/kernel/sched/fair.c
//   Original authors: Peter Zijlstra, Chen Yu, Tim Chen
// Linux kernel credits: see LICENSES.md.
// Modified for NARF, 2026-12-28.

//! What the scheduler keeps for a process with several threads for cache-aware
//! scheduling: where the threads ran lately, and the last-level cache that suits
//! them. The address space and each of the threads hold a reference. Only the
//! scheduler reads and writes it (`narf_scheduler::cache_aware`).

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use narf_lib::cpumask::AtomicCpuMask;
use narf_lib::tcb_arena::{TcbArc, TcbVec};

/// Linux `struct sched_cache_time`: how long the process ran on one CPU. Only
/// that CPU writes it, whenever a thread leaves it and with every tick, so each
/// has a cache line of its own (`alloc_percpu`).
#[derive(Debug, Default)]
#[repr(align(64))]
pub struct SchedCacheTime {
    /// In nanoseconds, halved with every epoch.
    pub runtime: AtomicU64,
    /// The epoch of the CPU that `runtime` was last brought up to.
    pub epoch: AtomicU64,
}

/// Linux `struct sched_cache_group`.
#[derive(Debug)]
pub struct SchedCacheGroup {
    /// `pcpu_sched`, by CPU id.
    pub pcpu: TcbVec<SchedCacheTime>,
    /// The CPUs whose `runtime` may not be zero.
    pub visited: AtomicCpuMask,
    /// The epoch of the last scan.
    pub epoch: AtomicU64,
    /// How many CPUs ran a thread of the process at once, on average.
    pub nr_running_avg: AtomicU64,
    /// The pages that NUMA balancing found in use, zero where it does not look.
    pub footprint: AtomicU64,
    /// The resident memory in bytes when it was last read. Not in Linux.
    pub resident: AtomicU64,
    /// Linux `cpu`, plus one: a CPU of the preferred cache, or zero.
    preferred: AtomicU32,
    /// `get_nr_threads`: the tasks that hold a reference.
    threads: AtomicU32,
}

impl SchedCacheGroup {
    /// For CPU ids below `cpus`; `None` without memory.
    pub fn allocate(cpus: usize) -> Option<TcbArc<Self>> {
        let mut pcpu = TcbVec::new();
        pcpu.try_reserve_exact(cpus).ok()?;
        pcpu.resize_with(cpus, SchedCacheTime::default);
        TcbArc::try_new(Self {
            pcpu,
            visited: AtomicCpuMask::new(),
            epoch: AtomicU64::new(0),
            nr_running_avg: AtomicU64::new(0),
            footprint: AtomicU64::new(0),
            resident: AtomicU64::new(0),
            preferred: AtomicU32::new(0),
            threads: AtomicU32::new(0),
        })
        .ok()
    }

    /// A CPU of the last-level cache that the process should run on.
    #[inline]
    pub fn preferred(&self) -> Option<usize> {
        (self.preferred.load(Ordering::Relaxed) as usize).checked_sub(1)
    }

    /// Store [`Self::preferred`], if it changes.
    pub fn set_preferred(&self, cpu: Option<usize>) {
        let value = cpu.map_or(0, |cpu| cpu as u32 + 1);
        if self.preferred.load(Ordering::Relaxed) != value {
            self.preferred.store(value, Ordering::Relaxed);
        }
    }

    /// `get_nr_threads`: how many threads the process has.
    #[inline]
    pub fn threads(&self) -> u32 {
        self.threads.load(Ordering::Relaxed)
    }

    /// Another thread belongs to the process.
    pub fn join(&self) {
        self.threads.fetch_add(1, Ordering::Relaxed);
    }

    /// One that joined is gone.
    pub fn leave(&self) {
        self.threads.fetch_sub(1, Ordering::Relaxed);
    }
}
