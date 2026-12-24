// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - include/linux/sched.h and kernel/sched/fair.c (GPL-2.0), struct
//   sched_cache_group, struct sched_cache_time and mm_init_sched
//   Derived work from Linux: https://github.com/torvalds/linux/blob/master/kernel/sched/fair.c
//   Original authors: Peter Zijlstra, Chen Yu, Tim Chen
// Linux kernel credits: see LICENSES.md.
// Modified for NARF, 2026-12-24.

//! What the scheduler keeps in an address space for cache-aware scheduling:
//! where the threads of the process ran lately, and the last-level cache that
//! suits them. Only the scheduler reads and writes it
//! (`narf_scheduler::cache_aware`).

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use narf_lib::cpumask::AtomicCpuMask;

/// Linux `struct sched_cache_time`: how long the process ran on one CPU. Only
/// that CPU writes it, with every tick, so each has a cache line of its own
/// (`alloc_percpu`).
#[derive(Debug, Default)]
#[repr(align(64))]
pub struct SchedCacheTime {
    /// In nanoseconds, halved with every epoch.
    pub runtime: AtomicU64,
    /// The epoch `runtime` was last brought up to, which is also the last one
    /// in which the process ran there (`epoch_last_visit`).
    pub epoch: AtomicU64,
}

/// Linux `struct sched_cache_group`.
#[derive(Debug)]
pub struct SchedCacheGroup {
    /// `pcpu_sched`, by CPU id.
    pub pcpu: Box<[SchedCacheTime]>,
    /// `visited_cpus`.
    pub visited: AtomicCpuMask,
    /// The epoch of the last scan.
    pub epoch: AtomicU64,
    /// How many CPUs ran a thread of the process at once, on average.
    pub nr_running_avg: AtomicU64,
    /// The resident memory in bytes when it was last read. In Linux the pages
    /// that NUMA balancing saw in use.
    pub footprint: AtomicU64,
    /// Linux `cpu`, plus one: a CPU of the preferred cache, or zero.
    preferred: AtomicU32,
}

impl SchedCacheGroup {
    /// For CPU ids below `cpus`; `None` without memory. An array of one,
    /// because a vector is what can be allocated without a panic.
    pub fn allocate(cpus: usize) -> Option<Box<[Self; 1]>> {
        let mut pcpu = Vec::new();
        pcpu.try_reserve_exact(cpus).ok()?;
        pcpu.resize_with(cpus, SchedCacheTime::default);
        let mut group = Vec::new();
        group.try_reserve_exact(1).ok()?;
        group.push(Self {
            pcpu: pcpu.into_boxed_slice(),
            visited: AtomicCpuMask::new(),
            epoch: AtomicU64::new(0),
            nr_running_avg: AtomicU64::new(0),
            footprint: AtomicU64::new(0),
            preferred: AtomicU32::new(0),
        });
        group.try_into().ok()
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
}
