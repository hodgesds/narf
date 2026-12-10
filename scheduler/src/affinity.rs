// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! CPU affinity types.
//!
//! Spec: `scheduler/specification/spec.md` §3.3. Stage-3 scope on the
//! single-CPU executor is purely structural: the types are real, but
//! the executor has only one CPU so every `CpuSet` trivially contains
//! the running CPU. Stage-4's SMP-capable run loop will use
//! `Affinity.allowed` as a hard constraint and `Affinity.preferred`
//! as a hint during work-stealing.

use narf_lib::cpumask::CpuMask;

/// Logical CPU identifier, `0..MAX_CPUS`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct CpuId(pub u32);

impl CpuId {
    pub const BOOT: CpuId = CpuId(0);
}

/// Set of permitted CPUs: a [`CpuMask`] (`MAX_CPUS` bits, Linux's
/// `cpus_mask`). Ids at or above `MAX_CPUS` are never members.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct CpuSet(CpuMask);

impl CpuSet {
    /// Empty set — no CPU is permitted.
    pub const EMPTY: CpuSet = CpuSet(CpuMask::EMPTY);
    /// Every CPU permitted.
    pub const ALL: CpuSet = CpuSet(CpuMask::FULL);

    /// Single-CPU set (empty when `cpu` is out of range).
    #[inline]
    pub const fn single(cpu: CpuId) -> Self {
        CpuSet(CpuMask::single(cpu.0 as usize))
    }

    /// The set holding exactly `mask`'s CPUs.
    #[inline]
    pub const fn from_mask(mask: CpuMask) -> Self {
        CpuSet(mask)
    }

    /// The set's CPUs as a mask.
    #[inline]
    pub const fn mask(&self) -> CpuMask {
        self.0
    }

    /// CPUs present in both sets.
    #[inline]
    pub fn intersection(self, other: CpuSet) -> CpuSet {
        CpuSet(self.0 & other.0)
    }

    #[inline]
    pub const fn contains(&self, cpu: CpuId) -> bool {
        self.0.contains(cpu.0 as usize)
    }

    #[inline]
    pub fn insert(&mut self, cpu: CpuId) {
        self.0.set(cpu.0 as usize);
    }

    #[inline]
    pub fn remove(&mut self, cpu: CpuId) {
        self.0.clear(cpu.0 as usize);
    }

    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Count of CPUs in the set.
    #[inline]
    pub fn len(&self) -> u32 {
        self.0.count() as u32
    }

    /// Lowest CPU in the set.
    #[inline]
    pub fn first(&self) -> Option<CpuId> {
        self.0.first().map(|cpu| CpuId(cpu as u32))
    }

    /// The set's CPUs, ascending.
    #[inline]
    pub fn iter(&self) -> impl Iterator<Item = CpuId> {
        self.0.iter().map(|cpu| CpuId(cpu as u32))
    }
}

/// Affinity hint. `allowed` is a hard constraint (work-stealing
/// respects it); `preferred` is a soft hint the executor honours when
/// possible.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Affinity {
    pub allowed: CpuSet,
    pub preferred: Option<CpuId>,
}

impl Affinity {
    /// Any CPU is OK.
    pub const fn any() -> Self {
        Self {
            allowed: CpuSet::ALL,
            preferred: None,
        }
    }

    /// Pin to a single CPU. This constructor is structural; mutation
    /// entry points remain responsible for their own authority checks.
    pub const fn pinned(cpu: CpuId) -> Self {
        Self {
            allowed: CpuSet::single(cpu),
            preferred: Some(cpu),
        }
    }
}

impl Default for Affinity {
    fn default() -> Self {
        Self::any()
    }
}
