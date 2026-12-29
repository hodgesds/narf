// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! How many mappings an address space may have (`vm.max_map_count`), and how
//! many bytes a new one may add (`may_expand_vm`).
//!
//! Linux joins neighbours that could be one VMA whenever it changes one. NARF
//! keeps sparse anonymous neighbours, and the pieces `mprotect` made, apart
//! (`RegionTable::coalesce_anonymous_around`). So when the table reaches the
//! limit, such neighbours are joined before a mapping is refused: a program
//! that stays below the limit on Linux because of merging does here too.

use core::sync::atomic::{AtomicU64, Ordering};

use super::{
    AddressSpace, AddressSpaceError, HugeRegion, MremapLimits, Region, RegionPerms, RegionTable,
};
use crate::VirtAddr;

/// `DEFAULT_MAX_MAP_COUNT`: `USHRT_MAX - MAPCOUNT_ELF_CORE_MARGIN`.
pub const DEFAULT_MAX_MAP_COUNT: u64 = 65530;

/// `sysctl_max_map_count`.
static MAX_MAP_COUNT: AtomicU64 = AtomicU64::new(DEFAULT_MAX_MAP_COUNT);

/// The most mappings an address space may have (`vm.max_map_count`).
#[inline]
pub fn max_map_count() -> u64 {
    MAX_MAP_COUNT.load(Ordering::Relaxed)
}

/// Set `vm.max_map_count`. Address spaces that have more keep what they have.
pub fn set_max_map_count(most: u64) {
    MAX_MAP_COUNT.store(most, Ordering::Relaxed);
}

/// Work one joining pass does at most, in backing slots moved and
/// [`JOIN_COST`] for each join: the pass runs with interrupts off.
const JOIN_BUDGET: usize = 1 << 15;
const JOIN_COST: usize = 32;
/// Joins found per walk of the index. The walk borrows the table.
const JOIN_BATCH: usize = 32;
/// A pass that had nothing left to join is repeated once the table has changed
/// this fraction of its length, so that a caller at the limit does not walk
/// the whole table at every call.
const RESCAN_FRACTION: u64 = 64;

/// What the last pass over the table found.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Settled {
    /// Entries Linux has no VMA for: the stack guard gap, and the pieces of a
    /// stack that grew, which are one VMA there.
    uncounted: usize,
    /// [`RegionTable::changes`] after the pass; `None` before the first, and
    /// when the pass stopped on [`JOIN_BUDGET`] with more to join.
    at: Option<u64>,
}

/// Whether `next`, which begins at `end`, is the same Linux stack VMA as the
/// region before it.
fn continues_stack(before: Option<(u64, RegionPerms)>, next: &Region) -> bool {
    before.is_some_and(|(end, perms)| {
        end == next.base.as_u64()
            && perms == next.perms
            && perms.contains(RegionPerms::STACK_SEGMENT)
    })
}

impl RegionTable {
    /// Whether the table, with `huge` hugetlb mappings beside it, can have
    /// `additional` more entries. The caller holds the VMA transaction and no
    /// copy of the table's topology: neighbours may be joined.
    #[inline]
    pub(super) fn room_for(&mut self, huge: usize, additional: usize) -> bool {
        let most = max_map_count();
        if self.fits(huge, additional, 0, most) {
            return true;
        }
        // A pass that stops on its budget has joined at least one region, and
        // the table is at most one over the limit unless that was lowered:
        // this many passes make room if there is any to make.
        for _ in 0..=additional {
            self.settle();
            if self.fits(huge, additional, self.settled.uncounted, most) {
                return true;
            }
            if self.settled.at.is_some() {
                break;
            }
        }
        false
    }

    /// [`Self::room_for`] without joining anything. Only a `true` is final.
    #[inline]
    fn fits(&self, huge: usize, additional: usize, uncounted: usize, most: u64) -> bool {
        let count = self.len().saturating_sub(uncounted) as u64;
        count
            .saturating_add(huge as u64)
            .saturating_add(additional as u64)
            <= most
    }

    /// The entries that cutting the mappings which `changes` names at `lo` and
    /// `hi` would add.
    fn cuts(&self, lo: u64, hi: u64, changes: &impl Fn(RegionPerms) -> bool) -> usize {
        let cut = |at: u64| {
            self.containing(at)
                .is_some_and(|region| region.base.as_u64() < at && changes(region.perms))
        };
        usize::from(cut(lo)) + usize::from(cut(hi))
    }

    /// `split_vma`'s `if (vma->vm_mm->map_count >= sysctl_max_map_count)
    /// return -ENOMEM;` for an operation that cuts at both ends of `[lo, hi)`
    /// those mappings whose permissions `changes` names.
    pub(super) fn admit_cuts(
        &mut self,
        huge: usize,
        lo: u64,
        hi: u64,
        changes: impl Fn(RegionPerms) -> bool,
    ) -> Result<(), AddressSpaceError> {
        if self.fits(huge, 2, 0, max_map_count()) {
            return Ok(());
        }
        // Joining can turn an end that lay between two entries into a cut.
        for _ in 0..2 {
            let cuts = self.cuts(lo, hi, &changes);
            if cuts == 0 {
                return Ok(());
            }
            if !self.room_for(huge, cuts) {
                return Err(AddressSpaceError::MappingLimit);
            }
            if self.cuts(lo, hi, &changes) == cuts {
                return Ok(());
            }
        }
        Err(AddressSpaceError::MappingLimit)
    }

    /// `vms_gather_munmap_vmas`: "Make sure that map_count on return from
    /// munmap() will not exceed its limit". Only a hole inside one mapping
    /// leaves more of them than there were.
    pub(super) fn admit_hole(
        &mut self,
        huge: usize,
        lo: u64,
        hi: u64,
    ) -> Result<(), AddressSpaceError> {
        let inside = |table: &Self| {
            table.containing(lo).is_some_and(|region| {
                let base = region.base.as_u64();
                base < lo && hi < base.saturating_add(region.len)
            })
        };
        if self.fits(huge, 1, 0, max_map_count()) || !inside(self) || self.room_for(huge, 1) {
            Ok(())
        } else {
            Err(AddressSpaceError::MappingLimit)
        }
    }

    /// Join neighbours that Linux would have as one VMA, up to
    /// [`JOIN_BUDGET`], and count the entries it would not have at all. That
    /// count is always of the whole table.
    #[cold]
    #[inline(never)]
    fn settle(&mut self) {
        let changes = self.changes.get();
        if self
            .settled
            .at
            .is_some_and(|at| changes.wrapping_sub(at) < self.len() as u64 / RESCAN_FRACTION)
        {
            return;
        }
        let mut uncounted = 0usize;
        let mut spent = 0usize;
        let mut cursor = 0u64;
        let mut joining = true;
        let mut complete = true;
        loop {
            let mut found = [0u64; JOIN_BATCH];
            let mut joins = 0usize;
            let mut resume = None;
            let mut before = self.predecessor(cursor).map(|region| {
                (
                    region.base.as_u64().saturating_add(region.len),
                    region.perms,
                )
            });
            for (base, entry) in self.by_base.range(cursor, u64::MAX) {
                if joins == JOIN_BATCH {
                    resume = Some(base);
                    break;
                }
                let region = &entry.region;
                if region.perms.contains(RegionPerms::STACK_GUARD)
                    || continues_stack(before, region)
                {
                    uncounted += 1;
                }
                if joining
                    && before.is_some_and(|(end, perms)| {
                        end == base && Self::anonymous_merge_compatible(perms, region.perms)
                    })
                {
                    found[joins] = base;
                    joins += 1;
                }
                before = Some((base.saturating_add(region.len), region.perms));
            }
            for &base in &found[..joins] {
                let Some(slots) = self.join_predecessor(base) else {
                    // No memory for the joined backing.
                    joining = false;
                    break;
                };
                spent += JOIN_COST + slots;
                if spent >= JOIN_BUDGET {
                    joining = false;
                    complete = false;
                    break;
                }
            }
            match resume {
                Some(base) => cursor = base,
                None => break,
            }
        }
        self.settled = Settled {
            uncounted,
            at: complete.then(|| self.changes.get()),
        };
    }

    /// Make the region at `base` part of the one that ends there. Returns the
    /// backing slots moved; `None`, with both regions as they were, when the
    /// joined backing cannot be allocated.
    fn join_predecessor(&mut self, base: u64) -> Option<usize> {
        let into = self.predecessor(base)?.base.as_u64();
        let source = self.remove(base)?;
        let slots = source.phys.allocated_slots();
        let entry = self
            .by_base
            .get_mut(into)
            .expect("the region before the joined one is in the table");
        let destination = &mut entry.region;
        debug_assert_eq!(into.saturating_add(destination.len), base);
        let pages = (destination.len >> 12) as usize;
        if destination.phys.try_append_at(pages, &source.phys).is_err() {
            // `remove` left the node this takes.
            let replaced = self.insert_reserved(source);
            debug_assert!(replaced.is_none());
            return None;
        }
        destination.len = destination.len.saturating_add(source.len);
        // As `coalesce_anonymous_around`: the COW mark stays if either had
        // it, and the soft-dirty one goes unless both were clean.
        destination.perms.0 |= source.perms.0 & RegionPerms::COW.0;
        destination.perms.0 &= source.perms.0 | !RegionPerms::SOFT_CLEAN.0;
        self.acct.add_region(&source);
        self.invalidate_mapping(into);
        Some(slots)
    }

    /// The part of `[lo, hi)` that counts for `RLIMIT_AS`.
    fn accounted_overlap_bytes(&self, lo: u64, hi: u64) -> u64 {
        let mut total = 0u64;
        self.for_each_overlapping(lo, hi, |region| {
            if !region.perms.contains(RegionPerms::STACK_GUARD) {
                total = total.saturating_add(overlap(region.base.as_u64(), region.len, lo, hi));
            }
        });
        total
    }

    /// The bytes of `[lo, hi)` that giving its mappings `prot` turns into data
    /// (`is_data_mapping`).
    pub(super) fn bytes_becoming_data(
        &self,
        huge: &[HugeRegion],
        lo: u64,
        hi: u64,
        prot: RegionPerms,
    ) -> u64 {
        if !prot.contains(RegionPerms::WRITE) {
            return 0;
        }
        // What has the access already, or never counts.
        let others = RegionPerms::WRITE.0
            | RegionPerms::STACK_GUARD.0
            | RegionPerms::SHARED.0
            | RegionPerms::STACK_SEGMENT.0;
        let mut total = 0u64;
        let mut add = |base: VirtAddr, len: u64, perms: RegionPerms| {
            if perms.0 & others == 0 {
                total = total.saturating_add(overlap(base.as_u64(), len, lo, hi));
            }
        };
        self.for_each_overlapping(lo, hi, |region| add(region.base, region.len, region.perms));
        for region in huge {
            add(region.base, region.len, region.perms);
        }
        total
    }
}

fn overlap(base: u64, len: u64, lo: u64, hi: u64) -> u64 {
    base.saturating_add(len)
        .min(hi)
        .saturating_sub(base.max(lo))
}

impl AddressSpace {
    /// `do_mmap`'s "Too many mappings?" (`mm->map_count >
    /// sysctl_max_map_count`), asked before a mapping is prepared.
    /// [`Self::admit_new_mapping`] asks again when it is published.
    pub fn has_too_many_mappings(&self) -> bool {
        {
            let huge = self.huge_regions.lock();
            let regions = self.regions.lock();
            if regions.fits(huge.len(), 0, 0, max_map_count()) {
                return false;
            }
        }
        let _vma_guard = self.vma_transaction.lock();
        self.admit_more_mappings(0).is_err()
    }

    /// Whether `additional` more mappings stay within `vm.max_map_count`;
    /// [`AddressSpaceError::MappingLimit`] if not. The caller holds
    /// [`Self::with_vma_transaction`], and looks up what it changes after this
    /// call: anonymous neighbours may be joined to make room.
    pub fn admit_more_mappings(&self, additional: usize) -> Result<(), AddressSpaceError> {
        let huge = self.huge_regions.lock();
        let mut regions = self.regions.lock();
        if regions.room_for(huge.len(), additional) {
            Ok(())
        } else {
            Err(AddressSpaceError::MappingLimit)
        }
    }

    /// `do_mmap`'s check of the number of mappings, and `mmap_region`'s
    /// `may_expand_vm(mm, vm_flags, pages - pages it replaces)`: whether a new
    /// mapping of `[base, base + len)` with `perms` stays within
    /// `vm.max_map_count`, `RLIMIT_AS` and `RLIMIT_DATA`.
    /// [`AddressSpaceError::MappingLimit`] if not. `replaces` says that what
    /// is mapped there goes. `RLIMIT_MEMLOCK` is not this check's.
    ///
    /// The caller holds [`Self::with_vma_transaction`], and looks up what it
    /// changes after this call: anonymous neighbours may be joined.
    pub fn admit_new_mapping(
        &self,
        base: VirtAddr,
        len: u64,
        perms: RegionPerms,
        replaces: bool,
        limits: MremapLimits,
    ) -> Result<(), AddressSpaceError> {
        let huge = self.huge_regions.lock();
        let mut regions = self.regions.lock();
        if !regions.room_for(huge.len(), 0) {
            return Err(AddressSpaceError::MappingLimit);
        }
        Self::check_new_mapping_bytes(&regions, &huge, (base, len), perms, replaces, limits)
    }

    /// [`Self::map_region`] for a call that maps memory of its own accord
    /// (`io_setup`, `Bootstrap`), held to what [`Self::admit_new_mapping`]
    /// checks.
    pub fn map_region_within(
        &self,
        region: Region,
        limits: MremapLimits,
    ) -> Result<(), AddressSpaceError> {
        let (base, len, perms) = (region.base, region.len, region.perms);
        self.map_region_if(region, || {
            self.admit_new_mapping(base, len, perms, false, limits)
        })
    }

    /// The byte limits of [`Self::admit_new_mapping`], and whether
    /// `vm.overcommit_memory` allows one that replaces others, asked before a
    /// mapping is prepared: what it replaces is still there after a refusal.
    pub fn new_mapping_fits(
        &self,
        base: VirtAddr,
        len: u64,
        perms: RegionPerms,
        replaces: bool,
        limits: MremapLimits,
    ) -> bool {
        // Without a mapping to lose it is asked when the new one is published.
        let commits = replaces && perms.accountable();
        if !commits && !limits.bounds_bytes() {
            return true;
        }
        let huge = self.huge_regions.lock();
        let regions = self.regions.lock();
        if commits {
            let (lo, hi) = (base.as_u64(), base.as_u64().saturating_add(len));
            // `vms->nr_accounted`: what goes makes room for what comes.
            let mut replaced = 0;
            regions.for_each_overlapping(lo, hi, |region| {
                if region.perms.contains(RegionPerms::ACCOUNT) {
                    replaced += overlap(region.base.as_u64(), region.len, lo, hi);
                }
            });
            let more = len.saturating_sub(replaced);
            if regions.enough_memory(RegionPerms::ACCOUNT, more).is_err() {
                return false;
            }
        }
        Self::check_new_mapping_bytes(&regions, &huge, (base, len), perms, replaces, limits).is_ok()
    }

    fn check_new_mapping_bytes(
        regions: &RegionTable,
        huge: &[HugeRegion],
        (base, len): (VirtAddr, u64),
        perms: RegionPerms,
        replaces: bool,
        limits: MremapLimits,
    ) -> Result<(), AddressSpaceError> {
        if !limits.bounds_bytes() {
            return Ok(());
        }
        let lo = base.as_u64();
        let hi = lo.saturating_add(len);
        let replaced = if replaces {
            huge.iter()
                .fold(regions.accounted_overlap_bytes(lo, hi), |total, region| {
                    total.saturating_add(overlap(region.base.as_u64(), region.len, lo, hi))
                })
        } else {
            0
        };
        Self::check_mremap_growth_limits_locked(
            regions,
            huge,
            perms,
            len.saturating_sub(replaced),
            MremapLimits {
                bypass_memlock: true,
                ..limits
            },
        )
    }
}

impl MremapLimits {
    /// Whether `RLIMIT_AS` or `RLIMIT_DATA` is finite.
    #[inline]
    fn bounds_bytes(&self) -> bool {
        self.address_space_bytes != u64::MAX || self.data_bytes != u64::MAX
    }
}

/// Joining keeps every frame at its page, whatever slots the two sides have,
/// and the byte counts of the table.
fn smoke_memory_map_count_join_keeps_placement() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;

    const BASE: u64 = 0x0000_0082_0000_0000;
    let perms = RegionPerms::READ | RegionPerms::WRITE | RegionPerms::ANON_MERGEABLE;
    // Page, pages, frames of the first pages: lazy, partly and fully backed.
    // The last one does not touch the others.
    let regions: [(u64, u64, &[u64]); 5] = [
        (0, 2, &[]),
        (2, 3, &[0x61_000]),
        (5, 2, &[0x62_000, 0x63_000]),
        (7, 70, &[0, 0x64_000]),
        (90, 1, &[0x65_000]),
    ];
    let mut table = RegionTable::new();
    for (page, pages, frames) in regions {
        let region = Region {
            base: VirtAddr::new(BASE + page * 4096),
            len: pages * 4096,
            perms,
            phys: frames
                .iter()
                .map(|&raw| crate::PhysAddr::new(raw))
                .collect(),
        };
        if !matches!(table.insert(region), Ok(None)) {
            return TestResult::Fail("setup: insert failed");
        }
    }
    let placement = |table: &RegionTable| {
        let mut frames = alloc::vec::Vec::new();
        for region in table.iter() {
            for (index, phys) in region.phys.indexed().filter(|(_, phys)| phys.raw() != 0) {
                frames.push((region.base.as_u64() + index as u64 * 4096, phys.raw()));
            }
        }
        frames
    };
    let (frames, bytes) = (placement(&table), table.mapped_bytes());
    table.settle();
    if table.len() != 2 || table.get(BASE).map(|region| region.len) != Some(77 * 4096) {
        return TestResult::Fail("adjacent anonymous regions were not joined");
    }
    if placement(&table) != frames {
        return TestResult::Fail("joining moved a frame to another page");
    }
    if table.mapped_bytes() != bytes || table.acct != table.debug_recount_acct() {
        return TestResult::Fail("joining changed the byte counts");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("memory", smoke_memory_map_count_join_keeps_placement);

/// A pass that stops on [`JOIN_BUDGET`] is not the last word: as long as there
/// is something to join, a table that comes to the limit again gets room again,
/// for as many entries as were asked for.
fn smoke_memory_map_count_joins_large_neighbours_again() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;

    const APART: u64 = 0x0000_0082_0000_0000;
    const LARGE: u64 = 0x0000_0083_0000_0000;
    // Enough for one pass each, and enough others for the table to count as
    // hardly changed by one more.
    const PAGES: u64 = JOIN_BUDGET as u64;
    const OTHERS: u64 = 16 * RESCAN_FRACTION;
    fn insert(table: &mut RegionTable, base: u64, pages: u64, backed: bool) -> bool {
        let slots = if backed { pages } else { 0 };
        let region = Region {
            base: VirtAddr::new(base),
            len: pages * 4096,
            perms: RegionPerms::READ | RegionPerms::WRITE | RegionPerms::ANON_MERGEABLE,
            phys: (0..slots)
                .map(|page| crate::PhysAddr::new(base + page * 4096))
                .collect(),
        };
        matches!(table.insert(region), Ok(None))
    }
    let mut table = RegionTable::new();
    let mut large = 0u64;
    let mut add_large = |table: &mut RegionTable| {
        large += 1;
        insert(table, LARGE + (large - 1) * PAGES * 4096, PAGES, true)
    };
    let mut ready = true;
    for page in 0..OTHERS {
        ready &= insert(&mut table, APART + 2 * page * 4096, 1, false);
    }
    ready &= add_large(&mut table) && add_large(&mut table);
    if !ready {
        return TestResult::Fail("setup: insert failed");
    }
    let most = table.len() as u64;
    let before = max_map_count();
    set_max_map_count(most);
    let mut verdict = TestResult::Pass;
    // One entry above the limit each time, and in the end room for one more.
    for (round, additional) in [0, 0, 1].into_iter().enumerate() {
        if !add_large(&mut table) {
            verdict = TestResult::Fail("setup: insert failed");
            break;
        }
        if !table.room_for(0, additional) {
            verdict = TestResult::Fail(match round {
                0 => "large neighbours were not joined",
                1 => "large neighbours were not joined the second time",
                _ => "one pass was all there was for a request for two entries",
            });
            break;
        }
        if table.len() + additional > most as usize {
            verdict = TestResult::Fail("there is less room than the answer says");
            break;
        }
    }
    set_max_map_count(before);
    if !matches!(verdict, TestResult::Pass) {
        return verdict;
    }
    let moved = table.iter().any(|region| {
        region
            .phys
            .indexed()
            .any(|(index, phys)| phys.raw() != region.base.as_u64() + index as u64 * 4096)
    });
    if moved || table.acct != table.debug_recount_acct() {
        return TestResult::Fail("joining moved a frame or changed the byte counts");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "memory",
    smoke_memory_map_count_joins_large_neighbours_again
);
