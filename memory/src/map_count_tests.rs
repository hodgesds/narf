// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `vm.max_map_count`, `RLIMIT_AS` and `RLIMIT_DATA` in the address space
//! itself (`map_count.rs`).

use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::pkeys::Protection;
use crate::{
    AddressSpace, AddressSpaceError, MremapLimits, PhysAddr, Region, RegionPerms, VirtAddr,
};

const PAGE: u64 = 0x1000;
const BASE: u64 = 0x0000_0080_5000_0000;
const READ_WRITE: RegionPerms = RegionPerms(RegionPerms::READ.0 | RegionPerms::WRITE.0);
const TOO_MANY: Result<(), AddressSpaceError> = Err(AddressSpaceError::MappingLimit);

/// `vm.max_map_count` for one test.
struct MapCount(u64);

impl MapCount {
    fn set(most: u64) -> Self {
        let before = crate::max_map_count();
        crate::set_max_map_count(most);
        Self(before)
    }
}

impl Drop for MapCount {
    fn drop(&mut self) {
        crate::set_max_map_count(self.0);
    }
}

fn verdict(result: Result<(), &'static str>) -> TestResult {
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}

/// Map pages of a kind that is never joined with its neighbours.
fn map(a: &AddressSpace, page: u64, pages: u64, perms: RegionPerms) -> Result<(), &'static str> {
    a.map_region(Region {
        base: VirtAddr::new(BASE + page * PAGE),
        len: pages * PAGE,
        perms,
        phys: alloc::vec![PhysAddr::new(0); pages as usize].into(),
    })
    .map_err(|_| "map_region failed")
}

/// Base page and page count of every region.
fn shape(a: &AddressSpace) -> Vec<(u64, u64)> {
    a.regions_snapshot()
        .iter()
        .map(|region| ((region.base.as_u64() - BASE) / PAGE, region.len / PAGE))
        .collect()
}

/// At the limit nothing can leave more mappings than there were, and what is
/// refused changes nothing. What leaves as many or fewer goes on.
fn smoke_memory_map_count_bounds_splits() -> TestResult {
    verdict((|| {
        let a = AddressSpace::empty();
        let at = |page: u64| VirtAddr::new(BASE + page * PAGE);
        map(&a, 0, 4, READ_WRITE)?;
        map(&a, 8, 1, READ_WRITE)?;
        map(&a, 10, 1, READ_WRITE)?;
        let limit = MapCount::set(3);
        let before = shape(&a);
        if a.punch_fixed(at(1), PAGE) != TOO_MANY {
            return Err("a hole in a mapping was made at the limit");
        }
        if a.mprotect_range(at(0), PAGE, RegionPerms::READ) != TOO_MANY
            || a.mprotect_range(at(1), PAGE, RegionPerms::READ) != TOO_MANY
        {
            return Err("mprotect split a mapping at the limit");
        }
        if a.mlock_range_onfault(at(1), PAGE) != TOO_MANY {
            return Err("mlock split a mapping at the limit");
        }
        if shape(&a) != before {
            return Err("a refused call changed the mappings");
        }
        if a.admit_more_mappings(0).is_err() || a.admit_more_mappings(1) != TOO_MANY {
            return Err("the count is not the number of mappings");
        }
        if a.mprotect_range(at(0), 4 * PAGE, RegionPerms::READ)
            .is_err()
            || a.punch_fixed(at(3), PAGE).is_err()
            || a.punch_fixed(at(8), PAGE).is_err()
        {
            return Err("a call that adds no mapping was refused at the limit");
        }
        if shape(&a) != [(0, 3), (10, 1)] {
            return Err("the ends of mappings were not removed");
        }
        // One below the limit there is room for the hole.
        if a.punch_fixed(at(1), PAGE).is_err() || shape(&a) != [(0, 1), (2, 1), (10, 1)] {
            return Err("a hole below the limit was refused");
        }
        drop(limit);
        Ok(())
    })())
}
kernel_test_in!("memory", smoke_memory_map_count_bounds_splits);

/// `mprotect` with the access a mapping has already cuts nothing off it, at the
/// limit too, and still changes the others in its range.
fn smoke_memory_mprotect_without_a_change_splits_nothing() -> TestResult {
    verdict((|| {
        let a = AddressSpace::empty();
        let at = |page: u64| VirtAddr::new(BASE + page * PAGE);
        map(&a, 0, 4, READ_WRITE)?;
        map(&a, 4, 2, RegionPerms::READ)?;
        map(&a, 6, 4, READ_WRITE)?;
        let limit = MapCount::set(3);
        if a.mprotect_range(at(1), PAGE, READ_WRITE).is_err()
            || a.mprotect_range(at(2), 6 * PAGE, READ_WRITE).is_err()
        {
            return Err("a call that splits nothing was refused at the limit");
        }
        if shape(&a) != [(0, 4), (4, 2), (6, 4)] {
            return Err("a mapping was split though its access stayed");
        }
        if !(0..10).all(|page| {
            a.lookup(at(page))
                .is_some_and(|region| region.perms.contains(READ_WRITE))
        }) {
            return Err("a mapping between two others kept its old access");
        }
        drop(limit);
        Ok(())
    })())
}
kernel_test_in!(
    "memory",
    smoke_memory_mprotect_without_a_change_splits_nothing
);

/// Anonymous neighbours that Linux has as one mapping count as one: any number
/// of them can be mapped, one after the other, and every page stays mapped.
fn smoke_memory_map_count_joins_anonymous_neighbours() -> TestResult {
    const PIECES: u64 = 200;
    verdict((|| {
        let a = AddressSpace::empty();
        let limit = MapCount::set(4);
        for page in 0..PIECES {
            a.map_private_anonymous_region_limited(
                Region {
                    base: VirtAddr::new(BASE + page * PAGE),
                    len: PAGE,
                    perms: READ_WRITE,
                    phys: Vec::new().into(),
                },
                false,
                MremapLimits::UNLIMITED,
            )
            .map_err(|_| "a mapping that Linux joins with the last was refused")?;
        }
        if a.regions_snapshot().len() > 5 {
            return Err("there are more mappings than the limit allows");
        }
        // Other access keeps the pieces apart: they count.
        for page in [1, 3] {
            let _ = a.mprotect_range(VirtAddr::new(BASE + page * PAGE), PAGE, RegionPerms::READ);
        }
        let mapped: u64 = shape(&a).iter().map(|(_, pages)| pages).sum();
        if mapped != PIECES || a.regions_snapshot().len() > 5 {
            return Err("joining or splitting lost a page or passed the limit");
        }
        drop(limit);
        Ok(())
    })())
}
kernel_test_in!("memory", smoke_memory_map_count_joins_anonymous_neighbours);

/// A mapping that `mremap` puts beside another is one with it if it never had a page. One with
/// pages stays apart, since these belong where they were (`can_vma_merge_after`).
fn smoke_memory_map_count_keeps_moved_pages_apart() -> TestResult {
    verdict((|| {
        let a = AddressSpace::empty();
        let at = |page: u64| VirtAddr::new(BASE + page * PAGE);
        // Frames below the memory that the allocator has.
        let pages = [0, 0, 0x10_000, 0x11_000].map(PhysAddr::new);
        for (index, phys) in (0u64..).zip(pages) {
            a.map_private_anonymous_region_limited(
                Region {
                    base: at(10 * index),
                    len: PAGE,
                    perms: READ_WRITE,
                    phys: alloc::vec![phys].into(),
                },
                false,
                MremapLimits::UNLIMITED,
            )
            .map_err(|_| "setup: mmap failed")?;
        }
        for index in 1..4 {
            // SAFETY: there is no live root, so this changes the table only.
            unsafe { a.relocate_region(at(10 * index), PAGE, at(index), PAGE) }
                .map_err(|_| "mremap failed")?;
        }
        let limit = MapCount::set(1);
        let room = a.admit_more_mappings(0);
        drop(limit);
        if room != TOO_MANY || shape(&a) != [(0, 2), (2, 1), (3, 1)] {
            return Err("the wrong neighbours were joined");
        }
        Ok(())
    })())
}
kernel_test_in!("memory", smoke_memory_map_count_keeps_moved_pages_apart);

/// A new mapping counts for `RLIMIT_AS`, and private writable ones for
/// `RLIMIT_DATA`; what it replaces is taken off first.
fn smoke_memory_new_mapping_byte_limits() -> TestResult {
    let pages = |space: u64, data: u64, data_max: u64| MremapLimits {
        address_space_bytes: space.saturating_mul(PAGE),
        data_bytes: data.saturating_mul(PAGE),
        data_max_bytes: data_max.saturating_mul(PAGE),
        ..MremapLimits::UNLIMITED
    };
    const NONE: u64 = u64::MAX;
    verdict((|| {
        let a = AddressSpace::empty();
        map(&a, 0, 4, READ_WRITE)?;
        map(&a, 4, 2, RegionPerms::READ)?;
        let fits = |page: u64, count: u64, perms, replaces, limits| {
            a.new_mapping_fits(
                VirtAddr::new(BASE + page * PAGE),
                count * PAGE,
                perms,
                replaces,
                limits,
            )
        };
        if !fits(20, 2, RegionPerms::READ, false, pages(8, NONE, NONE))
            || fits(20, 3, RegionPerms::READ, false, pages(8, NONE, NONE))
        {
            return Err("RLIMIT_AS is not the bytes mapped in all");
        }
        if !fits(0, 8, RegionPerms::READ, true, pages(8, NONE, NONE))
            || fits(0, 9, RegionPerms::READ, true, pages(8, NONE, NONE))
        {
            return Err("a replaced mapping still counted");
        }
        if !fits(20, 2, READ_WRITE, false, pages(NONE, 6, 6))
            || fits(20, 3, READ_WRITE, false, pages(NONE, 6, 6))
            || !fits(20, 3, RegionPerms::READ, false, pages(NONE, 6, 6))
            || !fits(
                20,
                3,
                READ_WRITE | RegionPerms::SHARED,
                false,
                pages(NONE, 6, 6),
            )
        {
            return Err("RLIMIT_DATA is not the private writable bytes");
        }
        if !fits(20, 2, READ_WRITE, false, pages(NONE, 0, 6))
            || fits(20, 3, READ_WRITE, false, pages(NONE, 0, 6))
        {
            return Err("a soft RLIMIT_DATA of 0 does not use the hard limit");
        }

        // `mprotect` counts what it makes data.
        let writable = |data: u64| Protection::from(READ_WRITE).with_data_limit(data * PAGE, NONE);
        let at = VirtAddr::new(BASE + 4 * PAGE);
        if a.mprotect_range(at, 2 * PAGE, writable(5)) != TOO_MANY {
            return Err("mprotect made more data than RLIMIT_DATA allows");
        }
        if a.lookup(at)
            .is_none_or(|region| region.perms.contains(RegionPerms::WRITE))
        {
            return Err("a refused mprotect changed the mapping");
        }
        if a.mprotect_range(VirtAddr::new(BASE), 4 * PAGE, writable(1))
            .is_err()
            || a.mprotect_range(at, 2 * PAGE, writable(6)).is_err()
        {
            return Err("mprotect within RLIMIT_DATA was refused");
        }
        Ok(())
    })())
}
kernel_test_in!("memory", smoke_memory_new_mapping_byte_limits);
