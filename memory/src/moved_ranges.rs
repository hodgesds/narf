// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux references (v7.4): mm/rmap.c (`rmap_walk_anon`: `anon_rmap_tree_foreach`), mm/vma.c
// (`copy_vma`).

//! The mappings of an address space that `mremap` moved with their pages.
//!
//! A private page belongs where it was first, for all who have it since a fork
//! ([`RegionBacking::home_offset`](crate::region_backing::RegionBacking::home_offset)). In a
//! mapping that was never moved it is there. This table leads from there to the others, as
//! the interval tree of an `anon_vma` leads from `folio->index` to every mapping. An address
//! space that has moved nothing has no such table.
//!
//! Any number of mappings can belong to the same place, one moved away after the other. They
//! lie in classes by their length, each at least half as long as the longest of its class
//! can be. So those of a class that begin early enough to cover an address, and late enough
//! to reach it, are those that do, and a few beside them.
//!
//! The table changes with [`RegionTable`], under its lock, wherever a mapping comes, goes
//! or gets another length.

use narf_lib::tcb_map::TcbSet;

use super::{Region, RegionTable};

/// A mapping: its class, where its first page belongs, and where that is.
type Row = (u8, u64, u64);

/// What a memory cgroup is charged for the row of a mapping. The nodes of the table are at
/// least half full.
const ROW_BYTES: u64 = 2 * core::mem::size_of::<Row>() as u64;

/// How far a search came.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Cursor(Row);

impl Cursor {
    pub(super) const START: Self = Self((0, 0, 0));
}

/// What came of one step of a search.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Search {
    /// It is at this address.
    Found(u64),
    /// Nobody has it up to here, and there are more.
    GoOn(Cursor),
    /// It is in none of them.
    End,
}

/// See the module docs.
#[derive(Debug, Default)]
pub(super) struct MovedRanges(TcbSet<Row>);

/// The logarithm of the pages that a mapping of `len` bytes has.
fn class_of(len: u64) -> u8 {
    (len >> 12).max(1).ilog2() as u8
}

/// The row of `region`, unless its pages are where they belong.
fn row_of(region: &Region) -> Option<Row> {
    let offset = region.phys.home_offset();
    let base = region.base.as_u64();
    (offset != 0).then(|| (class_of(region.len), base.wrapping_add(offset), base))
}

/// What a memory cgroup is charged for `region` in this table.
pub(super) fn bytes_of(region: &Region) -> u64 {
    row_of(region).map_or(0, |_| ROW_BYTES)
}

impl MovedRanges {
    /// Look for a page that belongs at `home`: `is_there` is asked for each address, `most` of
    /// them at the most, where a mapping has what belongs there, from `from` on.
    pub(super) fn find(
        &self,
        home: u64,
        from: Cursor,
        most: usize,
        mut is_there: impl FnMut(u64) -> bool,
    ) -> Search {
        let mut from = from.0;
        let mut asked = 0;
        // Each class that has a mapping.
        while let Some(&(class, ..)) = self.0.range(from..).next() {
            // They are shorter than this, by a page at least.
            let limit = 0x2000u64 << class;
            let first = home.saturating_add(0x2000).saturating_sub(limit);
            let first = (class, first, 0);
            for &row in self.0.range(from.max(first)..=(class, home, u64::MAX)) {
                if asked == most {
                    return Search::GoOn(Cursor(row));
                }
                asked += 1;
                let at = row.2 + (home - row.1);
                if is_there(at) {
                    return Search::Found(at);
                }
            }
            from = (class + 1, 0, 0);
        }
        Search::End
    }
}

impl RegionTable {
    fn put_moved(&mut self, row: Option<Row>) {
        if let Some(row) = row {
            (self.moved)
                .get_or_insert_with(|| narf_lib::sync::shared_box(MovedRanges::default()))
                .0
                .insert(row);
        }
    }

    fn take_moved(&mut self, row: Option<Row>) {
        if let (Some(row), Some(moved)) = (row, &mut self.moved) {
            moved.0.remove(&row);
        }
    }

    /// `region` comes into the table of mappings.
    #[inline]
    pub(super) fn note_moved(&mut self, region: &Region) {
        self.put_moved(row_of(region));
    }

    /// `region` leaves it, or its pages leave `region`.
    #[inline]
    pub(super) fn forget_moved(&mut self, region: &Region) {
        self.take_moved(row_of(region));
    }

    /// [`Self::note_moved`] for the mapping at `base`, which has got its pages back.
    pub(super) fn note_moved_at(&mut self, base: u64) {
        let row = self.get(base).and_then(row_of);
        self.put_moved(row);
    }

    /// [`Self::forget_moved`] for the mapping at `base`, which stays.
    pub(super) fn forget_moved_at(&mut self, base: u64) {
        let row = self.get(base).and_then(row_of);
        self.take_moved(row);
    }

    /// The mapping at `base`, which was `len` bytes long, has another length now.
    pub(super) fn resize_moved(&mut self, base: u64, len: u64) {
        let row = self.get(base).and_then(row_of);
        let before = row.map(|(_, home, base)| (class_of(len), home, base));
        if before != row {
            self.take_moved(before);
            self.put_moved(row);
        }
    }

    /// Test-only: whether the table has a row for each mapping that needs one, and no other.
    #[cfg(feature = "kernel-test")]
    pub(super) fn __moved_is_right(&self) -> bool {
        let rows: TcbSet<Row> = self.iter().filter_map(row_of).collect();
        match &self.moved {
            Some(moved) => moved.0 == rows,
            None => rows.is_empty(),
        }
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use crate::address_space::RegionPerms;
    use crate::region_backing::RegionBacking;
    use crate::{PhysAddr, VirtAddr};
    use alloc::vec::Vec;
    use narf_kernel_test::{kernel_test_in, TestResult};

    const PAGE: u64 = 0x1000;

    /// A mapping at page `at` that was made at page `home`.
    fn moved(home: u64, at: u64, pages: u64) -> Region {
        let mut phys: RegionBacking = [PhysAddr::new(at * PAGE)].into_iter().collect();
        phys.move_from(home * PAGE, at * PAGE);
        Region {
            base: VirtAddr::new(at * PAGE),
            len: pages * PAGE,
            perms: RegionPerms::READ | RegionPerms::WRITE | RegionPerms::ANON_MERGEABLE,
            phys,
        }
    }

    /// Everywhere that `find` asks for page `home`, `step` addresses at a time.
    fn asked(table: &MovedRanges, home: u64, step: usize) -> Vec<u64> {
        let mut all = Vec::new();
        let mut from = Cursor::START;
        loop {
            let mut part = 0;
            let search = table.find(home * PAGE, from, step, |at| {
                part += 1;
                all.push(at / PAGE);
                false
            });
            match search {
                Search::GoOn(cursor) if part == step => from = cursor,
                _ => return all,
            }
        }
    }

    /// Each mapping that has what belongs at an address is asked, however many there are of
    /// whatever length, and few others.
    fn smoke_memory_moved_ranges_are_found_by_home() -> TestResult {
        let mut table = MovedRanges::default();
        // Where it belongs, where it is, how long it is.
        let mut ranges = Vec::new();
        let mut seed = 23u64;
        let mut at = 1 << 24;
        for index in 0..200u64 {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            // Some lie over one another, the others side by side.
            let (home, pages) = if index % 4 == 0 {
                (100, 1 + index / 4)
            } else {
                (200 + index * 40, 1 + (seed >> 40) % 40)
            };
            ranges.push((home, at, pages));
            table.0.extend(row_of(&moved(home, at, pages)));
            at += pages + 1;
        }
        for home in [
            0, 99, 100, 101, 130, 149, 150, 239, 240, 4321, 8159, 8200, 9000,
        ] {
            let mut wanted: Vec<u64> = (ranges.iter())
                .filter(|&&(first, _, pages)| (first..first + pages).contains(&home))
                .map(|&(first, at, _)| at + (home - first))
                .collect();
            for step in [1, 7, usize::MAX] {
                let mut found = asked(&table, home, step);
                found.sort_unstable();
                let others = found.len() - wanted.len().min(found.len());
                if !wanted.iter().all(|at| found.binary_search(at).is_ok()) {
                    return TestResult::Fail("a mapping that has the place is not asked");
                }
                if found.windows(2).any(|pair| pair[0] == pair[1]) {
                    return TestResult::Fail("a mapping is asked twice");
                }
                // No more than two of each class that do not reach it, and in the pile
                // those of its own class.
                if others > 2 * 6 + 32 {
                    return TestResult::Fail("mappings are asked that are far away");
                }
            }
            let last = wanted.pop();
            let search = table.find(home * PAGE, Cursor::START, usize::MAX, |at| {
                Some(at / PAGE) == last
            });
            if search != last.map_or(Search::End, |at| Search::Found(at * PAGE)) {
                return TestResult::Fail("the one that has the page is not the answer");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("memory", smoke_memory_moved_ranges_are_found_by_home);

    /// Neighbours are one mapping only if their pages belong side by side, as in Linux.
    fn smoke_memory_moved_neighbours_stay_apart() -> TestResult {
        let mut table = RegionTable::new();
        // Two that moved together, one that came from elsewhere, and one that never moved.
        let regions = [
            moved(0x100, 0x9000, 1),
            moved(0x101, 0x9001, 1),
            moved(0x200, 0x9002, 1),
            moved(0x9003, 0x9003, 1),
        ];
        for region in regions {
            let base = region.base.as_u64();
            if !matches!(table.insert(region), Ok(None)) {
                return TestResult::Fail("setup: insert failed");
            }
            table.coalesce_anonymous_around(base);
        }
        if table.len() != 3 || table.get(0x9000 * PAGE).map(|region| region.len) != Some(2 * PAGE) {
            return TestResult::Fail("the wrong neighbours were joined");
        }
        if !table.__moved_is_right() {
            return TestResult::Fail("the table of moved mappings missed a join");
        }
        let at = |home: u64| {
            table.moved.as_ref().map(|moved| {
                moved.find(home * PAGE, Cursor::START, usize::MAX, |at| {
                    (table.containing(at)).is_some_and(|region| {
                        at.wrapping_add(region.phys.home_offset()) == home * PAGE
                    })
                })
            })
        };
        for (home, there) in [(0x100, 0x9000), (0x101, 0x9001), (0x200, 0x9002)] {
            if at(home) != Some(Search::Found(there * PAGE)) {
                return TestResult::Fail("a page is not found by where it belongs");
            }
        }
        if at(0x9003) != Some(Search::End) {
            return TestResult::Fail("one that never moved is in the table");
        }
        for base in [0x9000, 0x9002, 0x9003] {
            drop(table.remove(base * PAGE));
        }
        if table.len() != 0 || !table.__moved_is_right() {
            return TestResult::Fail("mappings that are gone are still in the table");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory", smoke_memory_moved_neighbours_stay_apart);
}
