// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors

//! Numbered objects that programs make: what an `idr` is to DRM.
//!
//! There is no fixed number of them, as in Linux; memory is the limit, and an
//! object that there is none for is refused. The table is guarded by a
//! spinlock, so it lies in pieces of at most 32 KiB, and [`lock_with_room`]
//! allocates the next piece with the lock free.

use narf_lib::sync::{IrqSafeSpinLock, IrqSafeSpinLockGuard};
use narf_lib::tcb_arena::TcbBox;
use narf_lib::tcb_map::{lock_with_chunk, TcbChunks};

/// The number of an object, and the object while there is one.
type Row<T> = (u32, Option<TcbBox<T>>);

/// Objects by number, from 1 on.
pub struct ObjectTable<T> {
    /// In the order of their numbers, so that one is found by halving. The row
    /// of an object that is gone stays until such rows are the most.
    rows: TcbChunks<Row<T>>,
    /// How many objects there are.
    len: usize,
    /// The number after the last one given out.
    next: u32,
    /// A number that is never given out, 0 for none.
    reserved: u32,
}

impl<T> ObjectTable<T> {
    /// Rows without an object that a table may have however short it is.
    const FEW: usize = 64;

    pub const fn new() -> Self {
        Self::with_reserved(0)
    }

    /// A table that does not give out the number `reserved`.
    pub const fn with_reserved(reserved: u32) -> Self {
        Self {
            rows: TcbChunks::new(),
            len: 0,
            next: 1,
            reserved,
        }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn clear(&mut self) {
        self.rows.clear();
        self.len = 0;
    }

    /// How many rows are ahead of number `id`.
    fn ahead_of(&self, id: u32) -> usize {
        self.rows.partition_point(|row| row.0 < id)
    }

    /// `idr_find`.
    pub fn get(&self, id: u32) -> Option<&T> {
        let (number, object) = self.rows.get(self.ahead_of(id))?;
        object.as_deref().filter(|_| *number == id)
    }

    pub fn get_mut(&mut self, id: u32) -> Option<&mut T> {
        let at = self.ahead_of(id);
        let (number, object) = self.rows.get_mut(at)?;
        object.as_deref_mut().filter(|_| *number == id)
    }

    /// The lowest number from `from` on that is neither taken nor reserved.
    fn unused(&self, from: u32) -> Option<u32> {
        let id = self.without_row(from)?;
        if id == self.reserved {
            return self.without_row(id.checked_add(1)?);
        }
        Some(id)
    }

    /// The lowest number from `from` on that has no row.
    fn without_row(&self, from: u32) -> Option<u32> {
        let ahead = self.ahead_of(from);
        // The rows whose numbers follow each other without a gap.
        let (mut run, mut end) = (ahead, self.rows.len());
        while run < end {
            let middle = run + (end - run) / 2;
            if (self.rows[middle].0 - from) as usize == middle - ahead {
                run = middle + 1;
            } else {
                end = middle;
            }
        }
        from.checked_add(u32::try_from(run - ahead).ok()?)
    }

    /// `idr_alloc`: number the object that `make` returns for its number. An
    /// error where there is no memory for it.
    pub fn insert_with(&mut self, make: impl FnOnce(u32) -> T) -> Result<u32, ()> {
        let id = self
            .unused(self.next.max(1))
            .or_else(|| self.unused(1))
            .ok_or(())?;
        self.insert(id, make(id))?;
        self.next = id.wrapping_add(1);
        Ok(id)
    }

    /// Give `object` the number `id`, which is free. An error where it is not,
    /// or where there is no memory.
    pub fn insert(&mut self, id: u32, object: T) -> Result<(), ()> {
        let at = self.ahead_of(id);
        let is_old = match self.rows.get(at) {
            Some((number, Some(_))) if *number == id => return Err(()),
            Some((number, None)) => *number == id,
            _ => false,
        };
        if !is_old {
            self.rows.try_reserve_one()?;
        }
        let object = TcbBox::try_new(object).map_err(drop)?;
        if is_old {
            self.rows[at].1 = Some(object);
        } else {
            self.rows.insert(at, (id, Some(object)));
        }
        self.len += 1;
        Ok(())
    }

    /// `idr_remove`.
    pub fn remove(&mut self, id: u32) -> Option<T> {
        let at = self.ahead_of(id);
        let (number, object) = self.rows.get_mut(at)?;
        if *number != id {
            return None;
        }
        let object = object.take()?;
        self.len -= 1;
        self.tidy();
        Some(object.into_inner())
    }

    /// Keep the objects that `keep` returns true for, in one pass.
    pub fn retain(&mut self, mut keep: impl FnMut(&T) -> bool) {
        for (_, object) in &mut self.rows {
            if object.as_deref().is_some_and(|object| !keep(object)) {
                *object = None;
                self.len -= 1;
            }
        }
        self.tidy();
    }

    /// Take the rows without an object out once they are the most, so that each
    /// removal pays for one of them.
    fn tidy(&mut self) {
        if self.rows.len() > 2 * self.len + Self::FEW {
            self.rows.retain(|row| row.1.is_some());
        }
    }

    /// The objects, in the order of their numbers.
    pub fn iter(&self) -> impl DoubleEndedIterator<Item = &T> {
        self.rows.iter().filter_map(|row| row.1.as_deref())
    }

    pub fn iter_mut(&mut self) -> impl DoubleEndedIterator<Item = &mut T> {
        self.rows.iter_mut().filter_map(|row| row.1.as_deref_mut())
    }

    /// The first object with a number above `id` that is `wanted`, for a walk
    /// that changes the table or lets go of its lock on the way.
    pub fn next_after(&self, id: u32, wanted: impl Fn(&T) -> bool) -> Option<&T> {
        let from = self.ahead_of(id.checked_add(1)?);
        (from..self.rows.len())
            .filter_map(|at| self.rows[at].1.as_deref())
            .find(|object| wanted(object))
    }

    /// The last object with a number below `id`.
    pub fn last_before(&self, id: u32) -> Option<&T> {
        (0..self.ahead_of(id))
            .rev()
            .find_map(|at| self.rows[at].1.as_deref())
    }
}

impl<T> Default for ObjectTable<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: core::fmt::Debug> core::fmt::Debug for ObjectTable<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

/// Lock what `lock` guards, with room for one more object in the table that
/// `table` picks of it, which was allocated with the lock free. An error where
/// there is no memory.
pub fn lock_with_room<G, T>(
    lock: &IrqSafeSpinLock<G>,
    table: impl Fn(&mut G) -> &mut ObjectTable<T>,
) -> Result<IrqSafeSpinLockGuard<'_, G>, ()> {
    lock_with_chunk(|| lock.lock(), |guarded| &mut table(guarded).rows)
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// `drm_mode_object_add` and `drm_mode_object_unregister`: no fixed number
    /// of objects, each found by its number, whichever go.
    fn smoke_drm_object_table_has_no_fixed_size() -> TestResult {
        const MANY: u32 = 20_000;
        let table = IrqSafeSpinLock::new(ObjectTable::with_reserved(7));
        for made in 0..MANY {
            let Ok(mut held) = lock_with_room(&table, |table| table) else {
                return TestResult::Fail("no room for an object");
            };
            // Number 7 is not given out.
            let want = if made < 6 { made + 1 } else { made + 2 };
            if held.insert_with(|id| id) != Ok(want) {
                return TestResult::Fail("a wrong number");
            }
        }
        let mut table = table.lock();
        for id in (1..=MANY + 1).filter(|id| id % 3 != 0 && *id != 7) {
            if table.remove(id) != Some(id) || table.remove(id).is_some() {
                return TestResult::Fail("an object was not removed once");
            }
        }
        let is_right = (1..=MANY + 1).all(|id| table.get(id).is_some() == (id % 3 == 0));
        if !is_right || table.len() != table.iter().count() {
            return TestResult::Fail("other objects went or stayed");
        }
        if !table.iter().zip(table.iter().skip(1)).all(|(a, b)| a < b) {
            return TestResult::Fail("the objects are out of order");
        }
        if table.next_after(3, |id| id % 2 == 0) != Some(&6) || table.last_before(9) != Some(&6) {
            return TestResult::Fail("a walk skipped an object");
        }
        table.retain(|id| *id <= 30);
        if table.len() != 10 || table.insert_with(|id| id) != Ok(MANY + 2) {
            return TestResult::Fail("a number was given out again at once");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/gpu/drm", smoke_drm_object_table_has_no_fixed_size);

    /// `idr_alloc` once every number was given out: the lowest that is free.
    fn smoke_drm_object_table_starts_again() -> TestResult {
        let mut table = ObjectTable::with_reserved(2);
        table.next = u32::MAX;
        for want in [u32::MAX, 1, 3, 4] {
            if table.insert_with(|id| id) != Ok(want) {
                return TestResult::Fail("a wrong number after the last one");
            }
        }
        if table.insert(4, 4).is_ok() || table.insert(9, 9).is_err() {
            return TestResult::Fail("a number has two objects or a free one none");
        }
        table.remove(3);
        table.next = 0;
        let got = [(); 5].map(|()| table.insert_with(|id| id).unwrap_or(0));
        if got != [5, 6, 7, 8, 10] || table.get(3).is_some() {
            return TestResult::Fail("a wrong number between others");
        }
        if table.insert(3, 3).is_err() || table.get(3) != Some(&3) {
            return TestResult::Fail("a number that is free again was refused");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/gpu/drm", smoke_drm_object_table_starts_again);
}
