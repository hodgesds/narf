// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source: drivers/block/zram/zram_drv.c.

//! The store behind a zram device: pages compressed in RAM, by page number.
//!
//! This is `struct zram`'s table and pool without the disk around it, which
//! `narf_filesystem::devfs_zram` adds; this crate is below the block layer.
//!
//! A page that repeats one 8-byte word takes no memory beyond its table
//! entry, a page that does not compress well is kept as it is, and any other
//! is kept as LZ4. Compressing takes place under no lock. The table is locked
//! in groups of [`SLOTS_PER_GROUP`] pages, so requests for different pages
//! seldom wait for each other, and decompressing happens under that lock, as
//! Linux does it under the slot lock.
//!
//! What is stored is in pages of the store's own ([`crate::zspages`]). A
//! compressed page that is longer than half of one is cut in two: as much as
//! two can share a page with, and the rest. Without that it would take a whole
//! page, and the pool would save much less than the compressor does (zsmalloc
//! packs objects across pages instead).
//!
//! The groups of the table are allocated by the first write to them, so an
//! unused part of a large disk costs nothing.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbVec;

use crate::compress::{lz4_decode_split, lz4_encode};
use crate::zpool::{ZPAGE_COMPRESSED_MAX, ZPAGE_SIZE};
use crate::zspages::{Place, ZsPages, SHARED_MAX};

/// A page that compresses to more than this is kept as it is: two pieces
/// would take nearly a page as well (Linux `huge_class_size`).
const MAX_COMPRESSED: usize = 3 * ZPAGE_SIZE / 4;

/// Why a request failed.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ZramError {
    /// No such page.
    OutOfRange,
    /// There is no memory, or the limit is reached.
    NoMemory,
    /// The stored bytes do not decompress.
    Corrupt,
}

/// What is stored of one page. The places are the store's to give back.
#[derive(Clone, Copy)]
enum Slot {
    /// Nothing: it reads as zeros.
    Empty,
    /// The page repeats this word (`ZRAM_SAME`).
    Same(u64),
    /// The page itself in `head` (`ZRAM_HUGE`), or the `len` bytes of its LZ4
    /// form in both ([`cut`]).
    Stored { head: Place, tail: Place, len: u16 },
}

impl Slot {
    fn is_huge(&self) -> bool {
        matches!(self, Slot::Stored { len, .. } if usize::from(*len) == ZPAGE_SIZE)
    }

    /// Bytes of data kept.
    fn size(&self) -> u64 {
        match self {
            Slot::Stored { len, .. } => u64::from(*len),
            _ => 0,
        }
    }
}

/// How much of `len` bytes is in the first piece: a whole page is in one.
fn cut(len: usize) -> usize {
    if len == ZPAGE_SIZE {
        len
    } else {
        len.min(SHARED_MAX)
    }
}

/// Pages under one lock: as many entries as fit in a page.
pub const SLOTS_PER_GROUP: usize = ZPAGE_SIZE / core::mem::size_of::<Slot>();

/// The entries of [`SLOTS_PER_GROUP`] pages; empty until one is written.
type Group = IrqSafeSpinLock<TcbVec<Slot>>;

/// Room for the output of one compression (Linux `struct zcomp_strm`).
type Stream = Box<[u8]>;

/// The numbers `mm_stat`, `io_stat` and `debug_stat` show.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct ZramStats {
    /// Pages stored.
    pub pages_stored: u64,
    /// Bytes they take compressed.
    pub compr_data_size: u64,
    /// Pages of memory the pool takes.
    pub used_pages: u64,
    /// The most it took so far.
    pub max_used_pages: u64,
    /// Pages that repeat one word.
    pub same_pages: u64,
    /// Pages kept uncompressed, now and ever.
    pub huge_pages: u64,
    pub huge_pages_since: u64,
    /// Pages freed by a discard or by swap.
    pub notify_free: u64,
}

#[derive(Default)]
struct Counters {
    pages_stored: AtomicU64,
    compr_data_size: AtomicU64,
    max_used_pages: AtomicU64,
    same_pages: AtomicU64,
    huge_pages: AtomicU64,
    huge_pages_since: AtomicU64,
    notify_free: AtomicU64,
}

/// See the module documentation.
pub struct ZramStore {
    groups: TcbVec<Group>,
    pages: u64,
    /// Where what is stored is. Its lock is taken last.
    pool: IrqSafeSpinLock<ZsPages>,
    /// Idle streams; at most `max_streams` are kept.
    streams: IrqSafeSpinLock<TcbVec<Stream>>,
    max_streams: usize,
    counters: Counters,
}

impl core::fmt::Debug for ZramStore {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ZramStore")
            .field("pages", &self.pages)
            .field("stats", &self.stats())
            .finish_non_exhaustive()
    }
}

/// In shared memory: the next writer can run in another domain than the one that makes it.
fn new_stream() -> Option<Stream> {
    narf_lib::sync::with_shared_alloc(|| {
        let mut stream = Vec::new();
        stream.try_reserve_exact(ZPAGE_COMPRESSED_MAX).ok()?;
        stream.resize(ZPAGE_COMPRESSED_MAX, 0u8);
        Some(stream.into_boxed_slice())
    })
}

/// `page_same_filled`: the word `page` repeats.
fn same_filled(page: &[u8; ZPAGE_SIZE]) -> Option<u64> {
    let word = *page.first_chunk::<8>()?;
    // The last word first: it differs in most pages that do.
    (page.ends_with(&word) && page.chunks_exact(8).all(|other| *other == word))
        .then(|| u64::from_ne_bytes(word))
}

impl ZramStore {
    /// An empty store of `pages` pages, with room for `streams` writers at a
    /// time before one has to allocate.
    pub fn new(pages: u64, streams: usize) -> Result<Self, ZramError> {
        let count = usize::try_from(pages.div_ceil(SLOTS_PER_GROUP as u64))
            .map_err(|_| ZramError::NoMemory)?;
        let mut groups = TcbVec::new();
        groups.reserve(count);
        for _ in 0..count {
            groups.push(IrqSafeSpinLock::new(TcbVec::new()));
        }
        let max_streams = streams.max(1);
        let mut idle = TcbVec::new();
        idle.reserve(max_streams);
        for _ in 0..max_streams {
            idle.push(new_stream().ok_or(ZramError::NoMemory)?);
        }
        Ok(Self {
            groups,
            pages,
            pool: IrqSafeSpinLock::new(ZsPages::new()),
            streams: IrqSafeSpinLock::new(idle),
            max_streams,
            counters: Counters::default(),
        })
    }

    pub fn pages(&self) -> u64 {
        self.pages
    }

    pub fn stats(&self) -> ZramStats {
        let c = &self.counters;
        let get = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        ZramStats {
            pages_stored: get(&c.pages_stored),
            compr_data_size: get(&c.compr_data_size),
            used_pages: self.pool.lock().pages(),
            max_used_pages: get(&c.max_used_pages),
            same_pages: get(&c.same_pages),
            huge_pages: get(&c.huge_pages),
            huge_pages_since: get(&c.huge_pages_since),
            notify_free: get(&c.notify_free),
        }
    }

    /// `mem_used_max`: count the most memory used from now on.
    pub fn reset_max_used(&self) {
        self.counters
            .max_used_pages
            .store(self.stats().used_pages, Ordering::Relaxed);
    }

    /// The group of `page`, and its place in there.
    fn group_of(&self, page: u64) -> Result<(&Group, usize), ZramError> {
        if page >= self.pages {
            return Err(ZramError::OutOfRange);
        }
        let page = page as usize;
        Ok((&self.groups[page / SLOTS_PER_GROUP], page % SLOTS_PER_GROUP))
    }

    /// Read page `page`. Allocates nothing: swap-in must not fail for want of
    /// the memory it is there to make up for.
    pub fn read(&self, page: u64, out: &mut [u8; ZPAGE_SIZE]) -> Result<(), ZramError> {
        let (group, index) = self.group_of(page)?;
        let slots = group.lock();
        match slots.get(index) {
            None | Some(Slot::Empty) => out.fill(0),
            Some(Slot::Same(word)) => {
                for to in out.chunks_exact_mut(8) {
                    to.copy_from_slice(&word.to_ne_bytes());
                }
            }
            Some(Slot::Stored { head, tail, len }) => {
                let len = usize::from(*len);
                // SAFETY: `store` wrote both before the slot was here, and they
                // are given back only after it is taken from here, under the
                // lock that is held.
                let (head, tail) = unsafe { (head.bytes(cut(len)), tail.bytes(len - cut(len))) };
                if len == ZPAGE_SIZE {
                    out.copy_from_slice(head);
                } else if lz4_decode_split(head, tail, out) != Ok(ZPAGE_SIZE) {
                    return Err(ZramError::Corrupt);
                }
            }
        }
        Ok(())
    }

    /// A copy of `from` in the pool.
    fn keep(&self, from: &[u8]) -> Result<Place, ZramError> {
        if from.is_empty() {
            return Ok(Place::NONE);
        }
        let found = self.pool.lock().take(from.len());
        let place = match found {
            Some(place) => place,
            None => {
                // Under no lock, so that the allocator may make room.
                let frame = crate::alloc_frame().map_err(|_| ZramError::NoMemory)?;
                self.pool.lock().take_in(frame, from.len())
            }
        };
        // SAFETY: the place was just taken for as many bytes.
        unsafe { place.fill(from) };
        Ok(place)
    }

    /// Store `data`: a page, or one that is compressed.
    fn store(&self, data: &[u8]) -> Result<Slot, ZramError> {
        let (first, rest) = data.split_at(cut(data.len()));
        let head = self.keep(first)?;
        let tail = self.keep(rest).inspect_err(|_| {
            self.pool.lock().give(head, first.len());
        })?;
        Ok(Slot::Stored {
            head,
            tail,
            len: data.len() as u16,
        })
    }

    /// Give back the places of `slot`, which is nowhere any more.
    fn give_back(&self, slot: Slot) {
        if let Slot::Stored { head, tail, len } = slot {
            let len = usize::from(len);
            let first = cut(len);
            let mut pool = self.pool.lock();
            pool.give(head, first);
            if first < len {
                pool.give(tail, len - first);
            }
        }
    }

    /// What to keep for a page with these contents.
    fn encode(&self, data: &[u8; ZPAGE_SIZE]) -> Result<Slot, ZramError> {
        if let Some(word) = same_filled(data) {
            return Ok(Slot::Same(word));
        }
        let idle = self.streams.lock().pop();
        let mut stream = idle.or_else(new_stream).ok_or(ZramError::NoMemory)?;
        let slot = match lz4_encode(data, &mut stream) {
            Ok(len) if len <= MAX_COMPRESSED => self.store(&stream[..len]),
            _ => self.store(data),
        };
        let mut streams = self.streams.lock();
        if streams.len() < self.max_streams {
            streams.push(stream);
        } else {
            drop(streams);
            drop(stream);
        }
        slot
    }

    /// Write page `page`. Fails, leaving what was there, when that would take
    /// the pool over `limit_pages` pages of memory; 0 is no limit.
    pub fn write(
        &self,
        page: u64,
        data: &[u8; ZPAGE_SIZE],
        limit_pages: u64,
    ) -> Result<(), ZramError> {
        let (group, index) = self.group_of(page)?;
        let slot = self.encode(data)?;
        if matches!(slot, Slot::Stored { .. }) {
            // Before the old contents go, as `zram_can_store_page` does: the
            // limit counts both.
            let used = self.pool.lock().pages();
            self.counters
                .max_used_pages
                .fetch_max(used, Ordering::Relaxed);
            if limit_pages != 0 && used > limit_pages {
                self.give_back(slot);
                return Err(ZramError::NoMemory);
            }
        }
        self.exchange(group, index, slot)
            .inspect_err(|_| self.give_back(slot))
    }

    /// Put `slot` in place `index` of `group`. If that fails, it is the
    /// caller's still.
    fn exchange(&self, group: &Group, index: usize, slot: Slot) -> Result<(), ZramError> {
        let c = &self.counters;
        // A new group is allocated before the lock is taken.
        let mut fresh = TcbVec::new();
        if group.lock().is_empty() {
            fresh
                .try_reserve_exact(SLOTS_PER_GROUP)
                .map_err(|_| ZramError::NoMemory)?;
            fresh.resize_with(SLOTS_PER_GROUP, || Slot::Empty);
        }
        c.pages_stored.fetch_add(1, Ordering::Relaxed);
        c.compr_data_size.fetch_add(slot.size(), Ordering::Relaxed);
        if matches!(slot, Slot::Same(_)) {
            c.same_pages.fetch_add(1, Ordering::Relaxed);
        }
        if slot.is_huge() {
            c.huge_pages.fetch_add(1, Ordering::Relaxed);
            c.huge_pages_since.fetch_add(1, Ordering::Relaxed);
        }
        let old = {
            let mut slots = group.lock();
            if slots.is_empty() {
                core::mem::swap(&mut *slots, &mut fresh);
            }
            core::mem::replace(&mut slots[index], slot)
        };
        self.release(old);
        Ok(())
    }

    /// Uncount and free what a page no longer holds. Under no lock.
    fn release(&self, slot: Slot) {
        if matches!(slot, Slot::Empty) {
            return;
        }
        let c = &self.counters;
        if matches!(slot, Slot::Same(_)) {
            c.same_pages.fetch_sub(1, Ordering::Relaxed);
        }
        if slot.is_huge() {
            c.huge_pages.fetch_sub(1, Ordering::Relaxed);
        }
        c.compr_data_size.fetch_sub(slot.size(), Ordering::Relaxed);
        c.pages_stored.fetch_sub(1, Ordering::Relaxed);
        self.give_back(slot);
    }

    /// Forget `count` pages from `page`: a discard (`zram_bio_discard`), or a
    /// swap slot that is no longer used (`zram_slot_free_notify`). Groups that
    /// were never written cost one look, so discarding a whole new disk is
    /// quick.
    pub fn free(&self, page: u64, count: u64) {
        let end = page.saturating_add(count).min(self.pages);
        let mut at = page;
        while at < end {
            let Ok((group, index)) = self.group_of(at) else {
                return;
            };
            let here = (end - at).min((SLOTS_PER_GROUP - index) as u64) as usize;
            self.counters
                .notify_free
                .fetch_add(here as u64, Ordering::Relaxed);
            at += here as u64;
            for index in index..index + here {
                // The lock is taken anew for each page: what it held is freed
                // under no lock.
                let old = match group.lock().get_mut(index) {
                    Some(slot) => core::mem::replace(slot, Slot::Empty),
                    None => break,
                };
                self.release(old);
            }
        }
    }
}

impl Drop for ZramStore {
    fn drop(&mut self) {
        self.free(0, self.pages);
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use alloc::sync::Arc;
    use narf_kernel_test::{kernel_test_in, TestResult};

    type Page = [u8; ZPAGE_SIZE];

    fn page(fill: impl Fn(usize) -> u8) -> Box<Page> {
        let mut page = alloc::vec![0u8; ZPAGE_SIZE];
        for (at, byte) in page.iter_mut().enumerate() {
            *byte = fill(at);
        }
        page.into_boxed_slice().try_into().unwrap()
    }

    /// Text-like: repeats every 200 bytes with a changing byte.
    fn compressible(seed: u8) -> Box<Page> {
        page(|at| {
            if at % 200 == 0 {
                seed.wrapping_add((at / 200) as u8)
            } else {
                (at % 200) as u8
            }
        })
    }

    fn noise(seed: u32) -> Box<Page> {
        let state = core::cell::Cell::new(seed | 1);
        page(|_| {
            let mut x = state.get();
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            state.set(x);
            (x >> 11) as u8
        })
    }

    fn reads_as(store: &ZramStore, at: u64, expected: &Page) -> bool {
        let mut found = page(|_| 0xee);
        store.read(at, &mut found) == Ok(()) && *found == *expected
    }

    /// Every way a page is kept reads back, over whatever was there before,
    /// and the counters return to zero.
    fn smoke_zram_store_round_trip() -> TestResult {
        let pages = 2 * SLOTS_PER_GROUP as u64 + 1;
        let Ok(store) = ZramStore::new(pages, 1) else {
            return TestResult::Fail("no store");
        };
        let zero = page(|_| 0);
        let same = page(|at| [1u8, 2, 3, 4, 5, 6, 7, 8][at % 8]);
        let contents = [zero.clone(), same, compressible(3), noise(7)];
        if !reads_as(&store, pages - 1, &zero) {
            return TestResult::Fail("a page never written is not zero");
        }
        for first in &contents {
            for second in &contents {
                for data in [first, second] {
                    if store.write(pages - 1, data, 0).is_err() {
                        return TestResult::Fail("a write failed");
                    }
                    if !reads_as(&store, pages - 1, data) {
                        return TestResult::Fail("a page read back differs");
                    }
                }
            }
        }
        let stats = store.stats();
        if stats.pages_stored != 1 || stats.huge_pages != 1 || stats.same_pages != 0 {
            return TestResult::Fail("the counters do not describe one incompressible page");
        }
        if stats.compr_data_size != ZPAGE_SIZE as u64 || stats.used_pages != 1 {
            return TestResult::Fail("an incompressible page must take one page");
        }
        store.free(pages - 1, 1);
        let stats = store.stats();
        if (stats.pages_stored, stats.compr_data_size, stats.used_pages) != (0, 0, 0)
            || stats.notify_free != 1
        {
            return TestResult::Fail("a freed page is still counted");
        }
        // A range that starts and ends inside groups, over one never written.
        let group = SLOTS_PER_GROUP as u64;
        for at in [1, 2, group - 1, 2 * group] {
            if store.write(at, &contents[3], 0).is_err() {
                return TestResult::Fail("a write failed");
            }
        }
        store.free(2, 2 * group - 2);
        if store.stats().pages_stored != 2
            || !reads_as(&store, 1, &contents[3])
            || !reads_as(&store, group - 1, &zero)
            || !reads_as(&store, 2 * group, &contents[3])
        {
            return TestResult::Fail("freeing a range freed other pages");
        }
        store.free(0, u64::MAX);
        if store.stats().pages_stored != 0 || store.stats().used_pages != 0 {
            return TestResult::Fail("freeing every page left some");
        }
        if !reads_as(&store, pages - 1, &zero) {
            return TestResult::Fail("a freed page is not zero");
        }
        if store.write(pages, &zero, 0) != Err(ZramError::OutOfRange) {
            return TestResult::Fail("a write past the end was accepted");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/zram", smoke_zram_store_round_trip);

    /// A compressed page takes little more memory than its compressed size,
    /// and the limit refuses a write without harming what is there.
    fn smoke_zram_store_limit() -> TestResult {
        let Ok(store) = ZramStore::new(8, 1) else {
            return TestResult::Fail("no store");
        };
        let small = compressible(9);
        if store.write(0, &small, 1).is_err() {
            return TestResult::Fail("a small page does not fit in one page");
        }
        let stats = store.stats();
        if stats.compr_data_size == 0 || stats.compr_data_size > 1024 || stats.huge_pages != 0 {
            return TestResult::Fail("a repetitive page was not compressed");
        }
        if store.write(0, &noise(5), 1) != Err(ZramError::NoMemory) {
            return TestResult::Fail("the limit was not enforced");
        }
        if !reads_as(&store, 0, &small) || store.stats().used_pages != stats.used_pages {
            return TestResult::Fail("a refused write changed the store");
        }
        if store.write(1, &page(|_| 0x5a), 1).is_err() {
            return TestResult::Fail("a page that takes no memory was refused");
        }
        if store.stats().max_used_pages < 2 {
            return TestResult::Fail("the high-water mark missed the refused write");
        }
        store.reset_max_used();
        if store.stats().max_used_pages != 1 {
            return TestResult::Fail("the high-water mark was not reset");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/zram", smoke_zram_store_limit);

    /// Pages that compress to more than half share pages of the pool too, which
    /// `nr_zspages` counts, and a store that goes gives all of them back.
    fn smoke_zram_store_pages_are_counted() -> TestResult {
        use crate::vmstat::{node_pages, NodeItem};
        let count = || node_pages(None, NodeItem::ZsPages);
        let before = count();
        let Ok(store) = ZramStore::new(8, 1) else {
            return TestResult::Fail("no store");
        };
        // The first part of each is noise, and the rest one byte.
        let noise = noise(77);
        let half = |rest: u8| page(|at| if at < 2200 { noise[at] } else { rest });
        let contents: Vec<Box<Page>> = (1..=4).map(half).collect();
        for (at, data) in (0..).zip(&contents) {
            if store.write(at, data, 0).is_err() {
                return TestResult::Fail("a write failed");
            }
        }
        if !(0..)
            .zip(&contents)
            .all(|(at, data)| reads_as(&store, at, data))
        {
            return TestResult::Fail("a page read back differs");
        }
        let stats = store.stats();
        if stats.compr_data_size <= 4 * SHARED_MAX as u64 || stats.used_pages != 3 {
            return TestResult::Fail("four pages of a bit over half do not take three");
        }
        if count() < stats.used_pages {
            return TestResult::Fail("the pages of the pool are not counted");
        }
        drop(store);
        if count() > before {
            return TestResult::Fail("a store that is gone has pages");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/zram", smoke_zram_store_pages_are_counted);

    /// The two pieces of a compressed page decode like one, wherever the cut.
    fn smoke_zram_lz4_split_input() -> TestResult {
        let data = compressible(1);
        let mut packed = alloc::vec![0u8; ZPAGE_COMPRESSED_MAX];
        let Ok(len) = lz4_encode(&data[..], &mut packed) else {
            return TestResult::Fail("cannot compress");
        };
        let mut out = page(|_| 0);
        for cut in 0..=len {
            out.fill(0);
            let (head, tail) = packed[..len].split_at(cut);
            if lz4_decode_split(head, tail, &mut out[..]) != Ok(ZPAGE_SIZE) || out != data {
                return TestResult::Fail("a cut changed the result");
            }
        }
        if lz4_decode_split(&packed[..len - 1], &[], &mut out[..]) == Ok(ZPAGE_SIZE) {
            return TestResult::Fail("truncated input was accepted");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/zram", smoke_zram_lz4_split_input);

    /// The table of an unused disk costs nothing per page.
    fn smoke_zram_store_is_sparse() -> TestResult {
        // 16 GiB.
        let Ok(store) = ZramStore::new(1 << 22, 1).map(Arc::new) else {
            return TestResult::Fail("no store");
        };
        let last = store.pages() - 1;
        if store.write(last, &compressible(2), 0).is_err()
            || !reads_as(&store, last, &compressible(2))
        {
            return TestResult::Fail("the last page does not work");
        }
        let groups = store.groups.iter().filter(|group| !group.lock().is_empty());
        if groups.count() != 1 {
            return TestResult::Fail("one page allocated more than its group");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/zram", smoke_zram_store_is_sparse);
}
