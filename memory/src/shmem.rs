// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux references (v7.4): mm/shmem.c (`shmem_writeout`, `shmem_swapin_folio`,
// `shmem_add_to_page_cache`, `shmem_set_folio_swapin_error`, `shmem_unuse`,
// `shmem_partial_swap_usage`, `shmem_free_swap`), mm/vmscan.c (`shrink_folio_list`).

//! Pages of shared memory, in memory or in swap.
//!
//! A file of shared memory (tmpfs, a memfd, a System V segment, a shared anonymous mapping,
//! a buffer of a driver) has at each index a [`ShmemPage`]: a page, or the entry of the slot
//! of swap that holds it, or nothing. The file keeps them in what fits it and says through
//! [`ShmemFile`] where they are. This module does the rest: it writes pages out when memory
//! is short ([`reclaim`]), reads them back ([`bring_back`]), and empties a swap area
//! ([`unuse`]).
//!
//! **Who has a page.** The file has one reference to it, and so has each mapping, from the
//! fault that asks the file for the page ([`ShmemPage::map`]) until the page is unmapped
//! ([`release_mapping`]). A pipe, a device or a driver that holds the page has one too. A
//! page goes to swap only when nobody is left but the file and who writes it out.
//!
//! **On its way out** a page is marked first. Then it is unmapped everywhere, and only when
//! no CPU can reach it any more is it written. Meanwhile it can be read through the file, as
//! it does not change. Whoever needs more than that waits until it was written
//! (`folio_wait_writeback`), and then has it back, without reading it again.
//!
//! **On its way back** a page goes through the [`swap_cache`], so it is read once, whoever
//! asks for it. The file then takes it out of there, and its slot is freed: a page is in its
//! file or in swap, never in both.
//!
//! No lock is held while a page is written, read or waited for. The lock of a file is a
//! spinlock, and that of the swap areas is taken inside it.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use narf_lib::percpu::{current_cpu, MAX_CPUS};
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::{TcbArc, TcbWeak};
use narf_lib::tcb_map::TcbChunks;

use crate::address_space::{swap_pause, LateUser, SWAP_PAUSES_WITHOUT_TASK};
use crate::frame::{cow, free_frame, set_shmem_stays, PhysFrame, PAGE_SIZE};
use crate::memcg::SwapScope;
use crate::reclaim::{AnonScan, ReclaimCtx, ReclaimFlags};
use crate::rmap::Owner;
use crate::swap::{swap_discard, SwapError, SwapPte, SWAP_BATCH_PAGES_MAX};
use crate::swap_cache::{self, Beside, CachedPage};
use crate::vmstat::{
    count_event, node_pages, NodeItem, PageKind, ReclaimTally, VmEvent, SHMEM_COUNTED,
};
use crate::{FrameAllocError, PhysAddr};

// ── What is at an index ────────────────────────────────────────────

/// What a file of shared memory has at an index, in one word (an entry of `i_pages`).
///
/// 0 is nothing. A page is its address with [`IN_MEMORY`] and what goes on with it in the
/// bits below. What is in swap is the entry as a page table would have it, which has that bit
/// clear.
#[derive(Debug)]
#[repr(transparent)]
pub struct ShmemPage(u64);

const IN_MEMORY: u64 = 1;
/// It is being written to swap. Nobody has it mapped, and nobody may change it.
const LEAVING: u64 = 1 << 1;
/// Somebody waits for it meanwhile, so it is to stay.
const WANTED: u64 = 1 << 2;
/// Nobody has written to it, so it can go without a slot ([`ShmemPage::set_clean`]).
const CLEAN: u64 = 1 << 4;
const FLAGS: u64 = PAGE_SIZE - 1;
/// The page could not be read back (`make_poisoned_swp_entry`). Neither a page nor an entry.
const LOST: u64 = 1 << 2;

/// Why a page cannot be used at once. [`bring_back`] sees to it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Away {
    /// There is no page.
    Hole,
    /// It is being written to swap.
    Leaving,
    /// It is in swap.
    Swapped(SwapPte),
    /// It could not be read back from there.
    Lost,
}

/// Why there is no page.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ShmemError {
    /// No memory now ([`crate::reclaim::PageWaits`] waits for it).
    NoMemory(FrameAllocError),
    /// `vm.overcommit_memory` does not allow another page.
    NoRoom,
    /// The object ends before it.
    PastEnd,
    /// It could not be read back from swap.
    Io,
    /// Somebody else reads or writes it, and the caller, which cannot sleep, has waited for
    /// as long as it may.
    Busy,
}

impl ShmemPage {
    pub const HOLE: Self = Self(0);

    /// A new page, zeroed. `file` is the policy that the file has for it, and `position` its
    /// place in an interleave cycle. The current task's memory cgroup is charged. `stays`:
    /// it never goes to swap.
    pub fn alloc(
        file: Option<crate::RangePolicy>,
        position: u64,
        stays: bool,
    ) -> Result<Self, FrameAllocError> {
        let frame = crate::frame::alloc_charged_shmem_frame(file, position)?;
        let phys = frame.start_address();
        // SAFETY: a frame that was just allocated and that nobody else has, through the
        // direct map.
        unsafe { core::ptr::write_bytes(phys.kernel_mut_ptr::<u8>(), 0, PAGE_SIZE as usize) };
        cow::change_frame_word(phys, |word| (word != 0).then_some(word | SHMEM_COUNTED));
        if stays {
            count_event(VmEvent::UnevictablePgculled, 1);
        } else {
            set_shmem_stays(phys, false);
        }
        Ok(Self(phys.raw() | IN_MEMORY))
    }

    pub fn is_hole(&self) -> bool {
        self.0 == 0
    }

    /// The page, if it is in memory, to be read from: it may be on its way out.
    pub fn in_memory(&self) -> Option<PhysAddr> {
        (self.0 & IN_MEMORY != 0).then(|| PhysAddr::new(self.0 & !FLAGS))
    }

    /// The page, to be read from while the caller holds the lock of the file.
    pub fn readable(&self) -> Result<PhysAddr, Away> {
        self.in_memory().ok_or_else(|| match self.swapped() {
            Some(entry) => Away::Swapped(entry),
            None if self.is_hole() => Away::Hole,
            None => Away::Lost,
        })
    }

    /// The page, to be read from and written to while the caller holds the lock of the file.
    /// If it is on its way out it will be there soon.
    pub fn get(&mut self) -> Result<PhysAddr, Away> {
        let phys = self.get_unchanged()?;
        self.0 &= !CLEAN;
        Ok(phys)
    }

    /// The same for somebody who will say if they write to it, by [`Self::get`].
    pub fn get_unchanged(&mut self) -> Result<PhysAddr, Away> {
        let phys = self.readable()?;
        if self.0 & LEAVING != 0 {
            self.0 |= WANTED;
            return Err(Away::Leaving);
        }
        Ok(phys)
    }

    /// Whether [`Self::get`] would fail for something other than a hole.
    pub fn is_away(&self) -> bool {
        !self.is_hole() && self.0 & (IN_MEMORY | LEAVING) != IN_MEMORY
    }

    /// Whether a program has the page mapped, or is about to: it is in the reverse map, or
    /// somebody has a reference who is no pipe and no device.
    pub fn is_mapped(&self) -> bool {
        self.in_memory().is_some_and(|phys| {
            cow::count(phys) > 1 && (!cow::is_pinned(phys) || crate::rmap::owner_count(phys) != 0)
        })
    }

    /// The page, with a reference for one mapping, which [`release_mapping`] takes back.
    /// Whoever maps it says so with `EXTERNAL_REFS`.
    pub fn map(&mut self) -> Result<PhysAddr, Away> {
        let phys = self.get()?;
        cow::inc_ref(phys);
        Ok(phys)
    }

    /// The page was just made, and nobody has written to it.
    pub fn set_clean(&mut self) {
        if self.in_memory().is_some() {
            self.0 |= CLEAN;
        }
    }

    /// It was written to, by somebody who holds it.
    pub fn set_dirty(&mut self) {
        if self.in_memory().is_some() {
            self.0 &= !CLEAN;
        }
    }

    /// The slot of the page, if it is in swap.
    pub fn swapped(&self) -> Option<SwapPte> {
        SwapPte::decode(self.0)
    }

    pub fn is_lost(&self) -> bool {
        self.0 == LOST
    }

    /// Whether reclaim took the page so lately that a little more memory would have kept it
    /// (`workingset_test_recent`).
    pub fn went_lately(&self) -> bool {
        self.swapped().is_some_and(swap_cache::went_lately)
    }

    /// `mapping_set_unevictable` for this page.
    pub fn set_stays(&self, stays: bool) {
        if let Some(phys) = self.in_memory() {
            set_shmem_stays(phys, stays);
        }
    }

    /// The page may go to swap as far as the file is concerned.
    fn may_leave(&self) -> Option<PhysAddr> {
        self.in_memory().filter(|_| self.0 & LEAVING == 0)
    }

    /// Have the page at `phys` leave: it is marked, and the caller has a reference to it.
    fn begin_writeout(&mut self, phys: PhysAddr) -> bool {
        if self.may_leave() != Some(phys) {
            return false;
        }
        cow::inc_ref(phys);
        self.0 = (self.0 & !WANTED) | LEAVING;
        true
    }

    /// The page at `phys` has a copy in the slot of `entry`, or needs none
    /// ([`Self::is_clean`]), or with `None` it could not leave. Whether it is gone from here;
    /// then the reference that the file had is the caller's.
    fn end_writeout(&mut self, phys: PhysAddr, to: Option<Gone>) -> bool {
        if self.in_memory() != Some(phys) || self.0 & LEAVING == 0 {
            // The file let go of it meanwhile.
            return false;
        }
        let stays = self.0 & WANTED != 0 || to == Some(Gone::Clean) && !self.is_clean();
        match to.filter(|_| !stays) {
            Some(Gone::To(entry)) => self.0 = entry.encode(),
            Some(Gone::Clean) => self.0 = 0,
            None => {
                self.0 &= !(LEAVING | WANTED);
                return false;
            }
        }
        true
    }

    /// Have the page at `phys` wait for [`Self::end_move`]: as when it is being written out,
    /// nobody new gets it.
    pub(crate) fn begin_move(&mut self, phys: PhysAddr) -> bool {
        let may = self.may_leave() == Some(phys);
        if may {
            self.0 = (self.0 & !WANTED) | LEAVING;
        }
        may
    }

    /// The page is where it was, or with `Some` in another frame, which has all mappings by
    /// now. That one gets their references. The file's to the frame at `old` is the
    /// caller's then. The reverse map tells how many mappings there are. The frame's count
    /// does not: ksmd can have a reference for a moment, if a page that it had merged was in
    /// this frame before.
    pub(crate) fn end_move(&mut self, old: PhysAddr, new: Option<PhysAddr>) {
        if self.in_memory() != Some(old) || self.0 & LEAVING == 0 {
            return;
        }
        self.0 &= !(LEAVING | WANTED);
        let Some(new) = new else {
            return;
        };
        for _ in 0..crate::rmap::owner_count(new) {
            cow::inc_ref(new);
            free_frame(PhysFrame::new(old));
        }
        self.0 = new.raw() | (self.0 & FLAGS);
    }

    fn is_clean(&self) -> bool {
        self.0 & (IN_MEMORY | CLEAN) == IN_MEMORY | CLEAN
    }

    /// The page that was read from the slot, which this still names, takes its place.
    fn accept(&mut self, page: CachedPage, stays: bool) -> Result<(), CachedPage> {
        let phys = swap_cache::adopt(page)?;
        crate::frame::turn_into_shmem(phys);
        cow::change_frame_word(phys, |word| (word != 0).then_some(word | SHMEM_COUNTED));
        if stays {
            set_shmem_stays(phys, true);
        }
        self.0 = phys.raw() | IN_MEMORY;
        Ok(())
    }
}

impl Drop for ShmemPage {
    /// The file lets go of it: of its reference, or of the slot (`shmem_free_swap`). The
    /// latter can mean I/O, so not under a lock.
    fn drop(&mut self) {
        if let Some(phys) = self.in_memory() {
            free_frame(PhysFrame::new(phys));
        } else if let Some(entry) = self.swapped() {
            swap_discard(entry);
        }
    }
}

/// Where a page went.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Gone {
    To(SwapPte),
    /// Nowhere: a new one will be the same.
    Clean,
}

// ── Mappings ───────────────────────────────────────────────────────

/// Whether the page at `phys` is one of this module's, of which each mapping has a reference.
pub(crate) fn is_counted(phys: PhysAddr) -> bool {
    crate::vmstat::kind_of(phys) == Some(PageKind::Shmem)
        && cow::frame_memcg_word(phys) & SHMEM_COUNTED != 0
}

/// Another mapping has the page at `phys` too, as when `mremap` duplicates one. `false` if it
/// is none of this module's.
pub fn retain_mapping(phys: u64) -> bool {
    let phys = PhysAddr::new(phys);
    let counted = is_counted(phys);
    if counted {
        cow::inc_ref(phys);
    }
    counted
}

/// A mapping of the page at `phys` is gone, or was not made after all. The page is freed with
/// the last one if its file has let go of it.
pub fn release_mapping(phys: u64) -> bool {
    let phys = PhysAddr::new(phys);
    let counted = is_counted(phys);
    if counted {
        free_frame(PhysFrame::new(phys));
    }
    counted
}

// ── Files ──────────────────────────────────────────────────────────

/// What every file of shared memory has (`struct shmem_inode_info`).
#[derive(Debug, Default)]
pub struct ShmemInfo {
    /// Pages in swap. Changed under the lock of the file.
    swapped: AtomicU64,
    /// `mapping_unevictable`.
    stays: AtomicBool,
    /// One more than its row in [`FILES`], or 0.
    listed: AtomicUsize,
}

impl ShmemInfo {
    /// `stays`: its pages never go to swap.
    pub const fn new(stays: bool) -> Self {
        Self {
            swapped: AtomicU64::new(0),
            stays: AtomicBool::new(stays),
            listed: AtomicUsize::new(0),
        }
    }

    pub fn swapped(&self) -> u64 {
        self.swapped.load(Ordering::Relaxed)
    }

    pub fn stays(&self) -> bool {
        self.stays.load(Ordering::Acquire)
    }

    /// The file gives `page` up.
    pub fn page_leaves(&self, page: &ShmemPage) {
        if page.swapped().is_some() {
            self.swapped.fetch_sub(1, Ordering::Relaxed);
        }
    }

    /// Have reclaim look at `file`, whose information this is, from its first page on. Under
    /// the lock of the file.
    pub fn list(&self, file: impl FnOnce() -> TcbWeak<dyn ShmemFile>) {
        if self.listed.load(Ordering::Relaxed) == 0 && !self.stays() {
            let row = FILES.lock().add(file());
            self.listed.store(row + 1, Ordering::Relaxed);
        }
    }
}

impl Drop for ShmemInfo {
    fn drop(&mut self) {
        if let Some(row) = self.listed.get_mut().checked_sub(1) {
            let gone = FILES.lock().remove(row);
            drop(gone);
        }
    }
}

/// A file of shared memory.
pub trait ShmemFile: Send + Sync {
    fn info(&self) -> &ShmemInfo;

    /// Call `f` with what is at `index`, unless that is a hole, under the lock of the file.
    /// `f` neither sleeps nor takes that lock.
    fn with_page(&self, index: u64, f: &mut dyn FnMut(&mut ShmemPage));

    /// Go through what is at `from` and above, in order, until `visit` returns false. Under
    /// the lock of the file.
    fn walk(&self, from: u64, visit: &mut dyn FnMut(u64, &ShmemPage) -> bool);

    /// Whether the page at `index` must not be written out now, whatever reclaim thinks: a
    /// `fallocate` which is not done yet has just made it. The file counts that it was asked.
    fn refuses(&self, _index: u64) -> bool {
        false
    }
}

/// Whether the pages of `file` never go to swap, from now on (`shmem_lock`,
/// `mapping_set_unevictable`). Those that are there already stay there until they are used.
pub fn set_stays(file: &dyn ShmemFile, stays: bool) {
    file.info().stays.store(stays, Ordering::Release);
    look_through(file, 0, u64::MAX, &mut |_, page| page.set_stays(stays));
}

/// Call `look` with what `file` has at each of `[first, end)` but the holes, with the lock of
/// the file free between two parts of it.
pub fn look_through(
    file: &dyn ShmemFile,
    first: u64,
    end: u64,
    look: &mut dyn FnMut(u64, &ShmemPage),
) {
    let mut from = Some(first);
    while let Some(at) = from.take() {
        let mut looked = 0;
        file.walk(at, &mut |index, page| {
            if index >= end {
                return false;
            }
            if looked == LOOK {
                from = Some(index);
                return false;
            }
            looked += 1;
            look(index, page);
            true
        });
    }
}

/// The files that reclaim looks at.
struct Files {
    rows: TcbChunks<Row>,
    /// One more than the first free row, or 0.
    free: usize,
}

enum Row {
    /// One more than the next free row, or 0.
    Free(usize),
    File(TcbWeak<dyn ShmemFile>),
}

static FILES: IrqSafeSpinLock<Files> = IrqSafeSpinLock::new(Files {
    rows: TcbChunks::new(),
    free: 0,
});

impl Files {
    fn add(&mut self, file: TcbWeak<dyn ShmemFile>) -> usize {
        match self.free.checked_sub(1) {
            Some(row) => {
                if let Row::Free(next) = core::mem::replace(&mut self.rows[row], Row::File(file)) {
                    self.free = next;
                }
                row
            }
            None => {
                self.rows.push(Row::File(file));
                self.rows.len() - 1
            }
        }
    }

    /// What was in the row, to be dropped after the lock.
    fn remove(&mut self, row: usize) -> Row {
        let gone = core::mem::replace(&mut self.rows[row], Row::Free(self.free));
        self.free = row + 1;
        gone
    }
}

/// The next file, in row `from` or behind it.
fn next_file(mut from: usize) -> Option<(usize, TcbArc<dyn ShmemFile>)> {
    /// Rows looked at under one hold of the lock.
    const ROWS: usize = 1024;
    loop {
        let files = FILES.lock();
        let end = files.rows.len().min(from.saturating_add(ROWS));
        for row in from..end {
            if let Row::File(file) = &files.rows[row] {
                if let Some(file) = file.upgrade() {
                    return Some((row, file));
                }
            }
        }
        if end == files.rows.len() {
            return None;
        }
        from = end;
    }
}

// ── Back into memory ───────────────────────────────────────────────

/// Have the page at `index` of `file` in memory, which was `away` just now. Afterwards the
/// caller takes the lock of the file again and looks: the page may have gone once more, or be
/// somebody else's by then. `tries` counts for how long the caller has been at it, and is 0 at
/// first. Whether the page had to be read (`VM_FAULT_MAJOR`).
///
/// The caller holds no lock, and may have to sleep.
pub fn bring_back(
    file: &dyn ShmemFile,
    index: u64,
    away: Away,
    tries: &mut u32,
) -> Result<bool, ShmemError> {
    let entry = match away {
        Away::Hole => return Ok(false),
        Away::Lost => return Err(ShmemError::Io),
        Away::Leaving => return wait(tries),
        Away::Swapped(entry) => entry,
    };
    let mut window = (!swap_cache::is_synchronous(entry.swap_type)
        && !swap_cache::found_in_cache(entry, None))
    .then(|| swap_cache::slots_around(entry))
    .flatten();
    let beside = window
        .as_mut()
        .map_or_else(Vec::new, |window| window.next_chunk(SWAP_BATCH_PAGES_MAX));
    let read = match swap_cache::read_in(&[entry], &beside, Beside::Ahead) {
        Ok(read) => read,
        // Somebody else has it by now, or the file let go of it. If the file still has the
        // entry there is nothing to read.
        Err(SwapError::SlotNotFound) => {
            return if forget(file, index, entry) {
                Err(ShmemError::Io)
            } else {
                Ok(false)
            };
        }
        Err(SwapError::Busy) => return wait(tries),
        Err(SwapError::Io) => {
            lose(file, index, entry);
            return Err(ShmemError::Io);
        }
        Err(SwapError::ReclaimPressure(ticket)) => {
            return Err(ShmemError::NoMemory(FrameAllocError::ReservePressure(
                ticket,
            )));
        }
        Err(_) => return Err(ShmemError::NoMemory(FrameAllocError::Exhausted)),
    };
    if read.major {
        READS[current_cpu().min(MAX_CPUS - 1)].fetch_add(1, Ordering::Relaxed);
    }
    if let Some(page) = read.pages.into_iter().next() {
        take(file, index, entry, page);
    }
    while let Some(chunk) = (window.as_mut())
        .map(|window| window.next_chunk(SWAP_BATCH_PAGES_MAX))
        .filter(|chunk| !chunk.is_empty())
    {
        if swap_cache::read_in(&[], &chunk, Beside::Ahead).is_err() {
            break;
        }
    }
    Ok(read.major)
}

/// For each CPU, how often [`bring_back`] had to read a page there.
static READS: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];

/// This CPU, and how often a page of shared memory was read back from swap on it. If that
/// has grown while a task did not leave the CPU, its fault is a major one: memory that is
/// compressed is read without sleeping.
pub fn reads_here() -> (usize, u64) {
    let cpu = current_cpu().min(MAX_CPUS - 1);
    (cpu, READS[cpu].load(Ordering::Relaxed))
}

/// Let somebody else get on, for the `attempt`th time.
pub fn pause(attempt: u32) {
    swap_pause(attempt);
}

/// Wait for somebody who writes or reads the page.
fn wait(tries: &mut u32) -> Result<bool, ShmemError> {
    if !swap_pause(*tries) && *tries >= SWAP_PAUSES_WITHOUT_TASK {
        // Not a task, or one that may not sleep.
        return Err(ShmemError::Busy);
    }
    *tries = tries.saturating_add(1);
    Ok(false)
}

/// Put `page`, read from the slot of `entry`, into `file`, if that still has the entry, and
/// free the slot.
fn take(file: &dyn ShmemFile, index: u64, entry: SwapPte, page: CachedPage) {
    let mut page = Some(page);
    let mut taken = false;
    file.with_page(index, &mut |at| {
        if at.swapped() != Some(entry) {
            return;
        }
        let Some(cached) = page.take() else {
            return;
        };
        match at.accept(cached, file.info().stays()) {
            Ok(()) => {
                taken = true;
                file.info().swapped.fetch_sub(1, Ordering::Relaxed);
            }
            Err(cached) => page = Some(cached),
        }
    });
    // After the lock.
    drop(page);
    if taken {
        swap_discard(entry);
    }
}

/// `shmem_set_folio_swapin_error`: the slot of `entry` cannot be read. The page is lost, for
/// everybody who asks for it from now on.
fn lose(file: &dyn ShmemFile, index: u64, entry: SwapPte) {
    if forget(file, index, entry) {
        swap_discard(entry);
    }
}

/// Have `file` name the page at `index` as lost, if it still has `entry` there. The entry is
/// the caller's then.
fn forget(file: &dyn ShmemFile, index: u64, entry: SwapPte) -> bool {
    let mut lost = false;
    file.with_page(index, &mut |at| {
        if at.swapped() == Some(entry) {
            at.0 = LOST;
            file.info().swapped.fetch_sub(1, Ordering::Relaxed);
            lost = true;
        }
    });
    lost
}

/// `shmem_swapin_range`: read the pages `[first, end)` that are in swap into the swap cache,
/// because a program will need them soon. Ends early when there is no memory for more.
pub fn read_ahead(file: &dyn ShmemFile, first: u64, end: u64) {
    let mut from = (file.info().swapped() != 0).then_some(first);
    while let Some(at) = from.take() {
        let mut entries = Vec::with_capacity(LOOK);
        let mut looked = 0;
        file.walk(at, &mut |index, page| {
            if index >= end {
                return false;
            }
            if looked == LOOK {
                from = Some(index);
                return false;
            }
            looked += 1;
            entries.extend(page.swapped());
            true
        });
        if swap_cache::read_in(&[], &entries, Beside::Asked).is_err() {
            return;
        }
    }
}

/// Where [`unuse`] is. Begin with the default.
#[derive(Debug, Default)]
pub struct UnuseAt {
    row: usize,
    index: u64,
}

/// `shmem_unuse`: read the next page back that a file has in the swap area `swap_type`, for
/// swapoff. `false` once the end was reached. A page on its way out is found by a later round.
/// One that cannot be read is lost, and is no reason to keep the area.
pub fn unuse(swap_type: u8, at: &mut UnuseAt) -> Result<bool, SwapError> {
    /// Pages looked at under one hold of the lock of a file.
    const SCAN: usize = 4096;
    let Some((row, file)) = next_file(at.row) else {
        return Ok(false);
    };
    if row != at.row {
        *at = UnuseAt { row, index: 0 };
    }
    let mut found = None;
    let mut next = None;
    if file.info().swapped() != 0 {
        let mut looked = 0;
        file.walk(at.index, &mut |index, page| {
            if looked == SCAN {
                next = Some(index);
                return false;
            }
            looked += 1;
            found = (page.swapped())
                .filter(|entry| entry.swap_type == swap_type)
                .map(|entry| (index, entry));
            found.is_none()
        });
    }
    let Some((index, entry)) = found else {
        *at = match next {
            Some(index) => UnuseAt { row, index },
            None => UnuseAt {
                row: row + 1,
                index: 0,
            },
        };
        return Ok(true);
    };
    match bring_back(&*file, index, Away::Swapped(entry), &mut 0) {
        Ok(_) | Err(ShmemError::Io) => {
            at.index = index + 1;
            Ok(true)
        }
        Err(ShmemError::NoMemory(FrameAllocError::ReservePressure(ticket))) => {
            Err(SwapError::ReclaimPressure(ticket))
        }
        Err(ShmemError::Busy) => Err(SwapError::Busy),
        Err(_) => Err(SwapError::MapFailed),
    }
}

// ── Out of memory ──────────────────────────────────────────────────

/// Pages looked at under one hold of the lock of a file.
const LOOK: usize = 256;

/// Where the next pass goes on: a row of [`FILES`], and an index.
static CLOCK: IrqSafeSpinLock<(usize, u64)> = IrqSafeSpinLock::new((0, 0));

/// Whether pages of shared memory go when memory is short.
///
/// A kernel with tests in it has no kswapd, and tests put swap areas in and take them away
/// again. The files that this kernel itself has are not to be in them, so there only the test
/// that is about it lets them go ([`__test_with_reclaim`]).
fn takes_part() -> bool {
    !cfg!(feature = "kernel-test") || RECLAIMED.load(Ordering::Relaxed)
}

static RECLAIMED: AtomicBool = AtomicBool::new(false);

/// Test hook, see [`takes_part`]: call `body` with reclaim taking shared memory of any file.
/// The caller brings back what went.
#[cfg(feature = "kernel-test")]
#[doc(hidden)]
pub fn __test_with_reclaim<R>(body: impl FnOnce() -> R) -> R {
    RECLAIMED.store(true, Ordering::Relaxed);
    let result = body();
    RECLAIMED.store(false, Ordering::Relaxed);
    result
}

/// How many of `pages` pages of anonymous memory that a pass is to free are to be shared
/// memory: as many as that has of all of it.
pub(crate) fn share(pages: usize) -> usize {
    if !takes_part() {
        return 0;
    }
    let shmem = node_pages(None, NodeItem::Shmem)
        .saturating_sub(node_pages(None, NodeItem::ShmemStays)) as usize;
    let anon = node_pages(None, NodeItem::AnonPages) as usize;
    if shmem == 0 {
        return 0;
    }
    (pages.saturating_mul(shmem)).div_ceil(shmem.saturating_add(anon))
}

/// Write out up to the target of `ctx` of the pages of shared memory that it covers and that
/// were not used lately, going round all files from where the last pass ended. Returns how
/// many were freed.
///
/// For a context that may sleep, with no lock held.
pub(crate) fn reclaim(ctx: &ReclaimCtx) -> usize {
    if ctx.target_pages == 0
        || ctx.flags.contains(ReclaimFlags::NO_SWAP)
        || !takes_part()
        || !crate::swap::has_free_slots()
    {
        return 0;
    }
    let most = if ctx.flags.contains(ReclaimFlags::LAST_TRY) {
        usize::MAX
    } else if ctx.flags.contains(ReclaimFlags::DIRECT) {
        LOOK * 32
    } else {
        LOOK * 512
    };
    let mut pass = WriteOut::new(ctx);
    let start = *CLOCK.lock();
    let mut at = start;
    let mut wrapped = false;
    let mut freed = 0;
    while freed < ctx.target_pages && pass.looked < most {
        let Some((row, file)) = next_file(at.0) else {
            if wrapped {
                break;
            }
            wrapped = true;
            at = (0, 0);
            continue;
        };
        if row != at.0 {
            at = (row, 0);
        }
        if wrapped && at >= start {
            break;
        }
        let next = if file.info().stays() {
            None
        } else {
            let (gone, next) = pass.write_out_of(&*file, at.1, ctx.target_pages - freed);
            freed += gone;
            next
        };
        at = next.map_or((row + 1, 0), |index| (row, index));
    }
    *CLOCK.lock() = at;
    freed
}

/// `shmem_writeout` for the pages of `file`, up to `wanted` of them, used lately or not, for
/// somebody who knows that they are not needed soon. Returns how many were freed.
///
/// For a context that may sleep, with no lock held.
pub fn write_out(file: &dyn ShmemFile, wanted: usize) -> usize {
    if file.info().stays() || !crate::swap::has_free_slots() {
        return 0;
    }
    let mut pass = WriteOut::new(&ReclaimCtx::global(wanted).last_try());
    let mut freed = 0;
    let mut from = Some(0);
    while let Some(at) = from.filter(|_| freed < wanted) {
        let (gone, next) = pass.write_out_of(file, at, wanted - freed);
        freed += gone;
        from = next;
    }
    freed
}

/// One pass that writes pages out.
struct WriteOut {
    scan: AnonScan,
    scope: SwapScope,
    tally: ReclaimTally,
    /// Pages that programs have mapped stay.
    no_unmap: bool,
    /// The address spaces met so far, by page-table root, each kept from exiting. `None` is
    /// one that is gone or about to be.
    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
    spaces: BTreeMap<u64, Option<LateUser>>,
    looked: usize,
}

impl WriteOut {
    fn new(ctx: &ReclaimCtx) -> Self {
        Self {
            scan: AnonScan {
                memcg: ctx.memcg as u32,
                node: ctx.node,
                used: ctx.flags.contains(ReclaimFlags::LAST_TRY),
                max_pages: usize::MAX,
                by: ctx.flags,
            },
            scope: SwapScope::new(ctx.memcg as u32),
            tally: ReclaimTally::new(ctx, false),
            no_unmap: ctx.flags.contains(ReclaimFlags::NO_UNMAP),
            spaces: BTreeMap::new(),
            looked: 0,
        }
    }

    /// Write out up to `wanted` pages of one batch of `file`, from `from` on. Returns how many
    /// were freed, and where to go on, unless the file ends before that.
    fn write_out_of(
        &mut self,
        file: &dyn ShmemFile,
        from: u64,
        wanted: usize,
    ) -> (usize, Option<u64>) {
        let most = wanted.min(crate::swap::swap_batch_pages());
        let scan = self.scan;
        let mut found: Vec<(u64, PhysAddr, bool)> = Vec::with_capacity(most);
        let mut looked = 0;
        let mut next = None;
        file.walk(from, &mut |index, page| {
            if looked == LOOK || found.len() == most {
                next = Some(index);
                return false;
            }
            looked += 1;
            if let Some(phys) = page.may_leave().filter(|phys| scan.covers(*phys)) {
                found.push((index, phys, page.is_clean()));
            }
            true
        });
        self.looked += looked;
        found.retain(|&(index, phys, _)| self.isolate(file, index, phys));
        // What nobody has written to needs no slot.
        let frames: Vec<PhysAddr> = (found.iter())
            .filter(|(_, _, clean)| !clean)
            .map(|(_, phys, _)| *phys)
            .collect();
        let mut stored = store(&frames).into_iter();
        let mut freed = 0;
        for (index, phys, clean) in found {
            let to = if clean {
                Some(Gone::Clean)
            } else {
                stored.next().map(Gone::To)
            };
            freed += usize::from(self.finish(file, index, phys, to));
        }
        (freed, next)
    }

    /// Mark the page at `index`, which lies in `phys`, and unmap it, so that nobody can reach
    /// it but through the file. `false`, and it stays, if somebody used it lately, holds it, or
    /// has it locked.
    fn isolate(&mut self, file: &dyn ShmemFile, index: u64, phys: PhysAddr) -> bool {
        if cow::is_pinned(phys) || !self.scope.takes(phys) || file.refuses(index) {
            return false;
        }
        let mut begun = false;
        file.with_page(index, &mut |page| begun = page.begin_writeout(phys));
        if !begun {
            return false;
        }
        // Nobody but the file and this pass.
        if self.unmap(phys) && cow::count(phys) == 2 && !cow::is_pinned(phys) {
            return true;
        }
        self.finish(file, index, phys, None);
        false
    }

    /// `folio_check_references` and `try_to_unmap`.
    fn unmap(&mut self, phys: PhysAddr) -> bool {
        let mut owners: Vec<Owner> = Vec::new();
        crate::rmap::for_each_owner(phys, |owner| owners.push(owner));
        self.looked += owners.len();
        if self.no_unmap && !owners.is_empty() {
            return false;
        }
        self.tally.scanned(phys, 1);
        let Some(used) = self.used(&owners) else {
            return false;
        };
        self.scan.takes(phys, Some(used)) && self.unmap_from(&owners, phys)
    }

    /// Whether one of `owners` has used its page since this was last asked. `None` if one of
    /// them is about to exit.
    #[cfg(target_arch = "x86_64")]
    fn used(&mut self, owners: &[Owner]) -> Option<bool> {
        let mut used = false;
        for owner in owners {
            // Each is asked, so that all of them start anew.
            used |= self.space(owner.root)?.shmem_page_used(owner.va);
        }
        Some(used)
    }

    #[cfg(target_arch = "x86_64")]
    fn unmap_from(&mut self, owners: &[Owner], phys: PhysAddr) -> bool {
        owners.iter().all(|owner| {
            self.space(owner.root)
                .is_some_and(|space| space.unmap_shmem_page(owner.va, phys))
        })
    }

    /// The address space with the page tables at `root`, kept from exiting for the pass.
    #[cfg(target_arch = "x86_64")]
    fn space(&mut self, root: PhysAddr) -> Option<&crate::AddressSpace> {
        let space = self.spaces.entry(root.as_u64()).or_insert_with(|| {
            crate::migrate::resolve_address_space(root).and_then(|space| LateUser::of(&space))
        });
        space.as_deref()
    }

    /// Nothing is written out where there is no swap.
    #[cfg(not(target_arch = "x86_64"))]
    fn used(&mut self, _owners: &[Owner]) -> Option<bool> {
        None
    }

    #[cfg(not(target_arch = "x86_64"))]
    fn unmap_from(&mut self, _owners: &[Owner], _phys: PhysAddr) -> bool {
        false
    }

    /// The end of what [`Self::isolate`] began. Whether the page was freed.
    fn finish(
        &mut self,
        file: &dyn ShmemFile,
        index: u64,
        phys: PhysAddr,
        to: Option<Gone>,
    ) -> bool {
        let mut gone = false;
        file.with_page(index, &mut |page| {
            gone = page.end_writeout(phys, to);
            if gone && matches!(to, Some(Gone::To(_))) {
                file.info().swapped.fetch_add(1, Ordering::Relaxed);
            }
        });
        if gone {
            self.tally.stolen(phys, 1);
            // The reference of the file.
            free_frame(PhysFrame::new(phys));
        } else if let Some(Gone::To(entry)) = to {
            // Somebody was waiting for the page, or the file let go of it.
            swap_discard(entry);
        }
        free_frame(PhysFrame::new(phys));
        gone
    }
}

#[cfg(target_arch = "x86_64")]
fn store(frames: &[PhysAddr]) -> Vec<SwapPte> {
    let entries = crate::swap::store_pages(frames);
    #[cfg(feature = "kernel-test")]
    run_after_store();
    entries
}

#[cfg(not(target_arch = "x86_64"))]
fn store(_frames: &[PhysAddr]) -> Vec<SwapPte> {
    Vec::new()
}

/// Runs once in the next pass, when its pages were written and are not gone yet.
#[cfg(all(feature = "kernel-test", target_arch = "x86_64"))]
static AFTER_STORE: IrqSafeSpinLock<Option<fn()>> = IrqSafeSpinLock::new(None);

/// Test hook, see [`AFTER_STORE`].
#[cfg(all(feature = "kernel-test", target_arch = "x86_64"))]
#[doc(hidden)]
pub fn __test_after_store(hook: Option<fn()>) {
    *AFTER_STORE.lock() = hook;
}

#[cfg(all(feature = "kernel-test", target_arch = "x86_64"))]
fn run_after_store() {
    let hook = AFTER_STORE.lock().take();
    if let Some(hook) = hook {
        hook();
    }
}
