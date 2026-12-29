// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux references (v7.4): mm/shmem.c (`shmem_kernel_file_setup`, `shmem_zero_setup`,
// `shmem_read_folio_gfp`, `shmem_truncate_range`), include/linux/shmem_fs.h.

//! Shared memory that is no file of a filesystem.
//!
//! A [`ShmemObject`] has a number of pages, each of which is made, zeroed, when somebody first
//! needs it. It can go to swap while nobody holds it. Shared anonymous mappings and System V
//! segments are such objects, and a driver keeps the contents of a buffer in one:
//!
//! - [`ShmemObject::hold`] gets a page, from swap if it has to, and keeps it in memory at its
//!   address until the [`HeldPage`] is dropped (`shmem_read_mapping_page`). Say whether the
//!   page was written to with [`HeldPage::let_go`]. One that never was needs no slot.
//! - [`ShmemObject::write_out`] has pages that nobody holds written to swap now
//!   (`shmem_writeout`). Without it they go when memory is short.
//! - [`ShmemObject::keep_in_memory`] keeps all of them out of swap (`shmem_lock`,
//!   `mapping_set_unevictable`).
//!
//! All of them may sleep, so call them with no spinlock held.

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::{TcbArc, TcbVec, TcbWeak};

use crate::address_space::UserPagePin;
use crate::commit::SharedCommit;
use crate::shmem::{self, Away, ShmemError, ShmemFile, ShmemInfo, ShmemPage};
use crate::{PhysAddr, SharedPolicy};

/// Pages of a chunk of [`Slots`]: one page of entries.
const CHUNK: u64 = 512;

/// See the module's documentation.
pub struct ShmemObject {
    pages: TcbArc<ObjectPages>,
    policy: SharedPolicy,
    /// The place of its first page in an interleave cycle.
    position: u64,
}

struct ObjectPages {
    info: ShmemInfo,
    slots: IrqSafeSpinLock<Slots>,
    commit: SharedCommit,
}

/// What the object has at each index.
struct Slots {
    /// Pages of the object.
    len: u64,
    /// By the index of their first page over [`CHUNK`], in order. Each is as long as it has
    /// to be.
    chunks: TcbVec<(u64, TcbVec<ShmemPage>)>,
}

impl Slots {
    fn existing(&mut self, index: u64) -> Option<&mut ShmemPage> {
        let at = (self.chunks)
            .binary_search_by_key(&(index / CHUNK), |(chunk, _)| *chunk)
            .ok()?;
        self.chunks[at].1.get_mut((index % CHUNK) as usize)
    }

    /// The place for the page at `index`, which is below `len`.
    fn place(&mut self, index: u64) -> &mut ShmemPage {
        let (chunk, within) = (index / CHUNK, (index % CHUNK) as usize);
        let at = match self
            .chunks
            .binary_search_by_key(&chunk, |(chunk, _)| *chunk)
        {
            Ok(at) => at,
            Err(at) => {
                self.chunks.insert(at, (chunk, TcbVec::new()));
                at
            }
        };
        let most = (self.len - chunk * CHUNK).min(CHUNK) as usize;
        let pages = &mut self.chunks[at].1;
        if pages.len() <= within {
            pages.resize_with((within + 1).next_power_of_two().min(most), || {
                ShmemPage::HOLE
            });
        }
        &mut pages[within]
    }
}

impl ShmemFile for ObjectPages {
    fn info(&self) -> &ShmemInfo {
        &self.info
    }

    fn with_page(&self, index: u64, f: &mut dyn FnMut(&mut ShmemPage)) {
        let mut slots = self.slots.lock();
        if let Some(page) = slots.existing(index).filter(|page| !page.is_hole()) {
            f(page);
            if page.is_hole() {
                self.commit.remove_page();
            }
        }
    }

    fn walk(&self, from: u64, visit: &mut dyn FnMut(u64, &ShmemPage) -> bool) {
        let slots = self.slots.lock();
        let first = slots
            .chunks
            .partition_point(|(chunk, _)| *chunk < from / CHUNK);
        for (chunk, pages) in slots.chunks.iter().skip(first) {
            for (index, page) in (chunk * CHUNK..).zip(pages.iter()) {
                if index >= from && !page.is_hole() && !visit(index, page) {
                    return;
                }
            }
        }
    }
}

impl ShmemObject {
    /// An object of `len` pages, which holds `commit`.
    pub fn new(len: u64, commit: SharedCommit) -> Self {
        Self {
            pages: TcbArc::new(ObjectPages {
                info: ShmemInfo::new(false),
                slots: IrqSafeSpinLock::new(Slots {
                    len,
                    chunks: TcbVec::new(),
                }),
                commit,
            }),
            policy: SharedPolicy::new(),
            position: 0,
        }
    }

    /// Have the first page at `position` of an interleave cycle, so that the first pages of
    /// many small objects do not all go to one node (`shmem_get_pgoff_policy` adds `i_ino`).
    pub fn at_position(mut self, position: u64) -> Self {
        self.position = position;
        self
    }

    /// Its size in pages.
    pub fn len(&self) -> u64 {
        self.pages.slots.lock().len
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// What `mbind` gave its pages.
    pub fn policy(&self) -> &SharedPolicy {
        &self.policy
    }

    pub fn file(&self) -> &dyn ShmemFile {
        &*self.pages
    }

    /// Give `take` the page at `index`, making one if there is none, until it accepts it.
    /// The lock of the object is held then.
    fn page<R>(
        &self,
        index: u64,
        take: impl Fn(&mut ShmemPage) -> Result<R, Away>,
    ) -> Result<R, ShmemError> {
        let mut tries = 0;
        loop {
            let away = {
                let mut slots = self.pages.slots.lock();
                if index >= slots.len {
                    return Err(ShmemError::PastEnd);
                }
                let page = slots.place(index);
                if page.is_hole() {
                    *page = self.new_page(index)?;
                }
                match take(page) {
                    Ok(taken) => return Ok(taken),
                    Err(away) => away,
                }
            };
            shmem::bring_back(&*self.pages, index, away, &mut tries)?;
        }
    }

    fn new_page(&self, index: u64) -> Result<ShmemPage, ShmemError> {
        let pages = &*self.pages;
        pages.commit.add_page().map_err(|_| ShmemError::NoRoom)?;
        let position = self.position.wrapping_add(index);
        match ShmemPage::alloc(self.policy.at(index), position, pages.info.stays()) {
            Ok(mut page) => {
                page.set_clean();
                pages.info.list(|| {
                    let file: TcbWeak<dyn ShmemFile> = TcbArc::downgrade(&self.pages);
                    file
                });
                Ok(page)
            }
            Err(error) => {
                pages.commit.remove_page();
                Err(ShmemError::NoMemory(error))
            }
        }
    }

    /// The page at `index`, with a reference for a mapping (`shmem_fault`), which
    /// [`shmem::release_mapping`] takes back.
    pub fn map(&self, index: u64) -> Result<PhysAddr, ShmemError> {
        self.page(index, ShmemPage::map)
    }

    /// The page at `index`, which stays in memory until what this returns is dropped.
    pub fn hold(&self, index: u64) -> Result<HeldPage, ShmemError> {
        let mut waits = crate::reclaim::PageWaits::default();
        loop {
            let held = self.page(index, |page| {
                let phys = page.get_unchanged()?;
                // SAFETY: the object has the frame, and its lock, which is held here, keeps
                // it from letting go of it.
                Ok(unsafe { UserPagePin::retain_ram(phys) })
            });
            match held {
                Ok(pin) => {
                    return Ok(HeldPage {
                        pages: TcbArc::clone(&self.pages),
                        index,
                        pin,
                    })
                }
                Err(ShmemError::NoMemory(error)) if waits.again(Err(error)) => {}
                Err(error) => return Err(error),
            }
        }
    }

    /// Whether to keep all pages in memory from now on. Those in swap come back when they
    /// are used.
    pub fn keep_in_memory(&self, keep: bool) {
        shmem::set_stays(&*self.pages, keep);
        if !keep {
            self.relist();
        }
    }

    /// Reclaim is not told of an object that keeps its pages, so tell it now.
    fn relist(&self) {
        let _slots = self.pages.slots.lock();
        self.pages.info.list(|| {
            let file: TcbWeak<dyn ShmemFile> = TcbArc::downgrade(&self.pages);
            file
        });
    }

    /// Have up to `pages` pages that nobody holds written to swap, whether they were used
    /// lately or not. Returns how many are no longer in memory.
    pub fn write_out(&self, pages: usize) -> usize {
        shmem::write_out(&*self.pages, pages)
    }

    /// Whether the page at `index` lies in `phys`.
    pub fn has(&self, index: u64, phys: PhysAddr) -> bool {
        let mut there = false;
        self.pages.with_page(index, &mut |page| {
            there = page.in_memory() == Some(phys);
        });
        there
    }

    /// The page at `index`, which lies in `phys`, is to move to another frame. From now on
    /// nobody new gets it, until [`Self::end_move`]. `false` if it is on its way to swap.
    pub fn begin_move(&self, index: u64, phys: PhysAddr) -> bool {
        let mut begun = false;
        self.pages
            .with_page(index, &mut |page| begun = page.begin_move(phys));
        begun
    }

    /// The page is where it was, at `old`, or in the frame `new`, which has all of its
    /// mappings then. The object's reference to the frame at `old` goes to the caller.
    pub fn end_move(&self, index: u64, old: PhysAddr, new: Option<PhysAddr>) {
        self.pages
            .with_page(index, &mut |page| page.end_move(old, new));
    }

    /// Of the pages `[first, end)`, how many are in memory and how many are in swap.
    pub fn usage(&self, first: u64, end: u64) -> (u64, u64) {
        let (mut resident, mut swapped) = (0, 0);
        self.pages.walk(first, &mut |index, page| {
            if index < end {
                resident += u64::from(page.in_memory().is_some());
                swapped += u64::from(page.swapped().is_some());
            }
            index < end
        });
        (resident, swapped)
    }
}

impl core::fmt::Debug for ShmemObject {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ShmemObject")
            .field("len", &self.len())
            .field("swapped", &self.pages.info.swapped())
            .finish_non_exhaustive()
    }
}

/// A page of a [`ShmemObject`] that stays in memory, at one address, while this exists.
pub struct HeldPage {
    pages: TcbArc<ObjectPages>,
    index: u64,
    pin: UserPagePin,
}

impl HeldPage {
    pub fn phys(&self) -> PhysAddr {
        self.pin.phys()
    }

    /// The holder is done with the page. `dirty`: it wrote to it (`folio_mark_dirty`), or a
    /// device did.
    pub fn let_go(self, dirty: bool) {
        if dirty {
            let phys = self.phys();
            self.pages.with_page(self.index, &mut |page| {
                if page.in_memory() == Some(phys) {
                    page.set_dirty();
                }
            });
        }
    }
}

impl core::fmt::Debug for HeldPage {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HeldPage")
            .field("index", &self.index)
            .field("phys", &self.phys())
            .finish_non_exhaustive()
    }
}
