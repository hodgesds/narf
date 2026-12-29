// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source (v7.4): mm/zsmalloc.c (`zs_malloc`, `zs_free`, `NR_ZSPAGES`).

//! The pages of memory that compressed pages are in (`nr_zspages`).
//!
//! A page has places of one size, as many as fit: two of at most [`SHARED_MAX`] bytes,
//! three of a third of the page, up to 64. What is longer has a page of its own. A page
//! goes back to the allocator with the last that is in it. There are no objects that go
//! over the end of a page, as zsmalloc has them, so nothing is ever mapped or moved.
//!
//! The owner of a [`ZsPages`] locks it, knows how long is what it put in a place, and
//! gives back every place before it drops the pages.

use crate::frame::PhysFrame;
use crate::vmstat::{mod_node_of, NodeItem};
use crate::zpool::ZPAGE_SIZE;
use crate::PhysAddr;

/// The start of a page with more than one place.
#[repr(C)]
struct Head {
    /// A bit for each place that is taken.
    taken: u64,
    /// The pages before and after this one among those with as many places that have a
    /// free one, by address, 0 for none.
    prev: u64,
    next: u64,
}

const HEAD: usize = core::mem::size_of::<Head>();
/// At most so many places are in a page: a bit of [`Head::taken`] for each.
const PLACES_MAX: usize = 64;
/// The most bytes that share a page with others.
pub(crate) const SHARED_MAX: usize = (ZPAGE_SIZE - HEAD) / 2;

/// How many places a page has for `len` bytes.
fn places_for(len: usize) -> usize {
    ((ZPAGE_SIZE - HEAD) / len.max(1)).clamp(1, PLACES_MAX)
}

/// [`Head::taken`] of a page with all of its places taken.
fn all_of(places: usize) -> u64 {
    u64::MAX >> (PLACES_MAX - places)
}

/// The head of the page at `page`.
///
/// # Safety
/// It is a page of the caller's [`ZsPages`] with more than one place, and there is no
/// other reference to its head.
unsafe fn head_of<'a>(page: u64) -> &'a mut Head {
    // SAFETY: by the caller; the kernel has all memory of the allocator mapped, and a
    // page starts with its head.
    unsafe { &mut *PhysAddr::new(page).kernel_mut_ptr::<Head>() }
}

/// A place in a page: the address of the page, and the number of the place below its
/// lowest bit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Place(u64);

impl Place {
    /// No place, for no bytes.
    pub(crate) const NONE: Self = Self(0);

    fn page(self) -> u64 {
        self.0 & !(ZPAGE_SIZE as u64 - 1)
    }

    fn index(self) -> usize {
        self.0 as usize % ZPAGE_SIZE
    }

    /// Where the `len` bytes begin that this place was taken for.
    pub(crate) fn start(self, len: usize) -> *mut u8 {
        let offset = match places_for(len) {
            1 => 0,
            places => HEAD + self.index() * ((ZPAGE_SIZE - HEAD) / places),
        };
        let page = PhysAddr::new(self.page()).kernel_mut_ptr::<u8>();
        page.wrapping_add(offset)
    }

    /// Copy `from` here.
    ///
    /// # Safety
    /// The place was taken for as many bytes, and nobody reads or writes it meanwhile.
    pub(crate) unsafe fn fill(self, from: &[u8]) {
        // SAFETY: by the caller; a place has room for what it was taken for.
        unsafe { core::ptr::copy_nonoverlapping(from.as_ptr(), self.start(from.len()), from.len()) }
    }

    /// The `len` bytes that are here.
    ///
    /// # Safety
    /// They were written with [`Self::fill`], and the place is neither written nor given
    /// back while the bytes are used.
    pub(crate) unsafe fn bytes<'a>(self, len: usize) -> &'a [u8] {
        if len == 0 {
            return &[];
        }
        // SAFETY: by the caller.
        unsafe { core::slice::from_raw_parts(self.start(len), len) }
    }
}

/// The pages of one pool.
#[derive(Debug)]
pub(crate) struct ZsPages {
    /// By the number of places: the first page with a free one, by address, 0 for none.
    open: [u64; PLACES_MAX + 1],
    pages: u64,
}

impl ZsPages {
    pub(crate) const fn new() -> Self {
        Self {
            open: [0; PLACES_MAX + 1],
            pages: 0,
        }
    }

    /// How many pages there are (`zs_get_total_pages`).
    pub(crate) fn pages(&self) -> u64 {
        self.pages
    }

    /// A place for `len` bytes, at least one and at most a page, in a page that is there.
    /// If there is none, the caller brings a page for [`Self::take_in`].
    pub(crate) fn take(&mut self, len: usize) -> Option<Place> {
        let places = places_for(len);
        let page = self.open[places];
        if page == 0 {
            return None;
        }
        // SAFETY: a page of this pool, and those with one place are never open.
        let head = unsafe { head_of(page) };
        let index = head.taken.trailing_ones();
        head.taken |= 1 << index;
        if head.taken == all_of(places) {
            self.open[places] = head.next;
            if head.next != 0 {
                // SAFETY: another page of this pool.
                unsafe { head_of(head.next) }.prev = 0;
            }
        }
        Some(Place(page | u64::from(index)))
    }

    /// The first place for `len` bytes in `frame`, which is a page of this pool now.
    pub(crate) fn take_in(&mut self, frame: PhysFrame, len: usize) -> Place {
        let places = places_for(len);
        let page = frame.start_address().raw();
        self.pages += 1;
        mod_node_of(frame.start_address(), NodeItem::ZsPages, 1);
        if places > 1 {
            let head = Head {
                taken: 1,
                prev: 0,
                next: 0,
            };
            // SAFETY: a new page, which nobody else has.
            unsafe { frame.start_address().kernel_mut_ptr::<Head>().write(head) };
            self.open_again(places, page);
        }
        Place(page)
    }

    /// The page at `page`, which is not among them, comes first of the open ones.
    fn open_again(&mut self, places: usize, page: u64) {
        let next = core::mem::replace(&mut self.open[places], page);
        // SAFETY: two pages of this pool, one after the other.
        unsafe {
            let head = head_of(page);
            (head.prev, head.next) = (0, next);
            if next != 0 {
                head_of(next).prev = page;
            }
        }
    }

    /// Give back `place`, which was taken for `len` bytes.
    pub(crate) fn give(&mut self, place: Place, len: usize) {
        let places = places_for(len);
        let page = place.page();
        if places > 1 {
            // SAFETY: a page of this pool with more than one place.
            let head = unsafe { head_of(page) };
            let was_full = head.taken == all_of(places);
            head.taken &= !(1 << place.index());
            if head.taken != 0 {
                if was_full {
                    self.open_again(places, page);
                }
                return;
            }
            // It had a free place before, so it is among the open ones.
            let (prev, next) = (head.prev, head.next);
            if next != 0 {
                // SAFETY: another page of this pool.
                unsafe { head_of(next) }.prev = prev;
            }
            if prev != 0 {
                // SAFETY: as above.
                unsafe { head_of(prev) }.next = next;
            } else {
                self.open[places] = next;
            }
        }
        let frame = PhysFrame::new(PhysAddr::new(page));
        self.pages -= 1;
        mod_node_of(frame.start_address(), NodeItem::ZsPages, -1);
        crate::frame::free_frame(frame);
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use alloc::vec::Vec;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// Places of every length lie in their pages one beside the other, a page is used
    /// again before there is a new one, and all go back.
    fn smoke_zspages_share_pages() -> TestResult {
        let mut pool = ZsPages::new();
        let mut taken: Vec<(Place, usize, u8)> = Vec::new();
        let mut failed = None;
        for len in [1, 63, 64, 700, SHARED_MAX, SHARED_MAX + 1, ZPAGE_SIZE] {
            let before = pool.pages();
            // One more than are in a page.
            let count = places_for(len) + 1;
            for nth in 0..count {
                let place = match pool.take(len) {
                    Some(place) => place,
                    None => match crate::alloc_frame() {
                        Ok(frame) => pool.take_in(frame, len),
                        Err(_) => {
                            failed = Some("no memory");
                            break;
                        }
                    },
                };
                let byte = (nth + len) as u8;
                // SAFETY: the place was just taken for as many bytes.
                unsafe { place.fill(&alloc::vec![byte; len]) };
                taken.push((place, len, byte));
            }
            if failed.is_none() && len != 1 && len != 63 && pool.pages() != before + 2 {
                failed = Some("one more than fit in a page does not take two");
            }
        }
        let same = |(place, len, byte): &(Place, usize, u8)| {
            // SAFETY: filled above and not given back.
            unsafe { place.bytes(*len) }.iter().all(|at| at == byte)
        };
        if !taken.iter().all(same) {
            failed = failed.or(Some("two places have bytes in common"));
        }
        // Every other one first, so that full pages open again.
        let pages = pool.pages();
        let mut rest = Vec::new();
        for (nth, (place, len, byte)) in taken.into_iter().enumerate() {
            if nth % 2 == 0 {
                pool.give(place, len);
            } else {
                rest.push((place, len, byte));
            }
        }
        if !rest.iter().all(same) {
            failed = failed.or(Some("giving a place back changed another"));
        }
        if failed.is_none() {
            match pool.take(64) {
                Some(place) => pool.give(place, 64),
                None => failed = Some("a full page is not used again"),
            }
        }
        if pool.pages() >= pages {
            failed = failed.or(Some("a page of its own did not go back"));
        }
        for (place, len, _) in rest {
            pool.give(place, len);
        }
        if pool.pages() != 0 || pool.open != [0; PLACES_MAX + 1] {
            failed = failed.or(Some("an empty pool has pages"));
        }
        failed.map_or(TestResult::Pass, TestResult::Fail)
    }
    kernel_test_in!("memory/zspages", smoke_zspages_share_pages);
}
