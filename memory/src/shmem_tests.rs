// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Tests of [`crate::shmem`] on objects of [`crate::shmem_object`]: a page is in memory or in
//! a slot, and whoever asks for it gets what it held.

use alloc::boxed::Box;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use crate::commit::SharedCommit;
use crate::shmem::{self, Away, ShmemError, UnuseAt};
use crate::shmem_object::ShmemObject;
use crate::swap::{SwapBackend, SwapSlot};
use crate::vmstat::{node_pages, NodeItem};
use crate::zpool::ZPAGE_SIZE;
use crate::{PhysAddr, SwapError, ZramBackend, PAGE_SIZE};

type Check = Result<(), TestResult>;

fn check(ok: bool, why: &'static str) -> Check {
    ok.then_some(()).ok_or(TestResult::Fail(why))
}

/// Reads fail for as long as this is set.
static BROKEN: AtomicBool = AtomicBool::new(false);

/// Compressed memory whose reads can fail.
struct TestArea(ZramBackend);

impl SwapBackend for TestArea {
    fn name(&self) -> &'static str {
        "test-shmem"
    }
    fn write_batch(&self, slots: &[SwapSlot], pages: &[PhysAddr]) -> Result<(), SwapError> {
        self.0.write_batch(slots, pages)
    }
    fn read(&self, slot: SwapSlot, out: &mut [u8; ZPAGE_SIZE]) -> Result<(), SwapError> {
        self.0.read(slot, out)
    }
    fn read_batch_into(&self, slots: &[SwapSlot], pages: &[PhysAddr]) -> Result<(), SwapError> {
        if BROKEN.load(Ordering::Relaxed) {
            return Err(SwapError::BackendFull);
        }
        self.0.read_batch_into(slots, pages)
    }
    fn discard(&self, slot: SwapSlot) {
        self.0.discard(slot);
    }
    fn discard_batch(&self, slots: &[SwapSlot]) {
        self.0.discard_batch(slots);
    }
}

fn slots() -> u64 {
    crate::swap_stats().resident
}

/// Run `body` with an empty swap area, which has to be empty again after it.
fn run(body: impl FnOnce() -> Check) -> TestResult {
    if slots() != 0 {
        return TestResult::Skip("another swap lifecycle is active");
    }
    crate::install_swap_backend(TestArea(ZramBackend::new()));
    let result = body();
    BROKEN.store(false, Ordering::Relaxed);
    shmem::__test_after_store(None);
    if let Err(result) = result {
        return result;
    }
    if slots() != 0 {
        return TestResult::Fail("the test leaked swap slots");
    }
    TestResult::Pass
}

/// An object with a page for each of `patterns`, filled with it.
fn object(patterns: &[u8]) -> Result<ShmemObject, TestResult> {
    let object = ShmemObject::new(patterns.len() as u64, SharedCommit::by_page());
    for (index, pattern) in (0..).zip(patterns) {
        let page = (object.hold(index)).map_err(|_| TestResult::Skip("no memory for a page"))?;
        // SAFETY: the page is held, and nobody else knows the object.
        unsafe {
            let bytes = page.phys().kernel_mut_ptr::<u8>();
            core::ptr::write_bytes(bytes, *pattern, PAGE_SIZE as usize);
        }
        page.let_go(true);
    }
    Ok(object)
}

/// Whether the page at `index` is full of `pattern`.
fn holds(object: &ShmemObject, index: u64, pattern: u8) -> bool {
    let Ok(page) = object.hold(index) else {
        return false;
    };
    // SAFETY: the page is held.
    let bytes =
        unsafe { core::slice::from_raw_parts(page.phys().kernel_ptr::<u8>(), PAGE_SIZE as usize) };
    bytes.iter().all(|byte| *byte == pattern)
}

/// Pages go to slots and come back one by one, each with what it held, and free their slot
/// with that, as they do when the object goes.
fn smoke_shmem_pages_go_to_swap_and_back() -> TestResult {
    run(|| {
        let object = object(&[0x11, 0x22, 0x33])?;
        check(object.usage(0, 3) == (3, 0), "the pages are not in memory")?;
        check(object.write_out(8) == 3, "the pages were not written out")?;
        check(
            object.usage(0, 3) == (0, 3) && object.usage(1, 2) == (0, 1),
            "the pages are not in swap",
        )?;
        check(slots() == 3, "each page has one slot")?;
        check(
            holds(&object, 1, 0x22),
            "the page came back with other contents",
        )?;
        check(
            object.usage(0, 3) == (1, 2) && slots() == 2,
            "a page is both in memory and in swap",
        )?;
        check(
            object.write_out(8) == 1 && holds(&object, 1, 0x22) && holds(&object, 0, 0x11),
            "a page did not survive a second trip",
        )?;
        drop(object);
        check(slots() == 0, "the object left a slot behind")
    })
}
kernel_test_in!("memory/shmem", smoke_shmem_pages_go_to_swap_and_back);

/// A page that has to be read is told of, so that the fault counts as a major one, and one
/// that is in memory is not (`shmem_swapin_folio`: `VM_FAULT_MAJOR`).
fn smoke_shmem_read_of_a_page_is_counted() -> TestResult {
    run(|| {
        let object = object(&[0x24])?;
        check(object.write_out(1) == 1, "the page was not written out")?;
        let (cpu, before) = shmem::reads_here();
        check(
            holds(&object, 0, 0x24) && shmem::reads_here() == (cpu, before + 1),
            "a page that was read is not counted",
        )?;
        check(
            holds(&object, 0, 0x24) && shmem::reads_here() == (cpu, before + 1),
            "a page in memory counts as read",
        )
    })
}
kernel_test_in!("memory/shmem", smoke_shmem_read_of_a_page_is_counted);

/// A page that a driver only read needs no slot, and one that it wrote to does, also if it
/// says so after others looked.
fn smoke_shmem_clean_page_needs_no_slot() -> TestResult {
    run(|| {
        let object = ShmemObject::new(2, SharedCommit::by_page());
        let hold = |index| {
            object
                .hold(index)
                .map_err(|_| TestResult::Skip("no memory"))
        };
        hold(0)?.let_go(false);
        check(
            object.write_out(8) == 1 && object.usage(0, 2) == (0, 0) && slots() == 0,
            "a clean page took a slot",
        )?;
        check(
            holds(&object, 0, 0),
            "a clean page did not come back as zeros",
        )?;
        let (reader, writer) = (hold(0)?, hold(0)?);
        writer.let_go(true);
        reader.let_go(false);
        check(
            object.write_out(8) == 1 && object.usage(0, 2) == (0, 1),
            "a dirty page was dropped",
        )?;
        drop(object);
        Ok(())
    })
}
kernel_test_in!("memory/shmem", smoke_shmem_clean_page_needs_no_slot);

/// A page that somebody holds stays at its address.
fn smoke_shmem_held_page_stays() -> TestResult {
    run(|| {
        let object = object(&[0x41, 0x42])?;
        let page = (object.hold(0)).map_err(|_| TestResult::Fail("the page is gone"))?;
        let phys = page.phys();
        check(object.write_out(8) == 1, "only the other page may go")?;
        check(
            object.usage(0, 2) == (1, 1),
            "a page that is held went to swap",
        )?;
        let again = (object.hold(0)).map_err(|_| TestResult::Fail("the page is gone"))?;
        check(again.phys() == phys, "a page that is held has moved")?;
        drop((page, again));
        check(object.write_out(8) == 1, "nobody holds the page any more")
    })
}
kernel_test_in!("memory/shmem", smoke_shmem_held_page_stays);

/// `SHM_LOCK` and `SHM_UNLOCK`: pages stay in memory in between and count as such, those that
/// the object already had and new ones.
fn smoke_shmem_locked_object_stays() -> TestResult {
    run(|| {
        let object = ShmemObject::new(2, SharedCommit::by_page());
        let phys = |index| {
            (object.hold(index).map(|page| page.phys()))
                .map_err(|_| TestResult::Skip("no memory for a page"))
        };
        let first = phys(0)?;
        check(
            !crate::vmstat::shmem_stays(first),
            "the page counts as one that never goes",
        )?;
        object.keep_in_memory(true);
        let second = phys(1)?;
        check(
            crate::vmstat::shmem_stays(first) && crate::vmstat::shmem_stays(second),
            "the pages do not count as unevictable",
        )?;
        check(
            node_pages(None, NodeItem::ShmemStays) >= 2,
            "NR_UNEVICTABLE lacks the pages",
        )?;
        check(object.write_out(8) == 0, "a page of a locked object went")?;
        object.keep_in_memory(false);
        check(
            !crate::vmstat::shmem_stays(first) && !crate::vmstat::shmem_stays(second),
            "the pages still count as unevictable",
        )?;
        check(
            object.write_out(8) == 2,
            "a page of an unlocked object stays",
        )
    })
}
kernel_test_in!("memory/shmem", smoke_shmem_locked_object_stays);

static WATCHED: IrqSafeSpinLock<Option<Box<ShmemObject>>> = IrqSafeSpinLock::new(None);
/// 1: it could be read, and 2: but not be written to.
static SEEN: AtomicUsize = AtomicUsize::new(0);

/// While a page is written it can be read and not be written to, and it stays if somebody
/// wants to.
fn smoke_shmem_page_wanted_while_written_stays() -> TestResult {
    fn look() {
        let watched = WATCHED.lock();
        let Some(object) = &*watched else {
            return;
        };
        object.file().with_page(0, &mut |page| {
            let seen = usize::from(page.readable().is_ok())
                | usize::from(page.get() == Err(Away::Leaving)) << 1;
            SEEN.store(seen, Ordering::Relaxed);
        });
    }
    run(|| {
        // The pass and the hook both need it, so the pass has the object by address.
        let object = Box::new(object(&[0x51])?);
        let pass: *const ShmemObject = &*object;
        *WATCHED.lock() = Some(object);
        SEEN.store(0, Ordering::Relaxed);
        shmem::__test_after_store(Some(look));
        // SAFETY: the box is dropped below, after the pass.
        let gone = unsafe { &*pass }.write_out(1);
        let object = WATCHED.lock().take();
        let Some(object) = object else {
            return Err(TestResult::Fail("the object is gone"));
        };
        check(
            SEEN.load(Ordering::Relaxed) == 3,
            "a page being written must be readable and not writable",
        )?;
        check(
            gone == 0 && object.usage(0, 1) == (1, 0) && slots() == 0,
            "a page that somebody waits for went all the same",
        )?;
        check(holds(&object, 0, 0x51), "the page has other contents")
    })
}
kernel_test_in!("memory/shmem", smoke_shmem_page_wanted_while_written_stays);

/// `shmem_set_folio_swapin_error`: a page that cannot be read is an error for whoever asks,
/// now and later, and its slot is free.
fn smoke_shmem_page_that_cannot_be_read_is_lost() -> TestResult {
    run(|| {
        let object = object(&[0x61, 0x62])?;
        check(object.write_out(8) == 2, "the pages were not written out")?;
        BROKEN.store(true, Ordering::Relaxed);
        let first = object.hold(0).err();
        BROKEN.store(false, Ordering::Relaxed);
        check(first == Some(ShmemError::Io), "a failed read is no EIO")?;
        check(
            object.hold(0).err() == Some(ShmemError::Io),
            "a lost page came back as something else",
        )?;
        check(holds(&object, 1, 0x62), "the other page is lost too")?;
        check(slots() == 0, "a lost page keeps its slot")
    })
}
kernel_test_in!("memory/shmem", smoke_shmem_page_that_cannot_be_read_is_lost);

/// A page whose slot is gone is lost, and whoever asks for it does not wait for ever.
fn smoke_shmem_page_without_a_slot_is_lost() -> TestResult {
    run(|| {
        let object = object(&[0x64])?;
        check(object.write_out(1) == 1, "the page was not written out")?;
        let mut entry = None;
        (object.file()).with_page(0, &mut |page| entry = page.swapped());
        let entry = entry.ok_or(TestResult::Fail("the page is not in swap"))?;
        crate::swap::swap_discard(entry);
        check(
            object.hold(0).err() == Some(ShmemError::Io) && object.file().info().swapped() == 0,
            "a page without a slot is no EIO",
        )
    })
}
kernel_test_in!("memory/shmem", smoke_shmem_page_without_a_slot_is_lost);

/// Reclaim finds the pages of any object, and swapoff brings all of them back.
fn smoke_shmem_reclaim_and_swapoff() -> TestResult {
    run(|| {
        let object = object(&[0x71, 0x72, 0x73])?;
        let pages: alloc::vec::Vec<PhysAddr> = (0..3)
            .filter_map(|index| object.hold(index).ok())
            .map(|page| page.phys())
            .collect();
        shmem::__test_with_reclaim(|| crate::vmscan::__test_reclaim(&pages));
        check(
            object.usage(0, 3) == (0, 3),
            "reclaim did not find the pages",
        )?;
        let mut at = UnuseAt::default();
        for _ in 0..1_000_000 {
            if slots() == 0 {
                break;
            }
            match shmem::unuse(0, &mut at) {
                Ok(true) => {}
                Ok(false) => at = UnuseAt::default(),
                Err(_) => return Err(TestResult::Fail("a page could not be read back")),
            }
        }
        check(
            object.usage(0, 3) == (3, 0) && slots() == 0,
            "swapoff left pages in the area",
        )?;
        check(
            holds(&object, 0, 0x71) && holds(&object, 1, 0x72) && holds(&object, 2, 0x73),
            "swapoff brought other contents back",
        )
    })
}
kernel_test_in!("memory/shmem", smoke_shmem_reclaim_and_swapoff);
