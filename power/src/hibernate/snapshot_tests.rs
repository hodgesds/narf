// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

/// A frame filled with a pattern is in the snapshot with its contents, no
/// copy frame is saved, the saved frames come in ascending order, and saved
/// plus copy frames fit in RAM (free frames are not saved).
fn snapshot_copies_frames_in_use() -> TestResult {
    let Ok(marked) = frame::alloc_frame() else {
        return TestResult::Fail("no frame to mark");
    };
    // SAFETY: a frame this test owns, through the direct map.
    let page = unsafe { &mut *marked.start_address().kernel_mut_ptr::<[u8; 4096]>() };
    for (i, byte) in page.iter_mut().enumerate() {
        *byte = (i as u8) ^ 0xA5;
    }
    let mut prealloc = match preallocate() {
        Ok(prealloc) => prealloc,
        Err(why) => {
            frame::free_frame(marked);
            return match why {
                SnapshotError::NoMemory { .. } => TestResult::Skip("not enough free memory"),
                SnapshotError::Grew { .. } => TestResult::Fail("preallocation grew"),
            };
        }
    };
    let capacity = prealloc.capacity();
    let copy_pfns: Vec<u64> = prealloc
        .snapshot
        .copies
        .iter()
        .map(|&f| pfn_of(f))
        .collect();
    let irqs = narf_arch::interrupts_enabled();
    // SAFETY: the copy's preconditions hold for the frames this test checks:
    // nothing else touches them, and the walk only reads.
    let taken = unsafe {
        narf_arch::disable_interrupts();
        let taken = prealloc.take();
        if irqs {
            narf_arch::enable_interrupts();
        }
        taken
    };
    if taken.is_err() {
        frame::free_frame(marked);
        return TestResult::Fail("the copy outgrew its preallocation");
    }
    prealloc.release_spare();
    let snapshot = prealloc.snapshot();
    let pfns = snapshot.pfns();
    let ascending = pfns.windows(2).all(|w| w[0] < w[1]);
    let marked_pfn = pfn_of(marked);
    let copied = pfns.binary_search(&marked_pfn).ok().is_some_and(|i| {
        let (pfn, page) = snapshot.page(i);
        pfn == marked_pfn
            && page
                .iter()
                .enumerate()
                .all(|(i, &byte)| byte == (i as u8) ^ 0xA5)
    });
    let ram: u64 = frame::saveable_ram_ranges()
        .iter()
        .map(|&(start, end)| end - start)
        .sum();
    let copies_saved = copy_pfns.iter().any(|pfn| pfns.binary_search(pfn).is_ok());
    let len = snapshot.len();
    drop(prealloc);
    frame::free_frame(marked);
    if len == 0 || len > capacity || !ascending {
        return TestResult::Fail("the snapshot's frame list is empty, too long or unordered");
    }
    if !copied {
        return TestResult::Fail("a frame in use was not saved with its contents");
    }
    if len as u64 + capacity as u64 > ram {
        return TestResult::Fail("saved and copy frames outnumber RAM: free frames were saved");
    }
    if copies_saved {
        return TestResult::Fail("a copy frame was saved");
    }
    TestResult::Pass
}
kernel_test_in!("power/hibernate", snapshot_copies_frames_in_use);

/// The RAM ranges are sorted, disjoint and non-empty.
fn snapshot_ranges_are_merged() -> TestResult {
    let ranges = frame::saveable_ram_ranges();
    if ranges.is_empty() {
        return TestResult::Fail("no RAM to save");
    }
    if ranges.iter().any(|&(start, end)| start >= end)
        || ranges.windows(2).any(|w| w[0].1 >= w[1].0)
    {
        return TestResult::Fail("the RAM ranges overlap, touch or are empty");
    }
    TestResult::Pass
}
kernel_test_in!("power/hibernate", snapshot_ranges_are_merged);

/// `hibernate_preallocate_memory`'s sizing against `image_size` and
/// `reserved_size`: an image that fits is kept whole, `image_size` brings it
/// down but not below what cannot be reclaimed, and nothing exceeds
/// `max_size` (half the memory less `PAGES_FOR_IO`, less twice the
/// reserve).
fn snapshot_image_target_follows_image_size() -> TestResult {
    let saved_image = image_size();
    let saved_reserved = reserved_size();
    let r = (|| {
        set_reserved_size(SPARE_BYTES);
        // 1 GiB in use, 1 GiB free: max_size = (512 Ki - 1 Ki) / 2 - 512.
        let (saveable, free) = (262_144u64, 262_144u64);
        let max_size = (saveable + free - PAGES_FOR_IO) / 2 - 2 * 256;
        set_image_size(u64::MAX / 2);
        if image_target(saveable, free, 0) != max_size {
            return Err("an image larger than max_size must shrink to it");
        }
        set_image_size(saveable * PAGE_SIZE);
        if image_target(saveable / 4, free, 0) != saveable / 4 {
            return Err("an image under image_size must stay whole");
        }
        set_image_size(0);
        if image_target(saveable, free, 100_000) != max_size.min(saveable - 100_000) {
            return Err("image_size 0 must shrink to minimum_image_size");
        }
        set_image_size(4096 * 10_000);
        if image_target(saveable / 4, free, saveable / 4) != 10_000 {
            return Err("image_size must bound a reclaimable image");
        }
        // A larger reserve lowers max_size by twice its pages.
        set_reserved_size(SPARE_BYTES * 4);
        set_image_size(u64::MAX / 2);
        if image_target(saveable, free, 0) != max_size - 2 * 768 {
            return Err("reserved_size must lower max_size twice over");
        }
        if margin(0) != BOOKKEEPING_PAGES + 1024 {
            return Err("reserved_size must widen the copy margin");
        }
        Ok(())
    })();
    set_image_size(saved_image);
    set_reserved_size(saved_reserved);
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("power/hibernate", snapshot_image_target_follows_image_size);

/// `hibernate_image_size_init` / `hibernate_reserved_size_init`: two fifths
/// of RAM, and 1 MiB.
fn snapshot_image_size_defaults() -> TestResult {
    if IMAGE_SIZE_SET.load(Ordering::Acquire) && image_size() != IMAGE_SIZE.load(Ordering::Acquire)
    {
        return TestResult::Fail("image_size must show the stored value");
    }
    if !IMAGE_SIZE_SET.load(Ordering::Acquire) {
        let total = frame::stats().total as u64;
        if image_size() != total * 2 / 5 * PAGE_SIZE {
            return TestResult::Fail("image_size must default to 2/5 of RAM");
        }
    }
    if SPARE_BYTES != 1 << 20 {
        return TestResult::Fail("reserved_size must default to SPARE_PAGES pages");
    }
    TestResult::Pass
}
kernel_test_in!("power/hibernate", snapshot_image_size_defaults);
