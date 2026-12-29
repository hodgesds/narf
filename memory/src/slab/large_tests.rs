// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Heap requests larger than the biggest buddy block: served as scattered
//! pages, accounted by their real page count, given back whole, and refused
//! without side effects when one request would take too much.

use alloc::vec::Vec;
use core::alloc::Layout;

use narf_kernel_test::{kernel_test_in, TestResult};

use super::{alloc, dealloc, large_detail, SlabError, PAGE_SIZE_USIZE};
use crate::buddy::{Zone, MAX_ORDER};
use crate::frame::{default_zone, frames_above_high_watermark, zone_free};
use crate::reclaim::{__test_swap_watermark_high, lowmem_reserve_pages, reserve_headroom};
use crate::vmalloc::{is_valloc_ptr, VALLOC_LARGE_MAX_BYTES};

/// Pages of the largest physically contiguous block.
const BLOCK_PAGES: usize = 1 << MAX_ORDER;
/// The same in bytes: the largest request the buddy allocator can serve.
const BLOCK_BYTES: usize = BLOCK_PAGES * PAGE_SIZE_USIZE;

/// Whether the machine has room for two such buffers and some slack. The
/// kernel-test guest does; a smaller one skips.
fn enough_memory() -> bool {
    frames_above_high_watermark() > 3 * BLOCK_PAGES
}

fn layout(bytes: usize) -> Layout {
    Layout::from_size_align(bytes, 16).expect("valid test layout")
}

/// How far a frame count may be off: other CPUs' heap requests can take or
/// give back scattered pages at the same time.
const COUNT_SLACK: usize = 64;

/// Whether two scattered-frame counts agree within [`COUNT_SLACK`].
fn same_count(a: usize, b: usize) -> bool {
    a.abs_diff(b) <= COUNT_SLACK
}

/// One byte more than the largest block is served, by pages that are each
/// usable and distinct, is counted as the pages it holds, and gives the pages
/// and the count back when freed; a second round finds all of it free again.
fn smoke_slab_above_largest_block_round_trips() -> TestResult {
    if !enough_memory() {
        return TestResult::Skip("not enough free memory");
    }
    let layout = layout(BLOCK_BYTES + 1);
    let pages = BLOCK_PAGES + 1;
    for _ in 0..2 {
        let before = large_detail().vmalloc_frames;
        let free_before = zone_free(Zone::Dma32) + zone_free(Zone::Normal);
        let Ok(ptr) = alloc(layout) else {
            return TestResult::Fail("a request above the largest block was refused");
        };
        let during = large_detail().vmalloc_frames;
        let is_scattered = is_valloc_ptr(ptr.as_ptr());
        let aligned = ptr.as_ptr() as usize % PAGE_SIZE_USIZE == 0;
        for page in 0..pages {
            // SAFETY: inside the live allocation, which covers `pages` whole
            // pages, at a page-aligned address.
            unsafe {
                ptr.as_ptr()
                    .add(page * PAGE_SIZE_USIZE)
                    .cast::<usize>()
                    .write_volatile(page)
            };
        }
        let intact = (0..pages).all(|page| {
            // SAFETY: as above; each word was written by the loop above.
            let seen = unsafe {
                ptr.as_ptr()
                    .add(page * PAGE_SIZE_USIZE)
                    .cast::<usize>()
                    .read_volatile()
            };
            seen == page
        });
        // SAFETY: allocated above with this layout, freed once.
        unsafe { dealloc(ptr, layout) };
        let after = large_detail().vmalloc_frames;
        // The pages come back with the unmap, which waits for a drain.
        crate::deferred_free::drain_all_for_test();
        let free_after = zone_free(Zone::Dma32) + zone_free(Zone::Normal);

        if !is_scattered || !aligned {
            return TestResult::Fail("not a page-aligned scattered allocation");
        }
        if !intact {
            return TestResult::Fail("two pages of one buffer share a frame");
        }
        if !same_count(during, before + pages) {
            return TestResult::Fail("not counted as the pages it holds");
        }
        if !same_count(after, before) {
            return TestResult::Fail("freeing it left the count changed");
        }
        // Other CPUs allocate too, so allow a quarter of the buffer.
        if free_after + pages / 4 < free_before {
            return TestResult::Fail("freeing it did not give the pages back");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "memory/slab_large",
    smoke_slab_above_largest_block_round_trips
);

/// A `Vec` that grows past the largest block and shrinks again keeps its
/// contents: the reallocation moves between contiguous and scattered memory
/// in both directions.
fn smoke_vec_grows_and_shrinks_across_largest_block() -> TestResult {
    const STEP: usize = 1 << 20;
    const SMALL: usize = 4 * PAGE_SIZE_USIZE;
    if !enough_memory() {
        return TestResult::Skip("not enough free memory");
    }
    let mut v: Vec<u8> = Vec::new();
    if v.try_reserve_exact(BLOCK_BYTES).is_err() {
        return TestResult::Skip("no memory for a buffer of one largest block");
    }
    v.resize(BLOCK_BYTES, 0);
    for (i, at) in (0..BLOCK_BYTES).step_by(STEP).enumerate() {
        v[at] = i as u8 + 1;
    }
    v[SMALL - 1] = 0xA5;
    if v.try_reserve_exact(PAGE_SIZE_USIZE).is_err() {
        return TestResult::Fail("growing past the largest block was refused");
    }
    if !is_valloc_ptr(v.as_ptr()) {
        return TestResult::Fail("the grown buffer is not a scattered allocation");
    }
    v.resize(BLOCK_BYTES + PAGE_SIZE_USIZE, 0x5A);
    let kept = (0..BLOCK_BYTES)
        .step_by(STEP)
        .enumerate()
        .all(|(i, at)| v[at] == i as u8 + 1);
    if !kept || v.last() != Some(&0x5A) {
        return TestResult::Fail("growing past the largest block lost data");
    }
    v.truncate(SMALL);
    v.shrink_to_fit();
    if v.len() != SMALL || v[0] != 1 || v[SMALL - 1] != 0xA5 {
        return TestResult::Fail("shrinking back lost data");
    }
    TestResult::Pass
}
kernel_test_in!(
    "memory/slab_large",
    smoke_vec_grows_and_shrinks_across_largest_block
);

/// A size over the per-request bound is an error, up to the largest layout
/// there is, and takes nothing.
fn smoke_slab_oversized_request_is_refused() -> TestResult {
    const LARGEST_LAYOUT: usize = isize::MAX as usize & !(PAGE_SIZE_USIZE - 1);
    let before = large_detail().vmalloc_frames;
    for bytes in [
        VALLOC_LARGE_MAX_BYTES + 1,
        2 << 30,
        (2 << 30) + 1,
        1 << 40,
        LARGEST_LAYOUT,
    ] {
        let layout = layout(bytes);
        match alloc(layout) {
            Err(SlabError::NoMemory) => {}
            Err(SlabError::LayoutUnsupported) => {
                return TestResult::Fail("an oversized request is not reported as no memory");
            }
            Ok(ptr) => {
                // SAFETY: just allocated with this layout.
                unsafe { dealloc(ptr, layout) };
                return TestResult::Fail("a request over the bound was served");
            }
        }
    }
    if !same_count(large_detail().vmalloc_frames, before) {
        return TestResult::Fail("a refused request left the count changed");
    }
    TestResult::Pass
}
kernel_test_in!("memory/slab_large", smoke_slab_oversized_request_is_refused);

/// A request above the largest block that would bring free memory under the
/// `high` watermark plus the lowmem reserve is refused; the same request is
/// served once the mark is back where it was. That bound is reached before user
/// memory is refused.
fn smoke_slab_large_request_keeps_the_reserve() -> TestResult {
    if !enough_memory() {
        return TestResult::Skip("not enough free memory");
    }
    if frames_above_high_watermark() >= reserve_headroom(default_zone()) {
        return TestResult::Fail("the bound is not above the frame allocator's own");
    }
    let zones = [Zone::Dma32, Zone::Normal];
    let layout = layout(BLOCK_BYTES + 1);
    // Leave half of what the request needs above the mark and the reserve.
    let keep = lowmem_reserve_pages() as usize + BLOCK_PAGES / 2;
    let saved = zones.map(|zone| {
        let mark = zone_free(zone).saturating_sub(keep) as u64;
        __test_swap_watermark_high(zone, mark)
    });
    let refused = alloc(layout);
    for (zone, high) in zones.into_iter().zip(saved) {
        __test_swap_watermark_high(zone, high);
    }
    if let Ok(ptr) = refused {
        // SAFETY: just allocated with this layout.
        unsafe { dealloc(ptr, layout) };
        return TestResult::Fail("a request was served out of the reserve");
    }
    match alloc(layout) {
        Ok(ptr) => {
            // SAFETY: just allocated with this layout.
            unsafe { dealloc(ptr, layout) };
            TestResult::Pass
        }
        Err(_) => TestResult::Fail("the request was refused with memory to spare"),
    }
}
kernel_test_in!(
    "memory/slab_large",
    smoke_slab_large_request_keeps_the_reserve
);
