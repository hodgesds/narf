// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What the kernel knows of a page of memory apart from who maps it and who
//! is charged for it: the part of Linux `folio->flags` that NARF needs, and
//! `folio->swap` (`include/linux/page-flags.h`, `include/linux/mm_types.h`).
//!
//! One word per frame of boot RAM, allocated with the flat reference-count
//! table (`frame::cow::init_flat_table`); frames outside it (memory that was
//! hot-plugged later) have theirs in sharded maps. A frame's word is written
//! by whoever owns the state it records: the swap cache its slot, under the
//! swap lock; the dirty bit whoever learns that the page was written. The word
//! is cleared when the frame goes back to the allocator (`free_pages_prepare`).

use alloc::collections::BTreeMap;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU64, AtomicUsize, Ordering};

use narf_lib::sync::IrqSafeSpinLock;

use crate::swap::SwapPte;
use crate::PhysAddr;

/// The page is in the swap cache (`PG_swapcache`); the low bits are its slot.
const SWAPCACHE: u64 = 1 << 63;
const TYPE_SHIFT: u32 = 56;
const TYPE_MASK: u64 = 0x7F;
/// The page has data that the object it belongs to has nowhere else
/// (`PG_dirty`). NARF sets it only on pages that are not anonymous memory: an
/// anonymous page's state is in the marks of the mappings that have it.
const DIRTY: u64 = 1 << 55;
/// The page is a KSM page: ksmd merged it, and it is in the stable tree
/// (`folio_test_ksm`, `PAGE_MAPPING_KSM`). Readable with no lock, so a path
/// that holds a region lock can ask; ksmd takes region locks with its own held.
const KSM: u64 = 1 << 54;
/// The page belongs to a file (its page cache, or a shmem or device object
/// that a file maps), not to anonymous memory: `!folio_test_anon`. A private
/// mapping maps such a page read-only, holding it through its owner's mapping
/// hold, until the first store copies it. Set by the memory crate when a
/// private mapping first maps the page and kept until the frame is freed, so
/// it is readable with no lock from any path that holds a region lock.
const FILE: u64 = 1 << 53;
const OFFSET_MASK: u64 = FILE - 1;
/// The bits that say where the page is in swap.
const SWAP_BITS: u64 = SWAPCACHE | TYPE_MASK << TYPE_SHIFT | OFFSET_MASK;

static WORDS: AtomicPtr<AtomicU64> = AtomicPtr::new(core::ptr::null_mut());
static FRAMES: AtomicUsize = AtomicUsize::new(0);

const SPILL_SHARDS: usize = 64;
static SPILL: [IrqSafeSpinLock<BTreeMap<u64, u64>>; SPILL_SHARDS] =
    [const { IrqSafeSpinLock::new(BTreeMap::new()) }; SPILL_SHARDS];
/// Whether any frame has ever had its word in [`SPILL`]: until then a free
/// takes no lock to clear a word.
static SPILLED: AtomicBool = AtomicBool::new(false);

fn word(frame: PhysAddr) -> Option<&'static AtomicU64> {
    let words = WORDS.load(Ordering::Acquire);
    let index = (frame.raw() >> 12) as usize;
    if words.is_null() || index >= FRAMES.load(Ordering::Relaxed) {
        return None;
    }
    // SAFETY: the published array is permanent and has `FRAMES` words.
    Some(unsafe { &*words.add(index) })
}

fn spill(frame: PhysAddr) -> &'static IrqSafeSpinLock<BTreeMap<u64, u64>> {
    &SPILL[(frame.raw() >> 12) as usize % SPILL_SHARDS]
}

fn load(frame: PhysAddr) -> u64 {
    match word(frame) {
        Some(word) => word.load(Ordering::Acquire),
        None => spill(frame).lock().get(&frame.raw()).copied().unwrap_or(0),
    }
}

/// Set the bits of `mask` in the word of `frame` to those of `bits`, and
/// return what the word was.
fn update(frame: PhysAddr, mask: u64, bits: u64) -> u64 {
    if let Some(word) = word(frame) {
        return match word.fetch_update(Ordering::AcqRel, Ordering::Acquire, |old| {
            Some(old & !mask | bits)
        }) {
            Ok(old) | Err(old) => old,
        };
    }
    let mut map = spill(frame).lock();
    let old = map.get(&frame.raw()).copied().unwrap_or(0);
    let new = old & !mask | bits;
    if new == 0 {
        map.remove(&frame.raw());
    } else {
        SPILLED.store(true, Ordering::Relaxed);
        map.insert(frame.raw(), new);
    }
    old
}

/// Allocate the words of the `frames` frames of boot RAM, before any user page
/// exists. If that fails, every frame has its word in the sharded maps.
pub(crate) fn init(frames: usize) {
    if !WORDS.load(Ordering::Acquire).is_null() {
        return;
    }
    let bytes = frames * core::mem::size_of::<AtomicU64>();
    let Some(ptr) = crate::vmalloc::valloc(bytes) else {
        return;
    };
    // SAFETY: `valloc` returned `bytes` of mapped memory that nobody else has;
    // zero is a valid `AtomicU64`.
    unsafe { core::ptr::write_bytes(ptr.as_ptr(), 0, bytes) };
    FRAMES.store(frames, Ordering::Relaxed);
    WORDS.store(ptr.as_ptr().cast(), Ordering::Release);
}

/// The slot of `frame` while it is in the swap cache (`folio->swap`).
pub(crate) fn swap_entry(frame: PhysAddr) -> Option<SwapPte> {
    let word = load(frame);
    (word & SWAPCACHE != 0).then_some(SwapPte {
        swap_type: (word >> TYPE_SHIFT & TYPE_MASK) as u8,
        offset: word & OFFSET_MASK,
    })
}

/// Put `frame` into the swap cache with `entry`, or take it out. Only the swap
/// cache calls this, under its lock.
pub(crate) fn set_swap_entry(frame: PhysAddr, entry: Option<SwapPte>) {
    let bits = entry.map_or(0, |entry| {
        SWAPCACHE | u64::from(entry.swap_type) << TYPE_SHIFT | entry.offset & OFFSET_MASK
    });
    update(frame, SWAP_BITS, bits);
}

/// Mark `frame` dirty (`folio_mark_dirty`). Returns whether it was clean.
pub(crate) fn mark_dirty(frame: PhysAddr) -> bool {
    frame.raw() != 0 && update(frame, DIRTY, DIRTY) & DIRTY == 0
}

/// Whether `frame` is dirty (`folio_test_dirty`).
pub(crate) fn is_dirty(frame: PhysAddr) -> bool {
    frame.raw() != 0 && load(frame) & DIRTY != 0
}

/// Make `frame` a KSM page or an ordinary one again. Only KSM calls this, with
/// its state locked.
pub(crate) fn set_ksm(frame: PhysAddr, ksm: bool) {
    if frame.raw() != 0 {
        update(frame, KSM, if ksm { KSM } else { 0 });
    }
}

/// Whether `frame` is a KSM page (`folio_test_ksm`).
pub(crate) fn is_ksm(frame: PhysAddr) -> bool {
    frame.raw() != 0 && load(frame) & KSM != 0
}

/// Record that `frame` is a file's page (see [`FILE`]). Only a private
/// mapping that is about to map it calls this, before its leaf exists.
pub(crate) fn set_file(frame: PhysAddr) {
    if frame.raw() != 0 && load(frame) & FILE == 0 {
        update(frame, FILE, FILE);
    }
}

/// Whether `frame` is a file's page that a private mapping may map
/// (`!folio_test_anon`).
#[inline]
pub(crate) fn is_file(frame: PhysAddr) -> bool {
    frame.raw() != 0 && load(frame) & FILE != 0
}

/// `folio_migrate_flags`: the page now in `new` is dirty if the one in `old`
/// was.
pub(crate) fn migrate(old: PhysAddr, new: PhysAddr) {
    if is_dirty(old) {
        mark_dirty(new);
    }
}

/// `frame` goes back to the allocator, and what is known of its page goes with
/// it (`free_pages_prepare`). Its swap-cache bits are clear already: the swap
/// cache holds a reference to a frame it has.
pub(crate) fn clear_at_free(frame: PhysAddr) {
    if let Some(word) = word(frame) {
        if word.load(Ordering::Relaxed) != 0 {
            word.store(0, Ordering::Release);
        }
        return;
    }
    if SPILLED.load(Ordering::Relaxed) {
        spill(frame).lock().remove(&frame.raw());
    }
}
