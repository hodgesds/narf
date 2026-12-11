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
//! swap lock.

use alloc::collections::BTreeMap;
use core::sync::atomic::{AtomicPtr, AtomicU64, AtomicUsize, Ordering};

use narf_lib::sync::IrqSafeSpinLock;

use crate::swap::SwapPte;
use crate::PhysAddr;

/// The page is in the swap cache (`PG_swapcache`); the low bits are its slot.
const SWAPCACHE: u64 = 1 << 63;
const TYPE_SHIFT: u32 = 56;
const TYPE_MASK: u64 = 0x7F;
const OFFSET_MASK: u64 = (1 << TYPE_SHIFT) - 1;
/// The bits that say where the page is in swap.
const SWAP_BITS: u64 = SWAPCACHE | TYPE_MASK << TYPE_SHIFT | OFFSET_MASK;

static WORDS: AtomicPtr<AtomicU64> = AtomicPtr::new(core::ptr::null_mut());
static FRAMES: AtomicUsize = AtomicUsize::new(0);

const SPILL_SHARDS: usize = 64;
static SPILL: [IrqSafeSpinLock<BTreeMap<u64, u64>>; SPILL_SHARDS] =
    [const { IrqSafeSpinLock::new(BTreeMap::new()) }; SPILL_SHARDS];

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

/// Set the bits of `mask` in the word of `frame` to those of `bits`.
fn update(frame: PhysAddr, mask: u64, bits: u64) {
    if let Some(word) = word(frame) {
        let _ = word.fetch_update(Ordering::AcqRel, Ordering::Acquire, |old| {
            Some(old & !mask | bits)
        });
        return;
    }
    let mut map = spill(frame).lock();
    let old = map.get(&frame.raw()).copied().unwrap_or(0);
    let new = old & !mask | bits;
    if new == 0 {
        map.remove(&frame.raw());
    } else {
        map.insert(frame.raw(), new);
    }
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
