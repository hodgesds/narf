// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Compressed page pool.
//!
//! Stores compressed copies of 4 KiB pages indexed by an opaque
//! `ZpoolHandle`. The copies are in pages of their own
//! ([`crate::zspages`]), one beside the other, and a page goes back to
//! the allocator with the last of them, or once the others were moved.
//! A page that does not compress is kept as it is.
//!
//! Eviction policy: none. The pool grows unbounded; bounded RAM
//! enforcement is the consumer's job (the `CompressedRamDisk` in
//! `compressed_block.rs` caps it by capacity).

use alloc::vec::Vec;
use core::mem::size_of;

use narf_lib::tcb_arena::TcbVec;

use crate::compress::{self, CompressError};
use crate::zspages::{Place, Spare, ZsPages};

/// 4 KiB — the only page size the pool understands.
pub const ZPAGE_SIZE: usize = 4096;
/// Scratch bytes required to encode one page in the worst case.
pub const ZPAGE_COMPRESSED_MAX: usize = compress::lz4_max_compressed_len(ZPAGE_SIZE);

/// Opaque handle returned by `Zpool::store`. Refers to a slot in the
/// pool's internal `Vec`; recycled when a slot is freed. `Copy` so
/// callers can pass it around as a cheap value type.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ZpoolHandle(u32);

impl ZpoolHandle {
    /// Raw slot index; useful for trace lines / debug formatting.
    pub fn as_index(self) -> u32 {
        self.0
    }
}

/// Errors returned by `Zpool` methods.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ZpoolError {
    /// Handle doesn't refer to a live slot.
    InvalidHandle,
    /// Underlying allocator failed.
    OutOfMemory,
    /// Decompression failed mid-pipeline (slot data corrupted).
    DecompressFailed,
}

/// Aggregate counters over the pool. Snapshotted on `stats()`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct ZpoolStats {
    /// Currently-live slots.
    pub stored_pages: u64,
    /// Sum of compressed-payload bytes across live slots.
    pub compressed_bytes: u64,
    /// Sum of raw-input bytes across live slots. Always
    /// `stored_pages * ZPAGE_SIZE` while pages are uniformly 4 KiB,
    /// but reported explicitly so callers can compute the ratio
    /// without re-deriving the page size.
    pub raw_bytes: u64,
    /// Number of times a slot was freed (manual eviction, not LRU).
    pub eviction_count: u64,
}

/// One slot. `None` means the slot was freed and is on the free-list.
#[derive(Debug)]
enum ZpoolSlot {
    /// A copy of so many bytes. If they are a whole page, it is the page itself.
    Live {
        place: Place,
        len: u16,
    },
    Free(Option<u32>), // next-free index, or None for end of list
}

/// Keep slot-directory growth to one base-page allocation at a time. Linux's
/// zsmalloc likewise grows from page-backed zspages and slab handles rather
/// than doubling one physically contiguous metadata array under pressure.
pub(crate) const ZPOOL_SLOTS_PER_CHUNK: usize = ZPAGE_SIZE / size_of::<ZpoolSlot>();
const _: () = assert!(ZPOOL_SLOTS_PER_CHUNK > 0);

/// Compressed-page pool. `Send`/`Sync`-able trivially — internal
/// vectors are owned. Concurrency control is the caller's job; the
/// `CompressedRamDisk` consumer wraps this in an `IrqSafeSpinLock`.
#[derive(Debug)]
pub struct Zpool {
    slot_chunks: TcbVec<TcbVec<ZpoolSlot>>,
    slot_count: usize,
    free_head: Option<u32>,
    /// Where the copies are.
    pages: ZsPages,
    stats: ZpoolStats,
}

impl Default for Zpool {
    fn default() -> Self {
        Self::new()
    }
}

impl Zpool {
    /// Empty pool. Doesn't pre-allocate any slots.
    pub const fn new() -> Self {
        Self {
            slot_chunks: TcbVec::new(),
            slot_count: 0,
            free_head: None,
            pages: ZsPages::new(),
            stats: ZpoolStats {
                stored_pages: 0,
                compressed_bytes: 0,
                raw_bytes: 0,
                eviction_count: 0,
            },
        }
    }

    #[inline]
    fn slot(&self, index: usize) -> Option<&ZpoolSlot> {
        if index >= self.slot_count {
            return None;
        }
        self.slot_chunks
            .get(index / ZPOOL_SLOTS_PER_CHUNK)?
            .get(index % ZPOOL_SLOTS_PER_CHUNK)
    }

    #[inline]
    fn slot_mut(&mut self, index: usize) -> Option<&mut ZpoolSlot> {
        if index >= self.slot_count {
            return None;
        }
        self.slot_chunks
            .get_mut(index / ZPOOL_SLOTS_PER_CHUNK)?
            .get_mut(index % ZPOOL_SLOTS_PER_CHUNK)
    }

    /// Append one slot without ever geometrically reallocating the complete
    /// directory. Both the page-sized inner chunk and the small outer index
    /// grow fallibly before an infallible push publishes the new slot.
    fn push_slot(&mut self, slot: ZpoolSlot) -> Result<u32, ZpoolError> {
        if self.slot_count >= u32::MAX as usize {
            return Err(ZpoolError::OutOfMemory);
        }
        let index = self.slot_count;
        let chunk_index = index / ZPOOL_SLOTS_PER_CHUNK;
        if chunk_index == self.slot_chunks.len() {
            // TcbVec reserve is infallible (panics on OOM, like
            // `Vec::push`); the fallible pre-check is gone.
            self.slot_chunks.reserve(1);
            let mut chunk = TcbVec::new();
            chunk.reserve(ZPOOL_SLOTS_PER_CHUNK);
            self.slot_chunks.push(chunk);
        }
        let chunk = &mut self.slot_chunks[chunk_index];
        debug_assert_eq!(chunk.len(), index % ZPOOL_SLOTS_PER_CHUNK);
        debug_assert!(chunk.len() < chunk.capacity());
        chunk.push(slot);
        self.slot_count += 1;
        Ok(index as u32)
    }

    /// Compress and store `raw`. Returns an opaque handle.
    pub fn store(&mut self, raw: &[u8; ZPAGE_SIZE]) -> Result<ZpoolHandle, ZpoolError> {
        let mut scratch = Vec::new();
        scratch
            .try_reserve_exact(ZPAGE_COMPRESSED_MAX)
            .map_err(|_| ZpoolError::OutOfMemory)?;
        scratch.resize(ZPAGE_COMPRESSED_MAX, 0);
        let mut spare = Spare::new(1).ok_or(ZpoolError::OutOfMemory)?;
        self.store_with_scratch(raw, &mut scratch, &mut spare)
    }

    /// Compress and store one page using caller-owned reusable scratch.
    ///
    /// The zram batch path keeps this scratch beside its locked pool. This
    /// avoids allocating and returning an order-1 buddy block for every page
    /// merely to hold the encoder's 4,128-byte worst-case output. `spare` has
    /// what one page needs in the pool beside its bytes.
    pub(crate) fn store_with_scratch(
        &mut self,
        raw: &[u8; ZPAGE_SIZE],
        scratch: &mut [u8],
        spare: &mut Spare,
    ) -> Result<ZpoolHandle, ZpoolError> {
        if scratch.len() < ZPAGE_COMPRESSED_MAX {
            return Err(ZpoolError::OutOfMemory);
        }
        let n = match compress::lz4_encode(raw, scratch) {
            Ok(n) => n,
            Err(CompressError::OutputTooSmall) => return Err(ZpoolError::OutOfMemory),
            // `lz4_encode` can't return other errors with a
            // pre-sized output, but keep the catch-all so the
            // codec can grow new error kinds without breaking us.
            Err(_) => return Err(ZpoolError::OutOfMemory),
        };
        let copy = if n < raw.len() {
            &scratch[..n]
        } else {
            &raw[..]
        };
        let len = copy.len();
        let (place, pinned) = self
            .pages
            .place_for(len, spare)
            .ok_or(ZpoolError::OutOfMemory)?;
        // SAFETY: the place was just taken for as many bytes.
        unsafe { pinned.fill(copy) };
        drop(pinned);
        let slot = ZpoolSlot::Live {
            place,
            len: len as u16,
        };

        let idx = if let Some(free) = self.free_head {
            // Pop the free list. The slot at `free` is `Free(next)`.
            let next = match self.slot(free as usize) {
                Some(ZpoolSlot::Free(next)) => *next,
                Some(ZpoolSlot::Live { .. }) => {
                    unreachable!("free-list contained a live slot")
                }
                None => unreachable!("free-list index outside slot directory"),
            };
            *self
                .slot_mut(free as usize)
                .expect("validated free-list slot disappeared") = slot;
            self.free_head = next;
            free
        } else {
            match self.push_slot(slot) {
                Ok(index) => index,
                Err(error) => {
                    drop(self.pages.give(place));
                    return Err(error);
                }
            }
        };

        self.stats.stored_pages += 1;
        self.stats.compressed_bytes += len as u64;
        self.stats.raw_bytes += raw.len() as u64;
        Ok(ZpoolHandle(idx))
    }

    /// Decompress the slot identified by `h` into `out`.
    pub fn load(&self, h: ZpoolHandle, out: &mut [u8; ZPAGE_SIZE]) -> Result<(), ZpoolError> {
        let slot = self.slot(h.0 as usize).ok_or(ZpoolError::InvalidHandle)?;
        let ZpoolSlot::Live { place, len } = slot else {
            return Err(ZpoolError::InvalidHandle);
        };
        let pinned = self.pages.pin(*place);
        // SAFETY: `store_with_scratch` wrote it, and `free` needs the pool for itself.
        let [head, tail] = unsafe { pinned.bytes(usize::from(*len)) };
        if head.len() == ZPAGE_SIZE {
            out.copy_from_slice(head);
            return Ok(());
        }
        let n = compress::lz4_decode_split(head, tail, out)
            .map_err(|_| ZpoolError::DecompressFailed)?;
        if n != ZPAGE_SIZE {
            return Err(ZpoolError::DecompressFailed);
        }
        Ok(())
    }

    /// Where the compressed bytes of `h` are, to know the node they lie on.
    pub(crate) fn block(&self, h: ZpoolHandle) -> Option<*const u8> {
        match self.slot(h.0 as usize)? {
            ZpoolSlot::Live { place, .. } => Some(self.pages.pin(*place).start()),
            ZpoolSlot::Free(_) => None,
        }
    }

    /// Drop a slot. Idempotent on the invalid-handle case — silently
    /// returns. (The `BlockDeviceSync` consumer calls `free` from
    /// hot paths and treats double-frees as benign.)
    pub fn free(&mut self, h: ZpoolHandle) {
        let idx = h.0 as usize;
        let next_free = self.free_head;
        let Some(slot) = self.slot_mut(idx) else {
            return;
        };
        let (place, len) = match slot {
            ZpoolSlot::Live { place, len } => (*place, usize::from(*len)),
            ZpoolSlot::Free(_) => return,
        };
        *slot = ZpoolSlot::Free(next_free);
        self.free_head = Some(h.0);
        drop(self.pages.give(place));
        self.stats.compressed_bytes -= len as u64;
        self.stats.raw_bytes -= ZPAGE_SIZE as u64;
        self.stats.stored_pages -= 1;
        self.stats.eviction_count += 1;
    }

    /// The pages that the copies are in, for [`crate::zspages::compact`].
    pub(crate) fn pages(&mut self) -> &mut ZsPages {
        &mut self.pages
    }

    /// Snapshot of pool counters.
    pub fn stats(&self) -> ZpoolStats {
        self.stats
    }

    /// Number of live + freed slots in the backing `Vec`. Test-only.
    #[doc(hidden)]
    pub fn slot_capacity(&self) -> usize {
        self.slot_count
    }
}

impl Drop for Zpool {
    fn drop(&mut self) {
        for index in 0..self.slot_count {
            self.free(ZpoolHandle(index as u32));
        }
    }
}
