// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The fake offsets under which a program maps Intel GEM objects
//! (`drm_vma_manager.c`).
//!
//! All opens share them, so that an object can keep its own where it is
//! imported. They are free again when the object goes: making an object costs a
//! program nothing but a little memory, so without that it could use them up for
//! everybody.

use super::PAGE;
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_map::TcbMap;

const FIRST: u64 = 0x1000_0000_0000;
const LIMIT: u64 = 1 << 63;
/// The largest object that gets offsets: as many as Linux has for all
/// (`DRM_FILE_PAGE_OFFSET_SIZE`).
const LARGEST: u64 = 1 << 40;

#[derive(Debug)]
struct Offsets {
    /// Where to look first, so that an offset is not used again soon.
    next: u64,
    /// The end of each range in use, under its start.
    used: TcbMap<u64, u64>,
}

static OFFSETS: IrqSafeSpinLock<Offsets> = IrqSafeSpinLock::new(Offsets {
    next: FIRST,
    used: TcbMap::new(),
});

impl Offsets {
    /// The start of a free range of `length`.
    fn find(&self, length: u64) -> Option<u64> {
        let mut start = self.next;
        let mut again = false;
        loop {
            let end = start + length;
            if end > LIMIT {
                if again {
                    return None;
                }
                again = true;
                start = FIRST;
                continue;
            }
            // Ranges do not overlap, so the last one that begins before `end` is
            // the only one that can reach into it and end last.
            match self.used.range(..end).next_back() {
                Some((_, &taken)) if taken > start => start = taken,
                _ => return Some(start),
            }
        }
    }
}

/// The offsets of one object. Dropping it frees them.
#[derive(Debug)]
pub(super) struct MmapOffset(u64);

impl MmapOffset {
    /// Those of an object that is never mapped by offset.
    pub(super) const NONE: Self = Self(0);

    /// Offsets for `size` bytes, or [`Self::NONE`] where there are none.
    pub(super) fn take(size: u64) -> Self {
        if size > LARGEST {
            return Self::NONE;
        }
        // A page apart, so that nothing runs from one object into the next.
        let length = size + PAGE;
        let mut offsets = OFFSETS.lock();
        let Some(start) = offsets.find(length) else {
            return Self::NONE;
        };
        offsets.next = start + length;
        offsets.used.insert(start, start + length);
        Self(start)
    }

    /// Whether there are any.
    pub(super) fn maps(&self) -> bool {
        self.0 != 0
    }

    pub(super) fn start(&self) -> u64 {
        self.0
    }
}

impl Drop for MmapOffset {
    fn drop(&mut self) {
        if self.maps() {
            OFFSETS.lock().used.remove(&self.0);
        }
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// Ranges in use are stepped over, also after the end was reached, and one
    /// that is free again is found.
    fn smoke_mmap_offsets_are_reused() -> TestResult {
        let mut offsets = Offsets {
            next: LIMIT - 3 * PAGE,
            used: TcbMap::new(),
        };
        assert_eq!(offsets.find(3 * PAGE), Some(LIMIT - 3 * PAGE));
        assert_eq!(offsets.find(4 * PAGE), Some(FIRST));
        offsets.used.insert(LIMIT - 2 * PAGE, LIMIT - PAGE);
        offsets.used.insert(FIRST, FIRST + 2 * PAGE);
        offsets.used.insert(FIRST + 3 * PAGE, FIRST + 5 * PAGE);
        assert_eq!(offsets.find(PAGE), Some(LIMIT - 3 * PAGE));
        assert_eq!(offsets.find(2 * PAGE), Some(FIRST + 5 * PAGE));
        offsets.used.remove(&FIRST);
        assert_eq!(offsets.find(2 * PAGE), Some(FIRST));
        assert_eq!(offsets.find(LIMIT - FIRST), None);

        let one = MmapOffset::take(PAGE);
        let two = MmapOffset::take(LARGEST);
        assert!(one.maps() && two.maps());
        assert!(one.start() + 2 * PAGE <= two.start() || two.start() + LARGEST < one.start());
        assert!(!MmapOffset::take(LARGEST + PAGE).maps());
        TestResult::Pass
    }
    kernel_test_in!("drivers/gpu/intel_gpu_gem", smoke_mmap_offsets_are_reused);
}
