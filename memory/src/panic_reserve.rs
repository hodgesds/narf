// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Heap memory for the panic path.
//!
//! The panic path does not allocate, with one exception: the hook that appends
//! the log to a file goes through a filesystem and a block driver, whose
//! futures live in the heap. The heap's locks may belong to a CPU that the
//! panic stopped. So whoever installs such a hook sets memory aside while the
//! kernel is well ([`reserve`]), and the panicking CPU allocates from there,
//! without a lock.
//!
//! The reserve is a stack: freeing the newest block makes room again, any
//! other block stays until the restart. Heap blocks from before the panic are
//! not freed any more. A request that does not fit goes to the heap.

use alloc::vec::Vec;
use core::alloc::Layout;
use core::sync::atomic::{AtomicUsize, Ordering};

struct Reserve {
    /// Address of the memory; 0 before there is any.
    base: AtomicUsize,
    len: AtomicUsize,
    /// Bytes in use. Only the panicking CPU changes it.
    used: AtomicUsize,
}

static RESERVE: Reserve = Reserve::new();

impl Reserve {
    const fn new() -> Self {
        Self {
            base: AtomicUsize::new(0),
            len: AtomicUsize::new(0),
            used: AtomicUsize::new(0),
        }
    }

    /// Take `memory`, unless there is some already.
    fn give(&self, memory: &'static mut [u8]) -> bool {
        if self.base.load(Ordering::Acquire) != 0 {
            return false;
        }
        self.len.store(memory.len(), Ordering::Relaxed);
        self.base
            .store(memory.as_mut_ptr() as usize, Ordering::Release);
        true
    }

    /// A block for `layout`, or null.
    fn alloc(&self, layout: Layout) -> *mut u8 {
        let base = self.base.load(Ordering::Acquire);
        if base == 0 {
            return core::ptr::null_mut();
        }
        let top = base + self.used.load(Ordering::Relaxed);
        let Some(block) = top.checked_next_multiple_of(layout.align()) else {
            return core::ptr::null_mut();
        };
        match block.checked_add(layout.size()) {
            Some(end) if end <= base + self.len.load(Ordering::Relaxed) => {
                self.used.store(end - base, Ordering::Relaxed);
                block as *mut u8
            }
            _ => core::ptr::null_mut(),
        }
    }

    /// Free a block of [`Self::alloc`]. An address from elsewhere is ignored.
    fn dealloc(&self, block: *mut u8, layout: Layout) {
        let base = self.base.load(Ordering::Acquire);
        let Some(offset) = (block as usize).checked_sub(base) else {
            return;
        };
        if base != 0 && offset + layout.size() == self.used.load(Ordering::Relaxed) {
            self.used.store(offset, Ordering::Relaxed);
        }
    }
}

/// Set `bytes` of heap memory aside for the panic path. The first caller's
/// size counts. `false` when the memory is not there.
pub fn reserve(bytes: usize) -> bool {
    if RESERVE.base.load(Ordering::Acquire) != 0 {
        return true;
    }
    let mut memory = Vec::new();
    if memory.try_reserve_exact(bytes).is_err() {
        return false;
    }
    memory.resize(bytes, 0);
    RESERVE.give(memory.leak())
}

/// Memory for the panicking CPU, or null.
pub(crate) fn alloc(layout: Layout) -> *mut u8 {
    RESERVE.alloc(layout)
}

/// The panicking CPU frees `block`, wherever it came from.
pub(crate) fn dealloc(block: *mut u8, layout: Layout) {
    RESERVE.dealloc(block, layout);
}

mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// Blocks are aligned and apart, the newest one is used again, and what
    /// does not fit is refused.
    fn smoke_panic_reserve_is_a_stack() -> TestResult {
        let bytes = Layout::from_size_align(24, 1);
        let words = Layout::from_size_align(64, 32);
        let (Ok(bytes), Ok(words)) = (bytes, words) else {
            return TestResult::Fail("bad layout");
        };
        let reserve = Reserve::new();
        if !reserve.alloc(bytes).is_null() {
            return TestResult::Fail("an empty reserve gave memory");
        }
        // 256 bytes that start at a multiple of 32.
        let memory: &'static mut [u8] = alloc::vec![0u8; 288].leak();
        let skip = memory.as_ptr().align_offset(32);
        let Some(memory) = memory.get_mut(skip..skip + 256) else {
            return TestResult::Fail("no aligned test memory");
        };
        let start = memory.as_mut_ptr();
        if !reserve.give(memory) || reserve.give(&mut []) {
            return TestResult::Fail("a reserve takes memory exactly once");
        }
        let first = reserve.alloc(bytes);
        let second = reserve.alloc(words);
        if first != start || second != start.wrapping_add(32) {
            return TestResult::Fail("a block is misplaced");
        }
        reserve.dealloc(second, words);
        if reserve.alloc(words) != second {
            return TestResult::Fail("the newest block was not used again");
        }
        // An older block, and one from elsewhere.
        reserve.dealloc(first, bytes);
        reserve.dealloc(core::ptr::without_provenance_mut(8), bytes);
        let third = reserve.alloc(words);
        if third != second.wrapping_add(64) {
            return TestResult::Fail("a block in use was given out again");
        }
        let fourth = reserve.alloc(words);
        if fourth.is_null() || !reserve.alloc(words).is_null() {
            return TestResult::Fail("the end of the reserve was not kept");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/panic_reserve", smoke_panic_reserve_is_a_stack);
}
