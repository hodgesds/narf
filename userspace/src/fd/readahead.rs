// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux on-demand read-ahead: mm/readahead.c (page_cache_sync_ra,
// page_cache_async_ra, get_init_ra_size, get_next_ra_size, ractl_max_pages,
// force_page_cache_ra, file_ra_state_init), mm/filemap.c (filemap_get_pages,
// filemap_get_read_batch) and mm/fadvise.c (generic_fadvise).
// Linux kernel credits: see LICENSES.md.

//! Per-open-file read-ahead state — Linux `struct file_ra_state` — and the
//! on-demand window algorithm that decides what a buffered read populates
//! ahead of itself.
//!
//! The window is Linux's: `start`/`size` pages, the last `async_size` of
//! them read ahead, with the read-ahead marker (`PG_readahead`) on the first
//! of those. A read whose first page is not in the cache opens a window
//! (`page_cache_sync_ra`) when it starts the file, is larger than the window
//! allows, or continues the previous read; a read that reaches the marker
//! pushes the window forward and ramps it up (`page_cache_async_ra`). The
//! window starts at `get_init_ra_size` of the request and grows
//! ×4 / ×2 up to the file's `ra_pages`, which comes from the disk's
//! `read_ahead_kb` when the file is opened (`file_ra_state_init`), doubled
//! by `POSIX_FADV_SEQUENTIAL`, and is 0 under `POSIX_FADV_RANDOM`.
//!
//! NARF adaptations: the bytes a read returns come through the filesystem's
//! own read path, and read-ahead populates the shared page cache behind
//! mappings for what comes next, so "in the cache" here means "in the span
//! this stream's windows populated" ([`FileRaState::lo`]..[`FileRaState::hi`]),
//! which is also the history a context read-ahead (`page_cache_prev_miss`)
//! looks back on. The read-ahead marker is this stream's (`start + size -
//! async_size`), not a flag on a shared page, so another open's marker never
//! fires here (Linux's "marked folio without valid readahead state" arm).
//! Pages are 4 KiB and never large folios, so the window is never rounded to
//! a folio order beyond what `page_cache_async_ra`'s alignment step does for
//! order-0 mappings.

use alloc::vec::Vec;

/// Linux `VM_READAHEAD_PAGES`: 128 KiB in 4 KiB pages.
pub(crate) const VM_READAHEAD_PAGES: u32 = 32;
const PAGE_SHIFT: u32 = 12;
const PAGE: u64 = 1 << PAGE_SHIFT;

/// The backing device's read-ahead limits (`bdi->ra_pages`,
/// `bdi->io_pages`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Bdi {
    pub(crate) ra_pages: u32,
    pub(crate) io_pages: u32,
}

impl Bdi {
    /// A file on no block device: `bdi_init`'s defaults.
    pub(crate) const DEFAULT: Self = Self {
        ra_pages: VM_READAHEAD_PAGES,
        io_pages: VM_READAHEAD_PAGES,
    };
}

/// `posix_fadvise` advice that changes the read-ahead state.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Advice {
    Normal,
    Random,
    Sequential,
}

/// Linux `struct file_ra_state` (in pages), plus `FMODE_RANDOM`.
#[derive(Debug)]
pub(crate) struct FileRaState {
    /// The current window: `start .. start + size`, the last `async_size`
    /// pages of it read ahead.
    start: u64,
    size: u64,
    async_size: u64,
    /// Pages this stream's windows populated, contiguous: what a sync
    /// read-ahead finds cached.
    lo: u64,
    hi: u64,
    /// End of the previous read in bytes; `u64::MAX` (Linux -1) before one.
    prev_pos: u64,
    /// The file's window limit (`ra->ra_pages`).
    ra_pages: u32,
    /// The device's limits, read once (`file_ra_state_init`).
    bdi: Option<Bdi>,
    /// `FMODE_RANDOM`.
    random: bool,
}

impl Default for FileRaState {
    fn default() -> Self {
        Self {
            start: 0,
            size: 0,
            async_size: 0,
            lo: 0,
            hi: 0,
            prev_pos: u64::MAX,
            ra_pages: 0,
            bdi: None,
            random: false,
        }
    }
}

/// `get_init_ra_size`: the first window for a request of `size` pages.
pub(crate) fn init_ra_size(size: u64, max: u64) -> u64 {
    let newsize = size.max(1).next_power_of_two();
    if newsize <= max / 32 {
        newsize * 4
    } else if newsize <= max / 4 {
        newsize * 2
    } else {
        max
    }
}

/// `get_next_ra_size`: the window after one of `cur` pages.
pub(crate) fn next_ra_size(cur: u64, max: u64) -> u64 {
    if cur < max / 16 {
        4 * cur
    } else if cur <= max / 2 {
        2 * cur
    } else {
        max
    }
}

impl FileRaState {
    /// Whether the device's limits still have to be read.
    pub(crate) fn needs_bdi(&self) -> bool {
        self.bdi.is_none()
    }

    /// `file_ra_state_init`: start from the device's `ra_pages`.
    pub(crate) fn init(&mut self, bdi: Bdi) {
        if self.bdi.is_none() {
            self.bdi = Some(bdi);
            self.ra_pages = bdi.ra_pages;
        }
    }

    fn device(&self) -> Bdi {
        self.bdi.unwrap_or(Bdi::DEFAULT)
    }

    /// The file's window limit, in pages.
    pub(crate) fn ra_pages(&self) -> u32 {
        self.ra_pages
    }

    /// `generic_fadvise`'s NORMAL / RANDOM / SEQUENTIAL arms.
    pub(crate) fn advise(&mut self, advice: Advice) {
        let bdi = self.device();
        match advice {
            Advice::Normal => {
                self.ra_pages = bdi.ra_pages;
                self.random = false;
            }
            Advice::Random => self.random = true,
            Advice::Sequential => {
                self.ra_pages = bdi.ra_pages.saturating_mul(2);
                self.random = false;
            }
        }
    }

    /// The most `POSIX_FADV_WILLNEED` / `readahead(2)` reads at once
    /// (`force_page_cache_ra`: the larger of `io_pages` and the file's
    /// `ra_pages`), in pages.
    pub(crate) fn force_limit(&self) -> u64 {
        u64::from(self.device().io_pages.max(self.ra_pages))
    }

    /// `ractl_max_pages`: a request larger than the window may be read up
    /// to the device's optimal size.
    fn max_pages(&self, req: u64) -> u64 {
        let max = u64::from(self.ra_pages);
        let io = u64::from(self.device().io_pages);
        if req > max && io > max {
            req.min(io)
        } else {
            max
        }
    }

    fn cached(&self, index: u64) -> bool {
        index >= self.lo && index < self.hi
    }

    /// Record the window just set as populated.
    fn populated(&mut self) {
        if self.start != self.hi || self.lo == self.hi {
            self.lo = self.start;
        }
        self.hi = self.start + self.size;
    }

    /// One buffered read of `count` bytes at `pos` (`filemap_read` →
    /// `filemap_get_pages`). Returns the page ranges `[first, end)` to
    /// populate ahead of it, in order.
    pub(crate) fn on_read(&mut self, pos: u64, count: u64) -> Vec<(u64, u64)> {
        let mut out = Vec::new();
        if count == 0 {
            return out;
        }
        let end = pos.saturating_add(count);
        // `last_index`: the page past the read.
        let last = end.div_ceil(PAGE);
        if self.random || self.ra_pages == 0 {
            // `force_page_cache_ra` of the request alone: the read itself.
            self.prev_pos = end;
            return out;
        }
        let mut at = pos >> PAGE_SHIFT;
        while at < last {
            if !self.cached(at) && !self.sync_ra(at, last - at, last, &mut out) {
                // A random read: served as it is, the state untouched.
                break;
            }
            // `filemap_get_read_batch` stops at the marked page, which then
            // triggers the asynchronous read-ahead.
            let run_end = last.min(self.hi);
            let marker = self.start + self.size - self.async_size;
            if self.async_size > 0 && marker >= at && marker < run_end {
                self.async_ra(last - marker, &mut out);
                at = marker + 1;
                continue;
            }
            if run_end <= at {
                break;
            }
            at = run_end;
        }
        self.prev_pos = end;
        out
    }

    /// `page_cache_sync_ra` for a read of `req` pages at `index` whose first
    /// page is not cached. Returns whether a window now covers `index`.
    fn sync_ra(&mut self, index: u64, req: u64, last: u64, out: &mut Vec<(u64, u64)>) -> bool {
        let max = self.max_pages(req);
        let prev_index = self.prev_pos >> PAGE_SHIFT;
        // A start of file, an oversized read, or a sequential miss.
        if index == 0 || req > max || index.wrapping_sub(prev_index) <= 1 {
            self.start = index;
            self.size = init_ra_size(req, max);
            self.async_size = if self.size > req {
                self.size - req
            } else {
                self.size >> 1
            };
        } else {
            // Context read-ahead: the cached run just before `index`
            // (`page_cache_prev_miss`, looking back at most `max` pages).
            let (mut contig, from_start) = if index > self.lo && index <= self.hi {
                let run = index - self.lo;
                if run >= max {
                    (max, false)
                } else {
                    (run, self.lo == 0)
                }
            } else {
                (0, false)
            };
            if contig <= req {
                // A standalone small random read.
                return false;
            }
            if from_start {
                // Cached from the start of the file: a long-run stream.
                contig *= 2;
            }
            self.start = index;
            self.size = (contig + req).min(max);
            self.async_size = 1;
        }
        self.populated();
        // The pages the read itself covers come through the read.
        let first = self.start.max(last);
        let end = self.start + self.size;
        if first < end {
            out.push((first, end));
        }
        true
    }

    /// `page_cache_async_ra` at the marker: push the window forward and
    /// ramp it up, then align its end for order-0 pages.
    fn async_ra(&mut self, req: u64, out: &mut Vec<(u64, u64)>) {
        let max = self.max_pages(req);
        self.start += self.size;
        self.size = self.size.max(next_ra_size(self.size, max));
        // `ra->order += 2` from order 0; `align = 1 << min(order,
        // ffs(max_pages) - 1)`.
        let align = 1u64 << 2u32.min(max.trailing_zeros());
        let end = self.start + self.size;
        let aligned = end - end % align;
        if aligned > self.start {
            self.size -= end - aligned;
        }
        self.async_size = self.size;
        self.populated();
        out.push((self.start, self.start + self.size));
    }
}

// ── Tests ────────────────────────────────────────────────────────────

fn ra(state: &mut FileRaState, page: u64, pages: u64) -> Vec<(u64, u64)> {
    state.on_read(page * PAGE, pages * PAGE)
}

fn smoke_readahead_window_ramp() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    if init_ra_size(1, 32) != 4
        || init_ra_size(16, 32) != 32
        || init_ra_size(4, 32) != 8
        || next_ra_size(4, 32) != 8
        || next_ra_size(1, 32) != 4
        || next_ra_size(32, 32) != 32
    {
        return TestResult::Fail("window sizes differ from get_init/next_ra_size");
    }
    let mut s = FileRaState::default();
    s.init(Bdi::DEFAULT);
    // Page 0 opens a 4-page window, the marker on page 1.
    if ra(&mut s, 0, 1) != [(1, 4)] {
        return TestResult::Fail("a read at the start must open the initial window");
    }
    // The marker pushes the window forward and doubles it.
    if ra(&mut s, 1, 1) != [(4, 12)] || !ra(&mut s, 2, 1).is_empty() || !ra(&mut s, 3, 1).is_empty()
    {
        return TestResult::Fail("the marker must ramp the window once");
    }
    if ra(&mut s, 4, 1) != [(12, 28)] {
        return TestResult::Fail("the window must ramp to 16 pages");
    }
    for p in 5..12 {
        if !ra(&mut s, p, 1).is_empty() {
            return TestResult::Fail("reads inside the window must not read ahead");
        }
    }
    if ra(&mut s, 12, 1) != [(28, 60)] || ra(&mut s, 28, 1) != [(60, 92)] {
        return TestResult::Fail("the window must stop growing at ra_pages");
    }
    // A far jump is a random read: nothing, and the stream survives.
    if !ra(&mut s, 500, 1).is_empty() {
        return TestResult::Fail("a random read must not read ahead");
    }
    // The read right after it continues from there: a fresh window.
    if ra(&mut s, 501, 1) != [(502, 505)] {
        return TestResult::Fail("a sequential miss must open a window");
    }
    // FADV_RANDOM: never; FADV_SEQUENTIAL: twice the device's window.
    s.advise(Advice::Random);
    if !ra(&mut s, 0, 1).is_empty() {
        return TestResult::Fail("FADV_RANDOM must stop read-ahead");
    }
    s.advise(Advice::Sequential);
    if s.ra_pages() != 64 || s.force_limit() != 64 {
        return TestResult::Fail("FADV_SEQUENTIAL must double ra_pages");
    }
    let mut big = FileRaState::default();
    big.init(Bdi {
        ra_pages: 32,
        io_pages: 128,
    });
    // A 64-page read is larger than the window: its own window may reach
    // io_pages, and its marker (page 32) already pushes the next one.
    if ra(&mut big, 0, 64) != [(64, 128)] || big.size != 64 {
        return TestResult::Fail("an oversized read sizes its window up to io_pages");
    }
    let mut off = FileRaState::default();
    off.init(Bdi {
        ra_pages: 0,
        io_pages: 32,
    });
    if !ra(&mut off, 0, 1).is_empty() || off.force_limit() != 32 {
        return TestResult::Fail("read_ahead_kb 0 must turn read-ahead off");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "syscall_abi/read_readahead/window",
    smoke_readahead_window_ramp
);
