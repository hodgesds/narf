// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! zswap: compressed cache in front of a block swap tier.
//!
//! Daniel's direction (2026-12-13): zswap-first with block writeback,
//! bulk APIs by default for swapping folios, single-page fault-in
//! preserved, fast movement between memory-hierarchy tiers.
//!
//! [`ZswapBackend`] wraps any [`SwapBackend`] (the block/file tier)
//! and intercepts the batched write path: pages are compressed into a
//! bounded [`Zpool`] cache first; only when the pool crosses the
//! accept threshold (or zswap is disabled) do pages go straight to
//! the underlying tier. Cached pages are demoted in bulk by
//! [`ZswapBackend::writeback_batch`] — the shrinker path — which
//! decompresses the oldest entries and writes them to the block tier
//! under their existing slots, grouped into contiguous runs so the
//! underlying backend still sees its documented run interface. Slot
//! identity never changes across tiers, so PTEs are untouched by
//! demotion: that is what makes tier movement cheap.
//!
//! Fault-in is unchanged: [`SwapBackend::read`] serves a cache hit
//! from the pool and falls through to the block tier on a miss, so
//! the single-page fault path and the batched `read_batch_into`
//! path both work regardless of which tier holds the page.
//!
//! Configuration mirrors Linux's `/sys/module/zswap/parameters/`:
//! `enabled`, `max_pool_percent`, `accept_threshold_percent`,
//! `compressor` (only `lz4` exists in-tree), `shrinker_enabled`,
//! and `exclusive_loads`. [`ZswapBackend::sysfs_parameter`] /
//! [`ZswapBackend::set_sysfs_parameter`] are the seam a sysfs bridge
//! wires to those paths; the parameter names, defaults, and value
//! shapes match Linux.
//!
//! This slice is main-based and deliberately does not depend on the
//! tiered-folio APIs in #3699: it composes with them (a folio batch
//! arrives here as one `write_batch`; demotion is one
//! `writeback_batch`) once that lands.

extern crate alloc as alloc_crate;

use alloc_crate::string::String;
use alloc_crate::vec::Vec;

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::{TcbDeque, TcbVec};

use crate::reclaim::ReclaimCtx;
use crate::swap::{SwapBackend, SwapError, SwapSlot};
use crate::zpool::{Zpool, ZpoolHandle, ZPAGE_SIZE};
use crate::PhysAddr;

/// Linux zswap defaults: pool capped at 20% of RAM, stores rejected
/// once the pool passes 90% of that cap.
pub const ZSWAP_DEFAULT_MAX_POOL_PERCENT: u8 = 20;
/// See [`ZSWAP_DEFAULT_MAX_POOL_PERCENT`].
pub const ZSWAP_DEFAULT_ACCEPT_THRESHOLD_PERCENT: u8 = 90;

/// zswap tunables, mirroring `/sys/module/zswap/parameters/`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ZswapConfig {
    /// `enabled`: when false every write goes to the block tier.
    pub enabled: bool,
    /// `max_pool_percent`: pool cap as a percent of RAM pages.
    pub max_pool_percent: u8,
    /// `accept_threshold_percent`: reject new stores (write through
    /// to the block tier) once the pool is this percent full.
    pub accept_threshold_percent: u8,
    /// `shrinker_enabled`: allow writeback demotion under pressure.
    pub shrinker_enabled: bool,
    /// `exclusive_loads`: do not keep the compressed copy of a page that was
    /// faulted in (Linux default). It goes with the slot, once no other
    /// address space has an entry for that. If this is off, copy and slot stay
    /// for as long as the page is in the swap cache.
    pub exclusive_loads: bool,
}

impl Default for ZswapConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_pool_percent: ZSWAP_DEFAULT_MAX_POOL_PERCENT,
            accept_threshold_percent: ZSWAP_DEFAULT_ACCEPT_THRESHOLD_PERCENT,
            shrinker_enabled: true,
            exclusive_loads: true,
        }
    }
}

/// Counters for diagnostics, mirroring Linux's zswap debugfs stats
/// shape (`stored_pages`, `pool_limit_hit`, `written_back_pages`,
/// `reject_compress_poor`, …) in the fields that exist here.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct ZswapStats {
    /// Pages currently held in the compressed pool.
    pub pool_pages: usize,
    /// Current pool cap in pages.
    pub pool_limit_pages: usize,
    /// Total pages accepted into the pool.
    pub stored_pages: u64,
    /// Pages written through to the block tier because the pool was
    /// over the accept threshold, disabled, or compression failed.
    pub rejected_pages: u64,
    /// Pages demoted from the pool to the block tier by writeback.
    pub written_back_pages: u64,
    /// Fault-ins served from the pool.
    pub pool_loads: u64,
    /// Fault-ins that fell through to the block tier.
    pub block_loads: u64,
}

#[derive(Debug)]
struct ZswapInner {
    config: ZswapConfig,
    ram_pages: usize,
    pool: Zpool,
    /// Slot index → cached handle. `None` = not cached (either on
    /// the block tier or unpopulated).
    entries: TcbVec<Option<ZpoolHandle>>,
    /// Cached slots oldest-first; writeback demotes from the front.
    order: TcbDeque<u64>,
    stats: ZswapStats,
}

impl ZswapInner {
    fn pool_limit(&self) -> usize {
        (self.ram_pages / 100) * self.config.max_pool_percent as usize
            + (self.ram_pages % 100) * self.config.max_pool_percent as usize / 100
    }

    fn accept_limit(&self) -> usize {
        let limit = self.pool_limit();
        limit * self.config.accept_threshold_percent as usize / 100
    }

    fn ensure_entry(&mut self, slot: usize) -> Result<(), SwapError> {
        if slot < self.entries.len() {
            return Ok(());
        }
        let want = slot + 1;
        self.entries.resize(want, None);
        Ok(())
    }

    fn cached(&self, slot: u64) -> Option<ZpoolHandle> {
        self.entries.get(slot as usize).copied().flatten()
    }

    fn evict(&mut self, slot: u64) {
        if let Some(entry) = self.entries.get_mut(slot as usize) {
            if let Some(handle) = entry.take() {
                self.pool.free(handle);
                self.stats.pool_pages = self.stats.pool_pages.saturating_sub(1);
                self.order.retain(|&s| s != slot);
            }
        }
    }
}

/// Compressed-cache swap backend fronting a block/file tier.
#[derive(Debug)]
pub struct ZswapBackend<B: SwapBackend> {
    block: B,
    inner: IrqSafeSpinLock<ZswapInner>,
}

impl<B: SwapBackend> ZswapBackend<B> {
    /// Wrap `block` with a pool sized from `ram_pages` and the
    /// default config (20% of RAM).
    pub fn new(block: B, ram_pages: usize) -> Self {
        Self::with_config(block, ram_pages, ZswapConfig::default())
    }

    /// Wrap `block` with an explicit config.
    pub fn with_config(block: B, ram_pages: usize, config: ZswapConfig) -> Self {
        Self {
            block,
            inner: IrqSafeSpinLock::new(ZswapInner {
                config,
                ram_pages,
                pool: Zpool::new(),
                entries: TcbVec::new(),
                order: TcbDeque::new(),
                stats: ZswapStats::default(),
            }),
        }
    }

    /// The wrapped block tier.
    pub fn block(&self) -> &B {
        &self.block
    }

    /// Current config.
    pub fn config(&self) -> ZswapConfig {
        self.inner.lock().config
    }

    /// Counter snapshot.
    pub fn stats(&self) -> ZswapStats {
        let inner = self.inner.lock();
        ZswapStats {
            pool_limit_pages: inner.pool_limit(),
            ..inner.stats
        }
    }

    /// Read a Linux-shaped zswap parameter
    /// (`/sys/module/zswap/parameters/<name>`).
    pub fn sysfs_parameter(&self, name: &str) -> Option<String> {
        let inner = self.inner.lock();
        let value = match name {
            "enabled" => yn(inner.config.enabled),
            "max_pool_percent" => alloc_crate::format!("{}", inner.config.max_pool_percent),
            "accept_threshold_percent" => {
                alloc_crate::format!("{}", inner.config.accept_threshold_percent)
            }
            "compressor" => String::from("lz4"),
            "zpool" => String::from("zsmalloc"),
            "shrinker_enabled" => yn(inner.config.shrinker_enabled),
            "exclusive_loads" => yn(inner.config.exclusive_loads),
            _ => return None,
        };
        Some(value)
    }

    /// Write a Linux-shaped zswap parameter. Unknown names, bad
    /// values, and unsupported compressors are refused, never
    /// silently accepted.
    pub fn set_sysfs_parameter(&self, name: &str, value: &str) -> Result<(), SwapError> {
        let value = value.trim();
        let mut inner = self.inner.lock();
        match name {
            "enabled" => inner.config.enabled = parse_yn(value)?,
            "max_pool_percent" => {
                inner.config.max_pool_percent = parse_percent(value)?;
            }
            "accept_threshold_percent" => {
                inner.config.accept_threshold_percent = parse_percent(value)?;
            }
            "compressor" => {
                if value != "lz4" {
                    return Err(SwapError::InvalidBatch);
                }
            }
            "shrinker_enabled" => inner.config.shrinker_enabled = parse_yn(value)?,
            "exclusive_loads" => inner.config.exclusive_loads = parse_yn(value)?,
            _ => return Err(SwapError::InvalidBatch),
        }
        Ok(())
    }

    /// Bulk-demote up to `max_pages` oldest cached pages to the
    /// block tier (the shrinker path). Slots keep their identity;
    /// only the holding tier changes. Returns pages demoted.
    /// A staging-frame or block-write failure stops the batch with
    /// the remaining pages still cached — never lost.
    pub fn writeback_batch(&self, max_pages: usize) -> usize {
        self.writeback_batch_on(&ReclaimCtx::global(max_pages), max_pages)
    }

    /// [`Self::writeback_batch`], with a node in `ctx` only of pages whose compressed
    /// copy lies there.
    fn writeback_batch_on(&self, ctx: &ReclaimCtx, max_pages: usize) -> usize {
        if max_pages == 0 {
            return 0;
        }
        // The pool lock is held across staging and the block write:
        // these slots are live, and a concurrent discard/fault-in
        // must not race demotion (a discard landing mid-writeback
        // would resurrect the block copy). Batches are bounded, so
        // fault-in stalls are bounded too.
        let mut staged: Vec<(SwapSlot, crate::frame::PhysFrame)> = Vec::new();
        let demoted = {
            let mut inner = self.inner.lock();
            if !inner.config.shrinker_enabled {
                return 0;
            }
            // The place in `order`; before it are pages of other nodes.
            let mut at = 0;
            while staged.len() < max_pages {
                let Some(&slot) = inner.order.get(at) else {
                    break;
                };
                let Some(handle) = inner.cached(slot) else {
                    inner.order.remove(at);
                    continue;
                };
                let copy = inner.pool.block(handle);
                if copy.is_some_and(|copy| !crate::slab::is_on_node(ctx, copy)) {
                    at += 1;
                    continue;
                }
                let Ok(frame) = crate::alloc_frame() else {
                    break;
                };
                // SAFETY: fresh exclusive frame, 4 KiB writable.
                let out =
                    unsafe { &mut *frame.start_address().kernel_mut_ptr::<[u8; ZPAGE_SIZE]>() };
                if inner.pool.load(handle, out).is_err() {
                    crate::free_frame(frame);
                    break;
                }
                inner.order.remove(at);
                staged.push((SwapSlot(slot), frame));
            }
            if staged.is_empty() {
                return 0;
            }
            let slots: Vec<SwapSlot> = staged.iter().map(|(s, _)| *s).collect();
            let pages: Vec<PhysAddr> = staged.iter().map(|(_, f)| f.start_address()).collect();
            let demoted = match write_runs(&self.block, &slots, &pages) {
                Ok(()) => slots.len(),
                Err(_) => 0,
            };
            if demoted > 0 {
                for slot in &slots {
                    if let Some(entry) = inner.entries.get_mut(slot.raw() as usize) {
                        if let Some(handle) = entry.take() {
                            inner.pool.free(handle);
                            inner.stats.pool_pages = inner.stats.pool_pages.saturating_sub(1);
                        }
                    }
                }
                inner.stats.written_back_pages += demoted as u64;
            } else {
                // Block write failed: restore demotion order, pages
                // stay cached.
                for slot in slots.iter().rev() {
                    inner.order.push_front(slot.raw());
                }
            }
            demoted
        };
        for (_, frame) in staged {
            crate::free_frame(frame);
        }
        demoted
    }
}

fn yn(v: bool) -> String {
    String::from(if v { "Y" } else { "N" })
}

fn parse_yn(value: &str) -> Result<bool, SwapError> {
    match value {
        "Y" | "y" | "1" | "true" => Ok(true),
        "N" | "n" | "0" | "false" => Ok(false),
        _ => Err(SwapError::InvalidBatch),
    }
}

fn parse_percent(value: &str) -> Result<u8, SwapError> {
    let n: u32 = value.parse().map_err(|_| SwapError::InvalidBatch)?;
    if n > 100 {
        return Err(SwapError::InvalidBatch);
    }
    Ok(n as u8)
}

/// Write to the block tier grouped into contiguous slot runs, so
/// the underlying backend keeps its documented run interface even
/// when zswap hands it a non-contiguous subset. All-or-nothing is
/// the caller's concern: on error some runs may have landed, which
/// is safe here because the same slot content is rewritten
/// identically on retry and cached copies are only dropped after
/// full success.
fn write_runs<B: SwapBackend>(
    block: &B,
    slots: &[SwapSlot],
    pages: &[PhysAddr],
) -> Result<(), SwapError> {
    debug_assert_eq!(slots.len(), pages.len());
    let mut i = 0;
    while i < slots.len() {
        let mut j = i + 1;
        while j < slots.len() && slots[j].raw() == slots[j - 1].raw() + 1 {
            j += 1;
        }
        block.write_batch(&slots[i..j], &pages[i..j])?;
        i = j;
    }
    Ok(())
}

impl<B: SwapBackend> SwapBackend for ZswapBackend<B> {
    fn name(&self) -> &'static str {
        "zswap"
    }

    fn write_batch(&self, slots: &[SwapSlot], pages: &[PhysAddr]) -> Result<(), SwapError> {
        if slots.len() != pages.len() {
            return Err(SwapError::InvalidBatch);
        }
        // Partition: accept into the pool while under the accept
        // threshold; the rest write through to the block tier.
        let mut direct_slots: Vec<SwapSlot> = Vec::new();
        let mut direct_pages: Vec<PhysAddr> = Vec::new();
        let mut stored: Vec<u64> = Vec::new();
        {
            let mut inner = self.inner.lock();
            let accept = inner.accept_limit();
            for (slot, phys) in slots.iter().zip(pages.iter()) {
                let idx = slot.raw();
                // A rewrite of a cached slot replaces the copy.
                inner.evict(idx);
                let take = inner.config.enabled && inner.stats.pool_pages < accept;
                let mut cached_ok = false;
                if take && inner.ensure_entry(idx as usize).is_ok() {
                    // SAFETY: caller unmapped the frame and holds it
                    // exclusively for the batch, per the trait
                    // contract; 4 KiB readable via the kernel window.
                    let page: &[u8; ZPAGE_SIZE] =
                        unsafe { &*(phys.kernel_ptr::<u8>() as *const [u8; ZPAGE_SIZE]) };
                    if let Ok(handle) = inner.pool.store(page) {
                        inner.entries[idx as usize] = Some(handle);
                        inner.order.push_back(idx);
                        inner.stats.pool_pages += 1;
                        inner.stats.stored_pages += 1;
                        stored.push(idx);
                        cached_ok = true;
                    }
                }
                if !cached_ok {
                    inner.stats.rejected_pages += 1;
                    direct_slots.push(*slot);
                    direct_pages.push(*phys);
                }
            }
        }
        if direct_slots.is_empty() {
            return Ok(());
        }
        // Direct pages must reach the block tier for the batch to
        // succeed; on failure roll back this batch's cached stores
        // so write_batch stays all-or-nothing.
        match write_runs(&self.block, &direct_slots, &direct_pages) {
            Ok(()) => Ok(()),
            Err(e) => {
                let mut inner = self.inner.lock();
                for slot in stored {
                    inner.evict(slot);
                }
                Err(e)
            }
        }
    }

    fn read(&self, slot: SwapSlot, out: &mut [u8; ZPAGE_SIZE]) -> Result<(), SwapError> {
        {
            let mut inner = self.inner.lock();
            if let Some(handle) = inner.cached(slot.raw()) {
                inner
                    .pool
                    .load(handle, out)
                    .map_err(|_| SwapError::SlotNotFound)?;
                inner.stats.pool_loads += 1;
                return Ok(());
            }
        }
        let result = self.block.read(slot, out);
        if result.is_ok() {
            self.inner.lock().stats.block_loads += 1;
        }
        result
    }

    fn discard(&self, slot: SwapSlot) {
        self.inner.lock().evict(slot.raw());
        self.block.discard(slot);
    }

    fn discard_batch(&self, slots: &[SwapSlot]) {
        {
            let mut inner = self.inner.lock();
            for slot in slots {
                inner.evict(slot.raw());
            }
        }
        self.block.discard_batch(slots);
    }

    fn synchronous(&self) -> bool {
        self.block.synchronous()
    }

    fn gives_up_on_load(&self, slot: SwapSlot) -> bool {
        let inner = self.inner.lock();
        inner.config.exclusive_loads && inner.cached(slot.raw()).is_some()
    }

    fn rotational(&self) -> bool {
        self.block.rotational()
    }

    fn discard_range(&self, base: SwapSlot, slots: u64) {
        // Slots nothing uses have no copy in the pool.
        self.block.discard_range(base, slots);
    }

    fn reclaimable_pages(&self) -> usize {
        let inner = self.inner.lock();
        if inner.config.shrinker_enabled {
            inner.stats.pool_pages
        } else {
            0
        }
    }

    fn shrink(&self, ctx: &ReclaimCtx, max_pages: usize) -> usize {
        self.writeback_batch_on(ctx, max_pages)
    }

    fn compactable_pages(&self) -> usize {
        self.inner.lock().pool.pages().compactable() as usize
    }

    fn compact(&self, max_pages: usize) -> usize {
        crate::zspages::compact(|f| f(self.inner.lock().pool.pages()), max_pages as u64) as usize
    }
}

mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// In-memory block tier recording what reached it.
    #[derive(Debug)]
    struct MockBlock {
        pages: IrqSafeSpinLock<Vec<Option<[u8; ZPAGE_SIZE]>>>,
        writes: IrqSafeSpinLock<u64>,
    }

    // NOTE: IrqSafeSpinLock has no Default impl, so MockBlock cannot
    // derive Default; construct the locks explicitly instead.
    impl Default for MockBlock {
        fn default() -> Self {
            Self {
                pages: IrqSafeSpinLock::new(Vec::new()),
                writes: IrqSafeSpinLock::new(0),
            }
        }
    }

    impl SwapBackend for MockBlock {
        fn name(&self) -> &'static str {
            "mock-block"
        }
        fn write_batch(&self, slots: &[SwapSlot], pages: &[PhysAddr]) -> Result<(), SwapError> {
            let mut store = self.pages.lock();
            for (slot, phys) in slots.iter().zip(pages.iter()) {
                // SAFETY: test frames are live and exclusive.
                let page: &[u8; ZPAGE_SIZE] =
                    unsafe { &*(phys.kernel_ptr::<u8>() as *const [u8; ZPAGE_SIZE]) };
                let idx = slot.raw() as usize;
                if idx >= store.len() {
                    store.resize(idx + 1, None);
                }
                store[idx] = Some(*page);
                *self.writes.lock() += 1;
            }
            Ok(())
        }
        fn read(&self, slot: SwapSlot, out: &mut [u8; ZPAGE_SIZE]) -> Result<(), SwapError> {
            let store = self.pages.lock();
            let page = store
                .get(slot.raw() as usize)
                .copied()
                .flatten()
                .ok_or(SwapError::SlotNotFound)?;
            *out = page;
            Ok(())
        }
        fn discard(&self, slot: SwapSlot) {
            let mut store = self.pages.lock();
            if let Some(entry) = store.get_mut(slot.raw() as usize) {
                *entry = None;
            }
        }
    }

    fn frames(n: usize) -> Option<Vec<crate::frame::PhysFrame>> {
        let mut out = Vec::new();
        for i in 0..n {
            match crate::alloc_frame() {
                Ok(f) => {
                    // SAFETY: fresh exclusive frame.
                    unsafe {
                        core::ptr::write_bytes(
                            f.start_address().kernel_mut_ptr::<u8>(),
                            (i as u8) + 1,
                            ZPAGE_SIZE,
                        );
                    }
                    out.push(f);
                }
                Err(_) => {
                    for f in out {
                        crate::free_frame(f);
                    }
                    return None;
                }
            }
        }
        Some(out)
    }

    fn smoke_zswap_first_writeback() -> TestResult {
        // Pool cap: 20% of 20 RAM pages = 4; accept threshold 90%
        // of 4 = 3, so of 5 written pages 3 cache, 2 write through.
        let backend = ZswapBackend::new(MockBlock::default(), 20);
        let Some(frames) = frames(5) else {
            return TestResult::Skip("frame allocator not initialised");
        };
        let slots: Vec<SwapSlot> = (0..5u64).map(SwapSlot).collect();
        let phys: Vec<PhysAddr> = frames.iter().map(|f| f.start_address()).collect();
        let result = (|| {
            if backend.write_batch(&slots, &phys).is_err() {
                return TestResult::Fail("zswap write_batch failed");
            }
            let stats = backend.stats();
            if stats.pool_pages != 3 || stats.rejected_pages != 2 {
                return TestResult::Fail("accept threshold partition wrong");
            }
            if *backend.block().writes.lock() != 2 {
                return TestResult::Fail("write-through count wrong");
            }
            // Single-page fault-in from the pool (slot 0, byte 1).
            let mut out = [0u8; ZPAGE_SIZE];
            if backend.read(slots[0], &mut out).is_err() || out.iter().any(|&b| b != 1) {
                return TestResult::Fail("pool fault-in wrong");
            }
            // The copy stays until its slot is freed: after a fork another
            // address space may still read it.
            if backend.stats().pool_pages != 3 {
                return TestResult::Fail("a load evicted the cached copy");
            }
            backend.discard(slots[0]);
            if backend.stats().pool_pages != 2 {
                return TestResult::Fail("freeing a slot kept its cached copy");
            }
            // Bulk demote the remaining cached pages to the block
            // tier; slot identity unchanged.
            if backend.writeback_batch(16) != 2 {
                return TestResult::Fail("writeback demoted wrong count");
            }
            if backend.stats().pool_pages != 0 {
                return TestResult::Fail("pool not drained by writeback");
            }
            // Fault-in now falls through to the block tier (slot 1,
            // byte 2; slot 4 was written through, byte 5).
            if backend.read(slots[1], &mut out).is_err() || out.iter().any(|&b| b != 2) {
                return TestResult::Fail("block fault-in after writeback wrong");
            }
            if backend.read(slots[4], &mut out).is_err() || out.iter().any(|&b| b != 5) {
                return TestResult::Fail("write-through fault-in wrong");
            }
            backend.discard_batch(&slots);
            if backend.read(slots[1], &mut out).is_ok() {
                return TestResult::Fail("read succeeded after discard");
            }
            TestResult::Pass
        })();
        for f in frames {
            crate::free_frame(f);
        }
        result
    }
    kernel_test_in!("memory/swap", smoke_zswap_first_writeback);

    fn smoke_zswap_sysfs_parameters() -> TestResult {
        let backend = ZswapBackend::new(MockBlock::default(), 1000);
        if backend.sysfs_parameter("enabled").as_deref() != Some("Y")
            || backend.sysfs_parameter("max_pool_percent").as_deref() != Some("20")
            || backend
                .sysfs_parameter("accept_threshold_percent")
                .as_deref()
                != Some("90")
            || backend.sysfs_parameter("compressor").as_deref() != Some("lz4")
        {
            return TestResult::Fail("zswap parameter defaults wrong");
        }
        if backend.set_sysfs_parameter("enabled", "N").is_err()
            || backend.config().enabled
            || backend
                .set_sysfs_parameter("max_pool_percent", "50")
                .is_err()
            || backend.stats().pool_limit_pages != 500
        {
            return TestResult::Fail("zswap parameter write wrong");
        }
        if backend.set_sysfs_parameter("compressor", "zstd").is_ok()
            || backend
                .set_sysfs_parameter("max_pool_percent", "101")
                .is_ok()
            || backend.set_sysfs_parameter("nope", "1").is_ok()
        {
            return TestResult::Fail("zswap accepted a bad parameter");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/swap", smoke_zswap_sysfs_parameters);

    fn smoke_zswap_shrinker_seam() -> TestResult {
        // Linux zswap shrinker: count = pool pages, scan demotes to the
        // block tier; shrinker_enabled=N reports nothing reclaimable.
        let backend = ZswapBackend::new(MockBlock::default(), 1000);
        let Some(frames) = frames(4) else {
            return TestResult::Skip("frame allocator not initialised");
        };
        let slots: Vec<SwapSlot> = (0..4u64).map(SwapSlot).collect();
        let phys: Vec<PhysAddr> = frames.iter().map(|f| f.start_address()).collect();
        let result = (|| {
            if backend.write_batch(&slots, &phys).is_err() {
                return TestResult::Fail("zswap write_batch failed");
            }
            if backend.reclaimable_pages() != 4 {
                return TestResult::Fail("shrinker count is not the pool size");
            }
            if backend.shrink(&ReclaimCtx::global(3), 3) != 3 || backend.reclaimable_pages() != 1 {
                return TestResult::Fail("shrinker scan did not demote 3");
            }
            if backend
                .set_sysfs_parameter("shrinker_enabled", "N")
                .is_err()
                || backend.reclaimable_pages() != 0
                || backend.shrink(&ReclaimCtx::global(1), 1) != 0
            {
                return TestResult::Fail("shrinker_enabled=N must disable the shrinker");
            }
            TestResult::Pass
        })();
        for f in frames {
            crate::free_frame(f);
        }
        result
    }
    kernel_test_in!("memory/swap", smoke_zswap_shrinker_seam);
}
