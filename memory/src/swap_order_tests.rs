// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Swap-out goes in Linux's order and through the swap cache: `mm/vmscan.c`
//! `shrink_folio_list` (`try_to_unmap`, `try_to_unmap_flush_dirty`, `pageout`,
//! `__remove_mapping`), `mm/rmap.c` `try_to_unmap_one`, `mm/memory.c`
//! `do_swap_page` and `mm/swap_state.c`, v7.1-rc5.
//!
//! Every leaf of a page becomes a swap entry, through the reverse map for the
//! other processes that map it, and every CPU's translation goes before the
//! page is written. Until it is written and nobody maps it the page stays in
//! the swap cache: a fault takes it from there without a read, a store that
//! raced the unmap is in the copy that is written, and a failed write keeps the
//! page. Nothing that unmaps, protects, locks or forks a range waits for any of
//! it. A kernel-test seam (`swap::__test_after_swap_commit`) runs between the
//! unmap and the write; a wrapping backend runs hooks after its write and read.
//!
//! The fixtures are inactive address spaces, so a store "through a stale
//! translation" is modelled as a store to the frame's kernel alias after the
//! leaf has been replaced: any CPU store that raced the unmap lands in the
//! frame exactly like that before the shootdown completes.

#![cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use crate::address_space::{AddressSpace, Region, RegionPerms, RemoteAccess, RemoteBuf};
use crate::migrate::AddressSpaceResolver;
#[cfg(target_arch = "aarch64")]
use crate::paging::PtFlags;
use crate::paging::{flags_at, translate};
use crate::swap::{SwapBackend, SwapError, SwapSlot};
use crate::zpool::ZPAGE_SIZE;
use crate::{PhysAddr, VirtAddr, ZramBackend};

const PAGE: u64 = 0x1000;
const RW: RegionPerms = RegionPerms(RegionPerms::READ.0 | RegionPerms::WRITE.0);

fn va(base: u64, page: u64) -> VirtAddr {
    VirtAddr::new(base + page * PAGE)
}

/// Fresh frames filled with `patterns`, mapped READ|WRITE private at `base` in
/// a fresh inactive user address space.
fn filled_space(
    base: u64,
    patterns: &[u8],
) -> Result<(Arc<AddressSpace>, Vec<PhysAddr>), TestResult> {
    let mut frames = Vec::new();
    for &pattern in patterns {
        let phys = crate::alloc_frame()
            .map_err(|_| TestResult::Skip("frame allocator drained"))?
            .start_address();
        fill(phys, pattern);
        frames.push(phys);
    }
    // SAFETY: paging and the frame allocator are live in the kernel suite.
    let space = unsafe { AddressSpace::new_for_user() }
        .map_err(|_| TestResult::Skip("new_for_user unavailable"))?;
    space
        .map_region(Region {
            base: VirtAddr::new(base),
            len: frames.len() as u64 * PAGE,
            perms: RW,
            phys: frames.clone().into(),
        })
        .map_err(|_| TestResult::Fail("fixture mapping"))?;
    // SAFETY: the inactive root is live and owns the region just mapped.
    unsafe { space.materialize() }.map_err(|_| TestResult::Fail("materialize"))?;
    Ok((Arc::new(space), frames))
}

/// Store `byte` over a whole frame through its kernel alias.
fn fill(phys: PhysAddr, byte: u8) {
    // SAFETY: the callers' frames stay allocated for the store (a fresh fixture
    // frame, or one that the swap cache or a mapping still has); no Rust
    // reference is formed over them.
    unsafe { core::ptr::write_bytes(phys.kernel_mut_ptr::<u8>(), byte, PAGE as usize) };
}

/// Every byte of the page the mapping at `at` shows equals `byte`.
fn shows(space: &AddressSpace, at: VirtAddr, byte: u8) -> bool {
    let mut page = [0u8; PAGE as usize];
    space.copy_user_bytes_nofault(at, &mut page) == page.len() && page.iter().all(|b| *b == byte)
}

fn backing(space: &AddressSpace, base: u64) -> Vec<PhysAddr> {
    space
        .regions_snapshot()
        .into_iter()
        .find(|region| region.base.as_u64() == base)
        .map(|region| region.phys.iter().copied().collect())
        .unwrap_or_default()
}

/// The frame the leaf at `at` maps, if it maps one.
fn mapped(space: &AddressSpace, at: VirtAddr) -> Option<PhysAddr> {
    // SAFETY: the fixture's live inactive root.
    unsafe { translate(space.root, at) }
}

/// The leaf at `at` no longer maps a frame (it is a swap entry, or empty).
fn unmapped(space: &AddressSpace, at: VirtAddr) -> bool {
    mapped(space, at).is_none()
}

/// Whether the leaf at `at` lets a store through; `None` without a leaf.
fn writable(space: &AddressSpace, at: VirtAddr) -> Option<bool> {
    // SAFETY: the fixture's live inactive root.
    let flags = unsafe { flags_at(space.root, at) }?;
    #[cfg(target_arch = "x86_64")]
    let store = flags.writable();
    #[cfg(target_arch = "aarch64")]
    let store = !flags.contains(PtFlags::AP_RO_EL1);
    Some(store)
}

/// Fault the page at `at` in for a load, as the hardware fault path does.
fn load(space: &AddressSpace, at: VirtAddr) -> bool {
    // SAFETY: the fixture's live root; nobody runs in it.
    unsafe { space.demand_alloc_page(at) }.is_ok()
}

/// Fault every page of the fixture back in.
fn fault_all(space: &AddressSpace, base: u64, pages: u64) -> bool {
    (0..pages).all(|page| load(space, va(base, page)))
}

/// Slots in use, whether their page is in memory too or not.
fn resident() -> u64 {
    crate::swap_stats().resident
}

fn cached() -> u64 {
    crate::swap_stats().cached
}

fn pages_in() -> u64 {
    crate::swap_stats().pages_in
}

fn swap_ready() -> Result<(), TestResult> {
    if resident() != 0 {
        return Err(TestResult::Skip("another swap lifecycle is active"));
    }
    crate::install_swap_backend(ZramBackend::new());
    Ok(())
}

fn swap_out(space: &AddressSpace, base: u64, pages: usize) -> Result<usize, SwapError> {
    // SAFETY: the fixture's live root and private run.
    unsafe { space.swap_out_private_batch(VirtAddr::new(base), pages) }
}

fn cleanup(space: &AddressSpace, base: u64) -> TestResult {
    let unmapped = space.unmap_region(VirtAddr::new(base)).is_ok();
    crate::install_swap_backend(ZramBackend::new());
    if !unmapped || resident() != 0 || cached() != 0 {
        return TestResult::Fail("cleanup left swap slots");
    }
    TestResult::Pass
}

fn fork(space: &AddressSpace) -> Result<Arc<AddressSpace>, TestResult> {
    // SAFETY: fork's contract; nobody runs in the fixture.
    unsafe { space.clone_for_fork() }
        .map(Arc::new)
        .map_err(|_| TestResult::Fail("fork"))
}

// ── Hooks ──────────────────────────────────────────────────────────────

/// The address space, region base and frames a hook acts on. The frames are a
/// fixed array: `race()` clones this under an IRQ-masked lock, where the heap
/// must not be used.
#[derive(Clone)]
struct Race {
    space: Arc<AddressSpace>,
    base: u64,
    frames: [PhysAddr; 4],
}

static RACE: IrqSafeSpinLock<Option<Race>> = IrqSafeSpinLock::new(None);
/// How often a hook ran, and its first failed check, if any.
static HOOK_RAN: AtomicUsize = AtomicUsize::new(0);
static HOOK_FAILURE: IrqSafeSpinLock<Option<&'static str>> = IrqSafeSpinLock::new(None);
/// `pages_in` when the hook was armed.
static PAGES_IN_BEFORE: AtomicU64 = AtomicU64::new(0);

fn arm(space: &Arc<AddressSpace>, base: u64, frames: &[PhysAddr]) {
    HOOK_RAN.store(0, Ordering::SeqCst);
    *HOOK_FAILURE.lock() = None;
    PAGES_IN_BEFORE.store(pages_in(), Ordering::SeqCst);
    let mut fixed = [PhysAddr::new(0); 4];
    for (slot, phys) in fixed.iter_mut().zip(frames) {
        *slot = *phys;
    }
    let race = Race {
        space: space.clone(),
        base,
        frames: fixed,
    };
    *RACE.lock() = Some(race);
}

/// The armed fixture, cloned out so no static lock is held while the hook
/// calls into the address space.
fn race() -> Option<Race> {
    let race = RACE.lock().clone();
    if race.is_some() {
        HOOK_RAN.fetch_add(1, Ordering::SeqCst);
    }
    race
}

fn hook_fail(why: &'static str) {
    let mut failure = HOOK_FAILURE.lock();
    if failure.is_none() {
        *failure = Some(why);
    }
}

/// Disarm and report the hook's verdict.
fn disarm() -> Result<(), TestResult> {
    crate::swap::__test_after_swap_commit(None);
    *AFTER_WRITE.lock() = None;
    *AFTER_READ.lock() = None;
    let race = RACE.lock().take();
    drop(race);
    if HOOK_RAN.load(Ordering::SeqCst) != 1 {
        return Err(TestResult::Fail("the race hook did not run exactly once"));
    }
    match HOOK_FAILURE.lock().take() {
        Some(why) => Err(TestResult::Fail(why)),
        None => Ok(()),
    }
}

/// A backend whose every write fails, as zram does when its pool is full.
struct FailingBackend;
impl SwapBackend for FailingBackend {
    fn name(&self) -> &'static str {
        "test-failing"
    }
    fn write_batch(&self, _: &[SwapSlot], _: &[PhysAddr]) -> Result<(), SwapError> {
        Err(SwapError::BackendFull)
    }
    fn read(&self, _: SwapSlot, _: &mut [u8; ZPAGE_SIZE]) -> Result<(), SwapError> {
        Err(SwapError::SlotNotFound)
    }
    fn discard(&self, _: SwapSlot) {}
}

/// One-shot hook a [`HookedBackend`] runs once its write succeeded, with no
/// swap lock held, before the swap cache hears of it.
static AFTER_WRITE: IrqSafeSpinLock<Option<fn()>> = IrqSafeSpinLock::new(None);

/// The same for a read, before the fault that reads maps the page.
static AFTER_READ: IrqSafeSpinLock<Option<fn()>> = IrqSafeSpinLock::new(None);

/// zram, plus [`AFTER_WRITE`] and [`AFTER_READ`].
struct HookedBackend(ZramBackend);
impl SwapBackend for HookedBackend {
    fn name(&self) -> &'static str {
        "test-hooked"
    }
    fn write_batch(&self, slots: &[SwapSlot], pages: &[PhysAddr]) -> Result<(), SwapError> {
        self.0.write_batch(slots, pages)?;
        let hook = AFTER_WRITE.lock().take();
        if let Some(hook) = hook {
            hook();
        }
        Ok(())
    }
    fn read(&self, slot: SwapSlot, out: &mut [u8; ZPAGE_SIZE]) -> Result<(), SwapError> {
        self.0.read(slot, out)
    }
    fn read_batch_into(&self, slots: &[SwapSlot], pages: &[PhysAddr]) -> Result<(), SwapError> {
        self.0.read_batch_into(slots, pages)?;
        let hook = AFTER_READ.lock().take();
        if let Some(hook) = hook {
            hook();
        }
        Ok(())
    }
    fn discard(&self, slot: SwapSlot) {
        self.0.discard(slot)
    }
    fn discard_batch(&self, slots: &[SwapSlot]) {
        self.0.discard_batch(slots)
    }
}

/// What a hook forked, for the test to look at.
static CHILD: IrqSafeSpinLock<Option<Arc<AddressSpace>>> = IrqSafeSpinLock::new(None);

fn fork_hook() {
    let Some(race) = race() else {
        return;
    };
    // SAFETY: fork's contract; nobody runs in the fixture.
    match unsafe { race.space.clone_for_fork() } {
        Ok(child) => {
            let child = Arc::new(child);
            *CHILD.lock() = Some(child);
        }
        Err(_) => hook_fail("fork failed while a page was in the swap cache"),
    }
}

fn take_child() -> Option<Arc<AddressSpace>> {
    CHILD.lock().take()
}

// ── A resolver for the reverse map ─────────────────────────────────────

/// The address spaces the reverse map may name in a test, and the resolver
/// that was there before, which answers for every other root.
static SPACES: IrqSafeSpinLock<[Option<Arc<AddressSpace>>; 4]> =
    IrqSafeSpinLock::new([None, None, None, None]);
static PREVIOUS: IrqSafeSpinLock<Option<&'static dyn AddressSpaceResolver>> =
    IrqSafeSpinLock::new(None);

struct TestSpaces;
impl AddressSpaceResolver for TestSpaces {
    fn resolve(&self, root: PhysAddr) -> Option<Arc<AddressSpace>> {
        let found = SPACES
            .lock()
            .iter()
            .flatten()
            .find(|space| space.root == root)
            .cloned();
        found.or_else(|| {
            let previous = *PREVIOUS.lock();
            previous.and_then(|resolver| resolver.resolve(root))
        })
    }
}
static TEST_SPACES: TestSpaces = TestSpaces;

/// Let the reverse map find `spaces` until [`forget_spaces`].
fn resolve_spaces(spaces: &[&Arc<AddressSpace>]) {
    let mut table: [Option<Arc<AddressSpace>>; 4] = [None, None, None, None];
    for (slot, space) in table.iter_mut().zip(spaces) {
        *slot = Some((*space).clone());
    }
    let old = core::mem::replace(&mut *SPACES.lock(), table);
    drop(old);
    let previous = crate::migrate::__swap_resolver_for_test(Some(&TEST_SPACES));
    *PREVIOUS.lock() = previous;
}

fn forget_spaces() {
    let previous = PREVIOUS.lock().take();
    crate::migrate::__swap_resolver_for_test(previous);
    let spaces = core::mem::take(&mut *SPACES.lock());
    drop(spaces);
}

// ── A store that raced the unmap is in the swapped copy ────────────────

/// Runs between the unmap and the write.
fn store_after_unmap() {
    let Some(race) = race() else {
        return;
    };
    if !unmapped(&race.space, va(race.base, 1)) {
        hook_fail("the seam ran before the victim's leaf was replaced");
    }
    // A store through a translation cached before the unmap.
    fill(race.frames[1], 0x99);
}

/// A store that lands in a victim after its leaf became a swap entry, before
/// the shootdown retired the storing CPU's translation, is in the swapped copy:
/// the page is written after the shootdown, not before the unmap.
fn smoke_swap_out_store_racing_unmap_lands_in_swapped_copy() -> TestResult {
    const BASE: u64 = 0x0000_0080_3100_0000;
    if let Err(result) = swap_ready() {
        return result;
    }
    let (space, frames) = match filled_space(BASE, &[0x61, 0x62]) {
        Ok(fixture) => fixture,
        Err(result) => return result,
    };
    arm(&space, BASE, &frames);
    crate::swap::__test_after_swap_commit(Some(store_after_unmap));
    let swapped = swap_out(&space, BASE, 2);
    if let Err(result) = disarm() {
        return result;
    }
    if swapped != Ok(2) || cached() != 0 {
        return TestResult::Fail("the batch did not write and free both pages");
    }
    if backing(&space, BASE).iter().any(|phys| phys.raw() != 0) {
        return TestResult::Fail("a swapped page kept its backing");
    }
    if !fault_all(&space, BASE, 2) || pages_in() < PAGES_IN_BEFORE.load(Ordering::SeqCst) + 2 {
        return TestResult::Fail("the pages were not read back");
    }
    if !shows(&space, va(BASE, 0), 0x61) {
        return TestResult::Fail("the untouched page changed");
    }
    if !shows(&space, va(BASE, 1), 0x99) {
        return TestResult::Fail("the store that raced the unmap was lost");
    }
    cleanup(&space, BASE)
}
kernel_test_in!(
    "memory/swap",
    smoke_swap_out_store_racing_unmap_lands_in_swapped_copy
);

// ── A fault before the write takes the page from the swap cache ────────

/// Runs between the unmap and the write.
fn fault_before_write() {
    let Some(race) = race() else {
        return;
    };
    let at = va(race.base, 0);
    if !load(&race.space, at) {
        hook_fail("a fault on a page in the swap cache failed");
    }
    if mapped(&race.space, at) != Some(race.frames[0])
        || backing(&race.space, race.base).first() != Some(&race.frames[0])
    {
        hook_fail("the fault did not map the frame that the swap cache has");
    }
    if pages_in() != PAGES_IN_BEFORE.load(Ordering::SeqCst) {
        hook_fail("a fault on a page in the swap cache read its slot");
    }
    // A remote read sees the page as it is.
    let mut word = [0u8; 8];
    // SAFETY: the fixture's live address space.
    let read = unsafe {
        race.space.access_remote(
            va(race.base, 1).as_u64(),
            RemoteBuf::Read(&mut word),
            RemoteAccess {
                write: false,
                force: false,
                expand_stack: None,
            },
        )
    };
    if read != word.len() || word != [0x72; 8] {
        hook_fail("a remote read of a page in the swap cache saw the wrong bytes");
    }
}

/// `do_swap_page` finds a page whose write has not begun in the swap cache and
/// maps that frame, without a read: the fault neither waits nor fails, and the
/// page, mapped again, is not written (`folio_mapped` in `shrink_folio_list`).
/// Its slot goes with its last swap entry. A remote read maps the other page
/// back the same way.
fn smoke_swap_out_fault_before_write_takes_the_cached_page() -> TestResult {
    const BASE: u64 = 0x0000_0080_3120_0000;
    if let Err(result) = swap_ready() {
        return result;
    }
    let (space, frames) = match filled_space(BASE, &[0x71, 0x72]) {
        Ok(fixture) => fixture,
        Err(result) => return result,
    };
    arm(&space, BASE, &frames);
    crate::swap::__test_after_swap_commit(Some(fault_before_write));
    let swapped = swap_out(&space, BASE, 2);
    if let Err(result) = disarm() {
        return result;
    }
    if swapped != Ok(0) || resident() != 0 || cached() != 0 {
        return TestResult::Fail("a page that was mapped again was written, or kept its slot");
    }
    if backing(&space, BASE) != frames
        || !shows(&space, va(BASE, 0), 0x71)
        || !shows(&space, va(BASE, 1), 0x72)
    {
        return TestResult::Fail("a page that was mapped again lost its frame or bytes");
    }
    if pages_in() != PAGES_IN_BEFORE.load(Ordering::SeqCst) {
        return TestResult::Fail("a page was read from swap");
    }
    cleanup(&space, BASE)
}
kernel_test_in!(
    "memory/swap",
    smoke_swap_out_fault_before_write_takes_the_cached_page
);

// ── A fault during the write maps the page read-only ───────────────────

/// Runs while the page is being written.
fn fault_during_write() {
    let Some(race) = race() else {
        return;
    };
    let at = va(race.base, 0);
    if !load(&race.space, at) || mapped(&race.space, at) != Some(race.frames[0]) {
        hook_fail("a fault during the write did not map the page from the swap cache");
    }
    if writable(&race.space, at) != Some(false) {
        hook_fail("a page that is being written was mapped writable");
    }
    if pages_in() != PAGES_IN_BEFORE.load(Ordering::SeqCst) {
        hook_fail("a fault during the write read the slot");
    }
}

/// A page that is being written cannot change under the write (zram's stable
/// writes: `do_swap_page` does not map it exclusive while
/// `folio_test_writeback`), so a fault maps it read-only. Once the write is
/// over the swap cache lets go of it, and the store that follows reuses the
/// frame (`wp_can_reuse_anon_folio`).
fn smoke_swap_out_fault_during_write_maps_read_only() -> TestResult {
    const BASE: u64 = 0x0000_0080_3140_0000;
    if let Err(result) = swap_ready() {
        return result;
    }
    let (space, frames) = match filled_space(BASE, &[0x81, 0x82]) {
        Ok(fixture) => fixture,
        Err(result) => return result,
    };
    crate::install_swap_backend(HookedBackend(ZramBackend::new()));
    arm(&space, BASE, &frames);
    *AFTER_WRITE.lock() = Some(fault_during_write);
    let swapped = swap_out(&space, BASE, 2);
    if let Err(result) = disarm() {
        return result;
    }
    if swapped != Ok(1) || resident() != 1 || cached() != 0 {
        return TestResult::Fail("the mapped page was freed, or kept its slot");
    }
    if crate::frame::cow::count(frames[0]) > 1 {
        return TestResult::Fail("the swap cache kept its reference after the write");
    }
    // SAFETY: the fixture's live root; the write fault path.
    if !unsafe { space.resolve_write_fault(va(BASE, 0)) }
        || writable(&space, va(BASE, 0)) != Some(true)
        || backing(&space, BASE)[0] != frames[0]
        || !shows(&space, va(BASE, 0), 0x81)
    {
        return TestResult::Fail("a store to the page did not reuse its frame");
    }
    if !load(&space, va(BASE, 1)) || !shows(&space, va(BASE, 1), 0x82) {
        return TestResult::Fail("the written page did not come back");
    }
    cleanup(&space, BASE)
}
kernel_test_in!(
    "memory/swap",
    smoke_swap_out_fault_during_write_maps_read_only
);

// ── A failed write keeps the pages in the swap cache ───────────────────

/// A write that fails leaves the pages in the swap cache, dirty, with their
/// swap entries (`pageout` failing keeps the folio, as `swap_writeout`
/// redirties it): no frame is freed, the store that raced the unmap is kept,
/// and a fault maps each page back without a read.
fn smoke_swap_out_write_failure_keeps_pages_cached() -> TestResult {
    const BASE: u64 = 0x0000_0080_3160_0000;
    if let Err(result) = swap_ready() {
        return result;
    }
    let (space, frames) = match filled_space(BASE, &[0x91, 0x92]) {
        Ok(fixture) => fixture,
        Err(result) => return result,
    };
    crate::install_swap_backend(FailingBackend);
    arm(&space, BASE, &frames);
    crate::swap::__test_after_swap_commit(Some(store_after_unmap));
    let swapped = swap_out(&space, BASE, 2);
    if let Err(result) = disarm() {
        return result;
    }
    if swapped != Err(SwapError::BackendFull) {
        return TestResult::Fail("the failed write was not reported");
    }
    if resident() != 2 || cached() != 2 {
        return TestResult::Fail("the pages left the swap cache");
    }
    if (0..2).any(|page| !unmapped(&space, va(BASE, page))) {
        return TestResult::Fail("a leaf came back without a fault");
    }
    // Nothing leaves the cache while the backend fails.
    if crate::shrink_swap_cache(2) != 0 || cached() != 2 {
        return TestResult::Fail("a page left the swap cache without its write");
    }
    if !fault_all(&space, BASE, 2) || pages_in() != PAGES_IN_BEFORE.load(Ordering::SeqCst) {
        return TestResult::Fail("the pages were not mapped back from the swap cache");
    }
    if backing(&space, BASE) != frames
        || !shows(&space, va(BASE, 0), 0x91)
        || !shows(&space, va(BASE, 1), 0x99)
    {
        return TestResult::Fail("a page lost its frame or the store that raced the unmap");
    }
    cleanup(&space, BASE)
}
kernel_test_in!(
    "memory/swap",
    smoke_swap_out_write_failure_keeps_pages_cached
);

/// A page whose write failed is written by the next pass over the swap cache,
/// once the backend takes it, and freed then.
fn smoke_swap_cache_shrink_writes_a_page_whose_write_failed() -> TestResult {
    const BASE: u64 = 0x0000_0080_3170_0000;
    if let Err(result) = swap_ready() {
        return result;
    }
    let (space, _) = match filled_space(BASE, &[0x93]) {
        Ok(fixture) => fixture,
        Err(result) => return result,
    };
    crate::install_swap_backend(FailingBackend);
    if swap_out(&space, BASE, 1) != Err(SwapError::BackendFull) {
        return TestResult::Fail("the failed write was not reported");
    }
    // The area stays, with the page in it; only its backend changes.
    crate::swap::__replace_backend_for_test(0, Arc::new(ZramBackend::new()));
    if crate::shrink_swap_cache(1) != 1 || cached() != 0 || resident() != 1 {
        return TestResult::Fail("the page was not written and freed");
    }
    let before = pages_in();
    if !load(&space, VirtAddr::new(BASE)) || pages_in() != before + 1 {
        return TestResult::Fail("the page was not read from its slot");
    }
    if !shows(&space, VirtAddr::new(BASE), 0x93) {
        return TestResult::Fail("the written copy is wrong");
    }
    cleanup(&space, BASE)
}
kernel_test_in!(
    "memory/swap",
    smoke_swap_cache_shrink_writes_a_page_whose_write_failed
);

// ── munmap, mprotect, mlock and MADV_DONTNEED do not wait ──────────────

/// Runs between the unmap and the write: each of the four pages meets one.
fn ranges_during_swap() {
    let Some(race) = race() else {
        return;
    };
    let (space, base) = (&race.space, race.base);
    if space
        .change_perms_range(va(base, 0), PAGE, RegionPerms::READ)
        .is_err()
    {
        hook_fail("mprotect of a page in the swap cache failed");
    }
    if space.mlock_range(va(base, 1), PAGE).is_err() {
        hook_fail("mlock of a page in the swap cache failed");
    }
    if mapped(space, va(base, 1)) != Some(race.frames[1]) {
        hook_fail("mlock did not map the page from the swap cache");
    }
    if space.madvise_dontneed(va(base, 2), PAGE).is_err() {
        hook_fail("MADV_DONTNEED of a page in the swap cache failed");
    }
    if space.punch_fixed(va(base, 3), PAGE).is_err() {
        hook_fail("munmap of a page in the swap cache failed");
    }
}

/// Nothing that changes a range waits for its pages to reach swap, or fails
/// because they are on their way (`zap_nonpresent_ptes`, `change_pte_range`
/// and `populate_vma_page_range` all take swap entries as they come). The page
/// that was protected is written and comes back read-only, the locked one
/// stays, and the two that went give their slots up.
fn smoke_swap_out_lets_unmap_protect_lock_and_drop_pass() -> TestResult {
    const BASE: u64 = 0x0000_0080_3180_0000;
    if let Err(result) = swap_ready() {
        return result;
    }
    let (space, frames) = match filled_space(BASE, &[0xa1, 0xa2, 0xa3, 0xa4]) {
        Ok(fixture) => fixture,
        Err(result) => return result,
    };
    arm(&space, BASE, &frames);
    crate::swap::__test_after_swap_commit(Some(ranges_during_swap));
    let swapped = swap_out(&space, BASE, 4);
    if let Err(result) = disarm() {
        return result;
    }
    // Only the protected page was written.
    if swapped != Ok(1) || resident() != 1 || cached() != 0 {
        return TestResult::Fail("the batch kept a slot or a frame it had to give up");
    }
    if !load(&space, va(BASE, 0))
        || !shows(&space, va(BASE, 0), 0xa1)
        || writable(&space, va(BASE, 0)) != Some(false)
    {
        return TestResult::Fail("the protected page did not come back read-only");
    }
    if backing(&space, BASE + PAGE).first() != Some(&frames[1]) || !shows(&space, va(BASE, 1), 0xa2)
    {
        return TestResult::Fail("the locked page lost its frame");
    }
    if !load(&space, va(BASE, 2)) || !shows(&space, va(BASE, 2), 0) {
        return TestResult::Fail("MADV_DONTNEED kept the page");
    }
    if load(&space, va(BASE, 3)) {
        return TestResult::Fail("munmap left the page mapped");
    }
    let unmapped = space.punch_fixed(VirtAddr::new(BASE), 4 * PAGE).is_ok();
    if !unmapped || resident() != 0 {
        return TestResult::Fail("cleanup left swap slots");
    }
    TestResult::Pass
}
kernel_test_in!(
    "memory/swap",
    smoke_swap_out_lets_unmap_protect_lock_and_drop_pass
);

// ── Pages that fork shares ─────────────────────────────────────────────

/// `try_to_unmap` takes every mapping of a page that fork shares, through the
/// reverse map, and the frame goes once the last one is gone. Both processes
/// read it back from the one slot into one frame (`swap_cache_get_folio`), and
/// a store copies it as for any page that fork shares.
fn smoke_swap_out_fork_shared_page_leaves_every_mapping() -> TestResult {
    const BASE: u64 = 0x0000_0080_31a0_0000;
    if let Err(result) = swap_ready() {
        return result;
    }
    let (space, frames) = match filled_space(BASE, &[0xb1, 0xb2]) {
        Ok(fixture) => fixture,
        Err(result) => return result,
    };
    let child = match fork(&space) {
        Ok(child) => child,
        Err(result) => return result,
    };
    // The child maps both pages, as a fork child does once it touches them.
    if !fault_all(&child, BASE, 2) || frames.iter().any(|&f| crate::rmap::owner_count(f) != 2) {
        return TestResult::Fail("the child did not map the pages it shares");
    }
    resolve_spaces(&[&space, &child]);
    let result = (|| {
        if swap_out(&space, BASE, 2) != Ok(2) {
            return Err("a shared page did not leave both processes");
        }
        if (0..2).any(|page| !unmapped(&child, va(BASE, page)))
            || backing(&child, BASE).iter().any(|phys| phys.raw() != 0)
            || resident() != 2
        {
            return Err("the child kept a page, or the page took a second slot");
        }
        let before = pages_in();
        if !load(&child, va(BASE, 0)) || !load(&space, va(BASE, 0)) || pages_in() != before + 1 {
            return Err("the two did not share one read of the page");
        }
        let child_frame = backing(&child, BASE)[0];
        if backing(&space, BASE)[0] != child_frame || writable(&space, va(BASE, 0)) != Some(false) {
            return Err("the page that came back is not shared read-only");
        }
        if resident() != 1 {
            return Err("the slot outlived its last swap entry");
        }
        // SAFETY: the fixture's live root; the write fault path.
        if !unsafe { space.resolve_write_fault(va(BASE, 0)) } {
            return Err("a store to the shared page failed");
        }
        let copy = backing(&space, BASE)[0];
        if copy == child_frame {
            return Err("a store to the shared page did not copy it");
        }
        fill(copy, 0x55);
        if !shows(&child, va(BASE, 0), 0xb1) || !shows(&space, va(BASE, 0), 0x55) {
            return Err("a store to the shared page reached the child");
        }
        if !fault_all(&child, BASE, 2) || !shows(&child, va(BASE, 1), 0xb2) {
            return Err("the child lost its page");
        }
        Ok(())
    })();
    forget_spaces();
    drop(child);
    match result {
        Ok(()) => cleanup(&space, BASE),
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!(
    "memory/swap",
    smoke_swap_out_fork_shared_page_leaves_every_mapping
);

/// A fork between the unmap and the write copies the swap entries
/// (`copy_nonpresent_pte`), so the slots have two owners. The pages are
/// written all the same, and each process reads them back.
fn smoke_swap_out_fork_during_write_shares_the_slots() -> TestResult {
    const BASE: u64 = 0x0000_0080_31c0_0000;
    if let Err(result) = swap_ready() {
        return result;
    }
    let (space, frames) = match filled_space(BASE, &[0xc1, 0xc2]) {
        Ok(fixture) => fixture,
        Err(result) => return result,
    };
    arm(&space, BASE, &frames);
    crate::swap::__test_after_swap_commit(Some(fork_hook));
    let swapped = swap_out(&space, BASE, 2);
    let hook = disarm();
    let Some(child) = take_child() else {
        return TestResult::Fail("no child");
    };
    if let Err(result) = hook {
        return result;
    }
    if swapped != Ok(2) || resident() != 2 {
        return TestResult::Fail("the pages that fork shared were not written");
    }
    for process in [&space, &child] {
        if !fault_all(process, BASE, 2)
            || !shows(process, va(BASE, 0), 0xc1)
            || !shows(process, va(BASE, 1), 0xc2)
        {
            return TestResult::Fail("a process lost a page");
        }
    }
    if resident() != 0 || backing(&space, BASE) != backing(&child, BASE) {
        return TestResult::Fail("the two did not read one copy of each page");
    }
    drop(child);
    cleanup(&space, BASE)
}
kernel_test_in!(
    "memory/swap",
    smoke_swap_out_fork_during_write_shares_the_slots
);

/// A fork while a page is read from swap copies its swap entry, and the child
/// then finds the page in the swap cache.
fn smoke_swap_in_lets_fork_pass() -> TestResult {
    const BASE: u64 = 0x0000_0080_31d0_0000;
    if let Err(result) = swap_ready() {
        return result;
    }
    let (space, frames) = match filled_space(BASE, &[0xd1]) {
        Ok(fixture) => fixture,
        Err(result) => return result,
    };
    crate::install_swap_backend(HookedBackend(ZramBackend::new()));
    if swap_out(&space, BASE, 1) != Ok(1) {
        return TestResult::Fail("swap-out");
    }
    arm(&space, BASE, &frames);
    *AFTER_READ.lock() = Some(fork_hook);
    let faulted = load(&space, VirtAddr::new(BASE));
    let hook = disarm();
    let Some(child) = take_child() else {
        return TestResult::Fail("no child");
    };
    if let Err(result) = hook {
        return result;
    }
    if !faulted || !shows(&space, VirtAddr::new(BASE), 0xd1) || resident() != 1 {
        return TestResult::Fail("the read did not finish, or took the child's slot");
    }
    let before = pages_in();
    if !load(&child, VirtAddr::new(BASE))
        || pages_in() != before
        || !shows(&child, VirtAddr::new(BASE), 0xd1)
        || backing(&child, BASE) != backing(&space, BASE)
        || resident() != 0
    {
        return TestResult::Fail("the child did not find the page in the swap cache");
    }
    for process in [&space, &child] {
        if writable(process, VirtAddr::new(BASE)) != Some(false) {
            return TestResult::Fail("a page that two processes map is writable");
        }
    }
    drop(child);
    cleanup(&space, BASE)
}
kernel_test_in!("memory/swap", smoke_swap_in_lets_fork_pass);

// ── munmap and mremap while a page is read ─────────────────────────────

/// How far from its old place [`move_hook`] puts the region.
const MOVED: u64 = 0x10_0000;

/// `munmap` of the first page, `mremap` of the other two, and a new mapping
/// where they were, with a page in it.
fn move_hook() {
    let Some(race) = race() else {
        return;
    };
    let (space, base) = (&race.space, race.base);
    if space.punch_fixed(va(base, 0), PAGE).is_err() {
        hook_fail("munmap of a part failed during a read");
    }
    let to = va(base + MOVED, 1);
    // SAFETY: the fixture's live root; the destination is free.
    if unsafe { space.relocate_region(va(base, 1), 2 * PAGE, to, 2 * PAGE) }.is_err() {
        hook_fail("mremap failed during a read");
    }
    let fresh = Region {
        base: VirtAddr::new(base),
        len: 3 * PAGE,
        perms: RW,
        phys: alloc::vec![PhysAddr::new(0); 3].into(),
    };
    if space.map_region(fresh).is_err() {
        hook_fail("the old place is not free");
    }
    if !load(space, va(base, 1)) {
        hook_fail("the old place cannot be mapped again");
    }
}

/// munmap and mremap do not wait for a read either. The fault that read finds
/// its swap entry gone and maps nothing; the page of the entry that munmap
/// took leaves the swap cache with its slot, and the two that moved stay
/// there, read ahead, to be mapped at their new place without a read.
fn smoke_swap_in_lets_munmap_and_mremap_pass() -> TestResult {
    const BASE: u64 = 0x0000_0080_3200_0000;
    if let Err(result) = swap_ready() {
        return result;
    }
    let (space, frames) = match filled_space(BASE, &[0xe1, 0xe2, 0xe3]) {
        Ok(fixture) => fixture,
        Err(result) => return result,
    };
    let to = BASE + MOVED;
    crate::install_swap_backend(HookedBackend(ZramBackend::new()));
    if swap_out(&space, BASE, 3) != Ok(3) {
        return TestResult::Fail("swap-out");
    }
    arm(&space, BASE, &frames);
    *AFTER_READ.lock() = Some(move_hook);
    let faulted = load(&space, VirtAddr::new(BASE));
    if let Err(result) = disarm() {
        return result;
    }
    if !faulted {
        return TestResult::Fail("a fault on a page that moved has to look again");
    }
    if resident() != 2
        || cached() != 2
        || !unmapped(&space, va(BASE, 0))
        || !unmapped(&space, va(to, 1))
    {
        return TestResult::Fail("the moved pages are not in the swap cache, or the gone one is");
    }
    let before = pages_in();
    if !fault_all(&space, to + PAGE, 2)
        || pages_in() != before
        || !shows(&space, va(to, 1), 0xe2)
        || !shows(&space, va(to, 2), 0xe3)
        || resident() != 0
    {
        return TestResult::Fail("the moved pages did not come from the swap cache");
    }
    if !shows(&space, va(BASE, 1), 0) {
        return TestResult::Fail("the read touched the mapping in the old place");
    }
    if space.unmap_region(va(to, 1)).is_err() {
        return TestResult::Fail("unmap");
    }
    cleanup(&space, BASE)
}
kernel_test_in!("memory/swap", smoke_swap_in_lets_munmap_and_mremap_pass);

// ── Migration of a page in the swap cache ──────────────────────────────

/// A page that one process mapped back while another still has its swap entry
/// is in the swap cache, and moves there with its mapping
/// (`__folio_migrate_mapping`): the other process then finds the new frame.
fn smoke_swap_cache_page_migrates_with_its_slot() -> TestResult {
    const BASE: u64 = 0x0000_0080_3220_0000;
    if let Err(result) = swap_ready() {
        return result;
    }
    let (space, _) = match filled_space(BASE, &[0xf1]) {
        Ok(fixture) => fixture,
        Err(result) => return result,
    };
    if swap_out(&space, BASE, 1) != Ok(1) {
        return TestResult::Fail("swap-out");
    }
    let child = match fork(&space) {
        Ok(child) => child,
        Err(result) => return result,
    };
    if !load(&space, VirtAddr::new(BASE)) || cached() != 1 {
        return TestResult::Fail("the page did not stay in the swap cache for the child");
    }
    let src = backing(&space, BASE)[0];
    // SAFETY: `src` is a live frame naming its node.
    let node = unsafe { crate::frame::narf_phys_node(src.raw()) };
    resolve_spaces(&[&space]);
    let moved = crate::migrate::migrate_shared_anon_to_node(src, node);
    forget_spaces();
    let Ok(dst) = moved else {
        return TestResult::Fail("a page in the swap cache did not migrate");
    };
    if dst == src
        || backing(&space, BASE)[0] != dst
        || !crate::swap::in_swap_cache(dst)
        || crate::swap::in_swap_cache(src)
    {
        return TestResult::Fail("the swap cache did not move to the new frame");
    }
    let before = pages_in();
    if !load(&child, VirtAddr::new(BASE))
        || pages_in() != before
        || backing(&child, BASE)[0] != dst
        || !shows(&child, VirtAddr::new(BASE), 0xf1)
        || resident() != 0
    {
        return TestResult::Fail("the child did not find the moved page");
    }
    drop(child);
    cleanup(&space, BASE)
}
kernel_test_in!("memory/swap", smoke_swap_cache_page_migrates_with_its_slot);

// ── Memory cgroups ─────────────────────────────────────────────────────

/// Cgroup ids that no cgroupfs slot uses, so the real hooks ignore them.
#[cfg(feature = "cgroup")]
const PAGE_MEMCG: u32 = 0x00f0_0001;
#[cfg(feature = "cgroup")]
const SLOT_MEMCG: u32 = 0x00f0_0002;

#[cfg(feature = "cgroup")]
static SWAP_CHARGED: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "cgroup")]
static SWAP_UNCHARGED: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "cgroup")]
static PAGE_CHARGED_TO: AtomicU64 = AtomicU64::new(0);

/// The nearest online cgroup at or above the page's is `SLOT_MEMCG`.
#[cfg(feature = "cgroup")]
fn charge_swap(id: u32, _: u64) -> Option<u32> {
    SWAP_CHARGED.store(u64::from(id), Ordering::SeqCst);
    Some(SLOT_MEMCG)
}

#[cfg(feature = "cgroup")]
fn uncharge_swap(id: u32, _: u64) {
    SWAP_UNCHARGED.store(u64::from(id), Ordering::SeqCst);
}

#[cfg(feature = "cgroup")]
fn charge_page_to(id: u32, _: u64, _: bool) -> Option<Result<u32, u32>> {
    PAGE_CHARGED_TO.store(u64::from(id), Ordering::SeqCst);
    Some(Ok(id))
}

/// A slot is charged for the cgroup of its page, to the nearest one that is
/// online (`__mem_cgroup_try_charge_swap`), and the page that comes back from
/// it is charged to the cgroup the slot was charged to, not to the task that
/// faults (`mem_cgroup_swapin_charge_folio`). The slot's charge goes with the
/// slot.
#[cfg(feature = "cgroup")]
fn smoke_swap_in_charges_the_slots_memcg() -> TestResult {
    const BASE: u64 = 0x0000_0080_3240_0000;
    if let Err(result) = swap_ready() {
        return result;
    }
    let (space, frames) = match filled_space(BASE, &[0x13]) {
        Ok(fixture) => fixture,
        Err(result) => return result,
    };
    if crate::frame::page_memcg(frames[0]) != 0 {
        return TestResult::Skip("the fixture's frame is charged already");
    }
    for word in [&SWAP_CHARGED, &SWAP_UNCHARGED, &PAGE_CHARGED_TO] {
        word.store(0, Ordering::SeqCst);
    }
    let saved = crate::cgroup_charge::__swap_charge_hooks_for_test([
        charge_swap as usize,
        uncharge_swap as usize,
        charge_page_to as usize,
    ]);
    let result = (|| {
        // The fixture's page belongs to PAGE_MEMCG.
        crate::frame::charge_frame_to_memcg(crate::frame::PhysFrame::new(frames[0]), PAGE_MEMCG)
            .map_err(|_| "charge the fixture's page")?;
        if crate::frame::page_memcg(frames[0]) != PAGE_MEMCG {
            return Err("the fixture's page was not charged");
        }
        if swap_out(&space, BASE, 1) != Ok(1) {
            return Err("swap-out");
        }
        if SWAP_CHARGED.load(Ordering::SeqCst) != u64::from(PAGE_MEMCG) {
            return Err("the slot was not charged for the page's cgroup");
        }
        if !load(&space, VirtAddr::new(BASE)) || !shows(&space, VirtAddr::new(BASE), 0x13) {
            return Err("swap-in");
        }
        let frame = backing(&space, BASE)[0];
        if PAGE_CHARGED_TO.load(Ordering::SeqCst) != u64::from(SLOT_MEMCG)
            || crate::frame::page_memcg(frame) != SLOT_MEMCG
        {
            return Err("the page was not charged to the slot's cgroup");
        }
        if SWAP_UNCHARGED.load(Ordering::SeqCst) != u64::from(SLOT_MEMCG) {
            return Err("the slot's charge did not go with the slot");
        }
        Ok(())
    })();
    crate::cgroup_charge::__swap_charge_hooks_for_test(saved);
    match result {
        Ok(()) => cleanup(&space, BASE),
        Err(why) => TestResult::Fail(why),
    }
}
#[cfg(feature = "cgroup")]
kernel_test_in!("memory/swap", smoke_swap_in_charges_the_slots_memcg);

/// The OOM reaper gives up the swap entries of a victim's private mappings as
/// it takes their leaves (`__oom_reap_task_mm` → `zap_pte_range` →
/// `swap_put_entries_direct`): a slot that only the victim had is free before
/// the victim's own exit, which then has nothing left to give up.
fn smoke_swap_oom_reap_frees_the_victims_slots() -> TestResult {
    const BASE: u64 = 0x0000_0080_1400_0000;
    if let Err(skip) = swap_ready() {
        return skip;
    }
    let (space, _frames) = match filled_space(BASE, &[0x51, 0x52, 0x53]) {
        Ok(fixture) => fixture,
        Err(result) => return result,
    };
    if swap_out(&space, BASE, 2) != Ok(2) || resident() != 2 {
        return cleanup(&space, BASE);
    }
    // The swap cache lets the written pages go once nobody maps them.
    crate::swap::shrink_swap_cache(usize::MAX);
    if space.reap_anonymous_owned() != crate::oom::ReapOutcome::Reaped(1) {
        return TestResult::Fail("the reaper did not free the resident page");
    }
    if resident() != 0 || cached() != 0 {
        return TestResult::Fail("the reaper left the victim's swap slots");
    }
    if !unmapped(&space, va(BASE, 0)) || !unmapped(&space, va(BASE, 2)) {
        return TestResult::Fail("a reaped page still translates");
    }
    if space.reap_anonymous_owned() != crate::oom::ReapOutcome::Reaped(0) {
        return TestResult::Fail("a second reap found something");
    }
    cleanup(&space, BASE)
}
kernel_test_in!("memory", smoke_swap_oom_reap_frees_the_victims_slots);

/// `madvise_cold_or_pageout_pte_range`: MADV_COLD makes the pages that only
/// this process maps old, and MADV_PAGEOUT reclaims them now, whatever their
/// age, freeing a clean lazily freed page and writing the others to swap. A
/// page that a fork child shares is left alone by both.
fn smoke_swap_madvise_cold_and_pageout() -> TestResult {
    use crate::paging::test_and_clear_accessed;
    const SHARED: u64 = 0x0000_0080_1480_0000;
    const OWN: u64 = 0x0000_0080_1490_0000;
    if let Err(skip) = swap_ready() {
        return skip;
    }
    let (parent, frames) = match filled_space(SHARED, &[0x61]) {
        Ok(fixture) => fixture,
        Err(result) => return result,
    };
    let (space, _) = match filled_space(OWN, &[0x71, 0x72, 0x73]) {
        Ok(fixture) => fixture,
        Err(result) => return result,
    };
    let result = (|| {
        space
            .madvise_cold(va(OWN, 0), 3 * PAGE)
            .map_err(|_| "MADV_COLD failed")?;
        for page in 0..3 {
            // SAFETY: the fixture's live root; this reads the bit again.
            if unsafe { test_and_clear_accessed(space.root, va(OWN, page)) } == Some(true) {
                return Err("MADV_COLD left a page young");
            }
        }
        // Page 1 is lazily freed and still clean.
        space
            .madvise_free(va(OWN, 1), PAGE)
            .map_err(|_| "MADV_FREE")?;
        let before = resident();
        space
            .madvise_pageout(va(OWN, 0), 3 * PAGE)
            .map_err(|_| "MADV_PAGEOUT failed")?;
        if !(0..3).all(|page| unmapped(&space, va(OWN, page))) {
            return Err("MADV_PAGEOUT left a page in memory");
        }
        if resident() != before + 2 {
            return Err("MADV_PAGEOUT did not write the two dirty pages, and only them");
        }
        if !load(&space, va(OWN, 0)) || !shows(&space, va(OWN, 0), 0x71) {
            return Err("a paged-out page did not come back");
        }
        if !load(&space, va(OWN, 1)) || !shows(&space, va(OWN, 1), 0) {
            return Err("the lazily freed page was not freed");
        }
        // A page a fork child shares stays where it is.
        let child = fork(&parent).map_err(|_| "fork")?;
        // SAFETY: `child` owns its fresh root.
        unsafe { child.materialize() }.map_err(|_| "materialize the child")?;
        parent
            .madvise_pageout(va(SHARED, 0), PAGE)
            .map_err(|_| "MADV_PAGEOUT of the shared page failed")?;
        if mapped(&parent, va(SHARED, 0)) != Some(frames[0]) {
            return Err("MADV_PAGEOUT took a page another process maps");
        }
        drop(child);
        Ok(())
    })();
    let own = cleanup(&space, OWN);
    let shared = cleanup(&parent, SHARED);
    match (result, own, shared) {
        (Err(why), _, _) => TestResult::Fail(why),
        (Ok(()), TestResult::Pass, shared) => shared,
        (Ok(()), own, _) => own,
    }
}
kernel_test_in!("memory", smoke_swap_madvise_cold_and_pageout);

/// `gup_must_unshare`: a pin to read (`FOLL_PIN` without `FOLL_WRITE`) of a
/// private page that a fork child maps too gives the process its own copy
/// first, so what the holder reads is what this process stores from then on;
/// the child keeps the old page. A reference with `FOLL_GET`, as a pipe takes
/// one, leaves the page shared, and so does a pin of a page that is exclusive.
fn smoke_pin_to_read_unshares_a_page_shared_by_fork() -> TestResult {
    const BASE: u64 = 0x0000_0080_14A0_0000;
    let (parent, frames) = match filled_space(BASE, &[0x81, 0x82]) {
        Ok(fixture) => fixture,
        Err(result) => return result,
    };
    let result = (|| {
        let exclusive = parent
            .pin_user_page(va(BASE, 1), crate::PageAccess::Read)
            .ok_or("a pin of an exclusive page failed")?;
        if exclusive.phys() != frames[1] {
            return Err("a pin of an exclusive page copied it");
        }
        drop(exclusive);
        let child = fork(&parent).map_err(|_| "fork")?;
        // SAFETY: `child` owns its fresh root.
        unsafe { child.materialize() }.map_err(|_| "materialize the child")?;
        let got = parent
            .get_user_page(va(BASE, 0), crate::PageAccess::Read)
            .ok_or("FOLL_GET failed")?;
        if got.phys() != frames[0] || backing(&parent, BASE).first() != Some(&frames[0]) {
            return Err("FOLL_GET unshared the page");
        }
        drop(got);
        let pin = parent
            .pin_user_page(va(BASE, 0), crate::PageAccess::Read)
            .ok_or("the pin to read failed")?;
        let own = backing(&parent, BASE).first().copied();
        if pin.phys() == frames[0] || own != Some(pin.phys()) {
            return Err("the pin to read did not give the process its own copy");
        }
        if backing(&child, BASE).first() != Some(&frames[0]) {
            return Err("the child lost the page it shares");
        }
        let mut byte = [0u8; 1];
        pin.copy_into(0, &mut byte);
        if byte[0] != 0x81 {
            return Err("the copy does not have the page's data");
        }
        drop(pin);
        drop(child);
        Ok(())
    })();
    let unmapped = parent.unmap_region(VirtAddr::new(BASE)).is_ok();
    match result {
        Err(why) => TestResult::Fail(why),
        Ok(()) if !unmapped => TestResult::Fail("cleanup"),
        Ok(()) => TestResult::Pass,
    }
}
kernel_test_in!("memory", smoke_pin_to_read_unshares_a_page_shared_by_fork);

/// A KSM page goes to swap like any other (`shrink_folio_list` has no
/// `folio_test_ksm` exception; `try_to_unmap` walks the stable tree's
/// mappings). Every mapping becomes a swap entry of one slot, the stable tree
/// lets the page go so that it is freed once written, and the mappings fault
/// it back in as one ordinary page, read-only until a store copies it.
fn smoke_swap_takes_a_ksm_page() -> TestResult {
    use crate::ksm;
    const BASE: u64 = 0x0000_0080_31e0_0000;
    if let Err(result) = swap_ready() {
        return result;
    }
    let (space, _) = match filled_space(BASE, &[0xc1, 0xc1]) {
        Ok(fixture) => fixture,
        Err(result) => return result,
    };
    let before = ksm::stats();
    resolve_spaces(&[&space]);
    let result = (|| {
        ksm::madvise(&space, BASE, 2 * PAGE, true).map_err(|_| "MADV_MERGEABLE failed")?;
        let merged = || {
            mapped(&space, va(BASE, 0)).is_some()
                && mapped(&space, va(BASE, 0)) == mapped(&space, va(BASE, 1))
        };
        for _ in 0..4 {
            if merged() {
                break;
            }
            ksm::ksmd_scan(&|| 0);
        }
        if !merged() {
            return Err("the identical pages were not merged");
        }
        let kpage = mapped(&space, va(BASE, 0)).ok_or("the KSM page is not mapped")?;
        if !ksm::is_merged(kpage) || ksm::stats().pages_shared != before.pages_shared + 1 {
            return Err("the merged page is not a KSM page");
        }
        if swap_out(&space, BASE, 2) != Ok(1) {
            return Err("the KSM page was not written and freed");
        }
        if (0..2).any(|page| !unmapped(&space, va(BASE, page))) || resident() != 1 {
            return Err("a mapping of the KSM page stayed, or it took two slots");
        }
        let after = ksm::stats();
        if after.pages_shared != before.pages_shared || after.pages_sharing != before.pages_sharing
        {
            return Err("the stable tree kept the page that went to swap");
        }
        let reads = pages_in();
        if !fault_all(&space, BASE, 2) || pages_in() != reads + 1 {
            return Err("the two mappings did not share one read of the page");
        }
        let back = backing(&space, BASE);
        if back[0] != back[1] || writable(&space, va(BASE, 0)) != Some(false) {
            return Err("the page that came back is not shared read-only");
        }
        // SAFETY: the fixture's live root; the write fault path.
        if !unsafe { space.resolve_write_fault(va(BASE, 1)) } {
            return Err("a store to the page failed");
        }
        let copy = backing(&space, BASE)[1];
        if copy == back[0] {
            return Err("a store to the shared page did not copy it");
        }
        fill(copy, 0x5c);
        if !shows(&space, va(BASE, 0), 0xc1) || !shows(&space, va(BASE, 1), 0x5c) {
            return Err("a store reached the other mapping");
        }
        Ok(())
    })();
    forget_spaces();
    let _ = ksm::set_run(ksm::KSM_RUN_UNMERGE);
    let _ = ksm::set_run(ksm::KSM_RUN_STOP);
    match result {
        Ok(()) => cleanup(&space, BASE),
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!("memory/swap", smoke_swap_takes_a_ksm_page);

// ── Folios, and moves to another area ──────────────────────────────────

/// The slots that the leaves of the fixture's pages name, in order; `None` for
/// a leaf that holds no swap entry.
fn entries(space: &AddressSpace, base: u64, pages: u64) -> Vec<Option<crate::swap::SwapPte>> {
    (0..pages)
        .map(|page| crate::swap::swap_entry_at(space.root, va(base, page)))
        .collect()
}

/// A fixture as [`filled_space`] makes it, with a second area that is a
/// compressed-RAM tier of 64 pages at a higher priority than area 0, and the
/// reverse map's resolver knowing the address space. Returns that area too.
fn tiered_space(
    base: u64,
    patterns: &[u8],
) -> Result<(Arc<AddressSpace>, Vec<PhysAddr>, u8), TestResult> {
    let Some(fast) =
        crate::add_swap_area_tiered(ZramBackend::new(), 100, crate::SwapTier::CompressedRam, 64)
    else {
        reset_areas();
        return Err(TestResult::Fail("add_swap_area_tiered failed"));
    };
    let (space, frames) = filled_space(base, patterns).inspect_err(|_| reset_areas())?;
    resolve_spaces(&[&space]);
    Ok((space, frames, fast))
}

/// Unmap the fixture, and leave swap as `swap_ready` found it: area 0 only.
fn tiered_cleanup(space: &AddressSpace, base: u64, result: Result<(), &'static str>) -> TestResult {
    forget_spaces();
    let unmapped = space.unmap_region(VirtAddr::new(base)).is_ok();
    let left = resident();
    reset_areas();
    match result {
        Err(why) => TestResult::Fail(why),
        Ok(()) if !unmapped || left != 0 => TestResult::Fail("cleanup left swap slots"),
        Ok(()) => TestResult::Pass,
    }
}

fn reset_areas() {
    crate::swap::__reset_for_test();
    crate::install_swap_backend(ZramBackend::new());
}

/// A folio goes to swap in one batch, to the area with the highest priority,
/// and moves to another area whole without coming back: its leaves name the
/// new slots, the old ones are given up, and the moved pages are counted. A
/// fault still brings back the page it is for, and the folio comes back
/// through the swap cache with what the fault read ahead.
fn smoke_swap_bulk_tier_move() -> TestResult {
    const BASE: u64 = 0x0000_0080_3260_0000;
    if let Err(result) = swap_ready() {
        return result;
    }
    let (space, _, fast) = match tiered_space(BASE, &[0xb1, 0xb2, 0xb3, 0xb4]) {
        Ok(fixture) => fixture,
        Err(result) => return result,
    };
    let result = bulk_tier_move(&space, BASE, fast);
    tiered_cleanup(&space, BASE, result)
}
kernel_test_in!("memory/swap", smoke_swap_bulk_tier_move);

fn bulk_tier_move(space: &AddressSpace, base: u64, fast: u8) -> Result<(), &'static str> {
    const N: u64 = 4;
    let folio = crate::SwapFolio::new(space.root, VirtAddr::new(base), 2)
        .ok_or("an aligned order-2 folio was refused")?;
    let out = crate::swap_out_folio(folio);
    if out.error.is_some() || out.swapped_pages != N as usize || out.submissions != 1 {
        return Err("the folio did not go to swap in one batch");
    }
    let descs = crate::swap_area_descs();
    if descs[fast as usize].resident != N || descs[0].resident != 0 {
        return Err("the folio did not go to the area with the highest priority");
    }
    let reads = pages_in();
    let moved = crate::move_swap_folio(folio, 0);
    if moved.error.is_some() || moved.swapped_pages != N as usize {
        return Err("the folio did not move whole");
    }
    let descs = crate::swap_area_descs();
    if descs[0].resident != N
        || descs[fast as usize].resident != 0
        || descs[0].pages_moved_in != N
        || crate::swap_stats().pages_moved != N
    {
        return Err("the slots or the count of moved pages are wrong after the move");
    }
    if entries(space, base, N)
        .iter()
        .any(|entry| !entry.is_some_and(|entry| entry.swap_type == 0))
    {
        return Err("a leaf does not name a slot of the target area");
    }
    if pages_in() != reads {
        return Err("the move counted as pages read back");
    }
    // Pages that are in the target area already stay.
    if crate::move_swap_folio(folio, 0).swapped_pages != 0 {
        return Err("pages in the target area moved again");
    }
    if !load(space, VirtAddr::new(base)) || !shows(space, VirtAddr::new(base), 0xb1) {
        return Err("the fault did not bring back its page from the new slot");
    }
    if (1..N).any(|page| !unmapped(space, va(base, page))) {
        return Err("the fault mapped more than its page");
    }
    if crate::swap_in_folio(folio, crate::PageAccess::Read) != Ok(N as usize - 1) {
        return Err("the rest of the folio did not come back");
    }
    if (0..N).any(|page| !shows(space, va(base, page), 0xb1 + page as u8)) {
        return Err("a moved page came back wrong");
    }
    if resident() != 0 || cached() != 0 {
        return Err("a slot stayed after the folio came back");
    }
    Ok(())
}

/// The slots of the move under way, for its hook.
static MOVING: IrqSafeSpinLock<[Option<crate::swap::SwapPte>; 4]> = IrqSafeSpinLock::new([None; 4]);

/// Runs once the move wrote the pages to their new slots, before any leaf
/// names those: each slot on the move is held as one that is being read, so a
/// fault on it waits; then page 3 is unmapped and the address space forks.
fn unmap_and_fork_during_move() {
    let Some(race) = race() else {
        return;
    };
    let moving = *MOVING.lock();
    if moving
        .iter()
        .flatten()
        .any(|&entry| crate::swap::lookup(entry) != crate::swap::SwapLookup::Reading)
    {
        hook_fail("a slot on the move was not held as one that is being read");
    }
    if race.space.punch_fixed(va(race.base, 3), PAGE).is_err() {
        hook_fail("munmap of a page on the move failed");
    }
    // SAFETY: fork's contract; nobody runs in the fixture.
    match unsafe { race.space.clone_for_fork() } {
        Ok(child) => *CHILD.lock() = Some(Arc::new(child)),
        Err(_) => hook_fail("fork failed while its pages were on the move"),
    }
}

/// A move gives the leaves of a slot to its new slot only if they are all of
/// its owners, under the region lock, and gives the old slot up only after
/// that, so no fault meets a slot that is gone (`unuse_pte`). Pages that fork
/// shares while they are on the move stay where they are, in both processes,
/// and their new slots are given up; a page unmapped meanwhile gives its slot
/// up when the move is over. Both processes read back what they had.
fn smoke_swap_tier_move_leaves_slots_that_gain_owners() -> TestResult {
    const BASE: u64 = 0x0000_0080_3280_0000;
    if let Err(result) = swap_ready() {
        return result;
    }
    // The target, area 0, runs the hook after its write.
    crate::install_swap_backend(HookedBackend(ZramBackend::new()));
    let (space, frames, fast) = match tiered_space(BASE, &[0xd1, 0xd2, 0xd3, 0xd4]) {
        Ok(fixture) => fixture,
        Err(result) => return result,
    };
    let result = tier_move_during_fork(&space, BASE, &frames, fast);
    tiered_cleanup(&space, BASE, result)
}
kernel_test_in!(
    "memory/swap",
    smoke_swap_tier_move_leaves_slots_that_gain_owners
);

fn tier_move_during_fork(
    space: &Arc<AddressSpace>,
    base: u64,
    frames: &[PhysAddr],
    fast: u8,
) -> Result<(), &'static str> {
    const N: u64 = 4;
    if swap_out(space, base, N as usize) != Ok(N as usize) {
        return Err("the pages did not go to swap");
    }
    let before = entries(space, base, N);
    if before
        .iter()
        .any(|entry| !entry.is_some_and(|entry| entry.swap_type == fast))
    {
        return Err("the pages did not go to the area with the highest priority");
    }
    let mut moving = [None; 4];
    moving.copy_from_slice(&before);
    *MOVING.lock() = moving;
    arm(space, base, frames);
    *AFTER_WRITE.lock() = Some(unmap_and_fork_during_move);
    let requests: Vec<crate::SwapMoveRequest> = (0..N)
        .map(|page| crate::SwapMoveRequest {
            pml4_phys: space.root,
            virt: va(base, page),
        })
        .collect();
    let moved = crate::move_swap_batch(&requests, 0);
    *MOVING.lock() = [None; 4];
    if let Err(result) = disarm() {
        return Err(match result {
            TestResult::Fail(why) | TestResult::Skip(why) => why,
            TestResult::Pass => "the hook failed",
        });
    }
    let child = take_child().ok_or("the hook did not fork")?;
    if moved != Ok(0) {
        return Err("a slot moved that another leaf names");
    }
    let after = entries(space, base, N);
    if after[..3] != before[..3] || after[3].is_some() {
        return Err("a leaf changed although its slot stayed");
    }
    if entries(&child, base, 3) != before[..3] {
        return Err("the child's leaves do not name the slots that stayed");
    }
    let descs = crate::swap_area_descs();
    if descs[0].resident != 0 || descs[fast as usize].resident != 3 {
        return Err("a new slot, or the slot of the unmapped page, stayed");
    }
    let held = before[..3].iter().flatten().any(|&entry| {
        !matches!(
            crate::swap::lookup(entry),
            crate::swap::SwapLookup::Absent(_)
        )
    });
    if held {
        return Err("a slot stayed held after the move");
    }
    for page in 0..3 {
        let byte = 0xd1 + page as u8;
        if !load(space, va(base, page))
            || !shows(space, va(base, page), byte)
            || !load(&child, va(base, page))
            || !shows(&child, va(base, page), byte)
        {
            return Err("a page that stayed did not come back to both processes");
        }
    }
    Ok(())
}

/// Pages go to the area with the highest priority (`swapon -p`), their leaves
/// name it, and a fault reads them from it, not from area 0 (`swap_read_folio`
/// reads the device of the entry). Each area counts what it wrote and read.
fn smoke_swap_multi_area_priority() -> TestResult {
    const BASE: u64 = 0x0000_0080_32a0_0000;
    if let Err(result) = swap_ready() {
        return result;
    }
    let Some(high) = crate::add_swap_area(ZramBackend::new(), 100) else {
        reset_areas();
        return TestResult::Fail("add_swap_area failed");
    };
    let (space, _) = match filled_space(BASE, &[0x41, 0x42, 0x43]) {
        Ok(fixture) => fixture,
        Err(result) => {
            reset_areas();
            return result;
        }
    };
    resolve_spaces(&[&space]);
    let result = multi_area_priority(&space, BASE, high);
    tiered_cleanup(&space, BASE, result)
}
kernel_test_in!("memory/swap", smoke_swap_multi_area_priority);

fn multi_area_priority(space: &AddressSpace, base: u64, high: u8) -> Result<(), &'static str> {
    const N: u64 = 3;
    if swap_out(space, base, N as usize) != Ok(N as usize) {
        return Err("the pages did not go to swap");
    }
    if entries(space, base, N)
        .iter()
        .any(|entry| !entry.is_some_and(|entry| entry.swap_type == high))
    {
        return Err("swap-out did not pick the high-priority area");
    }
    let descs = crate::swap_area_descs();
    let (low, preferred) = (descs[0], descs[high as usize]);
    if preferred.resident != N
        || preferred.pages_out != N
        || low.resident != 0
        || low.pages_out != 0
    {
        return Err("the high-priority area did not take and write every page");
    }
    if !fault_all(space, base, N)
        || (0..N).any(|page| !shows(space, va(base, page), 0x41 + page as u8))
    {
        return Err("a page came back wrong (from the wrong area)");
    }
    let descs = crate::swap_area_descs();
    if descs[high as usize].pages_in != N || descs[0].pages_in != 0 {
        return Err("the faults did not read from the area of their entries");
    }
    if resident() != 0 || cached() != 0 {
        return Err("a slot stayed after the pages came back");
    }
    Ok(())
}

// ── A page that is being written is neither moved nor freed ────────────

/// Runs while the pages are being written.
fn reap_migrate_remap_during_write() {
    let Some(race) = race() else {
        return;
    };
    let (space, base) = (&race.space, race.base);
    if !load(space, va(base, 0)) || mapped(space, va(base, 0)) != Some(race.frames[0]) {
        hook_fail("a fault during the write did not map the page from the swap cache");
    }
    // SAFETY: the fixture frame is live and direct-mapped.
    let node = unsafe { crate::frame::narf_phys_node(race.frames[0].raw()) };
    let other = (node + 1) % crate::frame::MAX_NUMA_NODES;
    // SAFETY: the fixture's live root.
    if unsafe { space.migrate_page_to_node(va(base, 0), other, false) }
        != Err(crate::AddressSpaceError::Pinned)
    {
        hook_fail("NUMA migration moved a page that is being written");
    }
    // A NUMA hint fault's restore rebuilds a leaf from the region's backing;
    // over a swap entry that would drop the slot.
    // SAFETY: the fixture's live root.
    if unsafe { space.remap_page(va(base, 1), crate::PageAccess::Read) }
        != Err(crate::AddressSpaceError::NotImplemented)
        || !unmapped(space, va(base, 1))
    {
        hook_fail("remap_page put a leaf over a swap entry");
    }
    // The reaper takes the mapping of page 0 and the swap entry of page 1;
    // the swap cache keeps both frames for the write.
    if !matches!(
        space.reap_anonymous_owned(),
        crate::oom::ReapOutcome::Reaped(_)
    ) {
        hook_fail("the reaper did not reap during the write");
    }
    if !race.frames[..2]
        .iter()
        .all(|&frame| crate::swap::in_swap_cache(frame))
    {
        hook_fail("the reaper took a page that is being written out of the swap cache");
    }
}

/// While a page is being written, migration finds it busy (`migrate_folio`
/// refuses a folio in writeback), `remap_page` puts no leaf over its swap
/// entry, and the OOM reaper takes its mapping and its swap entry but not the
/// frame, which the swap cache holds for the write (`swap_put_entries_direct`
/// leaves a slot whose folio is locked). The write ends, and gives up the
/// slots and frames that nothing names any more.
fn smoke_swap_out_page_being_written_is_not_moved_or_freed() -> TestResult {
    const BASE: u64 = 0x0000_0080_32c0_0000;
    if let Err(result) = swap_ready() {
        return result;
    }
    let (space, frames) = match filled_space(BASE, &[0xa1, 0xa2]) {
        Ok(fixture) => fixture,
        Err(result) => return result,
    };
    crate::install_swap_backend(HookedBackend(ZramBackend::new()));
    arm(&space, BASE, &frames);
    *AFTER_WRITE.lock() = Some(reap_migrate_remap_during_write);
    let swapped = swap_out(&space, BASE, 2);
    if let Err(result) = disarm() {
        return result;
    }
    if swapped.is_err() {
        return TestResult::Fail("the reaper or the refusals disturbed the write");
    }
    if resident() != 0 || cached() != 0 {
        return TestResult::Fail("a slot or a page stayed after the write the reaper raced");
    }
    if (0..2).any(|page| !unmapped(&space, va(BASE, page))) {
        return TestResult::Fail("a reaped page still translates");
    }
    cleanup(&space, BASE)
}
kernel_test_in!(
    "memory/swap",
    smoke_swap_out_page_being_written_is_not_moved_or_freed
);

// ── A store or a pin during the write lands in a mapped page ───────────

/// Runs after the write of the pages, before the swap cache hears of it: a
/// remote write (ptrace POKEDATA, process_vm_writev) to page 1, and a pin of
/// page 2 for writing that a device writes through and that is dropped again.
fn reach_pages_during_write() {
    let Some(race) = race() else {
        return;
    };
    let poke = [0xe5u8; PAGE as usize];
    // SAFETY: the fixture's live address space.
    let wrote = unsafe {
        race.space.access_remote(
            va(race.base, 1).as_u64(),
            RemoteBuf::Write(&poke),
            RemoteAccess {
                write: true,
                force: false,
                expand_stack: None,
            },
        )
    };
    if wrote != poke.len() {
        hook_fail("the remote write to a page that is being written was refused");
    }
    let Some(pin) = race
        .space
        .pin_user_page(va(race.base, 2), crate::PageAccess::Write)
    else {
        hook_fail("pinning a page that is being written was refused");
        return;
    };
    fill(pin.phys(), 0xd7);
    drop(pin);
}

/// A store and a pin that reach pages after their contents went to their
/// slots, before the write is over, map them back from the swap cache
/// (`do_swap_page`), and the store copies a page that is being written
/// (`do_wp_page` reuses no folio in writeback): what they wrote is in the
/// mapping, and the slots that no leaf names go, with the stale copies in them.
/// The page that nobody reached stays in its slot.
fn smoke_swap_out_page_reached_during_write_stays_mapped() -> TestResult {
    const BASE: u64 = 0x0000_0080_32e0_0000;
    if let Err(result) = swap_ready() {
        return result;
    }
    let (space, frames) = match filled_space(BASE, &[0x91, 0x92, 0x93]) {
        Ok(fixture) => fixture,
        Err(result) => return result,
    };
    crate::install_swap_backend(HookedBackend(ZramBackend::new()));
    arm(&space, BASE, &frames);
    *AFTER_WRITE.lock() = Some(reach_pages_during_write);
    let swapped = swap_out(&space, BASE, 3);
    if let Err(result) = disarm() {
        return result;
    }
    if swapped.is_err() {
        return TestResult::Fail("the store or the pin disturbed the write");
    }
    if resident() != 1 || cached() != 0 {
        return TestResult::Fail("a page reached during its write kept its slot");
    }
    if mapped(&space, va(BASE, 1)).is_none() || mapped(&space, va(BASE, 2)).is_none() {
        return TestResult::Fail("a page reached during its write is not mapped");
    }
    if !shows(&space, va(BASE, 1), 0xe5) {
        return TestResult::Fail("the remote write was lost");
    }
    if !shows(&space, va(BASE, 2), 0xd7) {
        return TestResult::Fail("the device's write through the dropped pin was lost");
    }
    if !unmapped(&space, VirtAddr::new(BASE))
        || !load(&space, VirtAddr::new(BASE))
        || !shows(&space, VirtAddr::new(BASE), 0x91)
    {
        return TestResult::Fail("the page that nobody reached did not come back from swap");
    }
    cleanup(&space, BASE)
}
kernel_test_in!(
    "memory/swap",
    smoke_swap_out_page_reached_during_write_stays_mapped
);
