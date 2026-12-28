// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The window of VMID 0 entries, over a table in memory whose rings are the
//! test.
use super::*;
use crate::amdgpu_gem::{GemObject, GemState};
use crate::amdgpu_uapi as uapi;
use core::sync::atomic::AtomicUsize;
use narf_kernel_test::{kernel_test_in, TestResult};

/// The GPU address that the window's first entry translates.
pub(crate) const START: u64 = 0x10_0000;

/// Counts the HDP flushes.
#[derive(Debug, Default)]
pub(crate) struct Flushes(AtomicUsize);
impl HdpFlush for Flushes {
    fn flush(&self) -> Result<(), FsError> {
        self.0.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }
}

/// Where `table` lies for the CPU, its bytes, and the GPU address it starts at.
pub(crate) fn place(table: &Table) -> (u64, u64, u64) {
    (table.entries.phys.raw(), table.entries.len, table.start)
}

/// Entries of the fixture's window.
const PAGES: u64 = 510;

/// Card `card`'s window over 512 entries, the first two being the driver's.
pub(crate) struct Fixture {
    card: u32,
    entries: Vec<AtomicU64>,
    flushes: Arc<Flushes>,
}
impl Fixture {
    pub(crate) fn new(card: u32) -> Self {
        let fixture = Self {
            card,
            entries: (0..512).map(|_| AtomicU64::new(0)).collect(),
            flushes: Arc::new(Flushes::default()),
        };
        attach(card, fixture.table());
        fixture
    }
    fn table(&self) -> Option<Table> {
        let map = MmioRegion {
            phys: narf_memory::PhysAddr::new(0xc000_0000),
            virt: self.entries.as_ptr() as u64,
            len: 4096,
            kind: narf_bus::BarKind::Mmio64 { prefetchable: true },
        };
        // SAFETY: the fixture owns the entries until its drop takes the window
        // away; no hardware reaches them.
        unsafe {
            Table::new(
                map,
                2..2 + PAGES,
                START,
                PteFormat::Nv10,
                self.flushes.clone(),
            )
        }
    }
    /// Entry `at` of the window.
    fn entry(&self, at: u64) -> u64 {
        self.entries[at as usize + 2].load(Ordering::Acquire)
    }
    /// A ring ran the flush that `writes` carries.
    pub(crate) fn run(&self, writes: RingWrites) {
        let (address, value) = writes.flush.expect("a flush");
        assert_eq!(address, START);
        let window = window(self.card).unwrap();
        let state = window.lock();
        // SAFETY: the report page is the window's; this stands for the ring.
        unsafe { core::ptr::write_volatile(state.report.cpu_mut_ptr_at::<u64>(0), value) };
    }
    fn held(&self) -> usize {
        window(self.card).unwrap().lock().held.len()
    }
    fn writes(&self, buffer: Option<&Arc<FenceBuffer>>) -> Result<RingWrites, FsError> {
        writes(self.card, buffer, 7)
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let window = {
            let mut windows = WINDOWS.lock();
            let at = windows.iter().position(|(card, _)| *card == self.card);
            at.map(|at| windows.swap_remove(at))
        };
        drop(window);
    }
}

/// A one-page buffer in system memory, and its handle.
pub(crate) fn page(gem: &GemState) -> (u32, narf_lib::tcb_arena::TcbArc<GemObject>) {
    let mut create = [0u8; 32];
    create[0..8].copy_from_slice(&GPU_PAGE_SIZE.to_le_bytes());
    create[16..24].copy_from_slice(&u64::from(uapi::AMDGPU_GEM_DOMAIN_GTT).to_le_bytes());
    crate::amdgpu_gem::dispatch(
        0xc000_0000 | (0x64 << 8) | (0x40 + uapi::DRM_AMDGPU_GEM_CREATE),
        create.as_mut_ptr() as usize,
        gem,
    )
    .unwrap();
    let handle = u32::from_le_bytes(create[0..4].try_into().unwrap());
    (handle, gem.object(handle).unwrap())
}

/// `amdgpu_ttm_alloc_gart`: the fence goes to the buffer's own page, through
/// an entry with Linux's flags. The job flushes VMID 0 until a flush has run,
/// and the next job finds the entry in place.
fn gart_fence_page_gets_an_entry_and_keeps_it() -> TestResult {
    let fixture = Fixture::new(0x9d31_b001);
    let gem = GemState::new();
    let (_, object) = page(&gem);
    let buffer = FenceBuffer::new(crate::amdgpu_gem::GemObject::mapping(&object), 16);
    let first = fixture.writes(Some(&buffer)).unwrap();
    let address = START + GPU_PAGE_SIZE + 16;
    if first.user_fence != Some((address, 7)) || first.flush.is_none() {
        return TestResult::Fail("a new entry comes with a flush");
    }
    // VALID, SYSTEM, SNOOPED, EXECUTABLE, READABLE, WRITEABLE; MTYPE_UC.
    if fixture.entry(1) != object.phys() | 0x77 | 3 << 48 || fixture.entry(2) != 0 {
        return TestResult::Fail("the entry is not the buffer's page");
    }
    if fixture.entry(0) & 0x77 != 0x77 || fixture.flushes.0.load(Ordering::Acquire) < 2 {
        return TestResult::Fail("the report page or the entries never reached the GPU");
    }
    if fixture.writes(Some(&buffer)).unwrap() != first {
        return TestResult::Fail("a job before the flush ran does without it");
    }
    fixture.run(first);
    let next = FenceBuffer::new(crate::amdgpu_gem::GemObject::mapping(&object), 24);
    let later = fixture.writes(Some(&next)).unwrap();
    if later.user_fence != Some((address + 8, 7)) || later.flush.is_some() {
        return TestResult::Fail("the entry did not stay with its page");
    }
    if fixture.writes(None) != Ok(RingWrites::default()) {
        return TestResult::Fail("a job without a user fence writes something");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/gart",
    gart_fence_page_gets_an_entry_and_keeps_it
);

/// A freed page is held until a flush ran that came after its entry was
/// cleared: neither the end of a job nor an earlier flush lets it go.
fn gart_freed_page_waits_for_a_later_flush() -> TestResult {
    let fixture = Fixture::new(0x9d31_b002);
    let gem = GemState::new();
    let (handle, object) = page(&gem);
    let buffer = FenceBuffer::new(crate::amdgpu_gem::GemObject::mapping(&object), 0);
    let early = fixture.writes(Some(&buffer)).unwrap();
    drop(object);
    gem.remove(handle);
    if fixture.held() != 0 || fixture.entry(1) == 0 {
        return TestResult::Fail("a job's buffer lost its entry");
    }
    drop(buffer);
    if fixture.held() != 1 || fixture.entry(1) != 0 {
        return TestResult::Fail("the entry outlived its buffer");
    }
    fixture.run(early);
    let late = fixture.writes(None).unwrap();
    if fixture.held() != 1 || late.flush.is_none() || late.user_fence.is_some() {
        return TestResult::Fail("the next job does not flush for the freed page");
    }
    settle_after(0x9d31_b002, 9);
    crate::amdgpu_cs::retire(0x9d31_b002, &|ticket| ticket == 9);
    if fixture.held() != 1 {
        return TestResult::Fail("the end of a job counted as a flush");
    }
    settle_after(0x9d31_b002, 10);
    fixture.run(late);
    crate::amdgpu_cs::retire(0x9d31_b002, &|ticket| ticket == 10);
    if fixture.held() != 0 || fixture.writes(None) != Ok(RingWrites::default()) {
        return TestResult::Fail("the page did not go with the flush");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/gart",
    gart_freed_page_waits_for_a_later_flush
);

/// The window is bounded. An entry that a job uses stays with its page, and
/// one that no job uses makes room; its page gets another at its next use.
fn gart_full_window_gives_away_unused_entries_alone() -> TestResult {
    let fixture = Fixture::new(0x9d31_b003);
    let gem = GemState::new();
    let mut buffers: Vec<_> = (1..PAGES)
        .map(|_| FenceBuffer::new(crate::amdgpu_gem::GemObject::mapping(&page(&gem).1), 0))
        .collect();
    for (at, buffer) in buffers.iter().enumerate() {
        let address = START + (at as u64 + 1) * GPU_PAGE_SIZE;
        if fixture.writes(Some(buffer)).map(|w| w.user_fence) != Ok(Some((address, 7))) {
            return TestResult::Fail("a free entry was not used");
        }
    }
    let (_, object) = page(&gem);
    let extra = FenceBuffer::new(crate::amdgpu_gem::GemObject::mapping(&object), 0);
    if fixture.writes(Some(&extra)) != Err(FsError::OutOfMemory) {
        return TestResult::Fail("an entry in use was given away");
    }
    // The job of one of them ends; its buffer lives on.
    let idle = buffers.swap_remove(4);
    let mapping = idle.mapping.clone();
    drop(idle);
    let address = START + 5 * GPU_PAGE_SIZE;
    let taken = fixture.writes(Some(&extra)).unwrap();
    if taken.user_fence != Some((address, 7))
        || taken.flush.is_none()
        || fixture.entry(5) & !0xfff & !(7 << 48) != object.phys()
    {
        return TestResult::Fail("the unused entry was not reused");
    }
    drop(extra);
    let again = FenceBuffer::new(mapping, 0);
    if fixture.writes(Some(&again)).map(|w| w.user_fence) != Ok(Some((address, 7))) {
        return TestResult::Fail("a page that lost its entry got no other");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/gart",
    gart_full_window_gives_away_unused_entries_alone
);

/// While the queues are withdrawn no entry is made or changed. When they start
/// again all entries are new, and what was held still waits for a flush.
fn gart_window_starts_anew_with_the_queues() -> TestResult {
    let fixture = Fixture::new(0x9d31_b004);
    let gem = GemState::new();
    let ((_, kept), (handle, freed)) = (page(&gem), page(&gem));
    let kept = FenceBuffer::new(crate::amdgpu_gem::GemObject::mapping(&kept), 0);
    let gone = FenceBuffer::new(crate::amdgpu_gem::GemObject::mapping(&freed), 0);
    fixture.writes(Some(&kept)).unwrap();
    let first = fixture.writes(Some(&gone)).unwrap();
    fixture.run(first);
    detach(0x9d31_b004);
    let before = fixture.entry(2);
    drop((gone, freed));
    gem.remove(handle);
    if fixture.entry(2) != before || fixture.held() != 1 {
        return TestResult::Fail("a withdrawn table was written");
    }
    if fixture.writes(Some(&kept)) != Err(FsError::NoDevice) {
        return TestResult::Fail("a withdrawn window gave out an address");
    }
    attach(0x9d31_b004, fixture.table());
    if (1..PAGES).any(|at| fixture.entry(at) != 0) || fixture.held() != 1 {
        return TestResult::Fail("an entry outlived the restart");
    }
    let again = fixture.writes(Some(&kept)).unwrap();
    if again.user_fence != Some((START + GPU_PAGE_SIZE, 7)) || again.flush.is_none() {
        return TestResult::Fail("the page got no new entry");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/gart",
    gart_window_starts_anew_with_the_queues
);

/// `amdgpu.gartsize` takes the place of the generation's size, but not below
/// 32 MiB, and the table has eight bytes for each page.
fn gart_size_follows_the_boot_argument() -> TestResult {
    const DEFAULT: u64 = 512 << 20;
    for (argument, bytes) in [
        (None, DEFAULT),
        (Some("-1"), DEFAULT),
        (Some("31"), DEFAULT),
        (Some("many"), DEFAULT),
        (Some("32"), 32 << 20),
        (Some("1024"), 1 << 30),
        (Some("0x400"), 1 << 30),
    ] {
        if size_from(argument, DEFAULT) != bytes {
            return TestResult::Fail("the GART's size does not follow the argument");
        }
    }
    if table_size(DEFAULT) != 1 << 20 || table_size(33 << 20) != 17 * GPU_PAGE_SIZE {
        return TestResult::Fail("the table is not eight bytes for each page");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/gart",
    gart_size_follows_the_boot_argument
);

/// `DRM_MM_INSERT_BEST`: a range comes from the smallest free one that holds
/// it, and freed neighbours become one again.
fn gart_ranges_come_from_the_smallest_free_one() -> TestResult {
    let mut free = Free(alloc::vec![(1, 99)]);
    let taken = [free.take(10), free.take(4), free.take(6), free.take(80)];
    if taken != [Some(1), Some(11), Some(15), None] || free.0 != [(21, 79)] {
        return TestResult::Fail("ranges overlap or leave gaps");
    }
    free.give(1, 10);
    free.give(15, 6);
    if free.0 != [(1, 10), (15, 85)] || free.take(8) != Some(1) {
        return TestResult::Fail("not the smallest range that is long enough");
    }
    free.give(1, 8);
    free.give(11, 4);
    if free.0 != [(1, 99)] {
        return TestResult::Fail("neighbours stayed apart");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/gart",
    gart_ranges_come_from_the_smallest_free_one
);

/// The driver's own memory has an entry for each page. Its address stays the
/// same when the queues start again, and its pages go back only after a flush
/// that ran after its entries were cleared.
fn gart_range_keeps_its_address_until_it_is_flushed_out() -> TestResult {
    const CARD: u32 = 0x9d31_b005;
    let fixture = Fixture::new(CARD);
    let range = Range::new(CARD, 3 * GPU_PAGE_SIZE).unwrap();
    let mapped = |first: u64| {
        let at = |page: u64| fixture.entry(1 + page) & !0xfff & !(7 << 48);
        (0..3).all(|page| at(page) == first + page * GPU_PAGE_SIZE)
    };
    let memory = fixture.entry(1) & !0xfff & !(7 << 48);
    if range.address() != START + GPU_PAGE_SIZE
        || range.size() != 3 * GPU_PAGE_SIZE
        || range.cpu().is_null()
        || memory == 0
        || !mapped(memory)
        || fixture.entry(4) != 0
    {
        return TestResult::Fail("a range has no entry for each of its pages");
    }
    let flush = kernel_flush(CARD);
    fixture.run(RingWrites {
        flush,
        user_fence: None,
    });
    if flush.is_none() || kernel_flush(CARD).is_some() {
        return TestResult::Fail("not one flush after the entries changed");
    }
    detach(CARD);
    if kernel_flush(CARD).is_some()
        || !matches!(Range::new(CARD, GPU_PAGE_SIZE), Err(FsError::NoDevice))
    {
        return TestResult::Fail("a withdrawn window was used");
    }
    attach(CARD, fixture.table());
    if !mapped(memory) || kernel_flush(CARD).is_none() {
        return TestResult::Fail("the range did not come back with the queues");
    }
    let too_long = Range::new(CARD, PAGES * GPU_PAGE_SIZE);
    if !matches!(too_long, Err(FsError::NoSpace | FsError::OutOfMemory)) {
        return TestResult::Fail("a range longer than the window");
    }
    drop(range);
    if (1..4).any(|at| fixture.entry(at) != 0) || fixture.held() != 1 {
        return TestResult::Fail("the pages did not wait for a flush");
    }
    fixture.run(RingWrites {
        flush: kernel_flush(CARD),
        user_fence: None,
    });
    settle(CARD);
    if fixture.held() != 0 {
        return TestResult::Fail("the pages did not go with the flush");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/gart",
    gart_range_keeps_its_address_until_it_is_flushed_out
);
