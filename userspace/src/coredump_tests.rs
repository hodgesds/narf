// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Preserve crash identity even when a large dump cannot be completed.
use super::*;
use alloc::boxed::Box;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicUsize, Ordering};
use narf_filesystem::{FsFuture, Mode, Stat};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;
use narf_memory::PhysAddr;

/// `MMF_DUMP_FILTER_DEFAULT`.
const DEFAULT_FILTER: u32 = 0x33;

struct Capture {
    bytes: IrqSafeSpinLock<Vec<u8>>,
    calls: AtomicUsize,
    capacity: usize,
    chunk: usize,
}

impl Capture {
    fn new(capacity: usize, chunk: usize) -> Self {
        Self {
            bytes: IrqSafeSpinLock::new(Vec::new()),
            calls: AtomicUsize::new(0),
            capacity,
            chunk,
        }
    }
}

impl FileOps for Capture {
    fn read<'a>(&'a self, _: u64, _: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async { Ok(0) })
    }

    fn write<'a>(&'a self, offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::Relaxed);
            let offset = offset as usize;
            if offset >= self.capacity {
                return Err(FsError::NoSpace);
            }
            let count = buf.len().min(self.chunk).min(self.capacity - offset);
            let mut bytes = self.bytes.lock();
            let size = bytes.len().max(offset + count);
            bytes.resize(size, 0);
            bytes[offset..offset + count].copy_from_slice(&buf[..count]);
            Ok(count)
        })
    }

    fn stat(&self) -> Stat {
        Stat {
            size: self.bytes.lock().len() as u64,
            blocks: 0,
            mode: Mode::FILE_RW,
            mtime_cycles: 0,
        }
    }
}

fn fixture(headers: usize) -> (Elf64_Ehdr, Vec<Elf64_Phdr>, Vec<u8>) {
    let notes = build_note_segment(
        &user_regs_struct::default(),
        &__test_prpsinfo(4242, b"greeter-crash"),
        &[],
    );
    let (phoff, note_offset, _) = metadata_offsets(headers, notes.len());
    let ehdr = Elf64_Ehdr {
        e_ident: [0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        e_type: 4,
        e_phoff: phoff,
        e_ehsize: 64,
        e_phentsize: 56,
        e_phnum: headers as u16,
        ..Default::default()
    };
    let mut phdrs = alloc::vec![Elf64_Phdr::default(); headers];
    phdrs[0] = Elf64_Phdr {
        p_type: 4,
        p_offset: note_offset,
        p_filesz: notes.len() as u64,
        ..Default::default()
    };
    (ehdr, phdrs, notes)
}

fn smoke_coredump_interrupted_metadata_preserves_notes() -> TestResult {
    // The physical greeter's dump stopped after 822 of 853 headers, before
    // any registers or identity were saved. Simulate an even earlier stop.
    let (ehdr, phdrs, notes) = fixture(853);
    let file = narf_lib::tcb_arena::TcbArc::new(Capture::new(4096, usize::MAX));
    if write_metadata(
        0,
        &DumpSink::File(file.clone()),
        u64::MAX,
        &ehdr,
        &phdrs,
        &notes,
    )
    .is_ok()
    {
        return TestResult::Fail("injected metadata write interruption was hidden");
    }
    let bytes = file.bytes.lock();
    let start = phdrs[0].p_offset as usize;
    if bytes.get(start..start + notes.len()) != Some(notes.as_slice()) {
        return TestResult::Fail("partial metadata lost crash registers and identity");
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/coredump",
    smoke_coredump_interrupted_metadata_preserves_notes
);

fn smoke_coredump_metadata_batches_writes_and_retries_short_writes() -> TestResult {
    let (ehdr, phdrs, notes) = fixture(853);
    let full = narf_lib::tcb_arena::TcbArc::new(Capture::new(usize::MAX, usize::MAX));
    if write_metadata(
        0,
        &DumpSink::File(full.clone()),
        u64::MAX,
        &ehdr,
        &phdrs,
        &notes,
    )
    .is_err()
        || full.calls.load(Ordering::Relaxed) != 1
    {
        return TestResult::Fail("core metadata still needs a write per mapping");
    }
    let short = narf_lib::tcb_arena::TcbArc::new(Capture::new(usize::MAX, 317));
    if write_metadata(
        0,
        &DumpSink::File(short.clone()),
        u64::MAX,
        &ehdr,
        &phdrs,
        &notes,
    )
    .is_err()
    {
        return TestResult::Fail("a sink of short writes was refused");
    }
    let written = short.bytes.lock().clone();
    if *full.bytes.lock() != written {
        return TestResult::Fail("short metadata writes did not preserve every byte");
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/coredump",
    smoke_coredump_metadata_batches_writes_and_retries_short_writes
);

fn smoke_coredump_zero_write_is_an_error() -> TestResult {
    let file = narf_lib::tcb_arena::TcbArc::new(Capture::new(4096, 0));
    if write_at(0, &DumpSink::File(file.clone()), u64::MAX, 0, b"core").is_ok() {
        return TestResult::Fail("a zero-length write reported a completed core");
    }
    TestResult::Pass
}
kernel_test_in!("userspace/coredump", smoke_coredump_zero_write_is_an_error);

/// Linux `vma_dump_size` dumps nothing for VM_IO/VM_PFNMAP mappings. A DRM
/// VRAM BAR mapping (WriteCombining device frames, here at 992 GiB, far above
/// the direct map) keeps its PT_LOAD size but no file bytes; reading it
/// through `kernel_ptr` faulted the kernel and froze the machine.
fn smoke_coredump_skips_device_mappings() -> TestResult {
    use narf_memory::address_space::{Region, RegionPerms};
    let bar = PhysAddr::new(0xf8_0000_0000);
    let Ok(backing) = narf_memory::region_backing::RegionBacking::try_from_slice(&[bar]) else {
        return TestResult::Fail("backing allocation");
    };
    let shared = RegionPerms(
        RegionPerms::READ.0
            | RegionPerms::WRITE.0
            | RegionPerms::SHARED.0
            | RegionPerms::LOCK_EXEMPT.0,
    );
    let device = Region {
        base: narf_memory::VirtAddr::new(0x7000_0000),
        len: 4096,
        perms: shared.with_memory_type(narf_memory::MemoryType::WriteCombining),
        phys: backing.clone(),
    };
    let write_back = Region {
        perms: shared,
        ..device.clone()
    };
    let anon = Region {
        perms: RegionPerms(RegionPerms::READ.0 | RegionPerms::WRITE.0),
        ..device.clone()
    };
    // What these mappings are says how much of them is dumped, not a page.
    let space = AddressSpace::empty();
    if dump_len(&space, &device, DEFAULT_FILTER) != 0 {
        return TestResult::Fail("device (VRAM BAR) mapping would be read into the core");
    }
    if dump_len(&space, &write_back, DEFAULT_FILTER) != 4096
        || dump_len(&space, &anon, DEFAULT_FILTER) != 4096
    {
        return TestResult::Fail("write-back mappings must still be dumped");
    }
    // The per-page guard: a non-RAM frame is never dereferenced.
    if narf_memory::frame::is_system_ram(bar) {
        return TestResult::Fail("a 992 GiB BAR frame classified as System RAM");
    }
    let at = write_back.base.as_u64();
    if space.map_region(write_back).is_err() {
        return TestResult::Fail("device mapping fixture");
    }
    if space.read_dump_page(at, &mut [0; 4]) {
        return TestResult::Fail("a non-RAM frame was read for the core");
    }
    TestResult::Pass
}
kernel_test_in!("userspace/coredump", smoke_coredump_skips_device_mappings);

/// `vma_dump_size`: a `VM_DONTDUMP` mapping (a perf ring: shared System RAM a
/// driver lent the process) keeps its PT_LOAD but no bytes, whatever
/// `coredump_filter` asks for; its neighbours are dumped as before.
fn smoke_coredump_skips_dont_dump_mappings() -> TestResult {
    use narf_memory::address_space::{Region, RegionPerms as P};
    let Ok(frame) = narf_memory::alloc_frame() else {
        return TestResult::Skip("out of frames");
    };
    let Ok(backing) =
        narf_memory::region_backing::RegionBacking::try_from_slice(&[frame.start_address()])
    else {
        narf_memory::free_frame(frame);
        return TestResult::Fail("backing allocation");
    };
    let ring = Region {
        base: narf_memory::VirtAddr::new(0x7000_0000),
        len: 4096,
        perms: P(P::READ.0
            | P::WRITE.0
            | P::SHARED.0
            | P::EXTERNAL_REFS.0
            | P::LOCK_EXEMPT.0
            | P::PINNABLE_RAM.0),
        phys: backing,
    };
    let after = Region {
        base: narf_memory::VirtAddr::new(0x7000_1000),
        ..ring.clone()
    };
    let dont_dump = [(0x7000_0000, 4096)];
    let space = AddressSpace::empty();
    let verdict = if vma_dump_size(&space, &ring, 0xff, &[]) != 4096 {
        Some("a shared RAM mapping was not dumped without VM_DONTDUMP")
    } else if vma_dump_size(&space, &ring, 0xff, &dont_dump) != 0 {
        Some("a VM_DONTDUMP mapping was dumped")
    } else if vma_dump_size(&space, &after, 0xff, &dont_dump) != 4096 {
        Some("the mapping after a VM_DONTDUMP one was left out")
    } else {
        None
    };
    drop((ring, after));
    narf_memory::free_frame(frame);
    verdict.map_or(TestResult::Pass, TestResult::Fail)
}
kernel_test_in!(
    "userspace/coredump",
    smoke_coredump_skips_dont_dump_mappings
);

/// `vma_dump_size`: which kinds of mappings each bit of coredump_filter stands
/// for.
fn smoke_coredump_filter_selects_mappings() -> TestResult {
    use narf_memory::address_space::{Region, RegionPerms as P};
    let Ok(frame) = narf_memory::alloc_frame() else {
        return TestResult::Skip("out of frames");
    };
    let owned = frame;
    let frame = owned.start_address();
    let page = frame.kernel_mut_ptr::<[u8; 4]>();
    // SAFETY: a fresh frame, mapped by the direct map and nobody else's.
    unsafe { page.write(*b"\x7fELF") };
    let region = |perms| Region {
        base: narf_memory::VirtAddr::new(0x7000_0000),
        len: 2 * 4096,
        perms: P(perms),
        phys: alloc::vec![frame; 2].into(),
    };
    let rw = P::READ.0 | P::WRITE.0;
    let anonymous = region(rw);
    let shmem = region(rw | P::SHARED.0 | P::EXTERNAL_REFS.0 | P::SHMEM.0);
    let file = region(rw | P::SHARED.0 | P::EXTERNAL_REFS.0 | P::FILE_DEMAND.0);
    let text = region(P::READ.0 | P::EXEC.0 | P::FILE_DEMAND.0);
    let data = region(rw | P::FILE_DEMAND.0);
    const WHOLE: u64 = 2 * 4096;
    // For each filter: anonymous, shared memory, shared file, text, data.
    let table: [(u32, [u64; 5]); 7] = [
        (DEFAULT_FILTER, [WHOLE, WHOLE, 0, 4096, WHOLE]),
        (0, [0, 0, 0, 0, 0]),
        (1 << 0, [WHOLE, 0, 0, 0, WHOLE]),
        (1 << 1, [0, WHOLE, 0, 0, 0]),
        (1 << 2, [0, 0, 0, WHOLE, WHOLE]),
        (1 << 3, [0, 0, WHOLE, 0, 0]),
        (1 << 4, [0, 0, 0, 4096, 4096]),
    ];
    // What the ELF header is read from: shared, so that the test keeps its
    // frame.
    let space = AddressSpace::empty();
    if space.map_region(region(P::READ.0 | P::SHARED.0)).is_err() {
        narf_memory::free_frame(owned);
        return TestResult::Fail("mapping fixture");
    }
    let right = table.iter().all(|(filter, want)| {
        [&anonymous, &shmem, &file, &text, &data].map(|region| dump_len(&space, region, *filter))
            == *want
    });
    // SAFETY: as above.
    unsafe { page.write([0; 4]) };
    let plain = dump_len(&space, &text, DEFAULT_FILTER);
    drop(space);
    narf_memory::free_frame(owned);
    if !right {
        return TestResult::Fail("a filter bit selected the wrong mappings");
    }
    if plain != 0 {
        return TestResult::Fail("only a page that starts an ELF file is dumped for its headers");
    }
    TestResult::Pass
}
kernel_test_in!("userspace/coredump", smoke_coredump_filter_selects_mappings);

/// `get_dump_page`: the core has what the process maps when a page's turn
/// comes, whatever the page's protection, and zeros where a task that shares
/// the memory has unmapped a page since the dump began. The unmapped page's
/// frame is not looked at again.
fn smoke_coredump_pages_are_the_process_own() -> TestResult {
    use narf_memory::address_space::{Region, RegionPerms as P};
    const BASE: u64 = 0x7000_0000;
    let mut frames = Vec::new();
    for byte in [0x41u8, 0x42] {
        let Ok(frame) = narf_memory::alloc_frame() else {
            for frame in frames {
                narf_memory::free_frame(frame);
            }
            return TestResult::Skip("out of frames");
        };
        // SAFETY: a fresh frame, mapped by the direct map and nobody else's.
        unsafe {
            frame
                .start_address()
                .kernel_mut_ptr::<u8>()
                .write_bytes(byte, 4096)
        };
        frames.push(frame);
    }
    let region = |pages: usize, perms: P| Region {
        base: narf_memory::VirtAddr::new(BASE),
        len: pages as u64 * 4096,
        perms,
        phys: frames[..pages]
            .iter()
            .map(|frame| frame.start_address())
            .collect(),
    };
    let space = AddressSpace::empty();
    let verdict = (|| -> Result<(), &'static str> {
        // Shared, so that the test keeps the frames.
        space
            .map_region(region(2, P(P::READ.0 | P::SHARED.0)))
            .map_err(|_| "mapping fixture")?;
        let snapshot = space.regions_snapshot();
        let loads = [Elf64_Phdr {
            p_type: 1,
            p_offset: 4096,
            p_filesz: 2 * 4096,
            ..Default::default()
        }];
        let dump = || -> Result<[u8; 4], &'static str> {
            let file = narf_lib::tcb_arena::TcbArc::new(Capture::new(usize::MAX, usize::MAX));
            let sink = DumpSink::File(file.clone());
            write_segments(0, &space, &snapshot, &loads, &sink, u64::MAX)
                .map_err(|_| "writing the segments failed")?;
            let bytes = file.bytes.lock();
            if bytes.len() != 3 * 4096 {
                return Err("the segment has the wrong size");
            }
            Ok([
                bytes[4096],
                bytes[2 * 4096 - 1],
                bytes[2 * 4096],
                bytes[3 * 4096 - 1],
            ])
        };
        if dump()? != [0x41, 0x41, 0x42, 0x42] {
            return Err("a mapped page is not in the core");
        }
        space
            .unmap_region(narf_memory::VirtAddr::new(BASE))
            .map_err(|_| "unmap fixture")?;
        space
            .map_region(region(1, P::SHARED))
            .map_err(|_| "PROT_NONE mapping fixture")?;
        if dump()? != [0x41, 0x41, 0, 0] {
            return Err("the core has a page that the process no longer maps");
        }
        Ok(())
    })();
    drop(space);
    for frame in frames {
        narf_memory::free_frame(frame);
    }
    verdict.map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!(
    "userspace/coredump",
    smoke_coredump_pages_are_the_process_own
);

fn smoke_coredump_sparse_anonymous_trimmed() -> TestResult {
    use narf_memory::address_space::{Region, RegionPerms};
    let anon_perms = RegionPerms(RegionPerms::READ.0 | RegionPerms::WRITE.0);
    let empty_region = Region {
        base: narf_memory::VirtAddr::new(0x1000_0000),
        len: 64 * 1024 * 1024,
        perms: anon_perms,
        phys: narf_memory::region_backing::RegionBacking::new(),
    };
    let space = AddressSpace::empty();
    if dump_len(&space, &empty_region, DEFAULT_FILTER) != 0 {
        return TestResult::Fail("unbacked sparse region must dump 0 bytes");
    }

    let mut sparse_backing = narf_memory::region_backing::RegionBacking::new();
    if sparse_backing.reserve_slot(2).is_err() {
        return TestResult::Fail("backing reservation failed");
    }
    if let Some(slot) = sparse_backing.get_mut(2) {
        *slot = PhysAddr::new(0x2000);
    } else {
        return TestResult::Fail("backing slot 2 absent");
    }
    let sparse_region = Region {
        base: narf_memory::VirtAddr::new(0x1000_0000),
        len: 64 * 1024 * 1024,
        perms: anon_perms,
        phys: sparse_backing,
    };
    if dump_len(&space, &sparse_region, DEFAULT_FILTER) != 3 * 4096 {
        return TestResult::Fail("sparse region must only dump up to highest resident page");
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/coredump",
    smoke_coredump_sparse_anonymous_trimmed
);

static DUMP_WAKES: AtomicUsize = AtomicUsize::new(0);
static RETAINED_WRITE: IrqSafeSpinLock<Option<OwnedDumpWrite>> = IrqSafeSpinLock::new(None);

fn retain_fixture_write(write: OwnedDumpWrite) {
    *RETAINED_WRITE.lock() = Some(write);
}

struct SignalFixture(u64);
impl SignalFixture {
    fn new(task: u64) -> Self {
        crate::handlers::__test_signal_reset();
        crate::handlers::signal_waker_init();
        Self(task)
    }
}
impl Drop for SignalFixture {
    fn drop(&mut self) {
        crate::handlers::clear_signal_pending(self.0, 9);
        crate::handlers::drop_signal_waker(self.0);
        RETAINED_WRITE.lock().take();
    }
}

struct WaitingWrite {
    ready: Arc<core::sync::atomic::AtomicBool>,
    drops: Arc<AtomicUsize>,
}
impl Future for WaitingWrite {
    type Output = Result<usize, FsError>;
    fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Self::Output> {
        if self.ready.load(Ordering::Acquire) {
            Poll::Ready(Ok(4))
        } else {
            Poll::Pending
        }
    }
}
impl Drop for WaitingWrite {
    fn drop(&mut self) {
        self.drops.fetch_add(1, Ordering::Relaxed);
    }
}
fn fixture_waker() -> core::task::Waker {
    use core::task::{RawWaker, RawWakerVTable, Waker};
    unsafe fn clone(_: *const ()) -> RawWaker {
        RawWaker::new(core::ptr::null(), &VTABLE)
    }
    unsafe fn wake(_: *const ()) {
        DUMP_WAKES.fetch_add(1, Ordering::Relaxed);
    }
    unsafe fn drop(_: *const ()) {}
    static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, wake, wake, drop);
    // SAFETY: the vtable touches only a static atomic and ignores the pointer.
    unsafe { Waker::from_raw(RawWaker::new(core::ptr::null(), &VTABLE)) }
}

fn smoke_coredump_sigkill_wakes_pending_owned_write() -> TestResult {
    const TASK: u64 = 0x0c0d_e519;
    let _signals = SignalFixture::new(TASK);
    DUMP_WAKES.store(0, Ordering::Relaxed);
    let ready = Arc::new(core::sync::atomic::AtomicBool::new(false));
    let drops = Arc::new(AtomicUsize::new(0));
    let waker = fixture_waker();
    let mut cx = Context::from_waker(&waker);
    let mut write = DumpWrite {
        task: TASK,
        write: Some(Box::pin(WaitingWrite {
            ready: ready.clone(),
            drops: drops.clone(),
        })),
        started: false,
        drain: retain_fixture_write,
    };
    if Pin::new(&mut write).poll(&mut cx) != Poll::Pending
        || !crate::handlers::dbg_has_signal_waker(TASK)
    {
        return TestResult::Fail("pending core write did not arm a signal wake");
    }
    // The I/O future never wakes itself. Only the fatal signal wakes this
    // same executor waker, so poll_blocking can resume and observe the kill.
    crate::handlers::raise_signal_pending(TASK, 9);
    if DUMP_WAKES.load(Ordering::Relaxed) != 1
        || Pin::new(&mut write).poll(&mut cx) != Poll::Ready(Err(DumpWriteError::Killed))
    {
        return TestResult::Fail("SIGKILL did not interrupt a never-waking core write");
    }
    drop(write);
    if drops.load(Ordering::Relaxed) != 0 || crate::handlers::dbg_has_signal_waker(TASK) {
        return TestResult::Fail("cancel dropped in-flight ownership or left a stale signal waker");
    }
    let Some(mut retained) = RETAINED_WRITE.lock().take() else {
        return TestResult::Fail("pending write was not retained for terminal completion");
    };
    if retained.as_mut().poll(&mut cx) != Poll::Pending {
        return TestResult::Fail("retained write invented completion");
    }
    ready.store(true, Ordering::Release);
    if retained.as_mut().poll(&mut cx) != Poll::Ready(Ok(4)) {
        return TestResult::Fail("retained write could not finish");
    }
    drop(retained);
    if drops.load(Ordering::Relaxed) != 1 {
        return TestResult::Fail(
            "core I/O ownership not released exactly once at terminal completion",
        );
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/coredump",
    smoke_coredump_sigkill_wakes_pending_owned_write
);

fn smoke_coredump_cancel_before_first_poll_posts_no_io() -> TestResult {
    const TASK: u64 = 0x0c0d_e520;
    let _signals = SignalFixture::new(TASK);
    crate::handlers::raise_signal_pending(TASK, 9);
    let ready = Arc::new(core::sync::atomic::AtomicBool::new(false));
    let drops = Arc::new(AtomicUsize::new(0));
    let waker = fixture_waker();
    let mut cx = Context::from_waker(&waker);
    let mut write = DumpWrite {
        task: TASK,
        write: Some(Box::pin(WaitingWrite {
            ready,
            drops: drops.clone(),
        })),
        started: false,
        drain: retain_fixture_write,
    };
    let result = Pin::new(&mut write).poll(&mut cx);
    drop(write);
    if result != Poll::Ready(Err(DumpWriteError::Killed))
        || drops.load(Ordering::Relaxed) != 1
        || RETAINED_WRITE.lock().is_some()
    {
        return TestResult::Fail("preexisting kill posted I/O or falsely completed the dump");
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/coredump",
    smoke_coredump_cancel_before_first_poll_posts_no_io
);

fn smoke_coredump_large_metadata_uses_bounded_writes() -> TestResult {
    let (ehdr, phdrs, notes) = fixture(3000);
    let file = narf_lib::tcb_arena::TcbArc::new(Capture::new(usize::MAX, usize::MAX));
    if write_metadata(
        0,
        &DumpSink::File(file.clone()),
        u64::MAX,
        &ehdr,
        &phdrs,
        &notes,
    )
    .is_err()
        || file.calls.load(Ordering::Relaxed) != 3
    {
        return TestResult::Fail("large core metadata was not split into bounded writes");
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/coredump",
    smoke_coredump_large_metadata_uses_bounded_writes
);

fn name_args<'a>(comm: &'a str, exe: Option<&'a str>) -> CoreNameArgs<'a> {
    CoreNameArgs {
        tgid: 454,
        own_tgid: 7,
        tid: 584,
        own_tid: 9,
        uid: 1000,
        gid: 100,
        dumpable: 1,
        signal: 6,
        time: 1_700_000_000,
        hostname: "host/name",
        comm,
        exe,
        limit: u64::MAX,
        cpu: 3,
    }
}

/// systemd-coredump's pattern is a pipe: Linux hands the dump to the helper
/// and writes no file anywhere. Treating every pattern as the file name
/// `core` is what put a `/core` on a root filesystem.
fn smoke_coredump_pipe_and_socket_patterns_name_no_file() -> TestResult {
    let args = name_args("systemd-localed", Some("/usr/lib/systemd/systemd-localed"));
    let pipe = "|/usr/lib/systemd/systemd-coredump %P %u %g %s %t %c %h %d %F";
    let expected: [&str; 10] = [
        "/usr/lib/systemd/systemd-coredump",
        "454",
        "1000",
        "100",
        "6",
        "1700000000",
        "18446744073709551615",
        "host!name",
        "1",
        "3",
    ];
    for uses_pid in [false, true] {
        match core_target(pipe, uses_pid, &args) {
            CoreTarget::Pipe {
                argv,
                needs_pidfd: true,
            } if argv_matches(&argv, &expected) => {}
            _ => {
                return TestResult::Fail(
                    "a pipe core_pattern was not split and expanded as Linux splits it",
                );
            }
        }
    }
    if core_target("@/run/coredump.sock", false, &args) != CoreTarget::Socket {
        return TestResult::Fail("a socket core_pattern was treated as a file name");
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/coredump",
    smoke_coredump_pipe_and_socket_patterns_name_no_file
);

fn argv_matches(argv: &[String], expected: &[&str]) -> bool {
    argv.len() == expected.len() && argv.iter().zip(expected.iter()).all(|(a, b)| a == b)
}

/// `coredump_parse` for a pipe pattern: split on spaces *before* `%`
/// expansion, so a specifier expanding to a space does not split an
/// argument, and `%F` asks for the crashing tgid's pidfd at fd 3.
fn smoke_coredump_pipe_argv_expands_like_linux() -> TestResult {
    let args = name_args("my comm", Some("/usr/bin/tool"));
    // A comm with a space stays one argument.
    match core_target("|/bin/echo %e", false, &args) {
        CoreTarget::Pipe {
            argv,
            needs_pidfd: false,
        } if argv_matches(&argv, &["/bin/echo", "my comm"]) => {}
        _ => return TestResult::Fail("a pipe argument with a space was split"),
    }
    match core_target("|helper %F", false, &args) {
        CoreTarget::Pipe {
            argv,
            needs_pidfd: true,
        } if argv_matches(&argv, &["helper", "3"]) => {}
        _ => return TestResult::Fail("%F did not ask for a pidfd at fd 3"),
    }
    // A bare `|` names no program.
    match core_target("|", false, &args) {
        CoreTarget::Pipe {
            argv,
            needs_pidfd: false,
        } if argv.is_empty() => {}
        _ => return TestResult::Fail("a bare pipe pattern was not an empty argv"),
    }
    // Runs of spaces are one separator, as in `argv_split`.
    match core_target("|/bin/true  %p", false, &args) {
        CoreTarget::Pipe {
            argv,
            needs_pidfd: false,
        } if argv_matches(&argv, &["/bin/true", "7"]) => {}
        _ => return TestResult::Fail("a pipe pattern with doubled spaces mis-split"),
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/coredump",
    smoke_coredump_pipe_argv_expands_like_linux
);

/// A small pipe dump roundtrips byte-for-byte through a real `pipe_pair`.
fn smoke_pipe_dump_write_small_payload_roundtrips() -> TestResult {
    let (rd, wr) = crate::pipe::pipe_pair();
    let payload = b"ELF core bytes";
    if write_pipe(0, &wr, payload).is_err() {
        return TestResult::Fail("a small pipe dump write failed with a live reader");
    }
    let waker = fixture_waker();
    let mut cx = Context::from_waker(&waker);
    let mut buf = [0u8; 64];
    let mut read = rd.read(0, &mut buf);
    let outcome = read.as_mut().poll(&mut cx);
    drop(read);
    match outcome {
        Poll::Ready(Ok(n)) if &buf[..n] == payload => TestResult::Pass,
        _ => TestResult::Fail("pipe dump bytes did not roundtrip"),
    }
}
kernel_test_in!(
    "userspace/coredump",
    smoke_pipe_dump_write_small_payload_roundtrips
);

/// A dump larger than the 64 KiB ring streams through it: the writer parks
/// on full and resumes as the reader drains, with every byte intact.
fn smoke_pipe_dump_write_parks_on_full_pipe_and_streams() -> TestResult {
    let (rd, wr) = crate::pipe::pipe_pair();
    let payload: Vec<u8> = (0..200 * 1024).map(|i| (i % 251) as u8).collect();
    let mut received: Vec<u8> = Vec::new();
    let waker = fixture_waker();
    let mut cx = Context::from_waker(&waker);
    let mut written = 0usize;
    while written < payload.len() {
        let mut write = PipeDumpWrite::new(0, &wr, &payload[written..]);
        match Pin::new(&mut write).poll(&mut cx) {
            Poll::Ready(Ok(n)) => {
                if n == 0 || n > payload.len() - written {
                    return TestResult::Fail("pipe dump write reported an impossible count");
                }
                written += n;
            }
            Poll::Ready(Err(_)) => {
                return TestResult::Fail("pipe dump write failed with a live reader");
            }
            Poll::Pending => {
                // The ring is full: drop the parked write (it disarms) and
                // drain, then drive the remainder.
                drop(write);
                if let Err(fail) = drain_pipe(&rd, &mut received, &mut cx) {
                    return fail;
                }
            }
        }
    }
    if let Err(fail) = drain_pipe(&rd, &mut received, &mut cx) {
        return fail;
    }
    if received != payload {
        return TestResult::Fail("a pipe dump larger than the ring lost or reordered bytes");
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/coredump",
    smoke_pipe_dump_write_parks_on_full_pipe_and_streams
);

/// Read everything currently in the pipe into `received`, stopping when the
/// ring is empty (`WouldBlock` with a live writer) — not at EOF.
fn drain_pipe(
    rd: &crate::pipe::PipeRead,
    received: &mut Vec<u8>,
    cx: &mut Context<'_>,
) -> Result<(), TestResult> {
    loop {
        let mut buf = [0u8; 8192];
        let mut read = rd.read(0, &mut buf);
        let outcome = read.as_mut().poll(cx);
        drop(read);
        match outcome {
            Poll::Ready(Ok(0)) => {
                return Err(TestResult::Fail(
                    "pipe read returned EOF with a live writer",
                ));
            }
            Poll::Ready(Ok(n)) => received.extend_from_slice(&buf[..n]),
            Poll::Ready(Err(FsError::WouldBlock)) => return Ok(()),
            Poll::Ready(Err(_)) => {
                return Err(TestResult::Fail("pipe read failed while draining"));
            }
            Poll::Pending => {
                return Err(TestResult::Fail("pipe read parked with data available"));
            }
        }
    }
}

/// A helper that exits (or never starts reading) turns the dump into a
/// truncated one: the writer gets `BrokenPipe`, not a spin or a hang.
fn smoke_pipe_dump_write_broken_pipe() -> TestResult {
    let (rd, wr) = crate::pipe::pipe_pair();
    drop(rd);
    match write_pipe(0, &wr, b"core") {
        Err(DumpWriteError::Filesystem(FsError::BrokenPipe)) => TestResult::Pass,
        _ => TestResult::Fail("writing a core to a closed helper was not BrokenPipe"),
    }
}
kernel_test_in!("userspace/coredump", smoke_pipe_dump_write_broken_pipe);

/// `shutdown_write` delivers EOF to the reader while the write end stays
/// open for the `core_pipe_limit` wait, and the reader closing latches
/// `POLL_ERR` for that wait to observe.
fn smoke_pipe_shutdown_write_delivers_eof() -> TestResult {
    let (rd, wr) = crate::pipe::pipe_pair();
    wr.shutdown_write();
    let waker = fixture_waker();
    let mut cx = Context::from_waker(&waker);
    let mut buf = [0u8; 16];
    let mut read = rd.read(0, &mut buf);
    let outcome = read.as_mut().poll(&mut cx);
    drop(read);
    match outcome {
        Poll::Ready(Ok(0)) => {}
        _ => return TestResult::Fail("a shut-down write end did not deliver EOF"),
    }
    drop(rd);
    if wr.poll_readiness() & narf_filesystem::POLL_ERR == 0 {
        return TestResult::Fail("a reader close did not latch POLL_ERR on the write end");
    }
    let mut closed = PipeReaderClosed::new(0, &wr);
    match Pin::new(&mut closed).poll(&mut cx) {
        Poll::Ready(Ok(())) => TestResult::Pass,
        _ => TestResult::Fail("the reader-close wait did not complete after the reader closed"),
    }
}
kernel_test_in!("userspace/coredump", smoke_pipe_shutdown_write_delivers_eof);

/// The `core_pipe_limit` sysctl is restored to 0 (unlimited) on every exit
/// from the guard test, so no other test inherits a limit.
struct RestorePipeLimit;
impl Drop for RestorePipeLimit {
    fn drop(&mut self) {
        let _ = narf_filesystem::procfs::sys_kernel::set_core_pipe_limit(0);
    }
}

fn smoke_pipe_limit_guard_caps_concurrent_dumps() -> TestResult {
    let _restore = RestorePipeLimit;
    if narf_filesystem::procfs::sys_kernel::set_core_pipe_limit(1).is_err() {
        return TestResult::Fail("could not set core_pipe_limit");
    }
    let first = PipeLimitGuard::acquire();
    if first.is_none() {
        return TestResult::Fail("the first pipe dump was refused with room for one");
    }
    if PipeLimitGuard::acquire().is_some() {
        return TestResult::Fail("a second pipe dump was admitted over core_pipe_limit");
    }
    drop(first);
    if PipeLimitGuard::acquire().is_none() {
        return TestResult::Fail("a pipe dump was refused after the first guard dropped");
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/coredump",
    smoke_pipe_limit_guard_caps_concurrent_dumps
);

/// `coredump_parse`'s template expansion, specifier by specifier.
fn smoke_coredump_file_pattern_expands_like_linux() -> TestResult {
    let args = name_args("my/comm", Some("/usr/bin/tool"));
    let cases: [(&str, bool, &str); 10] = [
        ("core", false, "core"),
        // core_uses_pid appends what %p stands for, only when the pattern has no
        // %p. That is the id in the PID namespace of the process.
        ("core", true, "core.7"),
        ("core.%p", true, "core.7"),
        ("core.%P", true, "core.454.7"),
        (
            "/var/crash/%e.%s.%u.%g.%t",
            false,
            "/var/crash/my!comm.6.1000.100.1700000000",
        ),
        ("%h-%f-%E", false, "host!name-tool-!usr!bin!tool"),
        ("%P.%i.%I.%d.%C", false, "454.9.584.1.3"),
        ("%c", false, "18446744073709551615"),
        // %% is a percent; an unknown specifier, %F and a trailing % vanish.
        ("a%%b%Zc%F", false, "a%bc"),
        ("core%", false, "core"),
    ];
    for (pattern, uses_pid, expected) in cases {
        match core_target(pattern, uses_pid, &args) {
            CoreTarget::File(name) if name == expected => {}
            _ => return TestResult::Fail("a core file pattern did not expand as Linux expands it"),
        }
    }
    match core_target("%f|%E", false, &name_args("comm", None)) {
        CoreTarget::File(name) if name == "comm (path unknown)|comm (path unknown)" => {}
        _ => return TestResult::Fail("an unknown executable path was not reported as such"),
    }
    // Every component stays one, and one that is a name.
    for (comm, expected) in [
        ("..", "/crash/!./core"),
        (".", "/crash/!/core"),
        ("", "/crash/!/core"),
    ] {
        match core_target("/crash/%e/core", false, &name_args(comm, None)) {
            CoreTarget::File(name) if name == expected => {}
            _ => return TestResult::Fail("a substituted name moved the core to another directory"),
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/coredump",
    smoke_coredump_file_pattern_expands_like_linux
);

/// The notes of a core follow `write_note_info`: the dying thread's
/// `NT_PRSTATUS`, the process notes, then its regset notes, each under its
/// `core_note_name` — `NT_PRFPREG` as "CORE", the rest as "LINUX".
fn smoke_coredump_has_the_thread_regsets() -> TestResult {
    /// The (name, type, size) of each note in `buf`.
    fn notes(buf: &[u8]) -> Vec<(Vec<u8>, u32, usize)> {
        let mut out = Vec::new();
        let mut at = 0;
        let word = |at: usize| u32::from_ne_bytes([buf[at], buf[at + 1], buf[at + 2], buf[at + 3]]);
        while at + 12 <= buf.len() {
            let (namesz, descsz, n_type) = (word(at) as usize, word(at + 4) as usize, word(at + 8));
            let name = buf[at + 12..at + 12 + namesz.saturating_sub(1)].to_vec();
            at += 12 + namesz.div_ceil(4) * 4;
            out.push((name, n_type, descsz));
            at += descsz.div_ceil(4) * 4;
        }
        out
    }
    const TASK: u64 = 0x7e57_c0de;
    #[cfg(target_arch = "x86_64")]
    let regsets = crate::user_task::__test_with_task_fpu(TASK, || thread_regset_notes(TASK, None));
    #[cfg(not(target_arch = "x86_64"))]
    let regsets = thread_regset_notes(TASK, Some(&[0u8; crate::syscall::USER_FP_BYTES]));
    let buf = build_note_segment_with_regsets(
        &user_regs_struct::default(),
        11,
        &__test_prpsinfo(4242, b"crash"),
        &[0u8; 16],
        &regsets,
    );
    let got = notes(&buf);
    let kinds: Vec<(&[u8], u32)> = got.iter().map(|(n, t, _)| (n.as_slice(), *t)).collect();
    #[cfg(target_arch = "x86_64")]
    let want: Vec<(&[u8], u32, usize)> = {
        let mut w = alloc::vec![
            (&b"CORE"[..], 1, 0),
            (&b"CORE"[..], 3, 0),
            (&b"CORE"[..], 6, 0)
        ];
        w.push((&b"CORE"[..], 2, 512));
        let mask = narf_arch::x86_64::xsave::task_xfeatures();
        if mask != 0 {
            w.push((
                &b"LINUX"[..],
                0x202,
                narf_arch::x86_64::xsave::area_size_for_mask(mask),
            ));
        }
        w
    };
    #[cfg(not(target_arch = "x86_64"))]
    let want: Vec<(&[u8], u32, usize)> = {
        let mut w = alloc::vec![
            (&b"CORE"[..], 1, 0),
            (&b"CORE"[..], 3, 0),
            (&b"CORE"[..], 6, 0),
            (&b"CORE"[..], 2, 528),
            (&b"LINUX"[..], 0x401, 16),
            (&b"LINUX"[..], 0x402, 264),
            (&b"LINUX"[..], 0x403, 264),
            (&b"LINUX"[..], 0x404, 4),
        ];
        if crate::hwcap::hwcaps().0 & (1 << 30) != 0 {
            w.push((&b"LINUX"[..], 0x406, 16));
            w.push((&b"LINUX"[..], 0x40a, 8));
        }
        w
    };
    if kinds != want.iter().map(|(n, t, _)| (*n, *t)).collect::<Vec<_>>() {
        return TestResult::Fail("the core's notes are not in write_note_info's order and names");
    }
    for ((_, _, got_len), (_, _, want_len)) in got.iter().zip(&want).skip(3) {
        if got_len != want_len {
            return TestResult::Fail("a regset note of the core has the wrong size");
        }
    }
    TestResult::Pass
}
kernel_test_in!("userspace/coredump", smoke_coredump_has_the_thread_regsets);
