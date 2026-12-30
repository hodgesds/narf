// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! btrfs page-cache coherence matrix (#742): the scenarios FAT's
//! matrix pinned down, ported to btrfs's fixtures.
//!
//! * truncate-grow reads zeros (the #692 shape): btrfs grows by
//!   size only — the new range is holes, and its read path serves
//!   holes as zeros — so a grown range must fault and read back as
//!   zeros, never EIO or stale bytes. (The shrink-then-regrow
//!   interaction lives in `abi_truncate_unmap_tests`.)
//! * msync must not clobber `write(2)` (the #688 shape): after a
//!   `pwrite64` through a second open folds new bytes into the
//!   retained frame and its snapshot, an `msync` of the still-clean
//!   mapping must leave the written bytes on disk — and a store
//!   through the mapping followed by `msync(MS_SYNC)` must be what
//!   `read(2)` serves afterwards.

use alloc::sync::Arc;

use narf_filesystem::{FileOps, FsInstance};
use narf_lib::sync::IrqSafeSpinLock;
use narf_memory::{AddressSpace, VirtAddr};

use crate::abi_test_support::*;
use narf_lib::tcb_arena::TcbArc;

const PROT_READ: u64 = 1;
const PROT_WRITE: u64 = 2;
const MAP_SHARED: u64 = 1;
const O_RDWR: u32 = 2;
const PAGE: u64 = 4096;
const MS_SYNC: u64 = 4;

static COH_AS: IrqSafeSpinLock<Option<Arc<AddressSpace>>> = IrqSafeSpinLock::new(None);

fn lookup_coh_as() -> Option<Arc<AddressSpace>> {
    COH_AS.lock().clone()
}

struct Fixture {
    /// The first open, read directly: the filesystem's own answer, with no
    /// file-cache overlay.
    ops1: TcbArc<dyn FileOps>,
    aspace: Arc<AddressSpace>,
    fd1: u64,
    fd2: u64,
}

fn install_fd(ops: &TcbArc<dyn FileOps>) -> Result<u64, &'static str> {
    crate::fd::install(
        FAKE_TASK,
        crate::fd::FdEntry {
            ops: TcbArc::clone(ops),
            offset: 0,
            flags: 0,
            status_flags: O_RDWR,
        },
    )
    .map(u64::from)
    .ok_or("installing the fd failed")
}

/// Mount the btrfs fixture with `narf.txt` seeded with `seed`, open it
/// twice, and run `body` against both fds in a fresh address space.
fn with_btrfs(seed: &[u8], body: impl FnOnce(&Fixture) -> Result<(), &'static str>) -> TestResult {
    with_setup(move || {
        // SAFETY: kernel tests run with paging enabled; the new root
        // inherits only the kernel half and is owned by this fixture.
        let aspace = match unsafe { AddressSpace::new_for_user() } {
            Ok(aspace) => Arc::new(aspace),
            Err(_) => return Err("failed to create the test address space"),
        };
        drop(COH_AS.replace(Some(Arc::clone(&aspace))));
        crate::handlers::install_address_space_lookup(lookup_coh_as);
        let result = (|| {
            // The free-space-tree fixture: the allocator the soak's root
            // uses. On the primary fixture (no free-space tree) the replay
            // ran out of space after a few dozen operations.
            let volume = crate::abi_fault_write_tests::btrfs_volume_with_file_on(
                crate::abi_fault_write_tests::BTRFS_FST_FIXTURE_SPARSE,
                seed,
            )?;
            let open = || {
                crate::handlers::poll_io_to_completion(volume.root().lookup_async("narf.txt"))
                    .and_then(|r| r.ok())
                    .ok_or("lookup of narf.txt failed")
            };
            let ops1 = open()?;
            let ops2 = open()?;
            let fd1 = install_fd(&ops1)?;
            let fd2 = install_fd(&ops2)?;
            body(&Fixture {
                aspace,
                fd1,
                fd2,
                ops1: TcbArc::clone(&ops1),
            })
        })();
        crate::handlers::restore_address_space_lookup(None);
        drop(COH_AS.replace(None));
        result
    })
}

fn map_shared(fd: u64, len: u64) -> Result<u64, &'static str> {
    let args = SyscallArgs {
        arg0: 0,
        arg1: len,
        arg2: PROT_READ | PROT_WRITE,
        arg3: MAP_SHARED,
        arg4: fd,
        arg5: 0,
    };
    match call(Syscall::Mmap.raw(), args) {
        Some(addr) if addr > 0 => Ok(addr as u64),
        _ => Err("MAP_SHARED mmap failed"),
    }
}

fn mapped_frame(aspace: &AddressSpace, va: u64) -> Option<u64> {
    let region = aspace.lookup(VirtAddr::new(va))?;
    let index = ((va & !(PAGE - 1)) - region.base.as_u64()) / PAGE;
    let phys = region.phys.get(index as usize)?.raw();
    (phys != 0).then_some(phys)
}

/// Fault `va` in and return the direct-map alias of its frame, the
/// way `abi_filemap_tests` drives mapped loads and stores.
fn fault(aspace: &AddressSpace, va: u64) -> Result<*mut u8, &'static str> {
    // SAFETY: `aspace` is a live user root and paging is enabled.
    unsafe { aspace.demand_alloc_page(VirtAddr::new(va)) }
        .map_err(|_| "a fault inside the file's EOF was refused")?;
    let phys = mapped_frame(aspace, va).ok_or("the fault left the page unbacked")?;
    Ok(narf_memory::PhysAddr::new(phys).kernel_mut_ptr::<u8>())
}

fn mapped_bytes(ptr: *const u8, len: usize) -> alloc::vec::Vec<u8> {
    // SAFETY: `ptr` is the direct-map alias of a frame the mapping holds.
    unsafe { core::slice::from_raw_parts(ptr, len).to_vec() }
}

fn store(ptr: *mut u8, bytes: &[u8]) {
    // A real store faults on the clean page's read-only PTE first and the
    // write-notify hook records it; through the direct map the test takes
    // that step itself.
    let page = narf_memory::PhysAddr::from_kernel_ptr(ptr).raw() & !0xFFF;
    crate::mapped_file::shared_page_write_fault(page);
    // SAFETY: as `mapped_bytes`; the frame stays mapped for the test.
    unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, bytes.len()) }
}

fn content(len: usize) -> alloc::vec::Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

fn ftruncate(fd: u64, len: u64) -> Result<(), &'static str> {
    match call(Syscall::Ftruncate.raw(), a1(fd, len)) {
        Some(0) => Ok(()),
        _ => Err("ftruncate failed"),
    }
}

fn pread(fd: u64, buf: &mut [u8], offset: u64) -> Result<(), &'static str> {
    match call(
        Syscall::Pread64.raw(),
        a3(fd, buf.as_mut_ptr() as u64, buf.len() as u64, offset),
    ) {
        Some(n) if n == buf.len() as i64 => Ok(()),
        _ => Err("pread was short or failed"),
    }
}

fn pwrite_page(fd: u64, offset: u64, byte: u8) -> Result<(), &'static str> {
    let buf = alloc::vec![byte; PAGE as usize];
    let args = SyscallArgs {
        arg0: fd,
        arg1: buf.as_ptr() as u64,
        arg2: PAGE,
        arg3: offset,
        arg4: 0,
        arg5: 0,
    };
    match call(Syscall::Pwrite64.raw(), args) {
        Some(n) if n == PAGE as i64 => Ok(()),
        _ => Err("pwrite64 failed or was short"),
    }
}

fn msync(addr: u64, len: u64) -> Result<(), &'static str> {
    match call(Syscall::Msync.raw(), a2(addr, len, MS_SYNC)) {
        Some(0) => Ok(()),
        _ => Err("msync(MS_SYNC) failed"),
    }
}

/// The #692 shape on btrfs: a small seeded file, `ftruncate` up to
/// three pages, and the grown range must fault in and read as zeros
/// while the seeded head is untouched.
fn smoke_btrfs_truncate_grow_reads_zeros() -> TestResult {
    with_btrfs(&content(100), |fx| {
        let base = map_shared(fx.fd1, 3 * PAGE)?;
        ftruncate(fx.fd1, 3 * PAGE)?;
        // The grown tail faults in as zeros (holes).
        let tail = fault(&fx.aspace, base + 2 * PAGE)?;
        if mapped_bytes(tail, PAGE as usize).iter().any(|&b| b != 0) {
            return Err("the grown range does not fault in as zeros");
        }
        let mut disk = alloc::vec![0xFFu8; PAGE as usize];
        pread(fx.fd2, &mut disk, 2 * PAGE)?;
        if disk.iter().any(|&b| b != 0) {
            return Err("the grown range does not read as zeros");
        }
        // The boundary page straddling the old EOF: seed, then zeros.
        let mid = fault(&fx.aspace, base + PAGE)?;
        if mapped_bytes(mid, PAGE as usize).iter().any(|&b| b != 0) {
            return Err("the boundary page of the grown range is not zeros");
        }
        let head = fault(&fx.aspace, base)?;
        if mapped_bytes(head, 100) != content(100) {
            return Err("grow damaged the file's seeded head bytes");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/coherence/btrfs",
    smoke_btrfs_truncate_grow_reads_zeros
);

/// The #688 shape on btrfs, two halves on two pages:
/// (a) fault page 0 in, `pwrite64` a full new page through the
///     second open, store *different* bytes through the mapping,
///     `msync` — `read(2)` must serve the stored bytes (the flush
///     wrote the frame, not a snapshot);
/// (b) fault page 1 in, `pwrite64` through the second open, `msync`
///     the still-clean mapping — `read(2)` must still serve the
///     written bytes (the clean snapshot must not clobber the fold).
fn smoke_btrfs_msync_does_not_clobber_write() -> TestResult {
    let seed = content(3 * PAGE as usize - 100);
    with_btrfs(&seed, |fx| {
        let base = map_shared(fx.fd1, 3 * PAGE)?;
        // (a) store + msync wins over the folded write.
        let p0 = fault(&fx.aspace, base)?;
        pwrite_page(fx.fd2, 0, 0xC3)?;
        store(p0, b"mapped-store-wins");
        msync(base, PAGE)?;
        let mut disk = alloc::vec![0u8; 32];
        pread(fx.fd2, &mut disk, 0)?;
        if &disk[..17] != b"mapped-store-wins" {
            return Err("msync did not flush the mapped store over the folded write");
        }
        if disk[17..].iter().any(|&b| b != 0xC3) {
            return Err("msync disturbed the folded bytes past the mapped store");
        }
        // (b) clean msync must not resurrect the seed over the fold.
        let _p1 = fault(&fx.aspace, base + PAGE)?;
        pwrite_page(fx.fd2, PAGE, 0x5A)?;
        msync(base + PAGE, PAGE)?;
        let mut disk1 = alloc::vec![0u8; PAGE as usize];
        pread(fx.fd2, &mut disk1, PAGE)?;
        if disk1.iter().any(|&b| b != 0x5A) {
            return Err("msync of a clean page clobbered the write(2) bytes");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/coherence/btrfs",
    smoke_btrfs_msync_does_not_clobber_write
);

fn munmap(addr: u64, len: u64) -> Result<(), &'static str> {
    match call(Syscall::Munmap.raw(), a2(addr, len, 0)) {
        Some(0) => Ok(()),
        _ => Err("munmap failed"),
    }
}

fn fsync(fd: u64) -> Result<(), &'static str> {
    match call(Syscall::Fsync.raw(), a1(fd, 0)) {
        Some(0) => Ok(()),
        _ => Err("fsync failed"),
    }
}

/// Store `byte` over `[from, to)` of the file through a fresh `MAP_SHARED`
/// mapping of `fd`, then unmap it: the integrity worker's one generation.
fn mapped_generation(
    fx: &Fixture,
    fd: u64,
    len: u64,
    from: u64,
    to: u64,
    byte: u8,
) -> Result<(), &'static str> {
    let base = map_shared(fd, len)?;
    let mut at = from;
    while at < to {
        let page_end = ((at / PAGE) + 1) * PAGE;
        let end = page_end.min(to);
        let ptr = fault(&fx.aspace, base + at)?;
        // `fault` returns the start of the page's frame.
        // SAFETY: `at % PAGE + (end - at) <= PAGE`, inside that frame.
        let ptr = unsafe { ptr.add((at % PAGE) as usize) };
        store(ptr, &alloc::vec![byte; (end - at) as usize]);
        at = end;
    }
    munmap(base, len)
}

/// `[at, at + len)` of the file read through `fd` holds only `byte`.
fn reads_as(fd: u64, at: u64, len: usize, byte: u8) -> Result<bool, &'static str> {
    let mut buf = alloc::vec![0u8; len];
    pread(fd, &mut buf, at)?;
    Ok(buf.iter().all(|b| *b == byte))
}

/// The soak integrity worker's mismatch, op for op (scaled down): store
/// 0x83 through one mapping, unmap, fsync; store 0x77 over an overlapping
/// range through a second mapping, unmap, no msync; then `pread` across the
/// second store. Linux returns 0x77 there every time. It must too: right
/// after the unmap (served from the dirty cache pages), after the cache has
/// written them back, through the open that wrote them and through another,
/// and after the cache has dropped them so a fresh mapping refaults them
/// from the filesystem.
fn smoke_btrfs_read_after_two_mapped_generations() -> TestResult {
    const LEN: u64 = 64 * PAGE;
    let seed = alloc::vec![0x11u8; LEN as usize];
    with_btrfs(&seed, |fx| {
        // Generation 1: 0x83 over [5.3 pages, 37.8 pages), then fsync.
        let (g1_from, g1_to) = (5 * PAGE + 1300, 37 * PAGE + 3300);
        mapped_generation(fx, fx.fd1, LEN, g1_from, g1_to, 0x83)?;
        fsync(fx.fd1)?;
        // Generation 2: 0x77 over [2.1 pages, 33.9 pages), no msync.
        let (g2_from, g2_to) = (2 * PAGE + 500, 33 * PAGE + 3700);
        mapped_generation(fx, fx.fd1, LEN, g2_from, g2_to, 0x77)?;
        // The read that straddles the end of generation 2.
        let (r_from, r_len) = (20 * PAGE + 123, (g2_to - (20 * PAGE + 123)) as usize);
        if !reads_as(fx.fd1, r_from, r_len, 0x77)? {
            return Err("pread right after munmap returned the older generation");
        }
        if !reads_as(fx.fd2, r_from, r_len, 0x77)? {
            return Err(
                "pread through another open right after munmap returned the older generation",
            );
        }
        // The cache writes generation 2 back, as the flusher would.
        let _ = crate::mapped_file::sync_all_files(None);
        if !reads_as(fx.fd1, r_from, r_len, 0x77)? {
            return Err("pread after writeback returned the older generation (same open)");
        }
        if !reads_as(fx.fd2, r_from, r_len, 0x77)? {
            return Err("pread after writeback returned the older generation (other open)");
        }
        // The cache lets go of the pages; a fresh mapping refaults them.
        crate::mapped_file::shrink_all_for_test();
        let base = map_shared(fx.fd2, LEN)?;
        let fresh = fault(&fx.aspace, base + 21 * PAGE)?;
        let page = mapped_bytes(fresh, PAGE as usize);
        munmap(base, LEN)?;
        if page.iter().any(|b| *b != 0x77) {
            return Err("a fresh mapping refaulted the older generation from the filesystem");
        }
        if !reads_as(fx.fd2, r_from, r_len, 0x77)? {
            return Err("pread after the cache dropped its pages returned the older generation");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/coherence/btrfs",
    smoke_btrfs_read_after_two_mapped_generations
);

fn pwrite_range(fd: u64, from: u64, to: u64, byte: u8) -> Result<(), &'static str> {
    let buf = alloc::vec![byte; (to - from) as usize];
    let args = SyscallArgs {
        arg0: fd,
        arg1: buf.as_ptr() as u64,
        arg2: to - from,
        arg3: from,
        arg4: 0,
        arg5: 0,
    };
    match call(Syscall::Pwrite64.raw(), args) {
        Some(n) if n == (to - from) as i64 => Ok(()),
        // A short write is legal: write the rest.
        Some(n) if n > 0 && n < (to - from) as i64 => pwrite_range(fd, from + n as u64, to, byte),
        // Out of space on the small fixture volume: commit, which frees the
        // extents copy-on-write left behind, and try once more.
        Some(-28) => {
            fsync(fd)?;
            match call(Syscall::Pwrite64.raw(), args) {
                Some(n) if n == (to - from) as i64 => Ok(()),
                Some(-28) => Err("pwrite64: ENOSPC even after a commit"),
                _ => Err("pwrite64 failed after a commit"),
            }
        }
        Some(n) if n < 0 => {
            use core::fmt::Write as _;
            let _ = writeln!(narf_console::Writer, "INTEG-PWRITE errno {}", -n);
            Err("pwrite64 failed")
        }
        _ => Err("pwrite64 failed"),
    }
}

/// Soak case (2): pwrite 0xbd over a range, map-store 0xaf over an
/// overlapping one, unmap, then pread from the map-store's first byte: it
/// must read 0xaf — before writeback, after it, through either open.
fn smoke_btrfs_pwrite_then_map_store_then_pread() -> TestResult {
    const LEN: u64 = 64 * PAGE;
    let seed = alloc::vec![0x11u8; LEN as usize];
    with_btrfs(&seed, |fx| {
        let (w_from, w_to) = (5 * PAGE + 1832, 31 * PAGE + 999);
        pwrite_range(fx.fd1, w_from, w_to, 0xbd)?;
        let (m_from, m_to) = (14 * PAGE + 3256, 31 * PAGE + 1096);
        mapped_generation(fx, fx.fd1, LEN, m_from, m_to, 0xaf)?;
        let len = (m_to - m_from) as usize;
        let mut model = seed.clone();
        model[w_from as usize..w_to as usize].fill(0xbd);
        model[m_from as usize..m_to as usize].fill(0xaf);
        for fd in [fx.fd1, fx.fd2] {
            let mut buf = alloc::vec![0u8; len];
            pread(fd, &mut buf, m_from)?;
            if let Some(at) = buf.iter().position(|b| *b != 0xaf) {
                let verdict = diagnose(fx, 0, &model, m_from + at as u64, buf[at]);
                let detail = INTEG_VERDICT.lock().take();
                if let Some(detail) = detail {
                    use core::fmt::Write as _;
                    let _ = writeln!(narf_console::Writer, "INTEG-CASE2 fd {fd}: {detail}");
                }
                return Err(verdict);
            }
        }
        let _ = crate::mapped_file::sync_all_files(None);
        if !reads_as(fx.fd1, m_from, len, 0xaf)? {
            return Err("pread after writeback returned the pwrite's bytes (same open)");
        }
        if !reads_as(fx.fd2, m_from, len, 0xaf)? {
            return Err("pread after writeback returned the pwrite's bytes (other open)");
        }
        crate::mapped_file::shrink_all_for_test();
        if !reads_as(fx.fd2, m_from, len, 0xaf)? {
            return Err("pread after the cache dropped its pages returned the pwrite's bytes");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/coherence/btrfs",
    smoke_btrfs_pwrite_then_map_store_then_pread
);

/// Soak case (1): two map-store generations, then a fresh mapping of a
/// page both covered: it must show the second generation, before and after
/// writeback and after the cache let go of the page.
fn smoke_btrfs_two_map_stores_then_fresh_map() -> TestResult {
    const LEN: u64 = 64 * PAGE;
    let seed = alloc::vec![0x11u8; LEN as usize];
    with_btrfs(&seed, |fx| {
        mapped_generation(fx, fx.fd1, LEN, 3 * PAGE + 1808, 40 * PAGE + 2042, 0xc1)?;
        mapped_generation(fx, fx.fd1, LEN, 2 * PAGE + 2424, 25 * PAGE + 2544, 0x93)?;
        let fresh = |fd: u64| -> Result<bool, &'static str> {
            let base = map_shared(fd, LEN)?;
            let ptr = fault(&fx.aspace, base + 20 * PAGE)?;
            let page = mapped_bytes(ptr, PAGE as usize);
            munmap(base, LEN)?;
            Ok(page.iter().all(|b| *b == 0x93))
        };
        if !fresh(fx.fd2)? {
            return Err("a fresh mapping showed the first generation before writeback");
        }
        let _ = crate::mapped_file::sync_all_files(None);
        if !fresh(fx.fd2)? {
            return Err("a fresh mapping showed the first generation after writeback");
        }
        crate::mapped_file::shrink_all_for_test();
        if !fresh(fx.fd2)? {
            return Err("a fresh mapping refaulted the first generation from the filesystem");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/coherence/btrfs",
    smoke_btrfs_two_map_stores_then_fresh_map
);

/// Two caches in front of one file's bytes, on btrfs: warm every read cache
/// that sits in front of them — the read(2)-path readahead (sequential
/// 64 KiB preads, `pread64`'s own chunk size, populate the mapped-file cache
/// ahead of the stream) and btrfs's verified-window cache (a repeated
/// 64 KiB pread of committed data is served from it) — then store through a
/// mapping into both the read window and the readahead window, unmap, and
/// pread the same 64 KiB windows: before writeback, after it, after a
/// commit, and after the mapped-file cache dropped its pages so the
/// filesystem alone answers. Every read must show the stores.
fn smoke_btrfs_readahead_warm_windows_then_map_store() -> TestResult {
    const LEN: u64 = 64 * PAGE;
    const WIN: usize = 64 * 1024;
    let seed = content(LEN as usize);
    with_btrfs(&seed, |fx| {
        // Commit the seed so its checksums exist: btrfs caches only
        // verified windows.
        fsync(fx.fd1)?;
        let mut buf = alloc::vec![0u8; WIN];
        // Sequential: the second read confirms the stream and populates
        // [128 KiB, 256 KiB) ahead of it.
        pread(fx.fd1, &mut buf, 0)?;
        pread(fx.fd1, &mut buf, WIN as u64)?;
        // The same window again, through the other open: a btrfs window hit.
        let (hits0, _) = narf_drivers_fs_btrfs::decompress_cache::stats();
        pread(fx.fd2, &mut buf, WIN as u64)?;
        let (hits1, _) = narf_drivers_fs_btrfs::decompress_cache::stats();
        {
            use core::fmt::Write as _;
            let _ = writeln!(
                narf_console::Writer,
                "RA-WARM btrfs window hits on the repeated pread: {}",
                hits1 - hits0
            );
        }
        let mut model = seed.clone();
        // One store inside the warm read window, one inside the readahead
        // window; both end mid-page, as the soak's stale runs did.
        let stores = [
            (WIN as u64 + 1000, 2 * WIN as u64 - 1738, 0xafu8),
            (
                2 * WIN as u64 + 3 * PAGE + 77,
                2 * WIN as u64 + 9 * PAGE + 3008,
                0x5c,
            ),
        ];
        for (from, to, byte) in stores {
            mapped_generation(fx, fx.fd1, LEN, from, to, byte)?;
            model[from as usize..to as usize].fill(byte);
        }
        let check = |when: &'static str| -> Result<(), &'static str> {
            for fd in [fx.fd1, fx.fd2] {
                for window in 0..(LEN as usize / WIN) {
                    let at = window * WIN;
                    let mut got = alloc::vec![0u8; WIN];
                    pread(fd, &mut got, at as u64)?;
                    if let Some(i) = (0..WIN).find(|i| got[*i] != model[at + i]) {
                        use core::fmt::Write as _;
                        let run = (i..WIN).take_while(|j| got[*j] != model[at + j]).count();
                        let _ = writeln!(
                            narf_console::Writer,
                            "RA-STALE {when}: fd {fd} offset {} got {:#x} want {:#x} run {run}",
                            at + i,
                            got[i],
                            model[at + i]
                        );
                        return Err("a pread missed a mapped store (see RA-STALE)");
                    }
                }
            }
            Ok(())
        };
        check("right after munmap")?;
        let _ = crate::mapped_file::sync_all_files(None);
        check("after writeback")?;
        fsync(fx.fd2)?;
        check("after a commit")?;
        crate::mapped_file::shrink_all_for_test();
        check("after the mapped-file cache dropped its pages")?;
        // The filesystem alone, with no overlay at all.
        let mut direct = alloc::vec![0u8; LEN as usize];
        let n = crate::handlers::poll_io_to_completion(fx.ops1.read(0, &mut direct))
            .and_then(|r| r.ok())
            .ok_or("the direct filesystem read failed")?;
        if n != LEN as usize || direct != model {
            return Err("btrfs itself returned stale bytes for the stored ranges");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/coherence/btrfs",
    smoke_btrfs_readahead_warm_windows_then_map_store
);

/// The soak's `WB-INVARIANT` (b) shape on btrfs: map-store, unmap, fsync
/// (the pages are clean and the file's cache entry can go), truncate into
/// the stored range mid-page, extend again. The formerly stored range past
/// the cut reads as zeros — through `pread` and a fresh mapping — and the
/// head before it keeps the store.
fn smoke_btrfs_truncate_then_extend_after_writeback_reads_zeros() -> TestResult {
    const LEN: u64 = 64 * PAGE;
    let seed = alloc::vec![0x11u8; LEN as usize];
    with_btrfs(&seed, |fx| {
        let (from, to) = (10 * PAGE, 30 * PAGE);
        mapped_generation(fx, fx.fd1, LEN, from, to, 0xf1)?;
        fsync(fx.fd1)?;
        let _ = crate::mapped_file::sync_all_files(None);
        let cut = 20 * PAGE + 3933;
        ftruncate(fx.fd1, cut)?;
        ftruncate(fx.fd1, LEN)?;
        let mut model = seed.clone();
        model[from as usize..to as usize].fill(0xf1);
        model[cut as usize..].fill(0);
        for fd in [fx.fd1, fx.fd2] {
            let mut got = alloc::vec![0u8; LEN as usize];
            pread(fd, &mut got, 0)?;
            if got != model {
                return Err("pread after truncate-and-extend showed the old bytes");
            }
        }
        if fresh_map_matches(fx, fx.fd2, &model)?.is_some() {
            return Err("a fresh mapping after truncate-and-extend showed the old bytes");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/coherence/btrfs",
    smoke_btrfs_truncate_then_extend_after_writeback_reads_zeros
);

/// The whole file through a fresh read-only-use mapping matches `model`.
fn fresh_map_matches(fx: &Fixture, fd: u64, model: &[u8]) -> Result<Option<usize>, &'static str> {
    let len = model.len() as u64;
    let mlen = len.div_ceil(PAGE) * PAGE;
    let base = map_shared(fd, mlen)?;
    let mut wrong = None;
    let mut page = 0u64;
    while page < len && wrong.is_none() {
        let ptr = fault(&fx.aspace, base + page)?;
        let n = (len - page).min(PAGE) as usize;
        let got = mapped_bytes(ptr, n);
        wrong = (0..n)
            .find(|i| got[*i] != model[page as usize + i])
            .map(|i| page as usize + i);
        page += PAGE;
    }
    munmap(base, mlen)?;
    Ok(wrong)
}

/// Soak mismatches (2) and (3), op for op (offsets scaled to the fixture):
/// the region lies in a hole left by a truncate far below it and a regrow;
/// map-store 0xbd over a range covering page P whole, unmap; map-store 0x77
/// from 1,784 bytes into P through a mapping based at P, msync it, unmap;
/// a fresh mapping must show 0xbd for P's first 1,784 bytes — and still
/// after two ftruncates above, another msync and an fdatasync.
fn smoke_btrfs_partial_store_over_unwritten_store_keeps_its_head() -> TestResult {
    const LEN: u64 = 64 * PAGE;
    let seed = alloc::vec![0x11u8; LEN as usize];
    with_btrfs(&seed, |fx| {
        let mut model = seed.clone();
        // The hole: truncate far below, grow back, commit.
        ftruncate(fx.fd1, 12_345)?;
        model.truncate(12_345);
        ftruncate(fx.fd1, 60 * PAGE + 2810)?;
        model.resize((60 * PAGE + 2810) as usize, 0);
        fsync(fx.fd1)?;
        let p = 40 * PAGE;
        // Store 1: [P - 26,000, P + 48,813), 0xbd, no msync.
        let (s1_from, s1_to) = (p - 26_000, p + 48_813);
        mapped_generation(fx, fx.fd1, LEN, s1_from, s1_to, 0xbd)?;
        model[s1_from as usize..s1_to as usize].fill(0xbd);
        // Store 2: from P + 1,784 through a mapping based at P, msync.
        let (s2_from, s2_to) = (p + 1784, p + 1784 + 120_000);
        let mlen = (s2_to.div_ceil(PAGE) * PAGE).min(model.len() as u64 / PAGE * PAGE) - p;
        let s2_to = s2_to.min(p + mlen);
        let args = SyscallArgs {
            arg0: 0,
            arg1: mlen,
            arg2: PROT_READ | PROT_WRITE,
            arg3: MAP_SHARED,
            arg4: fx.fd1,
            arg5: p,
        };
        let base = match call(Syscall::Mmap.raw(), args) {
            Some(addr) if addr > 0 => addr as u64,
            _ => return Err("MAP_SHARED mmap at P failed"),
        };
        let mut at = s2_from;
        while at < s2_to {
            let end = ((at / PAGE) + 1) * PAGE;
            let end = end.min(s2_to);
            let ptr = fault(&fx.aspace, base + (at - p))?;
            // SAFETY: inside the faulted page's frame.
            let ptr = unsafe { ptr.add((at % PAGE) as usize) };
            store(ptr, &alloc::vec![0x77; (end - at) as usize]);
            at = end;
        }
        model[s2_from as usize..s2_to as usize].fill(0x77);
        msync(base, mlen)?;
        munmap(base, mlen)?;
        fn report(when: &str, at: usize, p: u64, want: u8) {
            use core::fmt::Write as _;
            let _ = writeln!(
                narf_console::Writer,
                "PARTIAL-HEAD {when}: offset {at} (P + {}) want {want:#x}",
                at as i64 - p as i64,
            );
        }
        if let Some(at) = fresh_map_matches(fx, fx.fd2, &model)? {
            report("after the msync", at, p, model[at]);
            return Err("a fresh mapping lost the first store's bytes (see PARTIAL-HEAD)");
        }
        // Two ftruncates above, another msync, an fdatasync.
        ftruncate(fx.fd1, 62 * PAGE + 100)?;
        model.resize((62 * PAGE + 100) as usize, 0);
        ftruncate(fx.fd1, 61 * PAGE + 7)?;
        model.truncate((61 * PAGE + 7) as usize);
        let base = map_shared(fx.fd1, 61 * PAGE)?;
        msync(base, 61 * PAGE)?;
        munmap(base, 61 * PAGE)?;
        fsync(fx.fd1)?;
        if let Some(at) = fresh_map_matches(fx, fx.fd2, &model)? {
            report("after ftruncates, msync and fsync", at, p, model[at]);
            return Err("the lost bytes stayed lost (see PARTIAL-HEAD)");
        }
        crate::mapped_file::shrink_all_for_test();
        let mut got = alloc::vec![0u8; model.len()];
        pread(fx.fd2, &mut got, 0)?;
        if let Some(at) = (0..model.len()).find(|i| got[*i] != model[*i]) {
            report("pread after the cache dropped its pages", at, p, model[at]);
            return Err("the file lost the first store's bytes (see PARTIAL-HEAD)");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/coherence/btrfs",
    smoke_btrfs_partial_store_over_unwritten_store_keeps_its_head
);

static INTEG_VERDICT: IrqSafeSpinLock<Option<alloc::string::String>> = IrqSafeSpinLock::new(None);

/// The integrity worker, replayed against a byte model of the file: random
/// pwrite, map-store (MAP_SHARED, store, munmap), pread, fresh-mapping
/// fault, fsync, cache writeback and cache drop, on both opens. Every read
/// must return the model.
///
/// On the first mismatch the test reads the wrong bytes again straight
/// from btrfs, with no cache overlay, and looks at the cache page, and says
/// which layer produced them:
/// * the cache page holds a store the read did not show — the overlay
///   missed it (the mapped-file cache);
/// * the cache has no unwritten bytes there and btrfs itself returns the
///   older data — the filesystem returned stale bytes for data it was
///   written.
fn smoke_btrfs_integrity_replay() -> TestResult {
    const LEN: u64 = 96 * PAGE;
    const OPS: usize = 4000;
    let seed = alloc::vec![0x11u8; LEN as usize];
    let result = with_btrfs(&seed, |fx| {
        let mut model = seed.clone();
        let mut history: alloc::collections::VecDeque<(usize, u64, u64, u64, u64)> =
            alloc::collections::VecDeque::new();
        let mut state: u64 = 0x5eed_1234_abcd_9876;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for op in 0..OPS {
            let kind = next() % 12;
            let from = next() % LEN;
            let span = 1 + next() % (12 * PAGE);
            let to = (from + span).min(LEN);
            let byte = (next() % 254 + 1) as u8;
            let fd = if next() % 2 == 0 { fx.fd1 } else { fx.fd2 };
            if history.len() == 12 {
                history.pop_front();
            }
            history.push_back((op, kind, from, to, fd));
            match kind {
                0..=2 => {
                    if let Err(error) = pwrite_range(fd, from, to, byte) {
                        use core::fmt::Write as _;
                        let _ = writeln!(
                            narf_console::Writer,
                            "INTEG-HISTORY (op, kind, from, to, fd), kinds 0-2 pwrite 3-5 map-store \
                             6-8 pread 9 fresh-map 10 fsync 11 writeback/drop: {history:?}"
                        );
                        return Err(error);
                    }
                    model[from as usize..to as usize].fill(byte);
                }
                3..=5 => {
                    mapped_generation(fx, fx.fd1, LEN, from, to, byte)?;
                    model[from as usize..to as usize].fill(byte);
                }
                6..=8 => {
                    let mut buf = alloc::vec![0u8; (to - from) as usize];
                    pread(fd, &mut buf, from)?;
                    if buf != model[from as usize..to as usize] {
                        let first = buf
                            .iter()
                            .zip(&model[from as usize..to as usize])
                            .position(|(got, want)| got != want)
                            .unwrap_or(0) as u64
                            + from;
                        return Err(diagnose(
                            fx,
                            op,
                            &model,
                            first,
                            buf[(first - from) as usize],
                        ));
                    }
                }
                9 => {
                    let page = from & !(PAGE - 1);
                    let base = map_shared(fx.fd2, LEN)?;
                    let ptr = fault(&fx.aspace, base + page)?;
                    let got = mapped_bytes(ptr, PAGE as usize);
                    munmap(base, LEN)?;
                    let want = &model[page as usize..(page + PAGE) as usize];
                    if got != want {
                        let at = got.iter().zip(want).position(|(g, w)| g != w).unwrap_or(0);
                        return Err(diagnose(fx, op, &model, page + at as u64, got[at]));
                    }
                }
                10 => fsync(fd)?,
                _ => {
                    if next() % 2 == 0 {
                        let _ = crate::mapped_file::sync_all_files(None);
                    } else {
                        crate::mapped_file::shrink_all_for_test();
                    }
                }
            }
        }
        Ok(())
    });
    let verdict = INTEG_VERDICT.lock().take();
    if let Some(verdict) = verdict {
        use core::fmt::Write as _;
        let _ = writeln!(narf_console::Writer, "INTEG-REPLAY {verdict}");
    }
    result
}

/// Classify the first wrong byte at `at` (read `got`); see the test.
fn diagnose(fx: &Fixture, op: usize, model: &[u8], at: u64, got: u8) -> &'static str {
    let want = model[at as usize];
    let mut direct = [0u8; 1];
    let fs = crate::handlers::poll_io_to_completion(fx.ops1.read(at, &mut direct))
        .and_then(|r| r.ok())
        .map(|_| direct[0]);
    let cache = crate::mapped_file::cached_page_state_for_test(fx.ops1.as_ref(), at);
    *INTEG_VERDICT.lock() = Some(alloc::format!(
        "op {op} offset {at}: read {got:#x}, expected {want:#x}, btrfs direct {fs:?}, cache page \
         (dirty, idle_dirty, mappings) {cache:?}"
    ));
    let unwritten = cache.is_some_and(|(dirty, idle_dirty, _)| dirty || idle_dirty);
    match (unwritten, fs) {
        (true, _) => "replay: the cache held the store but the read did not show it (overlay)",
        (false, Some(direct)) if direct == got && direct != want => {
            "replay: btrfs returned stale bytes for data written to it (cache page clean or absent)"
        }
        (false, Some(direct)) if direct == want => {
            "replay: btrfs has the right bytes but the read returned others"
        }
        _ => "replay: mismatch of unclassified origin",
    }
}
// Tagged apart from the coherence set: it currently stops on a btrfs write
// error (ENOENT from pwrite after ~50 operations), routed to the btrfs
// driver; run it with `--subsystem syscall_abi/btrfs_integrity`.
kernel_test_in!("syscall_abi/btrfs_integrity", smoke_btrfs_integrity_replay);

// ── A killed plain reader leaves its wait for the device ───────────────

/// A device that holds every scatter-gather request while `hold` is set, as
/// a saturated disk whose queue is full of other tasks' requests does, and
/// lets them go on `release`.
struct HangDevice {
    inner: Arc<narf_block::ram::RamBlockDevice>,
    hold: core::sync::atomic::AtomicBool,
    held: core::sync::atomic::AtomicUsize,
    waiters: IrqSafeSpinLock<alloc::vec::Vec<core::task::Waker>>,
}

impl core::fmt::Debug for HangDevice {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HangDevice").finish_non_exhaustive()
    }
}

impl HangDevice {
    fn release(&self) {
        self.hold
            .store(false, core::sync::atomic::Ordering::Release);
        let waiters = core::mem::take(&mut *self.waiters.lock());
        for waker in waiters {
            waker.wake();
        }
    }
}

/// Pending while the device holds; woken by [`HangDevice::release`].
struct HoldGate<'a>(&'a HangDevice);

impl core::future::Future for HoldGate<'_> {
    type Output = ();
    fn poll(
        self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<()> {
        if !self.0.hold.load(core::sync::atomic::Ordering::Acquire) {
            return core::task::Poll::Ready(());
        }
        self.0
            .held
            .fetch_add(1, core::sync::atomic::Ordering::AcqRel);
        self.0.waiters.lock().push(cx.waker().clone());
        core::task::Poll::Pending
    }
}

impl narf_block::BlockDevice for HangDevice {
    fn logical_block_size(&self) -> u32 {
        self.inner.logical_block_size()
    }
    fn physical_block_size(&self) -> u32 {
        self.inner.physical_block_size()
    }
    fn capacity_blocks(&self) -> u64 {
        self.inner.capacity_blocks()
    }
    fn supports(&self, feature: narf_block::BlockFeature) -> bool {
        self.inner.supports(feature)
    }
    fn submit(
        &self,
        req: narf_block::BlockRequest,
    ) -> impl core::future::Future<Output = narf_block::BlockCompletion> + Send {
        self.inner.submit(req)
    }
    fn flush(&self) -> impl core::future::Future<Output = ()> + Send {
        self.inner.flush()
    }
    fn discard(
        &self,
        range: narf_block::LbaRange,
    ) -> impl core::future::Future<Output = ()> + Send {
        self.inner.discard(range)
    }
    fn cancel(
        &self,
        tag: u64,
    ) -> impl core::future::Future<Output = narf_block::CancelResult> + Send {
        self.inner.cancel(tag)
    }
    fn submit_sg(
        &self,
        req: narf_block::SgRequest,
    ) -> impl core::future::Future<Output = narf_block::BlockCompletion> + Send {
        // Boxed so this device's futures are no larger than a real device's:
        // the volume's futures are instantiated for it too, and the kernel
        // frame budget counts them.
        alloc::boxed::Box::pin(async move {
            HoldGate(self).await;
            self.inner.submit_sg(req).await
        })
            as core::pin::Pin<
                alloc::boxed::Box<
                    dyn core::future::Future<Output = narf_block::BlockCompletion> + Send + '_,
                >,
            >
    }
}

static KILLED_READER_TASK: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

fn killed_reader_task() -> u64 {
    KILLED_READER_TASK.load(core::sync::atomic::Ordering::Relaxed)
}

static KILLED_READER_WAKES: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);

fn killed_reader_waker() -> core::task::Waker {
    use core::task::{RawWaker, RawWakerVTable, Waker};
    unsafe fn clone(_: *const ()) -> RawWaker {
        RawWaker::new(core::ptr::null(), &VTABLE)
    }
    unsafe fn wake(_: *const ()) {
        KILLED_READER_WAKES.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    }
    unsafe fn drop(_: *const ()) {}
    static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, wake, wake, drop);
    // SAFETY: the vtable touches only a static atomic and ignores the pointer.
    unsafe { Waker::from_raw(RawWaker::new(core::ptr::null(), &VTABLE)) }
}

/// Signal tables and the pinned task id, put back on drop.
struct KilledReaderFixture(u64);

impl KilledReaderFixture {
    fn new(task: u64) -> Self {
        KILLED_READER_TASK.store(task, core::sync::atomic::Ordering::Relaxed);
        crate::handlers::install_task_id_lookup(killed_reader_task);
        crate::handlers::__test_signal_reset();
        crate::handlers::signal_waker_init();
        KILLED_READER_WAKES.store(0, core::sync::atomic::Ordering::Relaxed);
        Self(task)
    }
}

impl Drop for KilledReaderFixture {
    fn drop(&mut self) {
        crate::handlers::clear_signal_pending(self.0, 9);
        crate::handlers::drop_signal_waker(self.0);
        crate::handlers::__test_reset_task_id_lookup();
        KILLED_READER_TASK.store(0, core::sync::atomic::Ordering::Relaxed);
    }
}

fn killed_reader(device: &Arc<HangDevice>) -> Result<(), &'static str> {
    use core::sync::atomic::Ordering;
    use core::task::{Context, Poll};
    const TASK: u64 = 0x6b11_b7f5;
    const LEN: usize = 64 * 1024;
    let want: alloc::vec::Vec<u8> = (0..LEN).map(|i| (i % 253) as u8).collect();
    type Volume = narf_drivers_fs_btrfs::volume::BtrfsVolume<HangDevice>;
    let mount = || -> Result<TcbArc<Volume>, &'static str> {
        crate::handlers::poll_io_to_completion(Volume::mount(
            device.clone(),
            narf_lib::id::DomainId::DRIVER_0,
        ))
        .and_then(|r| r.ok())
        .ok_or("mounting the btrfs fixture failed")
    };
    {
        let volume = mount()?;
        let file = crate::handlers::poll_io_to_completion(volume.root().create("narf.txt"))
            .and_then(|r| r.ok())
            .ok_or("creating narf.txt failed")?;
        if crate::handlers::poll_io_to_completion(file.write(0, &want)) != Some(Ok(LEN)) {
            return Err("seeding narf.txt failed");
        }
        if crate::handlers::poll_io_to_completion(volume.sync_to_disk()) != Some(Ok(())) {
            return Err("sync failed");
        }
    }
    // A fresh mount: the file's extent is read from the device.
    let volume = mount()?;
    let file = crate::handlers::poll_io_to_completion(volume.root().lookup_async("narf.txt"))
        .and_then(|r| r.ok())
        .ok_or("lookup of narf.txt failed")?;

    let fixture = KilledReaderFixture::new(TASK);
    device.hold.store(true, Ordering::Release);
    let mut buf = alloc::vec![0u8; LEN];
    let waker = killed_reader_waker();
    let mut cx = Context::from_waker(&waker);
    let mut read = file.read(0, &mut buf);
    // The plain read reaches the device and waits there.
    let mut polls = 0;
    while device.held.load(Ordering::Acquire) == 0 {
        match read.as_mut().poll(&mut cx) {
            Poll::Pending => {}
            Poll::Ready(_) => return Err("the read finished without going to the device"),
        }
        polls += 1;
        if polls > 100_000 {
            return Err("the read never reached the device");
        }
    }
    // SIGKILL: the reader wakes and leaves at once, the device still holding.
    crate::handlers::raise_signal_pending(TASK, 9);
    if KILLED_READER_WAKES.load(Ordering::Relaxed) == 0 {
        return Err("SIGKILL did not wake the reader waiting on the device");
    }
    match read.as_mut().poll(&mut cx) {
        Poll::Ready(Err(_)) => {}
        Poll::Ready(Ok(_)) => return Err("a killed reader returned data"),
        Poll::Pending => return Err("a killed reader went on waiting for the device"),
    }
    drop(read);
    drop(fixture);
    // The device answers again, and the volume is whole: nothing of the
    // abandoned request leaked into a later one.
    device.release();
    let mut again = alloc::vec![0u8; LEN];
    if crate::handlers::poll_io_to_completion(file.read(0, &mut again)) != Some(Ok(LEN))
        || again != want
    {
        return Err("a later read of the file did not return its contents");
    }
    Ok(())
}

/// A plain reader (no operation, no commit) queued on the device is ended
/// by SIGKILL at once — it does not wait for the device to answer — and the
/// request it left behind completes into pages the page list owns
/// (`folio_lock_killable` in `filemap_read`).
fn smoke_btrfs_coherence_killed_reader_leaves_the_device_wait() -> TestResult {
    let device = Arc::new(HangDevice {
        inner: narf_block::ram::RamBlockDevice::from_image(
            512,
            crate::abi_fault_write_tests::btrfs_decode_sparse(
                crate::abi_fault_write_tests::BTRFS_FST_FIXTURE_SPARSE,
            ),
        ),
        hold: core::sync::atomic::AtomicBool::new(false),
        held: core::sync::atomic::AtomicUsize::new(0),
        waiters: IrqSafeSpinLock::new(alloc::vec::Vec::new()),
    });
    let result = killed_reader(&device);
    device.release();
    match result {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!(
    "syscall_abi/coherence/btrfs",
    smoke_btrfs_coherence_killed_reader_leaves_the_device_wait
);
