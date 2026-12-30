// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The pages of a memfd: they come into being one by one, a mapping has those
//! that it has touched, and what seals forbid holds for `fallocate`.

use alloc::sync::Arc;

use narf_lib::sync::IrqSafeSpinLock;
use narf_memory::{AddressSpace, AddressSpaceError, PhysAddr, VirtAddr};

use crate::abi_test_support::*;

const PAGE: u64 = 4096;
const PROT_RW: u64 = 3;
const MAP_SHARED: u64 = 0x01;

static MEMFD_AS: IrqSafeSpinLock<Option<Arc<AddressSpace>>> = IrqSafeSpinLock::new(None);

fn lookup_test_as() -> Option<Arc<AddressSpace>> {
    MEMFD_AS.lock().clone()
}

/// Run `body` in an address space of its own.
fn with_space(body: impl FnOnce(&Arc<AddressSpace>) -> Result<(), &'static str>) -> TestResult {
    with_setup(|| {
        // SAFETY: kernel tests run with paging enabled; the new root inherits
        // only the kernel half and MEMFD_AS owns it for the whole body.
        let space = unsafe { AddressSpace::new_for_user() }
            .map(Arc::new)
            .map_err(|_| "failed to create the test address space")?;
        crate::tests::set_parent_as(&MEMFD_AS, Some(Arc::clone(&space)));
        crate::handlers::install_address_space_lookup(lookup_test_as);
        let result = body(&space);
        crate::handlers::restore_address_space_lookup(None);
        crate::tests::set_parent_as(&MEMFD_AS, None);
        result
    })
}

fn map(addr: u64, len: u64, prot: u64, flags: u64, fd: u64) -> i64 {
    call(
        Syscall::Mmap.raw(),
        SyscallArgs {
            arg0: addr,
            arg1: len,
            arg2: prot,
            arg3: flags,
            arg4: fd,
            arg5: 0,
        },
    )
    .unwrap_or(-1)
}

fn unmap(addr: u64, pages: u64) -> Option<i64> {
    call(Syscall::Munmap.raw(), a1(addr, pages * PAGE))
}

/// Fault `va` as a user access would.
fn fault(space: &AddressSpace, va: u64) -> Result<(), AddressSpaceError> {
    // SAFETY: `space` is a live user root and paging is enabled.
    unsafe { space.demand_alloc_page(VirtAddr::new(va)) }
}

/// The frame that backs `va`, if there is one.
fn frame_at(space: &AddressSpace, va: u64) -> Option<u64> {
    let region = space.lookup(VirtAddr::new(va))?;
    let index = (va - region.base.as_u64()) / PAGE;
    let phys = region.phys.get(index as usize)?.raw();
    (phys != 0).then_some(phys)
}

fn stat_blocks(fd: u64) -> Result<u64, &'static str> {
    // `st_blocks` is at 64 in both layouts.
    let mut stat = [0u8; STAT_SIZE];
    if call(Syscall::Fstat.raw(), a1(fd, stat.as_mut_ptr() as u64)) != Some(0) {
        return Err("fstat failed");
    }
    let bytes = stat[64..72].try_into().map_err(|_| "short stat")?;
    Ok(u64::from_ne_bytes(bytes))
}

/// A memfd is a tmpfs file: its length is no memory, a page comes with the
/// first store, fault or `fallocate` of it, holes read as zero, all mappings
/// share the file's pages, and past the end there is SIGBUS.
fn smoke_abi_memfd_pages_on_demand() -> TestResult {
    const LEN: u64 = 1 << 40;
    const BLOCKS: u64 = PAGE / 512;
    const PUNCH_HOLE_KEEP_SIZE: u64 = 3;
    with_space(|space| {
        let fd = call(Syscall::MemfdCreate.raw(), a1(c"sparse".as_ptr() as u64, 0))
            .filter(|fd| *fd >= 0)
            .ok_or("memfd_create failed")? as u64;
        if call(Syscall::Ftruncate.raw(), a1(fd, LEN)) != Some(0) || stat_blocks(fd)? != 0 {
            return Err("ftruncate of a memfd took memory");
        }
        let mut byte = [0xFFu8; 1];
        let far = LEN - 1;
        let at = |buf: &mut [u8; 1], offset| a3(fd, buf.as_mut_ptr() as u64, 1, offset);
        if call(Syscall::Pread64.raw(), at(&mut byte, far)) != Some(1) || byte != [0] {
            return Err("a hole of a memfd did not read as zero");
        }
        byte = [0x5A];
        if call(Syscall::Pwrite64.raw(), at(&mut byte, far)) != Some(1)
            || stat_blocks(fd)? != BLOCKS
        {
            return Err("a store of one byte did not take one page");
        }

        // Two mappings of the first pages.
        let (one, two) = (
            map(0, 4 * PAGE, PROT_RW, MAP_SHARED, fd),
            map(0, 4 * PAGE, PROT_RW, MAP_SHARED, fd),
        );
        if one <= 0 || two <= 0 || stat_blocks(fd)? != BLOCKS {
            return Err("mmap of a memfd failed or took memory");
        }
        let (one, two) = (one as u64, two as u64);
        if fault(space, one + PAGE).is_err() || fault(space, two + PAGE).is_err() {
            return Err("a fault inside a memfd failed");
        }
        let frame = frame_at(space, one + PAGE);
        if frame.is_none() || frame != frame_at(space, two + PAGE) || stat_blocks(fd)? != 2 * BLOCKS
        {
            return Err("two mappings of a memfd do not share one page");
        }

        // A hole takes the page out of the mappings, and the next fault finds
        // zeroes.
        let whole = |mode, offset, len| call(Syscall::Fallocate.raw(), a3(fd, mode, offset, len));
        if whole(PUNCH_HOLE_KEEP_SIZE, PAGE, PAGE) != Some(0) {
            return Err("punching a hole in a memfd failed");
        }
        byte = [0xFF];
        if call(Syscall::Pread64.raw(), at(&mut byte, PAGE)) != Some(1) || byte != [0] {
            return Err("a punched hole did not read as zero");
        }
        if whole(0, 2 * PAGE, PAGE) != Some(0) || fault(space, one + 2 * PAGE).is_err() {
            return Err("fallocate of a memfd failed");
        }

        // Past the end.
        if call(Syscall::Ftruncate.raw(), a1(fd, 2 * PAGE)) != Some(0) {
            return Err("shrinking a memfd failed");
        }
        if frame_at(space, one + 2 * PAGE).is_some()
            || fault(space, one + 2 * PAGE).is_ok()
            || fault(space, two + 3 * PAGE).is_ok()
            || fault(space, two + PAGE).is_err()
        {
            return Err("the end of a memfd is not where its mappings end");
        }
        let _ = unmap(one, 4);
        let _ = unmap(two, 4);
        Ok(())
    })
}
kernel_test_in!("syscall_abi/memfd", smoke_abi_memfd_pages_on_demand);

/// A memfd of `pages` pages without any.
fn memfd(pages: u64) -> Result<u64, &'static str> {
    let fd = call(Syscall::MemfdCreate.raw(), a1(c"pages".as_ptr() as u64, 0))
        .filter(|fd| *fd >= 0)
        .ok_or("memfd_create failed")? as u64;
    if call(Syscall::Ftruncate.raw(), a1(fd, pages * PAGE)) != Some(0) {
        return Err("ftruncate of a memfd failed");
    }
    Ok(fd)
}

/// Map `pages` pages of `fd` shared, and touch them all.
fn map_touched(space: &AddressSpace, pages: u64, flags: u64, fd: u64) -> Result<u64, &'static str> {
    let base = map(0, pages * PAGE, PROT_RW, MAP_SHARED | flags, fd);
    if base <= 0 {
        return Err("a shared mapping failed");
    }
    let base = base as u64;
    for page in 0..pages {
        fault(space, base + page * PAGE).map_err(|_| "a fault failed")?;
    }
    Ok(base)
}

/// The first byte of the page that `space` has at `va`.
fn byte_at(space: &AddressSpace, va: u64) -> Option<u8> {
    let phys = PhysAddr::new(frame_at(space, va)?);
    // SAFETY: the mapping has the frame, which is read through the direct map.
    Some(unsafe { phys.kernel_ptr::<u8>().read_volatile() })
}

/// Store `byte` at the start of the page that `space` has at `va`.
fn store(space: &AddressSpace, va: u64, byte: u8) -> Result<(), &'static str> {
    let phys = PhysAddr::new(frame_at(space, va).ok_or("no page to store to")?);
    // SAFETY: the mapping has the frame, and nobody else uses it now.
    unsafe { phys.kernel_mut_ptr::<u8>().write_volatile(byte) };
    Ok(())
}

/// How many have the page in the frame `phys`: its file and each mapping.
fn holders(phys: Option<u64>) -> u32 {
    phys.map_or(0, |phys| {
        // A page that only its file has need not be counted at all.
        narf_memory::frame::cow::count(PhysAddr::new(phys)).max(1)
    })
}

/// `vma_needs_copy`: a fork child has no page of shared memory until it touches one, and
/// then gets the one that the file has there by then: also where the parent has unmapped it,
/// a new one where a hole was punched, and none past the end.
fn smoke_abi_memfd_fork_child_asks_the_file() -> TestResult {
    const MAP_ANONYMOUS: u64 = 0x20;
    const PUNCH_HOLE_KEEP_SIZE: u64 = 3;
    with_space(|space| {
        let fd = memfd(3)?;
        let base = map_touched(space, 3, 0, fd)?;
        let anon = map_touched(space, 1, MAP_ANONYMOUS, u64::MAX)?;
        store(space, base, 0x41)?;
        store(space, base + PAGE, 0x42)?;
        store(space, anon, 0x43)?;
        let first = frame_at(space, base);
        // SAFETY: the parent has a live root; the test owns the child.
        let child = unsafe { space.clone_for_fork() }.map_err(|_| "fork failed")?;
        let has_page = |va| frame_at(&child, va).is_some();
        if (0..3).any(|page| has_page(base + page * PAGE))
            || has_page(anon)
            || holders(first) != 2
            || child.memory_stats().shmem_resident_pages != 0
        {
            return Err("a fork child has a page that it did not touch");
        }

        let hole = a3(fd, PUNCH_HOLE_KEEP_SIZE, PAGE, PAGE);
        if call(Syscall::Fallocate.raw(), hole) != Some(0)
            || call(Syscall::Ftruncate.raw(), a1(fd, 2 * PAGE)) != Some(0)
            || unmap(anon, 1) != Some(0)
        {
            return Err("could not change the file");
        }
        for va in [base, base + PAGE, anon] {
            fault(&child, va).map_err(|_| "a fault of the child failed")?;
        }
        if frame_at(&child, base) != first
            || holders(first) != 3
            || byte_at(&child, base) != Some(0x41)
        {
            return Err("the child has another page than the parent");
        }
        if byte_at(&child, base + PAGE) != Some(0) {
            return Err("the child sees what was in the hole");
        }
        fault(space, base + PAGE).map_err(|_| "a fault of the parent failed")?;
        if frame_at(space, base + PAGE) != frame_at(&child, base + PAGE) {
            return Err("parent and child have different pages in the hole");
        }
        if fault(&child, base + 2 * PAGE) != Err(AddressSpaceError::Bus) {
            return Err("the child has a page past the end");
        }
        if byte_at(&child, anon) != Some(0x43) {
            return Err("shared anonymous memory went with the parent's mapping");
        }
        if child.memory_stats().shmem_resident_pages != 3 {
            return Err("the child's pages do not count");
        }
        drop(child);
        if holders(first) != 2 {
            return Err("the child's page did not go with it");
        }
        let _ = unmap(base, 3);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/memfd",
    smoke_abi_memfd_fork_child_asks_the_file
);

/// `madvise_guard_install` zaps its range: the mapping lets go of a page of shared memory.
/// Without the marker the next fault finds it in the file, with what was written there
/// meanwhile.
fn smoke_abi_memfd_guard_lets_go_of_pages() -> TestResult {
    const MADV_GUARD_INSTALL: u64 = 102;
    const MADV_GUARD_REMOVE: u64 = 103;
    with_space(|space| {
        let fd = memfd(2)?;
        let base = map_touched(space, 2, 0, fd)?;
        let (guarded, other) = (frame_at(space, base), frame_at(space, base + PAGE));
        let resident = || space.memory_stats().shmem_resident_pages;
        let advise = |advice| call(Syscall::Madvise.raw(), a2(base, PAGE, advice)) == Some(0);
        if holders(guarded) != 2 || resident() != 2 {
            return Err("setup: the pages are not mapped");
        }
        if !advise(MADV_GUARD_INSTALL) {
            return Err("MADV_GUARD_INSTALL failed");
        }
        if frame_at(space, base).is_some() || holders(guarded) != 1 || resident() != 1 {
            return Err("a mapping has a page that is behind a guard");
        }
        if frame_at(space, base + PAGE) != other || holders(other) != 2 {
            return Err("the guard took the page beside it");
        }
        if fault(space, base) != Err(AddressSpaceError::GuardPage) {
            return Err("a fault on the guard did not fail");
        }
        let byte = [0x5Du8; 1];
        let write = a3(fd, byte.as_ptr() as u64, 1, 0);
        if call(Syscall::Pwrite64.raw(), write) != Some(1) {
            return Err("a write to the file failed");
        }
        if !advise(MADV_GUARD_REMOVE) || fault(space, base).is_err() {
            return Err("the page did not come back without the guard");
        }
        if frame_at(space, base) != guarded || holders(guarded) != 2 || resident() != 2 {
            return Err("the mapping has another page than the file");
        }
        if byte_at(space, base) != Some(0x5D) {
            return Err("the mapping does not show what was written meanwhile");
        }
        let _ = unmap(base, 2);
        Ok(())
    })
}
kernel_test_in!("syscall_abi/memfd", smoke_abi_memfd_guard_lets_go_of_pages);

/// `madvise_dontneed_single_vma` zaps its range: the mapping lets go of a page of shared
/// memory, and the next fault finds it in the file, as it was.
fn smoke_abi_memfd_dontneed_lets_go_of_pages() -> TestResult {
    const MADV_DONTNEED: u64 = 4;
    with_space(|space| {
        let fd = memfd(2)?;
        let base = map_touched(space, 2, 0, fd)?;
        store(space, base, 0x46)?;
        let (first, other) = (frame_at(space, base), frame_at(space, base + PAGE));
        let resident = || space.memory_stats().shmem_resident_pages;
        if call(Syscall::Madvise.raw(), a2(base, PAGE, MADV_DONTNEED)) != Some(0) {
            return Err("MADV_DONTNEED failed");
        }
        if frame_at(space, base).is_some() || holders(first) != 1 || resident() != 1 {
            return Err("the mapping still has the page");
        }
        if frame_at(space, base + PAGE) != other || holders(other) != 2 {
            return Err("MADV_DONTNEED took the page beside it");
        }
        fault(space, base).map_err(|_| "the page did not come back")?;
        if frame_at(space, base) != first || holders(first) != 2 || resident() != 2 {
            return Err("the mapping has another page than the file");
        }
        if byte_at(space, base) != Some(0x46) {
            return Err("a store through the mapping was lost");
        }
        let _ = unmap(base, 2);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/memfd",
    smoke_abi_memfd_dontneed_lets_go_of_pages
);

/// `move_page_tables`: `MREMAP_DONTUNMAP` of shared memory leaves an empty mapping behind,
/// also of pages behind `PROT_NONE`. The next fault there asks the file.
fn smoke_abi_memfd_dontunmap_empties_the_source() -> TestResult {
    const MREMAP_MAYMOVE: u64 = 1;
    const MREMAP_DONTUNMAP: u64 = 4;
    with_space(|space| {
        let fd = memfd(2)?;
        let base = map_touched(space, 2, 0, fd)?;
        store(space, base, 0x44)?;
        let protect = |va, prot| call(Syscall::MProtect.raw(), a2(va, PAGE, prot)) == Some(0);
        if !protect(base + PAGE, 0) {
            return Err("mprotect failed");
        }
        let resident = || space.memory_stats().shmem_resident_pages;
        for page in [base, base + PAGE] {
            let (phys, before) = (frame_at(space, page), resident());
            let flags = MREMAP_MAYMOVE | MREMAP_DONTUNMAP;
            let moved = call(Syscall::Mremap.raw(), a4(page, PAGE, PAGE, flags, 0))
                .filter(|moved| *moved > 0)
                .ok_or("mremap failed")? as u64;
            if frame_at(space, moved) != phys || frame_at(space, page).is_some() {
                return Err("the page is not where it was moved to");
            }
            if holders(phys) != 2 || resident() != before {
                return Err("the source of the move still has the page");
            }
            if !protect(page, PROT_RW) || !protect(moved, PROT_RW) {
                return Err("mprotect failed after the move");
            }
            fault(space, page).map_err(|_| "a fault at the source failed")?;
            if frame_at(space, page) != phys || holders(phys) != 3 {
                return Err("the source got another page than the file has");
            }
            if unmap(page, 1) != Some(0) || unmap(moved, 1) != Some(0) {
                return Err("munmap failed");
            }
            if holders(phys) != 1 || resident() + 1 != before {
                return Err("a mapping that is gone has the page");
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/memfd",
    smoke_abi_memfd_dontunmap_empties_the_source
);

/// `shmem_fallocate` under seals: a hole is a write, and pages past the end
/// make the file grow.
fn smoke_abi_memfd_seals_hold_for_fallocate() -> TestResult {
    const MFD_ALLOW_SEALING: u64 = 2;
    const F_ADD_SEALS: u64 = 1033;
    const F_SEAL_GROW: u64 = 4;
    const F_SEAL_WRITE: u64 = 8;
    const PUNCH_HOLE_KEEP_SIZE: u64 = 3;
    with_setup(|| {
        let name = c"sealed".as_ptr() as u64;
        let fd = call(Syscall::MemfdCreate.raw(), a1(name, MFD_ALLOW_SEALING))
            .filter(|fd| *fd >= 0)
            .ok_or("memfd_create failed")? as u64;
        let allocate =
            |mode, offset, len| call(Syscall::Fallocate.raw(), a3(fd, mode, offset, len));
        if allocate(0, 0, 2 * PAGE) != Some(0) {
            return Err("fallocate of an unsealed memfd failed");
        }
        if call(Syscall::Fcntl.raw(), a2(fd, F_ADD_SEALS, F_SEAL_GROW)) != Some(0) {
            return Err("F_SEAL_GROW was refused");
        }
        if allocate(0, PAGE, 2 * PAGE) != Some(EPERM) || allocate(0, 0, 2 * PAGE) != Some(0) {
            return Err("fallocate does not go by F_SEAL_GROW");
        }
        if allocate(PUNCH_HOLE_KEEP_SIZE, 0, PAGE) != Some(0) {
            return Err("F_SEAL_GROW forbade a hole");
        }
        if call(Syscall::Fcntl.raw(), a2(fd, F_ADD_SEALS, F_SEAL_WRITE)) != Some(0) {
            return Err("F_SEAL_WRITE was refused");
        }
        if allocate(PUNCH_HOLE_KEEP_SIZE, PAGE, PAGE) != Some(EPERM) {
            return Err("a hole was punched under F_SEAL_WRITE");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/memfd",
    smoke_abi_memfd_seals_hold_for_fallocate
);
