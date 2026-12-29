// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The pages of a memfd: they come into being one by one, and what seals
//! forbid holds for `fallocate`.

use alloc::sync::Arc;

use narf_lib::sync::IrqSafeSpinLock;
use narf_memory::{AddressSpace, AddressSpaceError, VirtAddr};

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
        drop(MEMFD_AS.replace(Some(Arc::clone(&space))));
        crate::handlers::install_address_space_lookup(lookup_test_as);
        let result = body(&space);
        crate::handlers::restore_address_space_lookup(None);
        drop(MEMFD_AS.replace(None));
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
