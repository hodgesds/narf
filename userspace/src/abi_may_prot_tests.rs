// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `VM_MAYWRITE` and `VM_MAYEXEC` of file mappings: `do_mmap` and the file's
//! `f_op->mmap` decide them once, when the mapping is made, and `mprotect(2)`
//! and `pkey_mprotect(2)` are held to them (`mm/mprotect.c::mprotect_fixup`).

use narf_filesystem::{FileOps, FsError, FsFuture, Mode, Stat};
use narf_lib::tcb_arena::TcbArc;
use narf_memory::{AddressSpace, AddressSpaceError, RegionPerms, VirtAddr};

use crate::abi_test_support::*;
use crate::linux_compat::{MemFdFile, F_SEAL_FUTURE_WRITE, F_SEAL_WRITE, MFD_ALLOW_SEALING};

const PAGE: u64 = 4096;
const PROT_NONE: u64 = 0;
const PROT_READ: u64 = 1;
const PROT_READ_WRITE: u64 = 3;
const MAP_SHARED: u64 = 1;
const MAP_PRIVATE: u64 = 2;
const MAP_FIXED: u64 = 0x10;

/// A file with neither page-cache nor device pages of its own to map, so its
/// mappings take the generic path.
struct PlainFile;

impl FileOps for PlainFile {
    fn read<'a>(&'a self, _offset: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        alloc::boxed::Box::pin(async { Ok(0) })
    }
    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        alloc::boxed::Box::pin(async { Err(FsError::ReadOnly) })
    }
    fn stat(&self) -> Stat {
        Stat {
            size: 4 * PAGE,
            blocks: 32,
            mode: Mode::FILE_RW,
            mtime_cycles: 0,
        }
    }
}

fn install(ops: &TcbArc<dyn FileOps>, status_flags: u32) -> Result<u64, &'static str> {
    crate::fd::install(
        FAKE_TASK,
        crate::fd::FdEntry {
            ops: TcbArc::clone(ops),
            offset: 0,
            flags: 0,
            status_flags,
        },
    )
    .map(u64::from)
    .ok_or("fd install failed")
}

fn map(at: u64, pages: u64, prot: u64, flags: u64, fd: u64) -> Result<u64, &'static str> {
    call(
        Syscall::Mmap.raw(),
        a5(at, pages * PAGE, prot, flags, fd, 0),
    )
    .filter(|base| *base > 0)
    .map(|base| base as u64)
    .ok_or("mmap failed")
}

fn mprotect(base: u64, pages: u64, prot: u64) -> Option<i64> {
    call(Syscall::MProtect.raw(), a2(base, pages * PAGE, prot))
}

/// Whether nothing makes the page at `base` writable: neither system call, nor
/// the address space's own change, which is where the limit is asked.
fn stays_read_only(space: &AddressSpace, base: u64) -> bool {
    let no_key = u64::MAX;
    mprotect(base, 1, PROT_READ_WRITE) == Some(EACCES)
        && call(
            Syscall::PkeyMprotect.raw(),
            a3(base, PAGE, PROT_READ_WRITE, no_key),
        ) == Some(EACCES)
        && space.mprotect_range(
            VirtAddr::new(base),
            PAGE,
            RegionPerms::READ | RegionPerms::WRITE,
        ) == Err(AddressSpaceError::AccessDenied)
}

fn with_space(body: impl FnOnce(&AddressSpace) -> Result<(), &'static str>) -> TestResult {
    with_setup(|| {
        install_test_address_space()?;
        let space = crate::handlers::current_address_space().ok_or("no address space")?;
        body(&space)
    })
}

/// "if (!(file->f_mode & FMODE_WRITE)) vm_flags &= ~(VM_MAYWRITE |
/// VM_SHARED);": a shared mapping of a descriptor not open for writing stays
/// read-only, each piece of it too, and what `MAP_FIXED` puts in its place goes
/// by its own descriptor. A private mapping of the same descriptor may be
/// written, and so may a shared one of a descriptor open for writing.
fn smoke_abi_may_prot_shared_mapping_follows_the_descriptor() -> TestResult {
    with_space(|space| {
        let files: [TcbArc<dyn FileOps>; 2] =
            [MemFdFile::new(0, "may-prot"), TcbArc::new(PlainFile)];
        for file in &files {
            let read_only = install(file, crate::fd::O_RDONLY)?;
            let read_write = install(file, crate::fd::O_RDWR)?;

            let base = map(0, 3, PROT_READ, MAP_SHARED, read_only)?;
            if !stays_read_only(space, base) {
                return Err("a shared mapping of a read-only descriptor became writable");
            }
            if mprotect(base + PAGE, 1, PROT_NONE) != Some(0) {
                return Err("mprotect could not take access away");
            }
            if !(0..3).all(|page| stays_read_only(space, base + page * PAGE)) {
                return Err("a piece of a split mapping became writable");
            }
            if mprotect(base, 3, PROT_READ) != Some(0) {
                return Err("mprotect could not give read access back");
            }

            map(base, 1, PROT_READ, MAP_SHARED | MAP_FIXED, read_write)?;
            if mprotect(base, 1, PROT_READ_WRITE) != Some(0) {
                return Err("a shared mapping of a writable descriptor stayed read-only");
            }
            if !stays_read_only(space, base + PAGE) {
                return Err("MAP_FIXED changed the limits of the mapping beside it");
            }
            map(base, 1, PROT_READ, MAP_SHARED | MAP_FIXED, read_only)?;
            if !stays_read_only(space, base) {
                return Err("MAP_FIXED kept the limits of the mapping it replaced");
            }

            let private = map(0, 1, PROT_READ, MAP_PRIVATE, read_only)?;
            if mprotect(private, 1, PROT_READ_WRITE) != Some(0) {
                return Err("a private mapping of a read-only descriptor stayed read-only");
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_may_prot_shared_mapping_follows_the_descriptor
);

/// `check_write_seal`: the read-only shared mapping a write seal still allows
/// loses `VM_MAYWRITE`, though the descriptor is open for writing. A private
/// one, which never writes the file, keeps it.
fn smoke_abi_may_prot_write_sealed_memfd() -> TestResult {
    with_space(|space| {
        for seal in [F_SEAL_WRITE, F_SEAL_FUTURE_WRITE] {
            let memfd = MemFdFile::new(MFD_ALLOW_SEALING, "may-prot-sealed");
            let file: TcbArc<dyn FileOps> = TcbArc::clone(&memfd) as TcbArc<dyn FileOps>;
            let fd = install(&file, crate::fd::O_RDWR)?;
            memfd.add_seals(seal).map_err(|_| "sealing failed")?;

            let shared = map(0, 1, PROT_READ, MAP_SHARED, fd)?;
            if !stays_read_only(space, shared) {
                return Err("a shared mapping of a write-sealed memfd became writable");
            }
            let private = map(0, 1, PROT_READ, MAP_PRIVATE, fd)?;
            if mprotect(private, 1, PROT_READ_WRITE) != Some(0) {
                return Err("a private mapping of a write-sealed memfd stayed read-only");
            }
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_may_prot_write_sealed_memfd);

/// `mapping_deny_writable`: `F_SEAL_WRITE` is EBUSY while a shared mapping may
/// write the memfd, now or after an `mprotect`, and adds nothing. Mappings that
/// may not, and `F_SEAL_FUTURE_WRITE`, do not care.
fn smoke_abi_may_prot_write_seal_waits_for_shared_mappings() -> TestResult {
    const F_ADD_SEALS: u64 = 1033;
    with_space(|_space| {
        let name = c"may-prot-busy".as_ptr() as u64;
        let read_write = call(
            Syscall::MemfdCreate.raw(),
            a1(name, u64::from(MFD_ALLOW_SEALING)),
        )
        .filter(|fd| *fd >= 0)
        .ok_or("memfd_create failed")? as u64;
        let memfd = crate::handlers::memfd_arc_from_fd(FAKE_TASK, read_write as u32)
            .ok_or("no memfd behind its descriptor")?;
        let file: TcbArc<dyn FileOps> = TcbArc::clone(&memfd) as TcbArc<dyn FileOps>;
        let read_only = install(&file, crate::fd::O_RDONLY)?;
        let seal = |seals: u32| {
            call(
                Syscall::Fcntl.raw(),
                a2(read_write, F_ADD_SEALS, u64::from(seals)),
            )
        };
        let unmap =
            |base: u64, pages: u64| call(Syscall::Munmap.raw(), a1(base, pages * PAGE)) == Some(0);

        map(0, 1, PROT_READ_WRITE, MAP_PRIVATE, read_write)?;
        map(0, 1, PROT_READ, MAP_SHARED, read_only)?;
        for prot in [PROT_READ_WRITE, PROT_READ] {
            let base = map(0, 3, prot, MAP_SHARED, read_write)?;
            if seal(F_SEAL_WRITE) != Some(EBUSY) {
                return Err("F_SEAL_WRITE with a writable shared mapping was not EBUSY");
            }
            // The two pieces left are the mapping still.
            if !unmap(base + PAGE, 1) || !unmap(base, 1) || seal(F_SEAL_WRITE) != Some(EBUSY) {
                return Err("a part of the mapping did not hold the seal off");
            }
            if !unmap(base + 2 * PAGE, 1) {
                return Err("munmap failed");
            }
        }
        if memfd.seals() != 0 {
            return Err("a refused seal was added");
        }
        let kept = map(0, 1, PROT_READ_WRITE, MAP_SHARED, read_write)?;
        if seal(F_SEAL_FUTURE_WRITE) != Some(0) || !unmap(kept, 1) {
            return Err("F_SEAL_FUTURE_WRITE asked for the mappings");
        }
        if seal(F_SEAL_WRITE) != Some(0)
            || memfd.seals() != F_SEAL_WRITE | F_SEAL_FUTURE_WRITE
            || memfd.mmap_map_writable().is_ok()
        {
            return Err("F_SEAL_WRITE without a writable shared mapping");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_may_prot_write_seal_waits_for_shared_mappings
);
