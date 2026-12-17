// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux sources (v7.1-rc5, ecd997b0189a):
// - kernel/events/core.c (`map_range`: "We map this as a VM_PFNMAP VMA")
//   https://github.com/torvalds/linux/blob/v7.1-rc5/kernel/events/core.c
// - mm/memory.c (`remap_pfn_range_prepare_vma`, `__access_remote_vm`),
//   mm/gup.c (`check_vma_flags`, `__get_user_pages` under
//   `FOLL_MADV_POPULATE`), mm/madvise.c (`madvise_dontneed_free_valid_vma`,
//   `can_madv_lru_vma`, `madvise_walk_vmas`), mm/mlock.c (`mlock_fixup`),
//   mm/migrate.c (`add_folio_for_migration`, `do_pages_stat_array`),
//   mm/mempolicy.c (`vma_migratable`), kernel/futex/core.c
//   (`get_futex_key`), fs/proc/task_mmu.c (`show_smap_vma_flags`),
//   mm/memory.c (`wp_pfn_shared`), kernel/events/core.c
//   (`perf_mmap_pfn_mkwrite`)
//   https://github.com/torvalds/linux/blob/v7.1-rc5/mm/gup.c
// Linux kernel credits: see LICENSES.md.

//! A perf ring is a `VM_IO | VM_PFNMAP` VMA (`map_range` maps it with
//! `remap_pfn_range`), and what that changes besides the ring's own
//! accounting: `get_user_pages` refuses it, so `process_vm_readv`,
//! `/proc/<pid>/mem`, ptrace's PEEK/POKE, a shared futex and
//! `MADV_POPULATE_*` fail on it; `MADV_DONTNEED`, `MADV_FREE`, `MADV_COLD`
//! and `MADV_PAGEOUT` are `EINVAL`; `mlock` leaves it unlocked;
//! `move_pages` neither moves it nor finds a page in it; smaps shows the
//! flags; and a store to any page but the first is `VM_FAULT_SIGBUS`
//! (`perf_mmap_pfn_mkwrite`).

use super::*;
use narf_linux_perf_uapi::{PerfEventAttr, PERF_COUNT_SW_DUMMY, PERF_TYPE_SOFTWARE};
use narf_memory::{RemoteAccess, RemoteBuf, VirtAddr};

const PAGE: u64 = 4096;
const PROT_READ_WRITE: u64 = 3;
const MAP_SHARED: u64 = 1;
const MAP_PRIVATE: u64 = 2;
const MAP_FIXED: u64 = 0x10;
const MAP_ANONYMOUS: u64 = 0x20;
const MADV_DONTNEED: u64 = 4;
const MADV_FREE: u64 = 8;
const MADV_WILLNEED: u64 = 3;
const MADV_COLD: u64 = 20;
const MADV_PAGEOUT: u64 = 21;
const MADV_POPULATE_READ: u64 = 22;
const MADV_POPULATE_WRITE: u64 = 23;
const FUTEX_WAKE: u64 = 1;
const FUTEX_PRIVATE_FLAG: u64 = 128;

fn mmap(addr: u64, pages: u64, flags: u64, fd: u64) -> Result<u64, &'static str> {
    match call(
        Syscall::Mmap.raw(),
        SyscallArgs {
            arg0: addr,
            arg1: pages * PAGE,
            arg2: PROT_READ_WRITE,
            arg3: flags,
            arg4: fd,
            arg5: 0,
        },
    ) {
        Some(base) if base > 0 => Ok(base as u64),
        _ => Err("mmap failed"),
    }
}

/// An anonymous page and, right after it, a two-page perf ring, in an
/// address space of their own: `body(anon, ring)`.
fn with_ring(body: impl FnOnce(u64, u64) -> Result<(), &'static str>) -> TestResult {
    with_setup(|| {
        install_test_address_space()?;
        let attr = PerfEventAttr {
            type_: PERF_TYPE_SOFTWARE,
            size: core::mem::size_of::<PerfEventAttr>() as u32,
            config: PERF_COUNT_SW_DUMMY,
            flags: 1, // disabled
            ..PerfEventAttr::default()
        };
        let fd = match call(
            Syscall::PerfEventOpen.raw(),
            a3(&attr as *const _ as u64, 0, -1i32 as u64, -1i32 as u64),
        ) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("perf_event_open(dummy) failed"),
        };
        let anon = mmap(0, 3, MAP_PRIVATE | MAP_ANONYMOUS, u64::MAX)?;
        let ring = mmap(anon + PAGE, 2, MAP_SHARED | MAP_FIXED, fd)?;
        let result = body(anon, ring);
        let _ = call(Syscall::Munmap.raw(), a1(anon, 3 * PAGE));
        let _ = call(Syscall::Close.raw(), a0(fd));
        result
    })
}

/// `ptrace_access_vm` on the harness task's own address space.
fn peek(addr: u64, byte: &mut u8) -> usize {
    crate::handlers::ptrace_access_vm(
        FAKE_TASK,
        FAKE_TASK,
        addr,
        RemoteBuf::Read(core::slice::from_mut(byte)),
    )
}

fn poke(addr: u64, byte: u8) -> usize {
    crate::handlers::ptrace_access_vm(FAKE_TASK, FAKE_TASK, addr, RemoteBuf::Write(&[byte]))
}

fn madvise(addr: u64, pages: u64, advice: u64) -> Option<i64> {
    call(Syscall::Madvise.raw(), a2(addr, pages * PAGE, advice))
}

/// Remote access stops at the ring as `__access_remote_vm` does when
/// `get_user_pages_remote` fails on a VMA without `vm_ops->access`: ptrace's
/// PEEK/POKE move nothing there (`EIO`), `/proc/<pid>/mem` is `EIO`, and
/// `process_vm_readv`/`writev` is `EFAULT`, while the anonymous page before
/// it is reachable through each.
fn smoke_abi_perf_pfnmap_remote_access() -> TestResult {
    with_ring(|anon, ring| {
        let mut byte = 0;
        if poke(anon, 0x5a) != 1 || peek(anon, &mut byte) != 1 || byte != 0x5a {
            return Err("ptrace access to an anonymous page failed");
        }
        if peek(ring, &mut byte) != 0 || poke(ring, 1) != 0 {
            return Err("ptrace PEEK/POKE reached a perf ring");
        }
        let space = crate::handlers::current_address_space().ok_or("no test address space")?;
        let mut two = [0u8; 2];
        let access = RemoteAccess {
            write: false,
            force: true,
            expand_stack: None,
        };
        // SAFETY: the harness's own live user address space.
        let moved = unsafe { space.access_remote(ring - 1, RemoteBuf::Read(&mut two), access) };
        if moved != 1 || two[0] != 0x00 {
            return Err("a remote read crossing into a perf ring did not stop at it");
        }
        let mem = crate::handlers::proc_mem_open(FAKE_TASK).map_err(|_| "proc_mem_open failed")?;
        if mem.read_at(anon, &mut two).ok() != Some(2) {
            return Err("/proc/<pid>/mem could not read an anonymous page");
        }
        if !matches!(
            mem.read_at(ring, &mut two),
            Err(narf_filesystem::FsError::Io(_))
        ) {
            return Err("/proc/<pid>/mem read a perf ring");
        }
        for (syscall, remote, expected) in [
            (Syscall::ProcessVmReadv, anon, 1),
            (Syscall::ProcessVmReadv, ring, EFAULT),
            (Syscall::ProcessVmWritev, ring, EFAULT),
        ] {
            let mut local = [1u8];
            let local_iov = [local.as_mut_ptr() as u64, 1u64];
            let remote_iov = [remote, 1u64];
            let r = call(
                syscall.raw(),
                SyscallArgs {
                    arg0: FAKE_TASK,
                    arg1: local_iov.as_ptr() as u64,
                    arg2: 1,
                    arg3: remote_iov.as_ptr() as u64,
                    arg4: 1,
                    arg5: 0,
                },
            );
            if r != Some(expected) {
                return Err("process_vm_readv/writev gave the wrong result at a perf ring");
            }
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_perf_pfnmap_remote_access);

/// `madvise_walk_vmas` acts on the VMAs before the ring and stops with
/// `EINVAL` at it for the advice `madvise_dontneed_free_valid_vma` and
/// `can_madv_lru_vma` refuse a `VM_PFNMAP` VMA, and for `MADV_POPULATE_*`,
/// whose `__get_user_pages` meets `check_vma_flags`. A hint that does not
/// look at the flag stays a success.
fn smoke_abi_perf_pfnmap_madvise() -> TestResult {
    with_ring(|anon, ring| {
        for advice in [
            MADV_DONTNEED,
            MADV_FREE,
            MADV_COLD,
            MADV_PAGEOUT,
            MADV_POPULATE_READ,
            MADV_POPULATE_WRITE,
        ] {
            if madvise(ring, 2, advice) != Some(EINVAL) {
                return Err("madvise of a perf ring was not EINVAL");
            }
        }
        if madvise(ring, 2, MADV_WILLNEED) != Some(0) {
            return Err("MADV_WILLNEED of a perf ring failed");
        }
        let mut byte = 0;
        if poke(anon, 0x77) != 1 {
            return Err("ptrace write to an anonymous page failed");
        }
        if madvise(anon, 3, MADV_DONTNEED) != Some(EINVAL) {
            return Err("MADV_DONTNEED over a perf ring was not EINVAL");
        }
        if peek(anon, &mut byte) != 1 || byte != 0 {
            return Err("MADV_DONTNEED did not release the page before the perf ring");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_perf_pfnmap_madvise);

/// `mlock_fixup` leaves a `VM_SPECIAL` VMA's flags alone and succeeds, so the
/// ring is not `VM_LOCKED`. A shared futex has no key there
/// (`get_futex_key`'s `get_user_pages_fast` is `EFAULT`) while a private one
/// needs none. `move_pages` finds no page in the ring and will not move it.
fn smoke_abi_perf_pfnmap_mlock_futex_move_pages() -> TestResult {
    with_ring(|_, ring| {
        if call(Syscall::Mlock2.raw(), a3(ring, 2 * PAGE, 0, 0)) != Some(0) {
            return Err("mlock of a perf ring failed");
        }
        let space = crate::handlers::current_address_space().ok_or("no test address space")?;
        if space
            .page_backing(VirtAddr::new(ring))
            .is_none_or(|(perms, _)| perms.contains(narf_memory::RegionPerms::LOCKED))
        {
            return Err("mlock locked a perf ring");
        }
        if call(Syscall::Futex.raw(), a2(ring, FUTEX_WAKE, 1)) != Some(EFAULT) {
            return Err("a shared futex on a perf ring was not EFAULT");
        }
        if call(
            Syscall::Futex.raw(),
            a2(ring, FUTEX_WAKE | FUTEX_PRIVATE_FLAG, 1),
        ) != Some(0)
        {
            return Err("a private futex on a perf ring failed");
        }
        let pages = [ring];
        let nodes = [0i32];
        let mut status = [0i32];
        let move_pages = |nodes: u64, status: &mut [i32; 1]| {
            call(
                Syscall::MovePages.raw(),
                SyscallArgs {
                    arg0: 0,
                    arg1: 1,
                    arg2: pages.as_ptr() as u64,
                    arg3: nodes,
                    arg4: status.as_mut_ptr() as u64,
                    arg5: 0,
                },
            )
        };
        if move_pages(0, &mut status) != Some(0) || status[0] != ENOENT as i32 {
            return Err("move_pages found a page in a perf ring");
        }
        if move_pages(nodes.as_ptr() as u64, &mut status) != Some(0) || status[0] != EFAULT as i32 {
            return Err("move_pages did not refuse to move a perf ring page");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_perf_pfnmap_mlock_futex_move_pages);

/// The VMA procfs reports for the ring carries the flags smaps prints:
/// `pf io dc de dd`.
fn smoke_abi_perf_pfnmap_smaps_flags() -> TestResult {
    with_ring(|anon, ring| {
        let info = crate::handlers::proc_task_info(
            FAKE_TASK,
            narf_filesystem::procfs::TaskInfoQuery::Maps,
        )
        .ok_or("no proc task info for the harness task")?;
        let vma = |at: u64| info.vmas.iter().find(|vma| vma.start <= at && at < vma.end);
        let flags = vma(ring).ok_or("no VMA for the perf ring")?.vm_flags;
        if !(flags.io && flags.pfn_map && flags.dont_copy && flags.dont_expand && flags.dont_dump) {
            return Err("the perf ring's VMA lacks VM_IO | VM_PFNMAP | VM_DONTCOPY | VM_DONTEXPAND | VM_DONTDUMP");
        }
        if vma(anon).is_none_or(|vma| vma.vm_flags != narf_filesystem::MmapVmFlags::default()) {
            return Err("an anonymous VMA took driver flags");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_perf_pfnmap_smaps_flags);

/// `map_range` maps the ring read-only, and `perf_mmap_pfn_mkwrite` answers
/// the first store to each page as the fault paths put it: the user page
/// (offset 0) becomes writable, and a data page is `VM_FAULT_SIGBUS` for a
/// store of the user and refused for the kernel's own (`EFAULT`), the second
/// time too.
fn smoke_abi_perf_pfnmap_mkwrite() -> TestResult {
    use narf_memory::WriteFault;
    with_ring(|_, ring| {
        let space = crate::handlers::current_address_space().ok_or("no test address space")?;
        let data = VirtAddr::new(ring + PAGE);
        let user = VirtAddr::new(ring);
        // SAFETY: the harness's own address space, which nobody runs in.
        if unsafe { space.write_fault(data) } != WriteFault::Bus {
            return Err("a store to a data page of the ring was not SIGBUS");
        }
        // SAFETY: as above.
        if unsafe { space.user_page_writable_or_resolve(data) } {
            return Err("a kernel store to a data page of the ring was let through");
        }
        // SAFETY: as above.
        if unsafe { space.write_fault(user) } != WriteFault::Retry {
            return Err("a store to the ring's user page was refused");
        }
        // SAFETY: as above.
        if !unsafe { space.user_page_writable_or_resolve(user) } {
            return Err("the ring's user page did not stay writable");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_perf_pfnmap_mkwrite);
