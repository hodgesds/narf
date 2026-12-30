// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux sources (v7.1-rc5, ecd997b0189a):
// - kernel/events/core.c (`perf_mmap`, `perf_mmap_rb`, `perf_mmap_aux`,
//   `perf_mmap_calc_limits`, `perf_mmap_account`, `perf_mmap_close`)
//   https://github.com/torvalds/linux/blob/v7.1-rc5/kernel/events/core.c
// - kernel/events/ring_buffer.c (`rb_alloc_aux`)
//   https://github.com/torvalds/linux/blob/v7.1-rc5/kernel/events/ring_buffer.c
// - mm/vma.c (`__split_vma`), mm/mremap.c (`check_prep_vma`, `prep_move_vma`),
//   mm/mprotect.c (`mprotect_fixup`), mm/madvise.c (`madvise_vma_behavior`),
//   mm/mempolicy.c (`mbind_range`), mm/mseal.c (`mseal_apply`)
//   https://github.com/torvalds/linux/blob/v7.1-rc5/mm/vma.c
// Linux kernel credits: see LICENSES.md.

//! Who pays for a perf ring buffer, through the real `mmap(2)` and
//! `munmap(2)`: the user's `locked_vm` up to `kernel.perf_event_mlock_kb`
//! per CPU, the mapping address space's `pinned_vm` (`VmPin:`) past it, and
//! `EPERM` past `RLIMIT_MEMLOCK` for an unprivileged caller while perf is
//! paranoid. The charge is made once per ring and given back after its last
//! mapping, which also takes the ring off the event. Which events and areas
//! may be mapped at all: not an inherited per-task event's, and an AUX area
//! only with the errors Linux gives for a PMU without one. A ring is mapped
//! whole: nothing may cut it in two (`perf_mmap_may_split`) or grow it
//! (`VM_DONTEXPAND`).

use super::*;
use crate::mapped_file::UnsplittableLockProbe;
use narf_filesystem::procfs::sys_kernel::{
    perf_event_mlock_kb, perf_event_paranoid, set_perf_event_mlock_kb, set_perf_event_paranoid,
};
use narf_linux_perf_uapi::{
    PerfEventAttr, PERF_ATTR_FLAG_INHERIT, PERF_COUNT_SW_DUMMY, PERF_TYPE_SOFTWARE,
};

/// A uid no other case runs as, so its `locked_vm` is this file's alone.
const PERF_MMAP_UID: u32 = 61_237;
const PAGE: u64 = 4096;
const PROT_READ_WRITE: u64 = 3;
const MAP_SHARED: u64 = 1;
const MAP_PRIVATE: u64 = 2;
const RLIMIT_MEMLOCK: usize = 8;
const CAP_IPC_LOCK_BIT: u64 = 1 << crate::handlers::CAP_IPC_LOCK;

fn open_ring_event() -> Result<u64, &'static str> {
    open_event_on(1, -1) // disabled
}

/// A dummy software event of this task on `cpu` (-1: any) with `flags`.
fn open_event_on(flags: u64, cpu: i32) -> Result<u64, &'static str> {
    let attr = PerfEventAttr {
        type_: PERF_TYPE_SOFTWARE,
        size: core::mem::size_of::<PerfEventAttr>() as u32,
        config: PERF_COUNT_SW_DUMMY,
        flags,
        ..PerfEventAttr::default()
    };
    match call(
        Syscall::PerfEventOpen.raw(),
        a3(&attr as *const _ as u64, 0, cpu as u64, -1i32 as u64),
    ) {
        Some(fd) if fd >= 0 => Ok(fd as u64),
        _ => Err("perf_event_open(dummy) failed"),
    }
}

/// `mmap(NULL, pages * 4096, PROT_READ | PROT_WRITE, flags, fd, 0)`.
fn map_ring(fd: u64, pages: u64, flags: u64) -> Option<i64> {
    map_at(fd, pages, flags, 0)
}

/// `mmap(NULL, pages * 4096, PROT_READ | PROT_WRITE, flags, fd, offset)`.
fn map_at(fd: u64, pages: u64, flags: u64, offset: u64) -> Option<i64> {
    call(
        Syscall::Mmap.raw(),
        SyscallArgs {
            arg0: 0,
            arg1: pages * PAGE,
            arg2: PROT_READ_WRITE,
            arg3: flags,
            arg4: fd,
            arg5: offset,
        },
    )
}

fn unmap_ring(addr: i64, pages: u64) -> Result<(), &'static str> {
    match call(Syscall::Munmap.raw(), a1(addr as u64, pages * PAGE)) {
        Some(0) => Ok(()),
        _ => Err("munmap of a perf ring failed"),
    }
}

fn mapped(result: Option<i64>, what: &'static str) -> Result<i64, &'static str> {
    match result {
        Some(addr) if addr > 0 => Ok(addr),
        _ => Err(what),
    }
}

/// `user->locked_vm` of the test's user.
fn user_locked() -> u64 {
    crate::locked_vm::UserStruct::of(PERF_MMAP_UID).locked_vm()
}

/// `mm->pinned_vm` of the test's address space, in pages, as the counter has
/// it and as `/proc/<pid>/status` reports it.
fn pinned() -> Result<u64, &'static str> {
    let space = crate::handlers::current_address_space().ok_or("no test address space")?;
    let pages = crate::locked_vm::pinned_vm(space.identity());
    let info =
        crate::handlers::proc_task_info(FAKE_TASK, narf_filesystem::procfs::TaskInfoQuery::Basic)
            .ok_or("no proc task info for the harness task")?;
    if info.pinned_bytes != pages * PAGE {
        return Err("status VmPin is not the address space's pinned_vm");
    }
    Ok(pages)
}

fn expect_charge(user: u64, pinned_pages: u64, what: &'static str) -> Result<(), &'static str> {
    if user_locked() != user || pinned()? != pinned_pages {
        return Err(what);
    }
    Ok(())
}

/// Run `body` with a fresh address space, as [`PERF_MMAP_UID`], with the
/// perf sysctls given back afterwards whatever happens.
fn with_perf_mmap_fixture(
    mlock_kb: i32,
    body: impl FnOnce() -> Result<(), &'static str>,
) -> TestResult {
    let saved_mlock_kb = perf_event_mlock_kb();
    let saved_paranoid = perf_event_paranoid();
    let result = with_setup(|| {
        install_test_address_space()?;
        crate::cred::update(FAKE_TASK, |cred| cred.ids.uid = PERF_MMAP_UID);
        set_perf_event_mlock_kb(mlock_kb);
        let result = body();
        crate::cred::update(FAKE_TASK, |cred| cred.ids.uid = 0);
        result
    });
    set_perf_event_mlock_kb(saved_mlock_kb);
    let _ = set_perf_event_paranoid(saved_paranoid);
    result
}

/// A ring past the user's allowance is split: the allowance to the user, the
/// rest pinned to the address space and shown as `VmPin`. Mapping it again
/// takes the same size only and charges nothing; the charge goes back after
/// the last mapping, and the event then maps a ring of a new size.
fn smoke_abi_perf_mmap_accounting_lifecycle() -> TestResult {
    // Two pages per CPU: `perf_mmap_calc_limits` scales the allowance by the
    // online CPUs.
    with_perf_mmap_fixture(8, || {
        let allowance = 2 * u64::from(narf_lib::smp::online_count().max(1));
        let data_pages = (2 * allowance).next_power_of_two();
        let pages = data_pages + 1;
        let fd = open_ring_event()?;
        expect_charge(0, 0, "the fixture started with something charged")?;
        if map_ring(fd, pages, MAP_PRIVATE) != Some(EINVAL) {
            return Err("a MAP_PRIVATE perf mapping was not EINVAL");
        }
        // anon_inodefs is SB_I_NOEXEC: do_mmap's path_noexec refuses
        // PROT_EXEC before perf_mmap sees the request, private or shared.
        let map_exec = |flags: u64, prot: u64| {
            call(
                Syscall::Mmap.raw(),
                SyscallArgs {
                    arg0: 0,
                    arg1: pages * PAGE,
                    arg2: prot,
                    arg3: flags,
                    arg4: fd,
                    arg5: 0,
                },
            )
        };
        if map_exec(MAP_PRIVATE, PROT_READ_WRITE | 4) != Some(EPERM)
            || map_exec(MAP_SHARED, PROT_READ_WRITE | 4) != Some(EPERM)
            || map_exec(MAP_SHARED, 4) != Some(EPERM)
        {
            return Err("PROT_EXEC of a perf event was not path_noexec's EPERM");
        }
        let first = mapped(map_ring(fd, pages, MAP_SHARED), "perf ring mmap failed")?;
        // path_noexec also cleared VM_MAYEXEC.
        if call(Syscall::MProtect.raw(), a2(first as u64, PAGE, 5)) != Some(EACCES) {
            return Err("mprotect(PROT_EXEC) of a perf ring was not EACCES");
        }
        expect_charge(
            allowance,
            pages - allowance,
            "the ring was not split between the user and the mm",
        )?;
        // A second mapping of the attached ring: same size or EINVAL, and no
        // second charge.
        let second = mapped(
            map_ring(fd, pages, MAP_SHARED),
            "a same-size remap of the ring failed",
        )?;
        if map_ring(fd, 2, MAP_SHARED) != Some(EINVAL) {
            return Err("a remap of another size was not EINVAL");
        }
        expect_charge(
            allowance,
            pages - allowance,
            "a second mapping of the ring was charged again",
        )?;
        unmap_ring(first, pages)?;
        expect_charge(
            allowance,
            pages - allowance,
            "the charge went before the last mapping",
        )?;
        unmap_ring(second, pages)?;
        expect_charge(0, 0, "the charge stayed after the last mapping")?;
        // The ring left with its last mapping: any size maps now.
        let resized = mapped(
            map_ring(fd, 2, MAP_SHARED),
            "a new size after the last munmap failed",
        )?;
        // Two pages are within any allowance here (two per CPU).
        expect_charge(2, 0, "the new ring was charged wrongly")?;
        unmap_ring(resized, 2)?;
        expect_charge(0, 0, "the new ring's charge stayed")?;
        let _ = call(Syscall::Close.raw(), a0(fd));
        Ok(())
    })
}
kernel_test_in!("syscall_abi/perf", smoke_abi_perf_mmap_accounting_lifecycle);

/// With no allowance every page is pinned. Past `RLIMIT_MEMLOCK` that is
/// `EPERM` for a caller without `CAP_IPC_LOCK` while `perf_event_paranoid` is
/// above -1, and charges nothing; `perf_event_paranoid = -1` or
/// `CAP_IPC_LOCK` each let it through.
fn smoke_abi_perf_mmap_memlock_eperm() -> TestResult {
    with_perf_mmap_fixture(0, || {
        let first_fd = open_ring_event()?;
        let second_fd = open_ring_event()?;
        let (effective, permitted) =
            crate::cred::read(FAKE_TASK, |cred| (cred.caps.effective, cred.caps.permitted));
        crate::handlers::__test_set_caps(
            FAKE_TASK,
            effective & !CAP_IPC_LOCK_BIT,
            permitted & !CAP_IPC_LOCK_BIT,
        );
        if !crate::handlers::__test_set_rlimit(FAKE_TASK, RLIMIT_MEMLOCK, 4 * PAGE, 4 * PAGE) {
            return Err("RLIMIT_MEMLOCK could not be set");
        }
        set_perf_event_paranoid(2).map_err(|_| "perf_event_paranoid refused 2")?;
        let first = mapped(
            map_ring(first_fd, 3, MAP_SHARED),
            "a ring within RLIMIT_MEMLOCK was refused",
        )?;
        expect_charge(0, 3, "a ring past a zero allowance was not all pinned")?;
        if map_ring(second_fd, 3, MAP_SHARED) != Some(EPERM) {
            return Err("a ring past RLIMIT_MEMLOCK was not EPERM");
        }
        expect_charge(0, 3, "a refused ring was charged")?;
        set_perf_event_paranoid(-1).map_err(|_| "perf_event_paranoid refused -1")?;
        let unparanoid = mapped(
            map_ring(second_fd, 3, MAP_SHARED),
            "perf_event_paranoid -1 did not lift RLIMIT_MEMLOCK",
        )?;
        expect_charge(0, 6, "a ring mapped past the limit was not pinned")?;
        unmap_ring(unparanoid, 3)?;
        set_perf_event_paranoid(2).map_err(|_| "perf_event_paranoid refused 2")?;
        crate::handlers::__test_set_caps(FAKE_TASK, effective, permitted);
        let capable = mapped(
            map_ring(second_fd, 3, MAP_SHARED),
            "CAP_IPC_LOCK did not lift RLIMIT_MEMLOCK",
        )?;
        expect_charge(0, 6, "a CAP_IPC_LOCK ring was not pinned")?;
        unmap_ring(capable, 3)?;
        unmap_ring(first, 3)?;
        expect_charge(0, 0, "pinned pages stayed after the rings went")?;
        let _ = call(Syscall::Close.raw(), a0(first_fd));
        let _ = call(Syscall::Close.raw(), a0(second_fd));
        Ok(())
    })
}
kernel_test_in!("syscall_abi/perf", smoke_abi_perf_mmap_memlock_eperm);

/// `perf_mmap` sets `VM_DONTCOPY`: a fork child has no mapping of the ring
/// and holds nothing of it, so the parent's munmap gives the charge back
/// while the child lives, and the child's address space has nothing pinned.
fn smoke_abi_perf_mmap_dontcopy_fork() -> TestResult {
    with_perf_mmap_fixture(0, || {
        let fd = open_ring_event()?;
        let base = mapped(map_ring(fd, 3, MAP_SHARED), "perf ring mmap failed")?;
        expect_charge(0, 3, "the ring was not pinned")?;
        let space = crate::handlers::current_address_space().ok_or("no test address space")?;
        // SAFETY: paging is live; the child is an inactive copy, never run.
        let child = unsafe { space.clone_for_fork() }.map_err(|_| "clone_for_fork failed")?;
        crate::mapped_file::finish_fork_address_space(&child)
            .map_err(|_| "fork completion failed")?;
        let va = narf_memory::VirtAddr::new(base as u64);
        if child.lookup(va).is_some() || space.lookup(va).is_none() {
            return Err("fork copied the perf ring mapping");
        }
        if crate::locked_vm::pinned_vm(child.identity()) != 0 {
            return Err("a fork child started with pinned memory");
        }
        unmap_ring(base, 3)?;
        expect_charge(0, 0, "the fork child kept the ring charged")?;
        drop(child);
        let _ = call(Syscall::Close.raw(), a0(fd));
        Ok(())
    })
}
kernel_test_in!("syscall_abi/perf", smoke_abi_perf_mmap_dontcopy_fork);

/// `perf_mmap` refuses the ring of a per-task event (`cpu == -1`) that its
/// children inherit, whatever the mapping; bound to a CPU it maps.
fn smoke_abi_perf_mmap_inherited_per_task() -> TestResult {
    with_perf_mmap_fixture(8, || {
        let per_task = open_event_on(1 | PERF_ATTR_FLAG_INHERIT, -1)?;
        if map_ring(per_task, 3, MAP_SHARED) != Some(EINVAL)
            || map_ring(per_task, 3, MAP_PRIVATE) != Some(EINVAL)
        {
            return Err("an inherited per-task event's ring was mapped");
        }
        expect_charge(0, 0, "a refused ring was charged")?;
        let cpu = narf_lib::percpu::current_cpu() as i32;
        let per_cpu = open_event_on(1 | PERF_ATTR_FLAG_INHERIT, cpu)?;
        let base = mapped(
            map_ring(per_cpu, 3, MAP_SHARED),
            "an inherited event bound to a CPU could not be mapped",
        )?;
        unmap_ring(base, 3)?;
        let _ = call(Syscall::Close.raw(), a0(per_task));
        let _ = call(Syscall::Close.raw(), a0(per_cpu));
        Ok(())
    })
}
kernel_test_in!("syscall_abi/perf", smoke_abi_perf_mmap_inherited_per_task);

/// `perf_mmap_aux` with no AUX PMU: `EINVAL` without a ring or for any shape
/// the user page's `aux_offset`/`aux_size` do not describe (below the data
/// area, another offset or size, not a power of two), `EPERM` past the
/// limits, and otherwise `rb_alloc_aux`'s `EOPNOTSUPP`. None of it charges
/// anything.
fn smoke_abi_perf_mmap_aux_errors() -> TestResult {
    with_perf_mmap_fixture(0, || {
        let fd = open_ring_event()?;
        if map_at(fd, 2, MAP_SHARED, 3 * PAGE) != Some(EINVAL) {
            return Err("an AUX mmap without a ring was not EINVAL");
        }
        let base = mapped(map_ring(fd, 3, MAP_SHARED), "perf ring mmap failed")?;
        let ops = crate::fd::with_table(FAKE_TASK, |t| t.get(fd as u32).map(|e| e.ops.clone()))
            .flatten()
            .ok_or("perf fd was absent from the fd table")?;
        // A second mapping of the same ring, for its user page.
        let ring = ops
            .mmap_backing(0, 3 * PAGE as usize)
            .map_err(|_| "perf remap failed")?;
        let set_aux = |offset: u64, size: u64| {
            for (field, value) in [(1072, offset), (1080, size)] {
                // SAFETY: `ring` holds the user page; aux_offset and aux_size
                // are aligned fields that userspace writes.
                unsafe {
                    core::ptr::write_volatile(
                        narf_memory::PhysAddr::new(ring.frames[0] + field).kernel_mut_ptr::<u64>(),
                        value,
                    );
                }
            }
        };
        let cases: [(u64, u64, u64, u64, &str); 5] = [
            (
                0,
                0,
                2,
                3 * PAGE,
                "an AUX area the user page does not describe",
            ),
            (
                3 * PAGE,
                2 * PAGE,
                2,
                4 * PAGE,
                "an AUX mmap at another offset",
            ),
            (
                3 * PAGE,
                2 * PAGE,
                1,
                3 * PAGE,
                "an AUX mmap of another size",
            ),
            (
                3 * PAGE,
                3 * PAGE,
                3,
                3 * PAGE,
                "an AUX area not a power of two",
            ),
            (
                2 * PAGE,
                2 * PAGE,
                2,
                2 * PAGE,
                "an AUX area over the data area",
            ),
        ];
        for (aux_offset, aux_size, pages, offset, what) in cases {
            set_aux(aux_offset, aux_size);
            if map_at(fd, pages, MAP_SHARED, offset) != Some(EINVAL) {
                return Err(what);
            }
        }
        set_aux(3 * PAGE, 2 * PAGE);
        let (effective, permitted) =
            crate::cred::read(FAKE_TASK, |cred| (cred.caps.effective, cred.caps.permitted));
        crate::handlers::__test_set_caps(
            FAKE_TASK,
            effective & !CAP_IPC_LOCK_BIT,
            permitted & !CAP_IPC_LOCK_BIT,
        );
        if !crate::handlers::__test_set_rlimit(FAKE_TASK, RLIMIT_MEMLOCK, 4 * PAGE, 4 * PAGE) {
            return Err("RLIMIT_MEMLOCK could not be set");
        }
        set_perf_event_paranoid(2).map_err(|_| "perf_event_paranoid refused 2")?;
        // Three pages pinned for the ring, two more for the area: past four.
        if map_at(fd, 2, MAP_SHARED, 3 * PAGE) != Some(EPERM) {
            return Err("an AUX area past RLIMIT_MEMLOCK was not EPERM");
        }
        set_perf_event_paranoid(-1).map_err(|_| "perf_event_paranoid refused -1")?;
        let unsupported = map_at(fd, 2, MAP_SHARED, 3 * PAGE);
        crate::handlers::__test_set_caps(FAKE_TASK, effective, permitted);
        if unsupported != Some(EOPNOTSUPP) {
            return Err("an AUX area of a PMU without one was not EOPNOTSUPP");
        }
        expect_charge(0, 3, "an AUX attempt was charged")?;
        drop(ring);
        unmap_ring(base, 3)?;
        let _ = call(Syscall::Close.raw(), a0(fd));
        Ok(())
    })
}
kernel_test_in!("syscall_abi/perf", smoke_abi_perf_mmap_aux_errors);

/// `perf_mmap_may_split` refuses every split and `perf_mmap` sets
/// `VM_DONTEXPAND`: whatever would cut a ring in two is `EINVAL` and leaves
/// it mapped whole, growth is `EFAULT`, and the whole ring can still be
/// protected, advised, moved and unmapped. A change that would leave a piece
/// as it is (no new flags) is no split.
fn smoke_abi_perf_mmap_refuses_splits() -> TestResult {
    const PROT_READ: u64 = 1;
    const MAP_FIXED: u64 = 0x10;
    const MAP_ANONYMOUS: u64 = 0x20;
    const MREMAP_MAYMOVE: u64 = 1;
    const MREMAP_FIXED: u64 = 2;
    const MREMAP_DONTUNMAP: u64 = 4;
    const MADV_NORMAL: u64 = 0;
    const MADV_SEQUENTIAL: u64 = 2;
    const MPOL_DEFAULT: u64 = 0;
    const MPOL_BIND: u64 = 2;
    fn expect(result: Option<i64>, want: i64, what: &'static str) -> Result<(), &'static str> {
        if result == Some(want) {
            Ok(())
        } else {
            Err(what)
        }
    }
    let mmap = |addr: u64, pages: u64, flags: u64, fd: u64| {
        call(
            Syscall::Mmap.raw(),
            SyscallArgs {
                arg0: addr,
                arg1: pages * PAGE,
                arg2: PROT_READ_WRITE,
                arg3: flags,
                arg4: fd,
                arg5: 0,
            },
        )
    };
    let mremap = |old: u64, old_pages: u64, new_pages: u64, flags: u64, new: u64| {
        call(
            Syscall::Mremap.raw(),
            a4(old, old_pages * PAGE, new_pages * PAGE, flags, new),
        )
    };
    with_perf_mmap_fixture(0, || {
        let fd = open_ring_event()?;
        let ring = mapped(map_ring(fd, 3, MAP_SHARED), "perf ring mmap failed")? as u64;
        for (start, pages) in [
            (ring, 1),
            (ring + PAGE, 1),
            (ring + 2 * PAGE, 1),
            (ring + PAGE, 2),
        ] {
            expect(
                call(Syscall::Munmap.raw(), a1(start, pages * PAGE)),
                EINVAL,
                "munmap cut a perf ring",
            )?;
        }
        expect(
            mmap(
                ring + PAGE,
                1,
                MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED,
                u64::MAX,
            ),
            EINVAL,
            "MAP_FIXED cut a perf ring",
        )?;
        expect(
            call(Syscall::MProtect.raw(), a2(ring, PAGE, PROT_READ)),
            EINVAL,
            "mprotect cut a perf ring",
        )?;
        expect(
            call(
                Syscall::MProtect.raw(),
                a2(ring + PAGE, PAGE, PROT_READ_WRITE),
            ),
            0,
            "an mprotect of part of a ring that changes nothing failed",
        )?;
        expect(
            call(Syscall::MProtect.raw(), a2(ring, 3 * PAGE, PROT_READ)),
            0,
            "mprotect of a whole ring failed",
        )?;
        expect(
            call(Syscall::MProtect.raw(), a2(ring, 3 * PAGE, PROT_READ_WRITE)),
            0,
            "mprotect of a whole ring back failed",
        )?;
        let madvise = |start: u64, pages: u64, advice: u64| {
            call(Syscall::Madvise.raw(), a2(start, pages * PAGE, advice))
        };
        expect(
            madvise(ring, 1, MADV_SEQUENTIAL),
            EINVAL,
            "madvise cut a perf ring",
        )?;
        expect(
            madvise(ring, 3, MADV_SEQUENTIAL),
            0,
            "madvise of a whole ring failed",
        )?;
        expect(
            madvise(ring + PAGE, 1, MADV_SEQUENTIAL),
            0,
            "advice a ring already has was refused for part of it",
        )?;
        expect(
            madvise(ring + PAGE, 1, MADV_NORMAL),
            EINVAL,
            "madvise cut an advised ring",
        )?;
        expect(
            madvise(ring, 3, MADV_NORMAL),
            0,
            "MADV_NORMAL of a whole ring failed",
        )?;
        let nodes: u64 = 1;
        expect(
            call(
                Syscall::Mbind.raw(),
                a4(
                    ring + PAGE,
                    PAGE,
                    MPOL_BIND,
                    &nodes as *const u64 as u64,
                    64,
                ),
            ),
            EINVAL,
            "mbind cut a perf ring",
        )?;
        expect(
            call(
                Syscall::Mbind.raw(),
                a4(ring + PAGE, PAGE, MPOL_DEFAULT, 0, 0),
            ),
            0,
            "an mbind of part of a ring that changes nothing failed",
        )?;
        expect(
            call(Syscall::Mseal.raw(), a2(ring + PAGE, PAGE, 0)),
            EINVAL,
            "mseal cut a perf ring",
        )?;
        expect(
            mremap(ring, 3, 2, 0, 0),
            EINVAL,
            "mremap shrank a perf ring",
        )?;
        expect(
            mremap(ring, 3, 4, MREMAP_MAYMOVE, 0),
            EFAULT,
            "mremap grew a perf ring",
        )?;
        expect(
            mremap(ring, 3, 3, MREMAP_MAYMOVE | MREMAP_DONTUNMAP, 0),
            EINVAL,
            "MREMAP_DONTUNMAP kept a perf ring",
        )?;
        let target = mapped(
            mmap(0, 3, MAP_PRIVATE | MAP_ANONYMOUS, u64::MAX),
            "anonymous mmap for an mremap target failed",
        )? as u64;
        expect(
            mremap(ring + PAGE, 1, 1, MREMAP_MAYMOVE | MREMAP_FIXED, target),
            EINVAL,
            "mremap moved part of a perf ring",
        )?;
        expect(
            mremap(target, 1, 1, MREMAP_MAYMOVE | MREMAP_FIXED, ring + PAGE),
            EINVAL,
            "an mremap target cut a perf ring",
        )?;
        expect_charge(0, 3, "a refused split changed the ring's charge")?;
        let moved = mremap(ring, 3, 3, MREMAP_MAYMOVE | MREMAP_FIXED, target);
        if moved != Some(target as i64) {
            return Err("mremap of a whole perf ring failed");
        }
        unmap_ring(target as i64, 3)?;
        expect_charge(0, 0, "the moved ring's charge was not given back")?;
        let _ = call(Syscall::Close.raw(), a0(fd));
        Ok(())
    })
}
kernel_test_in!("syscall_abi/perf", smoke_abi_perf_mmap_refuses_splits);

/// `shmat(SHM_REMAP)` is `do_mmap(MAP_FIXED)`: over part of a ring it is the
/// refused split, `EINVAL`; over the whole ring it unmaps the ring, which
/// takes it off the event and gives its charge back.
fn smoke_abi_perf_mmap_shm_remap() -> TestResult {
    const IPC_CREAT: u64 = 0o1000;
    const IPC_RMID: u64 = 0;
    const SHM_REMAP: u64 = 0o40000;
    with_perf_mmap_fixture(0, || {
        let fd = open_ring_event()?;
        let ring = mapped(map_ring(fd, 3, MAP_SHARED), "perf ring mmap failed")? as u64;
        let id = call(Syscall::Shmget.raw(), a2(0, 3 * PAGE, IPC_CREAT | 0o600))
            .filter(|id| *id >= 0)
            .ok_or("shmget failed")? as u64;
        let part = call(Syscall::Shmat.raw(), a2(id, ring + PAGE, SHM_REMAP));
        let whole = call(Syscall::Shmat.raw(), a2(id, ring, SHM_REMAP));
        let charge = expect_charge(0, 0, "SHM_REMAP over a whole ring kept its charge");
        if whole == Some(ring as i64) {
            let _ = call(Syscall::Shmdt.raw(), a0(ring));
        }
        let _ = call(Syscall::Shmctl.raw(), a2(id, IPC_RMID, 0));
        let _ = call(Syscall::Close.raw(), a0(fd));
        if part != Some(EINVAL) {
            return Err("SHM_REMAP cut a perf ring");
        }
        if whole != Some(ring as i64) {
            return Err("SHM_REMAP over a whole perf ring failed");
        }
        charge
    })
}
kernel_test_in!("syscall_abi/perf", smoke_abi_perf_mmap_shm_remap);

/// What [`Racer`] does from inside the `mmap(2)` it backs:
/// the perf fd and address to map a ring at, as a CLONE_VM sibling would
/// between the call's split check and its change, and what it saw.
static RACE_RING: narf_lib::sync::IrqSafeSpinLock<Option<(u64, u64)>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);
static RACED: core::sync::atomic::AtomicI64 = core::sync::atomic::AtomicI64::new(0);
static RACER_FRAMES: narf_lib::sync::IrqSafeSpinLock<alloc::vec::Vec<u64>> =
    narf_lib::sync::IrqSafeSpinLock::new(alloc::vec::Vec::new());
static RACER_NO_SPLIT: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
/// Whether the address space's unsplittable lock was held when the racer's
/// `mmap_published` (bit 0) and an [`InvalidationWatch`] (bit 1) ran.
static LOCK_SEEN: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// A device whose `f_op->mmap` stands in for a sibling thread.
struct Racer;

fn racer_space() -> u64 {
    crate::handlers::current_address_space().map_or(0, |space| space.identity())
}

impl narf_filesystem::FileOps for Racer {
    fn read<'a>(
        &'a self,
        _offset: u64,
        _buf: &'a mut [u8],
    ) -> narf_filesystem::FsFuture<'a, usize> {
        alloc::boxed::Box::pin(async { Ok(0) })
    }
    fn write<'a>(&'a self, _offset: u64, buf: &'a [u8]) -> narf_filesystem::FsFuture<'a, usize> {
        alloc::boxed::Box::pin(async move { Ok(buf.len()) })
    }
    fn stat(&self) -> narf_filesystem::Stat {
        narf_filesystem::Stat {
            size: 0,
            blocks: 0,
            mode: narf_filesystem::Mode::FILE_RW,
            mtime_cycles: 0,
        }
    }
    fn mmap_backing(
        &self,
        offset: u64,
        len: usize,
    ) -> Result<narf_filesystem::MmapBacking, narf_filesystem::FsError> {
        const MAP_FIXED_NOREPLACE: u64 = 0x10_0000;
        let race = RACE_RING.lock().take();
        if let Some((fd, at)) = race {
            let ring = call(
                Syscall::Mmap.raw(),
                SyscallArgs {
                    arg0: at,
                    arg1: 3 * PAGE,
                    arg2: PROT_READ_WRITE,
                    arg3: MAP_SHARED | MAP_FIXED_NOREPLACE,
                    arg4: fd,
                    arg5: 0,
                },
            );
            RACED.store(ring.unwrap_or(0), core::sync::atomic::Ordering::Release);
        }
        let first = (offset / PAGE) as usize;
        let frames = RACER_FRAMES
            .lock()
            .get(first..first + len / PAGE as usize)
            .ok_or(narf_filesystem::FsError::InvalidData)?
            .to_vec();
        Ok(narf_filesystem::MmapBacking {
            frames,
            lifetime: None,
            memory_type: narf_memory::MemoryType::WriteBack,
        })
    }
    fn mmap_vm_flags(&self, _offset: u64) -> narf_filesystem::MmapVmFlags {
        narf_filesystem::MmapVmFlags {
            no_split: RACER_NO_SPLIT.load(core::sync::atomic::Ordering::Acquire),
            ..narf_filesystem::MmapVmFlags::default()
        }
    }
    fn mmap_published(
        &self,
        _lifetime: Option<&alloc::sync::Arc<dyn narf_filesystem::MmapLifetime>>,
    ) {
        if UnsplittableLockProbe::new(racer_space()).is_some_and(|lock| lock.held()) {
            LOCK_SEEN.fetch_or(1, core::sync::atomic::Ordering::AcqRel);
        }
    }
}

/// Called from inside an `mprotect` that removes access, as the change is
/// made. The locks of the address space are held then, so what it looks at was
/// found before.
struct InvalidationWatch(UnsplittableLockProbe);

impl narf_memory::mmu_notifier::MmuIntervalNotifierOps for InvalidationWatch {
    fn invalidate(
        &self,
        _interval: &narf_memory::mmu_notifier::MmuInterval,
        _range: &narf_memory::mmu_notifier::MmuNotifierRange,
        _cur_seq: u64,
    ) {
        if self.0.held() {
            LOCK_SEEN.fetch_or(2, core::sync::atomic::Ordering::AcqRel);
        }
    }
}

/// Run `body` with a [`Racer`] fd and two device pages behind it.
fn with_racer(body: impl FnOnce(u64) -> Result<(), &'static str>) -> TestResult {
    let mut frames = alloc::vec::Vec::new();
    for _ in 0..2 {
        match narf_memory::alloc_frame() {
            Ok(frame) => frames.push(frame.start_address().raw()),
            Err(_) => {
                for &phys in &frames {
                    narf_memory::free_frame(narf_memory::PhysFrame::new(
                        narf_memory::PhysAddr::new(phys),
                    ));
                }
                return TestResult::Skip("device frame allocation failed");
            }
        }
    }
    *RACER_FRAMES.lock() = frames.clone();
    *RACE_RING.lock() = None;
    RACED.store(0, core::sync::atomic::Ordering::Release);
    RACER_NO_SPLIT.store(false, core::sync::atomic::Ordering::Release);
    LOCK_SEEN.store(0, core::sync::atomic::Ordering::Release);
    let result = with_perf_mmap_fixture(0, || {
        let racer = crate::fd::install(
            FAKE_TASK,
            crate::fd::FdEntry {
                ops: narf_lib::tcb_arena::TcbArc::new(Racer),
                offset: 0,
                flags: 0,
                status_flags: 2, // O_RDWR
            },
        )
        .ok_or("fd install failed")? as u64;
        let result = body(racer);
        let _ = call(Syscall::Close.raw(), a0(racer));
        result
    });
    RACER_FRAMES.lock().clear();
    for phys in frames {
        narf_memory::free_frame(narf_memory::PhysFrame::new(narf_memory::PhysAddr::new(
            phys,
        )));
    }
    result
}

/// `mmap_region` asks `vm_ops->may_split` of what a MAP_FIXED mapping
/// replaces and inserts the new VMA under one `mmap_write_lock`. NARF
/// prepares the new mapping's backing between the two, so the publication
/// asks again under its VMA transaction: a ring a sibling maps into the
/// range's end in that window is refused, not cut, and stays whole.
fn smoke_abi_perf_mmap_fixed_split_window() -> TestResult {
    const MAP_FIXED: u64 = 0x10;
    const MAP_ANONYMOUS: u64 = 0x20;
    const PROT_READ: u64 = 1;
    with_racer(|racer| {
        let perf = open_ring_event()?;
        let hole = mapped(
            call(
                Syscall::Mmap.raw(),
                SyscallArgs {
                    arg0: 0,
                    arg1: 5 * PAGE,
                    arg2: PROT_READ_WRITE,
                    arg3: MAP_PRIVATE | MAP_ANONYMOUS,
                    arg4: u64::MAX,
                    arg5: 0,
                },
            ),
            "anonymous mmap failed",
        )? as u64;
        if call(Syscall::Munmap.raw(), a1(hole, 5 * PAGE)) != Some(0) {
            return Err("munmap of the hole failed");
        }
        *RACE_RING.lock() = Some((perf, hole + PAGE));
        let fixed = call(
            Syscall::Mmap.raw(),
            SyscallArgs {
                arg0: hole,
                arg1: 2 * PAGE,
                arg2: PROT_READ_WRITE,
                arg3: MAP_SHARED | MAP_FIXED,
                arg4: racer,
                arg5: 0,
            },
        );
        if RACED.load(core::sync::atomic::Ordering::Acquire) != (hole + PAGE) as i64 {
            return Err("the sibling's ring was not mapped in the window");
        }
        if fixed != Some(EINVAL) {
            return Err("a MAP_FIXED mapping cut a ring mapped after its first split check");
        }
        if call(Syscall::MProtect.raw(), a2(hole, PAGE, PROT_READ)) != Some(ENOMEM) {
            return Err("the refused MAP_FIXED mapping left something mapped");
        }
        if call(Syscall::Munmap.raw(), a1(hole + PAGE, PAGE)) != Some(EINVAL) {
            return Err("the ring was not left whole");
        }
        unmap_ring((hole + PAGE) as i64, 3)?;
        let _ = call(Syscall::Close.raw(), a0(perf));
        Ok(())
    })
}
kernel_test_in!("syscall_abi/perf", smoke_abi_perf_mmap_fixed_split_window);

/// `mprotect` checks for unsplittable mappings and changes protections with
/// the address space's unsplittable lock held throughout, and a mapping
/// that refuses splits is published under it, so neither can come between
/// the other's check and change. A mapping that may be split takes no lock.
fn smoke_abi_perf_mmap_unsplittable_lock() -> TestResult {
    const PROT_READ: u64 = 1;
    with_racer(|racer| {
        let map = || {
            call(
                Syscall::Mmap.raw(),
                SyscallArgs {
                    arg0: 0,
                    arg1: 2 * PAGE,
                    arg2: PROT_READ_WRITE,
                    arg3: MAP_SHARED,
                    arg4: racer,
                    arg5: 0,
                },
            )
        };
        let plain = mapped(map(), "a device mmap failed")?;
        if LOCK_SEEN.swap(0, core::sync::atomic::Ordering::AcqRel) & 1 != 0 {
            return Err("a mapping that may be split was published under the lock");
        }
        RACER_NO_SPLIT.store(true, core::sync::atomic::Ordering::Release);
        let whole = mapped(map(), "an unsplittable device mmap failed")?;
        if LOCK_SEEN.swap(0, core::sync::atomic::Ordering::AcqRel) & 1 == 0 {
            return Err("a mapping that refuses splits was published without the lock");
        }
        let space = crate::handlers::current_address_space().ok_or("no address space")?;
        let lock = UnsplittableLockProbe::new(space.identity()).ok_or("no mapping has an owner")?;
        let watch = narf_memory::mmu_notifier::MmuIntervalNotifier::insert(
            &space,
            plain as u64,
            PAGE,
            alloc::sync::Arc::new(InvalidationWatch(lock)),
        )
        .map_err(|_| "could not watch the device page")?;
        let protected = call(Syscall::MProtect.raw(), a2(plain as u64, PAGE, PROT_READ));
        drop(watch);
        if protected != Some(0) {
            return Err("mprotect of a device page failed");
        }
        if LOCK_SEEN.swap(0, core::sync::atomic::Ordering::AcqRel) & 2 == 0 {
            return Err("mprotect changed protections without the lock");
        }
        unmap_ring(whole, 2)?;
        unmap_ring(plain, 2)?;
        Ok(())
    })
}
kernel_test_in!("syscall_abi/perf", smoke_abi_perf_mmap_unsplittable_lock);

/// `set_mempolicy_home_node` gives a ring's `MPOL_BIND` policy a home node
/// through `mbind_range`, which would split the ring for part of it unless
/// the policy is already that one: `EINVAL`, the ring's policy unchanged.
fn smoke_abi_perf_mmap_home_node_split() -> TestResult {
    const MPOL_BIND: u64 = 2;
    with_perf_mmap_fixture(0, || {
        let fd = open_ring_event()?;
        let ring = mapped(map_ring(fd, 3, MAP_SHARED), "perf ring mmap failed")? as u64;
        let home = |start: u64, pages: u64| {
            call(
                Syscall::SetMempolicyHomeNode.raw(),
                a3(start, pages * PAGE, 0, 0),
            )
        };
        if home(ring + PAGE, 1) != Some(ENOENT) {
            return Err("a home node was set where no policy is");
        }
        let nodes: u64 = 1;
        if call(
            Syscall::Mbind.raw(),
            a4(ring, 3 * PAGE, MPOL_BIND, &nodes as *const u64 as u64, 64),
        ) != Some(0)
        {
            return Err("mbind of a whole ring failed");
        }
        if home(ring + PAGE, 1) != Some(EINVAL) {
            return Err("set_mempolicy_home_node cut a perf ring");
        }
        if home(ring, 3) != Some(0) {
            return Err("set_mempolicy_home_node of a whole ring failed");
        }
        if home(ring + PAGE, 1) != Some(0) {
            return Err("a home node a ring already has was refused for part of it");
        }
        unmap_ring(ring as i64, 3)?;
        let _ = call(Syscall::Close.raw(), a0(fd));
        Ok(())
    })
}
kernel_test_in!("syscall_abi/perf", smoke_abi_perf_mmap_home_node_split);

/// A `brk` shrink unmaps `[PAGE_ALIGN(brk), PAGE_ALIGN(mm->brk))` as
/// `munmap` would: one that would cut a ring leaves the break where it was
/// and the ring whole, and one past a whole ring closes it.
fn smoke_abi_perf_mmap_brk_shrink() -> TestResult {
    const MAP_FIXED: u64 = 0x10;
    with_perf_mmap_fixture(0, || {
        let brk = |to: u64| call(Syscall::Brk.raw(), a0(to)).map(|v| v as u64);
        let base = brk(0).ok_or("brk(0) failed")?;
        let top = base + 8 * PAGE;
        if brk(top) != Some(top) {
            return Err("brk growth failed");
        }
        let fd = open_ring_event()?;
        let map_fixed = |at: u64| {
            call(
                Syscall::Mmap.raw(),
                SyscallArgs {
                    arg0: at,
                    arg1: 3 * PAGE,
                    arg2: PROT_READ_WRITE,
                    arg3: MAP_SHARED | MAP_FIXED,
                    arg4: fd,
                    arg5: 0,
                },
            )
        };
        // A ring over the heap's last page and past it.
        let ring = mapped(map_fixed(top - PAGE), "perf ring MAP_FIXED failed")? as u64;
        if brk(base + 4 * PAGE) != Some(top) {
            return Err("a brk shrink cut a ring past the old break");
        }
        if call(Syscall::Munmap.raw(), a1(ring + PAGE, PAGE)) != Some(EINVAL) {
            return Err("the ring was not left whole");
        }
        unmap_ring(ring as i64, 3)?;
        // A ring inside the heap: cut, then closed with the tail.
        let ring = mapped(map_fixed(base + 4 * PAGE), "perf ring MAP_FIXED failed")? as u64;
        if brk(base + 5 * PAGE) != Some(top) {
            return Err("a brk shrink cut a ring inside the heap");
        }
        if !crate::perf_event::own_ring_attached_for_test(fd as u32) {
            return Err("a refused brk shrink closed the ring");
        }
        if brk(base + 2 * PAGE) != Some(base + 2 * PAGE) {
            return Err("a brk shrink past a whole ring failed");
        }
        if crate::perf_event::own_ring_attached_for_test(fd as u32) {
            return Err("a brk shrink that unmapped a ring did not close it");
        }
        expect_charge(0, 0, "the closed ring's charge was not given back")?;
        let _ = (ring, brk(base));
        let _ = call(Syscall::Close.raw(), a0(fd));
        Ok(())
    })
}
kernel_test_in!("syscall_abi/perf", smoke_abi_perf_mmap_brk_shrink);
