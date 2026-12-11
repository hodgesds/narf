// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux sources (v7.1-rc5, ecd997b0189a):
// - kernel/events/core.c (`perf_mmap`, `perf_mmap_rb`,
//   `perf_mmap_calc_limits`, `perf_mmap_account`, `perf_mmap_close`)
//   https://github.com/torvalds/linux/blob/v7.1-rc5/kernel/events/core.c
// Linux kernel credits: see LICENSES.md.

//! Who pays for a perf ring buffer, through the real `mmap(2)` and
//! `munmap(2)`: the user's `locked_vm` up to `kernel.perf_event_mlock_kb`
//! per CPU, the mapping address space's `pinned_vm` (`VmPin:`) past it, and
//! `EPERM` past `RLIMIT_MEMLOCK` for an unprivileged caller while perf is
//! paranoid. The charge is made once per ring and given back after its last
//! mapping, which also takes the ring off the event.

use super::*;
use narf_filesystem::procfs::sys_kernel::{
    perf_event_mlock_kb, perf_event_paranoid, set_perf_event_mlock_kb, set_perf_event_paranoid,
};
use narf_linux_perf_uapi::{PerfEventAttr, PERF_COUNT_SW_DUMMY, PERF_TYPE_SOFTWARE};

/// A uid no other case runs as, so its `locked_vm` is this file's alone.
const PERF_MMAP_UID: u32 = 61_237;
const PAGE: u64 = 4096;
const PROT_READ_WRITE: u64 = 3;
const MAP_SHARED: u64 = 1;
const MAP_PRIVATE: u64 = 2;
const RLIMIT_MEMLOCK: usize = 8;
const CAP_IPC_LOCK_BIT: u64 = 1 << crate::handlers::CAP_IPC_LOCK;

fn open_ring_event() -> Result<u64, &'static str> {
    let attr = PerfEventAttr {
        type_: PERF_TYPE_SOFTWARE,
        size: core::mem::size_of::<PerfEventAttr>() as u32,
        config: PERF_COUNT_SW_DUMMY,
        flags: 1, // disabled
        ..PerfEventAttr::default()
    };
    match call(
        Syscall::PerfEventOpen.raw(),
        a3(&attr as *const _ as u64, 0, -1i32 as u64, -1i32 as u64),
    ) {
        Some(fd) if fd >= 0 => Ok(fd as u64),
        _ => Err("perf_event_open(dummy) failed"),
    }
}

/// `mmap(NULL, pages * 4096, PROT_READ | PROT_WRITE, flags, fd, 0)`.
fn map_ring(fd: u64, pages: u64, flags: u64) -> Option<i64> {
    call(
        Syscall::Mmap.raw(),
        SyscallArgs {
            arg0: 0,
            arg1: pages * PAGE,
            arg2: PROT_READ_WRITE,
            arg3: flags,
            arg4: fd,
            arg5: 0,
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
        let first = mapped(map_ring(fd, pages, MAP_SHARED), "perf ring mmap failed")?;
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
