// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux sources (v7.1-rc5, ecd997b0189a):
// - kernel/events/core.c (`perf_event_init_userpage`,
//   `perf_event_update_userpage`, `perf_mmap`, `perf_mmap_close`)
//   https://github.com/torvalds/linux/blob/v7.1-rc5/kernel/events/core.c
// - arch/x86/events/core.c (`x86_pmu_event_init`, `x86_pmu_event_mapped`,
//   `x86_pmu_event_unmapped`, `arch_perf_update_userpage`)
//   https://github.com/torvalds/linux/blob/v7.1-rc5/arch/x86/events/core.c
// Linux kernel credits: see LICENSES.md.

//! What a ring's user page says about reading the counter from user space,
//! and the `RDPMC` permission its mappings give their address space: every
//! page says bit 0 is deprecated and how big it is; on x86 a core-PMU event's
//! page has `cap_user_rdpmc` and the counter width, and each of its mappings
//! counts towards the address space's `perf_rdpmc_allowed` until unmapped.

use super::*;
use narf_linux_perf_uapi::{PerfEventAttr, PERF_COUNT_SW_DUMMY, PERF_TYPE_SOFTWARE};

const PAGE: u64 = 4096;
const PROT_READ_WRITE: u64 = 3;
const MAP_SHARED: u64 = 1;
const CAP_BIT0_IS_DEPRECATED: u64 = 1 << 1;
const CAP_USER_RDPMC: u64 = 1 << 2;
/// `offsetof(struct perf_event_mmap_page, __reserved)`.
const USER_PAGE_SIZE: u32 = 96;

fn open(type_: u32, config: u64) -> Option<i64> {
    let attr = PerfEventAttr {
        type_,
        size: core::mem::size_of::<PerfEventAttr>() as u32,
        config,
        flags: 1, // disabled
        ..PerfEventAttr::default()
    };
    call(
        Syscall::PerfEventOpen.raw(),
        a3(&attr as *const _ as u64, 0, -1i32 as u64, -1i32 as u64),
    )
}

fn map_ring(fd: u64) -> Result<u64, &'static str> {
    match call(
        Syscall::Mmap.raw(),
        SyscallArgs {
            arg0: 0,
            arg1: 2 * PAGE,
            arg2: PROT_READ_WRITE,
            arg3: MAP_SHARED,
            arg4: fd,
            arg5: 0,
        },
    ) {
        Some(base) if base > 0 => Ok(base as u64),
        _ => Err("mmap of the perf ring failed"),
    }
}

fn unmap_ring(base: u64) {
    let _ = call(Syscall::Munmap.raw(), a1(base, 2 * PAGE));
}

/// A software event's page: bit 0 deprecated, `size`, no counter for
/// `RDPMC`, and its mapping gives the address space nothing.
fn smoke_abi_perf_userpage_software() -> TestResult {
    with_setup(|| {
        install_test_address_space()?;
        #[cfg(target_arch = "x86_64")]
        let mm = crate::handlers::current_address_space()
            .ok_or("no address space")?
            .identity();
        #[cfg(target_arch = "x86_64")]
        let before = crate::perf_event::rdpmc_allowed_for_test(mm);
        let fd = match open(PERF_TYPE_SOFTWARE, PERF_COUNT_SW_DUMMY) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("perf_event_open(dummy) failed"),
        };
        let ring = map_ring(fd)?;
        let page = crate::perf_event::user_page_for_test(fd as u32);
        #[cfg(target_arch = "x86_64")]
        let allowed = crate::perf_event::rdpmc_allowed_for_test(mm);
        unmap_ring(ring);
        let _ = call(Syscall::Close.raw(), a0(fd));
        let (index, capabilities, _, size) = page.ok_or("no user page")?;
        if capabilities & CAP_BIT0_IS_DEPRECATED == 0 || size != USER_PAGE_SIZE {
            return Err("perf_event_init_userpage fields missing");
        }
        if capabilities & CAP_USER_RDPMC != 0 || index != 0 {
            return Err("a software event offered RDPMC");
        }
        #[cfg(target_arch = "x86_64")]
        if allowed != before {
            return Err("a software event's ring allowed RDPMC");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_perf_userpage_software);

/// A core-PMU event on x86: `cap_user_rdpmc`, `pmc_width =
/// x86_pmu.cntval_bits`, no index while it is not counting, and one count of
/// `perf_rdpmc_allowed` per mapping until it is unmapped.
#[cfg(target_arch = "x86_64")]
fn smoke_abi_perf_userpage_rdpmc() -> TestResult {
    with_setup(|| {
        install_test_address_space()?;
        let mm = crate::handlers::current_address_space()
            .ok_or("no address space")?
            .identity();
        let fd = match open(narf_linux_perf_uapi::PERF_TYPE_HARDWARE, 0) {
            Some(fd) if fd >= 0 => fd as u64,
            // TCG's `-cpu max` has no architectural PMU (see the
            // exclude_kernel case in abi_perf_tests).
            Some(error) if error == -crate::errno::ENOENT => return Ok(()),
            _ => return Err("perf_event_open(cycles) failed"),
        };
        let before = crate::perf_event::rdpmc_allowed_for_test(mm);
        let first = map_ring(fd);
        let second = map_ring(fd);
        let mapped = crate::perf_event::rdpmc_allowed_for_test(mm);
        let page = crate::perf_event::user_page_for_test(fd as u32);
        if let Ok(base) = second {
            unmap_ring(base);
        }
        let one_left = crate::perf_event::rdpmc_allowed_for_test(mm);
        if let Ok(base) = first {
            unmap_ring(base);
        }
        let none_left = crate::perf_event::rdpmc_allowed_for_test(mm);
        let _ = call(Syscall::Close.raw(), a0(fd));
        first?;
        second?;
        let (index, capabilities, pmc_width, size) = page.ok_or("no user page")?;
        let width = narf_arch::x86_64::pmu::detect().map_or(0, |backend| backend.counter_width);
        if capabilities & (CAP_BIT0_IS_DEPRECATED | CAP_USER_RDPMC)
            != CAP_BIT0_IS_DEPRECATED | CAP_USER_RDPMC
            || size != USER_PAGE_SIZE
            || pmc_width != u16::from(width)
        {
            return Err("the user page does not offer RDPMC as x86 does");
        }
        if index != 0 {
            return Err("a disabled event's page names a counter");
        }
        if mapped != before + 2 || one_left != before + 1 || none_left != before {
            return Err("perf_rdpmc_allowed did not follow the mappings");
        }
        Ok(())
    })
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("syscall_abi", smoke_abi_perf_userpage_rdpmc);

/// The cpu PMU's `rdpmc` attribute: a value above 2 is `EINVAL`; at 0 a new
/// core-PMU event gets no `PERF_EVENT_FLAG_USER_READ_CNT` (no
/// `cap_user_rdpmc`, and its mapping counts nothing); an event made before
/// keeps the flag.
#[cfg(target_arch = "x86_64")]
fn smoke_abi_perf_rdpmc_attr() -> TestResult {
    with_setup(|| {
        install_test_address_space()?;
        // Boot does this (`install_user_task_hooks`), which the test image
        // skips. Without it the attribute reads 1 and takes nothing.
        crate::perf_event::install_rdpmc_attr_hooks();
        let Some(cpu) = narf_filesystem::sysfs_root()
            .get_child("bus")
            .and_then(|bus| bus.get_child("event_source"))
            .and_then(|source| source.get_child("devices"))
            .and_then(|devices| {
                devices
                    .get_child("cpu")
                    .or_else(|| devices.get_child("cpu_core"))
            })
        else {
            return Ok(());
        };
        let mm = crate::handlers::current_address_space()
            .ok_or("no address space")?
            .identity();
        let shown = cpu.attr_show("rdpmc");
        let too_big = cpu.attr_store("rdpmc", b"3\n");
        let made_before = open(narf_linux_perf_uapi::PERF_TYPE_HARDWARE, 0);
        let off = cpu.attr_store("rdpmc", b"0\n");
        let made_after = open(narf_linux_perf_uapi::PERF_TYPE_HARDWARE, 0);
        let shown_off = cpu.attr_show("rdpmc");
        let pages = [made_before, made_after].map(|fd| match fd {
            Some(fd) if fd >= 0 => {
                let ring = map_ring(fd as u64).ok();
                let page = crate::perf_event::user_page_for_test(fd as u32);
                let allowed = crate::perf_event::rdpmc_allowed_for_test(mm);
                if let Some(base) = ring {
                    unmap_ring(base);
                }
                let _ = call(Syscall::Close.raw(), a0(fd as u64));
                Some((page.map(|page| page.1 & CAP_USER_RDPMC != 0), allowed))
            }
            _ => None,
        });
        let back = cpu.attr_store("rdpmc", b"1\n");
        if shown.as_deref() != Some("1\n") || shown_off.as_deref() != Some("0\n") {
            return Err("rdpmc did not read the attribute's value");
        }
        if too_big != Some(Err(narf_filesystem::FsError::InvalidData))
            || off != Some(Ok(()))
            || back != Some(Ok(()))
        {
            return Err("rdpmc did not take 0 and 1 and refuse 3");
        }
        match pages {
            // No architectural PMU (TCG): nothing to map.
            [None, None] => Ok(()),
            [Some((Some(true), 1)), Some((Some(false), 0))] => Ok(()),
            _ => Err("cap_user_rdpmc did not follow rdpmc at event creation"),
        }
    })
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("syscall_abi", smoke_abi_perf_rdpmc_attr);
