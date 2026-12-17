// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `hugetlb` controller smokes: per-hstate file set and placement, limit
//! parsing (`page_counter_memparse` + `round_down`), and real charging of
//! pool pages against `.max` / `.rsvd.max` with the uncharge landing on the
//! cgroup that took the charge (`mm/hugetlb_cgroup.c`).
//!
//! Charging tests grow the 2 MiB pool by two pages and restore it; with no
//! free 2 MiB buddy block they skip, as the memory crate's hugetlb smokes do.

use alloc::sync::Arc;
use core::sync::atomic::{AtomicU64, Ordering};

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_memory::hugepage::{alloc_hugepage_2m, charge_hugetlb_cgroup, free_hugepage, HugeSize};
use narf_memory::hugetlb::{hstate_stats, memory_nodes, set_max_huge_pages};

use super::{attach_pid, poll_once, read_attr, root_dir, write_attr};
use crate::cgroupfs::hugetlb::HugetlbController;
use crate::cgroupfs::{register_controller, task_exited};
use crate::DirOps;

const PAGE: u64 = 2 * 1024 * 1024;

/// Enable `hugetlb` on the root, run `f` on a fresh root child, then remove
/// the child and disable the controller again.
fn with_hugetlb_child(child: &str, f: impl FnOnce(&Arc<dyn DirOps>) -> TestResult) -> TestResult {
    register_controller(Arc::new(HugetlbController));
    let root = root_dir();
    if write_attr(&root, "cgroup.subtree_control", b"+hugetlb").is_err() {
        return TestResult::Fail("could not enable hugetlb on the root");
    }
    let cg = match poll_once(root.mkdir(child)) {
        Some(Ok(c)) => c,
        _ => {
            let _ = write_attr(&root, "cgroup.subtree_control", b"-hugetlb");
            return TestResult::Fail("mkdir failed");
        }
    };
    let result = f(&cg);
    let _ = poll_once(root.rmdir(child));
    let _ = write_attr(&root, "cgroup.subtree_control", b"-hugetlb");
    result
}

/// Every 2 MiB file is on a child and none is on the root; limits round-trip
/// rounded down to whole pages, reject trailing garbage, and start at "max".
fn smoke_cgroup_hugetlb_files_and_limits() -> TestResult {
    let root_has_file = root_dir().lookup("hugetlb.2MB.current").is_some();
    with_hugetlb_child("t_hugetlb_files", |cg| {
        if root_has_file || root_dir().lookup("hugetlb.2MB.max").is_some() {
            return TestResult::Fail("hugetlb files are visible on the root");
        }
        for name in [
            "hugetlb.2MB.current",
            "hugetlb.2MB.max",
            "hugetlb.2MB.rsvd.current",
            "hugetlb.2MB.rsvd.max",
            "hugetlb.2MB.events",
            "hugetlb.2MB.events.local",
            "hugetlb.2MB.numa_stat",
        ] {
            if cg.lookup(name).is_none() {
                return TestResult::Fail("a 2 MiB hugetlb file is missing on the child");
            }
        }
        if read_attr(cg, "hugetlb.2MB.max").as_deref() != Some("max\n")
            || read_attr(cg, "hugetlb.2MB.rsvd.max").as_deref() != Some("max\n")
            || read_attr(cg, "hugetlb.2MB.current").as_deref() != Some("0\n")
            || read_attr(cg, "hugetlb.2MB.events").as_deref() != Some("max 0\n")
        {
            return TestResult::Fail("fresh hugetlb files are not max / 0");
        }
        if !read_attr(cg, "hugetlb.2MB.numa_stat")
            .unwrap_or_default()
            .starts_with("total=0 N")
        {
            return TestResult::Fail("numa_stat is not `total=0 N<nid>=...`");
        }
        // 5 MiB rounds down to two 2 MiB pages.
        if write_attr(cg, "hugetlb.2MB.max", b"5M\n").is_err()
            || read_attr(cg, "hugetlb.2MB.max").as_deref() != Some("4194304\n")
        {
            return TestResult::Fail("hugetlb.2MB.max did not round 5M down to 4194304");
        }
        if write_attr(cg, "hugetlb.2MB.rsvd.max", b"2097152").is_err()
            || read_attr(cg, "hugetlb.2MB.rsvd.max").as_deref() != Some("2097152\n")
        {
            return TestResult::Fail("hugetlb.2MB.rsvd.max did not round-trip");
        }
        if write_attr(cg, "hugetlb.2MB.max", b"4M pages").is_ok() {
            return TestResult::Fail("hugetlb.2MB.max accepted trailing garbage");
        }
        if write_attr(cg, "hugetlb.2MB.max", b"max").is_err()
            || read_attr(cg, "hugetlb.2MB.max").as_deref() != Some("max\n")
        {
            return TestResult::Fail("writing max did not clear the limit");
        }
        TestResult::Pass
    })
}
kernel_test_in!(
    "filesystem/cgroupfs/hugetlb",
    smoke_cgroup_hugetlb_files_and_limits
);

static TEST_PID: AtomicU64 = AtomicU64::new(0);

fn test_pid() -> Option<u64> {
    match TEST_PID.load(Ordering::Acquire) {
        0 => None,
        pid => Some(pid),
    }
}

/// Run `f` with two extra free 2 MiB pool pages and the allocator attributing
/// charges to `pid`; restore the pool and the scheduler's pid provider after.
fn with_pool_and_pid(pid: u64, f: impl FnOnce() -> TestResult) -> TestResult {
    let before = hstate_stats(HugeSize::M2);
    let base = (before.nr - before.surplus) as u64;
    if set_max_huge_pages(HugeSize::M2, base + 2, None, memory_nodes()).is_err()
        || hstate_stats(HugeSize::M2).free < before.free + 2
    {
        let _ = set_max_huge_pages(HugeSize::M2, base, None, memory_nodes());
        return TestResult::Skip("no free 2 MiB buddy blocks to grow the pool");
    }
    narf_memory::install_cgroup_pid_provider(test_pid);
    TEST_PID.store(pid, Ordering::Release);
    let result = f();
    TEST_PID.store(0, Ordering::Release);
    narf_scheduler::install_memory_pid_provider();
    let _ = set_max_huge_pages(HugeSize::M2, base, None, memory_nodes());
    result
}

/// A charge within `hugetlb.2MB.max` is counted in `.current`, `.rsvd.current`
/// and `.numa_stat`; the next page is refused whole and counted as one `max`
/// event; a limit below usage is -EBUSY; and the page's free uncharges the
/// cgroup that charged it even after the task has moved to the root.
fn smoke_cgroup_hugetlb_charge_limit_and_uncharge() -> TestResult {
    let pid: u64 = 4_300_000_001;
    with_hugetlb_child("t_hugetlb_charge", |cg| {
        if attach_pid(cg, pid).is_err() {
            return TestResult::Fail("attach pid failed");
        }
        if write_attr(cg, "hugetlb.2MB.max", b"2M").is_err() {
            task_exited(pid);
            return TestResult::Fail("set hugetlb.2MB.max failed");
        }
        let result = with_pool_and_pid(pid, || {
            let (Ok(first), Ok(second)) = (alloc_hugepage_2m(), alloc_hugepage_2m()) else {
                return TestResult::Fail("a grown pool had no pages to hand out");
            };
            let charged = charge_hugetlb_cgroup(&[first]);
            let current = read_attr(cg, "hugetlb.2MB.current");
            let rsvd = read_attr(cg, "hugetlb.2MB.rsvd.current");
            let numa = read_attr(cg, "hugetlb.2MB.numa_stat").unwrap_or_default();
            let refused = !charge_hugetlb_cgroup(&[second]);
            let events = read_attr(cg, "hugetlb.2MB.events");
            let local = read_attr(cg, "hugetlb.2MB.events.local");
            let busy = write_attr(cg, "hugetlb.2MB.max", b"0").is_err();
            // Move the task away before the free: the uncharge must still land
            // on this cgroup, not on the task's new one.
            let moved = attach_pid(&root_dir(), pid).is_ok();
            free_hugepage(first);
            free_hugepage(second);
            let after = read_attr(cg, "hugetlb.2MB.current");
            let expect = alloc::format!("{PAGE}\n");
            if !charged || current.as_deref() != Some(&expect) || rsvd.as_deref() != Some(&expect) {
                return TestResult::Fail("a charge within max was not counted in current/rsvd");
            }
            if !numa.starts_with(&alloc::format!("total={PAGE} ")) {
                return TestResult::Fail("numa_stat total did not count the charged page");
            }
            if !refused {
                return TestResult::Fail("a charge past hugetlb.2MB.max was accepted");
            }
            if events.as_deref() != Some("max 1\n") || local.as_deref() != Some("max 1\n") {
                return TestResult::Fail("the refused charge was not one max event");
            }
            if !busy {
                return TestResult::Fail("a max below current usage was accepted");
            }
            if !moved || after.as_deref() != Some("0\n") {
                return TestResult::Fail("the free did not uncharge the charging cgroup");
            }
            TestResult::Pass
        });
        task_exited(pid);
        result
    })
}
kernel_test_in!(
    "filesystem/cgroupfs/hugetlb",
    smoke_cgroup_hugetlb_charge_limit_and_uncharge
);

/// `hugetlb.2MB.rsvd.max` refuses a charge on its own, and a parent's limit
/// refuses a child's charge (hierarchical), with the event counted on the
/// child (local) and on the parent (hierarchical).
fn smoke_cgroup_hugetlb_rsvd_and_parent_limit() -> TestResult {
    let pid: u64 = 4_300_000_002;
    with_hugetlb_child("t_hugetlb_parent", |parent| {
        if write_attr(parent, "cgroup.subtree_control", b"+hugetlb").is_err() {
            return TestResult::Fail("could not enable hugetlb on the parent");
        }
        let child = match poll_once(parent.mkdir("leaf")) {
            Some(Ok(c)) => c,
            _ => return TestResult::Fail("mkdir leaf failed"),
        };
        let cleanup = |parent: &Arc<dyn DirOps>| {
            task_exited(pid);
            let _ = poll_once(parent.rmdir("leaf"));
            let _ = write_attr(parent, "cgroup.subtree_control", b"-hugetlb");
        };
        if attach_pid(&child, pid).is_err()
            || write_attr(&child, "hugetlb.2MB.rsvd.max", b"0").is_err()
        {
            cleanup(parent);
            return TestResult::Fail("leaf setup failed");
        }
        let result = with_pool_and_pid(pid, || {
            let Ok(page) = alloc_hugepage_2m() else {
                return TestResult::Fail("a grown pool had no page to hand out");
            };
            let rsvd_refused = !charge_hugetlb_cgroup(&[page]);
            let lifted = write_attr(&child, "hugetlb.2MB.rsvd.max", b"max").is_ok()
                && write_attr(parent, "hugetlb.2MB.max", b"0").is_ok();
            let parent_refused = !charge_hugetlb_cgroup(&[page]);
            free_hugepage(page);
            let leaf_local = read_attr(&child, "hugetlb.2MB.events.local");
            let parent_events = read_attr(parent, "hugetlb.2MB.events");
            let parent_local = read_attr(parent, "hugetlb.2MB.events.local");
            if !rsvd_refused {
                return TestResult::Fail("a charge past hugetlb.2MB.rsvd.max was accepted");
            }
            if !lifted || !parent_refused {
                return TestResult::Fail("a parent's hugetlb.2MB.max did not bound the leaf");
            }
            if leaf_local.as_deref() != Some("max 2\n")
                || parent_events.as_deref() != Some("max 2\n")
                || parent_local.as_deref() != Some("max 0\n")
            {
                return TestResult::Fail("max events were not local to the leaf");
            }
            TestResult::Pass
        });
        cleanup(parent);
        result
    })
}
kernel_test_in!(
    "filesystem/cgroupfs/hugetlb",
    smoke_cgroup_hugetlb_rsvd_and_parent_limit
);

/// A private hugetlb mapping charges each page at its fault
/// (`alloc_hugetlb_folio`'s `hugetlb_cgroup_charge_cgroup`): a refusal is
/// `SIGBUS` and the mapping still owes the reservation, the next fault within
/// the limit charges the page to the faulting task's cgroup, and the
/// address space's exit uncharges it.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn smoke_cgroup_hugetlb_fault_charge() -> TestResult {
    use narf_memory::{AddressSpace, AddressSpaceError, HugeRegion, RegionPerms, VirtAddr};
    const BASE: u64 = 0x0000_0070_8000_0000;
    let pid: u64 = 4_300_000_003;
    with_hugetlb_child("t_hugetlb_fault", |cg| {
        if attach_pid(cg, pid).is_err() {
            return TestResult::Fail("attach pid failed");
        }
        if write_attr(cg, "hugetlb.2MB.max", b"0").is_err() {
            task_exited(pid);
            return TestResult::Fail("set hugetlb.2MB.max failed");
        }
        let result = with_pool_and_pid(pid, || {
            let resv = hstate_stats(HugeSize::M2).resv;
            if narf_memory::hugetlb::reserve_pages(HugeSize::M2, 1).is_err() {
                return TestResult::Fail("reserving a page of the grown pool failed");
            }
            // SAFETY: a fresh user address space; its root is live until
            // dropped.
            let Ok(a) = (unsafe { AddressSpace::new_for_user() }) else {
                narf_memory::hugetlb::unreserve_pages(HugeSize::M2, 1);
                return TestResult::Fail("new_for_user failed");
            };
            let perms = RegionPerms::READ | RegionPerms::WRITE;
            let region =
                HugeRegion::unpopulated(VirtAddr::new(BASE), PAGE, perms, HugeSize::M2, true);
            // SAFETY: a fresh root, a huge-aligned range, and the reservation
            // the region now holds.
            if unsafe { a.map_huge_region(region) }.is_err() {
                return TestResult::Fail("the mapping failed");
            }
            // SAFETY: the page lies in a region of the live root.
            let refused = unsafe { a.demand_alloc_page(VirtAddr::new(BASE)) };
            let owed = hstate_stats(HugeSize::M2).resv;
            let lifted = write_attr(cg, "hugetlb.2MB.max", b"2M").is_ok();
            // SAFETY: as above.
            let faulted = unsafe { a.demand_alloc_page(VirtAddr::new(BASE)) };
            let current = read_attr(cg, "hugetlb.2MB.current");
            let resident = a
                .page_backing(VirtAddr::new(BASE))
                .is_some_and(|(_, phys)| phys.raw() != 0);
            drop(a);
            let after = read_attr(cg, "hugetlb.2MB.current");
            let end = hstate_stats(HugeSize::M2).resv;
            if refused != Err(AddressSpaceError::Bus) {
                return TestResult::Fail("a fault past hugetlb.2MB.max was not SIGBUS");
            }
            if owed != resv + 1 {
                return TestResult::Fail("the refused fault lost the reservation");
            }
            let expect = alloc::format!("{PAGE}\n");
            if !lifted || faulted.is_err() || !resident || current.as_deref() != Some(&expect) {
                return TestResult::Fail("a fault within max was not charged");
            }
            if after.as_deref() != Some("0\n") || end != resv {
                return TestResult::Fail("the exit kept the charge or the reservation");
            }
            TestResult::Pass
        });
        task_exited(pid);
        result
    })
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
kernel_test_in!(
    "filesystem/cgroupfs/hugetlb",
    smoke_cgroup_hugetlb_fault_charge
);
