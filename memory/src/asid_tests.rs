// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Whose translations a CPU finds on aarch64: a program's belong to the ASID of
//! its address space, whatever made or changed the leaf, and the kernel's are the
//! same for everybody.

#![cfg(all(feature = "kernel-test", target_arch = "aarch64"))]

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::aarch64::paging::{self, PtFlags};
use crate::address_space::{AddressSpace, Region, RegionPerms};
use crate::{PhysAddr, VirtAddr};

const PAGE: u64 = 4096;
const BASE: u64 = 0x0000_0072_1000_0000;
/// The flags of a read-only page of data. The leaf functions add the rest.
const DATA: u64 = PtFlags::AP_RO_EL0.bits() | PtFlags::UXN.bits() | PtFlags::PXN.bits();

/// Whether the leaf at `va` has nG, `None` without a leaf.
fn not_global(root: PhysAddr, va: u64) -> Option<bool> {
    // SAFETY: a root that the caller keeps; the walk only reads.
    unsafe { paging::leaf_flags_at(root, VirtAddr::new(va)) }
        .map(|(flags, _)| flags.bits() & PtFlags::NOT_GLOBAL.bits() != 0)
}

/// Each function that writes a leaf does so with nG in the low half.
fn low_leaves(root: PhysAddr) -> Result<(), &'static str> {
    let flags = PtFlags::from_bits(DATA);
    let writable = PtFlags::from_bits(DATA & !(0b11 << 6)) | PtFlags::AP_RW_EL0;
    let at = |page: u64| VirtAddr::new(BASE + page * PAGE);
    // Nothing is loaded from these addresses: the root is never activated.
    let frames = [PhysAddr::new(PAGE), PhysAddr::new(2 * PAGE)];
    // SAFETY: the test owns the root, which no CPU runs on.
    unsafe {
        if paging::map_4kb(root, at(0), frames[0], writable).is_err()
            || not_global(root, BASE) != Some(true)
        {
            return Err("map_4kb");
        }
        if paging::write_protect_4kb_range_existing(root, at(0), 1) != Ok(1)
            || not_global(root, BASE) != Some(true)
        {
            return Err("write_protect_4kb_range_existing");
        }
        if paging::protect_4kb(root, at(0), flags).is_err() || not_global(root, BASE) != Some(true)
        {
            return Err("protect_4kb");
        }
        if paging::map_4kb_scatter_range(root, at(1), &frames, |_, _| flags).is_err()
            || not_global(root, BASE + PAGE) != Some(true)
            || not_global(root, BASE + 2 * PAGE) != Some(true)
        {
            return Err("map_4kb_scatter_range");
        }
        if paging::rewrite_4kb_scatter_range(root, at(1), &frames, |_, _| writable).is_err()
            || not_global(root, BASE + PAGE) != Some(true)
            || not_global(root, BASE + 2 * PAGE) != Some(true)
        {
            return Err("rewrite_4kb_scatter_range");
        }
        if paging::unmap_4kb_range(root, at(0), 3) != Ok(3) {
            return Err("unmap_4kb_range");
        }
        let block = 1 << 30;
        let huge = VirtAddr::new(BASE & !(block - 1));
        if paging::map_1gb(
            root,
            VirtAddr::new(huge.raw() + block),
            PhysAddr::new(0),
            flags,
        )
        .is_err()
            || not_global(root, huge.raw() + block) != Some(true)
        {
            return Err("map_1gb");
        }
        let _ = paging::unmap_1gb(root, VirtAddr::new(huge.raw() + block));
        let middle = VirtAddr::new(BASE + (2 << 20));
        if paging::map_2mb(root, middle, PhysAddr::new(0), flags).is_err()
            || not_global(root, middle.raw()) != Some(true)
        {
            return Err("map_2mb");
        }
        let _ = paging::unmap_2mb(root, middle);
    }
    Ok(())
}

fn smoke_low_leaves_belong_to_their_asid() -> TestResult {
    // SAFETY: paging and the frame allocator are live in the kernel suite.
    let Ok(space) = (unsafe { AddressSpace::new_for_user() }) else {
        return TestResult::Skip("no address space");
    };
    match low_leaves(space.root) {
        Ok(()) => TestResult::Pass,
        Err(what) => TestResult::Fail(what),
    }
}
kernel_test_in!("memory/asid", smoke_low_leaves_belong_to_their_asid);

/// A page keeps nG through `mprotect`, `fork`, the copy at the first store and a
/// remap.
fn smoke_changed_leaves_keep_their_asid() -> TestResult {
    // SAFETY: paging and the frame allocator are live in the kernel suite.
    let Ok(space) = (unsafe { AddressSpace::new_for_user() }) else {
        return TestResult::Skip("no address space");
    };
    let Ok(frame) = crate::frame::alloc_user_frame() else {
        return TestResult::Skip("no memory");
    };
    let at = VirtAddr::new(BASE);
    let region = Region {
        base: at,
        len: PAGE,
        perms: RegionPerms::READ | RegionPerms::WRITE,
        phys: alloc::vec![frame.start_address()].into(),
    };
    // SAFETY: the test owns the space, which no CPU runs.
    if space.map_region(region).is_err() || unsafe { space.materialize() }.is_err() {
        return TestResult::Fail("the page was not mapped");
    }
    if not_global(space.root, BASE) != Some(true) {
        return TestResult::Fail("a mapped page is global");
    }
    for perms in [
        RegionPerms::READ,
        RegionPerms::READ | RegionPerms::EXEC,
        RegionPerms::READ | RegionPerms::WRITE,
    ] {
        if space.mprotect_range(at, PAGE, perms).is_err()
            || not_global(space.root, BASE) == Some(false)
        {
            return TestResult::Fail("mprotect made a page global");
        }
    }
    // SAFETY: as above; the steps are those of the fault handler.
    let child = unsafe {
        let Ok(child) = space.clone_for_fork() else {
            return TestResult::Fail("clone_for_fork");
        };
        if child.materialize().is_err()
            || child.cow_split_on_write(at).is_err()
            || child.remap_page(at).is_err()
        {
            return TestResult::Fail("the child has no copy");
        }
        child
    };
    if not_global(child.root, BASE) != Some(true) || not_global(space.root, BASE) == Some(false) {
        return TestResult::Fail("fork or the copy made a page global");
    }
    TestResult::Pass
}
kernel_test_in!("memory/asid", smoke_changed_leaves_keep_their_asid);

static KERNEL_DATA: u8 = 1;

/// The kernel is mapped the same under every ASID, so its leaves are global.
fn smoke_kernel_leaves_are_global() -> TestResult {
    let on_stack = 0u8;
    // SAFETY: reads TTBR1_EL1 at EL1.
    let root = unsafe { paging::read_ttbr1_el1() };
    for va in [
        core::ptr::addr_of!(on_stack) as u64,
        smoke_kernel_leaves_are_global as *const () as u64,
        core::ptr::addr_of!(KERNEL_DATA) as u64,
    ] {
        if not_global(root, va) != Some(false) {
            return TestResult::Fail("a kernel leaf is missing or belongs to one ASID");
        }
    }
    TestResult::Pass
}
kernel_test_in!("memory/asid", smoke_kernel_leaves_are_global);
