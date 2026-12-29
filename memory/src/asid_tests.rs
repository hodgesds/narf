// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Whose translations a CPU finds on aarch64: a program's belong to the ASID of
//! its address space, whatever made or changed the leaf, and the kernel's are the
//! same for everybody. Loading another root does not let one be found under it.

#![cfg(all(feature = "kernel-test", target_arch = "aarch64"))]

use core::arch::asm;
use core::sync::atomic::{compiler_fence, Ordering};

use narf_arch::aarch64::sysreg;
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

/// An address space with one page of `byte` at [`BASE`], and that page. It has no
/// ASID of its own when `borrows`.
fn space_with(byte: u8, borrows: bool) -> Option<(AddressSpace, PhysAddr)> {
    // SAFETY: paging and the frame allocator are live in the kernel suite.
    let mut space = unsafe { AddressSpace::new_for_user() }.ok()?;
    if borrows {
        // SAFETY: no CPU has activated the space yet.
        unsafe { space.__test_use_flushing_context() };
    }
    let phys = crate::frame::alloc_user_frame().ok()?.start_address();
    // SAFETY: a frame of the test's own, through the direct map.
    unsafe { core::ptr::write_bytes(phys.kernel_mut_ptr::<u8>(), byte, 4096) };
    space
        .map_region(Region {
            base: VirtAddr::new(BASE),
            len: PAGE,
            perms: RegionPerms::READ | RegionPerms::WRITE,
            phys: alloc::vec![phys].into(),
        })
        .ok()?;
    // SAFETY: the test owns the space.
    unsafe { space.materialize() }.ok()?;
    Some((space, phys))
}

/// The page that a program would reach at `va` on this CPU now.
fn reached(va: u64) -> Option<PhysAddr> {
    let par: u64;
    compiler_fence(Ordering::SeqCst);
    // SAFETY: translates as a load at EL0 would, without the load. A fault is
    // told in PAR_EL1.
    unsafe {
        asm!(
            "at s1e0r, {va}",
            "isb",
            "mrs {par}, par_el1",
            va = in(reg) va,
            par = out(reg) par,
            options(nostack, preserves_flags),
        );
    }
    compiler_fence(Ordering::SeqCst);
    (par & 1 == 0).then(|| PhysAddr::new(par & 0x0000_FFFF_FFFF_F000))
}

/// The byte that a program would load from `va`, which [`reached`] has found.
fn loaded(va: u64) -> u8 {
    let byte: u32;
    compiler_fence(Ordering::SeqCst);
    // SAFETY: a load with the rights of EL0 from a page that is mapped for it, on
    // the CPU that found it there. Interrupts are off.
    unsafe {
        asm!(
            "ldtrb {byte:w}, [{va}]",
            va = in(reg) va,
            byte = out(reg) byte,
            options(nostack, readonly, preserves_flags),
        );
    }
    compiler_fence(Ordering::SeqCst);
    byte as u8
}

/// One address of two address spaces in turn, then of one that has nothing there,
/// then of the kernel. Nothing is invalidated in between but by the switches.
fn switch_between(borrows: bool) -> Result<(), TestResult> {
    const NO_SPACE: TestResult = TestResult::Skip("no address space");
    let first = space_with(0x11, borrows).ok_or(NO_SPACE)?;
    let second = space_with(0x22, borrows).ok_or(NO_SPACE)?;
    // SAFETY: as in `space_with`.
    let mut empty = unsafe { AddressSpace::new_for_user() }.map_err(|_| NO_SPACE)?;
    if borrows {
        // SAFETY: no CPU has activated the space yet.
        unsafe { empty.__test_use_flushing_context() };
    }
    narf_lib::sync::without_interrupts(|| {
        // SAFETY: EL1.
        let before = unsafe { sysreg::read_ttbr0_el1() };
        let mut result = Ok(());
        for ((space, phys), byte) in [(&first, 0x11), (&second, 0x22), (&first, 0x11)] {
            if space.activate().is_err() || reached(BASE) != Some(*phys) || loaded(BASE) != byte {
                result = Err(TestResult::Fail("a program reached another one's page"));
                break;
            }
        }
        if result.is_ok() && (empty.activate().is_err() || reached(BASE).is_some()) {
            result = Err(TestResult::Fail("a page was reached where none is mapped"));
        }
        let _ = second.0.activate();
        // SAFETY: what this CPU ran on before the test.
        unsafe { paging::load_ttbr0_el1(before) };
        if result.is_ok() && reached(BASE) == Some(second.1) {
            result = Err(TestResult::Fail("a program's page was reached after it"));
        }
        result
    })
}

fn smoke_translations_are_found_under_their_asid_alone() -> TestResult {
    match switch_between(false) {
        Ok(()) => TestResult::Pass,
        Err(result) => result,
    }
}
kernel_test_in!(
    "memory/asid",
    smoke_translations_are_found_under_their_asid_alone
);

/// Without an ASID of its own an address space leaves nothing cached behind.
fn smoke_borrowed_asid_is_left_empty() -> TestResult {
    let before = paging::__asid_0_flushes_for_test();
    if let Err(result) = switch_between(true) {
        return result;
    }
    // Away from the first, the second, the first, the empty one and the second.
    if paging::__asid_0_flushes_for_test() - before < 5 {
        return TestResult::Fail("a switch from a borrowed ASID did not invalidate it");
    }
    TestResult::Pass
}
kernel_test_in!("memory/asid", smoke_borrowed_asid_is_left_empty);

/// The CPU compares as many bits of an ASID as are given out.
fn smoke_asid_has_all_its_bits() -> TestResult {
    let tcr: u64;
    compiler_fence(Ordering::SeqCst);
    // SAFETY: TCR_EL1 is readable at EL1.
    unsafe { asm!("mrs {tcr}, tcr_el1", tcr = out(reg) tcr, options(nomem, nostack)) };
    compiler_fence(Ordering::SeqCst);
    if sysreg::asid_bits() == 16 && tcr & sysreg::TCR_EL1_AS == 0 {
        return TestResult::Fail("ASIDs have 16 bits and the CPU compares 8");
    }
    if !crate::asid_alloc::current_cpu_has_asid_bits() {
        return TestResult::Fail("this CPU has fewer ASID bits than the boot CPU");
    }
    TestResult::Pass
}
kernel_test_in!("memory/asid", smoke_asid_has_all_its_bits);
