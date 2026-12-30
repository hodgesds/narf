// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What a program can run is known to the instruction caches, once for its contents
//! ([`crate::icache`]). The tests look at what the frames remember, since a CPU with
//! coherent caches, such as an emulated one, runs the right bytes anyway.

#![cfg(all(feature = "kernel-test", target_arch = "aarch64"))]

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::aarch64::paging::{leaf_flags_at, translate, PtFlags};
use crate::address_space::{
    AddressSpace, HugeRegion, Region, RegionPerms, RemoteAccess, RemoteBuf,
};
use crate::frame::icache_synced;
use crate::icache::{flush_dcache_page, sync_icache_dcache};
use crate::{PhysAddr, VirtAddr};

const PAGE: u64 = 4096;
const BASE: u64 = 0x0000_0073_1000_0000;
const TEXT: RegionPerms = RegionPerms(RegionPerms::READ.0 | RegionPerms::EXEC.0);
const DATA: RegionPerms = RegionPerms(RegionPerms::READ.0 | RegionPerms::WRITE.0);
/// `PTRACE_POKETEXT`.
const POKE: RemoteAccess = RemoteAccess {
    write: true,
    force: true,
    expand_stack: None,
};

/// An address space with one page of its own at [`BASE`].
fn space_with(perms: RegionPerms) -> Option<(AddressSpace, PhysAddr)> {
    // SAFETY: paging and the frame allocator are live in the kernel suite.
    let space = unsafe { AddressSpace::new_for_user() }.ok()?;
    let phys = crate::frame::alloc_user_frame().ok()?.start_address();
    // SAFETY: a frame of the test's own, through the direct map.
    unsafe { core::ptr::write_bytes(phys.kernel_mut_ptr::<u8>(), 0x1f, PAGE as usize) };
    space
        .map_region(Region {
            base: VirtAddr::new(BASE),
            len: PAGE,
            perms,
            phys: alloc::vec![phys].into(),
        })
        .ok()?;
    // SAFETY: the test owns the space.
    unsafe { space.materialize() }.ok()?;
    Some((space, phys))
}

/// The page at [`BASE`] and whether a program can run it.
fn mapped(space: &AddressSpace) -> Option<(PhysAddr, bool)> {
    let at = VirtAddr::new(BASE);
    // SAFETY: the test owns the space; both only read its tables.
    let (leaf, phys) = unsafe { (leaf_flags_at(space.root, at), translate(space.root, at)) };
    Some((phys?, leaf?.0.bits() & PtFlags::UXN.bits() == 0))
}

/// Whether the page at [`BASE`] can be run and its frame knows of it.
fn runs_synced(space: &AddressSpace) -> bool {
    mapped(space).is_some_and(|(phys, runs)| runs && icache_synced(phys))
}

/// One page is dealt with once, until the kernel writes to it or it is freed.
fn smoke_contents_are_synced_once() -> TestResult {
    let Ok(frame) = crate::frame::alloc_user_frame() else {
        return TestResult::Skip("no memory");
    };
    let phys = frame.start_address();
    // SAFETY: the test holds the frame.
    let sync = || unsafe { sync_icache_dcache(phys, PAGE) };
    let fresh = icache_synced(phys);
    let (first, again) = (sync(), sync());
    flush_dcache_page(phys);
    let after_write = sync();
    let known = icache_synced(phys);
    crate::free_frame(frame);
    if fresh {
        return TestResult::Fail("a new frame came with the mark of older contents");
    }
    if (first, again, after_write) != (1, 0, 1) || !known {
        return TestResult::Fail("not once for the contents and once after a write");
    }
    if icache_synced(phys) {
        return TestResult::Fail("a freed frame kept the mark");
    }
    TestResult::Pass
}
kernel_test_in!("memory/icache", smoke_contents_are_synced_once);

/// Device memory has no instructions to be made known.
fn smoke_device_memory_is_not_synced() -> TestResult {
    let device =
        PhysAddr::new(crate::frame::managed_phys_end().next_multiple_of(1 << 30) + (1 << 30));
    if crate::frame::is_system_ram(device) {
        return TestResult::Skip("no address without RAM");
    }
    // SAFETY: an address without RAM is not accessed.
    if unsafe { sync_icache_dcache(device, PAGE) } != 0 {
        return TestResult::Fail("cache maintenance of device memory");
    }
    TestResult::Pass
}
kernel_test_in!("memory/icache", smoke_device_memory_is_not_synced);

/// A page of code is known as it is mapped, a page of data when `mprotect` lets it
/// be run.
fn smoke_code_is_synced_when_it_is_mapped() -> TestResult {
    let (Some((text, _)), Some((data, phys))) = (space_with(TEXT), space_with(DATA)) else {
        return TestResult::Skip("no address space");
    };
    if !runs_synced(&text) {
        return TestResult::Fail("a page of code was mapped and is not known");
    }
    if icache_synced(phys) {
        return TestResult::Fail("a page of data was treated as code");
    }
    let at = VirtAddr::new(BASE);
    if data.mprotect_range(at, PAGE, TEXT).is_err() {
        return TestResult::Fail("mprotect");
    }
    // The leaf may be left to the next fault.
    // SAFETY: the test owns the space.
    if mapped(&data).is_none() && unsafe { data.remap_page(at) }.is_err() {
        return TestResult::Fail("remap_page");
    }
    if !runs_synced(&data) {
        return TestResult::Fail("mprotect made a page code that is not known");
    }
    TestResult::Pass
}
kernel_test_in!("memory/icache", smoke_code_is_synced_when_it_is_mapped);

/// A debugger's store into code that `fork` shares goes to a copy, and the copy is
/// known. A store into a page that is data now is treated like the program's own: what
/// is known of the page stays, and `flush_dcache_page` is not called.
fn smoke_written_code_is_synced() -> TestResult {
    let Some((parent, shared)) = space_with(TEXT) else {
        return TestResult::Skip("no address space");
    };
    let at = VirtAddr::new(BASE);
    // SAFETY: the test owns both spaces.
    let child = unsafe {
        let Ok(child) = parent.clone_for_fork() else {
            return TestResult::Fail("clone_for_fork");
        };
        if child.materialize().is_err()
            || child.access_remote(BASE, RemoteBuf::Write(&[0xd5; 4]), POKE) != 4
            || (mapped(&child).is_none() && child.remap_page(at).is_err())
        {
            return TestResult::Fail("the store did not reach the child");
        }
        child
    };
    if !runs_synced(&child) || mapped(&child).map(|(phys, _)| phys) == Some(shared) {
        return TestResult::Fail("the child's copy is missing or not known");
    }
    if !icache_synced(shared) {
        return TestResult::Fail("the parent's page is no longer known");
    }
    if child.mprotect_range(at, PAGE, DATA).is_err() {
        return TestResult::Fail("mprotect to data");
    }
    let Some(own) = child.page_backing(at).map(|(_, phys)| phys) else {
        return TestResult::Fail("the child's page is gone");
    };
    // SAFETY: as above.
    if unsafe { child.access_remote(BASE, RemoteBuf::Write(&[0xd6; 4]), POKE) } != 4 {
        return TestResult::Fail("the store into data failed");
    }
    if child.page_backing(at).map(|(_, phys)| phys) != Some(own) {
        return TestResult::Fail("the store into data went to another page");
    }
    if !icache_synced(own) {
        return TestResult::Fail("a store into data took the mark");
    }
    TestResult::Pass
}
kernel_test_in!("memory/icache", smoke_written_code_is_synced);

/// What the kernel writes for a new program after its pages were mapped.
fn smoke_startup_writes_are_synced() -> TestResult {
    let (Some((text, code)), Some((data, stack))) = (space_with(TEXT), space_with(DATA)) else {
        return TestResult::Skip("no address space");
    };
    // SAFETY: the test holds the frame.
    let _ = unsafe { sync_icache_dcache(stack, PAGE) };
    // SAFETY: the test owns both spaces. The range ends on a page that is not there.
    unsafe {
        crate::icache::flush_written_user(text.root, BASE + 8, PAGE);
        crate::icache::flush_written_user(data.root, BASE + 8, PAGE);
    }
    if !icache_synced(code) {
        return TestResult::Fail("code that was made known at once lost the mark");
    }
    if icache_synced(stack) {
        return TestResult::Fail("data kept the mark after a write");
    }
    TestResult::Pass
}
kernel_test_in!("memory/icache", smoke_startup_writes_are_synced);

/// Code that was in swap comes back in a new frame, which is known before the page can be
/// run again.
fn smoke_code_from_swap_is_synced() -> TestResult {
    if crate::swap_stats().resident != 0 {
        return TestResult::Skip("another swap lifecycle is active");
    }
    let Some((text, _)) = space_with(TEXT) else {
        return TestResult::Skip("no address space");
    };
    crate::install_swap_backend(crate::ZramBackend::new());
    let at = VirtAddr::new(BASE);
    // SAFETY: the test owns the space, which has the page alone.
    if unsafe { text.swap_out_private_batch(at, 1) } != Ok(1) || mapped(&text).is_some() {
        return TestResult::Fail("a page of code was not swapped out");
    }
    // SAFETY: as above; this is what the fault does.
    if unsafe { text.demand_alloc_page(at) }.is_err() {
        return TestResult::Fail("a page of code did not come back");
    }
    if !runs_synced(&text) {
        return TestResult::Fail("code came back from swap and is not known");
    }
    TestResult::Pass
}
kernel_test_in!("memory/icache", smoke_code_from_swap_is_synced);

/// All of a huge page is known when it can be run. In the pool it is not.
fn smoke_huge_code_is_synced_until_it_is_freed() -> TestResult {
    use crate::hugepage::{alloc_hugepage_2m, HugeSize, HUGEPAGE_2M_BYTES};

    // SAFETY: paging and the frame allocator are live in the kernel suite.
    let Ok(space) = (unsafe { AddressSpace::new_for_user() }) else {
        return TestResult::Skip("no address space");
    };
    let Ok(huge) = alloc_hugepage_2m() else {
        return TestResult::Skip("no huge page in the pool");
    };
    let ends = [huge.phys(), huge.phys() + HUGEPAGE_2M_BYTES - PAGE].map(PhysAddr::new);
    // SAFETY: the test holds the page.
    let _ = unsafe { sync_icache_dcache(ends[1], PAGE) };
    if !icache_synced(ends[1]) {
        crate::hugepage::free_hugepage(huge);
        return TestResult::Skip("the pool's frames have no state words");
    }
    flush_dcache_page(ends[1]);
    let region = HugeRegion {
        base: VirtAddr::new(BASE),
        index: 0,
        len: HUGEPAGE_2M_BYTES,
        perms: TEXT,
        size: HugeSize::M2,
        frames: alloc::vec![huge],
    };
    // SAFETY: the test owns the space, and the region the page.
    if unsafe { space.map_huge_region(region) }.is_err() {
        return TestResult::Fail("map_huge_region");
    }
    let known = ends.map(icache_synced);
    if space.unmap_huge_region(VirtAddr::new(BASE)).is_err() {
        return TestResult::Fail("unmap_huge_region");
    }
    if known != [true; 2] {
        return TestResult::Fail("a huge page of code is not known");
    }
    if ends.map(icache_synced) != [false; 2] {
        return TestResult::Fail("a huge page kept the mark in the pool");
    }
    TestResult::Pass
}
kernel_test_in!("memory/icache", smoke_huge_code_is_synced_until_it_is_freed);
