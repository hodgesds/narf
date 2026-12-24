// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Kernel tests for [`NofaultReader`](crate::NofaultReader): it reads what the
//! program could read without a fault, and nothing that is not RAM.

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::address_space::{AddressSpace, Region, RegionPerms};
use crate::{PhysAddr, VirtAddr};

const BASE: u64 = 0x0000_0071_2500_0000;
const PAGE: u64 = 4096;

/// An allocator frame whose word `i` is `tag + i`.
fn numbered_frame(tag: u64) -> Option<PhysAddr> {
    let phys = crate::alloc_frame().ok()?.start_address();
    for word in 0..PAGE / 8 {
        // SAFETY: the fresh frame is exclusively owned and direct-mapped.
        unsafe {
            phys.kernel_mut_ptr::<u64>()
                .add(word as usize)
                .write(tag + word)
        };
    }
    Some(phys)
}

/// An address space with one region of `frames` at `BASE`, or `None` without
/// memory for it.
fn space_with(perms: RegionPerms, frames: &[PhysAddr]) -> Option<AddressSpace> {
    // SAFETY: paging and the frame allocator are live in the kernel suite.
    let space = unsafe { AddressSpace::new_for_user() }.ok()?;
    space
        .map_region(Region {
            base: VirtAddr::new(BASE),
            len: frames.len() as u64 * PAGE,
            perms,
            phys: frames.to_vec().into(),
        })
        .ok()?;
    Some(space)
}

/// A read goes on over a page boundary, ends at a page that is not resident,
/// and is refused altogether while the region tables are locked.
fn smoke_nofault_reader_reads_resident_pages() -> TestResult {
    let (Some(first), Some(second)) = (numbered_frame(0x1000), numbered_frame(0x2000)) else {
        return TestResult::Skip("frame allocator drained");
    };
    // The region owns the two frames from here on and frees them.
    let perms = RegionPerms::READ | RegionPerms::WRITE | RegionPerms::ANON_MERGEABLE;
    let Some(space) = space_with(perms, &[first, second, PhysAddr::new(0)]) else {
        return TestResult::Skip("no fixture address space");
    };
    let Some(mut reader) = space.nofault_reader() else {
        return TestResult::Fail("the region tables of an unused space are locked");
    };
    if space.nofault_reader().is_some() {
        return TestResult::Fail("a reader did not hold the region tables");
    }
    let mut across = [0u8; 16];
    if reader.read(BASE + PAGE - 8, &mut across) != 16
        || across[..8] != (0x1000 + PAGE / 8 - 1).to_ne_bytes()
        || across[8..] != 0x2000u64.to_ne_bytes()
    {
        return TestResult::Fail("a read over a page boundary is wrong");
    }
    if reader.read(BASE + 2 * PAGE - 8, &mut across) != 8
        || reader.read_u64(BASE + 2 * PAGE).is_some()
        || reader.read_u64(BASE + 3 * PAGE).is_some()
        || reader.read_u64(u64::MAX - 3).is_some()
    {
        return TestResult::Fail("a read went past the resident pages");
    }
    if reader.read_u32(BASE + PAGE) != Some(0x2000) {
        return TestResult::Fail("a 32-bit read is wrong");
    }
    drop(reader);
    if space.nofault_reader().is_none() {
        return TestResult::Fail("a dropped reader kept the region tables");
    }
    TestResult::Pass
}
kernel_test_in!("memory", smoke_nofault_reader_reads_resident_pages);

/// Protection and backing: `PROT_NONE` and device mappings are not read, nor
/// is a frame that the direct map does not reach; shared RAM is.
fn smoke_nofault_reader_ends_at_what_is_not_readable_ram() -> TestResult {
    let Some(frame) = numbered_frame(0x3000) else {
        return TestResult::Skip("frame allocator drained");
    };
    let shared = RegionPerms::SHARED | RegionPerms::LOCK_EXEMPT;
    let ram = shared | RegionPerms::PINNABLE_RAM;
    let outside = PhysAddr::new(crate::addr::direct_map_phys_end());
    let mut verdict = TestResult::Pass;
    for (perms, phys, readable, what) in [
        (RegionPerms::READ | ram, frame, true, "shared RAM"),
        (RegionPerms::WRITE | ram, frame, true, "a write-only page"),
        (ram, frame, false, "a PROT_NONE page"),
        (RegionPerms::READ | shared, frame, false, "a device mapping"),
        (
            RegionPerms::READ | ram,
            outside,
            false,
            "a frame past the direct map",
        ),
    ] {
        let Some(space) = space_with(perms, &[phys]) else {
            verdict = TestResult::Skip("no fixture address space");
            break;
        };
        let word = space
            .nofault_reader()
            .and_then(|mut reader| reader.read_u64(BASE));
        if word != readable.then_some(0x3000) {
            verdict = TestResult::Fail(what);
            break;
        }
    }
    // SHARED regions borrow their frames; the test owns this one.
    crate::free_frame(crate::PhysFrame::new(frame));
    verdict
}
kernel_test_in!(
    "memory",
    smoke_nofault_reader_ends_at_what_is_not_readable_ram
);
