// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The pages of a shared region past the end of its object.

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::{AddressSpace, AddressSpaceError, Region, RegionPerms, VirtAddr};

const PAGE: u64 = 0x1000;
// Keep the faulted page below the x86 high-MMIO window at 513 GiB.
const BASE: u64 = 0x0000_0080_1100_0000;
const READ_WRITE: RegionPerms = RegionPerms(RegionPerms::READ.0 | RegionPerms::WRITE.0);

/// The frames of a shared region are its object's. Growing the region adds
/// none: a fault past the last one is `Bus` and allocates nothing, while the
/// pages that the object has go on faulting in.
fn smoke_memory_grown_shared_region_has_no_new_pages() -> TestResult {
    // SAFETY: a fresh user address space; its root is live until dropped.
    let a = match unsafe { AddressSpace::new_for_user() } {
        Ok(a) => a,
        Err(_) => return TestResult::Skip("new_for_user failed"),
    };
    let Ok(frame) = crate::frame::alloc_frame() else {
        return TestResult::Skip("no frame");
    };
    let outcome = (|| {
        a.map_region(Region {
            base: VirtAddr::new(BASE),
            len: PAGE,
            perms: READ_WRITE | RegionPerms::SHARED,
            phys: alloc::vec![frame.start_address()].into(),
        })
        .map_err(|_| "map_region failed")?;
        a.grow_region(VirtAddr::new(BASE), 3 * PAGE)
            .map_err(|_| "growing a shared region failed")?;
        for page in 1..3 {
            // SAFETY: `a` is a live user root; a refused fault installs nothing.
            let fault = unsafe { a.demand_alloc_page(VirtAddr::new(BASE + page * PAGE)) };
            if fault != Err(AddressSpaceError::Bus) {
                return Err("a fault past the object did not report a bus error");
            }
        }
        // SAFETY: as above; the page is the object's frame.
        if unsafe { a.demand_alloc_page(VirtAddr::new(BASE)) }.is_err() {
            return Err("the object's own page did not fault in");
        }
        let region = a
            .lookup(VirtAddr::new(BASE))
            .ok_or("the region is not there")?;
        if region.phys.indexed().filter(|(_, p)| p.raw() != 0).count() != 1 {
            return Err("the grown part got a page of its own");
        }
        Ok(())
    })();
    drop(a);
    crate::frame::free_frame(frame);
    match outcome {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!("memory", smoke_memory_grown_shared_region_has_no_new_pages);
