// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source (v7.4): arch/arm64/mm/fault.c (`fault_info`, `ptep_set_access_flags`).

//! The first use of a page on aarch64, by the CPU through real page tables: it sets the access
//! flag, which is what ages a page, and the first store after `MADV_FREE` keeps the page.
//!
//! The kernel's own copy to and from user memory makes the accesses. The faults that they
//! take are served as those of a program.

use alloc::sync::Arc;

use narf_arch::aarch64::sysreg;
use narf_lib::sync::IrqSafeSpinLock;
use narf_memory::aarch64::context;
use narf_memory::aarch64::paging::{flags_at, PtFlags};
use narf_memory::{AddressSpace, ClearRefs, PhysAddr, Region, RegionPerms, VirtAddr};

use crate::abi_test_support::*;
use crate::handlers::{copy_from_user, copy_to_user};

const PAGE: u64 = 4096;
const BASE: u64 = 0x0000_0080_3a00_0000;
/// `TCR_EL1.HA`.
const TCR_HA: u64 = 1 << 39;

static SPACE: IrqSafeSpinLock<Option<Arc<AddressSpace>>> = IrqSafeSpinLock::new(None);

fn current_space() -> Option<Arc<AddressSpace>> {
    SPACE.lock().clone()
}

/// Run `body` with a new address space, which has one private page of zeros at [`BASE`] and
/// is that of the current task.
fn with_page(body: impl FnOnce(&AddressSpace) -> Result<(), &'static str>) -> TestResult {
    with_setup(|| {
        // SAFETY: kernel tests run with paging and the frame allocator live.
        let space = unsafe { AddressSpace::new_for_user() }.map_err(|_| "no address space")?;
        let space = Arc::new(space);
        space
            .map_region(Region {
                base: VirtAddr::new(BASE),
                len: PAGE,
                perms: RegionPerms::READ | RegionPerms::WRITE,
                phys: alloc::vec![PhysAddr::new(0)].into(),
            })
            .map_err(|_| "fixture mapping")?;
        // SAFETY: the page lies in a region of a live user root.
        unsafe { space.demand_alloc_page(VirtAddr::new(BASE)) }.map_err(|_| "fixture page")?;
        crate::tests::set_parent_as(&SPACE, Some(Arc::clone(&space)));
        crate::handlers::install_address_space_lookup(current_space);
        let outcome = body(&space);
        crate::handlers::restore_address_space_lookup(None);
        crate::tests::set_parent_as(&SPACE, None);
        outcome
    })
}

/// Run `access`, which touches memory of `space`, on a CPU that has none of its translations
/// cached, and which sets access flags itself or, if not `by_cpu`, does not.
fn through_page_tables<R>(space: &AddressSpace, by_cpu: bool, access: impl FnOnce() -> R) -> R {
    narf_lib::sync::without_interrupts(|| {
        // SAFETY: EL1, and this stays on its CPU, as interrupts are off.
        let (root, control) = unsafe { (context::save(), sysreg::read_tcr_el1()) };
        let during = if by_cpu { control } else { control & !TCR_HA };
        // SAFETY: only `HA` changes. Every leaf that the kernel uses itself has its access flag
        // set. A TLB may cache the field, so this CPU starts without one.
        let switch = |control| unsafe {
            sysreg::write_tcr_el1(control);
            sysreg::isb();
            sysreg::tlbi_all_inner_shareable();
        };
        let _ = space.activate();
        switch(during);
        let result = access();
        switch(control);
        // SAFETY: what this CPU ran on before; interrupts were off in between.
        unsafe { context::restore(root) };
        result
    })
}

fn flags(space: &AddressSpace) -> PtFlags {
    // SAFETY: the fixture's live root.
    unsafe { flags_at(space.root, VirtAddr::new(BASE)) }.unwrap_or(PtFlags::EMPTY)
}

fn load(space: &AddressSpace, by_cpu: bool) -> Option<u8> {
    let mut byte = [0xffu8];
    // SAFETY: the page of the fixture, whose address space is active.
    through_page_tables(space, by_cpu, || unsafe { copy_from_user(&mut byte, BASE) })
        .ok()
        .map(|()| byte[0])
}

fn store(space: &AddressSpace, by_cpu: bool, byte: u8) -> bool {
    // SAFETY: as in `load`.
    through_page_tables(space, by_cpu, || unsafe { copy_to_user(BASE, &[byte]) }).is_ok()
}

/// Whether the CPU sets access flags itself: not at all, and as the kernel has set it up.
fn ways() -> impl Iterator<Item = bool> {
    [false, true]
        .into_iter()
        .filter(|by_cpu| !by_cpu || sysreg::hw_access_flag())
}

/// The first use of a page whose access flag was cleared goes through and sets it again,
/// whether the CPU does that or the fault that it takes. A look at the page tables between two
/// uses finds the page unused.
fn smoke_aarch64_first_use_sets_the_access_flag() -> TestResult {
    with_page(|space| {
        for by_cpu in ways() {
            for write in [false, true] {
                space.clear_refs(ClearRefs::All);
                if flags(space).contains(PtFlags::AF) {
                    return Err("a page still looks used");
                }
                let done = if write {
                    store(space, by_cpu, 0)
                } else {
                    load(space, by_cpu) == Some(0)
                };
                if !done {
                    return Err("the first use of a page failed");
                }
                if !flags(space).contains(PtFlags::AF) {
                    return Err("a page that was used looks unused");
                }
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/access_flag",
    smoke_aarch64_first_use_sets_the_access_flag
);

/// A page that `MADV_FREE` gave up can still be read. The first store to it goes through, and
/// from then on the page stays with what was stored.
fn smoke_aarch64_store_after_madv_free_keeps_the_page() -> TestResult {
    with_page(|space| {
        for by_cpu in ways() {
            if !store(space, by_cpu, 0x5a) {
                return Err("a store to the page failed");
            }
            space
                .madvise_free(VirtAddr::new(BASE), PAGE)
                .map_err(|_| "MADV_FREE failed")?;
            if load(space, by_cpu) != Some(0x5a) || flags(space).may_write() {
                return Err("a load took the page back");
            }
            if !store(space, by_cpu, 0x5b) {
                return Err("the store after MADV_FREE failed");
            }
            let now = flags(space);
            if !now.may_write() || now.contains(PtFlags::LAZYFREE) {
                return Err("the page is still given up after a store");
            }
            if space.discard_lazyfree_pages(1) != 0 || load(space, by_cpu) != Some(0x5b) {
                return Err("what was stored after MADV_FREE is lost");
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/access_flag",
    smoke_aarch64_store_after_madv_free_keeps_the_page
);
