// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source (v7.4): arch/arm64/include/asm/pgtable.h, arch/arm64/mm/fault.c.

//! What only the leaves of aarch64 have: the access flag, which the first use of a page sets
//! by a fault if the CPU does not, no dirty bit, and swap entries laid out as in Linux.
//!
//! The fixtures are address spaces that no CPU has loaded. The accesses themselves are tested
//! in `userspace/src/abi_access_flag_tests.rs`.

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::aarch64::paging::{flags_at, translate, PageTableEntry, PtFlags};
use crate::swap::SwapPte;
use crate::{AddressSpace, ClearRefs, PhysAddr, Region, RegionPerms, VirtAddr};

const PAGE: u64 = 0x1000;
const RW: RegionPerms = RegionPerms(RegionPerms::READ.0 | RegionPerms::WRITE.0);
type Check = Result<(), &'static str>;

fn check(ok: bool, why: &'static str) -> Check {
    ok.then_some(()).ok_or(why)
}

fn va(base: u64, page: u64) -> VirtAddr {
    VirtAddr::new(base + page * PAGE)
}

fn verdict(result: Check) -> TestResult {
    result.map_or_else(TestResult::Fail, |()| TestResult::Pass)
}

/// Run `body` with a new address space.
fn with_space(body: impl FnOnce(&AddressSpace) -> Check) -> TestResult {
    // SAFETY: paging and the frame allocator are live in the kernel suite.
    let Ok(space) = (unsafe { AddressSpace::new_for_user() }) else {
        return TestResult::Skip("new_for_user unavailable");
    };
    verdict(body(&space))
}

/// Map `pages` private pages at `base`, none of which is there yet.
fn map(space: &AddressSpace, base: u64, pages: u64, perms: RegionPerms) -> Check {
    space
        .map_region(Region {
            base: VirtAddr::new(base),
            len: pages * PAGE,
            perms,
            phys: alloc::vec![PhysAddr::new(0); pages as usize].into(),
        })
        .map_err(|_| "fixture mapping")
}

/// Have each of `pages` pages at `base` faulted in.
fn touch(space: &AddressSpace, base: u64, pages: u64) -> Check {
    for page in 0..pages {
        // SAFETY: the page lies in a region of a live user root.
        unsafe { space.demand_alloc_page(va(base, page)) }.map_err(|_| "demand fault")?;
    }
    Ok(())
}

fn flags(space: &AddressSpace, at: VirtAddr) -> PtFlags {
    // SAFETY: the fixture's live root.
    unsafe { flags_at(space.root, at) }.unwrap_or(PtFlags::EMPTY)
}

fn used(space: &AddressSpace, at: VirtAddr) -> bool {
    flags(space, at).contains(PtFlags::AF)
}

/// A swap entry is never a valid leaf, and has its fields where Linux has them: the type in
/// bits 6 to 10, the offset from bit 12 on, and nothing in bits 0 to 3 and 11, which mean
/// something else there.
fn smoke_aarch64_swap_entry_has_the_layout_of_linux() -> TestResult {
    let entries = [
        (0, 0),
        (1, 1),
        (SwapPte::MAX_TYPE, 0x1234_5678_9abc),
        (SwapPte::MAX_TYPE, SwapPte::MAX_OFFSET),
    ];
    verdict((|| {
        for (swap_type, offset) in entries {
            let entry = SwapPte { swap_type, offset };
            let raw = entry.encode();
            check(
                raw & 0b1111 == 0 && raw & (1 << 11) == 0,
                "a bit with another meaning is set",
            )?;
            check(
                !PageTableEntry::from_raw(raw).is_valid(),
                "the CPU takes a swap entry for a page",
            )?;
            check(
                (raw >> 6) & 0x1f == u64::from(swap_type) && raw >> 12 == offset,
                "a field is elsewhere",
            )?;
            check(SwapPte::decode(raw) == Some(entry), "it reads back wrong")?;
        }
        let page = PageTableEntry::user_leaf(PhysAddr::new(0x4000_0000), PtFlags::USER_RW);
        check(
            SwapPte::decode(page.raw()).is_none() && SwapPte::decode(0).is_none(),
            "a page or an empty leaf passes for a swap entry",
        )
    })())
}
kernel_test_in!(
    "memory/leaf",
    smoke_aarch64_swap_entry_has_the_layout_of_linux
);

/// Every page of a program belongs to the ASID of its address space, whatever it may do with
/// it, and after its rights changed, too.
fn smoke_aarch64_user_pages_are_not_global() -> TestResult {
    const BASE: u64 = 0x0000_0080_3b00_0000;
    const CODE: u64 = BASE + 0x10_0000;
    with_space(|space| {
        map(space, BASE, 3, RW)?;
        map(space, CODE, 1, RegionPerms::READ | RegionPerms::EXEC)?;
        touch(space, BASE, 3)?;
        touch(space, CODE, 1)?;
        let own = |space: &AddressSpace| {
            [va(BASE, 0), va(BASE, 1), va(BASE, 2), va(CODE, 0)]
                .into_iter()
                .all(|at| flags(space, at).contains(PtFlags::NOT_GLOBAL))
        };
        check(own(space), "a new page is global")?;
        space
            .mprotect_range(va(BASE, 1), PAGE, RegionPerms::READ)
            .map_err(|_| "mprotect")?;
        check(own(space), "mprotect made a page global")?;
        // SAFETY: the parent is a live, inactive address space.
        let child = unsafe { space.clone_for_fork() }.map_err(|_| "fork")?;
        // SAFETY: the child owns its new root.
        unsafe { child.materialize() }.map_err(|_| "materialize")?;
        check(own(space) && own(&child), "fork made a page global")
    })
}
kernel_test_in!("memory/leaf", smoke_aarch64_user_pages_are_not_global);

/// The CPU looks at as many bits of an ASID as address spaces get (`TCR_EL1.AS`), so no two of
/// them share translations, and `TLBI ASIDE1IS` names the ones that it is to retire.
fn smoke_aarch64_whole_asid_is_used() -> TestResult {
    const TCR_AS: u64 = 1 << 36;
    // SAFETY: TCR_EL1 can always be read at EL1.
    let control = unsafe { narf_arch::aarch64::sysreg::read_tcr_el1() };
    verdict(check(
        narf_arch::aarch64::sysreg::asid_bits() == 8 || control & TCR_AS != 0,
        "the CPU takes 8 bits of a 16-bit ASID",
    ))
}
kernel_test_in!("memory/leaf", smoke_aarch64_whole_asid_is_used);

/// The fault of the first use sets the access flag of the page, and gives nothing else. A
/// store is let through only where the mapping allows it and has the page alone.
fn smoke_aarch64_access_flag_fault_is_served_in_place() -> TestResult {
    const BASE: u64 = 0x0000_0080_3b20_0000;
    const RO: u64 = BASE + 0x10_0000;
    with_space(|space| {
        map(space, BASE, 1, RW)?;
        map(space, RO, 1, RegionPerms::READ)?;
        touch(space, BASE, 1)?;
        touch(space, RO, 1)?;
        let (at, read_only) = (va(BASE, 0), va(RO, 0));
        let before = [at, read_only].map(|at| flags(space, at));
        check(
            before.iter().all(|flags| flags.contains(PtFlags::AF)),
            "the use that maps a page does not count",
        )?;
        space.clear_refs(ClearRefs::All);
        check(
            !used(space, at) && !used(space, read_only),
            "a page still looks used",
        )?;
        // SAFETY: the fixture's live root.
        let there = unsafe { translate(space.root, at) };
        check(there.is_some(), "a page that is not used is gone")?;

        check(
            !space.serve_present_leaf(at, false),
            "a load may be taken for a store",
        )?;
        check(flags(space, at) == before[0], "more than the flag changed")?;
        check(
            !space.serve_present_leaf(read_only, true),
            "a store to a read-only mapping goes through",
        )?;
        check(
            flags(space, read_only) == before[1],
            "a read-only page has other rights",
        )?;
        check(
            !space.serve_present_leaf(va(BASE, 8), true),
            "a store to no mapping goes through",
        )?;

        // Two have the page now, so a store needs a copy first.
        // SAFETY: the parent is a live, inactive address space.
        let child = unsafe { space.clone_for_fork() }.map_err(|_| "fork")?;
        check(
            !space.serve_present_leaf(at, true) && !flags(space, at).may_write(),
            "a store reaches a page that a fork shares",
        )?;
        drop(child);
        Ok(())
    })
}
kernel_test_in!(
    "memory/leaf",
    smoke_aarch64_access_flag_fault_is_served_in_place
);

/// `MADV_FREE` takes the right to write from the leaf, as that is how a store shows. The page
/// that is stored to is a page as before; the one that is not goes.
fn smoke_aarch64_lazyfree_page_is_read_only_until_stored_to() -> TestResult {
    const BASE: u64 = 0x0000_0080_3b40_0000;
    with_space(|space| {
        map(space, BASE, 2, RW)?;
        touch(space, BASE, 2)?;
        let pages = [va(BASE, 0), va(BASE, 1)];
        let before = flags(space, pages[0]);
        space
            .madvise_free(pages[0], 2 * PAGE)
            .map_err(|_| "MADV_FREE")?;
        for at in pages {
            let now = flags(space, at);
            check(now.contains(PtFlags::LAZYFREE), "the page has no mark")?;
            check(!now.may_write(), "a store would leave no trace")?;
            check(!now.contains(PtFlags::AF), "the page looks used")?;
        }
        check(
            space.serve_present_leaf(pages[0], true),
            "a store to a page that was given up is refused",
        )?;
        check(
            flags(space, pages[0]) == before,
            "the page is not as it was before",
        )?;
        // Only a load.
        check(
            !space.serve_present_leaf(pages[1], false)
                && flags(space, pages[1]).contains(PtFlags::LAZYFREE),
            "a load took the page back",
        )?;
        check(
            space.discard_lazyfree_pages(2) == 1,
            "not the one page that nobody stored to was taken",
        )?;
        let there = pages.map(|at| space.page_backing(at).is_some_and(|(_, p)| p.raw() != 0));
        check(there == [true, false], "the wrong page was taken")
    })
}
kernel_test_in!(
    "memory/leaf",
    smoke_aarch64_lazyfree_page_is_read_only_until_stored_to
);

/// `pte_modify`: `mprotect` leaves a page as old as it was.
fn smoke_aarch64_mprotect_keeps_the_access_flag() -> TestResult {
    const BASE: u64 = 0x0000_0080_3b60_0000;
    const PAGES: u64 = 70;
    const USED: u64 = 66;
    with_space(|space| {
        map(space, BASE, PAGES, RW)?;
        touch(space, BASE, PAGES)?;
        space.clear_refs(ClearRefs::All);
        let _ = space.serve_present_leaf(va(BASE, USED), false);
        for perms in [RegionPerms::READ, RW] {
            space
                .mprotect_range(va(BASE, 0), PAGES * PAGE, perms)
                .map_err(|_| "mprotect")?;
            for page in 0..PAGES {
                let now = flags(space, va(BASE, page));
                check(
                    now.may_write() == perms.contains(RegionPerms::WRITE),
                    "the page has other rights than its mapping",
                )?;
                check(
                    now.contains(PtFlags::AF) == (page == USED),
                    "mprotect changed whether a page was used",
                )?;
            }
        }
        Ok(())
    })
}
kernel_test_in!("memory/leaf", smoke_aarch64_mprotect_keeps_the_access_flag);

/// `arch_wants_old_prefaulted_pte`: pages that are mapped before anybody uses them count as
/// unused where the CPU sets the access flag itself. Elsewhere that would cost a fault each.
fn smoke_aarch64_pages_mapped_ahead_are_old() -> TestResult {
    const BASE: u64 = 0x0000_0080_3b80_0000;
    const PAGES: u64 = 4;
    let by_cpu = narf_arch::aarch64::sysreg::hw_access_flag();
    with_space(|space| {
        map(space, BASE, PAGES, RW)?;
        // SAFETY: the fixture's live root, as in a fault.
        let mapped = unsafe { space.demand_alloc_range(va(BASE, 0), PAGES) };
        check(mapped == PAGES as usize, "a page is missing")?;
        for page in 0..PAGES {
            let now = flags(space, va(BASE, page));
            check(now.may_write(), "a page has not the rights of its mapping")?;
            check(
                now.contains(PtFlags::AF) != by_cpu,
                "a page that nobody has used has the wrong access flag",
            )?;
            check(
                now.bits() & PtFlags::OLD.bits() == 0,
                "the request is left in the leaf",
            )?;
        }
        Ok(())
    })
}
kernel_test_in!("memory/leaf", smoke_aarch64_pages_mapped_ahead_are_old);
