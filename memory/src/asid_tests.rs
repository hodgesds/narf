// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Whose translations a CPU finds on aarch64: a program's belong to the ASID of
//! its address space, whatever made or changed the leaf, and the kernel's are the
//! same for everybody. Loading another root does not let one be found under it, in
//! one generation of ASIDs or across several. How ASIDs are given out is tested in
//! [`crate::aarch64::context`].

#![cfg(all(feature = "kernel-test", target_arch = "aarch64"))]

use core::arch::asm;
use core::sync::atomic::{compiler_fence, Ordering};

use narf_arch::aarch64::sysreg;
use narf_kernel_test::{kernel_test_in, TestResult};

use crate::aarch64::paging::{self, PtFlags};
use crate::aarch64::{cnp, context};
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
        if paging::rewrite_4kb_scatter_range(root, at(1), &frames, |_, _| writable, |_| {}, |_| {})
            .is_err()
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

/// An address space with one page of `byte` at [`BASE`], and that page.
fn space_with(byte: u8) -> Option<(AddressSpace, PhysAddr)> {
    // SAFETY: paging and the frame allocator are live in the kernel suite.
    let space = unsafe { AddressSpace::new_for_user() }.ok()?;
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

/// Three address spaces: a page of 0x11 at [`BASE`], one of 0x22, and nothing.
struct Spaces {
    first: (AddressSpace, PhysAddr),
    second: (AddressSpace, PhysAddr),
    empty: AddressSpace,
}

impl Spaces {
    fn new() -> Option<Self> {
        Some(Self {
            first: space_with(0x11)?,
            second: space_with(0x22)?,
            // SAFETY: as in `space_with`.
            empty: unsafe { AddressSpace::new_for_user() }.ok()?,
        })
    }

    /// Run `body` with interrupts off, and go back to what this CPU ran on.
    fn run(
        self,
        body: impl FnOnce(&Self, context::SavedRoot) -> Result<(), &'static str>,
    ) -> TestResult {
        narf_lib::sync::without_interrupts(|| {
            // SAFETY: EL1, and `body` stays on this CPU. The spaces outlive it.
            let before = unsafe { context::save() };
            let result = body(&self, before);
            // SAFETY: as above.
            unsafe { context::restore(before) };
            match result {
                Ok(()) => TestResult::Pass,
                Err(why) => TestResult::Fail(why),
            }
        })
    }
}

/// Load `space`, and see that a program reaches the page of `byte` in it.
fn runs(space: &(AddressSpace, PhysAddr), byte: u8) -> bool {
    space.0.activate().is_ok() && reached(BASE) == Some(space.1) && loaded(BASE) == byte
}

/// The ASID and the root in TTBR0_EL1.
fn ttbr0() -> (u16, u64) {
    // SAFETY: EL1.
    let ttbr0 = unsafe { sysreg::read_ttbr0_el1() };
    ((ttbr0 >> 48) as u16, ttbr0 & 0x0000_FFFF_FFFF_F000)
}

/// One address of two address spaces in turn, then of one that has nothing there,
/// then of the kernel. Nothing invalidates the page in between.
fn smoke_translations_are_found_under_their_asid_alone() -> TestResult {
    let Some(spaces) = Spaces::new() else {
        return TestResult::Skip("no address space");
    };
    spaces.run(|spaces, before| {
        if spaces.first.0.translation_tag() != 0 {
            return Err("an address space has an ASID before it runs");
        }
        if !(runs(&spaces.first, 0x11) && runs(&spaces.second, 0x22) && runs(&spaces.first, 0x11)) {
            return Err("a program reached another one's page");
        }
        if spaces.empty.activate().is_err() || reached(BASE).is_some() {
            return Err("a page was reached where none is mapped");
        }
        let _ = spaces.second.0.activate();
        // SAFETY: what this CPU ran on before the test.
        unsafe { context::restore(before) };
        if reached(BASE) == Some(spaces.second.1) {
            return Err("a program's page was reached after it");
        }
        Ok(())
    })
}
kernel_test_in!(
    "memory/asid",
    smoke_translations_are_found_under_their_asid_alone
);

/// The same while ASIDs run out: what runs keeps its ASID, and no address space ever
/// finds what another one left in the TLB.
fn smoke_rollover_keeps_address_spaces_apart() -> TestResult {
    let Some(spaces) = Spaces::new() else {
        return TestResult::Skip("no address space");
    };
    spaces.run(|spaces, _| {
        let tag = |space: &(AddressSpace, PhysAddr)| space.0.translation_tag();
        if !(runs(&spaces.second, 0x22) && runs(&spaces.first, 0x11)) {
            return Err("a program does not reach its page");
        }
        let running = tag(&spaces.first);
        context::roll_over_for_test();
        if ttbr0() != (running, spaces.first.0.root.raw()) || reached(BASE) != Some(spaces.first.1)
        {
            return Err("a rollover changed what a CPU runs");
        }
        if !runs(&spaces.second, 0x22) || tag(&spaces.second) == running {
            return Err("the ASID of what ran at the rollover was given out");
        }
        if !runs(&spaces.first, 0x11) || tag(&spaces.first) != running {
            return Err("what ran at the rollover did not keep its ASID");
        }
        for _ in 0..3 {
            context::roll_over_for_test();
            if spaces.empty.activate().is_err() || reached(BASE).is_some() {
                return Err("a page was reached where none is mapped");
            }
            if !(runs(&spaces.second, 0x22) && runs(&spaces.first, 0x11)) {
                return Err("a program reached another one's page after a rollover");
            }
        }
        Ok(())
    })
}
kernel_test_in!("memory/asid", smoke_rollover_keeps_address_spaces_apart);

/// A CPU goes back to a root that it left, with its ASID, or with another one if a
/// rollover came in between: never under ASID 0.
fn smoke_saved_root_is_restored_with_an_asid() -> TestResult {
    let Some(spaces) = Spaces::new() else {
        return TestResult::Skip("no address space");
    };
    spaces.run(|spaces, before| {
        if !runs(&spaces.first, 0x11) {
            return Err("a program does not reach its page");
        }
        let (asid, root) = ttbr0();
        if asid != spaces.first.0.translation_tag()
            || asid < crate::asid_alloc::PROCESS_CONTEXT_FIRST
        {
            return Err("TTBR0_EL1 does not hold the ASID of the address space");
        }
        // SAFETY: EL1 with interrupts off, and the test holds the spaces.
        let saved = unsafe { context::save() };
        if !runs(&spaces.second, 0x22) {
            return Err("a program reached another one's page");
        }
        // SAFETY: as above.
        unsafe { context::restore(saved) };
        if ttbr0() != (asid, root) || reached(BASE) != Some(spaces.first.1) {
            return Err("the root did not come back with its ASID");
        }
        // Twice, so that the ASID is not kept for this CPU.
        for _ in 0..2 {
            context::roll_over_for_test();
            if !runs(&spaces.second, 0x22) {
                return Err("a program reached another one's page after a rollover");
            }
        }
        // SAFETY: as above.
        unsafe { context::restore(saved) };
        let (renewed, same) = ttbr0();
        if same != root || reached(BASE) != Some(spaces.first.1) {
            return Err("the root did not come back after a rollover");
        }
        if renewed < crate::asid_alloc::PROCESS_CONTEXT_FIRST
            || renewed == spaces.second.0.translation_tag()
        {
            return Err("a root came back without an ASID of its own");
        }
        if !runs(&spaces.second, 0x22) || !runs(&spaces.first, 0x11) {
            return Err("a program reached another one's page after a restore");
        }
        // SAFETY: what this CPU ran on before the test.
        unsafe { context::restore(before) };
        if ttbr0().0 >= crate::asid_alloc::PROCESS_CONTEXT_FIRST || reached(BASE).is_some() {
            return Err("a program's page was reached after it");
        }
        Ok(())
    })
}
kernel_test_in!("memory/asid", smoke_saved_root_is_restored_with_an_asid);

/// A page that goes to swap is forgotten under every ASID, also under the one that a
/// restored root got after a rollover, which its address space does not know. It comes back
/// as a page of its address space.
fn smoke_swapped_out_page_is_forgotten() -> TestResult {
    if crate::swap_stats().resident != 0 {
        return TestResult::Skip("another swap lifecycle is active");
    }
    let Some(spaces) = Spaces::new() else {
        return TestResult::Skip("no address space");
    };
    crate::install_swap_backend(crate::ZramBackend::new());
    spaces.run(|spaces, _| {
        if !(runs(&spaces.second, 0x22) && runs(&spaces.first, 0x11)) {
            return Err("a program does not reach its page");
        }
        // SAFETY: EL1 with interrupts off, and the test holds the spaces.
        let saved = unsafe { context::save() };
        // Twice, so that the ASID is not kept for this CPU. Then it is the next free one.
        for _ in 0..2 {
            context::roll_over_for_test();
            if !runs(&spaces.second, 0x22) {
                return Err("a program reached another one's page after a rollover");
            }
        }
        let _ = spaces.empty.activate();
        // SAFETY: as above.
        unsafe { context::restore(saved) };
        if reached(BASE) != Some(spaces.first.1) {
            return Err("the root did not come back after a rollover");
        }
        let (space, at) = (&spaces.first.0, VirtAddr::new(BASE));
        // SAFETY: the test owns the space, which has the page alone.
        if unsafe { space.swap_out_private_batch(at, 1) } != Ok(1) {
            return Err("the page was not swapped out");
        }
        if reached(BASE).is_some() {
            return Err("a page was reached after it went to swap");
        }
        // SAFETY: as above; this is what the fault does.
        if unsafe { space.demand_alloc_page(at) }.is_err()
            || not_global(space.root, BASE) != Some(true)
        {
            return Err("the page did not come back, or is global");
        }
        let there = space.page_backing(at).map(|(_, phys)| phys);
        if there.is_none() || reached(BASE) != there || loaded(BASE) != 0x11 {
            return Err("a program does not reach the page that came back");
        }
        Ok(())
    })
}
kernel_test_in!("memory/asid", smoke_swapped_out_page_is_forgotten);

/// What this CPU loads has CnP if the system uses it and the root has an ASID of an
/// address space, also when the root is loaded again or restored. Reads of the roots leave
/// the bit out.
fn smoke_cnp_goes_with_address_spaces() -> TestResult {
    let Some(spaces) = Spaces::new() else {
        return TestResult::Skip("no address space");
    };
    let used = u64::from(cnp::system_supports_cnp());
    spaces.run(|spaces, before| {
        // SAFETY: EL1.
        let raw = || unsafe { sysreg::read_ttbr0_el1() };
        // The boot CPU turned it on for itself. Another one may still have the interrupt
        // for it pending.
        if narf_lib::percpu::current_cpu() != 0 {
            cnp::catch_up();
        }
        // SAFETY: as above.
        let ttbr1 = unsafe { sysreg::read_ttbr1_el1() };
        // SAFETY: as above.
        if ttbr1 & 1 != used || unsafe { paging::read_ttbr1_el1() }.raw() != ttbr1 & !1 {
            return Err("the kernel's root does not have CnP as the system uses it");
        }
        if !runs(&spaces.first, 0x11) {
            return Err("a program does not reach its page");
        }
        let first = raw();
        let root = spaces.first.0.root;
        // SAFETY: as above.
        if first & 1 != used || unsafe { paging::read_ttbr0_el1() } != root {
            return Err("an address space does not have CnP as the system uses it");
        }
        if !runs(&spaces.first, 0x11) || raw() != first {
            return Err("loading the same root again changed TTBR0_EL1");
        }
        // SAFETY: EL1 with interrupts off, and the test holds the spaces.
        let saved = unsafe { context::save() };
        if !runs(&spaces.second, 0x22) || raw() & 1 != used {
            return Err("a second address space does not have CnP as the system uses it");
        }
        // SAFETY: as above.
        unsafe { context::restore(saved) };
        // Another CPU may have begun a generation, and the root have another ASID then.
        if (raw() ^ first) << 16 != 0
            || ttbr0().0 < crate::asid_alloc::PROCESS_CONTEXT_FIRST
            || reached(BASE) != Some(spaces.first.1)
        {
            return Err("a restored root differs from the one that was saved");
        }
        // SAFETY: what this CPU ran on before the test.
        unsafe { context::restore(before) };
        let (asid, _) = ttbr0();
        if asid < crate::asid_alloc::PROCESS_CONTEXT_FIRST && raw() & 1 != 0 {
            return Err("the kernel's low root has CnP");
        }
        Ok(())
    })
}
kernel_test_in!("memory/asid", smoke_cnp_goes_with_address_spaces);

/// A CPU that was not reached when CnP was turned on makes up for it, and goes on with the
/// address space that it runs.
fn smoke_cnp_is_made_up_for() -> TestResult {
    if !cnp::system_supports_cnp() {
        return TestResult::Skip("CnP is not in use");
    }
    let Some(spaces) = Spaces::new() else {
        return TestResult::Skip("no address space");
    };
    spaces.run(|spaces, _| {
        if !runs(&spaces.first, 0x11) {
            return Err("a program does not reach its page");
        }
        // SAFETY: EL1.
        let roots = || unsafe { (sysreg::read_ttbr0_el1(), sysreg::read_ttbr1_el1()) };
        let goes_on = || reached(BASE) == Some(spaces.first.1) && loaded(BASE) == 0x11;
        let (low, kernel) = roots();
        let private = kernel & !sysreg::TTBR_EL1_CNP;
        // SAFETY: EL1, on the root that this CPU has, and CnP is in use.
        unsafe { cnp::replace_ttbr1(private) };
        if roots() != (low, private) || !goes_on() {
            return Err("a CPU does not go on after it has loaded the kernel's root again");
        }
        cnp::catch_up();
        if roots() != (low, private | sysreg::TTBR_EL1_CNP) || !goes_on() {
            return Err("a CPU does not make up for CnP");
        }
        Ok(())
    })
}
kernel_test_in!("memory/asid", smoke_cnp_is_made_up_for);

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
    if context::verify_cpu(narf_lib::percpu::current_cpu()).is_err() {
        return TestResult::Fail("this CPU has fewer ASID bits than the boot CPU");
    }
    TestResult::Pass
}
kernel_test_in!("memory/asid", smoke_asid_has_all_its_bits);
