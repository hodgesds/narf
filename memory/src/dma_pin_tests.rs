// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Reclaim never moves or drops a page pinned for device access
//! (`UserPagePin`): swap-out skips it, including a pin that lands between the
//! swap commit and its publication, and lazy-free discard keeps it, whether
//! the pin predates `MADV_FREE`, follows it, or holds at discard time. Each
//! test writes through the pin as a device would and proves the mapping
//! still shows those bytes. Multi-owner migration is covered beside its
//! resolver fixtures in `migrate.rs`.
//!
//! Linux: `mm/vmscan.c` `shrink_folio_list` (`folio_maybe_dma_pinned`),
//! `mm/rmap.c` `try_to_unmap_one` (anon-exclusive share and the MADV_FREE
//! reference test), `mm/gup.c` `follow_page_pte` (`FOLL_TOUCH` dirtying).

#[cfg(target_arch = "x86_64")]
mod x86_64 {
    use alloc::sync::Arc;
    use alloc::vec::Vec;
    // The racing-pin test drives `swap::__test_after_swap_commit`, which
    // exists only with the kernel-test feature, so it and the items only it
    // uses are built only with that feature.
    #[cfg(feature = "kernel-test")]
    use core::sync::atomic::{AtomicUsize, Ordering};

    use narf_kernel_test::{kernel_test_in, TestResult};
    #[cfg(feature = "kernel-test")]
    use narf_lib::sync::IrqSafeSpinLock;

    use crate::address_space::{AddressSpace, Region, RegionPerms, UserPagePin};
    #[cfg(feature = "kernel-test")]
    use crate::mmu_notifier::{
        MmuInterval, MmuIntervalNotifier, MmuIntervalNotifierOps, MmuNotifierRange,
    };
    use crate::vmstat::{events, VmEvent};
    use crate::x86_64::paging::{flags_at, translate, PtFlags};
    use crate::{PhysAddr, VirtAddr};

    const PAGE: u64 = 0x1000;

    fn va(base: u64, page: u64) -> VirtAddr {
        VirtAddr::new(base + page * PAGE)
    }

    /// Fresh frames filled with `patterns`, mapped READ|WRITE private at
    /// `base` in a fresh inactive user address space.
    fn filled_space(
        base: u64,
        patterns: &[u8],
    ) -> Result<(Arc<AddressSpace>, Vec<PhysAddr>), TestResult> {
        let mut frames = Vec::new();
        for &pattern in patterns {
            let phys = crate::alloc_frame()
                .map_err(|_| TestResult::Skip("frame allocator drained"))?
                .start_address();
            // SAFETY: a fresh allocator frame owned by this test until the
            // region below takes it.
            unsafe { core::ptr::write_bytes(phys.kernel_mut_ptr::<u8>(), pattern, PAGE as usize) };
            frames.push(phys);
        }
        // SAFETY: paging and the frame allocator are live in the kernel suite.
        let space = unsafe { AddressSpace::new_for_user() }
            .map_err(|_| TestResult::Skip("new_for_user unavailable"))?;
        space
            .map_region(Region {
                base: VirtAddr::new(base),
                len: frames.len() as u64 * PAGE,
                perms: RegionPerms::READ | RegionPerms::WRITE,
                phys: frames.clone().into(),
            })
            .map_err(|_| TestResult::Fail("fixture mapping"))?;
        // SAFETY: the inactive root is live and owns the region just mapped.
        unsafe { space.materialize() }.map_err(|_| TestResult::Fail("materialize"))?;
        Ok((Arc::new(space), frames))
    }

    /// Write a whole page through a pin, as a device would: through the
    /// physical frame, never through the user mapping.
    fn device_write(pin: &UserPagePin, byte: u8) {
        // SAFETY: the pin retains the frame; this test is its only writer and
        // forms no Rust reference over it.
        unsafe { core::ptr::write_bytes(pin.phys().kernel_mut_ptr::<u8>(), byte, PAGE as usize) };
    }

    /// Every byte of the page the mapping at `at` shows equals `byte`.
    fn shows(space: &AddressSpace, at: VirtAddr, byte: u8) -> bool {
        let mut page = [0u8; PAGE as usize];
        space.copy_user_bytes_nofault(at, &mut page) == page.len()
            && page.iter().all(|b| *b == byte)
    }

    fn backing(space: &AddressSpace, base: u64) -> Vec<PhysAddr> {
        space
            .regions_snapshot()
            .into_iter()
            .find(|region| region.base.as_u64() == base)
            .map(|region| region.phys.iter().copied().collect())
            .unwrap_or_default()
    }

    fn lazyfree(space: &AddressSpace, at: VirtAddr) -> bool {
        // SAFETY: the test's live inactive root.
        unsafe { flags_at(space.root, at) }.is_some_and(|flags| flags.contains(PtFlags::LAZYFREE))
    }

    /// Counts invalidations; allocation-free, as callbacks must be.
    #[cfg(feature = "kernel-test")]
    struct Count(AtomicUsize);
    #[cfg(feature = "kernel-test")]
    impl MmuIntervalNotifierOps for Count {
        fn invalidate(&self, _: &MmuInterval, _: &MmuNotifierRange, _: u64) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn swap_ready() -> Result<(), TestResult> {
        if crate::swap_stats().resident != 0 {
            return Err(TestResult::Skip("another swap lifecycle is active"));
        }
        crate::install_swap_backend(crate::ZramBackend::new());
        Ok(())
    }

    /// A pinned page is neither offered by the reclaim scan nor swapped by a
    /// batch that names it; the rest of the batch is swapped. The device's
    /// writes through the pin stay visible in the mapping. Once unpinned the
    /// page swaps and faults back with those bytes.
    fn smoke_dma_pin_swap_out_skips_pinned_page() -> TestResult {
        const BASE: u64 = 0x0000_0080_2f00_0000;
        if let Err(result) = swap_ready() {
            return result;
        }
        let (space, frames) = match filled_space(BASE, &[0x31, 0x32, 0x33]) {
            Ok(fixture) => fixture,
            Err(result) => return result,
        };
        let Some(pin) = space.pin_user_page(va(BASE, 1)) else {
            return TestResult::Fail("ordinary RAM pin refused");
        };
        let mut candidates = Vec::new();
        space.collect_anon_reclaim_candidates(&mut candidates, 16);
        if candidates.iter().any(|run| {
            let lo = run.base.as_u64();
            (lo..lo + run.pages as u64 * PAGE).contains(&va(BASE, 1).as_u64())
        }) {
            return TestResult::Fail("the reclaim scan offered a pinned page");
        }
        // SAFETY: the test's live root and private resident run.
        if unsafe { space.swap_out_private_batch(VirtAddr::new(BASE), 3) } != Ok(2) {
            return TestResult::Fail("the batch did not swap exactly the two unpinned pages");
        }
        let after = backing(&space, BASE);
        if after.len() != 3
            || after[0].raw() != 0
            || after[2].raw() != 0
            || after[1] != frames[1]
            // SAFETY: the test's live root.
            || unsafe { translate(space.root, va(BASE, 1)) } != Some(frames[1])
        {
            return TestResult::Fail("the pinned page lost its backing or leaf");
        }
        if crate::swap_stats().resident != 2 {
            return TestResult::Fail("swap slots charged for a skipped page");
        }
        device_write(&pin, 0x77);
        if !shows(&space, va(BASE, 1), 0x77) {
            return TestResult::Fail("the mapping does not show the device's writes");
        }
        drop(pin);
        // SAFETY: as above; the page is now unpinned.
        if unsafe { space.swap_out_private_batch(va(BASE, 1), 1) } != Ok(1) {
            return TestResult::Fail("an unpinned page was not swapped");
        }
        for page in 0..3 {
            // SAFETY: the test's live root; the swap fault path.
            if unsafe { space.demand_alloc_page(va(BASE, page)) }.is_err() {
                return TestResult::Fail("swap-in");
            }
        }
        if !shows(&space, va(BASE, 0), 0x31)
            || !shows(&space, va(BASE, 1), 0x77)
            || !shows(&space, va(BASE, 2), 0x33)
        {
            return TestResult::Fail("swapped contents changed");
        }
        if space.unmap_region(VirtAddr::new(BASE)).is_err() || crate::swap_stats().resident != 0 {
            return TestResult::Fail("cleanup left swap slots");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory", smoke_dma_pin_swap_out_skips_pinned_page);

    #[cfg(feature = "kernel-test")]
    static RACE_TARGET: IrqSafeSpinLock<Option<(Arc<AddressSpace>, u64)>> =
        IrqSafeSpinLock::new(None);
    #[cfg(feature = "kernel-test")]
    static RACE_PIN: IrqSafeSpinLock<Option<UserPagePin>> = IrqSafeSpinLock::new(None);

    /// Runs inside the swap batch after its PTE commit, with no lock held.
    #[cfg(feature = "kernel-test")]
    fn pin_after_swap_commit() {
        let target = RACE_TARGET.lock().clone();
        if let Some((space, at)) = target {
            let pin = space.pin_user_page(VirtAddr::new(at));
            *RACE_PIN.lock() = pin;
        }
    }

    /// A pin that lands after the swap batch committed its swap entries but
    /// before it published them refuses that page: its exact leaf comes back,
    /// its slot is released, no invalidation fires for it, and the device's
    /// writes stay visible. The other page of the batch is swapped.
    #[cfg(feature = "kernel-test")]
    fn smoke_dma_pin_swap_commit_refuses_racing_pin() -> TestResult {
        const BASE: u64 = 0x0000_0080_2f20_0000;
        if let Err(result) = swap_ready() {
            return result;
        }
        let (space, frames) = match filled_space(BASE, &[0x41, 0x42]) {
            Ok(fixture) => fixture,
            Err(result) => return result,
        };
        let count = Arc::new(Count(AtomicUsize::new(0)));
        let interval =
            match MmuIntervalNotifier::insert(&space, va(BASE, 1).as_u64(), PAGE, count.clone()) {
                Ok(interval) => interval,
                Err(_) => return TestResult::Fail("interval insert"),
            };
        // SAFETY: the test's live root.
        let leaf_before = unsafe { flags_at(space.root, va(BASE, 1)) };
        *RACE_TARGET.lock() = Some((space.clone(), va(BASE, 1).as_u64()));
        crate::swap::__test_after_swap_commit(Some(pin_after_swap_commit));
        // SAFETY: the test's live root and private resident run.
        let swapped = unsafe { space.swap_out_private_batch(VirtAddr::new(BASE), 2) };
        crate::swap::__test_after_swap_commit(None);
        *RACE_TARGET.lock() = None;
        let Some(pin) = RACE_PIN.lock().take() else {
            return TestResult::Fail("the racing pin was not taken");
        };
        if swapped != Ok(1) {
            return TestResult::Fail("the racing pin did not refuse exactly its page");
        }
        let after = backing(&space, BASE);
        if after.len() != 2
            || after[0].raw() != 0
            || after[1] != frames[1]
            // SAFETY: the test's live root.
            || unsafe { translate(space.root, va(BASE, 1)) } != Some(frames[1])
            // SAFETY: as above.
            || unsafe { flags_at(space.root, va(BASE, 1)) } != leaf_before
        {
            return TestResult::Fail("the refused page's leaf or backing was not restored");
        }
        if crate::swap_stats().resident != 1 {
            return TestResult::Fail("the refused page kept its swap slot");
        }
        if count.0.load(Ordering::SeqCst) != 0 || interval.read_retry(0) {
            return TestResult::Fail("the refused page was invalidated");
        }
        device_write(&pin, 0x88);
        if !shows(&space, va(BASE, 1), 0x88) {
            return TestResult::Fail("the mapping does not show the device's writes");
        }
        drop(pin);
        drop(interval);
        // SAFETY: the test's live root; the swap fault path.
        if unsafe { space.demand_alloc_page(VirtAddr::new(BASE)) }.is_err()
            || !shows(&space, VirtAddr::new(BASE), 0x41)
        {
            return TestResult::Fail("the swapped page did not fault back");
        }
        if space.unmap_region(VirtAddr::new(BASE)).is_err() || crate::swap_stats().resident != 0 {
            return TestResult::Fail("cleanup left swap slots");
        }
        TestResult::Pass
    }
    #[cfg(feature = "kernel-test")]
    kernel_test_in!("memory", smoke_dma_pin_swap_commit_refuses_racing_pin);

    /// A pin of a page counts when it is taken and when it ends (`nr_foll_pin_*`), and a
    /// hold that is no pin does not.
    fn smoke_page_pins_are_counted() -> TestResult {
        const BASE: u64 = 0x0000_0080_2f60_0000;
        let (space, _frames) = match filled_space(BASE, &[1, 2]) {
            Ok(fixture) => fixture,
            Err(result) => return result,
        };
        let counted = || [VmEvent::FollPinAcquired, VmEvent::FollPinReleased].map(events);
        let before = counted();
        let since = || {
            let now = counted();
            [now[0] - before[0], now[1] - before[1]]
        };
        let pins = [0, 1].map(|page| space.pin_user_page(va(BASE, page)));
        if pins.iter().any(Option::is_none) || since() != [2, 0] {
            return TestResult::Fail("nr_foll_pin_acquired does not count the pins");
        }
        drop(pins);
        if since() != [2, 2] {
            return TestResult::Fail("nr_foll_pin_released does not count their ends");
        }
        let held = space.get_user_page(va(BASE, 0));
        if held.is_none() {
            return TestResult::Fail("a page is not held");
        }
        drop(held);
        if since() != [2, 2] {
            return TestResult::Fail("a hold without a pin counts as one");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory", smoke_page_pins_are_counted);

    /// Lazy-free never discards a page a device may have written through a
    /// pin. A: pinned before MADV_FREE, which does not mark it. B: marked,
    /// then pinned, which drops the mark. D: pinned and carrying a mark set
    /// behind MADV_FREE's back, which the discard pass refuses and clears.
    /// C: the unpinned control, discarded. After the pins are released no
    /// mark survives, so a later pass keeps the device's bytes.
    fn smoke_dma_pin_lazyfree_never_discards_pinned_page() -> TestResult {
        const BASE: u64 = 0x0000_0080_2f40_0000;
        let (space, frames) = match filled_space(BASE, &[0x51, 0x52, 0x53, 0x54]) {
            Ok(fixture) => fixture,
            Err(result) => return result,
        };
        let Some(pin_a) = space.pin_user_page(va(BASE, 0)) else {
            return TestResult::Fail("pin A refused");
        };
        let given_up = events(VmEvent::Pglazyfree);
        // The second time they have been given up already.
        for _ in 0..2 {
            if space.madvise_free(VirtAddr::new(BASE), 4 * PAGE).is_err() {
                return TestResult::Fail("MADV_FREE");
            }
        }
        if events(VmEvent::Pglazyfree) != given_up + 3 {
            return TestResult::Fail("pglazyfree does not count each page once");
        }
        if lazyfree(&space, va(BASE, 0))
            || !lazyfree(&space, va(BASE, 1))
            || !lazyfree(&space, va(BASE, 2))
            || !lazyfree(&space, va(BASE, 3))
        {
            return TestResult::Fail("MADV_FREE marked a pinned page or skipped an unpinned one");
        }
        let Some(pin_b) = space.pin_user_page(va(BASE, 1)) else {
            return TestResult::Fail("pin B refused");
        };
        if lazyfree(&space, va(BASE, 1)) {
            return TestResult::Fail("pinning did not drop the MADV_FREE mark");
        }
        let Some(pin_d) = space.pin_user_page(va(BASE, 3)) else {
            return TestResult::Fail("pin D refused");
        };
        // SAFETY: the test's live root; the page lies in its bookkept region.
        let remarked = unsafe {
            crate::x86_64::paging::lazyfree_mark_4kb_local_range(space.root, va(BASE, 3), 1, |_| {
                true
            })
        };
        if remarked != Ok(1) || !lazyfree(&space, va(BASE, 3)) {
            return TestResult::Fail("fixture re-mark of the pinned page");
        }
        device_write(&pin_a, 0xa1);
        device_write(&pin_b, 0xb2);
        device_write(&pin_d, 0xd4);
        let taken = events(VmEvent::Pglazyfreed);
        if space.discard_lazyfree_pages(16) != 1 {
            return TestResult::Fail("discard did not take exactly the unpinned page");
        }
        if events(VmEvent::Pglazyfreed) != taken + 1 {
            return TestResult::Fail("pglazyfreed does not count the page");
        }
        let after = backing(&space, BASE);
        if after.len() != 4
            || after[0] != frames[0]
            || after[1] != frames[1]
            || after[2].raw() != 0
            || after[3] != frames[3]
        {
            return TestResult::Fail("a pinned page lost its backing");
        }
        if lazyfree(&space, va(BASE, 3)) {
            return TestResult::Fail("the refused pinned page kept its mark");
        }
        drop((pin_a, pin_b, pin_d));
        if space.discard_lazyfree_pages(16) != 0 {
            return TestResult::Fail("a once-pinned page was discarded after its release");
        }
        if !shows(&space, va(BASE, 0), 0xa1)
            || !shows(&space, va(BASE, 1), 0xb2)
            || !shows(&space, va(BASE, 3), 0xd4)
        {
            return TestResult::Fail("the device's writes were lost");
        }
        // SAFETY: the test's live root; a demand-zero refault of the hole.
        if unsafe { space.demand_alloc_page(va(BASE, 2)) }.is_err()
            || !shows(&space, va(BASE, 2), 0)
        {
            return TestResult::Fail("the discarded page did not refault as zero");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory", smoke_dma_pin_lazyfree_never_discards_pinned_page);

    /// A pass over one node leaves the pages that MADV_FREE gave up on others to a pass
    /// of theirs. What a pass takes counts as pages of files, which need no swap either.
    fn smoke_lazyfree_pages_keep_to_their_node() -> TestResult {
        use crate::reclaim::{ReclaimCtx, ReclaimFlags};
        use crate::vmstat::{events, VmEvent};

        const BASE: u64 = 0x0000_0080_2f50_0000;
        // No test machine has as many nodes.
        const FAR: usize = crate::frame::MAX_NUMA_NODES - 1;
        let (space, _) = match filled_space(BASE, &[0x61, 0x62]) {
            Ok(fixture) => fixture,
            Err(result) => return result,
        };
        if space.madvise_free(VirtAddr::new(BASE), 2 * PAGE).is_err() {
            return TestResult::Fail("MADV_FREE");
        }
        if space.discard_lazyfree_pages_for(&ReclaimCtx::for_node(FAR, 16)) != 0
            || !lazyfree(&space, va(BASE, 0))
            || !lazyfree(&space, va(BASE, 1))
        {
            return TestResult::Fail("a pass over one node saw to the pages of another");
        }
        let counts = || [VmEvent::PgstealFile, VmEvent::PgstealDirect].map(events);
        let before = counts();
        let ctx = ReclaimCtx {
            flags: ReclaimFlags::DIRECT,
            ..ReclaimCtx::global(16)
        };
        if space.discard_lazyfree_pages_for(&ctx) != 2 {
            return TestResult::Fail("the pages were not given up any more");
        }
        if counts() != before.map(|count| count + 2) {
            return TestResult::Fail("the pages that MADV_FREE gave up are not counted");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory", smoke_lazyfree_pages_keep_to_their_node);
}

/// A pin for writing names a page that the process itself may write while the
/// pin is taken, whatever changed since the address was looked at.
///
/// Linux: `mm/gup.c` `follow_page_pte` with `FOLL_WRITE`
/// (`can_follow_write_pte` on the entry whose page is returned).
#[cfg(all(
    feature = "kernel-test",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod write_pins {
    use core::sync::atomic::{AtomicU64, Ordering};

    use narf_kernel_test::{kernel_test_in, TestResult};
    use narf_lib::sync::IrqSafeSpinLock;

    use crate::address_space::{
        AddressSpace, Region, RegionPerms, RemoteAccess, RemoteBuf, UserPagePin,
        __test_on_next_write_pin_after_resolve,
    };
    use crate::{PhysAddr, PhysFrame, VirtAddr};

    const BASE: u64 = 0x0000_0080_2f50_0000;
    const PAGE: u64 = 0x1000;

    /// The child that [`fork_meanwhile`] made.
    static CHILD: IrqSafeSpinLock<Option<AddressSpace>> = IrqSafeSpinLock::new(None);
    /// The frame that [`replace_meanwhile`] maps.
    static REPLACEMENT: AtomicU64 = AtomicU64::new(0);

    fn frame_filled_with(byte: u8) -> Result<PhysAddr, TestResult> {
        let phys = crate::alloc_frame()
            .map_err(|_| TestResult::Skip("frame allocator drained"))?
            .start_address();
        // SAFETY: a fresh allocator frame that the test owns.
        unsafe { core::ptr::write_bytes(phys.kernel_mut_ptr::<u8>(), byte, PAGE as usize) };
        Ok(phys)
    }

    fn map(space: &AddressSpace, perms: RegionPerms, phys: PhysAddr) -> bool {
        space
            .map_region(Region {
                base: VirtAddr::new(BASE),
                len: PAGE,
                perms,
                phys: alloc::vec![phys].into(),
            })
            .is_ok()
    }

    /// An address space with one private writable page at [`BASE`].
    fn space_with_page() -> Result<(AddressSpace, PhysAddr), TestResult> {
        // SAFETY: paging and the frame allocator are live in the kernel suite.
        let space = unsafe { AddressSpace::new_for_user() }
            .map_err(|_| TestResult::Skip("new_for_user unavailable"))?;
        let phys = frame_filled_with(0x11)?;
        if !map(&space, RegionPerms::READ | RegionPerms::WRITE, phys) {
            crate::free_frame(PhysFrame::new(phys));
            return Err(TestResult::Fail("fixture mapping"));
        }
        // SAFETY: the inactive root is live and owns the region just mapped.
        unsafe { space.materialize() }.map_err(|_| TestResult::Fail("materialize"))?;
        Ok((space, phys))
    }

    fn mapped(space: &AddressSpace) -> Option<PhysAddr> {
        space
            .page_backing(VirtAddr::new(BASE))
            .map(|(_, phys)| phys)
    }

    fn fork_meanwhile(space: &AddressSpace) {
        // SAFETY: the test's live inactive root.
        let child = unsafe { space.clone_for_fork() }.ok();
        *CHILD.lock() = child;
    }

    fn replace_meanwhile(space: &AddressSpace) {
        let _ = space.unmap_region(VirtAddr::new(BASE));
        let phys = PhysAddr::new(REPLACEMENT.load(Ordering::Acquire));
        let _ = map(space, RegionPerms::READ | RegionPerms::SHARED, phys);
    }

    /// A fork whose child is gone at once: the mapping stays marked
    /// copy-on-write, but nobody shares its page.
    fn fork_and_exit_meanwhile(space: &AddressSpace) {
        // SAFETY: the test's live inactive root.
        drop(unsafe { space.clone_for_fork() });
    }

    /// What the write fault does: a copy if the page is shared, then the leaf.
    fn write_fault(space: &AddressSpace) -> bool {
        let at = VirtAddr::new(BASE);
        // SAFETY: the test's live inactive root.
        unsafe { space.cow_split_on_write(at) }.is_ok()
            // SAFETY: as above.
            && unsafe { space.remap_page(at) }.is_ok()
    }

    /// Whether the process and the holder of `pin` still have the same page:
    /// a write from either side is seen by the other.
    fn share_memory(space: &AddressSpace, pin: &UserPagePin) -> bool {
        // SAFETY: the pin retains the frame, and this test is its only writer.
        unsafe { pin.phys().kernel_mut_ptr::<u8>().write_volatile(0x77) };
        let mut seen = [0u8];
        if space.copy_user_bytes_nofault(VirtAddr::new(BASE), &mut seen) != 1 || seen != [0x77] {
            return false;
        }
        let access = RemoteAccess {
            write: true,
            force: false,
            expand_stack: None,
        };
        // SAFETY: the test's live inactive root.
        if unsafe { space.access_remote(BASE, RemoteBuf::Write(&[0x88]), access) } != 1 {
            return false;
        }
        pin.copy_into(0, &mut seen);
        seen == [0x88] && mapped(space) == Some(pin.phys())
    }

    /// Once a fork has marked the mapping copy-on-write, the pin's own
    /// reference must not pass for another process: the page stays where the
    /// device writes through a change of protection, a write fault, a debugger's
    /// write and a second pin.
    fn smoke_pinned_page_is_never_copied_away_from_its_pin() -> TestResult {
        let (space, page) = match space_with_page() {
            Ok(fixture) => fixture,
            Err(result) => return result,
        };
        let at = VirtAddr::new(BASE);
        // SAFETY: the test's live inactive root.
        let Some(pin) = (unsafe { space.pin_user_page_for_write(at) }) else {
            return TestResult::Fail("a private page could not be pinned");
        };
        fork_and_exit_meanwhile(&space);
        if pin.phys() != page || mapped(&space) != Some(page) {
            return TestResult::Fail("the fork moved the pinned page");
        }
        if !share_memory(&space, &pin) {
            return TestResult::Fail("a debugger's write went to a copy");
        }
        for perms in [RegionPerms::READ, RegionPerms::READ | RegionPerms::WRITE] {
            if space.mprotect_range(at, PAGE, perms).is_err() {
                return TestResult::Fail("mprotect of the pinned page");
            }
        }
        if !write_fault(&space) || !share_memory(&space, &pin) {
            return TestResult::Fail("a write after mprotect went to a copy");
        }
        // SAFETY: as above.
        let second = unsafe { space.pin_user_page_for_write(at) };
        if second.is_none_or(|second| second.phys() != page) || !share_memory(&space, &pin) {
            return TestResult::Fail("a second pin took the page away from the first");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "memory",
        smoke_pinned_page_is_never_copied_away_from_its_pin
    );

    /// A fork whose child is gone again before the pin leaves the page
    /// unshared but its leaf read-only. The write fault that follows must not
    /// copy the page that is pinned by then.
    fn smoke_write_pin_survives_a_fork_that_ended() -> TestResult {
        let (space, page) = match space_with_page() {
            Ok(fixture) => fixture,
            Err(result) => return result,
        };
        __test_on_next_write_pin_after_resolve(fork_and_exit_meanwhile);
        // SAFETY: the test's live inactive root.
        let Some(pin) = (unsafe { space.pin_user_page_for_write(VirtAddr::new(BASE)) }) else {
            return TestResult::Fail("a page that is no longer shared was refused");
        };
        if pin.phys() != page {
            return TestResult::Fail("a page that is no longer shared was copied");
        }
        if !write_fault(&space) || !share_memory(&space, &pin) {
            return TestResult::Fail("the next write went to a copy");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory", smoke_write_pin_survives_a_fork_that_ended);

    /// A pin for a device that only reads gets a page of the process's own
    /// too. On one that a child still shares, the process's next write would
    /// go to a copy, and the device would keep reading the old bytes.
    fn smoke_read_pin_unshares_a_page_shared_by_fork() -> TestResult {
        let (space, page) = match space_with_page() {
            Ok(fixture) => fixture,
            Err(result) => return result,
        };
        fork_meanwhile(&space);
        let Some(child) = CHILD.lock().take() else {
            return TestResult::Fail("clone_for_fork");
        };
        let Some(pin) = space.pin_user_page(VirtAddr::new(BASE)) else {
            return TestResult::Fail("a page shared by fork could not be pinned");
        };
        if pin.phys() == page || mapped(&child) != Some(page) {
            return TestResult::Fail("a read pin names the fork child's page");
        }
        let mut byte = [0u8];
        pin.copy_into(0, &mut byte);
        if byte != [0x11] {
            return TestResult::Fail("the parent's copy lost its contents");
        }
        if !write_fault(&space) || !share_memory(&space, &pin) {
            return TestResult::Fail("the device doesn't see what the process writes");
        }
        // SAFETY: the child keeps this frame, which nobody writes.
        if unsafe { page.kernel_ptr::<u8>().read_volatile() } != 0x11 {
            return TestResult::Fail("a write reached the fork child's page");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory", smoke_read_pin_unshares_a_page_shared_by_fork);

    /// The page of a process that nobody forked is pinned as it is. One that a
    /// fork shares again before the pin is copied first: the device writes to
    /// the parent's page and never to the child's.
    fn smoke_write_pin_never_names_a_page_shared_by_fork() -> TestResult {
        let (space, page) = match space_with_page() {
            Ok(fixture) => fixture,
            Err(result) => return result,
        };
        let at = VirtAddr::new(BASE);
        // SAFETY: the test's live inactive root.
        match unsafe { space.pin_user_page_for_write(at) } {
            Some(pin) if pin.phys() == page => {}
            _ => return TestResult::Fail("an exclusive page was not pinned as it is"),
        }

        __test_on_next_write_pin_after_resolve(fork_meanwhile);
        // SAFETY: as above.
        let pin = unsafe { space.pin_user_page_for_write(at) };
        let Some(child) = CHILD.lock().take() else {
            return TestResult::Fail("the fork did not run before the pin");
        };
        let Some(pin) = pin else {
            return TestResult::Fail("a page shared by fork could not be pinned");
        };
        if pin.phys() == page || mapped(&child) != Some(page) {
            return TestResult::Fail("a write pin names the fork child's page");
        }
        if mapped(&space) != Some(pin.phys()) {
            return TestResult::Fail("a write pin does not name the parent's page");
        }
        let mut byte = [0u8];
        pin.copy_into(0, &mut byte);
        if byte != [0x11] {
            return TestResult::Fail("the parent's copy lost its contents");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory", smoke_write_pin_never_names_a_page_shared_by_fork);

    /// A read-only mapping of someone else's page that takes the place of a
    /// writable one before the pin is not pinned for writing. For reading it
    /// is.
    fn smoke_write_pin_refuses_a_read_only_replacement() -> TestResult {
        let (space, _) = match space_with_page() {
            Ok(fixture) => fixture,
            Err(result) => return result,
        };
        let other = match frame_filled_with(0x22) {
            Ok(phys) => phys,
            Err(result) => return result,
        };
        REPLACEMENT.store(other.raw(), Ordering::Release);
        let at = VirtAddr::new(BASE);

        __test_on_next_write_pin_after_resolve(replace_meanwhile);
        // SAFETY: the test's live inactive root.
        let raced = unsafe { space.pin_user_page_for_write(at) }.is_some();
        let replaced = mapped(&space) == Some(other);
        // SAFETY: as above.
        let settled = unsafe { space.pin_user_page_for_write(at) }.is_some();
        let readable = space
            .pin_user_page(at)
            .is_some_and(|pin| pin.phys() == other);
        drop(space);
        crate::free_frame(PhysFrame::new(other));

        if !replaced {
            return TestResult::Fail("the mapping was not replaced before the pin");
        }
        if raced || settled {
            return TestResult::Fail("a page of a read-only mapping was pinned for writing");
        }
        if !readable {
            return TestResult::Fail("a read pin of a read-only mapping was refused");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory", smoke_write_pin_refuses_a_read_only_replacement);
}
