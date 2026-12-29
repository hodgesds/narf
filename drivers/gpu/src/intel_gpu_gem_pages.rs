// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The system pages of Intel GEM objects: taking them from the machine, and
//! giving back those of objects that programs marked DONTNEED.
//!
//! Memory is all that limits them, as in Linux v7.4. i915 takes the pages of an
//! object with its first use ([`GemObject::populate`]) and from shmem
//! (`i915_gem_shmem.c::shmem_sg_alloc_table`): one that finds none first
//! shrinks other objects, then waits for reclaim, and is ENOMEM when that gains
//! nothing; no process is killed for it. The pages are charged to the caller's
//! memory cgroup as shmem. Xe takes them through TTM (`ttm_pool_alloc`), which
//! charges nothing.
//!
//! Lock order: OPENS alone; a handle table -> the locks of its objects. Reclaim
//! ([`shrink`]) runs with none of them held.

use super::{GemObject, Handles, PAGE};
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use narf_filesystem::FsError;
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::{TcbArc, TcbVec, TcbWeak};
use narf_lib::tcb_map::{lock_with_chunk, TcbChunks};
use narf_memory::frame::{alloc_frame_above_min, free_frame, PhysFrame};
use narf_memory::pageattr::{PageAttrError, WcPages};

/// Pages taken and cleared in one go. A program chooses the size of an object,
/// so others get a turn after each 16 MiB.
const BATCH: usize = 4096;
/// Pages of one piece of write-combining memory; the last one may have fewer.
const WC_PIECE: usize = 2048;
/// How often in a row to wait for reclaim that frees next to nothing (Linux
/// `MAX_RECLAIM_RETRIES`).
const RECLAIM_WAITS: u32 = 16;
/// Pages that count as progress of reclaim (Linux `SWAP_CLUSTER_MAX`).
const PROGRESS: usize = 32;
/// How long one wait gives reclaim, in milliseconds.
const RECLAIM_WAIT_MS: u64 = 1;

/// What kind of system pages an object gets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PageKind {
    /// Write-back pages of the caller's memory cgroup, as i915's.
    Charged,
    /// Write-back pages, as Xe's and the kernel's own.
    WriteBack,
    /// Pages every kernel alias maps write-combining.
    WriteCombined,
}

/// Cleared pages for an object that does not exist yet. Dropping it frees them.
#[derive(Debug)]
pub(crate) struct SystemPages {
    frames: TcbChunks<PhysFrame>,
    wc: TcbVec<WcPages>,
    kind: PageKind,
    /// The pages still to come.
    missing: usize,
    size: u64,
}

impl Drop for SystemPages {
    fn drop(&mut self) {
        free_all(core::mem::take(&mut self.frames));
    }
}

/// ENOMEM where free memory is down to what the kernel keeps for itself. For work
/// whose small allocations cannot fail while a program decides on their number.
pub(crate) fn check_reserve() -> Result<(), FsError> {
    let frame = alloc_frame_above_min().map_err(|_| FsError::OutOfMemory)?;
    free_frame(frame);
    Ok(())
}

/// Waits for memory between the tries of something that ran out of it.
#[derive(Debug, Default)]
pub(crate) struct Reclaim {
    waits: u32,
}

impl Reclaim {
    /// Come back for another try, or with ENOMEM after [`RECLAIM_WAITS`]. Call it
    /// with no lock held that spins.
    pub(crate) async fn wait(&mut self) -> Result<(), FsError> {
        if self.waits == RECLAIM_WAITS {
            return Err(FsError::OutOfMemory);
        }
        self.waits += 1;
        if shrink(BATCH) == 0 {
            // The refusal has asked for reclaim.
            narf_time::sleep_ms(RECLAIM_WAIT_MS).await;
        }
        Ok(())
    }
}

pub(super) fn free_all(frames: TcbChunks<PhysFrame>) {
    for frame in frames {
        free_frame(frame);
    }
}

impl SystemPages {
    /// For `size` bytes, a multiple of the page size.
    fn new(size: u64, kind: PageKind) -> Result<Self, FsError> {
        // shmem_sg_alloc_table: more than the machine has can never work.
        let missing = usize::try_from(size / PAGE)
            .ok()
            .filter(|pages| *pages <= narf_memory::frame::stats().total)
            .ok_or(FsError::OutOfMemory)?;
        Ok(Self {
            frames: TcbChunks::new(),
            wc: TcbVec::new(),
            kind,
            missing,
            size,
        })
    }

    /// The pages of `size` bytes, or ENOMEM where they are not to be had at once
    /// or by shrinking other objects.
    pub(crate) fn take(size: u64, kind: PageKind) -> Result<Self, FsError> {
        let mut pages = Self::new(size, kind)?;
        while pages.missing != 0 {
            match pages.fill() {
                Err(FsError::OutOfMemory) if shrink(pages.missing.min(BATCH)) != 0 => {}
                result => result?,
            }
        }
        Ok(pages)
    }

    /// [`Self::take`] that also waits for reclaim. Call it with no lock held.
    pub(crate) async fn gather(size: u64, kind: PageKind) -> Result<Self, FsError> {
        let mut pages = Self::new(size, kind)?;
        let mut waits = 0;
        // What was missing when the last wait that counts began.
        let mut before = pages.missing;
        while pages.missing != 0 {
            match pages.fill() {
                Ok(()) if pages.missing != 0 => narf_scheduler::yield_now().await,
                Err(FsError::OutOfMemory) if shrink(pages.missing.min(BATCH)) == 0 => {
                    if before - pages.missing >= PROGRESS {
                        before = pages.missing;
                        waits = 0;
                    }
                    if waits == RECLAIM_WAITS {
                        return Err(FsError::OutOfMemory);
                    }
                    waits += 1;
                    // The refusal has asked for reclaim.
                    narf_time::sleep_ms(RECLAIM_WAIT_MS).await;
                }
                Err(FsError::OutOfMemory) => narf_scheduler::yield_now().await,
                result => result?,
            }
        }
        Ok(pages)
    }

    /// Take up to [`BATCH`] of the pages that are missing. An error leaves those
    /// it got.
    fn fill(&mut self) -> Result<(), FsError> {
        let batch = self.missing.min(BATCH);
        if self.kind == PageKind::WriteCombined {
            return self.fill_combined(batch);
        }
        self.frames
            .try_reserve(batch)
            .map_err(|()| FsError::OutOfMemory)?;
        for _ in 0..batch {
            let frame = alloc_frame_above_min().map_err(|_| FsError::OutOfMemory)?;
            if self.kind == PageKind::Charged {
                // What the cgroup's side allocates is not of the driver's domain.
                let charged = narf_lib::sync::with_shared_alloc(|| {
                    narf_memory::frame::charge_shmem_frame_to_current(frame, 0)
                });
                if charged.is_err() {
                    free_frame(frame);
                    return Err(FsError::OutOfMemory);
                }
            }
            // SAFETY: a newly allocated frame of this function's own, which nobody
            // else knows before it is cleared.
            unsafe {
                core::ptr::write_bytes(
                    frame.start_address().kernel_mut_ptr::<u8>(),
                    0,
                    PAGE as usize,
                )
            };
            self.frames.push(frame);
            self.missing -= 1;
        }
        Ok(())
    }

    /// [`Self::fill`] in whole pieces. A kernel that cannot retype RAM (aarch64)
    /// refuses with NotImplemented.
    fn fill_combined(&mut self, batch: usize) -> Result<(), FsError> {
        let mut left = batch;
        while left != 0 {
            let count = left.min(WC_PIECE);
            self.wc.try_reserve(1).map_err(|()| FsError::OutOfMemory)?;
            let piece = WcPages::allocate(count).map_err(|error| match error {
                PageAttrError::NoFrame => FsError::OutOfMemory,
                _ => FsError::NotImplemented,
            })?;
            self.wc.push(piece);
            self.missing -= count;
            left -= count;
        }
        Ok(())
    }

    pub(super) fn size(&self) -> u64 {
        self.size
    }

    pub(super) fn into_parts(mut self) -> (TcbChunks<PhysFrame>, TcbVec<WcPages>) {
        (
            core::mem::take(&mut self.frames),
            core::mem::take(&mut self.wc),
        )
    }
}

/// The page at place `at` of the write-combining `pieces` of an object.
pub(super) fn wc_page(pieces: &[WcPages], at: usize) -> Option<PhysFrame> {
    pieces
        .get(at / WC_PIECE)?
        .frames()
        .get(at % WC_PIECE)
        .copied()
}

/// The pages of the write-combining `pieces` of an object.
pub(super) fn wc_len(pieces: &[WcPages]) -> usize {
    pieces.iter().map(WcPages::len).sum()
}

/// The handles of one open, which reclaim reaches as well.
pub(super) type HandleTable = IrqSafeSpinLock<Handles>;

/// The opens that have made an object. A dead one takes itself out.
static OPENS: IrqSafeSpinLock<TcbChunks<TcbWeak<HandleTable>>> =
    IrqSafeSpinLock::new(TcbChunks::new());
static REGISTERED: AtomicBool = AtomicBool::new(false);
/// The system pages of all objects marked DONTNEED, and those a purged object
/// still has (Linux `i915->mm.shrink_memory`).
static UNNEEDED: AtomicUsize = AtomicUsize::new(0);

/// Have reclaim look at the objects of `table`
/// (`i915_gem_driver_register__shrinker`).
pub(super) fn register(table: &TcbArc<HandleTable>) -> Result<(), FsError> {
    lock_with_chunk(|| OPENS.lock(), |opens| opens)
        .map_err(|()| FsError::OutOfMemory)?
        .push(TcbArc::downgrade(table));
    if !REGISTERED.swap(true, Ordering::AcqRel) {
        narf_memory::reclaim::register_shrinker(narf_memory::reclaim::Shrinker {
            name: "intel-gem",
            count: |_| UNNEEDED.load(Ordering::Acquire),
            scan: |_, pages| shrink(pages),
        });
    }
    Ok(())
}

pub(super) fn unregister(table: &TcbArc<HandleTable>) {
    let this = TcbArc::as_ptr(table);
    let mut opens = OPENS.lock();
    let at = opens.iter().position(|open| open.as_ptr() == this);
    let gone = at.map(|at| opens.swap_remove(at));
    drop(opens);
    drop(gone);
}

/// Count `now` pages of an object as reclaimable, where it had `before`.
pub(super) fn count(before: &AtomicUsize, now: usize) {
    UNNEEDED.fetch_add(now, Ordering::AcqRel);
    UNNEEDED.fetch_sub(before.swap(now, Ordering::AcqRel), Ordering::AcqRel);
}

/// Free up to `target` pages of objects that a program marked DONTNEED and
/// nothing uses (`i915_gem_shrink` over `mm.purge_list`), and say how many. A
/// long object can take several calls; it has lost its contents with the first.
/// Allocates nothing. Call it with no lock held.
// LINUX-GAP: i915_gem_shrink also unbinds idle objects that are still needed,
// whose pages then go to swap. A swap slot here belongs to page-table entries of
// an address space (`narf_memory::swap`): nothing else can own one, and a `swapoff`
// would not find it, so tmpfs has no swap either. This is Linux without swap
// (`can_release_pages`).
pub(super) fn shrink(target: usize) -> usize {
    let mut freed = 0;
    let mut at = 0;
    while freed < target && UNNEEDED.load(Ordering::Acquire) != 0 {
        let Some(open) = OPENS.lock().get(at).map(TcbWeak::upgrade) else {
            break;
        };
        at += 1;
        // An open that went away meanwhile has emptied its table before, so this
        // reference is never the last to an object.
        if let Some(open) = open {
            freed += shrink_open(&open, target - freed);
        }
    }
    freed
}

/// [`shrink`] over the objects of one open.
pub(super) fn shrink_open(table: &HandleTable, target: usize) -> usize {
    /// Pages freed, and objects looked at, for one hold of the lock.
    const STEP: usize = 64;
    let mut freed = 0;
    let mut from = Some(0);
    while let Some(first) = from.filter(|_| freed < target) {
        let mut pages = [None; STEP];
        let room = STEP.min(target - freed);
        let (taken, next) = {
            // The reservation of an object is memory of the driver's domain, and
            // reclaim comes from any.
            let _instance =
                narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
            let handles = table.lock();
            let step = take_step(&handles, first, STEP, &mut pages[..room]);
            drop(handles);
            step
        };
        from = next;
        for frame in pages.into_iter().flatten() {
            free_frame(frame);
        }
        freed += taken;
    }
    let mut at = 0;
    while freed < target {
        let mut pages = [None; STEP];
        let room = STEP.min(target - freed);
        let taken = {
            let _instance =
                narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
            let handles = table.lock();
            let Some(object) = handles.closed.get(at).map(TcbWeak::upgrade) else {
                break;
            };
            let taken = object.as_ref().map_or(0, |object| {
                object.take_unneeded(GemObject::only_vms_hold(object), &mut pages[..room])
            });
            // The VM may have let go of the object, which then goes with this
            // reference: not under the lock.
            drop(handles);
            drop(object);
            taken
        };
        for frame in pages.into_iter().flatten() {
            free_frame(frame);
        }
        if taken == 0 {
            at += 1;
        }
        freed += taken;
    }
    freed
}

/// Look at up to `objects` objects from handle `first` on, and take pages of the
/// first that has some to give. Returns how many, and the handle to go on from.
fn take_step(
    handles: &Handles,
    first: u32,
    objects: usize,
    pages: &mut [Option<PhysFrame>],
) -> (usize, Option<u32>) {
    let mut next = None;
    for (&handle, object) in handles.objects.range(first..).take(objects) {
        // Whoever else holds the object, a mapping of the CPU or a call under way,
        // may know its pages. Nobody gets another reference without this lock but
        // from the mapping of a VM, and a job pins the object before it looks.
        let taken = object.take_unneeded(GemObject::only_vms_hold(object), pages);
        if taken != 0 {
            return (taken, Some(handle));
        }
        next = handle.checked_add(1);
    }
    (0, next)
}

impl GemObject {
    /// Take pages of a DONTNEED object that is `unused`, which purges it, or of
    /// one already purged. Returns how many.
    fn take_unneeded(&self, unused: bool, pages: &mut [Option<PhysFrame>]) -> usize {
        let purge = match self.purgeable.load(Ordering::Acquire) {
            1 if unused => true,
            2 => false,
            _ => return 0,
        };
        // As for a move: no job gets its fence or its pin on the object meanwhile.
        let _reservation = purge.then(|| super::RESERVATIONS.lock());
        if purge && !self.may_purge() {
            return 0;
        }
        let mut backing = self.backing.lock();
        if purge {
            // PURGED before the pages go: a WILLNEED at the same time must not
            // report contents that are no more.
            if backing.vram.is_some()
                || !backing.foreign.is_empty()
                || backing.frames.is_empty()
                || self
                    .purgeable
                    .compare_exchange(1, 2, Ordering::AcqRel, Ordering::Acquire)
                    .is_err()
            {
                return 0;
            }
        }
        let mut taken = 0;
        while taken < pages.len() {
            let Some(frame) = backing.frames.pop() else {
                break;
            };
            pages[taken] = Some(frame);
            taken += 1;
        }
        self.recount(&backing);
        taken
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use crate::intel_gpu_gem::GemState;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// The buffers of all opens together had 512 MiB or half of the RAM. Now an
    /// object is refused for its size only past what the machine has.
    fn smoke_system_objects_are_limited_by_memory_alone() -> TestResult {
        let total = narf_memory::frame::stats().total as u64;
        for kind in [PageKind::Charged, PageKind::WriteBack] {
            assert!(SystemPages::new(total * PAGE, kind).is_ok());
            assert_eq!(
                SystemPages::take((total + 1) * PAGE, kind).err(),
                Some(FsError::OutOfMemory)
            );
        }
        let gem = GemState::new();
        assert_eq!(
            gem.create((total + 1) * PAGE, |_, _| panic!("reported")),
            Err(FsError::OutOfMemory)
        );
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_gem",
        smoke_system_objects_are_limited_by_memory_alone
    );

    /// The pages come in batches, each page once and cleared, and are the
    /// object's from the first to the last.
    fn smoke_gathered_pages_make_an_object() -> TestResult {
        const PAGES: usize = BATCH + 3;
        let pages = narf_scheduler::block_on_spin(SystemPages::gather(
            PAGES as u64 * PAGE,
            PageKind::Charged,
        ))
        .unwrap();
        let gem = GemState::new();
        let handle = gem
            .create_from(pages, None, None, |_, size| {
                assert_eq!(size, PAGES as u64 * PAGE);
                Ok(())
            })
            .unwrap();
        let object = gem.object(handle).unwrap();
        let mut list = object.page_list().unwrap();
        assert_eq!(list.len(), PAGES);
        assert_eq!(object.pages().nth(BATCH), Some(list[BATCH]));
        assert_eq!(object.pages().skip(BATCH + 2).count(), 1);
        list.sort_unstable();
        list.dedup();
        assert_eq!(list.len(), PAGES);
        let mut bytes = [1; 8];
        object.read((BATCH as u64 + 2) * PAGE, &mut bytes).unwrap();
        assert_eq!(bytes, [0; 8]);
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_gem",
        smoke_gathered_pages_make_an_object
    );

    /// Reclaim takes at most what it asks for, from any open, and a purged object
    /// has no pages from the first one it loses.
    fn smoke_reclaim_purges_objects_of_any_open() -> TestResult {
        let (one, other) = (GemState::new(), GemState::new());
        let kept = one.create(4 * PAGE, |_, _| Ok(())).unwrap();
        let long = other.create(200 * PAGE, |_, _| Ok(())).unwrap();
        assert!(other.object(long).unwrap().madvise_purgeable(true));
        assert!(UNNEEDED.load(Ordering::Acquire) >= 200);
        assert_eq!(shrink_open(&one.handles, 200), 0);
        assert_eq!(shrink_open(&other.handles, 70), 70);
        let object = other.object(long).unwrap();
        assert!(object.is_purged());
        assert_eq!(object.pages().count(), 0);
        assert!(!object.madvise_purgeable(false));
        // The rest goes although somebody holds the object by now.
        assert_eq!(shrink_open(&other.handles, 1000), 130);
        assert_eq!(shrink_open(&other.handles, 1000), 0);
        assert_eq!(one.object(kept).unwrap().pages().count(), 4);
        // An open that has gone is not looked at again.
        drop(object);
        drop(other);
        assert!(one.object(kept).unwrap().madvise_purgeable(true));
        assert!(shrink(usize::MAX) >= 4);
        assert!(one.object(kept).unwrap().is_purged());
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_gem",
        smoke_reclaim_purges_objects_of_any_open
    );
}
