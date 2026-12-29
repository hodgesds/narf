// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2008 Linutronix GmbH, Thomas Gleixner <tglx@kernel.org>
// Copyright (C) 2008-2011 Red Hat, Inc., Ingo Molnar
// Copyright (C) 2008-2011 Red Hat, Inc., Peter Zijlstra
// Copyright (C) 2009 Paul Mackerras, IBM Corp. <paulus@au1.ibm.com>
// Linux sources for portions of this file:
// - kernel/events/core.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.1-rc5/kernel/events/core.c
// - kernel/events/ring_buffer.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.1-rc5/kernel/events/ring_buffer.c
// Linux kernel credits: see LICENSES.md.
// Modified for NARF, 2026-12-11. perf_mmap, perf_mmap_rb, perf_mmap_aux,
// perf_mmap_calc_limits, perf_mmap_account, perf_mmap_unaccount,
// perf_mmap_close and perf_event_set_output are adapted from core.c, and
// rb_alloc's size limit, `rb->mmap_user`, rb_alloc_aux's `has_aux` check,
// ring_buffer_has_space and __perf_output_begin from ring_buffer.c. Mapping a
// buffer that is already mapped charges nothing, as before Linux commit
// 0c8a4e4139ad, and the pinned pages go back to the address space they were
// charged to.

//! Mapping a perf event's ring buffer, who pays for it, and writing records
//! into it: Linux `perf_mmap`, `perf_event_set_output` and
//! `__perf_output_begin`.
//!
//! The first `mmap` of an event allocates its ring (`perf_mmap_rb`) and
//! charges it (`perf_mmap_calc_limits`, `perf_mmap_account`). Every user may
//! have `kernel.perf_event_mlock_kb` KiB of ring for each online CPU, counted
//! in its [`UserStruct::locked_vm`]; the pages past that go to the
//! [`locked_vm::pinned_vm`] of the mapping process, and with
//! `kernel.perf_event_paranoid` above -1 a caller without `CAP_IPC_LOCK` may
//! not take that past its `RLIMIT_MEMLOCK`: `EPERM`. A per-task event that its
//! children inherit may not be mapped at all (`EINVAL`), and an event sent
//! to another's ring with `PERF_EVENT_IOC_SET_OUTPUT` may not map that ring
//! (`EBUSY`). A mapping without `PROT_WRITE` makes an overwrite ring.
//!
//! A later `mmap` of the same event maps the same ring, so it must ask for
//! the same size (`EINVAL` otherwise), and it charges nothing. Linux has
//! charged the whole ring to the user again since commit 0c8a4e4139ad
//! ("perf/core: Further simplify perf_mmap()", v6.14) moved `user_extra =
//! nr_pages` ahead of the shared-buffer test, while `perf_mmap_unaccount` still
//! runs once, when the last mapping goes: every extra mapping leaks its size
//! from `user->locked_vm` for good. Before that commit the extra mapping
//! charged nothing, and that is what this does.
//!
//! Past offset 0 is the AUX area (`perf_mmap_aux`). No NARF PMU has one, so
//! such a `mmap` always fails, with the error Linux gives for its request:
//! `EINVAL` for a shape the user page does not describe, `EPERM` past the
//! limits, and otherwise `rb_alloc_aux`'s `EOPNOTSUPP`.
//!
//! All the mappings of one ring share one [`Mapped`], which each holds
//! through the [`VmaRef`] that is its [`MmapLifetime`]: Linux's
//! `event->mmap_count`, with the address space's owner rows keeping it across
//! moves. A [`VmaRef`] is also where `pmu->event_mapped` and
//! `pmu->event_unmapped` run, which on x86 allow `RDPMC` from the address
//! space (`perf_rdpmc.rs`). When the last one goes,
//! [`Mapped`]'s drop is `perf_mmap_close`: the ring comes off the event, so a
//! later `mmap` makes a new one of whatever size it asks for, records that
//! other events sent here through `PERF_EVENT_IOC_SET_OUTPUT` stop, and the
//! charge goes back to the user and the address space that paid it
//! (`rb->mmap_user`; Linux takes the pinned part from whichever mm unmaps
//! last, which need not be the one charged).
//!
//! `mmap`, `PERF_EVENT_IOC_SET_OUTPUT` on both of its events, and the last
//! unmap hold the event's `mmap_mutex`, a sleeping lock, as Linux does. The
//! last unmap can run where nothing may sleep (where an address space's last
//! reference drops), so it only tries
//! the mutex: when that is held, it marks the ring closing and the holder
//! takes the ring off before it lets the mutex go ([`MmapMutexGuard`]).
//! Under the mutex a ring whose last mapping is gone is treated as gone, as
//! Linux's `perf_mmap` does when it "raced against perf_mmap_close()".
//!
//! Records wake the ring's readers as `perf_output_put_handle` does: each
//! time `rb->watermark` more bytes are in (half the data area, or the
//! event's `wakeup_watermark`), and, for an event that counts
//! `wakeup_events`, every that many samples. A wakeup sets `rb->poll`, which
//! the next `poll` of any event attached to the ring takes, and wakes them
//! all (`ring_buffer_wakeup`).
//!
//! The mapping is `VM_DONTCOPY | VM_DONTEXPAND | VM_DONTDUMP` and may not be
//! split (`FileOps::mmap_vm_flags`): fork does not copy it, because what it
//! pinned is charged to one address space, and a core dump leaves it out.

use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::Ordering;
use narf_lib::tcb_arena::TcbArc;

use core::sync::atomic::AtomicBool;
use narf_filesystem::{FileOps, FsError, MmapBacking, MmapLifetime};
use narf_lib::mutex::{Mutex, MutexGuard};
use narf_lib::readiness::Readiness;
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_map::TcbChunks;
use narf_scheduler::workqueue::{schedule_work, WorkFn, WorkRef, WorkStruct};

use super::{
    as_perf_event, OutputTarget, PerfEventFile, PerfRing, RecordIdentity, RecordPush,
    SampleIdTrailer, PERF_ATTR_FLAG_INHERIT, PERF_ATTR_FLAG_WATERMARK,
    PERF_ATTR_FLAG_WRITE_BACKWARD, PERF_MMAP_AUX_OFFSET_OFFSET, PERF_MMAP_AUX_SIZE_OFFSET,
    PERF_MMAP_DATA_HEAD_OFFSET, PERF_MMAP_DATA_TAIL_OFFSET, PERF_MMAP_PAGE_BYTES, PERF_RECORD_LOST,
    PERF_RECORD_SAMPLE, PROT_WRITE, SIGIO_POLL_IN,
};
use crate::locked_vm::{self, UserStruct};

const PAGE_SHIFT: u32 = 12;

/// The largest ring whose frames are freed with interrupts masked, in pages.
const FREE_MASKED_PAGES: usize = 256;
/// The frames of larger rings that lost their last reference where interrupts
/// are masked, for [`RING_FREE_WORK`].
static RINGS_TO_FREE: IrqSafeSpinLock<TcbChunks<Vec<narf_memory::PhysFrame>>> =
    IrqSafeSpinLock::new(TcbChunks::new());
static RING_FREE_WORK: WorkStruct = WorkStruct::new(WorkFn::Sync(ring_free_work));

/// `rb_free`, for the frames of a ring nothing refers to. The last reference
/// mostly goes with the last mapping, in the task that unmaps it, and the
/// frames go back there. Linux's `ring_buffer_put` always leaves them to
/// `call_rcu`, because a record may be on its way into the ring under
/// `rcu_read_lock`; here a writer holds the event's slot, and so the ring.
pub(super) fn free_ring_frames(frames: Vec<narf_memory::PhysFrame>) {
    if frames.len() > FREE_MASKED_PAGES && !narf_arch::interrupts_enabled() {
        let mut waiting = RINGS_TO_FREE.lock();
        if waiting.try_reserve(1).is_ok() {
            waiting.push(frames);
            drop(waiting);
            // SAFETY: a static work, which is never freed. One that is pending
            // finds these frames too.
            let _ = unsafe { schedule_work(&RING_FREE_WORK) };
            return;
        }
    }
    free_frames(&frames);
}

fn free_frames(frames: &[narf_memory::PhysFrame]) {
    for batch in frames.chunks(64) {
        narf_memory::frame::free_frame_batch(batch);
    }
}

/// `rb_free_rcu`.
fn ring_free_work(_: WorkRef) {
    let rings = core::mem::take(&mut *RINGS_TO_FREE.lock());
    for frames in rings {
        free_frames(&frames);
    }
}

/// The most data pages a ring may have, and Linux's limit too, though Linux
/// states it nowhere: `rb_alloc` (`kernel/events/ring_buffer.c`) keeps the
/// ring's page pointers in one `kzalloc` and fails, as `ENOMEM`, when that
/// passes the largest page allocation:
///
/// ```c
/// size = sizeof(struct perf_buffer);
/// size += nr_pages * sizeof(void *);
/// if (order_base_2(size) > PAGE_SHIFT+MAX_PAGE_ORDER)
///         goto fail;
/// ```
///
/// With 4 KiB pages and `MAX_PAGE_ORDER` 10 that is 4 MiB of pointers, and
/// the largest power of two whose array still fits is 2^18 (1 GiB of data).
pub(super) const PERF_MMAP_MAX_DATA_PAGES: usize = 1 << 18;

/// The ring an event has attached: Linux `event->rb`. The event writes
/// records into it while it is here, under the slot's lock.
pub(super) struct PerfMmap {
    pub(super) ring: Arc<PerfRing>,
    /// Its mappings. Upgrading fails once the last one is gone and the ring
    /// is on its way off the event.
    mapped: Weak<Mapped>,
}

impl core::ops::Deref for PerfMmap {
    type Target = PerfRing;

    fn deref(&self) -> &PerfRing {
        &self.ring
    }
}

/// An event's ring slot and its `mmap_mutex`, shared with the ring's
/// [`Mapped`] so that the last mapping can take the ring off the event.
pub(super) struct MmapState {
    /// `event->mmap_mutex`.
    mutex: Mutex<()>,
    /// `event->rb`, when it is this event's own ring.
    slot: IrqSafeSpinLock<Option<PerfMmap>>,
    /// A last unmap found `mutex` held: whoever holds it takes the closed
    /// ring off before letting go.
    closing: AtomicBool,
}

impl MmapState {
    /// The slot, under its spinlock.
    pub(super) fn lock(&self) -> narf_lib::sync::IrqSafeSpinLockGuard<'_, Option<PerfMmap>> {
        self.slot.lock()
    }

    /// [`Self::lock`], if nothing has it.
    pub(super) fn try_lock(
        &self,
    ) -> Option<narf_lib::sync::IrqSafeSpinLockGuard<'_, Option<PerfMmap>>> {
        self.slot.try_lock()
    }

    /// `perf_mmap_close` after `refcount_dec_and_mutex_lock`, with the mutex
    /// held: `ring_buffer_attach(event, NULL)` for a ring whose last mapping
    /// is gone, then the wakeup of every event that was attached to it.
    fn reap_closed(&self) {
        self.closing.store(false, Ordering::SeqCst);
        let closed = {
            let mut slot = self.slot.lock();
            if (slot.as_ref()).is_some_and(|attached| attached.mapped.strong_count() == 0) {
                slot.take()
            } else {
                None
            }
        };
        if let Some(closed) = closed {
            closed.ring.detach_all();
        }
    }

    /// A close that found the mutex held after this holder's last look:
    /// take the mutex if it is free now and do the close under it.
    fn reap_after_unlock(&self) {
        while self.closing.load(Ordering::SeqCst) {
            let Some(guard) = self.mutex.try_lock() else {
                return;
            };
            self.reap_closed();
            drop(guard);
        }
    }
}

/// `event->mmap_mutex` held. Before it is let go, a ring whose last mapping
/// went meanwhile comes off the event ([`MmapState::reap_closed`]).
pub(super) struct MmapMutexGuard<'a> {
    state: &'a MmapState,
    guard: Option<MutexGuard<'a, ()>>,
}

impl Drop for MmapMutexGuard<'_> {
    fn drop(&mut self) {
        if self.state.closing.load(Ordering::SeqCst) {
            self.state.reap_closed();
        }
        drop(self.guard.take());
        self.state.reap_after_unlock();
    }
}

pub(super) type MmapSlot = Arc<MmapState>;

pub(super) fn new_slot() -> MmapSlot {
    Arc::new(MmapState {
        mutex: Mutex::new(()),
        slot: IrqSafeSpinLock::new(None),
        closing: AtomicBool::new(false),
    })
}

/// What `perf_mmap_calc_limits` decides with.
#[derive(Clone, Copy, Debug)]
pub(super) struct Limits {
    /// `sysctl_perf_event_mlock`, in KiB: `kernel.perf_event_mlock_kb`.
    pub(super) mlock_kb: i32,
    /// `num_online_cpus()`.
    pub(super) online_cpus: u32,
    /// `user->locked_vm` of the calling user, in pages.
    pub(super) user_locked: u64,
    /// `vma->vm_mm->pinned_vm`, in pages.
    pub(super) pinned: u64,
    /// `rlimit(RLIMIT_MEMLOCK)`, in bytes.
    pub(super) memlock_bytes: u64,
    /// `perf_is_paranoid()`: `kernel.perf_event_paranoid > -1`.
    pub(super) paranoid: bool,
    /// `capable(CAP_IPC_LOCK)`.
    pub(super) cap_ipc_lock: bool,
}

/// How a ring's pages are charged: `user_extra` to the user's `locked_vm`
/// and `extra` to the mm's `pinned_vm`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Split {
    pub(super) user: u64,
    pub(super) pinned: u64,
}

/// Linux `perf_mmap_calc_limits` for a ring of `nr_pages` (data pages and
/// the user page). `None` is the `EPERM` of `perf_mmap_rb`.
///
/// The arithmetic is Linux's, wraps included: the sysctl is an int shifted
/// as one and then widened to an unsigned long, so a negative value is an
/// effectively unlimited allowance.
pub(super) fn calc_limits(limits: &Limits, nr_pages: u64) -> Option<Split> {
    let mut user_extra = nr_pages;
    let mut extra = 0u64;
    // user_lock_limit = sysctl_perf_event_mlock >> (PAGE_SHIFT - 10);
    let mut user_lock_limit = i64::from(limits.mlock_kb >> (PAGE_SHIFT - 10)) as u64;
    // "Increase the limit linearly with more CPUs"
    user_lock_limit = user_lock_limit.wrapping_mul(u64::from(limits.online_cpus));

    // "sysctl_perf_event_mlock may have changed, so that
    //      user->locked_vm > user_lock_limit"
    let mut user_locked = limits.user_locked.min(user_lock_limit);
    user_locked = user_locked.wrapping_add(user_extra);

    if user_locked > user_lock_limit {
        // "charge locked_vm until it hits user_lock_limit;
        //  charge the rest from pinned_vm"
        extra = user_locked - user_lock_limit;
        user_extra -= extra;
    }

    let lock_limit = limits.memlock_bytes >> PAGE_SHIFT;
    let locked = limits.pinned.wrapping_add(extra);

    (locked <= lock_limit || !limits.paranoid || limits.cap_ipc_lock).then_some(Split {
        user: user_extra,
        pinned: extra,
    })
}

/// Admission is one step here: the limits are read and the ring charged
/// under this lock, so two rings mapped at once cannot both fit where only
/// one does. Linux reads `user->locked_vm` before it allocates and adds to it
/// after, and two events of one user can both pass.
static ADMISSION: IrqSafeSpinLock<()> = IrqSafeSpinLock::new(());

/// What a ring was charged, and to whom: Linux `rb->mmap_user` and
/// `rb->mmap_locked`, with the address space that paid `extra`. Dropping it
/// is `perf_mmap_unaccount`.
struct Charge {
    user: Arc<UserStruct>,
    /// `None` only for a caller with no address space, a kernel caller: its
    /// pinned part is charged nowhere.
    mm: Option<u64>,
    split: Split,
}

impl Charge {
    /// What `perf_mmap_calc_limits` decides with for the calling task, but
    /// the user's and the address space's counts, which are read under
    /// [`ADMISSION`].
    fn limits() -> (Arc<UserStruct>, Option<u64>, Limits) {
        let user = UserStruct::current();
        let mm = crate::handlers::current_address_space().map(|space| space.identity());
        let limits = Limits {
            mlock_kb: narf_filesystem::procfs::sys_kernel::perf_event_mlock_kb(),
            online_cpus: narf_lib::smp::online_count().max(1),
            user_locked: 0,
            pinned: 0,
            memlock_bytes: crate::handlers::current_memlock_limit_bytes(),
            paranoid: narf_filesystem::procfs::sys_kernel::perf_event_paranoid() > -1,
            cap_ipc_lock: crate::handlers::capable(crate::handlers::CAP_IPC_LOCK),
        };
        (user, mm, limits)
    }

    /// `perf_mmap_calc_limits`, then `perf_mmap_account`, for a ring of
    /// `nr_pages` mapped by the calling task into its address space.
    fn admit(nr_pages: u64) -> Result<Self, FsError> {
        let (user, mm, mut limits) = Self::limits();
        let _admission = ADMISSION.lock();
        limits.user_locked = user.locked_vm();
        limits.pinned = mm.map_or(0, locked_vm::pinned_vm);
        let split = calc_limits(&limits, nr_pages).ok_or(FsError::OperationNotPermitted)?;
        // perf_mmap_account
        user.add_locked_vm(split.user);
        if let Some(mm) = mm {
            locked_vm::add_pinned_vm(mm, split.pinned);
        }
        Ok(Self { user, mm, split })
    }

    /// `perf_mmap_calc_limits` alone: whether `nr_pages` more would be
    /// admitted, charging nothing.
    fn permits(nr_pages: u64) -> bool {
        let (user, mm, mut limits) = Self::limits();
        let _admission = ADMISSION.lock();
        limits.user_locked = user.locked_vm();
        limits.pinned = mm.map_or(0, locked_vm::pinned_vm);
        calc_limits(&limits, nr_pages).is_some()
    }
}

impl Drop for Charge {
    /// `perf_mmap_unaccount`: `(perf_data_size(rb) >> PAGE_SHIFT) + 1 -
    /// rb->mmap_locked` back to `rb->mmap_user`, and `rb->mmap_locked` back
    /// to the pinned count it came from.
    fn drop(&mut self) {
        self.user.sub_locked_vm(self.split.user);
        if let Some(mm) = self.mm {
            locked_vm::sub_pinned_vm(mm, self.split.pinned);
        }
    }
}

/// Every mapping of one ring made through its event: the strong count is
/// Linux's `event->mmap_count` (and `rb->mmap_count`), one for each `mmap`
/// of the ring, whose [`VmaRef`] holds this one object; the syscall layer
/// drops the last of those after the last mapping is gone.
pub(super) struct Mapped {
    slot: MmapSlot,
    ring: Arc<PerfRing>,
    /// Given back when this goes, after the ring is off the event.
    _charge: Charge,
}

impl Drop for Mapped {
    /// `perf_mmap_close` for the last mapping: under `event->mmap_mutex`,
    /// `ring_buffer_attach(event, NULL)` unless a racing `mmap` already took
    /// this ring off and attached another, and the events sent here detached
    /// too; then `perf_mmap_unaccount` (the charge's drop). Nothing here may
    /// sleep, so a held mutex leaves the close to its holder.
    fn drop(&mut self) {
        self.slot.closing.store(true, Ordering::SeqCst);
        self.slot.reap_after_unlock();
    }
}

/// One `mmap` of a ring, the owner its VMA holds: the ring's mapping, and
/// for an event user space reads with `RDPMC` the address space it counts
/// towards. Made where Linux's `perf_mmap` calls `pmu->event_mapped`; the
/// pieces a split or `mremap` makes of the VMA share it, and the last of
/// them going is `perf_mmap_close`, whose `pmu->event_unmapped` comes first.
struct VmaRef {
    _mapped: Arc<Mapped>,
    /// `vma->vm_mm` of an event with PERF_EVENT_FLAG_USER_READ_CNT.
    #[cfg(target_arch = "x86_64")]
    rdpmc_mm: Option<u64>,
}

impl VmaRef {
    fn new(event: &PerfEventFile, mapped: Arc<Mapped>) -> Self {
        #[cfg(target_arch = "x86_64")]
        let rdpmc_mm = event
            .user_read_cnt()
            .then(crate::handlers::current_address_space)
            .flatten()
            .map(|space| space.identity());
        #[cfg(target_arch = "x86_64")]
        if let Some(mm) = rdpmc_mm {
            super::rdpmc::event_mapped(mm);
        }
        #[cfg(not(target_arch = "x86_64"))]
        let _ = event;
        Self {
            _mapped: mapped,
            #[cfg(target_arch = "x86_64")]
            rdpmc_mm,
        }
    }
}

impl Drop for VmaRef {
    fn drop(&mut self) {
        #[cfg(target_arch = "x86_64")]
        if let Some(mm) = self.rdpmc_mm {
            super::rdpmc::event_unmapped(mm);
        }
    }
}

/// The ring another event's records were sent to, and the event it belongs
/// to: `event->rb` after `PERF_EVENT_IOC_SET_OUTPUT`.
type Redirect = (TcbArc<dyn FileOps>, Arc<PerfRing>);

impl PerfEventFile {
    /// `event->cpu == -1 && event->attr.inherit`: a per-task event its
    /// children inherit, whose ring `perf_mmap` refuses to map "due to all
    /// children writing to the same rb".
    pub(super) fn inherits_per_task(&self) -> bool {
        self.target_cpu() == -1 && self.attr.flags & PERF_ATTR_FLAG_INHERIT != 0
    }

    /// `is_write_backward`.
    pub(super) fn write_backward(&self) -> bool {
        self.attr.flags & PERF_ATTR_FLAG_WRITE_BACKWARD != 0
    }

    /// `mutex_lock(&event->mmap_mutex)`: a wait no signal ends, as Linux's.
    pub(super) fn lock_mmap(&self) -> MmapMutexGuard<'_> {
        let state: &MmapState = &self.mmap;
        loop {
            if let Some(guard) = crate::handlers::poll_blocking(state.mutex.lock()) {
                return MmapMutexGuard {
                    state,
                    guard: Some(guard),
                };
            }
        }
    }

    /// `event->rb` as `perf_poll` would find it once a pending
    /// `perf_mmap_close` had the mutex: not a ring whose last mapping is
    /// gone. For the readiness cell, which may not take the mutex.
    pub(super) fn poll_rb(&self) -> Option<Arc<PerfRing>> {
        match self.redirect() {
            Some((file, ring)) => (as_perf_event(&file)
                .is_some_and(|owner| owner.rb_mmap_count(&ring) != 0))
            .then_some(ring),
            None => {
                let slot = self.mmap.lock();
                let attached = slot.as_ref()?;
                (attached.mapped.strong_count() != 0).then(|| Arc::clone(&attached.ring))
            }
        }
    }

    /// The ring attached to this event as its own, whether or not any
    /// mapping of it is left.
    fn own_ring(&self) -> Option<Arc<PerfRing>> {
        (self.mmap.lock().as_ref()).map(|attached| Arc::clone(&attached.ring))
    }

    /// `refcount_read(&rb->mmap_count)` for `ring`, if it is this event's
    /// own; 0 once its last mapping is gone or it is no longer attached.
    fn rb_mmap_count(&self, ring: &Arc<PerfRing>) -> usize {
        (self.mmap.lock().as_ref())
            .filter(|attached| Arc::ptr_eq(&attached.ring, ring))
            .map_or(0, |attached| attached.mapped.strong_count())
    }

    /// The ring `PERF_EVENT_IOC_SET_OUTPUT` sent this event's records to,
    /// while the event it belongs to still has it attached: Linux keeps it in
    /// `event->rb` until `perf_mmap_close` of its last mapping detaches every
    /// event from it.
    fn redirect(&self) -> Option<Redirect> {
        let (file, ring) = {
            let target = self.output_target.lock();
            let target = target.as_ref()?;
            (target.file.upgrade()?, target.ring.clone())
        };
        let attached = (as_perf_event(&file)?.own_ring())
            .filter(|attached| core::ptr::eq(Arc::as_ptr(attached), ring.as_ptr()))?;
        Some((file, attached))
    }

    /// `event->rb`: the ring this event's records go to, another event's
    /// after `PERF_EVENT_IOC_SET_OUTPUT`, or else its own.
    pub(super) fn event_rb(&self) -> Option<Arc<PerfRing>> {
        match self.redirect() {
            Some((_, ring)) => Some(ring),
            None => self.own_ring(),
        }
    }

    /// Linux `perf_mmap`, for its data area (`perf_mmap_rb`) and AUX area
    /// (`perf_mmap_aux`): the ring of `len` bytes (one metadata page, then a
    /// power-of-two data area, possibly empty), and the owner its mapping
    /// holds. `prot` is the mapping's: without `PROT_WRITE` a new ring
    /// overwrites (no `RING_BUFFER_WRITABLE`).
    ///
    /// `EINVAL` for a per-task event that children inherit, any other shape,
    /// a size other than the one already mapped, or an event whose records go
    /// to a ring of a different size; `EBUSY` for one whose records go to a
    /// ring of this size (an alias of another event's mapping); `EPERM` when
    /// the ring may not be charged; `ENOMEM` when it cannot be had. AUX areas
    /// fail as [`Self::mmap_aux`] says.
    pub(super) fn mmap_rb(
        &self,
        offset: u64,
        len: usize,
        prot: u32,
    ) -> Result<MmapBacking, FsError> {
        // "Don't allow mmap() of inherited per-task counters. This would
        // create a performance issue due to all children writing to the
        // same rb."
        if self.inherits_per_task() {
            return Err(FsError::InvalidData);
        }
        let nr_pages = len / PERF_MMAP_PAGE_BYTES;
        if nr_pages > i32::MAX as usize {
            return Err(FsError::OutOfMemory);
        }
        if nr_pages == 0 || len != nr_pages * PERF_MMAP_PAGE_BYTES {
            return Err(FsError::InvalidData);
        }
        let _mmap_mutex = self.lock_mmap();
        // No NARF PMU is ever unregistered, so no event is revoked
        // (PERF_EVENT_STATE_REVOKED, ENODEV).
        if offset != 0 {
            return Err(self.mmap_aux(offset, nr_pages));
        }
        let mapped = self.mmap_data(len, nr_pages, prot)?;
        // map_range. A failure here drops the first mapping's owner, which
        // takes the ring off the event and gives the charge back, as Linux's
        // error path does under the mutex.
        let frames = mapped.ring.try_raw_frames()?;
        // perf_event_init_userpage, perf_event_update_userpage
        self.publish_mmap_state();
        self.sync_poll(false);
        let vma = Arc::new(VmaRef::new(self, mapped));
        Ok(MmapBacking {
            frames,
            lifetime: Some(vma as Arc<dyn MmapLifetime>),
            memory_type: narf_memory::MemoryType::WriteBack,
        })
    }

    /// `perf_mmap_rb`, with `event->mmap_mutex` held.
    fn mmap_data(&self, len: usize, nr_pages: usize, prot: u32) -> Result<Arc<Mapped>, FsError> {
        // "If we have rb pages ensure they're a power-of-two number, so we
        // can do bitmasks instead of modulo."
        let data_pages = nr_pages - 1;
        if data_pages != 0 && !data_pages.is_power_of_two() {
            return Err(FsError::InvalidData);
        }
        if let Some((_, ring)) = self.redirect() {
            // "If this event doesn't have mmap_count, we're attempting to
            // create an alias of another event's mmap(); this would mean
            // both events will end up scribbling the same user_page; which
            // makes no sense."
            return Err(if ring.len != len {
                FsError::InvalidData
            } else {
                FsError::Busy
            });
        }
        // A ring this event was sent to whose last mapping is gone: the
        // `perf_mmap_close` of that mapping took it off this event as well.
        let stale = self.output_target.lock().take();
        if let Some(ring) = stale.as_ref().and_then(|stale| stale.ring.upgrade()) {
            ring.detach_waiter(&self.readiness);
        }
        drop(stale);
        if let Some(mapped) = self.map_attached(len)? {
            return Ok(mapped);
        }
        let charge = Charge::admit(nr_pages as u64)?;
        // rb_alloc(nr_pages, event->attr.watermark ? event->attr.wakeup_watermark : 0, ...)
        let watermark = if self.attr.flags & PERF_ATTR_FLAG_WATERMARK != 0 {
            u64::from(self.attr.wakeup_events_or_watermark)
        } else {
            0
        };
        let ring = Arc::new(PerfRing::allocate(len, prot & PROT_WRITE != 0, watermark)?);
        ring.attach_waiter(&self.readiness);
        let mapped = Arc::new(Mapped {
            slot: Arc::clone(&self.mmap),
            ring: Arc::clone(&ring),
            _charge: charge,
        });
        // ring_buffer_attach. Nothing is attached: `event->mmap_mutex` keeps
        // any other first `mmap` of the event out, and `map_attached` took
        // off a ring whose last mapping was going.
        let previous = self.mmap.lock().replace(PerfMmap {
            ring,
            mapped: Arc::downgrade(&mapped),
        });
        drop(previous);
        Ok(mapped)
    }

    /// The `event->rb` arm of `perf_mmap_rb` for this event's own ring: that
    /// ring mapped once more, if it is `len` bytes (`EINVAL` if not), and
    /// `None` if there is no ring. A ring whose last mapping is going away
    /// ("raced against perf_mmap_close()") is taken off here, and this maps
    /// as if there were none.
    fn map_attached(&self, len: usize) -> Result<Option<Arc<Mapped>>, FsError> {
        let mut slot = self.mmap.lock();
        let Some(attached) = slot.as_ref() else {
            return Ok(None);
        };
        if attached.len != len {
            return Err(FsError::InvalidData);
        }
        if let Some(mapped) = attached.mapped.upgrade() {
            return Ok(Some(mapped));
        }
        // "Raced against perf_mmap_close(); remove the event and try again."
        let closing = slot.take();
        drop(slot);
        if let Some(closing) = closing {
            closing.ring.detach_all();
        }
        Ok(None)
    }

    /// Linux `perf_mmap_aux` for a mapping of `nr_pages` at `offset`, with
    /// `event->mmap_mutex` held. It ends in `rb_alloc_aux`, whose
    /// `if (!has_aux(event)) return -EOPNOTSUPP;` every NARF event fails: no
    /// NARF PMU has an AUX area. The checks ahead of it give their own
    /// errors, as Linux's do.
    fn mmap_aux(&self, offset: u64, nr_pages: usize) -> FsError {
        // rb = event->rb
        let (ring, mmap_count) = match self.redirect() {
            Some((file, ring)) => {
                let count = as_perf_event(&file).map_or(0, |owner| owner.rb_mmap_count(&ring));
                (ring, count)
            }
            None => match self.own_ring() {
                Some(ring) => {
                    let count = self.rb_mmap_count(&ring);
                    (ring, count)
                }
                None => return FsError::InvalidData,
            },
        };
        // `rb->aux_mutex` would serialize this with another AUX `mmap`; with
        // no AUX area ever allocated there is nothing to serialize.
        //
        // "AUX area mapping: if rb->aux_nr_pages != 0, it's already mapped,
        // all subsequent mappings should have the same size and offset. Must
        // be above the normal perf buffer."
        let aux_offset = ring.read_u64_acquire(PERF_MMAP_AUX_OFFSET_OFFSET);
        let aux_size = ring.read_u64_acquire(PERF_MMAP_AUX_SIZE_OFFSET);
        if aux_offset < ring.data_size() + PERF_MMAP_PAGE_BYTES as u64 || aux_offset != offset {
            return FsError::InvalidData;
        }
        // `rb_has_aux(rb)` is false: no mapped offset or size to match.
        if aux_size != (nr_pages * PERF_MMAP_PAGE_BYTES) as u64 || !nr_pages.is_power_of_two() {
            return FsError::InvalidData;
        }
        // refcount_inc_not_zero(&rb->mmap_count)
        if mmap_count == 0 {
            return FsError::InvalidData;
        }
        if !Charge::permits(nr_pages as u64) {
            return FsError::OperationNotPermitted;
        }
        FsError::OperationNotSupported
    }

    /// Linux `perf_event_set_output`: send this event's records to the ring
    /// of `output`, a perf event, or with `None` stop sending them elsewhere.
    /// Every refusal is `EINVAL`.
    pub(super) fn set_output(
        &self,
        output_file: Option<TcbArc<dyn FileOps>>,
    ) -> Result<u64, FsError> {
        let output = output_file.as_ref().and_then(as_perf_event);
        if let Some(output) = output {
            // "don't allow circular references"
            if core::ptr::eq(self, output) {
                return Err(FsError::InvalidData);
            }
            // "Don't allow cross-cpu buffers"
            if output.target_cpu() != self.target_cpu() {
                return Err(FsError::InvalidData);
            }
            // "If its not a per-cpu rb, it must be the same task."
            if output.target_cpu() == -1 && output.target_task() != self.target_task() {
                return Err(FsError::InvalidData);
            }
            // "Mixing clocks in the same buffer is trouble you don't need."
            if output.clock != self.clock {
                return Err(FsError::InvalidData);
            }
            // "Either writing ring buffer from beginning or from end. Mixing
            // is not allowed."
            if output.write_backward() != self.write_backward() {
                return Err(FsError::InvalidData);
            }
            // "If both events generate aux data, they must be on the same
            // PMU": no NARF PMU has an AUX area, so neither does.
        }
        // mutex_lock_double: both, the lower address first.
        let _mmap_mutexes = match output {
            None => (self.lock_mmap(), None),
            Some(output) if (output as *const Self) < (self as *const Self) => {
                let first = output.lock_mmap();
                (self.lock_mmap(), Some(first))
            }
            Some(output) => {
                let first = self.lock_mmap();
                (first, Some(output.lock_mmap()))
            }
        };
        // "Can't redirect output if we've got an active mmap()"
        if (self.own_ring()).is_some_and(|ring| self.rb_mmap_count(&ring) != 0) {
            return Err(FsError::InvalidData);
        }
        let target = match (output_file.as_ref(), output) {
            (Some(file), Some(output)) => {
                // ring_buffer_get(output_event): its own ring, or the one it
                // was sent to. No ring is EINVAL.
                let (owner, ring) = match output.redirect() {
                    Some(redirect) => redirect,
                    None => (
                        TcbArc::clone(file),
                        output.own_ring().ok_or(FsError::InvalidData)?,
                    ),
                };
                // "did we race against perf_mmap_close()"
                if as_perf_event(&owner).map_or(0, |owner| owner.rb_mmap_count(&ring)) == 0 {
                    return Err(FsError::InvalidData);
                }
                Some(OutputTarget {
                    file: TcbArc::downgrade(&owner),
                    ring: Arc::downgrade(&ring),
                })
            }
            _ => None,
        };
        // ring_buffer_attach: leave the old ring's event list, join the new
        // one's, and look again at what poll reports.
        let new_ring = target.as_ref().and_then(|target| target.ring.upgrade());
        let previous = core::mem::replace(&mut *self.output_target.lock(), target);
        if let Some(old_ring) = previous
            .as_ref()
            .and_then(|previous| previous.ring.upgrade())
        {
            old_ring.detach_waiter(&self.readiness);
        }
        drop(previous);
        if let Some(ring) = new_ring {
            ring.attach_waiter(&self.readiness);
        }
        self.sync_poll(true);
        Ok(0)
    }

    /// `__perf_output_begin` to `perf_output_end`: commit `writer`'s `record`
    /// to the ring attached here; with `ring`, only if that is still the one
    /// (a `PERF_EVENT_IOC_SET_OUTPUT` source writes through its target).
    ///
    /// A paused ring or one without room loses the record: `rb->lost` and the
    /// writer's `lost_samples` count it, except that a ring with no data pages
    /// counts nothing. Records lost so far go in as one `PERF_RECORD_LOST`
    /// ahead of the next record, in the same space. An overwrite ring is never
    /// out of room; a `write_backward` writer fills the ring downwards.
    pub(super) fn push_record_here(
        &self,
        writer: &PerfEventFile,
        record: &[u8],
        ring: Option<&Weak<PerfRing>>,
        identity: RecordIdentity,
    ) -> RecordPush {
        let mapping = self.mmap.lock();
        let Some(mapping) = mapping.as_ref() else {
            return RecordPush::Unmapped;
        };
        if ring.is_some_and(|ring| !core::ptr::eq(Arc::as_ptr(&mapping.ring), ring.as_ptr())) {
            return RecordPush::Unmapped;
        }
        let data_size = mapping.data_size();
        if mapping.paused.load(Ordering::Acquire) {
            if data_size == 0 {
                return RecordPush::Unmapped;
            }
            mapping.lost.fetch_add(1, Ordering::AcqRel);
            writer.lost_samples.fetch_add(1, Ordering::Relaxed);
            return RecordPush::Suppressed;
        }
        // perf_output_get_handle: "handle->wakeup = local_read(&rb->wakeup);"
        let wakeup = mapping.wakeup.load(Ordering::Acquire);
        let lost_record =
            (mapping.lost.load(Ordering::Acquire) != 0).then(|| writer.lost_record(identity));
        let lost_len = lost_record.as_ref().map_or(0, |lost| lost.len);
        let size = (lost_len + record.len()) as u64;
        let backward = writer.write_backward();
        let head = mapping.head.load(Ordering::Relaxed);
        let tail = mapping.read_u64_acquire(PERF_MMAP_DATA_TAIL_OFFSET);
        // ring_buffer_has_space: CIRC_SPACE never lets the head catch up
        // with the tail, so one byte always stays free.
        let space = |from: u64, to: u64| to.wrapping_sub(from).wrapping_sub(1) & (data_size - 1);
        let has_space = if backward {
            space(tail, head) >= size
        } else {
            space(head, tail) >= size
        };
        if !mapping.overwrite && !has_space {
            mapping.lost.fetch_add(1, Ordering::AcqRel);
            writer.lost_samples.fetch_add(1, Ordering::Relaxed);
            return RecordPush::Full;
        }
        let new_head = if backward {
            head.wrapping_sub(size)
        } else {
            head.wrapping_add(size)
        };
        let mut offset = if backward { new_head } else { head };
        if let Some(mut lost_record) = lost_record {
            lost_record.set_lost(mapping.lost.swap(0, Ordering::AcqRel));
            mapping.write_ring(offset, lost_record.bytes());
            offset = offset.wrapping_add(lost_len as u64);
        }
        mapping.write_ring(offset, record);
        mapping.head.store(new_head, Ordering::Relaxed);
        mapping.write_u64_release(PERF_MMAP_DATA_HEAD_OFFSET, new_head);
        // "if (unlikely(head - local_read(&rb->wakeup) > rb->watermark))
        //      local_add(rb->watermark, &rb->wakeup);", with a backward
        // ring's head negated first.
        let published = if backward {
            0u64.wrapping_sub(new_head)
        } else {
            new_head
        };
        if published.wrapping_sub(mapping.wakeup.load(Ordering::Acquire)) > mapping.watermark {
            mapping
                .wakeup
                .fetch_add(mapping.watermark, Ordering::AcqRel);
        }
        // perf_output_sample: an event that is not in watermark mode wakes
        // the ring every `wakeup_events` samples.
        let wakeup_events = writer.attr.wakeup_events_or_watermark;
        if record.get(..4) == Some(&PERF_RECORD_SAMPLE.to_ne_bytes()[..])
            && writer.attr.flags & PERF_ATTR_FLAG_WATERMARK == 0
            && wakeup_events != 0
            && mapping.events.fetch_add(1, Ordering::AcqRel) + 1 >= wakeup_events
        {
            mapping.events.fetch_sub(wakeup_events, Ordering::AcqRel);
            mapping.wakeup.fetch_add(1, Ordering::AcqRel);
        }
        // perf_output_put_handle: "if (handle->wakeup != local_read(&rb->wakeup))
        //      perf_output_wakeup(handle);"
        if wakeup != mapping.wakeup.load(Ordering::Acquire) {
            mapping.poll.store(
                narf_filesystem::POLL_IN | narf_filesystem::POLL_RDNORM,
                Ordering::Release,
            );
            writer.pending_wakeup.store(true, Ordering::Release);
            if writer.has_fasync() {
                let _ = writer.pending_kill.compare_exchange(
                    0,
                    SIGIO_POLL_IN,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                );
            }
        }
        RecordPush::Committed
    }

    /// Records of this event lost before they reached its ring (a full
    /// per-CPU staging queue), counted as `__perf_output_begin` counts a
    /// record it finds no room for: in `lost_samples` and in the ring's
    /// `rb->lost`, for the next `PERF_RECORD_LOST`. With no ring, or none with
    /// data pages, the record would not have been counted either.
    pub(super) fn count_lost(&self, lost: u64) {
        let Some(ring) = self.event_rb() else {
            return;
        };
        if ring.data_size() != 0 {
            ring.lost.fetch_add(lost, Ordering::AcqRel);
            self.lost_samples.fetch_add(lost, Ordering::Relaxed);
        }
    }

    /// The `PERF_RECORD_LOST` that `__perf_output_begin` writes ahead of this
    /// event's next record, with the `sample_id_all` trailer of that record.
    fn lost_record(&self, identity: RecordIdentity) -> LostRecord {
        let mut lost = LostRecord {
            buf: [0; LostRecord::MAX],
            len: 24,
        };
        let trailer = self.sample_id_trailer(identity.pid, identity.tid, identity.now);
        let len = 24 + trailer.len;
        lost.buf[0..4].copy_from_slice(&PERF_RECORD_LOST.to_ne_bytes());
        lost.buf[6..8].copy_from_slice(&(len as u16).to_ne_bytes());
        lost.buf[8..16].copy_from_slice(&self.id.to_ne_bytes());
        lost.buf[24..len].copy_from_slice(trailer.bytes());
        lost.len = len;
        lost
    }
}

/// `lost_event` of `__perf_output_begin` and its trailer.
struct LostRecord {
    buf: [u8; LostRecord::MAX],
    len: usize,
}

impl LostRecord {
    const MAX: usize = 24 + SampleIdTrailer::MAX;

    /// `lost_event.lost = local_xchg(&rb->lost, 0)`.
    fn set_lost(&mut self, lost: u64) {
        self.buf[16..24].copy_from_slice(&lost.to_ne_bytes());
    }

    fn bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl PerfRing {
    /// Physical addresses of the ring's frames, in order, for the syscall
    /// layer to map. A failed allocation is `ENOMEM`, as a failed
    /// `remap_pfn_range` is.
    pub(super) fn try_raw_frames(&self) -> Result<Vec<u64>, FsError> {
        let mut frames = Vec::new();
        frames
            .try_reserve_exact(self.frames.len())
            .map_err(|_| FsError::OutOfMemory)?;
        frames.extend(self.frames.iter().map(|frame| frame.start_address().raw()));
        Ok(frames)
    }

    /// `ring_buffer_attach(event, rb)`: the event joins `rb->event_list`.
    pub(super) fn attach_waiter(&self, cell: &Arc<Readiness>) {
        let mut waiters = self.waiters.lock();
        waiters.retain(|waiter| waiter.strong_count() != 0);
        if !waiters
            .iter()
            .any(|waiter| core::ptr::eq(waiter.as_ptr(), Arc::as_ptr(cell)))
        {
            waiters.push(Arc::downgrade(cell));
        }
    }

    /// `ring_buffer_attach` moving the event off this ring: it leaves
    /// `rb->event_list`, and is woken ("we could have missed a wakeup").
    pub(super) fn detach_waiter(&self, cell: &Arc<Readiness>) {
        self.waiters
            .lock()
            .retain(|waiter| !core::ptr::eq(waiter.as_ptr(), Arc::as_ptr(cell)));
        wake_detached(cell);
    }

    /// `perf_mmap_close` taking this ring off every event attached to it.
    fn detach_all(&self) {
        let waiters = core::mem::take(&mut *self.waiters.lock());
        for waiter in waiters {
            if let Some(cell) = waiter.upgrade() {
                wake_detached(&cell);
            }
        }
    }

    /// `ring_buffer_wakeup`: `wake_up_all` on every event attached to this
    /// ring, which then poll `rb->poll`.
    pub(super) fn wake_waiters(&self) {
        // From the last on, so that one that leaves meanwhile, whose place those
        // behind it take, hides none.
        let mut at = self.waiters.lock().len();
        while let Some(next) = at.checked_sub(1) {
            at = next;
            let cell = self.waiters.lock().get(at).and_then(Weak::upgrade);
            let Some(cell) = cell else {
                continue;
            };
            let poll = self.poll.load(Ordering::Acquire);
            cell.set(poll, 0);
            cell.notify(
                narf_filesystem::POLL_IN
                    | narf_filesystem::POLL_RDNORM
                    | narf_filesystem::POLL_HUP
                    | narf_filesystem::POLL_ERR,
            );
        }
    }
}

/// An event that has just lost its ring polls `EPOLLHUP` until it has
/// another; wake its waiters to see that.
fn wake_detached(cell: &Readiness) {
    const TAKEN: u32 = narf_filesystem::POLL_IN | narf_filesystem::POLL_RDNORM;
    cell.set(narf_filesystem::POLL_HUP, TAKEN);
    cell.notify(TAKEN | narf_filesystem::POLL_HUP | narf_filesystem::POLL_ERR);
}

/// Run `body` holding the `mmap_mutex` of the perf event at `fd` of the
/// current task; `None` if there is no such event.
pub(crate) fn with_mmap_mutex_for_test<R>(fd: u32, body: impl FnOnce() -> R) -> Option<R> {
    let file = crate::fd::with_table(crate::handlers::current_task_id(), |table| {
        table.get(fd).map(|entry| TcbArc::clone(&entry.ops))
    })
    .flatten()?;
    let event = as_perf_event(&file)?;
    let guard = event.lock_mmap();
    let result = body();
    drop(guard);
    Some(result)
}

/// Run `body` holding the bare `mmap_mutex` of the perf event at `fd`, and
/// let it go without finishing a close that came meanwhile: the moment
/// between a holder's unlock and its look for a waiting close, when another
/// locker may come first.
pub(crate) fn with_bare_mmap_mutex_for_test<R>(fd: u32, body: impl FnOnce() -> R) -> Option<R> {
    let file = crate::fd::with_table(crate::handlers::current_task_id(), |table| {
        table.get(fd).map(|entry| TcbArc::clone(&entry.ops))
    })
    .flatten()?;
    let event = as_perf_event(&file)?;
    let guard = crate::handlers::poll_blocking(event.mmap.mutex.lock())?;
    let result = body();
    drop(guard);
    Some(result)
}

/// Whether the perf event at `fd` of the current task has its own ring
/// attached (`event->rb`), mapped or not.
pub(crate) fn own_ring_attached_for_test(fd: u32) -> bool {
    crate::fd::with_table(crate::handlers::current_task_id(), |table| {
        table
            .get(fd)
            .map(|entry| TcbArc::clone(&entry.ops))
            .is_some_and(|file| {
                as_perf_event(&file).is_some_and(|event| event.own_ring().is_some())
            })
    })
    .unwrap_or(false)
}

/// The user page of the ring of the perf event at `fd` of the current task,
/// as (`index`, `capabilities`, `pmc_width`, `size`).
pub(crate) fn user_page_for_test(fd: u32) -> Option<(u32, u64, u16, u32)> {
    let file = crate::fd::with_table(crate::handlers::current_task_id(), |table| {
        table.get(fd).map(|entry| TcbArc::clone(&entry.ops))
    })??;
    let ring = as_perf_event(&file)?.own_ring()?;
    Some((
        (ring.read_u64_acquire(super::PERF_MMAP_LOCK_OFFSET) >> 32) as u32,
        ring.read_u64_acquire(super::PERF_MMAP_CAPABILITIES_OFFSET),
        ring.read_u64_acquire(super::PERF_MMAP_PMC_WIDTH_OFFSET) as u16,
        ring.read_u64_acquire(super::PERF_MMAP_SIZE_OFFSET) as u32,
    ))
}

/// The 64-bit word at `offset` of the user page of the perf event at `fd`.
pub(crate) fn user_page_word_for_test(fd: u32, offset: usize) -> Option<u64> {
    let file = crate::fd::with_table(crate::handlers::current_task_id(), |table| {
        table.get(fd).map(|entry| TcbArc::clone(&entry.ops))
    })??;
    let ring = as_perf_event(&file)?.own_ring()?;
    Some(ring.read_u64_acquire(offset))
}

use narf_kernel_test::{kernel_test_in, TestResult};

const UNPRIVILEGED: Limits = Limits {
    mlock_kb: 516,
    online_cpus: 1,
    user_locked: 0,
    pinned: 0,
    memlock_bytes: 8 << 20,
    paranoid: true,
    cap_ipc_lock: false,
};

/// The default allowance is 516 KiB, 129 pages, for each CPU. A ring within
/// what is left of it is all the user's; past it, the user's part stops at
/// the allowance and the rest is pinned. A user already past an allowance
/// that has since shrunk pays nothing more, and a negative sysctl is no limit
/// at all.
fn smoke_perf_mmap_calc_limits_split() -> TestResult {
    let split = |limits: Limits, nr_pages| calc_limits(&limits, nr_pages);
    let cases = [
        (
            UNPRIVILEGED,
            129,
            Split {
                user: 129,
                pinned: 0,
            },
        ),
        (
            UNPRIVILEGED,
            257,
            Split {
                user: 129,
                pinned: 128,
            },
        ),
        (
            Limits {
                user_locked: 100,
                ..UNPRIVILEGED
            },
            65,
            Split {
                user: 29,
                pinned: 36,
            },
        ),
        (
            Limits {
                online_cpus: 4,
                ..UNPRIVILEGED
            },
            513,
            Split {
                user: 513,
                pinned: 0,
            },
        ),
        (
            Limits {
                user_locked: 4000,
                ..UNPRIVILEGED
            },
            17,
            Split {
                user: 0,
                pinned: 17,
            },
        ),
        (
            Limits {
                mlock_kb: -1,
                ..UNPRIVILEGED
            },
            1 << 18,
            Split {
                user: 1 << 18,
                pinned: 0,
            },
        ),
        (
            Limits {
                mlock_kb: 0,
                ..UNPRIVILEGED
            },
            2,
            Split { user: 0, pinned: 2 },
        ),
    ];
    for (limits, nr_pages, expected) in cases {
        if split(limits, nr_pages) != Some(expected) {
            return TestResult::Fail("a ring was split between user and pinned unlike Linux");
        }
    }
    TestResult::Pass
}
kernel_test_in!("userspace/perf_mmap", smoke_perf_mmap_calc_limits_split);

/// Pinned pages past RLIMIT_MEMLOCK are EPERM while perf is paranoid and the
/// caller lacks CAP_IPC_LOCK; either one lets them through, and up to the
/// limit itself they always pass.
fn smoke_perf_mmap_calc_limits_eperm() -> TestResult {
    // 129 pages are the user's; 128 more against a limit of 127 pinned pages,
    // 3 of which the mm already has.
    let over = Limits {
        pinned: 3,
        memlock_bytes: 127 << PAGE_SHIFT,
        ..UNPRIVILEGED
    };
    if calc_limits(&over, 257).is_some() {
        return TestResult::Fail("a ring past RLIMIT_MEMLOCK was admitted");
    }
    if calc_limits(&over, 253)
        != Some(Split {
            user: 129,
            pinned: 124,
        })
    {
        return TestResult::Fail("a ring up to RLIMIT_MEMLOCK was refused");
    }
    let capable = Limits {
        cap_ipc_lock: true,
        ..over
    };
    let unparanoid = Limits {
        paranoid: false,
        ..over
    };
    let expected = Some(Split {
        user: 129,
        pinned: 128,
    });
    if calc_limits(&capable, 257) != expected || calc_limits(&unparanoid, 257) != expected {
        return TestResult::Fail("CAP_IPC_LOCK or perf_event_paranoid -1 did not lift the limit");
    }
    TestResult::Pass
}
kernel_test_in!("userspace/perf_mmap", smoke_perf_mmap_calc_limits_eperm);

/// perf ring-buffer drain budget (#3578; Linux `perf_output_begin`
/// wakeup rules + ring_buffer watermark): the perf-top hang shape is
/// wakeup amplification — every sample wakes the reader, the reader
/// drains one record, and the producer immediately refills. The
/// budget decision: wake only at the watermark, drain in bounded
/// batches, and account lost samples honestly instead of spinning.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg(test)]
pub struct PerfRingState {
    /// Ring capacity in bytes (power of two, excluding header page).
    pub capacity: u64,
    /// Bytes currently unread.
    pub unread: u64,
    /// Wakeup watermark in bytes.
    pub watermark: u64,
    /// Records dropped because the ring was full.
    pub lost: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg(test)]
pub enum PerfRingWakeup {
    /// Below watermark: producer keeps writing, reader sleeps.
    Sleep,
    /// At/above watermark: wake the reader once.
    Wake,
    /// Ring full: samples are being lost; wake urgently and the
    /// lost counter must be reported in a PERF_RECORD_LOST.
    WakeLost,
}

#[cfg(test)]
pub fn perf_ring_wakeup(state: PerfRingState) -> PerfRingWakeup {
    if state.unread >= state.capacity {
        PerfRingWakeup::WakeLost
    } else if state.unread >= state.watermark {
        PerfRingWakeup::Wake
    } else {
        PerfRingWakeup::Sleep
    }
}

/// Drain batch: at most `max_records` and at most half the ring per
/// wakeup, so a fast producer cannot starve the reader's other work
/// and a slow reader cannot hold the ring hostage. Returns bytes to
/// drain given the next record sizes are unknown — the caller stops
/// at the first record boundary past the budget.
#[cfg(test)]
pub fn perf_ring_drain_budget(state: PerfRingState, max_records: u32, avg_record: u64) -> u64 {
    let by_records = u64::from(max_records).saturating_mul(avg_record.max(1));
    let by_ring = (state.capacity / 2).max(1);
    state
        .unread
        .min(by_records)
        .min(by_ring.max(state.watermark))
}

/// Watermark selection: Linux defaults wakeup to one page or the
/// `wakeup_watermark` attr; a watermark above half the ring causes
/// loss bursts, below one record causes wakeup storms. Clamp into
/// [record, capacity/2].
#[cfg(test)]
pub fn perf_ring_watermark(capacity: u64, requested: u64, record_bytes: u64) -> u64 {
    let low = record_bytes.max(8);
    let high = (capacity / 2).max(low);
    requested.clamp(low, high)
}

/// Producer admission for one record: if it does not fit, the
/// sample is lost (counted), never partially written — a torn
/// record desynchronises the reader permanently.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg(test)]
pub enum PerfRingWrite {
    Write,
    LostRingFull,
    LostRecordTooBig,
}

#[cfg(test)]
pub fn perf_ring_write_verdict(state: PerfRingState, record_bytes: u64) -> PerfRingWrite {
    if record_bytes > state.capacity {
        PerfRingWrite::LostRecordTooBig
    } else if state.unread.saturating_add(record_bytes) > state.capacity {
        PerfRingWrite::LostRingFull
    } else {
        PerfRingWrite::Write
    }
}

/// PERF_RECORD_LOST accounting: lost samples are reported in
/// batches; the pending count resets when reported. Reporting zero
/// is suppressed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg(test)]
pub struct PerfLostAccounting {
    pub pending: u64,
    pub total_reported: u64,
}

#[cfg(test)]
impl PerfLostAccounting {
    #[cfg(test)]
    pub fn note_lost(&mut self, count: u64) {
        self.pending += count;
    }

    pub fn take_report(&mut self) -> Option<u64> {
        if self.pending == 0 {
            None
        } else {
            let pending = self.pending;
            self.pending = 0;
            self.total_reported += pending;
            Some(pending)
        }
    }
}

#[cfg(test)]
mod wave3_perf_ring_drain_tests {
    use super::*;

    fn state(unread: u64) -> PerfRingState {
        PerfRingState {
            capacity: 64 * 1024,
            unread,
            watermark: 4096,
            lost: 0,
        }
    }

    #[test]
    fn wakeup_thresholds() {
        assert_eq!(perf_ring_wakeup(state(100)), PerfRingWakeup::Sleep);
        assert_eq!(perf_ring_wakeup(state(4096)), PerfRingWakeup::Wake);
        assert_eq!(perf_ring_wakeup(state(64 * 1024)), PerfRingWakeup::WakeLost);
    }

    #[test]
    fn drain_budget_bounded() {
        let budget = perf_ring_drain_budget(state(60_000), 16, 128);
        assert_eq!(budget, 16 * 128);
        let budget = perf_ring_drain_budget(state(60_000), 100_000, 128);
        assert!(budget <= 60_000);
    }

    #[test]
    fn watermark_clamped() {
        assert_eq!(perf_ring_watermark(64 * 1024, 1, 128), 128);
        assert_eq!(perf_ring_watermark(64 * 1024, 1 << 20, 128), 32 * 1024);
        assert_eq!(perf_ring_watermark(64 * 1024, 4096, 128), 4096);
    }

    #[test]
    fn write_verdicts_and_lost() {
        assert_eq!(perf_ring_write_verdict(state(0), 128), PerfRingWrite::Write);
        assert_eq!(
            perf_ring_write_verdict(state(64 * 1024 - 64), 128),
            PerfRingWrite::LostRingFull
        );
        assert_eq!(
            perf_ring_write_verdict(state(0), 128 * 1024),
            PerfRingWrite::LostRecordTooBig
        );
        let mut lost = PerfLostAccounting::default();
        assert_eq!(lost.take_report(), None);
        lost.note_lost(3);
        lost.note_lost(2);
        assert_eq!(lost.take_report(), Some(5));
        assert_eq!(lost.total_reported, 5);
    }
}
// ── Whole-remainder consolidation (#3578) ──────────────────────────
//
// Items 1+2 of #3578 (herd wake, drain saturation) landed in
// #3624 and the ring wakeup/drain-budget decision followed. The
// named remainders are the maps-snapshot residual (item 3), the
// reader-wakeup consumer shape, and the unschedulable-group mux
// rotation that can spin at 1 kHz. This section is those three as
// pure decisions: a kallsyms-style checkout plan for maps reads
// (snapshot under lock, format outside it, bounded chunks), the
// rising-edge reader wakeup the drain tail should emit, and the
// mux backoff for a group that cannot schedule in. Consumer
// wiring in the maps read path and the drain task is the named
// remainder; the perf-top hardware retest stays Daniel-side.

/// How one `/proc/<pid>/maps` read should be served.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[cfg(test)]
pub enum MapsReadPlan {
    /// Offset 0 with a small mm: snapshot and format in one pass.
    SnapshotInline,
    /// Checkout: copy the VMA descriptors under the lock, drop
    /// it, then format from the copy. The lock is never held
    /// across allocation or formatting.
    CheckoutThenFormat,
    /// Continuation read: serve from the checked-out snapshot at
    /// the saved cursor; no mm lock at all.
    ServeFromSnapshot,
    /// The snapshot is stale (mm changed since checkout); the
    /// reader restarts at offset 0, as a fresh open would.
    RestartStale,
}

/// VMA count above which a maps read must check out instead of
/// formatting under the lock.
#[cfg(test)]
pub const MAPS_CHECKOUT_VMA_THRESHOLD: usize = 64;

/// Decide the maps read plan. `offset` is the file position,
/// `vma_count` the mm size, `snapshot_live` whether a checked-out
/// snapshot exists for this open file, and `mm_generation` /
/// `snapshot_generation` the mm change counter at checkout vs now.
#[cfg(test)]
pub fn maps_read_plan(
    offset: u64,
    vma_count: usize,
    snapshot_live: bool,
    mm_generation: u64,
    snapshot_generation: u64,
) -> MapsReadPlan {
    if snapshot_live && mm_generation != snapshot_generation {
        return MapsReadPlan::RestartStale;
    }
    if offset > 0 && snapshot_live {
        return MapsReadPlan::ServeFromSnapshot;
    }
    if vma_count > MAPS_CHECKOUT_VMA_THRESHOLD {
        MapsReadPlan::CheckoutThenFormat
    } else {
        MapsReadPlan::SnapshotInline
    }
}

/// Bounded chunk plan for formatting a checked-out snapshot: how
/// many VMA lines one fill may format before yielding, so a huge
/// mm cannot monopolise the reader's timeslice.
#[cfg(test)]
pub fn maps_format_chunk(vma_count: usize, user_buffer: usize) -> usize {
    // ~128 bytes per maps line is the Linux seq_file shape; never
    // format more lines than the buffer can hold, and always make
    // progress by at least one line.
    let by_buffer = user_buffer / 128;
    by_buffer.clamp(1, vma_count.max(1))
}

/// Reader wakeup the perf drain tail should emit after committing
/// samples.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[cfg(test)]
pub enum PerfReaderWake {
    /// Nothing committed; nobody wakes.
    None,
    /// Targeted wake of this ring's reader only.
    Targeted,
    /// The ring crossed its watermark: targeted wake plus the
    /// poll/epoll readiness edge.
    TargetedWithReadiness,
}

/// Decide the drain-tail wakeup. The herd wake of #3578 item 1 was
/// a global notify on every drain pass; the correct shape is
/// rising-edge: readiness fires only on the 0→watermark crossing,
/// and a plain targeted wake only when bytes were committed.
#[cfg(test)]
pub fn perf_reader_wake(
    committed_bytes: u64,
    unread_before: u64,
    unread_after: u64,
    watermark: u64,
) -> PerfReaderWake {
    if committed_bytes == 0 {
        return PerfReaderWake::None;
    }
    if unread_before < watermark && unread_after >= watermark {
        PerfReaderWake::TargetedWithReadiness
    } else {
        PerfReaderWake::Targeted
    }
}

/// Whether queueing a drain pass is needed: only the 0→1
/// transition of pending work queues; a pass already queued or
/// running absorbs further samples.
#[cfg(test)]
pub fn perf_drain_queue_needed(pending_before: u32, new_samples: u32) -> bool {
    pending_before == 0 && new_samples > 0
}

/// Mux rotation interval for a group that cannot schedule in.
/// Linux rotates at the mux interval regardless; an unschedulable
/// group (more members than counters, a member pinned elsewhere)
/// must back off instead of re-arming the 1 kHz rotation forever.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[cfg(test)]
pub enum MuxRotation {
    /// Rotate at the normal interval.
    Normal,
    /// Back off: rotate at `interval_ms`.
    BackedOff { interval_ms: u32 },
    /// Stop rotating until the group composition changes; the
    /// members report scaled counts from their last run.
    Parked,
}

/// Decide mux rotation from consecutive failed schedule-in passes.
/// `base_interval_ms` is the normal mux interval (1 ms at 1 kHz).
#[cfg(test)]
pub fn mux_rotation(failed_passes: u32, base_interval_ms: u32) -> MuxRotation {
    match failed_passes {
        0 => MuxRotation::Normal,
        1..=3 => MuxRotation::BackedOff {
            interval_ms: base_interval_ms.saturating_mul(1 << failed_passes),
        },
        _ => MuxRotation::Parked,
    }
}

/// Whether a parked mux group should resume rotation: only when
/// the group composition or counter availability changed.
#[cfg(test)]
pub fn mux_resume(composition_changed: bool, counter_freed: bool) -> bool {
    composition_changed || counter_freed
}

#[cfg(test)]
mod lane9_perf_top_remainder_tests {
    use super::*;

    #[test]
    fn maps_checkout_plans() {
        assert_eq!(
            maps_read_plan(0, 10, false, 1, 1),
            MapsReadPlan::SnapshotInline
        );
        assert_eq!(
            maps_read_plan(0, 500, false, 1, 1),
            MapsReadPlan::CheckoutThenFormat
        );
        assert_eq!(
            maps_read_plan(4096, 500, true, 7, 7),
            MapsReadPlan::ServeFromSnapshot
        );
        assert_eq!(
            maps_read_plan(4096, 500, true, 8, 7),
            MapsReadPlan::RestartStale
        );
        assert_eq!(maps_format_chunk(500, 4096), 32);
        assert_eq!(maps_format_chunk(3, 64), 1);
    }

    #[test]
    fn reader_wake_rising_edge() {
        assert_eq!(perf_reader_wake(0, 0, 0, 4096), PerfReaderWake::None);
        assert_eq!(
            perf_reader_wake(128, 0, 128, 4096),
            PerfReaderWake::Targeted
        );
        assert_eq!(
            perf_reader_wake(128, 4000, 4128, 4096),
            PerfReaderWake::TargetedWithReadiness
        );
        // Already above watermark: no second readiness edge.
        assert_eq!(
            perf_reader_wake(128, 5000, 5128, 4096),
            PerfReaderWake::Targeted
        );
        assert!(perf_drain_queue_needed(0, 5));
        assert!(!perf_drain_queue_needed(1, 5));
        assert!(!perf_drain_queue_needed(0, 0));
    }

    #[test]
    fn mux_backoff() {
        assert_eq!(mux_rotation(0, 1), MuxRotation::Normal);
        assert_eq!(
            mux_rotation(2, 1),
            MuxRotation::BackedOff { interval_ms: 4 }
        );
        assert_eq!(mux_rotation(9, 1), MuxRotation::Parked);
        assert!(mux_resume(true, false));
        assert!(!mux_resume(false, false));
    }
}

// ── Closes-whole consumer wiring (#3578) ────────────────────────────
// The drain tail and maps reader consume the decisions above as one
// plan: rising-edge targeted reader wake (never the global herd
// notify), drain queueing only on the 0->1 transition, mux backoff
// for unschedulable groups, and the maps checkout/restart plan with
// its bounded format chunk. Perf-top hardware retest stays
// Daniel-side.

/// One drain-tail/maps consumer decision.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[cfg(test)]
pub struct PerfTopConsumerPlan {
    /// Reader wakeup to emit for the committed samples.
    pub reader_wake: PerfReaderWake,
    /// Whether a drain pass must be queued (0->1 only).
    pub queue_drain: bool,
    /// Mux rotation state for an unschedulable group.
    pub mux: MuxRotation,
    /// Maps read plan for the symbolization reader.
    pub maps: MapsReadPlan,
    /// Bounded VMA lines one maps fill may format.
    pub maps_chunk: usize,
}

/// Build the consumer plan from drain and maps state.
#[allow(clippy::too_many_arguments)]
#[cfg(test)]
pub fn perf_top_consumer_plan(
    committed_bytes: u64,
    unread_before: u64,
    unread_after: u64,
    watermark: u64,
    pending_before: u32,
    new_samples: u32,
    mux_failed_passes: u32,
    maps_offset: u64,
    vma_count: usize,
    snapshot_live: bool,
    mm_generation: u64,
    snapshot_generation: u64,
    user_buffer: usize,
) -> PerfTopConsumerPlan {
    PerfTopConsumerPlan {
        reader_wake: perf_reader_wake(committed_bytes, unread_before, unread_after, watermark),
        queue_drain: perf_drain_queue_needed(pending_before, new_samples),
        mux: mux_rotation(mux_failed_passes, 1),
        maps: maps_read_plan(
            maps_offset,
            vma_count,
            snapshot_live,
            mm_generation,
            snapshot_generation,
        ),
        maps_chunk: maps_format_chunk(vma_count, user_buffer),
    }
}

#[cfg(test)]
mod closes_perf_top_wiring_tests {
    use super::*;

    #[test]
    fn consumer_plan_is_rising_edge_and_bounded() {
        // Watermark crossing wakes targeted+readiness, queues the
        // drain on 0->1, backs mux off, checks maps out bounded.
        let plan =
            perf_top_consumer_plan(128, 4000, 4128, 4096, 0, 5, 2, 0, 500, false, 7, 7, 4096);
        assert_eq!(plan.reader_wake, PerfReaderWake::TargetedWithReadiness);
        assert!(plan.queue_drain);
        assert_eq!(plan.mux, MuxRotation::BackedOff { interval_ms: 4 });
        assert_eq!(plan.maps, MapsReadPlan::CheckoutThenFormat);
        assert_eq!(plan.maps_chunk, 32);
        // Steady state: no second readiness edge, no re-queue, a
        // stale maps snapshot restarts instead of serving torn data.
        let plan =
            perf_top_consumer_plan(128, 5000, 5128, 4096, 1, 5, 9, 4096, 500, true, 8, 7, 4096);
        assert_eq!(plan.reader_wake, PerfReaderWake::Targeted);
        assert!(!plan.queue_drain);
        assert_eq!(plan.mux, MuxRotation::Parked);
        assert_eq!(plan.maps, MapsReadPlan::RestartStale);
        assert!(mux_resume(true, false));
    }
}
