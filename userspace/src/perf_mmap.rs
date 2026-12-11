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
//! All the mappings of one ring share one [`Mapped`], which they hold as
//! their [`MmapLifetime`]: Linux's `event->mmap_count`, with the address
//! space's owner rows keeping it across moves. When the last one goes,
//! [`Mapped`]'s drop is `perf_mmap_close`: the ring comes off the event, so a
//! later `mmap` makes a new one of whatever size it asks for, records that
//! other events sent here through `PERF_EVENT_IOC_SET_OUTPUT` stop, and the
//! charge goes back to the user and the address space that paid it
//! (`rb->mmap_user`; Linux takes the pinned part from whichever mm unmaps
//! last, which need not be the one charged).
//!
//! `mmap`, and `PERF_EVENT_IOC_SET_OUTPUT` on both of its events, hold the
//! event's `mmap_mutex`, a sleeping lock, as Linux does. The last unmap does
//! not: it can run where nothing may sleep, address-space teardown included.
//! It takes the ring off under the slot's spinlock instead, and an `mmap`
//! that finds a ring whose last mapping is going treats it as gone, as
//! Linux's does when it "raced against perf_mmap_close()".
//!
//! The mapping is `VM_DONTCOPY | VM_DONTEXPAND | VM_DONTDUMP` and may not be
//! split (`FileOps::mmap_vm_flags`): fork does not copy it, because what it
//! pinned is charged to one address space, and a core dump leaves it out.

use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use narf_filesystem::{FileOps, FsError, MmapBacking, MmapLifetime};
use narf_lib::mutex::MutexGuard;
use narf_lib::sync::IrqSafeSpinLock;

use super::{
    as_perf_event, OutputTarget, PerfEventFile, PerfRing, RecordIdentity, RecordPush,
    SampleIdTrailer, PERF_ATTR_FLAG_INHERIT, PERF_ATTR_FLAG_WATERMARK,
    PERF_ATTR_FLAG_WRITE_BACKWARD, PERF_MMAP_AUX_OFFSET_OFFSET, PERF_MMAP_AUX_SIZE_OFFSET,
    PERF_MMAP_DATA_HEAD_OFFSET, PERF_MMAP_DATA_TAIL_OFFSET, PERF_MMAP_PAGE_BYTES, PERF_RECORD_LOST,
    PROT_WRITE,
};
use crate::locked_vm::{self, UserStruct};

const PAGE_SHIFT: u32 = 12;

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

/// An event's ring slot, shared with the ring's [`Mapped`] so that the last
/// mapping can take the ring off the event.
pub(super) type MmapSlot = Arc<IrqSafeSpinLock<Option<PerfMmap>>>;

pub(super) fn new_slot() -> MmapSlot {
    Arc::new(IrqSafeSpinLock::new(None))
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
/// Linux's `event->mmap_count` (and `rb->mmap_count`). Each `mmap` of the ring
/// returns this one object as the mapping's lifetime owner, and the syscall
/// layer drops it after the last mapping is gone.
pub(super) struct Mapped {
    slot: MmapSlot,
    ring: Arc<PerfRing>,
    /// Given back when this goes, after the ring is off the event.
    _charge: Charge,
}

impl Drop for Mapped {
    /// `perf_mmap_close` for the last mapping: `ring_buffer_attach(event,
    /// NULL)` unless a racing `mmap` already took this ring off and attached
    /// another, then `perf_mmap_unaccount` (the charge's drop).
    fn drop(&mut self) {
        let detached = {
            let mut slot = self.slot.lock();
            if (slot.as_ref()).is_some_and(|attached| Arc::ptr_eq(&attached.ring, &self.ring)) {
                slot.take()
            } else {
                None
            }
        };
        // The frames go when the last reference does, outside the lock.
        drop(detached);
    }
}

/// The ring another event's records were sent to, and the event it belongs
/// to: `event->rb` after `PERF_EVENT_IOC_SET_OUTPUT`.
type Redirect = (Arc<dyn FileOps>, Arc<PerfRing>);

impl PerfEventFile {
    /// `event->cpu == -1 && event->attr.inherit`: a per-task event its
    /// children inherit, whose ring `perf_mmap` refuses to map "due to all
    /// children writing to the same rb".
    pub(super) fn inherits_per_task(&self) -> bool {
        self.target_cpu == -1 && self.attr.flags & PERF_ATTR_FLAG_INHERIT != 0
    }

    /// `is_write_backward`.
    pub(super) fn write_backward(&self) -> bool {
        self.attr.flags & PERF_ATTR_FLAG_WRITE_BACKWARD != 0
    }

    /// `mutex_lock(&event->mmap_mutex)`: a wait no signal ends, as Linux's.
    fn lock_mmap(&self) -> MutexGuard<'_, ()> {
        loop {
            if let Some(guard) = crate::handlers::poll_blocking(self.mmap_mutex.lock()) {
                return guard;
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
            (Arc::clone(&target.file), target.ring.clone())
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
        Ok(MmapBacking {
            frames,
            lifetime: Some(mapped as Arc<dyn MmapLifetime>),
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
        drop(stale);
        if let Some(mapped) = self.map_attached(len)? {
            return Ok(mapped);
        }
        let charge = Charge::admit(nr_pages as u64)?;
        let ring = Arc::new(PerfRing::allocate(len, prot & PROT_WRITE != 0)?);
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
        let closing = slot.take();
        drop(slot);
        drop(closing);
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
    pub(super) fn set_output(&self, output_file: Option<Arc<dyn FileOps>>) -> Result<u64, FsError> {
        let output = output_file.as_ref().and_then(as_perf_event);
        if let Some(output) = output {
            // "don't allow circular references"
            if core::ptr::eq(self, output) {
                return Err(FsError::InvalidData);
            }
            // "Don't allow cross-cpu buffers"
            if output.target_cpu != self.target_cpu {
                return Err(FsError::InvalidData);
            }
            // "If its not a per-cpu rb, it must be the same task."
            if output.target_cpu == -1 && output.target_task() != self.target_task() {
                return Err(FsError::InvalidData);
            }
            // "Mixing clocks in the same buffer is trouble you don't need."
            // Every NARF event has the default perf clock: `use_clockid` is
            // refused at open.
            //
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
                        Arc::clone(file),
                        output.own_ring().ok_or(FsError::InvalidData)?,
                    ),
                };
                // "did we race against perf_mmap_close()"
                if as_perf_event(&owner).map_or(0, |owner| owner.rb_mmap_count(&ring)) == 0 {
                    return Err(FsError::InvalidData);
                }
                Some(OutputTarget {
                    file: owner,
                    ring: Arc::downgrade(&ring),
                })
            }
            _ => None,
        };
        // ring_buffer_attach
        let previous = core::mem::replace(&mut *self.output_target.lock(), target);
        drop(previous);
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
        let threshold = self.attr.wakeup_events_or_watermark;
        if threshold != 0 {
            if self.attr.flags & PERF_ATTR_FLAG_WATERMARK != 0 {
                // In watermark mode the union member is a byte threshold over
                // unread ring data, not a record count.
                let unread = if backward {
                    tail.wrapping_sub(new_head)
                } else {
                    new_head.wrapping_sub(tail)
                };
                if unread >= u64::from(threshold) {
                    narf_net::readiness::notify(0);
                }
            } else if self
                .wakeup_pending
                .fetch_add(1, Ordering::AcqRel)
                .wrapping_add(1)
                >= threshold
            {
                self.wakeup_pending.store(0, Ordering::Release);
                narf_net::readiness::notify(0);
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
