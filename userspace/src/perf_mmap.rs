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
// Modified for NARF, 2026-12-11. perf_mmap, perf_mmap_rb,
// perf_mmap_calc_limits, perf_mmap_account, perf_mmap_unaccount and
// perf_mmap_close are adapted from core.c, and rb_alloc's size limit and
// `rb->mmap_user` from ring_buffer.c. Mapping a buffer that is already mapped
// charges nothing, as before Linux commit 0c8a4e4139ad, and the pinned pages
// go back to the address space they were charged to.

//! Mapping a perf event's ring buffer, and who pays for it: Linux `perf_mmap`.
//!
//! The first `mmap` of an event allocates its ring (`perf_mmap_rb`) and
//! charges it (`perf_mmap_calc_limits`, `perf_mmap_account`). Every user may
//! have `kernel.perf_event_mlock_kb` KiB of ring for each online CPU, counted
//! in its [`UserStruct::locked_vm`]; the pages past that go to the
//! [`locked_vm::pinned_vm`] of the mapping process, and with
//! `kernel.perf_event_paranoid` above -1 a caller without `CAP_IPC_LOCK` may
//! not take that past its `RLIMIT_MEMLOCK`: `EPERM`.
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
//! All the mappings of one ring share one [`Mapped`], which they hold as
//! their [`MmapLifetime`]: Linux's `event->mmap_count`, with the address
//! space's owner rows keeping it across splits and moves. When the last one
//! goes, [`Mapped`]'s drop is `perf_mmap_close`: the ring comes off the event,
//! so a later `mmap` makes a new one of whatever size it asks for, records
//! that other events sent here through `PERF_EVENT_IOC_SET_OUTPUT` stop, and
//! the charge goes back to the user and the address space that paid it
//! (`rb->mmap_user`; Linux takes the pinned part from whichever mm unmaps
//! last, which need not be the one charged).
//!
//! The mapping is `VM_DONTCOPY` (`FileOps::mmap_dont_copy`): fork does not
//! copy it, because what it pinned is charged to one address space.

use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;

use narf_filesystem::{FsError, MmapBacking, MmapLifetime};
use narf_lib::sync::IrqSafeSpinLock;

use super::{PerfEventFile, PerfRing, PERF_MMAP_PAGE_BYTES};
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
    /// `perf_mmap_calc_limits`, then `perf_mmap_account`, for a ring of
    /// `nr_pages` mapped by the calling task into its address space.
    fn admit(nr_pages: u64) -> Result<Self, FsError> {
        let user = UserStruct::current();
        let mm = crate::handlers::current_address_space().map(|space| space.identity());
        let mut limits = Limits {
            mlock_kb: narf_filesystem::procfs::sys_kernel::perf_event_mlock_kb(),
            online_cpus: narf_lib::smp::online_count().max(1),
            user_locked: 0,
            pinned: 0,
            memlock_bytes: crate::handlers::current_memlock_limit_bytes(),
            paranoid: narf_filesystem::procfs::sys_kernel::perf_event_paranoid() > -1,
            cap_ipc_lock: crate::handlers::capable(crate::handlers::CAP_IPC_LOCK),
        };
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

impl PerfEventFile {
    /// Linux `perf_mmap` of the data area, `perf_mmap_rb`: the ring of
    /// `len` bytes (one metadata page, then a power-of-two data area,
    /// possibly empty), and the owner its mapping holds.
    ///
    /// `EINVAL` for any other offset or shape, or a size other than the one
    /// already mapped; `EPERM` when the ring may not be charged; `ENOMEM`
    /// when it cannot be had.
    pub(super) fn mmap_rb(&self, offset: u64, len: usize) -> Result<MmapBacking, FsError> {
        // An AUX area is the only thing past offset 0, and no NARF PMU has
        // one: Linux's `perf_mmap_aux` finds `aux_offset` (0) below the data
        // area and returns EINVAL.
        if offset != 0 {
            return Err(FsError::InvalidData);
        }
        let nr_pages = len / PERF_MMAP_PAGE_BYTES;
        if nr_pages > i32::MAX as usize {
            return Err(FsError::OutOfMemory);
        }
        if nr_pages == 0 || len != nr_pages * PERF_MMAP_PAGE_BYTES {
            return Err(FsError::InvalidData);
        }
        // "If we have rb pages ensure they're a power-of-two number, so we
        // can do bitmasks instead of modulo."
        let data_pages = nr_pages - 1;
        if data_pages != 0 && !data_pages.is_power_of_two() {
            return Err(FsError::InvalidData);
        }
        let mapped = loop {
            if let Some(mapped) = self.map_attached(len)? {
                break mapped;
            }
            let charge = Charge::admit(nr_pages as u64)?;
            let ring = Arc::new(PerfRing::allocate(len)?);
            let mapped = Arc::new(Mapped {
                slot: Arc::clone(&self.mmap),
                ring: Arc::clone(&ring),
                _charge: charge,
            });
            let mut slot = self.mmap.lock();
            if slot.is_none() {
                *slot = Some(PerfMmap {
                    ring,
                    mapped: Arc::downgrade(&mapped),
                });
                break mapped;
            }
            drop(slot);
            // Another first `mmap` of this event attached its ring meanwhile;
            // Linux's `event->mmap_mutex` would have made this one wait for
            // it. Give this ring and its charge back and map that one.
            drop(mapped);
        };
        let frames = mapped.ring.try_raw_frames()?;
        self.publish_mmap_state();
        Ok(MmapBacking {
            frames,
            lifetime: Some(mapped as Arc<dyn MmapLifetime>),
            memory_type: narf_memory::MemoryType::WriteBack,
        })
    }

    /// The `event->rb` arm of `perf_mmap_rb`: the attached ring mapped once
    /// more, if it is `len` bytes (`EINVAL` if not), and `None` if there is no
    /// ring. A ring whose last mapping is going away ("raced against
    /// perf_mmap_close()") is taken off here, and this maps as if there were
    /// none.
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
