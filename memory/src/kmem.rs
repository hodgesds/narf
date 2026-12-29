// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux references (v7.4): mm/memcontrol.c (`__memcg_kmem_charge_page`,
// `obj_cgroup_charge_pages`, `obj_cgroup_uncharge_pages`, `try_charge_memcg`,
// `consume_stock`, `refill_stock`, `drain_all_stock`, `memory_stats`), kernel/fork.c
// (`memcg_charge_kernel_stack`), include/asm-generic/pgalloc.h (`GFP_PGTABLE_USER`).

//! Memory of the kernel that a memory cgroup is charged for.
//!
//! The kernel stack of a task, the page tables of a program and other memory that a task
//! has the kernel take for it are charged to the cgroup of the task that causes them, and
//! go back to that one when they are freed, whoever does that. `memory.stat` tells them
//! apart by [`KernelItem`]. A task in the root cgroup is charged nothing.
//!
//! Whole pages are charged from a stock of the CPU, as on Linux: a charge walks the cgroup
//! and all above it, so each CPU takes [`BATCH`] pages at a time. What is in the stock
//! counts in `memory.current`, but in no row of `memory.stat`. It goes back when the CPU
//! serves another cgroup, when a cgroup above it is at its limit, and when its cgroup is
//! removed.
//!
//! A charge past `memory.max` reclaims, waits, and has the OOM killer asked, as
//! `try_charge_memcg` does; if there is still no room it is refused, and with it the call
//! that needs the memory ([`KernelPages::charge`]). Who may not wait is let through past
//! the limit (`GFP_ATOMIC`), and the kswapd brings the cgroup below it again. A page table
//! is always made with the locks of its address space held. So it is let through as well,
//! and the task makes up for it once it has let go of them ([`make_up_for_tables`]): a page
//! fault does not go back to the program before there is room again, and `fork` fails.

/// The rows of `memory.stat` for memory of the kernel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum KernelItem {
    /// `NR_KERNEL_STACK_KB`.
    Stack,
    /// `NR_PAGETABLE`.
    PageTables,
    /// `NR_SECONDARY_PAGETABLE`.
    SecPageTables,
    /// `MEMCG_PERCPU_B`.
    Percpu,
    /// `NR_VMALLOC`.
    Vmalloc,
    /// `NR_SLAB_RECLAIMABLE_B`.
    SlabReclaimable,
    /// `NR_SLAB_UNRECLAIMABLE_B`.
    SlabUnreclaimable,
    /// Pages that only the row `kernel` has, as those of a pipe.
    Other,
}

impl KernelItem {
    /// How many have a row of their own, all but the last.
    pub const COUNT: usize = Self::Other as usize;
}

#[cfg(feature = "cgroup")]
mod charged {
    use core::sync::atomic::{AtomicU64, Ordering};

    use narf_lib::percpu::{current_cpu, MAX_CPUS};

    use super::KernelItem;
    use crate::cgroup_charge::current_charge_pid;
    use crate::frame::{cow, node_for_phys, PAGE_SIZE};
    use crate::memcg::{self, MemcgOps};
    use crate::{FrameAllocError, PhysAddr, PhysFrame};

    /// `MEMCG_CHARGE_BATCH`: pages that a CPU charges at a time, and the most that it
    /// keeps.
    pub const BATCH: u32 = 64;

    /// Pages charged to one cgroup that a CPU may hand out: the cgroup's id in the upper
    /// half, their number in the lower. 0 is none.
    #[repr(align(64))]
    struct Stock(AtomicU64);

    static STOCKS: [Stock; MAX_CPUS] = [const { Stock(AtomicU64::new(0)) }; MAX_CPUS];

    fn pack(id: u32, pages: u32) -> u64 {
        if pages == 0 {
            0
        } else {
            (u64::from(id) << 32) | u64::from(pages)
        }
    }

    fn unpack(stock: u64) -> (u32, u32) {
        ((stock >> 32) as u32, stock as u32)
    }

    fn bytes(pages: u32) -> u64 {
        u64::from(pages) * PAGE_SIZE
    }

    fn this_stock() -> &'static AtomicU64 {
        &STOCKS[current_cpu() % MAX_CPUS].0
    }

    /// `consume_stock`.
    fn consume(id: u32, pages: u32) -> bool {
        this_stock()
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |stock| {
                let (owner, left) = unpack(stock);
                (owner == id && left >= pages).then(|| pack(id, left - pages))
            })
            .is_ok()
    }

    /// `refill_stock`: keep `pages` charged pages of `id` here in place of those of another
    /// cgroup, which go back.
    fn refill(ops: &MemcgOps, id: u32, pages: u32) {
        let before = this_stock().swap(pack(id, pages), Ordering::AcqRel);
        let (owner, left) = unpack(before);
        if left != 0 {
            (ops.kernel_uncharge)(owner, bytes(left));
        }
    }

    /// `drain_all_stock`: give back what the CPUs keep of cgroup `root` and those below it.
    /// Whether that was anything. Allocation-free, and may be called with any lock held.
    pub(crate) fn drain(root: u32) -> bool {
        let Some(ops) = memcg::installed() else {
            return false;
        };
        let mut drained = false;
        for stock in &STOCKS[..narf_lib::smp::cpu_id_bound().min(MAX_CPUS)] {
            let (id, pages) = unpack(stock.0.load(Ordering::Acquire));
            if pages == 0 || !(ops.within)(id, root) {
                continue;
            }
            // Whatever is there by now goes back.
            let (id, pages) = unpack(stock.0.swap(0, Ordering::AcqRel));
            if pages != 0 {
                (ops.kernel_uncharge)(id, bytes(pages));
                drained = true;
            }
        }
        drained
    }

    /// Pages that the CPUs keep of cgroup `root` and those below it.
    pub fn stocked(root: u32) -> u64 {
        let Some(ops) = memcg::installed() else {
            return 0;
        };
        (STOCKS[..narf_lib::smp::cpu_id_bound().min(MAX_CPUS)].iter())
            .map(|stock| unpack(stock.0.load(Ordering::Acquire)))
            .filter(|&(id, pages)| pages != 0 && (ops.within)(id, root))
            .map(|(_, pages)| u64::from(pages))
            .sum()
    }

    /// `try_charge` without reclaim: `pages` pages for the cgroup of process `pid`. `Ok(0)`:
    /// there is none to charge. `Err` has the cgroup whose `memory.max` refused them.
    fn try_charge(ops: &MemcgOps, pid: u64, pages: u32) -> Result<u32, u32> {
        let id = (ops.kernel_of)(pid);
        if id == 0 || consume(id, pages) {
            return Ok(id);
        }
        if pages < BATCH {
            match (ops.kernel_charge)(id, bytes(BATCH), false) {
                Ok(true) => {
                    refill(ops, id, BATCH - pages);
                    return Ok(id);
                }
                // The cgroup is gone.
                Ok(false) => return Ok(0),
                Err(_) => {}
            }
        }
        let exact = || (ops.kernel_charge)(id, bytes(pages), false);
        exact()
            .or_else(|full| {
                if crate::sock_memcg::drain(full) {
                    exact()
                } else {
                    Err(full)
                }
            })
            .map(|charged| if charged { id } else { 0 })
    }

    fn uncharge(ops: &MemcgOps, id: u32, pages: u32) {
        let kept = this_stock().fetch_update(Ordering::AcqRel, Ordering::Acquire, |stock| {
            let (owner, left) = unpack(stock);
            let all = left.checked_add(pages)?;
            (owner == id && all <= BATCH).then(|| pack(id, all))
        });
        if kept.is_err() {
            (ops.kernel_uncharge)(id, bytes(pages));
        }
    }

    /// Charge `pages` pages past any `memory.max`, which that notes. 0: nobody is charged.
    fn charge_anyway(ops: &MemcgOps, pid: u64, pages: u32) -> u32 {
        let id = (ops.kernel_of)(pid);
        match (ops.kernel_charge)(id, bytes(pages), true) {
            Ok(true) => id,
            _ => 0,
        }
    }

    /// `try_charge` with `GFP_KERNEL`, for [`KernelPages::charge`]. `Some(0)`: nobody is to
    /// be charged.
    fn charge_or_wait(item: KernelItem, node: usize, pages: u32) -> Option<u32> {
        let (Some(ops), Some(pid)) = (memcg::installed(), current_charge_pid()) else {
            return Some(0);
        };
        let mut waits = 0;
        let id = loop {
            let full = match try_charge(ops, pid, pages) {
                Ok(id) => break id,
                Err(full) => full,
            };
            if !crate::context::alloc_flags().may_wait() {
                break charge_anyway(ops, pid, pages);
            }
            (ops.sock_refused)(full);
            let ticket = memcg::request_limit_reclaim(node, full, pid, u64::from(pages))?;
            if !crate::reclaim::wait_to_retry(FrameAllocError::ReservePressure(ticket), waits) {
                return None;
            }
            waits += 1;
        };
        if id != 0 {
            (ops.count_kernel)(id, node, item, bytes(pages) as i64);
        }
        Some(id)
    }

    /// `__memcg_kmem_charge_page`: the cgroup of the current task is charged for `frame`,
    /// which the caller has just allocated, until it is freed. `false`: it is refused, as
    /// [`KernelPages::charge`] refuses, and the caller frees the frame.
    #[must_use]
    pub fn charge_frame(frame: PhysFrame, item: KernelItem) -> bool {
        let phys = frame.start_address();
        let Some(id) = charge_or_wait(item, node_for_phys(phys.raw()), 1) else {
            return false;
        };
        if id != 0 {
            cow::set_frame_memcg(phys, crate::vmstat::kernel_word(id, item));
        }
        true
    }

    /// Some pages of the kernel that a cgroup is charged for until this is dropped.
    #[derive(Debug)]
    pub struct KernelPages {
        /// 0: nobody is.
        id: u32,
        pages: u32,
        item: KernelItem,
        node: u8,
    }

    impl KernelPages {
        /// Charged to nobody.
        pub const NONE: Self = Self {
            id: 0,
            pages: 0,
            item: KernelItem::Stack,
            node: 0,
        };

        /// `GFP_KERNEL_ACCOUNT`: charge `pages` pages of `item` on `node` to the cgroup of
        /// the current task. Past its `memory.max` that reclaims, waits, and has a process
        /// killed. `None` if there is no room after all that; the caller then fails with
        /// `ENOMEM`. With a spinlock held, in an interrupt, in reclaim, and in work on top of
        /// a waiting task it never does.
        #[must_use]
        pub fn charge(item: KernelItem, node: usize, pages: u32) -> Option<Self> {
            let id = charge_or_wait(item, node, pages)?;
            Some(Self {
                id,
                pages,
                item,
                node: node as u8,
            })
        }
    }

    impl Drop for KernelPages {
        fn drop(&mut self) {
            if let Some(ops) = memcg::installed().filter(|_| self.id != 0) {
                let size = bytes(self.pages) as i64;
                (ops.count_kernel)(self.id, usize::from(self.node), self.item, -size);
                uncharge(ops, self.id, self.pages);
            }
        }
    }

    /// The process on this CPU that had a page table charged past a limit, and the cgroup
    /// whose limit it is, in the lower 16 bits; 0 for none.
    static OVER: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];

    /// `GFP_PGTABLE_USER`: the new frame at `phys` is a page table of a program. The cgroup
    /// of the current task is charged for it until the frame is freed. Any lock may be held,
    /// that of the page tables too, but none that says who is in which cgroup.
    pub(crate) fn charge_table(phys: PhysAddr) {
        let (Some(ops), Some(pid)) = (memcg::installed(), current_charge_pid()) else {
            return;
        };
        let id = match try_charge(ops, pid, 1) {
            Ok(id) => id,
            Err(full) => {
                let over = (pid << 16) | u64::from(full);
                OVER[current_cpu() % MAX_CPUS].store(over, Ordering::Relaxed);
                charge_anyway(ops, pid, 1)
            }
        };
        if id != 0 {
            let item = KernelItem::PageTables;
            cow::set_frame_memcg(phys, crate::vmstat::kernel_word(id, item));
            (ops.count_kernel)(id, node_for_phys(phys.raw()), item, PAGE_SIZE as i64);
        }
    }

    /// The frame at `phys` with `word`, of `pages` pages, is freed. Allocation-free, and may
    /// be called with any lock held.
    #[cold]
    pub(crate) fn uncharge_frame(phys: PhysAddr, word: u32, pages: u64) {
        let (Some(ops), Some((id, item))) =
            (memcg::installed(), crate::vmstat::split_kernel_word(word))
        else {
            return;
        };
        let size = (pages * PAGE_SIZE) as i64;
        (ops.count_kernel)(id, node_for_phys(phys.raw()), item, -size);
        uncharge(ops, id, pages as u32);
    }

    /// If page tables that the current task had made took a cgroup past its `memory.max`,
    /// reclaim there and wait until it is below, as the charge of a page does. Whether it
    /// is. Call it with no lock held. A task that changed CPU in between goes on, and its
    /// next charge finds the cgroup full.
    pub fn make_up_for_tables() -> bool {
        let slot = &OVER[current_cpu() % MAX_CPUS];
        if slot.load(Ordering::Relaxed) == 0 {
            return true;
        }
        let over = slot.swap(0, Ordering::Relaxed);
        let (pid, full) = (over >> 16, over as u16);
        if full == 0 || current_charge_pid().map(|pid| (pid << 16) >> 16) != Some(pid) {
            return true;
        }
        let full = u32::from(full);
        let mut waits = 0;
        while memcg::is_over_limit(full) {
            let node = crate::frame::local_node();
            let Some(ticket) = memcg::request_limit_reclaim(node, full, pid, 1) else {
                return false;
            };
            if !crate::reclaim::wait_to_retry(FrameAllocError::ReservePressure(ticket), waits) {
                return !memcg::is_over_limit(full);
            }
            waits += 1;
        }
        true
    }
}

#[cfg(feature = "cgroup")]
pub use charged::{charge_frame, make_up_for_tables, stocked, KernelPages, BATCH};
#[cfg(feature = "cgroup")]
pub(crate) use charged::{charge_table, drain, uncharge_frame};

/// Nobody is charged without memory cgroups.
#[cfg(not(feature = "cgroup"))]
#[derive(Debug)]
pub struct KernelPages(());

#[cfg(not(feature = "cgroup"))]
impl KernelPages {
    pub const NONE: Self = Self(());

    #[must_use]
    pub fn charge(_item: KernelItem, _node: usize, _pages: u32) -> Option<Self> {
        Some(Self::NONE)
    }
}

#[cfg(not(feature = "cgroup"))]
#[must_use]
pub fn charge_frame(_frame: crate::PhysFrame, _item: KernelItem) -> bool {
    true
}

#[cfg(not(feature = "cgroup"))]
#[inline]
pub(crate) fn charge_table(_phys: crate::PhysAddr) {}

#[cfg(not(feature = "cgroup"))]
#[inline]
pub(crate) fn uncharge_frame(_phys: crate::PhysAddr, _word: u32, _pages: u64) {}

#[cfg(not(feature = "cgroup"))]
pub fn make_up_for_tables() -> bool {
    true
}
