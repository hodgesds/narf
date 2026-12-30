// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux references (v7.4): mm/memcontrol.c (`__memcg_kmem_charge_page`,
// `obj_cgroup_charge_pages`, `obj_cgroup_uncharge_pages`, `try_charge_memcg`,
// `consume_obj_stock`, `__refill_obj_stock`, `__account_obj_stock`, `drain_all_stock`,
// `__memcg_slab_post_alloc_hook`, `__memcg_slab_free_hook`, `memory_stats`), kernel/fork.c
// (`memcg_charge_kernel_stack`), include/asm-generic/pgalloc.h (`GFP_PGTABLE_USER`).

//! Memory of the kernel that a memory cgroup is charged for.
//!
//! The kernel stack of a task, the page tables of a program and other memory that a task
//! has the kernel take for it are charged to the cgroup of the task that causes them, and
//! go back to that one when they are freed, whoever does that. `memory.stat` tells them
//! apart by [`KernelItem`]. A task in the root cgroup is charged nothing.
//!
//! A charge walks the cgroup and all above it. So a CPU takes [`BATCH`] pages at a time and
//! hands them out by bytes from a stock, which it has for a few cgroups. An object of the
//! kernel ([`KernelCharge`]) then takes and gives back its bytes with the lock of its CPU
//! alone, and what it adds to `memory.stat` waits there as well. What is in the stock counts
//! in `memory.current`, but in no row of `memory.stat`. It goes back when the CPU serves too
//! many other cgroups, when a cgroup above it is at its limit, and when its cgroup is
//! removed.
//!
//! A charge past `memory.max` reclaims, waits, and has the OOM killer asked, as
//! `try_charge_memcg` does; if there is still no room it is refused, and with it the call
//! that needs the memory ([`KernelCharge::waiting`]). Who may not wait is let through past
//! the limit (`GFP_ATOMIC`), and the kswapd brings the cgroup below it again. What is made
//! with locks held is charged like that, too, but its call has the bytes ready before it
//! takes the locks ([`charge_first`]), and fails there without room.
//!
//! A page table is made with the locks of its address space held. A page fault is refused
//! one past the limit, gives back what it has, and is tried again once there is room.
//! `fork` and other calls that copy or move a mapping get it, and the task makes up for it
//! once it has let go of the locks ([`make_up_for_tables`]): `fork` fails without room. For
//! the mappings and the first tables of the copy it has the room before.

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
    use narf_lib::sync::IrqSafeSpinLock;

    use super::KernelItem;
    use crate::cgroup_charge::{current_charge_pid, note_denial};
    use crate::frame::{cow, local_node, node_for_phys, PAGE_SIZE};
    use crate::memcg::{self, MemcgOps};
    use crate::reclaim::ReclaimTicket;
    use crate::{FrameAllocError, PhysAddr, PhysFrame};

    /// `MEMCG_CHARGE_BATCH`: pages that a CPU charges at a time, and the most that it
    /// keeps for one cgroup.
    pub const BATCH: u32 = 64;
    const BATCH_BYTES: u32 = BATCH * PAGE_SIZE as u32;
    /// How many cgroups a CPU keeps something for (`NR_OBJ_STOCK`).
    const SLOTS: usize = 4;

    /// The rows that wait in a [`Slot`]: those of objects, of which there are many.
    const SLAB: [KernelItem; 2] = [KernelItem::SlabReclaimable, KernelItem::SlabUnreclaimable];

    /// What a CPU keeps of one cgroup.
    #[derive(Clone, Copy)]
    struct Slot {
        /// 0: of none, and all else is 0 too.
        id: u32,
        /// Bytes that it is charged for and nothing has. They are never 0, so that it keeps
        /// its id as long as something waits here for its `memory.stat`.
        bytes: u32,
        /// The node of `slab`.
        node: u32,
        /// Bytes that the rows [`SLAB`] do not have yet.
        slab: [i32; 2],
    }

    impl Slot {
        const NONE: Self = Self {
            id: 0,
            bytes: 0,
            node: 0,
            slab: [0; 2],
        };

        /// `__account_obj_stock`. `false`: what is here has to go to `memory.stat` first.
        fn count(&mut self, node: usize, item: KernelItem, bytes: i64) -> bool {
            let Some(row) = SLAB.iter().position(|slab| *slab == item) else {
                return false;
            };
            if self.slab == [0; 2] {
                self.node = node as u32;
            }
            let sum = i64::from(self.slab[row]) + bytes;
            if self.node != node as u32 || sum.unsigned_abs() > u64::from(BATCH_BYTES) {
                return false;
            }
            self.slab[row] = sum as i32;
            true
        }
    }

    /// `struct obj_stock_pcp`, with `current->objcg`.
    struct Stock {
        /// The process that the CPU was last asked for, what [`MOVES`] was then, and its
        /// cgroup.
        pid: u64,
        moves: u64,
        id: u32,
        /// `drain_idx`: the slot to be emptied next for another cgroup.
        next: u32,
        slots: [Slot; SLOTS],
    }

    impl Stock {
        /// All 0, so that the image does not have them.
        const NEW: Self = Self {
            pid: 0,
            moves: 0,
            id: 0,
            next: 0,
            slots: [Slot::NONE; SLOTS],
        };

        fn slot(&mut self, id: u32) -> Option<&mut Slot> {
            self.slots.iter_mut().find(|slot| slot.id == id && id != 0)
        }

        /// `consume_obj_stock`: `bytes` bytes of `id` for the caller. What it gets beside
        /// them has to be [`settled`](settle) after the lock is let go of.
        fn take(&mut self, id: u32, bytes: u64) -> Option<Slot> {
            let slot = self.slot(id)?;
            let left = u64::from(slot.bytes).checked_sub(bytes)?;
            if left == 0 {
                let mut gone = core::mem::replace(slot, Slot::NONE);
                gone.bytes = 0;
                return Some(gone);
            }
            slot.bytes = left as u32;
            Some(Slot::NONE)
        }

        /// `__refill_obj_stock`: keep `bytes` bytes that `id` is charged for, at most
        /// [`BATCH_BYTES`]. What there is no room for has to be [`settled`](settle) after
        /// the lock is let go of.
        fn keep(&mut self, id: u32, bytes: u32) -> Slot {
            if let Some(slot) = self.slot(id) {
                let sum = slot.bytes + bytes;
                slot.bytes = sum.min(BATCH_BYTES);
                return Slot {
                    id,
                    bytes: sum - slot.bytes,
                    ..Slot::NONE
                };
            }
            let kept = Slot {
                id,
                bytes,
                ..Slot::NONE
            };
            if let Some(free) = self.slots.iter_mut().find(|slot| slot.id == 0) {
                *free = kept;
                return Slot::NONE;
            }
            let next = self.next as usize;
            self.next = ((next + 1) % SLOTS) as u32;
            core::mem::replace(&mut self.slots[next], kept)
        }

        /// Give an object back in one go. `false`: nothing was done.
        fn put_object(&mut self, id: u32, node: usize, item: KernelItem, bytes: u64) -> bool {
            let Some(slot) = self.slot(id) else {
                return false;
            };
            let sum = u64::from(slot.bytes) + bytes;
            if sum > u64::from(BATCH_BYTES) || !slot.count(node, item, -(bytes as i64)) {
                return false;
            }
            slot.bytes = sum as u32;
            true
        }
    }

    #[repr(align(64))]
    struct CpuStock(IrqSafeSpinLock<Stock>);

    /// Each is locked by its own CPU, and by who drains or reads all of them. Nothing else
    /// is locked meanwhile.
    static STOCKS: [CpuStock; MAX_CPUS] =
        [const { CpuStock(IrqSafeSpinLock::new(Stock::NEW)) }; MAX_CPUS];

    /// How often a process came into another cgroup, or a cgroup got or lost its memory
    /// controller.
    static MOVES: AtomicU64 = AtomicU64::new(0);

    /// `CURRENT_OBJCG_UPDATE_FLAG`: a process may be in another memory cgroup than before.
    /// To be called after that is so, with the lock still held that says it.
    pub fn tasks_moved() {
        MOVES.fetch_add(1, Ordering::Release);
    }

    fn this_stock() -> &'static IrqSafeSpinLock<Stock> {
        &STOCKS[current_cpu() % MAX_CPUS].0
    }

    fn all_stocks() -> impl Iterator<Item = &'static IrqSafeSpinLock<Stock>> {
        let cpus = narf_lib::smp::cpu_id_bound().min(MAX_CPUS);
        STOCKS[..cpus].iter().map(|stock| &stock.0)
    }

    /// The process whose cgroup is charged now. An interrupt makes nothing for the task that
    /// it comes in on (`in_task` in `current_obj_cgroup`).
    fn charged_pid() -> Option<u64> {
        if narf_lib::context::in_irq() {
            None
        } else {
            current_charge_pid()
        }
    }

    /// `drain_obj_stock_slot`: what a CPU kept in `slot` goes to `memory.stat`, and then
    /// back to the cgroup. With no stock locked.
    fn settle(ops: &MemcgOps, slot: Slot) {
        if slot.id == 0 {
            return;
        }
        for (item, bytes) in SLAB.into_iter().zip(slot.slab) {
            if bytes != 0 {
                (ops.count_kernel)(slot.id, slot.node as usize, item, bytes.into());
            }
        }
        if slot.bytes != 0 {
            (ops.kernel_uncharge)(slot.id, slot.bytes.into());
        }
    }

    /// `current_obj_cgroup`: the cgroup of process `pid`, the current one; 0 is the root.
    fn cgroup_of(ops: &MemcgOps, pid: u64) -> u32 {
        // Before it is looked up: a move in between is seen the next time.
        let moves = MOVES.load(Ordering::Acquire);
        {
            let stock = this_stock().lock();
            if stock.pid == pid && stock.moves == moves {
                return stock.id;
            }
        }
        let id = (ops.kernel_of)(pid);
        let mut stock = this_stock().lock();
        (stock.pid, stock.moves, stock.id) = (pid, moves, id);
        id
    }

    /// What nearly every object needs, under one lock: `size` bytes that the CPU has ready
    /// for the cgroup of process `pid`, counted as `item`. `None`: it does not have that.
    fn from_stock(pid: u64, item: KernelItem, node: usize, size: u64) -> Option<u32> {
        let moves = MOVES.load(Ordering::Acquire);
        let mut stock = this_stock().lock();
        if stock.pid != pid || stock.moves != moves {
            return None;
        }
        let id = stock.id;
        if id == 0 {
            return Some(0);
        }
        let slot = stock.slot(id)?;
        if u64::from(slot.bytes) <= size || !slot.count(node, item, size as i64) {
            return None;
        }
        slot.bytes -= size as u32;
        Some(id)
    }

    /// `drain_all_stock`: give back what the CPUs keep of cgroup `root` and those below it.
    /// Whether that was anything. Allocation-free, and may be called with any lock held.
    pub(crate) fn drain(root: u32) -> bool {
        let Some(ops) = memcg::installed() else {
            return false;
        };
        let mut drained = false;
        for stock in all_stocks() {
            let ids = stock.lock().slots.map(|slot| slot.id);
            for id in ids {
                if id == 0 || !(ops.within)(id, root) {
                    continue;
                }
                // Whatever is there by now goes back.
                let gone = (stock.lock().slot(id))
                    .map_or(Slot::NONE, |slot| core::mem::replace(slot, Slot::NONE));
                drained |= gone.bytes != 0;
                settle(ops, gone);
            }
        }
        drained
    }

    /// Give back what the CPUs keep of any cgroup, so that a test finds in
    /// `memory.current` what is in use.
    #[doc(hidden)]
    pub fn __drain_for_test() {
        if let Some(ops) = memcg::installed() {
            for stock in all_stocks() {
                let slots = core::mem::replace(&mut stock.lock().slots, [Slot::NONE; SLOTS]);
                slots.into_iter().for_each(|slot| settle(ops, slot));
            }
        }
    }

    /// Bytes that the CPUs keep of cgroup `root` and those below it. `uncounted` is told
    /// what `memory.stat` does not have of them yet: the node, the row and the bytes.
    pub fn stocked(root: u32, mut uncounted: impl FnMut(usize, KernelItem, i64)) -> u64 {
        let Some(ops) = memcg::installed() else {
            return 0;
        };
        let mut kept = 0;
        for stock in all_stocks() {
            let slots = stock.lock().slots;
            for slot in slots {
                if slot.id == 0 || !(ops.within)(slot.id, root) {
                    continue;
                }
                kept += u64::from(slot.bytes);
                for (item, bytes) in SLAB.into_iter().zip(slot.slab) {
                    if bytes != 0 {
                        uncounted(slot.node as usize, item, bytes.into());
                    }
                }
            }
        }
        kept
    }

    /// `try_charge` without reclaim: `size` bytes for cgroup `id`. `Ok(0)`: there is none to
    /// charge. `Err` has the cgroup whose `memory.max` refused them.
    fn try_charge(ops: &MemcgOps, id: u32, size: u64) -> Result<u32, u32> {
        if id == 0 {
            return Ok(0);
        }
        let taken = this_stock().lock().take(id, size);
        if let Some(gone) = taken {
            settle(ops, gone);
            return Ok(id);
        }
        if size < u64::from(BATCH_BYTES) {
            match (ops.kernel_charge)(id, BATCH_BYTES.into(), false) {
                Ok(true) => {
                    let gone = this_stock().lock().keep(id, BATCH_BYTES - size as u32);
                    settle(ops, gone);
                    return Ok(id);
                }
                // The cgroup is gone.
                Ok(false) => return Ok(0),
                Err(_) => {}
            }
        }
        let exact = || (ops.kernel_charge)(id, size, false);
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

    /// Give `size` bytes back that `id` was charged for.
    fn uncharge(ops: &MemcgOps, id: u32, size: u64) {
        let mut stock = this_stock().lock();
        if size <= u64::from(BATCH_BYTES) && stock.slot(id).is_some() {
            let gone = stock.keep(id, size as u32);
            drop(stock);
            settle(ops, gone);
            return;
        }
        drop(stock);
        (ops.kernel_uncharge)(id, size);
    }

    /// `mod_objcg_mlstate`: `size` bytes that `id` is charged for are `item` on `node` now,
    /// or with a negative number they are not any more. They still are charged.
    fn count(ops: &MemcgOps, id: u32, node: usize, item: KernelItem, size: i64) {
        let mut before = Slot::NONE;
        if SLAB.contains(&item) {
            if let Some(slot) = this_stock().lock().slot(id) {
                if slot.count(node, item, size) {
                    return;
                }
                // They go first. The caller's bytes keep the id.
                before = Slot { bytes: 0, ..*slot };
                slot.slab = [0; 2];
            }
        }
        settle(ops, before);
        (ops.count_kernel)(id, node, item, size);
    }

    /// Charge `size` bytes past any `memory.max`, which that notes. 0: nobody is charged.
    fn charge_anyway(ops: &MemcgOps, id: u32, size: u64) -> u32 {
        match (ops.kernel_charge)(id, size, true) {
            Ok(true) => id,
            _ => 0,
        }
    }

    /// Charge `size` bytes of `item` to the cgroup of the task `pid`, past its limit if
    /// there is no room. Which cgroup was charged.
    fn charge_or_exceed(ops: &MemcgOps, pid: u64, item: KernelItem, node: usize, size: u64) -> u32 {
        if let Some(id) = from_stock(pid, item, node, size) {
            return id;
        }
        let own = cgroup_of(ops, pid);
        let id = try_charge(ops, own, size).unwrap_or_else(|_| charge_anyway(ops, own, size));
        if id != 0 {
            count(ops, id, node, item, size as i64);
        }
        id
    }

    /// `try_charge` with `GFP_KERNEL`, for [`KernelCharge::waiting`]. `Some(0)`: nobody is to
    /// be charged.
    fn charge_or_wait(item: KernelItem, node: usize, size: u64) -> Option<u32> {
        let (Some(ops), Some(pid)) = (memcg::installed(), charged_pid()) else {
            return Some(0);
        };
        if let Some(id) = from_stock(pid, item, node, size) {
            return Some(id);
        }
        let mut waits = 0;
        let id = loop {
            // A task that waits can be moved meanwhile.
            let own = cgroup_of(ops, pid);
            let full = match try_charge(ops, own, size) {
                Ok(id) => break id,
                Err(full) => full,
            };
            if !crate::context::alloc_flags().may_wait() {
                break charge_anyway(ops, own, size);
            }
            (ops.sock_refused)(full);
            let ticket =
                memcg::request_limit_reclaim(node, full, pid, size.div_ceil(PAGE_SIZE).max(1))?;
            if !crate::reclaim::wait_to_retry(FrameAllocError::ReservePressure(ticket), waits) {
                note_denial(pid);
                return None;
            }
            waits += 1;
        };
        if id != 0 {
            count(ops, id, node, item, size as i64);
        }
        Some(id)
    }

    /// `__memcg_kmem_charge_page`: the cgroup of the current task is charged for `frame`,
    /// which the caller has just allocated, until it is freed. `false`: it is refused, as
    /// [`KernelCharge::waiting`] refuses, and the caller frees the frame.
    #[must_use]
    pub fn charge_frame(frame: PhysFrame, item: KernelItem) -> bool {
        let phys = frame.start_address();
        let Some(id) = charge_or_wait(item, node_for_phys(phys.raw()), PAGE_SIZE) else {
            return false;
        };
        if id != 0 {
            cow::set_frame_memcg(phys, crate::vmstat::kernel_word(id, item));
        }
        true
    }

    /// [`charge_frame`] for the new block of `1 << order` pages at `frame` when locks are
    /// held, so that the charge can neither wait nor be refused. [`charge_first`] makes the
    /// room, before the locks are taken.
    pub fn charge_block_anyway(frame: PhysFrame, order: u8, item: KernelItem) {
        let (Some(ops), Some(pid)) = (memcg::installed(), charged_pid()) else {
            return;
        };
        let phys = frame.start_address();
        let node = node_for_phys(phys.raw());
        let id = charge_or_exceed(ops, pid, item, node, PAGE_SIZE << order);
        if id != 0 {
            cow::set_frame_memcg(phys, crate::vmstat::kernel_word(id, item));
        }
    }

    /// Have `size` bytes ready on this CPU for what the current task charges next with locks
    /// held ([`KernelCharge::anyway`], page tables), as Linux allocates and charges those
    /// before it takes the locks. `false`: the cgroup has no room for them, after all that
    /// [`KernelCharge::waiting`] does; the call then fails with `ENOMEM`. Call it with no
    /// lock held.
    #[must_use]
    pub fn charge_first(size: u64) -> bool {
        let (Some(ops), Some(pid)) = (memcg::installed(), charged_pid()) else {
            return true;
        };
        let size = size.clamp(1, BATCH_BYTES.into());
        let own = cgroup_of(ops, pid);
        if own == 0
            || (this_stock().lock().slot(own)).is_some_and(|slot| u64::from(slot.bytes) >= size)
        {
            return true;
        }
        let Some(id) = charge_or_wait(KernelItem::Other, local_node(), size) else {
            return false;
        };
        if id != 0 {
            let gone = this_stock().lock().keep(id, size as u32);
            settle(ops, gone);
        }
        true
    }

    /// Kernel memory that a task had allocated for itself, charged to its memory cgroup
    /// (Linux `GFP_KERNEL_ACCOUNT`, `SLAB_ACCOUNT`). The heap charges nothing by itself, so
    /// an object whose number or size a task chooses has one of these in it. Dropping it
    /// returns the bytes to the cgroup that was charged, whichever task drops the object,
    /// and from any context in which memory can be freed.
    ///
    /// `memory.stat` has the bytes in the row of a [`KernelItem`], that of the slab which
    /// cannot be reclaimed unless another is named.
    #[derive(Debug)]
    pub struct KernelCharge {
        bytes: u64,
        /// 0: nobody is charged.
        id: u32,
        item: KernelItem,
        node: u8,
    }

    impl Default for KernelCharge {
        fn default() -> Self {
            Self::NONE
        }
    }

    impl KernelCharge {
        /// Charged to nobody.
        pub const NONE: Self = Self {
            bytes: 0,
            id: 0,
            item: KernelItem::SlabUnreclaimable,
            node: 0,
        };

        /// Charge `bytes` to the current task's memory cgroup. `None` when a
        /// `memory.max` on the way up refuses them although clean page cache of
        /// that cgroup was dropped; the caller fails with ENOMEM. Without a task
        /// or a memory cgroup there is nothing to charge, and that is no failure.
        /// Does not sleep.
        #[must_use]
        pub fn current(bytes: u64) -> Option<Self> {
            Self::of(KernelItem::SlabUnreclaimable, bytes)
        }

        /// [`Self::current`] for memory that is `item`.
        #[must_use]
        pub fn of(item: KernelItem, bytes: u64) -> Option<Self> {
            let (Some(ops), Some(pid)) = (memcg::installed(), charged_pid()) else {
                return Some(Self::NONE);
            };
            let node = local_node();
            let charge_of = |id| Self {
                bytes,
                id,
                item,
                node: node as u8,
            };
            if let Some(id) = from_stock(pid, item, node, bytes) {
                return Some(charge_of(id));
            }
            let own = cgroup_of(ops, pid);
            let charge =
                || try_charge(ops, own, bytes).inspect_err(|full| (ops.sock_refused)(*full));
            let charged = charge().or_else(|full| {
                let pages = bytes.div_ceil(PAGE_SIZE) as usize;
                if memcg::reclaim_file_at_limit(full, pages) == 0 {
                    return Err(full);
                }
                charge()
            });
            let Ok(id) = charged else {
                note_denial(pid);
                return None;
            };
            if id != 0 {
                count(ops, id, node, item, bytes as i64);
            }
            Some(charge_of(id))
        }

        /// `GFP_KERNEL_ACCOUNT`: [`Self::of`] that reclaims, waits, and has a process killed
        /// past a `memory.max`. `None` if there is no room after all that; the caller then
        /// fails with `ENOMEM`. With a spinlock held, in an interrupt, in reclaim, and in
        /// work on top of a waiting task it never does.
        #[must_use]
        pub fn waiting(item: KernelItem, bytes: u64) -> Option<Self> {
            Self::waiting_on(item, local_node(), bytes)
        }

        /// [`Self::waiting`] for memory on `node`.
        #[must_use]
        pub fn waiting_on(item: KernelItem, node: usize, bytes: u64) -> Option<Self> {
            let id = charge_or_wait(item, node, bytes)?;
            Some(Self {
                bytes,
                id,
                item,
                node: node as u8,
            })
        }

        /// [`Self::of`] past any `memory.max` (`__GFP_NOFAIL`): for an object that is there
        /// already and changes its owner, or one that is made with locks held. Who can,
        /// calls [`charge_first`] before that.
        #[must_use]
        pub fn anyway(item: KernelItem, bytes: u64) -> Self {
            let (Some(ops), Some(pid)) = (memcg::installed(), charged_pid()) else {
                return Self::NONE;
            };
            let node = local_node();
            Self {
                bytes,
                id: charge_or_exceed(ops, pid, item, node, bytes),
                item,
                node: node as u8,
            }
        }

        /// [`Self::anyway`] for an object of the slab.
        #[must_use]
        pub fn current_anyway(bytes: u64) -> Self {
            Self::anyway(KernelItem::SlabUnreclaimable, bytes)
        }

        /// Charge `bytes` more to the cgroup that is charged for `self`, whichever task asks
        /// (`set_active_memcg`), without waiting for room. `None`: there is none.
        #[must_use]
        pub fn more(&self, bytes: u64) -> Option<Self> {
            let Some(ops) = memcg::installed().filter(|_| self.id != 0) else {
                return Some(Self::NONE);
            };
            let id = (try_charge(ops, self.id, bytes))
                .inspect_err(|full| (ops.sock_refused)(*full))
                .ok()?;
            Some(self.counted(ops, id, bytes))
        }

        /// [`Self::more`], past any limit if there is no room (`__GFP_NOFAIL`).
        pub fn more_anyway(&self, bytes: u64) -> Self {
            let Some(ops) = memcg::installed().filter(|_| self.id != 0) else {
                return Self::NONE;
            };
            let id = try_charge(ops, self.id, bytes)
                .unwrap_or_else(|_| charge_anyway(ops, self.id, bytes));
            self.counted(ops, id, bytes)
        }

        /// `id` was charged `bytes` for what is of the same kind as `self`.
        fn counted(&self, ops: &MemcgOps, id: u32, bytes: u64) -> Self {
            let node = local_node();
            if id != 0 {
                count(ops, id, node, self.item, bytes as i64);
            }
            Self {
                bytes,
                id,
                item: self.item,
                node: node as u8,
            }
        }

        /// The cgroup that is charged, 0 for none, and the node that it is charged for.
        pub fn place(&self) -> (u32, usize) {
            (self.id, self.node.into())
        }

        /// The new frame at `phys` is a page table of what `self` is charged for, which another
        /// task makes: whoever is charged for `self` is charged for it, past any limit if there
        /// is no room, until the frame is freed. The locks may be held that [`charge_table`]
        /// allows.
        pub(crate) fn charge_table(&self, phys: PhysAddr) {
            let Some(ops) = memcg::installed().filter(|_| self.id != 0) else {
                return;
            };
            let id = try_charge(ops, self.id, PAGE_SIZE)
                .unwrap_or_else(|_| charge_anyway(ops, self.id, PAGE_SIZE));
            if id != 0 {
                note_table(ops, id, phys);
            }
        }

        /// Whether cgroup `id`, or one below it, is charged.
        pub fn is_charged_to(&self, id: u32) -> bool {
            self.id != 0 && memcg::installed().is_some_and(|ops| (ops.within)(self.id, id))
        }

        /// The bytes that a cgroup is charged for.
        pub fn bytes(&self) -> u64 {
            if self.id == 0 {
                0
            } else {
                self.bytes
            }
        }
    }

    impl Drop for KernelCharge {
        /// `__memcg_slab_free_hook`.
        #[inline]
        fn drop(&mut self) {
            if self.id == 0 {
                return;
            }
            let node = usize::from(self.node);
            let kept = (this_stock().lock()).put_object(self.id, node, self.item, self.bytes);
            if let Some(ops) = memcg::installed().filter(|_| !kept) {
                count(ops, self.id, node, self.item, -(self.bytes as i64));
                uncharge(ops, self.id, self.bytes);
            }
        }
    }

    /// The process on this CPU that had a page table charged past a limit, and the cgroup
    /// whose limit it is, in the lower 16 bits; 0 for none.
    static OVER: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];

    /// `GFP_PGTABLE_USER`: the new frame at `phys` is a page table of a program. The cgroup
    /// of the current task is charged for it until the frame is freed. Any lock may be held,
    /// that of the page tables too, but none that says who is in which cgroup.
    ///
    /// Past a `memory.max` that is refused for a page fault (`refusable`), as
    /// `pte_alloc_one` fails there: nobody is charged, the caller frees the frame, and the
    /// ticket is what the fault waits for before it tries again. For any other the charge is
    /// made, and [`make_up_for_tables`] waits for room.
    pub(crate) fn charge_table(phys: PhysAddr, refusable: bool) -> Result<(), ReclaimTicket> {
        let (Some(ops), Some(pid)) = (memcg::installed(), charged_pid()) else {
            return Ok(());
        };
        let own = cgroup_of(ops, pid);
        let node = node_for_phys(phys.raw());
        let id = match try_charge(ops, own, PAGE_SIZE) {
            Ok(id) => id,
            Err(full) => {
                if refusable {
                    if let Some(ticket) = memcg::request_limit_reclaim(node, full, pid, 1) {
                        (ops.sock_refused)(full);
                        note_denial(pid);
                        return Err(ticket);
                    }
                }
                let over = (pid << 16) | u64::from(full);
                OVER[current_cpu() % MAX_CPUS].store(over, Ordering::Relaxed);
                charge_anyway(ops, own, PAGE_SIZE)
            }
        };
        if id != 0 {
            note_table(ops, id, phys);
        }
        Ok(())
    }

    /// Cgroup `id` was charged for the page table at `phys`.
    fn note_table(ops: &MemcgOps, id: u32, phys: PhysAddr) {
        let item = KernelItem::PageTables;
        cow::set_frame_memcg(phys, crate::vmstat::kernel_word(id, item));
        count(ops, id, node_for_phys(phys.raw()), item, PAGE_SIZE as i64);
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
        let size = pages * PAGE_SIZE;
        count(ops, id, node_for_phys(phys.raw()), item, -(size as i64));
        uncharge(ops, id, size);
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
pub use charged::{
    __drain_for_test, charge_block_anyway, charge_first, charge_frame, make_up_for_tables, stocked,
    tasks_moved, KernelCharge, BATCH,
};
#[cfg(feature = "cgroup")]
pub(crate) use charged::{charge_table, drain, uncharge_frame};

/// Nobody is charged without memory cgroups.
#[cfg(not(feature = "cgroup"))]
mod uncharged {
    use super::KernelItem;
    use crate::reclaim::ReclaimTicket;
    use crate::{PhysAddr, PhysFrame};

    #[derive(Debug, Default)]
    pub struct KernelCharge(());

    impl KernelCharge {
        pub const NONE: Self = Self(());

        #[must_use]
        pub fn current(_bytes: u64) -> Option<Self> {
            Some(Self::NONE)
        }

        #[must_use]
        pub fn of(_item: KernelItem, _bytes: u64) -> Option<Self> {
            Some(Self::NONE)
        }

        #[must_use]
        pub fn waiting(_item: KernelItem, _bytes: u64) -> Option<Self> {
            Some(Self::NONE)
        }

        #[must_use]
        pub fn waiting_on(_item: KernelItem, _node: usize, _bytes: u64) -> Option<Self> {
            Some(Self::NONE)
        }

        #[must_use]
        pub fn anyway(_item: KernelItem, _bytes: u64) -> Self {
            Self::NONE
        }

        #[must_use]
        pub fn current_anyway(_bytes: u64) -> Self {
            Self::NONE
        }

        #[must_use]
        pub fn more(&self, _bytes: u64) -> Option<Self> {
            Some(Self::NONE)
        }

        pub fn more_anyway(&self, _bytes: u64) -> Self {
            Self::NONE
        }

        pub fn place(&self) -> (u32, usize) {
            (0, 0)
        }

        pub(crate) fn charge_table(&self, _phys: PhysAddr) {}

        pub fn is_charged_to(&self, _id: u32) -> bool {
            false
        }

        pub fn bytes(&self) -> u64 {
            0
        }
    }

    #[must_use]
    pub fn charge_frame(_frame: PhysFrame, _item: KernelItem) -> bool {
        true
    }

    #[inline]
    pub fn charge_block_anyway(_frame: PhysFrame, _order: u8, _item: KernelItem) {}

    #[inline]
    #[must_use]
    pub fn charge_first(_size: u64) -> bool {
        true
    }

    #[inline]
    pub(crate) fn charge_table(_phys: PhysAddr, _refusable: bool) -> Result<(), ReclaimTicket> {
        Ok(())
    }

    #[inline]
    pub(crate) fn uncharge_frame(_phys: PhysAddr, _word: u32, _pages: u64) {}

    pub fn make_up_for_tables() -> bool {
        true
    }

    #[doc(hidden)]
    pub fn __drain_for_test() {}
}

#[cfg(not(feature = "cgroup"))]
pub use uncharged::{
    __drain_for_test, charge_block_anyway, charge_first, charge_frame, make_up_for_tables,
    KernelCharge,
};
#[cfg(not(feature = "cgroup"))]
pub(crate) use uncharged::{charge_table, uncharge_frame};

/// The new frame at `phys` is a page table of a program. Whoever is charged for `space` is
/// charged for it ([`KernelCharge::charge_table`]), or the current task without one
/// ([`charge_table`], which refuses nothing here).
pub(crate) fn charge_table_to(
    space: Option<&KernelCharge>,
    phys: crate::PhysAddr,
) -> Result<(), crate::reclaim::ReclaimTicket> {
    match space {
        Some(space) => {
            space.charge_table(phys);
            Ok(())
        }
        None => charge_table(phys, false),
    }
}
