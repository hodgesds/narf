// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source: mm/memcontrol.c (mem_cgroup_sk_alloc,
// mem_cgroup_sk_charge, mem_cgroup_sk_uncharge, consume_stock, refill_stock,
// drain_all_stock), include/linux/memcontrol.h
// (mem_cgroup_under_socket_pressure), mm/vmpressure.c (vmpressure).

//! The memory cgroup that the buffers of a socket are charged to.
//!
//! A socket belongs to the cgroup of the task that made or accepted it, for as
//! long as it lives, whatever task or interrupt queues something in it. Its
//! buffers are charged in whole pages. A charge walks the cgroup and all above
//! it, so each CPU takes [`BATCH`] pages at a time and hands them out from a
//! stock of its own: a socket that gives back and takes pages for each packet
//! touches a word of its CPU and nothing that CPUs share.
//!
//! Pages in a stock are charged to their cgroup, as in Linux, but no socket has
//! them. They go back when the CPU serves another cgroup, when a cgroup above
//! them runs into its limit, and when their cgroup is removed.
//!
//! A charge is made with the lock of a socket held, so one that is refused
//! cannot reclaim. It leaves that to the kswapd and fails, and who has let go of
//! the lock may ask for room ([`SockMemcg::make_room`]) and try again. What has
//! arrived is charged past the limit instead, as in Linux (`GFP_ATOMIC` in
//! `gfp_memcg_charge`): a cgroup whose page cache is at `memory.max`, which is
//! where it ends up, would lose packets otherwise.

#[cfg(feature = "cgroup")]
mod charged {
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicU64, Ordering};

    use narf_lib::percpu::{current_cpu, MAX_CPUS};

    use crate::frame::PAGE_SIZE;
    use crate::memcg::{self, MemcgOps};

    /// Pages that a CPU charges at a time, and the most that it keeps
    /// (Linux `MEMCG_CHARGE_BATCH`).
    pub const BATCH: u32 = 64;

    /// Pages charged to one cgroup that a CPU may hand out: the cgroup's id in
    /// the upper half, their number in the lower. 0 is none.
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

    /// `refill_stock`: keep `pages` charged pages of `id` here. What the stock
    /// has of another cgroup goes back, and so does all of it past [`BATCH`].
    fn refill(ops: &MemcgOps, id: u32, pages: u32) {
        let stock = this_stock();
        let mut now = stock.load(Ordering::Acquire);
        loop {
            let (owner, left) = unpack(now);
            let (keep, back) = if owner == id || left == 0 {
                match left.saturating_add(pages) {
                    all if all > BATCH => (0, (id, all)),
                    all => (pack(id, all), (0, 0)),
                }
            } else if pages > BATCH {
                (0, (id, pages))
            } else {
                (pack(id, pages), (owner, left))
            };
            // Emptied for more than fits, with pages of another in it.
            let also = (keep == 0 && owner != id).then_some((owner, left));
            match stock.compare_exchange_weak(now, keep, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => {
                    for (id, pages) in [Some(back), also].into_iter().flatten() {
                        if pages != 0 {
                            (ops.sock_uncharge)(id, bytes(pages));
                        }
                    }
                    return;
                }
                Err(actual) => now = actual,
            }
        }
    }

    /// `drain_all_stock`: give back what the CPUs keep of cgroup `root` and
    /// those below it, for sockets and for the kernel. Whether that was
    /// anything. Allocation-free, and may be called with any lock held.
    pub fn drain(root: u32) -> bool {
        let Some(ops) = memcg::installed() else {
            return false;
        };
        let mut drained = crate::kmem::drain(root);
        let cpus = narf_lib::smp::cpu_id_bound().min(MAX_CPUS);
        for stock in &STOCKS[..cpus] {
            let (id, pages) = unpack(stock.0.load(Ordering::Acquire));
            if pages == 0 || !(ops.within)(id, root) {
                continue;
            }
            // Whatever is there by now goes back.
            let (id, pages) = unpack(stock.0.swap(0, Ordering::AcqRel));
            if pages != 0 {
                (ops.sock_uncharge)(id, bytes(pages));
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
        let cpus = narf_lib::smp::cpu_id_bound().min(MAX_CPUS);
        STOCKS[..cpus]
            .iter()
            .map(|stock| unpack(stock.0.load(Ordering::Acquire)))
            .filter(|&(id, pages)| pages != 0 && (ops.within)(id, root))
            .map(|(_, pages)| u64::from(pages))
            .sum()
    }

    /// A cgroup that sockets are charged to. Its id is not given to another
    /// while this exists, even if the cgroup is removed (`css_tryget`).
    #[derive(Debug)]
    struct Pin(u32);

    impl Drop for Pin {
        fn drop(&mut self) {
            if let Some(ops) = memcg::installed() {
                if (ops.sock_put)(self.0) {
                    // Nobody else would empty the stocks of a removed cgroup.
                    drain(self.0);
                }
            }
        }
    }

    /// See the [module](self).
    #[derive(Clone, Debug, Default)]
    pub struct SockMemcg(Option<Arc<Pin>>);

    impl SockMemcg {
        /// `mem_cgroup_sk_alloc`: the cgroup of the calling task. None outside
        /// of a task, and for one in the root cgroup.
        pub fn current() -> Self {
            Self::of_current().unwrap_or_default()
        }

        fn of_current() -> Option<Self> {
            let ops = memcg::installed()?;
            let pid = crate::cgroup_charge::current_charge_pid()?;
            let id = (ops.sock_get)(pid);
            (id != 0).then(|| Self(Some(Arc::new(Pin(id)))))
        }

        /// Whether there is a cgroup to charge.
        pub fn is_some(&self) -> bool {
            self.0.is_some()
        }

        /// `mem_cgroup_sk_charge`: charge `pages` pages. `false`, with nothing
        /// charged, when a `memory.max` on the way up refuses them. With
        /// `force` they are charged past it (`__GFP_NOFAIL`).
        #[must_use]
        pub fn charge(&self, pages: u32, force: bool) -> bool {
            let Some(id) = self.0.as_ref().map(|pin| pin.0) else {
                return true;
            };
            pages == 0 || consume(id, pages) || charge_slow(id, pages, force)
        }

        /// `mem_cgroup_sk_uncharge`.
        pub fn uncharge(&self, pages: u32) {
            if let (Some(pin), Some(ops)) = (&self.0, memcg::installed()) {
                if pages != 0 {
                    refill(ops, pin.0, pages);
                }
            }
        }

        /// Get room for `pages` more pages at a `memory.max`, for a caller that
        /// may take the locks of the page cache: clean pages of the cgroup go,
        /// as for any charge of a task. Whether there is some now.
        pub fn make_room(&self, pages: u32) -> bool {
            let (Some(pin), Some(ops)) = (&self.0, memcg::installed()) else {
                return false;
            };
            let pages = pages.clamp(1, BATCH);
            match (ops.sock_charge)(pin.0, bytes(pages), false) {
                Ok(()) => {
                    refill(ops, pin.0, pages);
                    true
                }
                Err(full) => memcg::reclaim_file_at_limit(full, pages as usize) != 0,
            }
        }

        /// `mem_cgroup_sk_under_memory_pressure`: reclaim from the cgroup, or
        /// from one above it, got little within the last second.
        pub fn under_pressure(&self) -> bool {
            match (&self.0, memcg::installed()) {
                (Some(pin), Some(ops)) => (ops.sock_pressure)(pin.0),
                _ => false,
            }
        }
    }

    /// `try_charge_memcg` for a caller that cannot wait.
    #[cold]
    #[inline(never)]
    fn charge_slow(id: u32, pages: u32, force: bool) -> bool {
        let Some(ops) = memcg::installed() else {
            return true;
        };
        if pages < BATCH && (ops.sock_charge)(id, bytes(BATCH), false).is_ok() {
            refill(ops, id, BATCH - pages);
            return true;
        }
        let mut refused = (ops.sock_charge)(id, bytes(pages), false);
        if let Err(full) = refused {
            if full != 0 && drain(full) {
                refused = (ops.sock_charge)(id, bytes(pages), false);
            }
        }
        match refused {
            Ok(()) => true,
            Err(_) if force => (ops.sock_charge)(id, bytes(pages), true).is_ok(),
            Err(full) => {
                (ops.sock_refused)(full);
                memcg::request_room(full, u64::from(pages));
                false
            }
        }
    }
}

#[cfg(feature = "cgroup")]
pub use charged::{drain, stocked, SockMemcg, BATCH};

/// Nothing is charged without memory cgroups.
#[cfg(not(feature = "cgroup"))]
#[derive(Clone, Debug, Default)]
pub struct SockMemcg(());

#[cfg(not(feature = "cgroup"))]
impl SockMemcg {
    pub fn current() -> Self {
        Self(())
    }

    pub fn is_some(&self) -> bool {
        false
    }

    #[must_use]
    pub fn charge(&self, _pages: u32, _force: bool) -> bool {
        true
    }

    pub fn uncharge(&self, _pages: u32) {}

    pub fn make_room(&self, _pages: u32) -> bool {
        false
    }

    pub fn under_pressure(&self) -> bool {
        false
    }
}
