// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Software [`IommuHw`] model for tests (io, bus and driver crates).
//!
//! It walks the real NARF page tables the way a unit would, but has no
//! device table, command queue or IOTLB: it records each backend call so
//! tests can check ordering (PTEs cleared before the invalidation, IOVA
//! only reusable after it completed) and can fail invalidations on
//! demand. It is never registered by the boot path and proves nothing
//! about AMD-Vi / VT-d / SMMU silicon.

extern crate alloc;

use alloc::sync::Weak;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbVec;

use crate::iommu::{self, Bdf, IommuDomain, IommuHw, PageTableFormat};
use crate::IoError;

/// Push with the storage reserved outside the lock (the tip
/// pre-reserved shape, on arena storage); bounded, with the
/// ordinary allocating push as the exhaustion fallback.
fn tcb_push_pre_reserved<T>(lock: &IrqSafeSpinLock<TcbVec<T>>, item: T) {
    for _ in 0..4 {
        let (len, capacity) = {
            let guard = lock.lock();
            (guard.len(), guard.capacity())
        };
        if capacity > len {
            break;
        }
        let mut spare = TcbVec::new();
        if spare
            .try_reserve_exact((len + 1).max(capacity.saturating_mul(2)).max(4))
            .is_err()
        {
            break;
        }
        let old = {
            let mut guard = lock.lock();
            if guard.capacity() > guard.len() {
                break;
            }
            if spare.capacity() <= guard.len() {
                continue;
            }
            spare.append(&mut guard);
            core::mem::replace(&mut *guard, spare)
        };
        drop(old);
        break;
    }
    lock.lock().push(item);
}

/// One recorded backend call.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ModelEvent {
    Attach {
        bdf: Bdf,
        domain_id: u16,
        root: u64,
    },
    Detach {
        bdf: Bdf,
        domain_id: u16,
    },
    /// `enable_per_domain` blocked unattached requesters.
    BlockUnattached,
    /// `cleared`: every page of the range was absent from the domain's
    /// table when the invalidation was issued (`None` = no attached
    /// device, so no root to walk).
    Flush {
        domain_id: u16,
        iova: u64,
        len: u64,
        cleared: Option<bool>,
        ok: bool,
    },
}

/// Recording backend. Coherent walker.
#[derive(Debug)]
pub struct ModelIommu {
    format: PageTableFormat,
    fail_flush: AtomicBool,
    fail_sync_map: AtomicBool,
    fail_flush_call: AtomicUsize,
    flush_calls: AtomicUsize,
    fail_detach: AtomicBool,
    fail_block: AtomicBool,
    events: IrqSafeSpinLock<TcbVec<ModelEvent>>,
    roots: IrqSafeSpinLock<TcbVec<(u16, u64)>>,
    /// Domain whose paging lock the backend callbacks probe.
    probe: IrqSafeSpinLock<Option<Weak<IommuDomain>>>,
    /// Set when a backend callback ran with the probed domain's
    /// paging lock held — the deadlock shape claim/install removes.
    saw_paging_lock_held: AtomicBool,
}

impl ModelIommu {
    pub const fn new(format: PageTableFormat) -> Self {
        Self {
            format,
            fail_flush: AtomicBool::new(false),
            fail_sync_map: AtomicBool::new(false),
            fail_flush_call: AtomicUsize::new(0),
            flush_calls: AtomicUsize::new(0),
            fail_detach: AtomicBool::new(false),
            fail_block: AtomicBool::new(false),
            events: IrqSafeSpinLock::new(TcbVec::new()),
            roots: IrqSafeSpinLock::new(TcbVec::new()),
            probe: IrqSafeSpinLock::new(None),
            saw_paging_lock_held: AtomicBool::new(false),
        }
    }

    /// Make every following `flush_iotlb` fail (invalidation timeout).
    pub fn set_fail_flush(&self, fail: bool) {
        self.fail_flush.store(fail, Ordering::SeqCst);
    }

    /// Time out map publication and its rollback invalidation.
    pub fn set_fail_sync_map(&self, fail: bool) {
        self.fail_sync_map.store(fail, Ordering::SeqCst);
    }

    /// Fail exactly the selected following flush (one-based), for partial
    /// teardown fixtures. `None` disables this fault and resets the counter.
    pub fn set_fail_flush_on_call(&self, call: Option<usize>) {
        self.flush_calls.store(0, Ordering::SeqCst);
        self.fail_flush_call
            .store(call.unwrap_or(0), Ordering::SeqCst);
    }

    /// Make every following `detach` fail (blocking-entry invalidation
    /// timeout): the device stays attached and able to translate.
    pub fn set_fail_detach(&self, fail: bool) {
        self.fail_detach.store(fail, Ordering::SeqCst);
    }

    /// Make every following `block_unattached` fail (blocking-entry
    /// invalidation timeout): per-domain mode must not be entered.
    pub fn set_fail_block(&self, fail: bool) {
        self.fail_block.store(fail, Ordering::SeqCst);
    }

    /// Probe `domain`'s paging lock from every backend callback.
    pub fn set_probe(&self, domain: &alloc::sync::Arc<IommuDomain>) {
        *self.probe.lock() = Some(alloc::sync::Arc::downgrade(domain));
        self.saw_paging_lock_held.store(false, Ordering::SeqCst);
    }

    /// Whether any backend callback ran with the probed domain's
    /// paging lock held.
    pub fn saw_paging_lock_held(&self) -> bool {
        self.saw_paging_lock_held.load(Ordering::SeqCst)
    }

    fn note_callback(&self) {
        let domain = self.probe.lock().as_ref().and_then(Weak::upgrade);
        if let Some(domain) = domain {
            if domain.paging_lock_held_for_test() {
                self.saw_paging_lock_held.store(true, Ordering::SeqCst);
            }
        }
    }

    /// Snapshot of recorded calls.
    pub fn events(&self) -> Vec<ModelEvent> {
        // Snapshot storage reserved outside the lock (tip
        // pre-reserved shape); the locked section only copies.
        loop {
            let len = self.events.lock().len();
            let mut out = Vec::new();
            if out.try_reserve_exact(len).is_err() {
                return self.events.lock().iter().copied().collect();
            }
            let guard = self.events.lock();
            if guard.len() > out.capacity() {
                continue;
            }
            out.extend(guard.iter().copied());
            return out;
        }
    }

    /// Forget recorded calls only (attached roots stay walkable).
    pub fn clear_events(&self) {
        self.events.lock().clear();
    }

    /// Forget recorded calls and roots.
    pub fn clear(&self) {
        self.events.lock().clear();
        self.roots.lock().clear();
        self.fail_flush.store(false, Ordering::SeqCst);
        self.fail_sync_map.store(false, Ordering::SeqCst);
        self.set_fail_flush_on_call(None);
        self.fail_detach.store(false, Ordering::SeqCst);
        *self.probe.lock() = None;
        self.saw_paging_lock_held.store(false, Ordering::SeqCst);
    }

    /// Reset NARF's IOMMU state, then enter `PerDomain` with this model.
    pub fn install(&'static self) -> Result<(), IoError> {
        iommu::__reset_for_test();
        self.clear();
        iommu::enable_per_domain(self)
    }
}

impl IommuHw for ModelIommu {
    fn name(&self) -> &'static str {
        "model"
    }

    fn format(&self) -> PageTableFormat {
        self.format
    }

    fn coherent_walk(&self) -> bool {
        true
    }

    fn attach(&self, bdf: Bdf, domain_id: u16, root: u64, _levels: u8) -> Result<(), IoError> {
        self.note_callback();
        tcb_push_pre_reserved(&self.roots, (domain_id, root));
        tcb_push_pre_reserved(
            &self.events,
            ModelEvent::Attach {
                bdf,
                domain_id,
                root,
            },
        );
        Ok(())
    }

    fn block_unattached(&self) -> Result<(), IoError> {
        if self.fail_block.load(Ordering::SeqCst) {
            return Err(IoError::Timeout);
        }
        tcb_push_pre_reserved(&self.events, ModelEvent::BlockUnattached);
        Ok(())
    }

    fn detach(&self, bdf: Bdf, domain_id: u16) -> Result<(), IoError> {
        self.note_callback();
        if self.fail_detach.load(Ordering::SeqCst) {
            return Err(IoError::Timeout);
        }
        tcb_push_pre_reserved(&self.events, ModelEvent::Detach { bdf, domain_id });
        Ok(())
    }

    fn sync_map(&self, _: u16, _: u64, _: u64) -> Result<(), IoError> {
        self.note_callback();
        if self.fail_sync_map.load(Ordering::SeqCst) {
            Err(IoError::Timeout)
        } else {
            Ok(())
        }
    }

    fn flush_iotlb(&self, domain_id: u16, iova: u64, len: u64) -> Result<(), IoError> {
        self.note_callback();
        let root = self
            .roots
            .lock()
            .iter()
            .find(|(d, _)| *d == domain_id)
            .map(|(_, r)| *r);
        let cleared = root.map(|root| {
            (0..len.div_ceil(4096))
                .all(|i| iommu::walk(self.format, root, iova + (i << 12)).is_none())
        });
        let call = self.flush_calls.fetch_add(1, Ordering::SeqCst) + 1;
        let map_timeout = self.fail_sync_map.load(Ordering::SeqCst);
        let ok = !map_timeout
            && !self.fail_flush.load(Ordering::SeqCst)
            && self.fail_flush_call.load(Ordering::SeqCst) != call;
        tcb_push_pre_reserved(
            &self.events,
            ModelEvent::Flush {
                domain_id,
                iova,
                len,
                cleared,
                ok,
            },
        );
        if ok {
            Ok(())
        } else if map_timeout {
            Err(IoError::Timeout)
        } else {
            Err(IoError::NotMapped)
        }
    }
}
