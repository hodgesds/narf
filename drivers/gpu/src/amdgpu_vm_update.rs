// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md#linux-kernel-credits.

//! Page-table updates that wait for jobs, after `amdgpu_vm_clear_freed` and
//! `vm->last_update`.
//!
//! An edit of an address space changes the mapping records at once. Its page
//! tables must keep the old translations until the jobs that may use them are
//! gone, so what is to be written waits in the space's queue, and the ioctl
//! returns. Linux gives the write to the VM's scheduler entity, which runs it
//! behind the fences of the root's reservation; here the CPU writes the
//! tables, and a task of the space does it once the jobs are gone.
//!
//! The queue is in order. An edit that needs no job to end waits too if there
//! is one before it, since it may map what that one clears. A job submitted
//! after an edit waits for it in its ring's queue ([`Update`]), as
//! `amdgpu_cs_vm_handling` adds `vm->last_update` to the job's fences.
//!
//! Edits are queued and made under the card's placement gate, which a reset
//! and a relocation hold too. Who waits for jobs with the gate in hand makes
//! the edits meanwhile ([`make_edits`]): those jobs can be behind one.
use super::pt::Node;
use super::*;
use core::sync::atomic::{AtomicU8, Ordering};
use narf_lib::tcb_arena::{TcbArc, TcbVec, TcbWeak};
use narf_lib::tcb_map::TcbQueue;

const QUEUED: u8 = 0;
const MADE: u8 = 1;
const LOST: u8 = 2;

/// The fence of one edit: what `amdgpu_vm_clear_freed` leaves in
/// `vm->last_update`.
#[derive(Debug)]
pub(crate) struct Update {
    state: AtomicU8,
    /// For a sync_file, which holds the fence itself.
    self_weak: TcbWeak<Self>,
}

impl Update {
    pub(crate) fn new() -> TcbArc<Self> {
        TcbArc::new_cyclic(|self_weak| Self {
            state: AtomicU8::new(QUEUED),
            self_weak: self_weak.clone(),
        })
    }

    /// Whether the tables have the edit: `None` while it is queued, an error
    /// once the card was lost before.
    pub(crate) fn made(&self) -> Option<Result<(), FsError>> {
        match self.state.load(Ordering::Acquire) {
            QUEUED => None,
            MADE => Some(Ok(())),
            _ => Some(Err(FsError::NoDevice)),
        }
    }

    /// The first end counts: a fence that failed stays so.
    fn end(&self, state: u8) {
        let _ = self
            .state
            .compare_exchange(QUEUED, state, Ordering::AcqRel, Ordering::Acquire);
    }

    #[cfg(feature = "kernel-test")]
    pub(crate) fn end_for_test(&self, lost: bool) {
        self.end(if lost { LOST } else { MADE });
    }
}

impl crate::drm::syncobj::DmaFence for Update {
    fn is_signalled(&self) -> bool {
        self.made().is_some()
    }
    fn wait(&self, timeout_ns: u64) -> bool {
        let timeout_ms = timeout_ns.div_ceil(1_000_000);
        let deadline = narf_time::Deadline::after_ns(timeout_ns);
        // Iteration ceiling (#963): it only fires if the clock does not
        // advance as modelled.
        let ceiling = crate::fixture_deadline::ceiling_for_ms(timeout_ms, 100);
        let mut iterations = 0u64;
        while self.made().is_none() {
            iterations += 1;
            if iterations >= ceiling || deadline.expired() {
                return false;
            }
            narf_scheduler::block_on_spin(narf_time::SleepUntil::new(
                narf_time::Deadline::after_us(100).as_instant(),
            ));
        }
        true
    }
    /// Only the edit ends it, as for a job's fence.
    fn signal(&self) {}
    fn driver_name(&self) -> &str {
        "amdgpu"
    }
    fn drm_leaves(
        &self,
        _this: &TcbArc<dyn crate::drm::syncobj::DmaFence>,
    ) -> Option<Vec<TcbArc<dyn narf_filesystem::DrmFence>>> {
        Some(alloc::vec![
            self.self_weak.upgrade()? as TcbArc<dyn narf_filesystem::DrmFence>
        ])
    }
}

impl narf_filesystem::DrmFence for Update {
    fn is_signalled(&self) -> bool {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        self.made().is_some()
    }
    fn wait(&self, timeout_ms: u64) -> bool {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        crate::drm::syncobj::DmaFence::wait(self, timeout_ms.saturating_mul(1_000_000))
    }
    fn driver_name(&self) -> &str {
        "amdgpu"
    }
}

/// One edit whose records are changed and whose tables are not.
#[derive(Debug)]
struct Edit {
    /// The jobs that may still use the translations it takes away.
    // The worker and the placement owner sample the front under the lock.
    // Both can retain the same immutable tickets without allocating there.
    jobs: TcbArc<TcbVec<u64>>,
    /// The ranges to clear, by address and size.
    clear: Vec<(u64, u64)>,
    /// The entries to add then, in a tree of their own.
    tables: Option<Node>,
    /// The buffers behind the ranges, which outlive their entries.
    removed: TcbVec<TcbArc<MappedObject>>,
    update: TcbArc<Update>,
}
impl Drop for Edit {
    /// Made, or its address space is gone, and every translation with it.
    fn drop(&mut self) {
        self.update.end(MADE);
    }
}

/// The edits of an address space that wait, in order.
#[derive(Debug, Default)]
pub(super) struct Edits {
    queue: TcbQueue<Edit>,
    /// A task makes them ([`serve`]).
    served: bool,
}

/// Make the edits of `gate`'s card whose jobs are gone. Says whether any is
/// left.
pub(crate) fn make_edits(gate: &crate::amdgpu_gem::PlacementGuard) -> bool {
    let mut left = false;
    for vm in live_spaces(Some(gate.card())) {
        vm.make_edits();
        left |= vm.last_update().is_some();
    }
    left
}

impl VmState {
    /// Have a task make the edits that are left, unless one does already.
    pub(crate) fn serve_edits(&self) {
        {
            let mut edits = self.edits.lock();
            if edits.served || edits.queue.is_empty() {
                return;
            }
            edits.served = true;
        }
        narf_scheduler::spawn(serve(TcbArc::downgrade(&self.0)));
    }
}

/// Make the edits of an address space as their jobs go, until none is left or
/// the space is. If the card is lost, the edits stay queued, because its
/// tables may not be written, and whoever waits for them is told.
pub(super) async fn serve(space: TcbWeak<VmInner>) {
    loop {
        // Not held while waiting: the space goes with its file.
        let next = space.upgrade().and_then(|vm| {
            let mut edits = vm.edits.lock();
            let jobs = edits.queue.front().map(|edit| edit.jobs.clone());
            edits.served = jobs.is_some();
            vm.card.zip(jobs)
        });
        let Some((card, jobs)) = next else {
            return;
        };
        let gate = match crate::amdgpu_cs::wait_gone(card, &jobs).await {
            Ok(()) => crate::amdgpu_cs::lock_serving(card).await,
            Err(error) => Err(error),
        };
        let Some(vm) = space.upgrade() else {
            return;
        };
        match gate {
            Ok(gate) => {
                vm.make_edits();
                drop(gate);
            }
            Err(_) => {
                let mut edits = vm.edits.lock();
                edits.served = false;
                for edit in edits.queue.iter() {
                    edit.update.end(LOST);
                }
                drop(edits);
                crate::amdgpu_fence_navi22::notify_change();
                return;
            }
        }
    }
}

impl VmInner {
    /// The last edit that is still queued, which a job submitted now has to
    /// wait for: `vm->last_update`.
    pub(crate) fn last_update(&self) -> Option<TcbArc<Update>> {
        self.edits
            .lock()
            .queue
            .back()
            .map(|edit| edit.update.clone())
    }

    /// The last job of each context in this space, unless all of them are
    /// gone. A failed fence wakes its clients before the hardware has stopped
    /// using the mappings, so its end alone does not count.
    pub(super) fn running_jobs(&self) -> Vec<u64> {
        let jobs = self.last_jobs();
        match self.card {
            Some(card) if !crate::amdgpu_cs::jobs_gone(card, &jobs) => jobs,
            _ => Vec::new(),
        }
    }

    /// Whether an edit that takes translations away from `jobs` has to be
    /// queued. One behind another edit has to be in any case.
    pub(super) fn queues_edit(&self, jobs: &[u64]) -> bool {
        !jobs.is_empty() || !self.edits.lock().queue.is_empty()
    }

    /// Whether an edit that is still queued took away a mapping of `object`,
    /// which jobs can use until then.
    pub(super) fn unmaps(&self, object: &TcbArc<crate::amdgpu_gem::GemObject>) -> bool {
        self.edits.lock().queue.iter().any(|edit| {
            edit.removed
                .iter()
                .any(|mapped| TcbArc::ptr_eq(&mapped.object, object))
        })
    }

    fn queue_edit(
        &self,
        jobs: Vec<u64>,
        clear: Vec<(u64, u64)>,
        tables: Option<Node>,
        removed: TcbVec<TcbArc<MappedObject>>,
    ) {
        let edit = Edit {
            jobs: TcbArc::new(jobs.into()),
            clear,
            tables,
            removed,
            update: Update::new(),
        };
        self.edits.lock().queue.push_back(edit);
    }

    /// Cut the entries of the edits that are queued at page `page`, as
    /// [`Self::cut_range`] does those of the tables: the edit that is to come
    /// clears a part of what they map.
    pub(super) fn cut_queued(&self, page: u64) -> Result<(), FsError> {
        let mut edits = self.edits.lock();
        let heap = self.committed_heap();
        let mut result = Ok(());
        for tables in edits
            .queue
            .iter_mut()
            .filter_map(|edit| edit.tables.as_mut())
        {
            result = tables.cut(&self.geometry, page, heap.as_ref());
            if result.is_err() {
                break;
            }
        }
        if let Some(heap) = &heap {
            commit(heap);
        }
        result
    }

    /// Bring the tables of the edits that are queued into `heap`, as
    /// `place_tables` does those of the space.
    pub(super) fn place_queued(&self, heap: &TableHeap) -> Result<(), FsError> {
        let mut result = Ok(());
        for tables in self
            .edits
            .lock()
            .queue
            .iter_mut()
            .filter_map(|edit| edit.tables.as_mut())
        {
            result = result.and(Self::place_node(tables, heap));
        }
        commit(heap);
        result
    }

    /// `amdgpu_vm_clear_freed`: take the entries of `ranges`, whose records are
    /// gone, out of the tables once `jobs` are gone, and release the buffers
    /// `removed` only then. At once if nothing has to be waited for.
    pub(super) fn clear_freed(
        &self,
        jobs: Vec<u64>,
        ranges: Vec<(u64, u64)>,
        removed: TcbVec<TcbArc<MappedObject>>,
    ) {
        if self.queues_edit(&jobs) {
            self.queue_edit(jobs, ranges, None, removed);
            return;
        }
        for (va, size) in ranges {
            // Counts what it clears.
            self.dematerialise(va, size);
        }
        self.release(removed);
    }

    /// Record `mapping` and queue its entries, with `replace` behind the end
    /// of what its range held: `jobs` may use that. The entries go into tables
    /// of their own now, because nobody is left to take an ENOMEM later.
    ///
    /// `kept` is asked once the mapping is recorded: the handle of its buffer
    /// may have been closed meanwhile (see the end of MAP in
    /// `dispatch_inner`).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn queue_mapping(
        &self,
        mapping: Mapping,
        object: Option<TcbArc<crate::amdgpu_gem::GemObject>>,
        address: &dyn Fn(u64) -> Option<(u64, u64)>,
        system: bool,
        bo_flags: u64,
        replace: bool,
        jobs: Vec<u64>,
        kept: &dyn Fn() -> bool,
    ) -> Result<(), FsError> {
        let (va, size) = (mapping.va, mapping.size);
        let mut tables = Some(self.build_tables(&mapping, address, system, bo_flags)?);
        let mut removed = TcbVec::new();
        let mut clear = Vec::new();
        if replace {
            self.cut_range(va, size)?;
            removed = self.clear(va, size)?;
            clear.push((va, size));
        }
        self.insert(mapping, object, false)?;
        let kept = kept();
        if !kept {
            removed.extend(self.unmap(va, size)?);
            tables = None;
        }
        if kept || replace {
            self.queue_edit(jobs, clear, tables, removed);
        }
        if kept {
            Ok(())
        } else {
            Err(FsError::NotFound)
        }
    }

    /// Make the edits whose jobs are gone, in order, up to the first with one
    /// that is not. The caller holds the card's placement gate.
    pub(crate) fn make_edits(&self) {
        let mut made = false;
        loop {
            let jobs = self
                .edits
                .lock()
                .queue
                .front()
                .map(|edit| edit.jobs.clone());
            let ready = match (self.card, jobs) {
                (Some(card), Some(jobs)) => crate::amdgpu_cs::jobs_gone(card, &jobs),
                (None, Some(_)) => true,
                (_, None) => false,
            };
            if !ready {
                break;
            }
            let Some(mut edit) = self.edits.lock().queue.pop_front() else {
                break;
            };
            for (va, size) in core::mem::take(&mut edit.clear) {
                // Those that walked these tables are gone, and later jobs are
                // behind this edit.
                drop(self.take_entries(va, size));
            }
            if let Some(tables) = edit.tables.take() {
                self.graft(tables);
            }
            drop(core::mem::take(&mut edit.removed));
            // Signals its fence.
            drop(edit);
            made = true;
        }
        if made {
            crate::amdgpu_fence_navi22::notify_change();
        }
    }
}
