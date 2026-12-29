// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Task-owned caller authority. Identity lookup is a control-path operation;
//! dispatch borrows an already bound owner and never searches the task index.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicPtr, AtomicU64, Ordering};
use core::task::{Context, Waker};
use narf_capabilities::{
    Cap, CapError, CapKind, CapSlot, CapTable, CapType, Grant, Read, Rights, Write,
};
use narf_lib::{
    id::DomainId,
    sync::SharedRegistryLock,
    tcb_arena::{TcbArc, TcbVec, TcbWeak},
};

use crate::TaskId;

const DOMAIN_MASK: u64 = 0xff;
const LIVE: u64 = 1 << 8;
const RETIRED: u64 = 1 << 9;
const IMAGE_STEP: u64 = 1 << 10;

/// Shared logical domain and admission state. Hardware trap neutralization is
/// separate: entering FRAME to service a trap does not replace its subject.
#[derive(Debug)]
pub(crate) struct DomainState(AtomicU64);

impl DomainState {
    pub(crate) fn new(domain: DomainId, live: bool) -> Self {
        Self(AtomicU64::new(
            IMAGE_STEP | u64::from(domain.raw()) | if live { LIVE } else { 0 },
        ))
    }

    #[inline]
    pub(crate) fn load(&self, order: Ordering) -> u8 {
        (self.0.load(order) & DOMAIN_MASK) as u8
    }

    /// Preserve terminal admission bits when a suspended scope restores its
    /// domain after a concurrent retirement. Ordinary switches usually do not
    /// change the value and need no atomic read/modify/write.
    pub(crate) fn store(&self, domain: u8, order: Ordering) {
        assert!(domain < 16, "invalid logical domain");
        let mut old = self.0.load(Ordering::Acquire);
        loop {
            let new = (old & !DOMAIN_MASK) | u64::from(domain);
            if new == old {
                return;
            }
            match self
                .0
                .compare_exchange_weak(old, new, order, Ordering::Relaxed)
            {
                Ok(_) => return,
                Err(observed) => old = observed,
            }
        }
    }
}

/// A bound submitting task's authority, retained by task state and dispatchers.
/// The arena handle proves storage lifetime; the admission word proves
/// current liveness. Authority, domain state, and watches live in the TCB
/// arena: dispatchers in any domain retain them, so none may be keyed to
/// the spawning task's slab.
pub struct CallerAuthority {
    id: TaskId,
    pub(crate) domain: TcbArc<DomainState>,
    caps: SharedRegistryLock<CapTable>,
    watchers: SharedRegistryLock<TcbVec<TcbWeak<AuthorityWatch>>>,
    /// Bootstrap ring-id record (issue #2543): minted ids,
    /// generation, already-bootstrapped latch. The dispatch
    /// gate admits a presented ring id only through this
    /// record plus the table entry it names.
    bootstrap_rings: SharedRegistryLock<crate::bootstrap_ring_admission::BootstrapRingRecord>,
}

impl core::fmt::Debug for CallerAuthority {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // `TcbWeak` has no `Debug`; the watcher list is not
        // diagnostic state worth printing anyway.
        f.debug_struct("CallerAuthority")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// Bootstrap cap marker types (#2543 enumerated set).
#[derive(Copy, Clone, Debug)]
pub struct BootstrapRing;
impl CapType for BootstrapRing {
    const KIND: CapKind = CapKind::Ring;
}
#[derive(Copy, Clone, Debug)]
pub struct BootstrapEndpoint;
impl CapType for BootstrapEndpoint {
    const KIND: CapKind = CapKind::Endpoint;
}
#[derive(Copy, Clone, Debug)]
pub struct BootstrapMemory;
impl CapType for BootstrapMemory {
    const KIND: CapKind = CapKind::SharedRegion;
}
#[derive(Copy, Clone, Debug)]
pub struct BootstrapClock;
impl CapType for BootstrapClock {
    const KIND: CapKind = CapKind::Timer;
}

/// Enumerated bootstrap set (#2543): slots 0..6 =
/// Task(Read), SubmissionRing(Write), CompletionRing(Read),
/// Endpoint(Write), Memory(Write), Clock(Read). Validated
/// by `bootstrap_slot_plan`, minted creator-gated via
/// `bootstrap_with`, installed transactionally (rollback
/// on failure). Perf: cold path, task creation only.
pub fn bootstrap_plan() -> crate::bootstrap_slot_plan::BootstrapPlan {
    use crate::bootstrap_slot_plan::{
        BootstrapEntry, BootstrapKind, BootstrapPlan, BootstrapRights,
    };
    BootstrapPlan::validate(&[
        BootstrapEntry {
            slot: 0,
            kind: BootstrapKind::Task,
            rights: BootstrapRights::READ,
        },
        BootstrapEntry {
            slot: 1,
            kind: BootstrapKind::SubmissionRing,
            rights: BootstrapRights::WRITE,
        },
        BootstrapEntry {
            slot: 2,
            kind: BootstrapKind::CompletionRing,
            rights: BootstrapRights::READ,
        },
        BootstrapEntry {
            slot: 3,
            kind: BootstrapKind::Endpoint,
            rights: BootstrapRights::WRITE,
        },
        BootstrapEntry {
            slot: 4,
            kind: BootstrapKind::Memory,
            rights: BootstrapRights::WRITE,
        },
        BootstrapEntry {
            slot: 5,
            kind: BootstrapKind::Clock,
            rights: BootstrapRights::READ,
        },
    ])
    .expect("enumerated bootstrap plan is well-formed")
}

impl CallerAuthority {
    /// Populate this task's bootstrap slots (#2543).
    /// Idempotent: an already-populated table is left alone.
    pub fn populate_bootstrap(&self) -> Result<usize, CapError> {
        if self.bootstrap_populated() {
            return Ok(self.bootstrap_count());
        }
        let creator = crate::creator::creator();
        let plan = bootstrap_plan();
        self.install_bootstrap_plan(&plan, &mut |entry| {
            use crate::bootstrap_slot_plan::BootstrapKind;
            match entry.kind {
                BootstrapKind::Task => {
                    let cap = Cap::<crate::Task, Read>::bootstrap_with(&creator)?;
                    self.install_bootstrap(&cap)
                }
                BootstrapKind::SubmissionRing => {
                    let cap = Cap::<BootstrapRing, Write>::bootstrap_with(&creator)?;
                    self.install_bootstrap(&cap)
                }
                BootstrapKind::CompletionRing => {
                    let cap = Cap::<BootstrapRing, Read>::bootstrap_with(&creator)?;
                    self.install_bootstrap(&cap)
                }
                BootstrapKind::Endpoint => {
                    let cap = Cap::<BootstrapEndpoint, Write>::bootstrap_with(&creator)?;
                    self.install_bootstrap(&cap)
                }
                BootstrapKind::Memory => {
                    let cap = Cap::<BootstrapMemory, Write>::bootstrap_with(&creator)?;
                    self.install_bootstrap(&cap)
                }
                BootstrapKind::Clock => {
                    let cap = Cap::<BootstrapClock, Read>::bootstrap_with(&creator)?;
                    self.install_bootstrap(&cap)
                }
            }
        })
    }

    pub(crate) fn prepared(id: TaskId, domain: DomainId) -> Self {
        Self {
            id,
            domain: TcbArc::new(DomainState::new(domain, false)),
            caps: SharedRegistryLock::new(CapTable::new()),
            watchers: SharedRegistryLock::new(TcbVec::new()),
            bootstrap_rings: SharedRegistryLock::new(
                crate::bootstrap_ring_admission::BootstrapRingRecord::new(),
            ),
        }
    }

    pub const fn task_id(&self) -> TaskId {
        self.id
    }

    /// Current execution-image generation, or Revoked after retirement/before
    /// publication. One acquire read; no registry, lock, or refcount traffic.
    #[inline]
    pub fn image(&self) -> Result<u64, CapError> {
        let state = self.domain.0.load(Ordering::Acquire);
        if state & (LIVE | RETIRED) != LIVE {
            return Err(CapError::Revoked);
        }
        Ok(state / IMAGE_STEP)
    }

    /// Check the same live image and read its logical domain coherently.
    #[inline]
    pub fn domain_for_image(&self, image: u64) -> Result<DomainId, CapError> {
        let state = self.domain.0.load(Ordering::Acquire);
        if state & (LIVE | RETIRED) != LIVE || state / IMAGE_STEP != image {
            return Err(CapError::Revoked);
        }
        Ok(DomainId::new((state & DOMAIN_MASK) as u8))
    }

    pub fn lookup(&self, presented: CapSlot) -> Result<CapSlot, CapError> {
        self.image()?;
        self.caps.lock().lookup(presented)
    }

    /// Resolve the fixed wire cap array under this owner's table lock only.
    /// Empty-cap operations never enter a cap-table critical section.
    pub fn validate_caps(&self, caps: &[CapSlot; 4]) -> Result<(), CapError> {
        if caps.iter().all(CapSlot::is_empty) {
            return Ok(());
        }
        self.image()?;
        let table = self.caps.lock();
        for cap in caps.iter().filter(|cap| !cap.is_empty()) {
            table.lookup(*cap)?;
        }
        Ok(())
    }

    pub fn install_bootstrap<T: CapType, R: Rights>(
        &self,
        cap: &Cap<T, R>,
    ) -> Result<u32, CapError> {
        let table = &mut *self.caps.lock();
        if self.domain.0.load(Ordering::Acquire) & RETIRED != 0 {
            return Err(CapError::Revoked);
        }
        table.install_bootstrap(cap)
    }

    /// Bootstrap census for this task (#2543): reserved-region
    /// slots populated at creation. Read-only forwarding to the
    /// table; no authority is granted or checked here.
    pub fn bootstrap_count(&self) -> usize {
        self.caps.lock().bootstrap_count()
    }

    /// Whether this task's bootstrap set was populated (#2543).
    pub fn bootstrap_populated(&self) -> bool {
        self.caps.lock().bootstrap_populated()
    }

    /// Mint this task's bootstrap ring ids (issue #2543):
    /// the Bootstrap syscall's SQ/CQ pair, recorded so a
    /// presented id can be admitted fail-closed. A second
    /// mint in the same generation is refused.
    pub fn mint_bootstrap_rings(
        &self,
        sq_id: u64,
        cq_id: u64,
    ) -> Result<(), crate::bootstrap_ring_admission::MintError> {
        self.bootstrap_rings.lock().mint(sq_id, cq_id)
    }

    /// Admit a presented ring id for `expected` side
    /// (issue #2543): only `Admit` may proceed to table
    /// resolution; every refusal collapses to the gate's
    /// `Revoked` at the syscall edge.
    pub fn admit_bootstrap_ring(
        &self,
        expected: crate::bootstrap_ring_admission::RingSide,
        presented: u64,
        presented_generation: u32,
    ) -> crate::bootstrap_ring_admission::RingAdmission {
        crate::bootstrap_ring_admission::admit_ring_id(
            &self.bootstrap_rings.lock(),
            expected,
            presented,
            presented_generation,
        )
    }

    /// Current bootstrap generation (issue #2543).
    pub fn bootstrap_generation(&self) -> u32 {
        self.bootstrap_rings.lock().generation()
    }

    /// Install a validated bootstrap plan as one
    /// transaction (issue #2543): entries install in slot
    /// order through `install_one` (the caller supplies
    /// the cap for each entry, since kinds are typed);
    /// the first failure rolls back the installed prefix
    /// in reverse order via the merged transaction
    /// decision, so a task never starts half-populated.
    /// Returns entries installed on commit.
    pub fn install_bootstrap_plan(
        &self,
        plan: &crate::bootstrap_slot_plan::BootstrapPlan,
        install_one: &mut dyn FnMut(
            crate::bootstrap_slot_plan::BootstrapEntry,
        ) -> Result<u32, CapError>,
    ) -> Result<usize, CapError> {
        use crate::bootstrap_install_rollback::{
            decide_transaction, judge_rollback, InstallOutcome, RollbackVerdict,
            TransactionDecision,
        };
        let entries: Vec<_> = plan.install_order().collect();
        let slots: Vec<u16> = entries.iter().map(|e| e.slot).collect();
        let mut outcomes = Vec::new();
        let mut positions: Vec<u32> = Vec::new();
        let mut first_err = None;
        for entry in &entries {
            match install_one(*entry) {
                Ok(position) => {
                    positions.push(position);
                    outcomes.push(InstallOutcome::Installed);
                }
                Err(e) => {
                    outcomes.push(match e {
                        CapError::CapTableFull => InstallOutcome::OutOfMemory,
                        CapError::RightsTooWeak => InstallOutcome::RightsRejected,
                        _ => InstallOutcome::SlotOccupied,
                    });
                    first_err = Some(e);
                    break;
                }
            }
        }
        match decide_transaction(&slots, &outcomes) {
            TransactionDecision::Commit { installed } => Ok(installed),
            TransactionDecision::Rollback { clear_count, .. } => {
                // Roll back the installed prefix in reverse
                // order; positions are in install order.
                let mut clear_outcomes = Vec::new();
                let mut table = self.caps.lock();
                for position in positions.iter().rev().take(clear_count) {
                    clear_outcomes.push(table.revoke_slot(*position));
                }
                drop(table);
                // A poisoned table must not be reused: retire
                // the authority so no dispatch resolves
                // through the half-cleared set.
                if let RollbackVerdict::PoisonedTable { .. } = judge_rollback(&clear_outcomes) {
                    self.retire();
                }
                // The ring record must not claim a bootstrap
                // whose caps were rolled back.
                self.bootstrap_rings.lock().revoke();
                Err(first_err.unwrap_or(CapError::Revoked))
            }
        }
    }

    pub fn transfer_to(
        &self,
        receiver: &Self,
        grant: CapSlot,
        cap: CapSlot,
    ) -> Result<u32, CapError> {
        if grant.rights & Grant::BITS == 0 {
            return Err(CapError::RightsTooWeak);
        }
        self.image()?;
        let (grant, cap) = {
            let table = self.caps.lock();
            (table.lookup(grant)?, table.lookup(cap)?)
        };
        let table = &mut *receiver.caps.lock();
        receiver.image()?;
        table.install_transfer(grant, cap)
    }

    /// Stop new admission before exit/reap. Existing owners can finish their
    /// cancellation protocol but cannot use retained memory as a live grant.
    pub(crate) fn retire(&self) {
        if self.domain.0.fetch_or(RETIRED, Ordering::AcqRel) & RETIRED == 0 {
            self.notify_dispatchers();
        }
    }

    /// Register a wait endpoint once at dispatcher binding. Only weak edges
    /// point from authority to workers, so closure cannot form a task cycle.
    pub fn watch(&self) -> TcbArc<AuthorityWatch> {
        let watch = TcbArc::new(AuthorityWatch {
            waker: SharedRegistryLock::new(None),
        });
        let mut watchers = self.watchers.lock();
        watchers.retain(|w| w.strong_count() != 0);
        watchers.push(TcbArc::downgrade(&watch));
        watch
    }

    pub fn notify_dispatchers(&self) {
        // Upgrade under the lock into an arena buffer, wake after
        // releasing it: a woken dispatcher may re-enter `watch`.
        let live: TcbVec<TcbArc<AuthorityWatch>> = self
            .watchers
            .lock()
            .iter()
            .filter_map(TcbWeak::upgrade)
            .collect();
        for watch in live.iter() {
            watch.wake();
        }
    }

    /// Successful exec invalidates sessions from the previous image. Overflow
    /// permanently retires the context instead of making an old binding live.
    pub(crate) fn replace_image(&self) {
        let _ = self
            .domain
            .0
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |old| {
                Some(old.checked_add(IMAGE_STEP).unwrap_or(old | RETIRED))
            });
        self.notify_dispatchers();
    }

    pub(crate) fn publish(&self) {
        let old = self.domain.0.fetch_or(LIVE, Ordering::Release);
        assert_eq!(
            old & (LIVE | RETIRED),
            0,
            "authority published twice or after retirement"
        );
    }
}

/// Unique task-creation/lifecycle control. Dispatcher handles cannot change
/// image identity or liveness. The scheduler separately owns final retirement.
#[derive(Debug)]
pub struct AuthorityControl {
    owner: TcbArc<CallerAuthority>,
}
impl AuthorityControl {
    pub fn retire(&self) {
        self.owner.retire();
    }
    pub fn replace_image(&self) {
        self.owner.replace_image();
    }
}

/// Create the authority and its lifecycle control together before publishing
/// either. A control token can never be obtained from an existing read handle.
pub fn create_user_authority(
    id: TaskId,
) -> Result<(TcbArc<CallerAuthority>, AuthorityControl), CapError> {
    let owner = TcbArc::new(CallerAuthority::prepared(id, DomainId::USERSPACE_K));
    let _ = owner.populate_bootstrap();
    let mut owners = OWNERS.lock();
    if owners_get(&owners, id).is_some() {
        return Err(CapError::Revoked);
    }
    let control = AuthorityControl {
        owner: owner.clone(),
    };
    owners.push((id, owner.clone()));
    Ok((owner, control))
}

#[cfg(feature = "kernel-test")]
impl CallerAuthority {
    pub fn __retire_for_test(&self) {
        self.retire();
    }
    pub fn __replace_image_for_test(&self) {
        self.replace_image();
    }
}

/// Retirement/image-change notification. The registration is cold; the gate
/// itself never locks this cell. Queue waiters arm then recheck admission.
#[derive(Debug)]
pub struct AuthorityWatch {
    waker: SharedRegistryLock<Option<Waker>>,
}
impl AuthorityWatch {
    pub fn register(&self, cx: &Context<'_>) {
        let mut waker = self.waker.lock();
        if !waker.as_ref().is_some_and(|w| w.will_wake(cx.waker())) {
            *waker = Some(cx.waker().clone());
        }
    }
    fn wake(&self) {
        let waker = self.waker.lock().take();
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

// Existing cross-task installation/transfer APIs need an administrative index.
// It is never consulted by the bound caller-validation path.
//
// Arena-backed linear table, not a heap map: registration can
// run inside a domain (spawn from a domain scope), and a
// `BTreeMap` node allocated there would key the registry to
// that domain for FRAME dispatch to fault on. Lookup is a
// cold control path (see `task_authority`), so linear scan
// over live tasks is the right trade; growth copies into a
// fresh arena buffer and never re-keys to the caller. The
// The `TcbArc<CallerAuthority>` payloads are arena-allocated
// too, so a dispatcher retaining an owner never faults on the
// spawning domain's slab.
static OWNERS: SharedRegistryLock<TcbVec<(TaskId, TcbArc<CallerAuthority>)>> =
    SharedRegistryLock::new(TcbVec::new());

fn owners_get(
    owners: &[(TaskId, TcbArc<CallerAuthority>)],
    id: TaskId,
) -> Option<&TcbArc<CallerAuthority>> {
    owners
        .iter()
        .find(|(task, _)| *task == id)
        .map(|(_, owner)| owner)
}

fn owners_remove(
    owners: &mut TcbVec<(TaskId, TcbArc<CallerAuthority>)>,
    id: TaskId,
) -> Option<TcbArc<CallerAuthority>> {
    let at = owners.iter().position(|(task, _)| *task == id)?;
    Some(owners.remove(at).1)
}

/// Prepare a user task before constructing its future. Spawn consumes this
/// same owner; compatibility task preparation does not create native grants.
pub fn prepare_user_authority(id: TaskId) -> TcbArc<CallerAuthority> {
    prepare(id, DomainId::USERSPACE_K)
}

pub(crate) fn prepare(id: TaskId, domain: DomainId) -> TcbArc<CallerAuthority> {
    let mut owners = OWNERS.lock();
    if let Some(owner) = owners_get(&owners, id) {
        return owner.clone();
    }
    let owner = TcbArc::new(CallerAuthority::prepared(id, domain));
    let _ = owner.populate_bootstrap();
    owners.push((id, owner.clone()));
    owner
}

/// Cold target selection for management APIs and dispatcher binding. Never
/// invoke this per submitted operation; retain the returned owner instead.
pub fn task_authority(id: TaskId) -> Option<TcbArc<CallerAuthority>> {
    owners_get(&OWNERS.lock(), id).cloned()
}

/// Drop an unpublished/retired task owner's administrative entry. Pointer
/// equality prevents an unrelated registration from being removed by cleanup.
pub fn release_caller_authority(control: &AuthorityControl) {
    let owner = &control.owner;
    owner.retire();
    let removed = {
        let mut owners = OWNERS.lock();
        if owners_get(&owners, owner.id).is_some_and(|entry| TcbArc::ptr_eq(entry, owner)) {
            owners_remove(&mut owners, owner.id)
        } else {
            None
        }
    };
    drop(removed);
}

pub(crate) fn unregister(id: TaskId) {
    let owner = owners_remove(&mut OWNERS.lock(), id);
    if let Some(owner) = owner {
        owner.retire();
    }
}

pub(crate) fn reset() {
    let old = core::mem::take(&mut *OWNERS.lock());
    for (_, owner) in old.iter() {
        owner.retire();
    }
}

/// Explicit fixture construction; absent from production builds.
#[cfg(feature = "kernel-test")]
pub fn __set_task_active_domain_for_test(id: TaskId, domain: DomainId) {
    let owner = prepare(id, domain);
    owner.domain.store(domain.raw(), Ordering::Release);
    let old = owner.domain.0.load(Ordering::Acquire);
    if old & (LIVE | RETIRED) == 0 {
        owner.publish();
    }
}

// Each executor owns its cell. Keep poll publication off other CPUs' cache
// lines, and avoid a locked read/modify/write for same-CPU nested polls.
// The cell names the polled slot's authority *handle* (not the payload):
// `TcbArc` has no raw-count reconstruction, so cloning the poll owner
// goes through the handle the exclusively-borrowed slot keeps live for
// the whole poll, direct resumes included.
#[repr(align(64))]
struct CurrentCell(AtomicPtr<TcbArc<CallerAuthority>>);
static CURRENT: [CurrentCell; narf_lib::percpu::MAX_CPUS] =
    [const { CurrentCell(AtomicPtr::new(core::ptr::null_mut())) }; narf_lib::percpu::MAX_CPUS];

pub(crate) struct CurrentGuard {
    cpu: usize,
    previous: *mut TcbArc<CallerAuthority>,
}

impl CurrentGuard {
    pub(crate) fn enter(owner: &TcbArc<CallerAuthority>) -> Self {
        let cpu = narf_lib::percpu::current_cpu();
        let previous = CURRENT[cpu].0.load(Ordering::Relaxed);
        CURRENT[cpu].0.store(
            owner as *const TcbArc<CallerAuthority> as *mut _,
            Ordering::Release,
        );
        Self { cpu, previous }
    }
}

impl Drop for CurrentGuard {
    fn drop(&mut self) {
        CURRENT[self.cpu].0.store(self.previous, Ordering::Release);
    }
}

pub(crate) fn clone_poll_owner() -> Option<TcbArc<CallerAuthority>> {
    let ptr = CURRENT[narf_lib::percpu::current_cpu()]
        .0
        .load(Ordering::Acquire);
    if ptr.is_null() {
        return None;
    }
    // SAFETY: CurrentGuard borrows the exclusively polled TaskSlot. That slot
    // pins the handle `ptr` names until its poll returns, including direct
    // resumes, so cloning through it is sound.
    Some(unsafe { &*ptr }.clone())
}

pub(crate) fn update_scope_domain(domain: u8) {
    if crate::stackful::update_current_authority_domain(domain) {
        return;
    }
    let ptr = CURRENT[narf_lib::percpu::current_cpu()]
        .0
        .load(Ordering::Acquire);
    if !ptr.is_null() {
        // SAFETY: synchronous domain entry/exit occurs inside the current
        // task's pinned poll. No reference escapes or crosses an await.
        unsafe { &*ptr }.domain.store(domain, Ordering::Release);
    }
}

/// Publish logical domain scope state before executing confined code. The
/// existing architecture domain rights transition remains owned by its guard.
#[must_use = "exit_domain_scope needs what the scope displaced"]
pub fn enter_domain_scope(domain: u8) -> narf_arch::AllocRouting {
    let _pin = crate::preempt_disable();
    let previous = narf_arch::enter_domain_scope(domain);
    update_scope_domain(domain);
    previous
}

pub fn exit_domain_scope(previous: narf_arch::AllocRouting) {
    let _pin = crate::preempt_disable();
    narf_arch::exit_domain_scope(previous);
    update_scope_domain(previous.domain());
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_authority_retained_owner_is_not_live() -> TestResult {
        let owner = CallerAuthority::prepared(TaskId(0xfa01_0001), DomainId::USERSPACE_K);
        if owner.image() != Err(CapError::Revoked) {
            return TestResult::Fail("prepared task admitted work");
        }
        owner.publish();
        let image = owner.image().unwrap();
        if owner.domain_for_image(image) != Ok(DomainId::USERSPACE_K) {
            return TestResult::Fail("wrong initial domain");
        }
        owner.replace_image();
        if owner.domain_for_image(image) != Err(CapError::Revoked) {
            return TestResult::Fail("old image remained usable");
        }
        let image = owner.image().unwrap();
        owner.retire();
        // A suspended domain guard can restore a byte after retirement, but
        // it must not restore its saved LIVE admission bit.
        owner
            .domain
            .store(DomainId::USERSPACE_K.raw(), Ordering::Release);
        if owner.domain_for_image(image) != Err(CapError::Revoked) {
            return TestResult::Fail("scope restore revived retired owner");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/authority",
        smoke_authority_retained_owner_is_not_live
    );

    fn smoke_authority_cap_slots_are_owner_local() -> TestResult {
        #[derive(Debug)]
        struct Endpoint;
        impl CapType for Endpoint {
            const KIND: narf_capabilities::CapKind = narf_capabilities::CapKind::Endpoint;
        }
        let a = CallerAuthority::prepared(TaskId(0xfa01_0002), DomainId::USERSPACE_K);
        let b = CallerAuthority::prepared(TaskId(0xfa01_0003), DomainId::USERSPACE_K);
        let cap: Cap<Endpoint, narf_capabilities::Read> =
            Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
        let position = a.install_bootstrap(&cap).unwrap();
        a.publish();
        b.publish();
        let mut presented = cap.slot();
        presented.index = position;
        if a.lookup(presented) != Ok(cap.slot()) {
            return TestResult::Fail("owner could not resolve installed cap");
        }
        if b.lookup(presented) != Err(CapError::Revoked) {
            return TestResult::Fail("foreign slot crossed task boundary");
        }
        cap.revoke();
        if a.lookup(presented) != Err(CapError::Revoked) {
            return TestResult::Fail("cached owner bypassed object revocation");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/authority",
        smoke_authority_cap_slots_are_owner_local
    );

    fn smoke_authority_scope_survives_suspension() -> TestResult {
        use core::sync::atomic::AtomicU32;
        static OUTCOME: AtomicU32 = AtomicU32::new(0);
        for own_stack in [false, true] {
            crate::__reset_queues_for_test();
            OUTCOME.store(0, Ordering::Relaxed);
            let future = async {
                let owner = task_authority(crate::current_task_id()).unwrap();
                let image = owner.image().unwrap();
                let previous = enter_domain_scope(DomainId::BPF.raw());
                let entered = owner.domain_for_image(image) == Ok(DomainId::BPF);
                crate::yield_now().await;
                let resumed = owner.domain_for_image(image) == Ok(DomainId::BPF)
                    && narf_arch::current_domain_byte() == DomainId::BPF.raw();
                exit_domain_scope(previous);
                let exited = owner.domain_for_image(image) == Ok(DomainId::USERSPACE_K);
                OUTCOME.store(u32::from(entered && resumed && exited), Ordering::Relaxed);
            };
            if own_stack {
                crate::spawn_stackful_with_options(
                    future,
                    crate::StackfulOptions {
                        domain: DomainId::USERSPACE_K,
                        ..Default::default()
                    },
                );
            } else {
                // Reports the domain from its first poll on and enters no scope of
                // its own: `spawn_with_spec_in_domain` opens one for each poll,
                // which never spans an await.
                crate::spawn_with_spec_reported_domain(
                    future,
                    crate::TaskSpec::default(),
                    DomainId::USERSPACE_K,
                );
            }
            crate::run_until_empty();
            if OUTCOME.load(Ordering::Relaxed) != 1 {
                return TestResult::Fail("logical scope lost across suspension");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/authority",
        smoke_authority_scope_survives_suspension
    );

    fn smoke_registry_grown_in_domain_readable_from_frame() -> TestResult {
        // Shared-registry contract: owners registered (map grown,
        // Arcs built under the lock) inside DRIVER_3 must be
        // readable and removable from FRAME, and the routing byte
        // must be restored on guard drop. On PKS hardware the
        // pre-fix registry faults here when DRIVER_3 grew it first.
        let base = 0xfa01_1000u64;
        {
            let _scope = crate::domain_scope::BuiltinDomainScope::enter(DomainId::DRIVER_3);
            if narf_arch::current_domain_byte() != DomainId::DRIVER_3.raw() {
                return TestResult::Fail("scope did not enter DRIVER_3");
            }
            for i in 0..64u64 {
                let _ = prepare(TaskId(base + i), DomainId::DRIVER_3);
            }
            if narf_arch::current_domain_byte() != DomainId::DRIVER_3.raw() {
                return TestResult::Fail("registry guard leaked routing byte");
            }
        }
        if narf_arch::current_domain_byte() != DomainId::FRAME.raw() {
            return TestResult::Fail("scope did not restore FRAME");
        }
        for i in 0..64u64 {
            if task_authority(TaskId(base + i)).is_none() {
                return TestResult::Fail("owner registered in domain unreadable from FRAME");
            }
            unregister(TaskId(base + i));
            if task_authority(TaskId(base + i)).is_some() {
                return TestResult::Fail("owner not removed from FRAME");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/authority",
        smoke_registry_grown_in_domain_readable_from_frame
    );
}
