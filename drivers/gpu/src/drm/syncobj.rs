// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! syncobj — DRM sync objects wrapping a dma-fence.
//!
//! A **syncobj** is a kernel object owned by a per-fd handle table that
//! holds a single `dma-fence` (binary syncobj) or a timeline of fences
//! (timeline syncobj, a `dma_fence_chain`). Userspace creates, signals,
//! waits on, and shares syncobjs across drivers and fd boundaries. GPU
//! drivers attach the fence completion side to a command-buffer job; the
//! wait side is the consumer-side primitive that blocks compositors /
//! GL/Vulkan drivers until previous work retires.
//!
//! Linux model:
//!
//! - `struct drm_syncobj` owns a `dma_fence *` and refcount. See
//!   `include/drm/drm_syncobj.h` + `drivers/gpu/drm/drm_syncobj.c`. A handle
//!   names a refcounted object, so a syncobj fd (`HANDLE_TO_FD`) imported
//!   into another table names the SAME object: [`SyncObjCore`] is that
//!   object, and the table holds `Arc`s of it.
//! - A timeline syncobj's payload is a `dma_fence_chain`
//!   (`drivers/dma-buf/dma-fence-chain.c`): each node holds one fence, its
//!   point (`seqno`), the previous node's point (`prev_seqno`) and a link to
//!   the previous payload. [`FenceChain`] mirrors it, including the
//!   garbage collection `dma_fence_chain_walk` performs (signalled nodes are
//!   unlinked) and the context rule for out-of-order points.
//!
//! What is implemented:
//!
//! - [`DmaFence`] trait — `is_signalled` / `wait` / `signal`.
//! - [`BinaryFence`] — a software-only fence with an atomic signalled bit
//!   (also Linux's signalled stub, `dma_fence_get_stub`).
//! - [`FenceChain`], [`find_seqno`], [`query_point`] — timeline points.
//! - [`FenceArray`] — a container fence (`dma_fence_array`), and the
//!   `narf_filesystem::DrmFence` adapters a sync_file needs both ways.
//! - [`SyncObjCore`] / [`SyncObj`] / [`SyncObjTable`] — the object, a handle
//!   to it, and the per-fd table.
//! - [`poll_wait`] — one evaluation of `drm_syncobj_array_wait_timeout`'s
//!   condition, which the ioctl layer drives to a deadline.
//!
//! ## Linux references
//!
//! - `drivers/gpu/drm/drm_syncobj.c` — handle table + ioctls.
//! - `drivers/dma-buf/dma-fence.c` — fence ops + signalling.
//! - `drivers/dma-buf/dma-fence-chain.c` — timeline nodes.
//! - `include/uapi/drm/drm.h` — `DRM_SYNCOBJ_*` flags.

use alloc::boxed::Box;
use alloc::collections::BTreeSet;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use narf_filesystem::FsFuture;
use narf_lib::readiness::Readiness;
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbArc;

use super::objects::ObjectTable;

// ── Errors ─────────────────────────────────────────────────────────────

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SyncError {
    /// Handle not in the syncobj table — Linux returns -ENOENT.
    NotFound,
    /// Wait timed out — Linux returns -ETIME.
    Timeout,
    /// No memory for one more handle.
    Full,
    /// Zero-handle array passed to wait/signal.
    EmptyHandles,
}

// ── Flag bits (match include/uapi/drm/drm.h) ──────────────────────────

/// `DRM_SYNCOBJ_CREATE_SIGNALED` — syncobj starts already signalled.
pub const SYNCOBJ_CREATE_SIGNALED: u32 = 1 << 0;
/// `DRM_SYNCOBJ_WAIT_FLAGS_WAIT_ALL` — wait for all (vs first) handles.
pub const SYNCOBJ_WAIT_FLAGS_WAIT_ALL: u32 = 1 << 0;
/// `DRM_SYNCOBJ_WAIT_FLAGS_WAIT_FOR_SUBMIT` — wait for a fence (or the
/// timeline point) to be attached, not only for it to signal.
pub const SYNCOBJ_WAIT_FLAGS_WAIT_FOR_SUBMIT: u32 = 1 << 1;
/// `DRM_SYNCOBJ_WAIT_FLAGS_WAIT_AVAILABLE` — wait only for the point to be
/// attached; an attached point counts as signalled.
pub const SYNCOBJ_WAIT_FLAGS_WAIT_AVAILABLE: u32 = 1 << 2;
/// `DRM_SYNCOBJ_WAIT_FLAGS_WAIT_DEADLINE` — a fence deadline hint.
pub const SYNCOBJ_WAIT_FLAGS_WAIT_DEADLINE: u32 = 1 << 3;
/// `DRM_SYNCOBJ_QUERY_FLAGS_LAST_SUBMITTED`.
pub const SYNCOBJ_QUERY_FLAGS_LAST_SUBMITTED: u32 = 1 << 0;

// ── DmaFence trait ─────────────────────────────────────────────────────

/// One-shot signal primitive — Linux's `struct dma_fence` collapsed to
/// the minimum operations a syncobj or job needs.
///
/// Linux equivalent: `include/linux/dma-fence.h::struct dma_fence` plus
/// its `ops` vtable.
pub trait DmaFence: Send + Sync + core::fmt::Debug {
    /// Has this fence been signalled?
    ///
    /// Linux equivalent: `dma_fence_is_signaled`.
    fn is_signalled(&self) -> bool;

    /// Block (or busy-spin in no_std) until signalled or `timeout_ns`
    /// elapses.  Returns `true` if signalled, `false` on timeout.
    ///
    /// Linux equivalent: `dma_fence_wait_timeout` (returns jiffies
    /// remaining; we collapse to bool).
    fn wait(&self, timeout_ns: u64) -> bool;

    /// Optional interrupt-backed progress hint. Callers recheck the fence
    /// after wake and keep their existing deadline on every backend.
    fn completion_hint(
        &self,
        _this: &TcbArc<dyn DmaFence>,
        _deadline_ns: u64,
    ) -> Option<FsFuture<'static, bool>> {
        None
    }

    /// Mark this fence as signalled.  Idempotent.
    ///
    /// Linux equivalent: `dma_fence_signal`.
    fn signal(&self);

    /// Driver-private ordered execution-context key. A later job on the same
    /// context already depends on this fence and need not synchronously wait
    /// before queueing (Linux's `dma_fence_match_context` optimization).
    fn context(&self) -> Option<u64> {
        None
    }

    /// `dma_fence.seqno` within [`DmaFence::context`].
    fn seqno(&self) -> u64 {
        0
    }

    /// `dma_fence_ops.get_driver_name`.
    fn driver_name(&self) -> &str {
        "narf"
    }

    /// `to_dma_fence_chain`: this fence as a timeline node, if it is one.
    fn as_chain(&self) -> Option<&FenceChain> {
        None
    }

    /// `to_dma_fence_array`: this fence as an array, if it is one.
    fn as_array(&self) -> Option<&FenceArray> {
        None
    }

    /// Which fence this is: equal for two references to one fence, also when
    /// one of them reaches it through an adapter.
    fn identity(&self) -> usize {
        core::ptr::from_ref(self).cast::<()>() as usize
    }

    /// `dma_fence_unwrap` for fences that already are sync_file leaves (a
    /// driver fence that also implements `DrmFence`, or an imported
    /// sync_file): those leaves, so exporting keeps their identity. `None`
    /// wraps the fence in an adapter instead ([`to_drm_leaves`]).
    fn drm_leaves(
        &self,
        _this: &TcbArc<dyn DmaFence>,
    ) -> Option<Vec<TcbArc<dyn narf_filesystem::DrmFence>>> {
        None
    }
}

/// Wait for every fence in `fences` until `timeout_ns` from now.
fn wait_all(fences: &[TcbArc<dyn DmaFence>], timeout_ns: u64) -> bool {
    let deadline = narf_time::monotonic_ns().saturating_add(timeout_ns);
    for f in fences {
        let remaining = deadline.saturating_sub(narf_time::monotonic_ns());
        if !f.is_signalled() && !f.wait(remaining) {
            return false;
        }
    }
    true
}

// ── BinaryFence ────────────────────────────────────────────────────────

/// Software-only one-shot fence.
///
/// Used as the default fence under a freshly-created syncobj.  Drivers
/// can replace it with a hardware-backed fence (e.g. a CP fence
/// generated when a command buffer retires).
///
/// Linux equivalent: a freshly-allocated `dma_fence` with the
/// stub-ops vtable from `dma_fence_get_stub`.
#[derive(Debug)]
pub struct BinaryFence {
    signalled: AtomicBool,
}

impl BinaryFence {
    /// New unsignalled fence.
    pub fn new() -> TcbArc<Self> {
        TcbArc::new(BinaryFence {
            signalled: AtomicBool::new(false),
        })
    }

    /// New already-signalled fence — for syncobjs created with
    /// `DRM_SYNCOBJ_CREATE_SIGNALED`, and Linux's `dma_fence_get_stub()`.
    pub fn signalled() -> TcbArc<Self> {
        TcbArc::new(BinaryFence {
            signalled: AtomicBool::new(true),
        })
    }
}

/// `dma_fence_get_stub()` as a trait object.
pub fn stub() -> TcbArc<dyn DmaFence> {
    BinaryFence::signalled()
}

impl DmaFence for BinaryFence {
    fn is_signalled(&self) -> bool {
        self.signalled.load(Ordering::Acquire)
    }

    fn wait(&self, timeout_ns: u64) -> bool {
        // No suspend infrastructure in no_std; if already signalled,
        // return immediately, else "tick" the timeout by spinning
        // (caller controls TSC-deadline elsewhere). Tests should call
        // signal() before wait() to avoid burning real time.
        if self.is_signalled() {
            return true;
        }
        // Bounded poll loop. A higher-level kernel pump would convert
        // this to a real wait_event_timeout against a wait queue.
        let mut spins: u64 = 0;
        let cap = timeout_ns.saturating_div(100).min(1_000_000);
        while spins < cap {
            if self.is_signalled() {
                return true;
            }
            core::hint::spin_loop();
            spins += 1;
        }
        self.is_signalled()
    }

    fn signal(&self) {
        self.signalled.store(true, Ordering::Release);
    }
}

// ── FenceArray ─────────────────────────────────────────────────────────

/// A container fence that signals once every member has: Linux's
/// `dma_fence_array` with `signal_on_any = false`, which
/// `dma_fence_unwrap_merge` and `sync_file` imports produce. Its members are
/// plain fences, never a chain or another array (Linux's "no nesting"
/// rule for `dma_fence_array_create`), so a query or a release looks one
/// level down.
#[derive(Debug)]
pub struct FenceArray {
    fences: Vec<TcbArc<dyn DmaFence>>,
}

impl FenceArray {
    fn new(fences: Vec<TcbArc<dyn DmaFence>>) -> TcbArc<Self> {
        debug_assert!(fences
            .iter()
            .all(|f| f.as_chain().is_none() && f.as_array().is_none()));
        TcbArc::new(FenceArray { fences })
    }
}

impl DmaFence for FenceArray {
    fn completion_hint(
        &self,
        _this: &TcbArc<dyn DmaFence>,
        deadline_ns: u64,
    ) -> Option<FsFuture<'static, bool>> {
        let fence = self.fences.iter().find(|f| !f.is_signalled())?;
        fence.completion_hint(fence, deadline_ns)
    }
    fn is_signalled(&self) -> bool {
        self.fences.iter().all(|f| f.is_signalled())
    }
    fn wait(&self, timeout_ns: u64) -> bool {
        wait_all(&self.fences, timeout_ns)
    }
    /// Not CPU-signallable: its members are.
    fn signal(&self) {}
    fn as_array(&self) -> Option<&FenceArray> {
        Some(self)
    }
    fn drm_leaves(
        &self,
        _this: &TcbArc<dyn DmaFence>,
    ) -> Option<Vec<TcbArc<dyn narf_filesystem::DrmFence>>> {
        Some(self.fences.iter().flat_map(to_drm_leaves).collect())
    }
}

// ── FenceChain ─────────────────────────────────────────────────────────

/// Chain contexts (`dma_fence_context_alloc(1)` for a new timeline run).
static CHAIN_CONTEXT: AtomicU64 = AtomicU64::new(1);

/// One timeline node — Linux's `struct dma_fence_chain`.
#[derive(Debug)]
pub struct FenceChain {
    /// This node's point (`base.seqno`).
    seqno: u64,
    /// The previous node's point when this node continues its run, else 0.
    prev_seqno: u64,
    /// The run this node belongs to (`base.context`).
    context: u64,
    /// The fence this point waits for.
    fence: TcbArc<dyn DmaFence>,
    /// The previous payload, unlinked once signalled (`chain->prev`).
    prev: IrqSafeSpinLock<Option<TcbArc<dyn DmaFence>>>,
}

impl FenceChain {
    /// `dma_fence_chain_init(chain, prev, fence, point)`: a later point
    /// continues `prev`'s run; an earlier or equal one (an unordered
    /// timeline) starts a new run whose point is `max(prev, point)`.
    pub fn new(
        prev: Option<TcbArc<dyn DmaFence>>,
        fence: TcbArc<dyn DmaFence>,
        point: u64,
    ) -> TcbArc<Self> {
        let prev_chain = prev
            .as_ref()
            .and_then(|p| p.as_chain().map(|c| (c.context, c.seqno)));
        let (context, prev_seqno, seqno) = match prev_chain {
            // __dma_fence_is_later on a 64-bit fence: point > prev->seqno.
            Some((context, prev_seqno)) if point > prev_seqno => (context, prev_seqno, point),
            Some((_, prev_seqno)) => (
                CHAIN_CONTEXT.fetch_add(1, Ordering::Relaxed),
                0,
                prev_seqno.max(point),
            ),
            None => (CHAIN_CONTEXT.fetch_add(1, Ordering::Relaxed), 0, point),
        };
        TcbArc::new(FenceChain {
            seqno,
            prev_seqno,
            context,
            fence,
            prev: IrqSafeSpinLock::new(prev),
        })
    }

    /// This node's point.
    pub fn seqno(&self) -> u64 {
        self.seqno
    }

    /// The previous node's point (0 when this node starts a run).
    pub fn prev_seqno(&self) -> u64 {
        self.prev_seqno
    }

    /// `dma_fence_chain_contained`: the fence this node holds.
    pub fn contained(&self) -> &TcbArc<dyn DmaFence> {
        &self.fence
    }

    fn prev(&self) -> Option<TcbArc<dyn DmaFence>> {
        self.prev.lock().clone()
    }

    /// `dma_fence_chain_walk` from this node: the first previous payload
    /// that is not yet signalled, unlinking the signalled ones on the way.
    pub fn walk(&self) -> Option<TcbArc<dyn DmaFence>> {
        loop {
            let prev = self.prev()?;
            let (signalled, replacement) = match prev.as_chain() {
                Some(c) => (c.fence.is_signalled(), c.prev()),
                None => (prev.is_signalled(), None),
            };
            if !signalled {
                return Some(prev);
            }
            // cmpxchg(&chain->prev, prev, replacement).
            let unlinked = {
                let mut slot = self.prev.lock();
                if slot.as_ref().is_some_and(|p| same(p, &prev)) {
                    core::mem::replace(&mut *slot, replacement)
                } else {
                    None
                }
            };
            // Dropped outside the lock; FenceChain's Drop unlinks iteratively.
            drop(unlinked);
        }
    }
}

/// Whether two fence handles name the same fence.
fn same(a: &TcbArc<dyn DmaFence>, b: &TcbArc<dyn DmaFence>) -> bool {
    core::ptr::eq(
        TcbArc::as_ptr(a) as *const () as *const u8,
        TcbArc::as_ptr(b) as *const () as *const u8,
    )
}

impl Drop for FenceChain {
    /// `dma_fence_chain_release`: unlink as much of the chain as this node
    /// holds the last reference to, iteratively, so a long timeline does not
    /// recurse once per node.
    fn drop(&mut self) {
        let mut next = self.prev.lock().take();
        while let Some(p) = next {
            if TcbArc::strong_count(&p) > 1 {
                break;
            }
            let taken = match p.as_chain() {
                Some(c) => c.prev.lock().take(),
                None => break,
            };
            drop(p);
            next = taken;
        }
    }
}

impl DmaFence for FenceChain {
    fn completion_hint(
        &self,
        _this: &TcbArc<dyn DmaFence>,
        deadline_ns: u64,
    ) -> Option<FsFuture<'static, bool>> {
        let leaf = if !self.fence.is_signalled() {
            self.fence.clone()
        } else {
            let prev = self.walk()?;
            prev.as_chain()
                .map_or_else(|| prev.clone(), |c| c.contained().clone())
        };
        leaf.completion_hint(&leaf, deadline_ns)
    }
    /// `dma_fence_chain_signaled`: this node's fence and every earlier one.
    fn is_signalled(&self) -> bool {
        self.fence.is_signalled() && self.walk().is_none()
    }
    fn wait(&self, timeout_ns: u64) -> bool {
        let deadline = narf_time::monotonic_ns().saturating_add(timeout_ns);
        // Iteration ceiling (#963): each round delegates to a
        // pending fence's wait; bound the rounds so a clock
        // that does not advance cannot wedge the executor.
        let ceiling = crate::fixture_deadline::ceiling_for_ms(timeout_ns.div_ceil(1_000_000), 50);
        let mut iterations = 0u64;
        loop {
            iterations += 1;
            if iterations >= ceiling {
                return self.is_signalled();
            }
            if self.is_signalled() {
                return true;
            }
            let remaining = deadline.saturating_sub(narf_time::monotonic_ns());
            if remaining == 0 {
                return false;
            }
            let pending = if !self.fence.is_signalled() {
                self.fence.clone()
            } else {
                match self.walk() {
                    Some(p) => p,
                    None => return true,
                }
            };
            if !pending.wait(remaining) {
                return self.is_signalled();
            }
        }
    }
    /// A chain is not CPU-signallable: its fences are.
    fn signal(&self) {}
    fn driver_name(&self) -> &str {
        "dma_fence_chain"
    }
    fn as_chain(&self) -> Option<&FenceChain> {
        Some(self)
    }
    /// `dma_fence_unwrap` of a chain: every contained fence still linked.
    fn drm_leaves(
        &self,
        this: &TcbArc<dyn DmaFence>,
    ) -> Option<Vec<TcbArc<dyn narf_filesystem::DrmFence>>> {
        let chain: TcbArc<dyn DmaFence> = this.clone();
        Some(unwrapped(&chain).iter().flat_map(to_drm_leaves).collect())
    }
}

// ── Unwrapping (`dma-fence-unwrap.c`) ─────────────────────────────────

/// `dma_fence_unwrap_for_each`: every plain fence `fence` stands for. That is
/// each one a timeline's unsignalled nodes hold, an array's members, or
/// `fence` itself. A node holds a plain fence or an array, and an array holds
/// plain fences only ([`flatten`], [`FenceArray`]), so nothing nests deeper.
fn for_each_unwrapped(fence: &TcbArc<dyn DmaFence>, visit: &mut dyn FnMut(&TcbArc<dyn DmaFence>)) {
    let mut held = |fence: &TcbArc<dyn DmaFence>| match fence.as_array() {
        Some(array) => array.fences.iter().for_each(&mut *visit),
        None => visit(fence),
    };
    let Some(chain) = fence.as_chain() else {
        return held(fence);
    };
    held(&chain.fence);
    let mut cur = chain.walk();
    while let Some(node) = cur {
        cur = match node.as_chain() {
            Some(c) => {
                held(&c.fence);
                c.walk()
            }
            None => {
                held(&node);
                None
            }
        };
    }
}

/// The plain fences of `fence`, each once however many points hold it, in the
/// order they are met. A list of them is never longer than the fences that
/// exist, whatever was copied between timelines.
fn unwrapped(fence: &TcbArc<dyn DmaFence>) -> Vec<TcbArc<dyn DmaFence>> {
    let mut seen = BTreeSet::new();
    let mut fences = Vec::new();
    for_each_unwrapped(fence, &mut |plain| {
        if seen.insert(plain.identity()) {
            fences.push(plain.clone());
        }
    });
    fences
}

/// `dma_fence_dedup_array`: sort by context, the latest first within one, and
/// keep that one: the earlier fences of a context signal before it. A fence
/// without a context is a context of its own.
fn dedup_array(fences: &mut Vec<TcbArc<dyn DmaFence>>) {
    fn context(fence: &TcbArc<dyn DmaFence>) -> (bool, u64) {
        match fence.context() {
            Some(context) => (false, context),
            None => (true, fence.identity() as u64),
        }
    }
    fences.sort_by(|a, b| {
        context(a)
            .cmp(&context(b))
            .then_with(|| b.seqno().cmp(&a.seqno()))
    });
    fences.dedup_by(|later, kept| context(later) == context(kept));
}

/// `dma_fence_unwrap_merge` of one fence before it becomes a timeline point:
/// a plain fence stays, a chain or an array becomes the pending fences it
/// stands for, the latest of each context — the stub for none, that fence for
/// one, else a new array.
fn flatten(fence: TcbArc<dyn DmaFence>) -> TcbArc<dyn DmaFence> {
    if fence.as_chain().is_none() && fence.as_array().is_none() {
        return fence;
    }
    let mut fences = unwrapped(&fence);
    fences.retain(|f| !f.is_signalled());
    dedup_array(&mut fences);
    match fences.len() {
        0 => stub(),
        1 => fences.pop().unwrap(),
        _ => FenceArray::new(fences),
    }
}

/// `dma_fence_chain_find_seqno` on a syncobj payload, as
/// `drm_syncobj_find_fence` uses it:
///
/// - no payload: `Err` (-EINVAL; WAIT_FOR_SUBMIT callers wait instead);
/// - point 0: the whole payload;
/// - a non-chain payload, or a timeline whose last point is below `point`:
///   `Err` (not submitted yet);
/// - otherwise the node whose run covers `point`, or `Ok(None)` when every
///   node up to it has signalled (the caller substitutes the stub).
pub fn find_seqno(
    payload: Option<TcbArc<dyn DmaFence>>,
    point: u64,
) -> Result<Option<TcbArc<dyn DmaFence>>, ()> {
    let fence = payload.ok_or(())?;
    if point == 0 {
        return Ok(Some(fence));
    }
    let Some(head) = fence.as_chain() else {
        return Err(());
    };
    if head.seqno < point {
        return Err(());
    }
    let context = head.context;
    let mut cur = Some(fence.clone());
    while let Some(node) = cur.clone() {
        match node.as_chain() {
            Some(c) if c.context == context && c.prev_seqno >= point => cur = c.walk(),
            _ => break,
        }
    }
    Ok(cur)
}

/// `drm_syncobj_query_ioctl` for one payload: 0 for a binary syncobj; the
/// last point attached with `last_submitted`; else the last signalled point
/// of the current run (an unordered timeline can make this 0).
pub fn query_point(payload: Option<TcbArc<dyn DmaFence>>, last_submitted: bool) -> u64 {
    let Some(fence) = payload else {
        return 0;
    };
    let Some(head) = fence.as_chain() else {
        return 0;
    };
    if last_submitted {
        return head.seqno;
    }
    let context = head.context;
    let mut last = fence.clone();
    let mut cur = Some(fence.clone());
    while let Some(node) = cur {
        match node.as_chain() {
            Some(c) if c.context == context => {
                cur = c.walk();
                last = node.clone();
            }
            _ => break,
        }
    }
    let node = last.as_chain().expect("same-context nodes are chains");
    if last.is_signalled() {
        node.seqno
    } else {
        node.prev_seqno
    }
}

// ── sync_file adapters ─────────────────────────────────────────────────

/// A syncobj fence exposed as a sync_file leaf (`sync_file_create(fence)`).
#[derive(Debug)]
struct AsDrmFence(TcbArc<dyn DmaFence>);

impl narf_filesystem::DrmFence for AsDrmFence {
    fn completion_hint(
        &self,
        _this: &TcbArc<dyn narf_filesystem::DrmFence>,
        deadline_ns: u64,
    ) -> Option<FsFuture<'static, bool>> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        let __inner = { self.0.completion_hint(&self.0, deadline_ns) };
        __inner.map(|__fut| {
            narf_filesystem::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_2, __fut)
        })
    }
    fn is_signalled(&self) -> bool {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        self.0.is_signalled()
    }
    fn wait(&self, timeout_ms: u64) -> bool {
        self.0.wait(timeout_ms.saturating_mul(1_000_000))
    }
    fn context(&self) -> Option<u64> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        self.0.context()
    }
    fn seqno(&self) -> u64 {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        self.0.seqno()
    }
    fn driver_name(&self) -> &str {
        self.0.driver_name()
    }
}

/// `dma_fence_unwrap` of `fence` into sync_file leaves.
pub fn to_drm_leaves(fence: &TcbArc<dyn DmaFence>) -> Vec<TcbArc<dyn narf_filesystem::DrmFence>> {
    match fence.drm_leaves(fence) {
        Some(leaves) => leaves,
        None => {
            alloc::vec![
                TcbArc::new(AsDrmFence(fence.clone())) as TcbArc<dyn narf_filesystem::DrmFence>
            ]
        }
    }
}

/// One sync_file leaf as a syncobj fence.
struct FromDrmFence(TcbArc<dyn narf_filesystem::DrmFence>);

impl core::fmt::Debug for FromDrmFence {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FromDrmFence")
            .field("context", &self.0.context())
            .field("seqno", &self.0.seqno())
            .finish()
    }
}

impl DmaFence for FromDrmFence {
    fn completion_hint(
        &self,
        _this: &TcbArc<dyn DmaFence>,
        deadline_ns: u64,
    ) -> Option<FsFuture<'static, bool>> {
        self.0.completion_hint(&self.0, deadline_ns)
    }
    fn is_signalled(&self) -> bool {
        self.0.is_signalled()
    }
    fn wait(&self, timeout_ns: u64) -> bool {
        self.0.wait(timeout_ns.div_ceil(1_000_000))
    }
    fn signal(&self) {}
    fn context(&self) -> Option<u64> {
        self.0.context()
    }
    fn seqno(&self) -> u64 {
        self.0.seqno()
    }
    fn identity(&self) -> usize {
        TcbArc::as_ptr(&self.0).cast::<()>() as usize
    }
    fn drm_leaves(
        &self,
        _this: &TcbArc<dyn DmaFence>,
    ) -> Option<Vec<TcbArc<dyn narf_filesystem::DrmFence>>> {
        Some(alloc::vec![self.0.clone()])
    }
}

/// `sync_file_get_fence`: the leaves of an imported sync_file as one
/// syncobj fence — the stub for none, the leaf for one, an array otherwise.
/// A leaf the sync_file names more than once is held once.
pub fn from_drm_leaves(leaves: Vec<TcbArc<dyn narf_filesystem::DrmFence>>) -> TcbArc<dyn DmaFence> {
    let mut seen = BTreeSet::new();
    let mut fences: Vec<TcbArc<dyn DmaFence>> = leaves
        .into_iter()
        .map(|l| TcbArc::new(FromDrmFence(l)) as TcbArc<dyn DmaFence>)
        .filter(|f| seen.insert(f.identity()))
        .collect();
    match fences.len() {
        0 => stub(),
        1 => fences.pop().unwrap(),
        _ => FenceArray::new(fences),
    }
}

// ── SyncObjCore / SyncObj ──────────────────────────────────────────────

/// The refcounted object a syncobj handle names (`struct drm_syncobj`).
/// Shared by every handle and syncobj fd that names it.
#[derive(Debug)]
pub struct SyncObjCore {
    payload: IrqSafeSpinLock<Payload>,
}

#[derive(Debug)]
struct Payload {
    eventfds: super::syncobj_ioctl::EventFds,
    fence: Option<TcbArc<dyn DmaFence>>,
    /// Allocated only when a waiter needs to observe attachment or replacement.
    change: Option<Arc<Readiness>>,
}

struct ChangeArm {
    cell: Arc<Readiness>,
    id: u64,
}

impl Drop for ChangeArm {
    fn drop(&mut self) {
        self.cell.disarm(self.id);
    }
}

impl SyncObjCore {
    /// A new object with `fence` as its payload.
    pub fn new(fence: Option<TcbArc<dyn DmaFence>>) -> narf_lib::tcb_arena::TcbArc<Self> {
        narf_lib::tcb_arena::TcbArc::new(SyncObjCore {
            payload: IrqSafeSpinLock::new(Payload {
                eventfds: Default::default(),
                fence,
                change: None,
            }),
        })
    }

    /// `drm_syncobj_fence_get`.
    pub fn fence(&self) -> Option<TcbArc<dyn DmaFence>> {
        self.payload.lock().fence.clone()
    }

    /// `drm_syncobj_replace_fence` (`None` resets).
    pub fn replace_fence(&self, fence: Option<TcbArc<dyn DmaFence>>) {
        let (old, change, ready) = {
            let mut payload = self.payload.lock();
            let ready = payload.eventfds.take_ready(fence.as_ref());
            (
                core::mem::replace(&mut payload.fence, fence.clone()),
                payload.change.take(),
                ready,
            )
        };
        if let Some(cell) = change {
            cell.set(1, 0);
        }
        ready.deliver(fence);
        drop(old);
    }

    /// `drm_syncobj_add_point`: `fence` becomes timeline point `point`.
    /// An unordered point is accepted, as Linux accepts it (with a debug
    /// message): it starts a new run (see [`FenceChain::new`]).
    pub fn add_point(&self, fence: TcbArc<dyn DmaFence>, point: u64) {
        let fence = flatten(fence);
        let (prev, change, ready, snapshot) = {
            let mut payload = self.payload.lock();
            let prev = payload.fence.clone();
            let next: TcbArc<dyn DmaFence> = FenceChain::new(prev.clone(), fence, point);
            let ready = payload.eventfds.take_ready(Some(&next));
            let snapshot = if ready.is_empty() {
                None
            } else {
                Some(next.clone())
            };
            payload.fence = Some(next);
            (prev, payload.change.take(), ready, snapshot)
        };
        if let Some(cell) = change {
            cell.set(1, 0);
        }
        ready.deliver(snapshot);
        // "Walk the chain once to trigger garbage collection".
        let mut cur = prev;
        while let Some(node) = cur {
            cur = node.as_chain().and_then(FenceChain::walk);
        }
    }

    /// `drm_syncobj_find_fence(handle, point, 0)` once the object is found:
    /// the fence for `point`, with the stub for an already-signalled point;
    /// `Err` (-EINVAL) when there is no fence or the point is not submitted.
    pub fn find_fence(&self, point: u64) -> Result<TcbArc<dyn DmaFence>, ()> {
        find_seqno(self.fence(), point).map(|f| f.unwrap_or_else(stub))
    }

    pub(super) fn register_eventfd(
        &self,
        point: u64,
        available: bool,
        file: TcbArc<dyn narf_filesystem::FileOps>,
    ) -> Result<(), narf_filesystem::FsError> {
        let event = super::syncobj_ioctl::EventFd {
            point,
            available,
            file,
        };
        let snapshot = {
            let mut payload = self.payload.lock();
            if !payload
                .fence
                .as_ref()
                .is_some_and(|f| point == 0 || f.as_chain().is_some_and(|c| c.seqno() >= point))
            {
                return payload.eventfds.insert(event);
            }
            payload.fence.clone()
        };
        event.deliver(snapshot);
        Ok(())
    }

    /// Snapshot the payload and subscribe to its next replacement under one
    /// lock. An attachment before the first poll sets a durable level. A
    /// signal on an already attached native fence can wake the same waiter.
    pub(crate) fn wait_hint(
        &self,
        point: u64,
        available: bool,
        deadline: u64,
    ) -> Option<FsFuture<'static, bool>> {
        static NEXT_ARM: AtomicU64 = AtomicU64::new(1);
        let cached = {
            let slot = self.payload.lock();
            slot.change
                .as_ref()
                .map(|cell| (slot.fence.clone(), cell.clone()))
        };
        let (payload, cell) = match cached {
            Some(pair) => pair,
            None => {
                // Sample the payload again when installing the cell. A
                // concurrent attach may have replaced it while unlocked.
                let fresh =
                    narf_lib::sync::with_shared_alloc(|| Arc::try_new(Readiness::new(0))).ok()?;
                let mut slot = self.payload.lock();
                let cell = slot.change.get_or_insert_with(|| fresh.clone()).clone();
                (slot.fence.clone(), cell)
            }
        };
        let hint = Box::try_new(async move {
            let mut hardware = match find_seqno(payload, point) {
                Ok(None) => return Ok(true),
                Ok(Some(fence)) if available || fence.is_signalled() => return Ok(true),
                Ok(Some(fence)) => fence.completion_hint(&fence, deadline),
                Err(()) => None,
            };
            let arm = ChangeArm {
                cell,
                id: NEXT_ARM.fetch_add(1, Ordering::Relaxed),
            };
            core::future::poll_fn(|cx| {
                if arm.cell.arm(arm.id, 1, cx.waker()).is_ready() {
                    return core::task::Poll::Ready(Ok(true));
                }
                if let Some(hw) = hardware.as_mut() {
                    return hw.as_mut().poll(cx);
                }
                core::task::Poll::Pending
            })
            .await
        })
        .ok()?;
        Some(Box::into_pin(hint))
    }

    /// Whether the payload (every point) is signalled; no payload is not.
    pub fn is_signalled(&self) -> bool {
        self.fence().is_some_and(|f| f.is_signalled())
    }
}

/// One live handle in a [`SyncObjTable`].
#[derive(Debug)]
pub struct SyncObj {
    /// Per-fd handle assigned at create.
    pub id: u32,
    core: narf_lib::tcb_arena::TcbArc<SyncObjCore>,
}

impl SyncObj {
    /// The object behind the handle.
    pub fn core(&self) -> &narf_lib::tcb_arena::TcbArc<SyncObjCore> {
        &self.core
    }

    /// The current payload (`None`: no fence attached).
    pub fn fence(&self) -> Option<TcbArc<dyn DmaFence>> {
        self.core.fence()
    }

    /// Replace the current fence (Linux: `drm_syncobj_replace_fence`).
    pub fn replace_fence(&self, fence: TcbArc<dyn DmaFence>) {
        self.core.replace_fence(Some(fence));
    }

    /// Detach the fence (`drm_syncobj_replace_fence(syncobj, NULL)`).
    pub fn reset(&self) {
        self.core.replace_fence(None);
    }

    /// Is this syncobj's fence signalled?  No-fence → unsignalled.
    pub fn is_signalled(&self) -> bool {
        self.core.is_signalled()
    }
}

// ── SyncObjTable ───────────────────────────────────────────────────────

/// Per-fd handle → syncobj table.
///
/// Linux equivalent: `file_priv->syncobj_xa`.
#[derive(Debug, Default)]
pub struct SyncObjTable {
    pub(crate) objs: ObjectTable<SyncObj>,
}

impl SyncObjTable {
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a new syncobj.  If `flags & SYNCOBJ_CREATE_SIGNALED`, the
    /// new syncobj starts with a signalled binary fence; otherwise no
    /// fence is attached and waiters block until one is bound.
    ///
    /// Linux equivalent: `drm_syncobj_create_ioctl` →
    /// `drm_syncobj_create_as_handle` → `drm_syncobj_create`.
    pub fn create(&mut self, flags: u32) -> Result<u32, SyncError> {
        let fence = (flags & SYNCOBJ_CREATE_SIGNALED != 0).then(stub);
        self.insert(SyncObjCore::new(fence))
    }

    /// Create a syncobj from an existing fence.  Used by the scheduler
    /// to publish a job's output fence to userspace.
    pub fn create_with_fence(&mut self, fence: TcbArc<dyn DmaFence>) -> Result<u32, SyncError> {
        self.insert(SyncObjCore::new(Some(fence)))
    }

    /// A new handle naming `core` (`drm_syncobj_get_handle`, and the
    /// `xa_alloc` of `drm_syncobj_fd_to_handle`).
    pub fn insert(
        &mut self,
        core: narf_lib::tcb_arena::TcbArc<SyncObjCore>,
    ) -> Result<u32, SyncError> {
        self.objs
            .insert_with(|id| SyncObj { id, core })
            .map_err(|()| SyncError::Full)
    }

    /// Destroy a syncobj by handle.
    ///
    /// Linux equivalent: `drm_syncobj_destroy_ioctl`.
    pub fn destroy(&mut self, id: u32) -> Result<(), SyncError> {
        self.objs.remove(id).map(drop).ok_or(SyncError::NotFound)
    }

    /// Look up a syncobj by handle (read-only).
    pub fn get(&self, id: u32) -> Result<&SyncObj, SyncError> {
        self.objs.get(id).ok_or(SyncError::NotFound)
    }

    /// Look up a syncobj by handle (mutable).
    pub fn get_mut(&mut self, id: u32) -> Result<&mut SyncObj, SyncError> {
        self.objs.get_mut(id).ok_or(SyncError::NotFound)
    }

    /// `drm_syncobj_array_find`: the objects behind `ids`, each referenced
    /// so the table lock can be dropped before a wait. Any unknown handle is
    /// `NotFound` (-ENOENT).
    pub fn find_all(
        &self,
        ids: &[u32],
    ) -> Result<Vec<narf_lib::tcb_arena::TcbArc<SyncObjCore>>, SyncError> {
        let mut found = Vec::new();
        self.find_into(ids, &mut found)?;
        Ok(found)
    }

    /// [`Self::find_all`] into `found`, which the caller made room in before it
    /// locked the table: a program may name very many.
    pub(crate) fn find_into(
        &self,
        ids: &[u32],
        found: &mut Vec<narf_lib::tcb_arena::TcbArc<SyncObjCore>>,
    ) -> Result<(), SyncError> {
        for &id in ids {
            found.push(self.get(id)?.core.clone());
        }
        Ok(())
    }

    /// Wait on an array of syncobj handles.
    ///
    /// - With `SYNCOBJ_WAIT_FLAGS_WAIT_ALL`, returns Ok once *all* are
    ///   signalled or `timeout_ns` expires.
    /// - Without it, returns Ok on the *first* signalled handle.
    ///
    /// Returns `Err(Timeout)` if the deadline expires before the
    /// condition holds.  An empty handle array is an error.
    pub fn wait_handles(&self, ids: &[u32], timeout_ns: u64, flags: u32) -> Result<u32, SyncError> {
        let fences = self.snapshot_fences(ids)?;
        Self::wait_fences(ids, &fences, timeout_ns, flags)
    }

    /// Clone the current fences for an array of handles. Callers that keep the
    /// table behind an IRQ-safe lock use this to drop that lock before a
    /// potentially long hardware wait.
    pub fn snapshot_fences(
        &self,
        ids: &[u32],
    ) -> Result<Vec<Option<TcbArc<dyn DmaFence>>>, SyncError> {
        if ids.is_empty() {
            return Err(SyncError::EmptyHandles);
        }
        ids.iter()
            .map(|&id| self.get(id).map(|o| o.fence()))
            .collect()
    }

    /// Wait on a snapshot returned by [`Self::snapshot_fences`]. The snapshot
    /// keeps each fence alive without retaining the per-fd handle-table lock.
    pub fn wait_fences(
        ids: &[u32],
        fences: &[Option<TcbArc<dyn DmaFence>>],
        timeout_ns: u64,
        flags: u32,
    ) -> Result<u32, SyncError> {
        if ids.is_empty() || ids.len() != fences.len() {
            return Err(SyncError::EmptyHandles);
        }

        let wait_all = (flags & SYNCOBJ_WAIT_FLAGS_WAIT_ALL) != 0;

        // First, fast path — check signalled state already.
        let first_signalled = || -> Option<u32> {
            for (i, f) in fences.iter().enumerate() {
                if let Some(f) = f {
                    if f.is_signalled() {
                        return Some(ids[i]);
                    }
                }
            }
            None
        };
        let all_signalled = || -> bool {
            fences
                .iter()
                .all(|f| f.as_ref().is_some_and(|f| f.is_signalled()))
        };

        if wait_all {
            if all_signalled() {
                return Ok(ids[ids.len() - 1]);
            }
        } else if let Some(id) = first_signalled() {
            return Ok(id);
        }
        if timeout_ns == 0 {
            return Err(SyncError::Timeout);
        }

        // Slow path — bounded poll. Each fence's `wait` will spin up
        // to `timeout_ns / count`.
        let per_fence = timeout_ns.saturating_div(ids.len() as u64).max(1);
        for (i, f) in fences.iter().enumerate() {
            if let Some(f) = f {
                if f.wait(per_fence) && !wait_all {
                    return Ok(ids[i]);
                }
            }
        }

        if wait_all && all_signalled() {
            return Ok(ids[ids.len() - 1]);
        }
        if !wait_all {
            if let Some(id) = first_signalled() {
                return Ok(id);
            }
        }
        Err(SyncError::Timeout)
    }

    /// Signal an array of syncobj handles.
    ///
    /// Linux equivalent: `drm_syncobj_signal_ioctl` via
    /// `drm_syncobj_assign_null_handle`. Each syncobj's current payload is
    /// replaced by a fresh already-signalled stub fence. The old payload must
    /// not itself be signalled because it may also back a BO reservation or
    /// sync-file owned by another caller.
    pub fn signal_handles(&mut self, ids: &[u32]) -> Result<(), SyncError> {
        if ids.is_empty() {
            return Err(SyncError::EmptyHandles);
        }
        for core in self.find_all(ids)? {
            core.replace_fence(Some(stub()));
        }
        Ok(())
    }

    /// `drm_syncobj_timeline_signal_ioctl`: a signalled stub becomes point
    /// `points[i]` of each object.
    pub fn timeline_signal(&mut self, ids: &[u32], points: &[u64]) -> Result<(), SyncError> {
        if ids.is_empty() || ids.len() != points.len() {
            return Err(SyncError::EmptyHandles);
        }
        for (core, &point) in self.find_all(ids)?.iter().zip(points) {
            core.add_point(stub(), point);
        }
        Ok(())
    }

    /// Reset (clear fence) on an array of handles — `DRM_SYNCOBJ_RESET`
    /// (`drm_syncobj_reset_ioctl`).
    pub fn reset_handles(&mut self, ids: &[u32]) -> Result<(), SyncError> {
        if ids.is_empty() {
            return Err(SyncError::EmptyHandles);
        }
        for core in self.find_all(ids)? {
            core.replace_fence(None);
        }
        Ok(())
    }

    /// Live handle count.
    pub fn len(&self) -> usize {
        self.objs.len()
    }

    /// Empty when no handles are live.
    pub fn is_empty(&self) -> bool {
        self.objs.is_empty()
    }
}

// ── Array wait ─────────────────────────────────────────────────────────

/// One evaluation of `drm_syncobj_array_wait_timeout`'s condition.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum WaitPoll {
    /// The wait is satisfied; the index of the first signalled entry
    /// (`first_signaled`).
    Ready(u32),
    /// Not yet; wait and evaluate again.
    Pending,
    /// An entry has no fence for its point and neither WAIT_FOR_SUBMIT nor
    /// WAIT_AVAILABLE was given: -EINVAL.
    Invalid,
}

/// Evaluate a syncobj array wait once: each object's fence for its point
/// (`dma_fence_chain_find_seqno`), an unsubmitted point counting as pending
/// under WAIT_FOR_SUBMIT / WAIT_AVAILABLE and invalid otherwise, an attached
/// point counting as signalled under WAIT_AVAILABLE.
///
/// LINUX-GAP: Linux resolves each entry's fence once and then waits on that
/// fence; this re-resolves on every evaluation (the ioctl re-executes from
/// its arguments), so a payload replaced during the wait is waited on
/// instead of the one present at entry, and a reset during a wait without
/// WAIT_FOR_SUBMIT reads -EINVAL rather than continuing on the old fence.
pub fn poll_wait(
    objs: &[narf_lib::tcb_arena::TcbArc<SyncObjCore>],
    points: &[u64],
    flags: u32,
) -> WaitPoll {
    let lenient =
        flags & (SYNCOBJ_WAIT_FLAGS_WAIT_FOR_SUBMIT | SYNCOBJ_WAIT_FLAGS_WAIT_AVAILABLE) != 0;
    let available_only = flags & SYNCOBJ_WAIT_FLAGS_WAIT_AVAILABLE != 0;
    let wait_all = flags & SYNCOBJ_WAIT_FLAGS_WAIT_ALL != 0;
    let mut first = !0u32;
    let mut signalled = 0usize;
    for (i, obj) in objs.iter().enumerate() {
        let point = points.get(i).copied().unwrap_or(0);
        let ready = match find_seqno(obj.fence(), point) {
            Ok(None) => true,
            Ok(Some(f)) => available_only || f.is_signalled(),
            Err(()) if lenient => continue,
            Err(()) => return WaitPoll::Invalid,
        };
        if ready {
            if signalled == 0 {
                first = i as u32;
            }
            signalled += 1;
        }
    }
    if signalled == objs.len() || (signalled > 0 && !wait_all) {
        WaitPoll::Ready(first)
    } else {
        WaitPoll::Pending
    }
}
