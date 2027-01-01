// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Generic IRQ-vector dispatch + waker bridge.
//!
//! Stage-3 / Stage-4 driver-readiness piece: every IRQ that lands in
//! the per-arch trap handler (vector ≥ 32 on x86_64, LPI/SPI INTID
//! mapped to a logical slot on aarch64) increments fire counts and
//! invokes the registered handlers + wakers.
//!
//! ## What this exposes
//!
//! - Per-vector global + per-CPU `fire_count` counters.
//! - **Multiple** synchronous handlers per vector (shared-INTx
//!   chain). Each returns `IrqStatus::Handled` or `IrqStatus::None`;
//!   if every handler returns `None`, the IRQ is recorded as
//!   spurious and the spurious counter advances.
//! - **Multiple** wakers per vector. Each `wait_for_irq` future
//!   gets its own waker entry; on IRQ delivery every entry wakes
//!   and the list clears.
//! - `synchronize_irq(vector)` — busy-wait until any in-flight
//!   handler for `vector` has returned. Symmetric with Linux's
//!   `synchronize_irq()`; called before tearing down device
//!   state a handler might still be reading.
//! - Per-vector mask flag — `disable_irq(vec)` short-circuits the
//!   dispatch (handlers + wakers + fire-count + spurious all skip).
//!   Drivers programming the controller mask directly still work;
//!   this is the generic layer.
//! - Named handler entries — `install_handler_named(vec, name,
//!   cookie, fn)` records the owner string so diagnostics
//!   (`/proc/interrupts`-equivalent) can attribute a vector to its
//!   driver.
//!
//! ## Concurrency
//!
//! The handler / waker lists are fixed-capacity arrays in the
//! static slot, never heap buffers: a list first grown by a driver
//! or module running in its protection domain would land in that
//! domain's keyed slab, and trap-context dispatch (FRAME + TCB +
//! the handler's declared domain) would fault walking a neighbour
//! domain's chain. Registration therefore allocates nothing,
//! whoever calls it; overflow is a loud panic, as an allocation
//! failure on the old `Vec` push was.
//!
//! `on_irq` snapshots the handler / waker lists under each
//! vector's `IrqSafeSpinLock` and runs handlers and wakes after
//! dropping it: both allocate and take allocator / workqueue /
//! scheduler locks, which must never nest inside the dispatch
//! locks. Calls happen with IRQs disabled on the current CPU
//! (interrupt gate clears IF). Cross-CPU concurrent delivery of
//! the same vector may run the same handler concurrently, as
//! shared-INTx handlers must already tolerate; `in_flight` /
//! `synchronize_irq` still bounds teardown.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering};
use core::task::Waker;

use alloc::vec::Vec;
use narf_lib::id::DomainId;
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tracepoint;

/// Number of logical vectors. Sized to cover the x86_64 IDT range;
/// the aarch64 ITS path stays under 256 LPIs by Stage-3 convention.
pub const NUM_VECTORS: usize = 256;

/// IRQ-handler outcome, matching Linux's `irqreturn_t` discipline.
/// Drivers chained on a shared INTx line each return `Handled` if
/// they observed and acked a real interrupt from THEIR device, or
/// `None` if the line went hot but their device wasn't the cause.
/// When every chained handler returns `None`, `on_irq` records the
/// fire as spurious — useful for diagnosing wedged level-triggered
/// lines.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum IrqStatus {
    Handled,
    None,
}

/// Synchronous handler signature. Takes a per-handler cookie (any
/// opaque `u64` the driver passed at `install_handler_named`) so a
/// single function can be shared across multiple devices and key off
/// the cookie to find the right state. Matches the spirit of Linux's
/// `void *dev_id` second argument.
pub type SyncHandler = fn(cookie: u64) -> IrqStatus;

/// One handler entry in the per-vector chain.
#[derive(Clone, Copy)]
pub struct HandlerEntry {
    pub handler: SyncHandler,
    pub cookie: u64,
    /// Driver-supplied name. Surfaces in
    /// `installed_handler_names(vector)` for diagnostics. `'static`
    /// because the entry is stored for the lifetime of the bind.
    pub name: &'static str,
    /// Protection domain the handler is declared in (raw
    /// `DomainId`; 0 = FRAME, the undeclared default). On PKS the
    /// handler runs scoped to FRAME + TCB + this domain
    /// (`DomainPrimitive::enter_irq_scope`), so a handler that
    /// touches its device domain's keyed memory must declare it
    /// here via [`install_handler_named_domain`]; an undeclared
    /// handler is denied every driver domain. Backends that
    /// cannot express the scope run the handler with trap-entry
    /// rights and this field is bookkeeping only.
    pub domain: u8,
}

impl core::fmt::Debug for HandlerEntry {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HandlerEntry")
            .field("name", &self.name)
            .field("cookie", &self.cookie)
            .finish_non_exhaustive()
    }
}

/// Handlers one vector's chain holds. Shared INTx lines chain
/// every sharer; 32 is far past any wired line's sharer count and
/// bounds the static slot (see the module docs for why the chain
/// is not a `Vec`).
pub const MAX_HANDLERS_PER_VECTOR: usize = 32;
/// Wakers one vector holds. Waiters past this are a driver bug
/// (each queue waits on its own vector in the standard shape);
/// overflow panics rather than silently dropping a wake.
pub const MAX_WAKERS_PER_VECTOR: usize = 32;

/// One vector's handler chain: fixed storage, install order.
pub struct HandlerChain {
    entries: [Option<HandlerEntry>; MAX_HANDLERS_PER_VECTOR],
    len: usize,
}

impl HandlerChain {
    pub const fn new() -> Self {
        Self {
            entries: [None; MAX_HANDLERS_PER_VECTOR],
            len: 0,
        }
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
    pub fn len(&self) -> usize {
        self.len
    }
    pub fn iter(&self) -> impl Iterator<Item = &HandlerEntry> + '_ {
        self.entries[..self.len].iter().filter_map(Option::as_ref)
    }
    pub fn first(&self) -> Option<&HandlerEntry> {
        self.entries[0].as_ref()
    }
    fn push(&mut self, entry: HandlerEntry) {
        assert!(
            self.len < MAX_HANDLERS_PER_VECTOR,
            "narf-interrupts: handler chain full ({MAX_HANDLERS_PER_VECTOR} handlers on one vector)"
        );
        self.entries[self.len] = Some(entry);
        self.len += 1;
    }
    fn retain(&mut self, mut keep: impl FnMut(&HandlerEntry) -> bool) {
        let mut write = 0;
        for read in 0..self.len {
            let entry = self.entries[read].expect("chain entries below len are present");
            if keep(&entry) {
                self.entries[write] = Some(entry);
                write += 1;
            }
        }
        for slot in &mut self.entries[write..self.len] {
            *slot = None;
        }
        self.len = write;
    }
    fn clear(&mut self) {
        self.entries = [None; MAX_HANDLERS_PER_VECTOR];
        self.len = 0;
    }
    /// Copy the chain out (entries are `Copy`) so dispatch can run the
    /// handlers after dropping the lock: a handler allocates, queues
    /// work and wakes tasks, none of which may nest inside the
    /// dispatch lock (allocator/workqueue/scheduler locks would order
    /// against every path that takes them before this one).
    fn snapshot(&self) -> ([Option<HandlerEntry>; MAX_HANDLERS_PER_VECTOR], usize) {
        (self.entries, self.len)
    }
}

impl Default for HandlerChain {
    fn default() -> Self {
        Self::new()
    }
}

impl core::fmt::Debug for HandlerChain {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

/// One vector's pending wakers: fixed storage, registration order.
pub struct WakerList {
    entries: [Option<Waker>; MAX_WAKERS_PER_VECTOR],
    len: usize,
}

impl WakerList {
    pub const fn new() -> Self {
        Self {
            entries: [const { None }; MAX_WAKERS_PER_VECTOR],
            len: 0,
        }
    }
    pub fn len(&self) -> usize {
        self.len
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
    pub fn iter(&self) -> impl Iterator<Item = &Waker> + '_ {
        self.entries[..self.len].iter().filter_map(Option::as_ref)
    }
    fn push(&mut self, waker: Waker) {
        assert!(
            self.len < MAX_WAKERS_PER_VECTOR,
            "narf-interrupts: waker list full ({MAX_WAKERS_PER_VECTOR} wakers on one vector)"
        );
        self.entries[self.len] = Some(waker);
        self.len += 1;
    }
    fn retain(&mut self, mut keep: impl FnMut(&Waker) -> bool) {
        let mut write = 0;
        for read in 0..self.len {
            let entry = self.entries[read]
                .take()
                .expect("wakers below len are present");
            if keep(&entry) {
                self.entries[write] = Some(entry);
                write += 1;
            }
        }
        self.len = write;
    }
    fn clear(&mut self) {
        for slot in &mut self.entries[..self.len] {
            *slot = None;
        }
        self.len = 0;
    }
    /// Clone every waker out, in registration order, leaving the
    /// registrations in place: trap dispatch wakes the clones after
    /// dropping the lock (a wake takes scheduler locks and may
    /// allocate; neither nests inside the waker lock). The registered
    /// originals stay owned by the list, so dropping a clone after
    /// the wake is a refcount decrement, not the free the old
    /// wake-by-reference-under-lock was avoiding.
    fn snapshot(&self) -> [Option<Waker>; MAX_WAKERS_PER_VECTOR] {
        let mut out = [const { None }; MAX_WAKERS_PER_VECTOR];
        for (dst, src) in out.iter_mut().zip(self.entries[..self.len].iter()) {
            *dst = src.clone();
        }
        out
    }
    /// Take every waker out, in registration order (the synchronous
    /// dispatch path consumes them).
    fn drain(&mut self) -> [Option<Waker>; MAX_WAKERS_PER_VECTOR] {
        let taken = core::mem::replace(&mut self.entries, [const { None }; MAX_WAKERS_PER_VECTOR]);
        self.len = 0;
        taken
    }
}

impl Default for WakerList {
    fn default() -> Self {
        Self::new()
    }
}

impl core::fmt::Debug for WakerList {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("WakerList").field("len", &self.len).finish()
    }
}

/// CPUs the per-CPU dispatch state covers: per-vector fire counts, the
/// re-entry guard and the interrupted-context records. Every CPU
/// (`narf_lib::percpu::MAX_CPUS`): a CPU past it would share CPU 0's
/// slots. Re-exported for `/proc/interrupts` rendering.
pub const PERCPU_FIRES_MAX: usize = narf_lib::percpu::MAX_CPUS;

// ── Re-entry guard ─────────────────────────────────────────────────
//
// Per-CPU "currently dispatching vector X" marker. `on_irq` sets
// it before acquiring the handlers spinlock and clears it after.
// `install_handler_named` / `remove_handler` / `clear_handler` /
// `set_waker` / `clear_waker` check it: if a handler running on
// the SAME CPU tries to mutate the dispatch state for the SAME
// vector it's currently running under, panic with a clear message
// (which is strictly better than the deadlock-on-spinlock-re-acquire
// the old code would produce silently).
//
// Cross-CPU mutation is still allowed — the spinlock serialises it
// correctly. Different-vector mutation from inside a handler is
// also allowed (it's the SAME-vector re-entry that deadlocks). The
// marker stores vector + 1 so 0 == "not dispatching" without
// needing a separate AtomicBool.

const NOT_DISPATCHING: u16 = 0;

/// Cache-line-padded per-CPU dispatch marker. Each `DispatchSlot`
/// occupies a full 64-byte line so CPU N's write to its slot
/// doesn't evict CPU M's slot from M's L1 cache (false sharing).
/// The atomic inside is single-CPU-accessed in practice — we
/// keep the AtomicU16 rather than `Cell<u16>` only because
/// `PerCpu`-style Sync wrappers want `Sync` cells and Cell isn't.
/// On x86 an aligned 16-bit AtomicU16 store is a single `mov`
/// (no lock prefix needed for Release), so the cost is the same
/// as a plain write.
#[repr(C, align(64))]
struct DispatchSlot {
    val: core::sync::atomic::AtomicU16,
    /// Pad to a full cache line. Size = 64 - sizeof(AtomicU16) - any
    /// alignment slack. AtomicU16 is 2 bytes; the repr(align(64))
    /// keeps the struct exactly 64 bytes when this pad is sized
    /// 62. (Const-checked below.)
    _pad: [u8; 62],
}

const _: () = {
    assert!(core::mem::size_of::<DispatchSlot>() == 64);
    assert!(core::mem::align_of::<DispatchSlot>() == 64);
};

/// Encoding: 0 = not dispatching; (vector + 1) = dispatching that
/// vector. `u16` covers the 256 vectors plus the sentinel.
static DISPATCHING_VECTOR: [DispatchSlot; PERCPU_FIRES_MAX] = [const {
    DispatchSlot {
        val: core::sync::atomic::AtomicU16::new(NOT_DISPATCHING),
        _pad: [0; 62],
    }
}; PERCPU_FIRES_MAX];

static INTERRUPTED_IP: [AtomicU64; PERCPU_FIRES_MAX] =
    [const { AtomicU64::new(0) }; PERCPU_FIRES_MAX];

/// Panic with the standard same-vector re-entry message. Called
/// when install_handler_named / remove_handler / clear_handler /
/// set_waker / clear_waker is invoked from inside an on_irq
/// dispatch for the same vector on this CPU.
#[cold]
#[inline(never)]
fn panic_reentry(op: &'static str, vector: u8) -> ! {
    panic!(
        "narf-interrupts: {} called for vector {} from inside its own \
         on_irq handler chain — would deadlock the dispatch spinlock. \
         Restructure the handler to defer the mutation (queue it for the \
         next non-IRQ context, or call from a different vector's path).",
        op, vector
    );
}

/// If the current CPU is already dispatching `vector`, panic. Otherwise
/// no-op. Called by every mutator. Same-CPU check only — cross-CPU
/// callers serialise on the spinlock normally.
#[inline]
fn check_no_reentry(op: &'static str, vector: u8) {
    let cpu = current_cpu_index();
    let cur = DISPATCHING_VECTOR[cpu].val.load(Ordering::Acquire);
    if cur == (vector as u16) + 1 {
        panic_reentry(op, vector);
    }
}

/// RAII scope guard that marks this CPU as dispatching `vector`
/// for its lifetime. Drop clears the marker, so the per-CPU state
/// is consistent across early returns AND across panics that
/// unwind (if/when narf gets unwinding support — today the
/// panic_handler aborts, but the Drop still runs on regular early
/// returns). `on_irq` constructs one of these before walking the
/// chain; any mutator called from inside the chain on the SAME
/// CPU + SAME vector sees the marker and panics via the
/// `check_no_reentry` helper.
struct DispatchGuard {
    cpu: usize,
}

impl DispatchGuard {
    #[inline]
    fn new(vector: u8) -> Self {
        let cpu = current_cpu_index();
        DISPATCHING_VECTOR[cpu]
            .val
            .store((vector as u16) + 1, Ordering::Release);
        Self { cpu }
    }
}

impl Drop for DispatchGuard {
    #[inline]
    fn drop(&mut self) {
        DISPATCHING_VECTOR[self.cpu]
            .val
            .store(NOT_DISPATCHING, Ordering::Release);
    }
}

/// Per-vector dispatch state.
pub struct Slot {
    /// Total IRQs delivered on this vector since boot, across all
    /// CPUs. Never decreases.
    pub fired: AtomicU64,
    /// Per-CPU fire counts. Diagnoses IRQ-steering issues — Linux's
    /// `/proc/interrupts` shows the same shape.
    pub per_cpu_fired: [AtomicU64; PERCPU_FIRES_MAX],
    /// Spurious-IRQ count: incremented when every installed handler
    /// returned `IrqStatus::None`. A nonzero value points at a
    /// driver that's not claiming a shared line correctly, OR (more
    /// often) a level-triggered IRQ that never gets acked at the
    /// device.
    pub spurious: AtomicU64,
    /// Concurrent in-flight delivery count. `on_irq` increments at
    /// entry, decrements at exit. `synchronize_irq` busy-waits
    /// until this hits zero.
    pub in_flight: AtomicU32,
    /// Soft mask. `disable_irq` sets this true; `on_irq` short-
    /// circuits (no handlers, no wakers, no fire-count). Drivers
    /// programming the controller mask directly still work; this is
    /// the generic-layer mask.
    pub masked: AtomicBool,
    /// Chain of synchronous handlers. Multiple installed handlers
    /// fire in install order; each can claim or pass the IRQ.
    pub handlers: IrqSafeSpinLock<HandlerChain>,
    /// List of pending wakers. `on_irq` swaps the list out, wakes
    /// every entry, leaves the slot empty for the futures to
    /// re-register on their next poll.
    pub wakers: IrqSafeSpinLock<WakerList>,
    /// Count of wake() / wake_by_ref() invocations on registered
    /// Wakers for this vector. Used to debug "future never resolved"
    /// failures where the test's Waker fires but `fired` for the
    /// expected vector doesn't move — the discrepancy points at a
    /// stale or mis-routed Waker registration.
    pub wakes_invoked: AtomicU64,
    /// Deliveries that arrived while soft-masked and were dropped. The
    /// soft mask does not reach the hardware, so a source that keeps
    /// firing behind it costs its CPU an interrupt each time; counted so
    /// that cost stays visible.
    pub masked_fired: AtomicU64,
    /// Linux `note_interrupt` state for the unhandled-IRQ detector.
    unhandled: SpuriousState,
    /// The detector disabled this vector ("nobody cared").
    pub spurious_disabled: AtomicBool,
}

impl core::fmt::Debug for Slot {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Slot")
            .field("fired", &self.fired.load(Ordering::Relaxed))
            .field("spurious", &self.spurious.load(Ordering::Relaxed))
            .field("in_flight", &self.in_flight.load(Ordering::Relaxed))
            .field("masked", &self.masked.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl Slot {
    pub const fn new() -> Self {
        Self {
            fired: AtomicU64::new(0),
            per_cpu_fired: [const { AtomicU64::new(0) }; PERCPU_FIRES_MAX],
            spurious: AtomicU64::new(0),
            in_flight: AtomicU32::new(0),
            masked: AtomicBool::new(false),
            handlers: IrqSafeSpinLock::new(HandlerChain::new()),
            wakers: IrqSafeSpinLock::new(WakerList::new()),
            wakes_invoked: AtomicU64::new(0),
            masked_fired: AtomicU64::new(0),
            unhandled: SpuriousState::new(),
            spurious_disabled: AtomicBool::new(false),
        }
    }
}

impl Default for Slot {
    fn default() -> Self {
        Self::new()
    }
}

static SLOTS: [Slot; NUM_VECTORS] = [const { Slot::new() }; NUM_VECTORS];

// ── Handler install / clear ────────────────────────────────────────

/// Install a named synchronous handler for `vector`. Multiple
/// handlers can be installed on the same vector to support shared
/// INTx lines; they fire in install order, each can claim the IRQ
/// (return `Handled`) or pass it along (return `None`). When every
/// chained handler returns `None`, `on_irq` records the delivery as
/// spurious.
///
/// `name` is the driver / device identifier shown in diagnostics;
/// `cookie` is an opaque per-binding value passed back to the
/// handler (typically a pointer cast to u64).
pub fn install_handler_named(vector: u8, name: &'static str, cookie: u64, handler: SyncHandler) {
    install_handler_named_domain(vector, name, cookie, handler, 0);
}

/// [`install_handler_named`] for a handler declared in protection
/// `domain` (raw `DomainId`, 0..=15): on PKS the handler runs
/// scoped to FRAME + TCB + `domain` and faults on every other
/// domain's keyed memory. Declare the domain whose keyed heap /
/// image the handler touches; FRAME (0) is the undeclared scope
/// and denies all driver domains. Out-of-budget domains are
/// clamped to FRAME rather than widening the scope by accident.
pub fn install_handler_named_domain(
    vector: u8,
    name: &'static str,
    cookie: u64,
    handler: SyncHandler,
    domain: u8,
) {
    check_no_reentry("install_handler_named", vector);
    let mut g = SLOTS[vector as usize].handlers.lock();
    g.push(HandlerEntry {
        handler,
        cookie,
        name,
        domain: if domain < 16 { domain } else { 0 },
    });
}

/// [`install_handler_named_domain`] for a context-free handler that
/// services every instance of its family (the USB host ISRs drain
/// all controllers): installing the same `name` + handler on a
/// vector again is a no-op, so several controllers sharing one
/// INTx vector chain the handler once, as the legacy shim did,
/// while still declaring its domain. A different handler under
/// the same name is a programming error and still chains.
pub fn install_handler_named_domain_once(
    vector: u8,
    name: &'static str,
    handler: SyncHandler,
    domain: u8,
) {
    check_no_reentry("install_handler_named_domain_once", vector);
    let mut g = SLOTS[vector as usize].handlers.lock();
    if g.iter()
        .any(|h| h.name == name && h.handler as usize == handler as usize)
    {
        return;
    }
    g.push(HandlerEntry {
        handler,
        cookie: 0,
        name,
        domain: if domain < 16 { domain } else { 0 },
    });
}

/// One handler to request, with everything the interrupt core needs to run
/// it (Linux `struct irqaction`).
///
/// The request calls take this rather than loose arguments so that no
/// handler is installed without a [`domain`](Self::domain).
#[derive(Copy, Clone, Debug)]
pub struct IrqAction {
    pub name: &'static str,
    /// Passed to `handler` on every delivery; with `name` it is the key
    /// that removes the action again.
    pub cookie: u64,
    pub handler: SyncHandler,
    /// The protection domain whose memory the handler touches: its
    /// driver's, or [`DomainId::FRAME`] for a handler that touches none
    /// (an interrupt controller's demultiplexer). The handler is denied
    /// every other driver domain.
    pub domain: DomainId,
}

impl IrqAction {
    /// Add the action to `vector`'s chain.
    pub fn install(&self, vector: u8) {
        install_handler_named_domain(
            vector,
            self.name,
            self.cookie,
            self.handler,
            self.domain.raw(),
        );
    }

    /// Take the action out of `vector`'s chain and wait for a running
    /// handler, so that its cookie may go.
    pub fn remove(&self, vector: u8) {
        remove_handler(vector, self.name, self.cookie);
        synchronize_irq(vector);
    }
}

/// Back-compat shim: install with a `fn()` signature. Wraps the
/// caller's function to always return `IrqStatus::Handled` and
/// passes a zero cookie. Use this only for legacy callers that
/// can't yet plumb the cookie / name through; new code should use
/// `install_handler_named`.
pub fn install(vector: u8, handler: fn()) {
    // We need to bridge `fn()` to `SyncHandler` without an alloc-
    // backed closure trick. Stage 1: a global "legacy slot" per
    // vector storing the `fn()` pointer; the wrapper reads it via
    // cookie and calls. The cookie is the vector itself (legacy
    // handlers don't have a real cookie).
    legacy_install(vector, handler);
}

/// Legacy-handler shim. Stored per-vector; the bridge wrapper
/// `legacy_bridge` reads it and calls.
static LEGACY: [core::sync::atomic::AtomicUsize; NUM_VECTORS] =
    [const { core::sync::atomic::AtomicUsize::new(0) }; NUM_VECTORS];

fn legacy_install(vector: u8, handler: fn()) {
    LEGACY[vector as usize].store(handler as usize, Ordering::Release);
    // Only chain the bridge ONCE per vector — re-installing a
    // legacy handler just replaces the stored fn pointer.
    let chain_present = {
        let g = SLOTS[vector as usize].handlers.lock();
        let present = g
            .iter()
            .any(|h| h.handler as usize == legacy_bridge as usize);
        present
    };
    if !chain_present {
        install_handler_named(vector, "legacy", vector as u64, legacy_bridge);
    }
}

fn legacy_bridge(cookie: u64) -> IrqStatus {
    let v = (cookie & 0xFF) as usize;
    let h = LEGACY[v].load(Ordering::Acquire);
    if h == 0 {
        return IrqStatus::None;
    }
    // SAFETY: stored as `fn() as usize` in `legacy_install`.
    let f: fn() = unsafe { core::mem::transmute(h) };
    f();
    IrqStatus::Handled
}

/// Remove a specific handler from the chain by name + cookie pair.
/// Returns `true` if a matching entry was removed. Use when the
/// driver tears down — combine with `synchronize_irq` BEFORE the
/// drop to ensure no in-flight call observes a freed `cookie`.
pub fn remove_handler(vector: u8, name: &str, cookie: u64) -> bool {
    check_no_reentry("remove_handler", vector);
    let mut g = SLOTS[vector as usize].handlers.lock();
    let len_before = g.len();
    g.retain(|h| !(h.name == name && h.cookie == cookie));
    g.len() < len_before
}

/// Clear all handlers for `vector`. Legacy shim kept for callers
/// that used the old `clear_handler` API.
pub fn clear_handler(vector: u8) {
    check_no_reentry("clear_handler", vector);
    SLOTS[vector as usize].handlers.lock().clear();
    LEGACY[vector as usize].store(0, Ordering::Release);
}

/// Snapshot the names of all installed handlers on `vector`. For
/// diagnostics — feeds the FB status panel's "vector X owned by
/// {drivers...}" line. The returned Vec is a copy; the lock is
/// dropped before return.
pub fn installed_handler_names(vector: u8) -> Vec<&'static str> {
    SLOTS[vector as usize]
        .handlers
        .lock()
        .iter()
        .map(|h| h.name)
        .collect()
}

/// Snapshot the declared protection domain of each handler in
/// `vector`'s chain, in install order (0 = FRAME/undeclared).
/// Diagnostics and tests: the census of which handlers declared
/// a domain is what makes the IRQ scope auditable.
pub fn installed_handler_domains(vector: u8) -> Vec<u8> {
    SLOTS[vector as usize]
        .handlers
        .lock()
        .iter()
        .map(|h| h.domain)
        .collect()
}

// ── Per-vector mask ────────────────────────────────────────────────

/// Soft-disable a vector's dispatch. `on_irq` short-circuits (no
/// handlers run, no wakers fire, no fire-count advance). Drivers
/// programming the controller mask directly still work; this is the
/// generic mask layer for stop-the-world cases (driver teardown,
/// resume from suspend).
pub fn disable_irq(vector: u8) {
    SLOTS[vector as usize].masked.store(true, Ordering::Release);
}

/// Inverse of `disable_irq`. Subsequent `on_irq(vector)` calls
/// resume full dispatch.
pub fn enable_irq(vector: u8) {
    let s = &SLOTS[vector as usize];
    // Re-enabling a vector the unhandled-IRQ detector disabled unmasks its
    // source again (Linux `enable_irq` after `note_interrupt`'s disable).
    if s.spurious_disabled.swap(false, Ordering::Relaxed) {
        s.unhandled.reset();
        if let Some(m) = hw_mask(vector) {
            (m.mask)(m.cookie, false);
        }
    }
    s.masked.store(false, Ordering::Release);
}

/// Returns true if the vector is currently soft-masked.
pub fn is_masked(vector: u8) -> bool {
    SLOTS[vector as usize].masked.load(Ordering::Acquire)
}

// ── synchronize_irq ────────────────────────────────────────────────

/// Wait until no `on_irq(vector)` call is in flight. Symmetric with
/// Linux's `synchronize_irq()`. Use BEFORE freeing device state a
/// handler might still be reading (BAR unmap, driver state Drop).
///
/// Busy-waits on `in_flight`. On a single CPU the in-flight count
/// can only be nonzero if we were preempted out of an IRQ handler
/// — uncommon but possible. The loop yields nothing because we're
/// expected to be at a teardown boundary where time matters less
/// than safety.
pub fn synchronize_irq(vector: u8) {
    while SLOTS[vector as usize].in_flight.load(Ordering::Acquire) > 0 {
        narf_lib::sync::service_masked_spin();
        core::hint::spin_loop();
    }
}

/// Snapshot of how many `on_irq(vector)` calls are mid-dispatch.
/// Exposed for verification — production callers should use
/// [`synchronize_irq`] which encodes the busy-wait semantic.
pub fn in_flight(vector: u8) -> u32 {
    SLOTS[vector as usize].in_flight.load(Ordering::Acquire)
}

// ── Dispatch entry point ───────────────────────────────────────────

/// Called from the per-arch IRQ handler with the logical vector
/// that just fired. Increments the fire counts, invokes every
/// installed handler in chain order, and wakes every registered
/// waker.
///
/// If the vector is soft-masked (`disable_irq`), this is a no-op —
/// no counters move, no handlers run, no wakers fire.
/// Inherits an enclosing [`with_interrupted_state`] scope, if any.
#[inline]
pub fn on_irq(vector: u8) {
    dispatch_irq(vector);
}

/// Interrupted native register snapshot, of user mode or (`user` false) of the
/// kernel. x86 stores AX..SS at 0..12 and R8..R15 at 12..20 (no DS/ES/FS/GS
/// slots); aarch64 stores X0..X30, SP, PC, PSTATE. `sp` is the stack pointer of
/// the mode that was interrupted. `abi == 1` is the trap's native-64 marker,
/// not Linux's ABI enum. The perf exporter translates both numbering and ABI
/// tag to the wire format.
#[derive(Clone, Copy, Debug)]
pub struct InterruptedUserState {
    pub user: bool,
    pub abi: u64,
    pub ip: u64,
    pub sp: u64,
    pub regs: [u64; 34],
}

/// What an interrupted-register slot holds.
const NO_STATE: u8 = 0;
const USER_STATE: u8 = 1;
const KERNEL_STATE: u8 = 2;

const fn state_kind(state: &InterruptedUserState) -> u8 {
    if state.user {
        USER_STATE
    } else {
        KERNEL_STATE
    }
}

static INTERRUPTED_KIND: [AtomicU8; PERCPU_FIRES_MAX] =
    [const { AtomicU8::new(NO_STATE) }; PERCPU_FIRES_MAX];
static INTERRUPTED_USER_ABI: [AtomicU64; PERCPU_FIRES_MAX] =
    [const { AtomicU64::new(0) }; PERCPU_FIRES_MAX];
static INTERRUPTED_USER_SP: [AtomicU64; PERCPU_FIRES_MAX] =
    [const { AtomicU64::new(0) }; PERCPU_FIRES_MAX];
static INTERRUPTED_USER_REGS: [[AtomicU64; 34]; PERCPU_FIRES_MAX] =
    [const { [const { AtomicU64::new(0) }; 34] }; PERCPU_FIRES_MAX];

/// Dispatch an IRQ while publishing the interrupted instruction pointer to
/// handlers on this CPU. The value is valid only for the handler walk.
#[inline]
pub fn on_irq_with_context(vector: u8, interrupted_ip: u64) {
    on_irq_with_user_state(vector, interrupted_ip, None);
}

/// Dispatch an IRQ while publishing the complete interrupted register state.
/// The snapshot is copied into per-CPU atomics before any handler runs and is
/// restored before return, so nested dispatch cannot erase its caller's
/// snapshot and hard-IRQ consumers never retain a trap-frame pointer.
pub fn on_irq_with_user_state(
    vector: u8,
    interrupted_ip: u64,
    state: Option<&InterruptedUserState>,
) {
    with_interrupted_state(interrupted_ip, state, || on_irq(vector));
}

/// Publish interrupted registers for a bounded, non-blocking local IRQ body.
/// This includes architecture-local timer callbacks that run before (or without)
/// the registered handler walk. No trap-frame pointer escapes the closure.
///
/// Masks local IRQs for the scope and restores their prior state afterward.
/// Nested scopes restore the outer snapshot; a kernel/absent snapshot hides any
/// outer user registers. The body must not schedule, migrate, or enable IRQs.
/// NMI handlers must not use this maskable-IRQ context.
pub fn with_interrupted_state<R>(
    interrupted_ip: u64,
    state: Option<&InterruptedUserState>,
    body: impl FnOnce() -> R,
) -> R {
    narf_lib::sync::without_interrupts(|| {
        let cpu = current_cpu_index();
        let previous_ip = INTERRUPTED_IP[cpu].load(Ordering::Acquire);
        let previous_state = irq_state(cpu);
        publish_interrupted_state(cpu, interrupted_ip, state);
        let result = body();
        publish_interrupted_state(cpu, previous_ip, previous_state.as_ref());
        result
    })
}

fn publish_interrupted_state(
    cpu: usize,
    interrupted_ip: u64,
    state: Option<&InterruptedUserState>,
) {
    INTERRUPTED_KIND[cpu].store(NO_STATE, Ordering::Release);
    INTERRUPTED_IP[cpu].store(interrupted_ip, Ordering::Release);
    if let Some(state) = state {
        INTERRUPTED_USER_ABI[cpu].store(state.abi, Ordering::Relaxed);
        INTERRUPTED_USER_SP[cpu].store(state.sp, Ordering::Relaxed);
        for (dst, value) in INTERRUPTED_USER_REGS[cpu].iter().zip(state.regs) {
            dst.store(value, Ordering::Relaxed);
        }
        INTERRUPTED_KIND[cpu].store(state_kind(state), Ordering::Release);
    }
}

/// Run `body` inside the IRQ scope for `domain` (FRAME + TCB +
/// `domain` on PKS), restoring the trap-entry rights after. A
/// backend that cannot express the scope (`None`) runs `body`
/// with the rights trap entry installed — never a silent claim
/// of handler scoping.
///
/// On every backend `body` reports `domain` and allocates its memory, with
/// none of the interrupted code's shared-allocation windows. The trap body
/// around the handlers has set the interrupted routing aside already
/// ([`narf_arch::NeutralRouting`]).
///
/// Only real trap dispatch is scoped: there the body runs on the
/// hardirq stack (TCB-keyed once guarded), which the scope keeps
/// reachable. A synchronous `on_irq` call (smoke tests, driver
/// self-tests) keeps the caller's rights instead — the caller
/// may be on a domain-keyed stack the handler scope would deny,
/// and it chose to run the handler inline.
fn with_irq_scope<R>(domain: u8, body: impl FnOnce() -> R) -> R {
    use narf_arch::DomainPrimitive;
    if !narf_lib::context::in_trap_handler() {
        return body();
    }
    // SAFETY: backend preconditions are the trait's; the PKS impl
    // checks `pks::is_active()` itself and refuses otherwise, and
    // the scope is exited on this CPU before returning.
    let saved = unsafe { narf_arch::Domain::enter_irq_scope(domain) };
    let around = narf_arch::enter_domain_scope(domain);
    let result = body();
    narf_arch::exit_domain_scope(around);
    if let Some(saved) = saved {
        // SAFETY: matching entry above, same CPU, IRQs masked by
        // the interrupt gate / synchronous-dispatch contract.
        unsafe { narf_arch::Domain::exit_domain(saved) };
    }
    result
}

fn dispatch_irq(vector: u8) {
    let s = &SLOTS[vector as usize];

    // Counted before the looks below, so that `synchronize_irq` after a change
    // to what they see waits for a delivery that did not see it.
    s.in_flight.fetch_add(1, Ordering::SeqCst);
    // Linux `irq_can_handle_pm`: a suspended device's handlers run once it has
    // resumed. Before the soft mask, as a wake line wakes the system also while
    // its driver has it disabled.
    if !crate::wake::hold_back(vector) {
        handle_irq(vector, s);
    }
    s.in_flight.fetch_sub(1, Ordering::AcqRel);
}

fn handle_irq(vector: u8, s: &'static Slot) {
    // Soft mask check FIRST — gives `disable_irq` strict semantics: no
    // handler, waker or fire count. The arrival itself is still counted,
    // apart, because the soft mask leaves the source firing.
    if s.masked.load(Ordering::Acquire) {
        s.masked_fired.fetch_add(1, Ordering::Relaxed);
        MASKED_ARRIVALS[current_cpu_index()].fetch_add(1, Ordering::Relaxed);
        return;
    }

    narf_lib::context::enter_irq();
    narf_lib::context::set_current_irq_vector(vector);

    s.fired.fetch_add(1, Ordering::Release);
    // Per-CPU bump — current_cpu may return out-of-range during
    // very-early boot; clamp.
    let cpu = current_cpu_index();
    s.per_cpu_fired[cpu].fetch_add(1, Ordering::Release);

    // Publish the dispatch marker for the lifetime of the chain
    // walk + waker drain. Any mutator (install_handler_named,
    // remove_handler, set_waker, etc.) called from inside a
    // handler on THIS CPU for THIS vector panics via
    // `check_no_reentry`, instead of deadlocking on the spinlock
    // re-acquire. The guard's Drop runs on every exit path —
    // normal fall-through OR (if/when narf gets unwinding) a
    // panic from inside a handler — so the per-CPU state stays
    // consistent.
    {
        let _dispatch = DispatchGuard::new(vector);

        // Snapshot the handler chain under the lock, then run the
        // handlers unlocked. A handler is arbitrary driver code: it
        // allocates, queues work and wakes tasks, and holding the
        // dispatch lock across it orders the allocator, workqueue
        // and scheduler locks inside this one — the inverse of
        // paths that reach dispatch state while holding them, and a
        // same-vector install/remove from a handler would spin on
        // its own lock. Entries are `Copy`, so the snapshot is a
        // fixed stack array: no allocation in IRQ context.
        // Same-vector re-entry from a handler is still a clear
        // panic via check_no_reentry (the dispatch marker above is
        // held for the whole walk), and `in_flight` still covers
        // the walk, so `synchronize_irq` teardown semantics are
        // unchanged: a handler removed mid-dispatch may still run
        // for this delivery, exactly as one removed after the old
        // lock was taken on another CPU could.
        let (chain, chain_len) = s.handlers.lock().snapshot();
        let chain_was_nonempty = chain_len != 0;
        let mut any_handled = false;
        for h in chain[..chain_len].iter().flatten() {
            tracepoint::irq_handler_entry(u32::from(vector), h.name);
            // Each handler runs in its declared domain scope
            // (FRAME for undeclared), never with the interrupted
            // context's full rights and never with a chained
            // neighbour's domain.
            let status = with_irq_scope(h.domain, || (h.handler)(h.cookie));
            let handled = matches!(status, IrqStatus::Handled);
            tracepoint::irq_handler_exit(u32::from(vector), handled);
            any_handled |= handled;
        }
        let mut bad: Option<(u32, BadIrqHandlers)> = None;
        // Linux `note_interrupt`, under the same lock that serialises
        // the chain (Linux's `desc->lock`): a handled interrupt on a
        // vector with no recent unhandled one costs one load. The
        // lock is re-taken only for the accounting, after the
        // handlers have run unlocked; the report copies the chain
        // as it stands then.
        if chain_was_nonempty && irqdebug_applies(vector) {
            let now = if any_handled {
                0
            } else {
                narf_time::now_cycles()
            };
            let g = s.handlers.lock();
            if let Some(unhandled) =
                s.unhandled
                    .note(any_handled, now, narf_time::ns_to_cycles(UNHANDLED_GAP_NS))
            {
                bad = Some((unhandled, BadIrqHandlers::copy(&g)));
            }
        }
        if chain_was_nonempty && !any_handled {
            s.spurious.fetch_add(1, Ordering::Release);
        }
        if let Some((unhandled, handlers)) = bad {
            report_bad_irq(vector, unhandled, &handlers);
        }

        // Wake registered futures. Two paths:
        //
        // 1. Real trap context (called from trap.rs which set
        //    `in_trap_handler`) — snapshot-clone the wakers under
        //    the lock and `wake_by_ref` the clones after dropping
        //    it: a wake takes scheduler locks and may allocate,
        //    which must not nest inside the waker lock. The
        //    registered originals stay in the list — futures
        //    re-register on each poll and call `clear_waker` on
        //    completion — so dropping a clone after its wake is a
        //    refcount decrement against the still-registered
        //    original, not a free in IRQ context.
        // 2. Synchronous call (smoke tests, non-trap callers) —
        //    drain + wake() (consume), since the caller is
        //    allowed to allocate and expects "after on_irq
        //    returns, the wakers have been notified".
        //
        // The discriminator is `in_trap_handler()`, set by the
        // arch trap entry. We can't use RFLAGS.IF — the test
        // harness disables IRQs for some smokes which would
        // mis-identify them as real trap context.
        if narf_lib::context::in_trap_handler() {
            let snapshot = s.wakers.lock().snapshot();
            let mut count = 0u64;
            // Waking is frame work (scheduler queues): FRAME scope,
            // no driver domain, whatever the handlers declared.
            with_irq_scope(0, || {
                for w in snapshot.iter().flatten() {
                    w.wake_by_ref();
                    count += 1;
                }
            });
            s.wakes_invoked.fetch_add(count, Ordering::Relaxed);
            // Don't drain — the registrations stay in place; only
            // the snapshot clones drop here. Stale entries are
            // cleaned up by `clear_waker` from the future's Drop
            // path or by the next IRQ's wake (idempotent for
            // already-completed tasks).
        } else {
            // Synchronous: drain + consume.
            let mut count = 0u64;
            let drained = s.wakers.lock().drain();
            for w in drained.into_iter().flatten() {
                w.wake();
                count += 1;
            }
            s.wakes_invoked.fetch_add(count, Ordering::Relaxed);
        }
        // _dispatch drops here → clears the per-CPU marker.
    }

    narf_lib::context::clear_current_irq_vector();
    narf_lib::context::exit_irq();
}

/// Instruction pointer interrupted by the NMI, or else the IRQ, currently
/// dispatched on this CPU, or zero outside a contextual dispatch.
#[inline]
pub fn interrupted_ip() -> u64 {
    let cpu = current_cpu_index();
    if in_nmi_on(cpu) {
        return NMI_STATE[cpu].ip.load(Ordering::Acquire);
    }
    INTERRUPTED_IP[cpu].load(Ordering::Acquire)
}

/// Complete user register state for the NMI, or else the IRQ, currently
/// dispatched on this CPU; `None` when it interrupted the kernel.
pub fn interrupted_user_state() -> Option<InterruptedUserState> {
    interrupted_state().filter(|state| state.user)
}

/// The registers the NMI, or else the IRQ, currently dispatched on this CPU
/// interrupted, in user mode or in the kernel (Linux `get_irq_regs`).
pub fn interrupted_state() -> Option<InterruptedUserState> {
    let cpu = current_cpu_index();
    if in_nmi_on(cpu) {
        return NMI_STATE[cpu].state();
    }
    irq_state(cpu)
}

/// The IRQ snapshot of `cpu`.
fn irq_state(cpu: usize) -> Option<InterruptedUserState> {
    let kind = INTERRUPTED_KIND[cpu].load(Ordering::Acquire);
    if kind == NO_STATE {
        return None;
    }
    let mut regs = [0; 34];
    for (dst, source) in regs.iter_mut().zip(INTERRUPTED_USER_REGS[cpu].iter()) {
        *dst = source.load(Ordering::Relaxed);
    }
    Some(InterruptedUserState {
        user: kind == USER_STATE,
        abi: INTERRUPTED_USER_ABI[cpu].load(Ordering::Relaxed),
        ip: INTERRUPTED_IP[cpu].load(Ordering::Relaxed),
        sp: INTERRUPTED_USER_SP[cpu].load(Ordering::Relaxed),
        regs,
    })
}

/// The context an NMI interrupted, kept apart from the IRQ snapshot.
///
/// [`with_interrupted_state`] saves, replaces and restores the IRQ snapshot
/// with IRQs masked, which an NMI does not respect: one landing mid-publish
/// would save a half-written snapshot and restore it over the finished one.
/// An NMI therefore publishes here, and the readers prefer these slots while
/// `depth` is non-zero. NMIs do not nest, so one set per CPU suffices; the
/// depth counter only keeps a stray nested delivery from clearing the outer
/// one's flag early.
struct NmiState {
    depth: AtomicU32,
    ip: AtomicU64,
    kind: AtomicU8,
    user_abi: AtomicU64,
    user_sp: AtomicU64,
    user_regs: [AtomicU64; 34],
}

impl NmiState {
    const NEW: Self = Self {
        depth: AtomicU32::new(0),
        ip: AtomicU64::new(0),
        kind: AtomicU8::new(NO_STATE),
        user_abi: AtomicU64::new(0),
        user_sp: AtomicU64::new(0),
        user_regs: [const { AtomicU64::new(0) }; 34],
    };

    fn state(&self) -> Option<InterruptedUserState> {
        let kind = self.kind.load(Ordering::Acquire);
        if kind == NO_STATE {
            return None;
        }
        let mut regs = [0; 34];
        for (dst, source) in regs.iter_mut().zip(self.user_regs.iter()) {
            *dst = source.load(Ordering::Relaxed);
        }
        Some(InterruptedUserState {
            user: kind == USER_STATE,
            abi: self.user_abi.load(Ordering::Relaxed),
            ip: self.ip.load(Ordering::Relaxed),
            sp: self.user_sp.load(Ordering::Relaxed),
            regs,
        })
    }
}

static NMI_STATE: [NmiState; PERCPU_FIRES_MAX] = [const { NmiState::NEW }; PERCPU_FIRES_MAX];

#[inline]
fn in_nmi_on(cpu: usize) -> bool {
    NMI_STATE[cpu].depth.load(Ordering::Acquire) != 0
}

/// Whether this CPU is running an NMI handler dispatched through
/// [`on_nmi_with_state`]. Code shared with IRQ context uses it to avoid what
/// an NMI must not do: spin on a lock the interrupted code may hold, or wake.
#[inline]
pub fn in_nmi() -> bool {
    in_nmi_on(current_cpu_index())
}

/// [`on_nmi`] with the interrupted context published to the handlers, so a
/// PMI delivered as an NMI samples where it landed ([`interrupted_ip`],
/// [`interrupted_state`]).
pub fn on_nmi_with_state(interrupted_ip: u64, state: Option<&InterruptedUserState>) {
    let cpu = current_cpu_index();
    let nmi = &NMI_STATE[cpu];
    let outer = nmi.depth.fetch_add(1, Ordering::AcqRel) != 0;
    if !outer {
        nmi.kind.store(NO_STATE, Ordering::Release);
        nmi.ip.store(interrupted_ip, Ordering::Release);
        if let Some(state) = state {
            nmi.user_abi.store(state.abi, Ordering::Relaxed);
            nmi.user_sp.store(state.sp, Ordering::Relaxed);
            for (dst, value) in nmi.user_regs.iter().zip(state.regs) {
                dst.store(value, Ordering::Relaxed);
            }
            nmi.kind.store(state_kind(state), Ordering::Release);
        }
    }
    // Its handlers only attempt locks, on top of any code that holds or takes one.
    narf_lib::lockdep::pause();
    on_nmi();
    narf_lib::lockdep::resume();
    nmi.depth.fetch_sub(1, Ordering::AcqRel);
}

#[inline]
fn current_cpu_index() -> usize {
    let c = narf_lib::percpu::current_cpu();
    if c < PERCPU_FIRES_MAX {
        c
    } else {
        0
    }
}

// ── Soft-mask arrivals and handler names (stall diagnostics) ───────

/// Deliveries `cpu` took on soft-masked vectors since boot.
pub fn masked_arrivals_on_cpu(cpu: usize) -> u64 {
    MASKED_ARRIVALS
        .get(cpu)
        .map_or(0, |c| c.load(Ordering::Relaxed))
}

/// Deliveries of `vector` dropped by its soft mask since boot.
pub fn masked_fire_count(vector: u8) -> u64 {
    SLOTS[vector as usize].masked_fired.load(Ordering::Relaxed)
}

/// The first handler name on `vector`, without waiting for its lock (a
/// stall dump may run while a wedged CPU holds it).
pub fn handler_name_try(vector: u8) -> Option<&'static str> {
    SLOTS[vector as usize]
        .handlers
        .try_lock()
        .and_then(|g| g.first().map(|h| h.name))
}

/// Per-CPU count of deliveries dropped by a soft mask.
static MASKED_ARRIVALS: [AtomicU64; PERCPU_FIRES_MAX] =
    [const { AtomicU64::new(0) }; PERCPU_FIRES_MAX];

// ── Unhandled-IRQ detector (Linux `kernel/irq/spurious.c`) ──────────

/// Linux `note_interrupt`'s window: every this many interrupts on a vector
/// that has had an unhandled one, the unhandled count is judged and reset.
pub const SPURIOUS_WINDOW: u32 = 100_000;

/// More than this many unhandled interrupts in one window disables the
/// vector ("irq N: nobody cared").
pub const SPURIOUS_THRESHOLD: u32 = 99_900;

/// An unhandled interrupt more than this long after the previous one
/// restarts the unhandled count (Linux `HZ/10`): sparse unhandled
/// interrupts on a shared line are normal.
pub const UNHANDLED_GAP_NS: u64 = 100_000_000;

/// Linux's per-descriptor `irq_count` / `irqs_unhandled` /
/// `last_unhandled`. Updated only under the vector's handler lock, which
/// serialises it like `desc->lock`; atomics only so it can live in a
/// static.
#[derive(Debug)]
pub struct SpuriousState {
    irq_count: AtomicU32,
    irqs_unhandled: AtomicU32,
    last_unhandled: AtomicU64,
}

impl SpuriousState {
    pub const fn new() -> Self {
        Self {
            irq_count: AtomicU32::new(0),
            irqs_unhandled: AtomicU32::new(0),
            last_unhandled: AtomicU64::new(0),
        }
    }

    /// Linux `note_interrupt` for one delivery: `handled` is whether any
    /// handler claimed it, `now` the cycle counter (read only when it was
    /// unhandled), `gap` [`UNHANDLED_GAP_NS`] in cycles. Returns the
    /// unhandled count when a window has just ended with more than
    /// [`SPURIOUS_THRESHOLD`] of its [`SPURIOUS_WINDOW`] interrupts
    /// unhandled: the vector must be disabled.
    pub fn note(&self, handled: bool, now: u64, gap: u64) -> Option<u32> {
        if !handled {
            let last = self.last_unhandled.load(Ordering::Relaxed);
            let unhandled = if last == 0 || now.saturating_sub(last) > gap {
                1
            } else {
                self.irqs_unhandled
                    .load(Ordering::Relaxed)
                    .saturating_add(1)
            };
            self.irqs_unhandled.store(unhandled, Ordering::Relaxed);
            self.last_unhandled.store(now.max(1), Ordering::Relaxed);
        }
        let unhandled = self.irqs_unhandled.load(Ordering::Relaxed);
        if unhandled == 0 {
            return None;
        }
        let count = self.irq_count.load(Ordering::Relaxed) + 1;
        if count < SPURIOUS_WINDOW {
            self.irq_count.store(count, Ordering::Relaxed);
            return None;
        }
        self.irq_count.store(0, Ordering::Relaxed);
        self.irqs_unhandled.store(0, Ordering::Relaxed);
        (unhandled > SPURIOUS_THRESHOLD).then_some(unhandled)
    }

    fn reset(&self) {
        self.irq_count.store(0, Ordering::Relaxed);
        self.irqs_unhandled.store(0, Ordering::Relaxed);
        self.last_unhandled.store(0, Ordering::Relaxed);
    }
}

/// `/proc/irq/<n>/spurious` (`irq_spurious_proc_show`): `desc->irq_count`,
/// `desc->irqs_unhandled` and `desc->last_unhandled` (here the cycle counter
/// of the last unhandled delivery, 0 for none).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct SpuriousStats {
    pub irq_count: u32,
    pub irqs_unhandled: u32,
    pub last_unhandled_cycles: u64,
}

/// The unhandled-IRQ detector's state of `vector`.
pub fn spurious_stats(vector: u8) -> SpuriousStats {
    let st = &SLOTS[usize::from(vector)].unhandled;
    SpuriousStats {
        irq_count: st.irq_count.load(Ordering::Relaxed),
        irqs_unhandled: st.irqs_unhandled.load(Ordering::Relaxed),
        last_unhandled_cycles: st.last_unhandled.load(Ordering::Relaxed),
    }
}

impl Default for SpuriousState {
    fn default() -> Self {
        Self::new()
    }
}

/// Linux `noirqdebug` clears this: no unhandled-IRQ detection.
static IRQDEBUG: AtomicBool = AtomicBool::new(true);

/// Turn the unhandled-IRQ detector on or off (`noirqdebug` turns it off).
pub fn set_irqdebug(enabled: bool) {
    IRQDEBUG.store(enabled, Ordering::Relaxed);
}

/// The detector judges device vectors only — what Linux keeps an
/// `irq_desc` with actions for. The local timer, IPIs and the other fixed
/// vectors are not device lines and are never disabled.
#[inline]
fn irqdebug_applies(vector: u8) -> bool {
    IRQDEBUG.load(Ordering::Relaxed) && crate::vector::allocatable(vector)
}

/// How a vector's source is masked in hardware — Linux `irq_chip::irq_mask`
/// for the chip behind it. Registered by whoever programs the source (the
/// MSI-X table entry, the MSI capability); `mask(cookie, true)` masks it.
/// `mask` runs in hard-IRQ context and must not block or allocate.
#[derive(Clone, Copy)]
pub struct HwMask {
    /// What is masked, for the report (`msix-entry`, `msi-maskbit`).
    pub kind: &'static str,
    pub mask: fn(cookie: u64, masked: bool),
    pub cookie: u64,
}

impl core::fmt::Debug for HwMask {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HwMask")
            .field("kind", &self.kind)
            .field("cookie", &self.cookie)
            .finish_non_exhaustive()
    }
}

static HW_MASK: [IrqSafeSpinLock<Option<HwMask>>; NUM_VECTORS] =
    [const { IrqSafeSpinLock::new(None) }; NUM_VECTORS];

/// Record how `vector`'s source is masked in hardware.
pub fn set_hw_mask(vector: u8, mask: HwMask) {
    *HW_MASK[vector as usize].lock() = Some(mask);
}

/// Forget `vector`'s hardware mask (its source was reprogrammed or freed).
pub fn clear_hw_mask(vector: u8) {
    *HW_MASK[vector as usize].lock() = None;
}

/// The hardware mask registered for `vector`.
pub fn hw_mask(vector: u8) -> Option<HwMask> {
    *HW_MASK[vector as usize].lock()
}

/// A new owner of `vector` starts with no hardware mask, no unhandled
/// history and no "nobody cared" mark (Linux `irq_startup` on a fresh
/// request).
pub(crate) fn reset_vector_state(vector: u8) {
    clear_hw_mask(vector);
    crate::wake::set_no_suspend(vector, false);
    let s = &SLOTS[vector as usize];
    s.unhandled.reset();
    s.spurious_disabled.store(false, Ordering::Relaxed);
}

/// The first handlers of a vector being disabled, copied out under its
/// handler lock so the report runs without it.
#[derive(Clone, Copy)]
struct BadIrqHandlers {
    entries: [Option<HandlerEntry>; 8],
    total: usize,
}

impl BadIrqHandlers {
    fn copy(chain: &HandlerChain) -> Self {
        let mut entries = [None; 8];
        for (slot, h) in entries.iter_mut().zip(chain.iter()) {
            *slot = Some(*h);
        }
        Self {
            entries,
            total: chain.len(),
        }
    }
}

/// Linux `__report_bad_irq` + the disable in `note_interrupt`: soft-mask
/// the vector, mask its source in hardware, and say so once.
#[cold]
#[inline(never)]
fn report_bad_irq(vector: u8, unhandled: u32, handlers: &BadIrqHandlers) {
    use core::fmt::Write as _;
    let s = &SLOTS[vector as usize];
    s.spurious_disabled.store(true, Ordering::Relaxed);
    s.masked.store(true, Ordering::Release);
    let how = mask_in_hardware(vector);
    let mut out = narf_console::TrapWriter;
    let _ = writeln!(
        out,
        "irq {vector}: nobody cared ({unhandled} of the last {SPURIOUS_WINDOW} interrupts unhandled; \"noirqdebug\" disables this check)"
    );
    let _ = writeln!(out, "handlers:");
    for h in handlers.entries.iter().flatten() {
        let _ = writeln!(
            out,
            "[<{:#x}>] {} cookie={:#x}",
            h.handler as usize, h.name, h.cookie
        );
    }
    if handlers.total > handlers.entries.len() {
        let _ = writeln!(
            out,
            "... and {} more",
            handlers.total - handlers.entries.len()
        );
    }
    let _ = writeln!(out, "Disabling IRQ #{vector} ({how})");
}

/// Mask `vector`'s source in hardware: through its registered [`HwMask`],
/// else (x86_64) every IOAPIC pin routed to it. Returns what was done.
fn mask_in_hardware(vector: u8) -> &'static str {
    // try_lock: a registration racing this disable keeps its lock for a
    // store; the vector stays soft-masked either way.
    if let Some(m) = HW_MASK[vector as usize].try_lock().and_then(|g| *g) {
        (m.mask)(m.cookie, true);
        return m.kind;
    }
    #[cfg(target_arch = "x86_64")]
    {
        // SAFETY: the IOAPICs are mapped once the MADT is parsed (an
        // unparsed MADT lists none), and this vector's lines are being
        // silenced by the detector's decision.
        if unsafe { narf_acpi::ioapic::mask_entries_for_vector(vector) } != 0 {
            return "ioapic";
        }
    }
    "no hardware mask known; soft-disabled only"
}

/// Mask or unmask `vector`'s source in hardware, as [`mask_in_hardware`] finds
/// it, for the line alone: the soft mask stays as it is. It may wait for the
/// registration's lock, which is only ever held to copy the entry.
pub(crate) fn mask_source(vector: u8, masked: bool) {
    if let Some(m) = hw_mask(vector) {
        (m.mask)(m.cookie, masked);
        return;
    }
    #[cfg(target_arch = "x86_64")]
    // SAFETY: the IOAPICs are mapped once the MADT is parsed (an unparsed MADT
    // lists none); the system-PM owner turns these lines off and on again.
    unsafe {
        narf_acpi::ioapic::set_vector_masked(vector, masked);
    }
    // An MSI without a mask bit cannot be masked, and its slot is no INTID.
    #[cfg(target_arch = "aarch64")]
    if !crate::irq_desc::is_msi(vector) {
        // A wired line's slot is its INTID; anything else is out of range.
        let intid = u32::from(vector);
        let _ = if masked {
            crate::aarch64::gic::mask_spi(intid)
        } else {
            crate::aarch64::gic::unmask_spi(intid)
        };
    }
}

/// Linux `check_irq_resend`: deliver an edge again whose handlers did not run,
/// and whose source may have been off meanwhile. A level line raises its
/// interrupt itself. A vector without a handler or a waker is only counted, and
/// it needs that: a task between its check of [`fire_count`] and its waker finds
/// out by it.
#[cfg(target_arch = "x86_64")]
pub(crate) fn resend_edge(vector: u8) {
    // SAFETY: as in `mask_source`; this only reads.
    if !unsafe { narf_acpi::ioapic::vector_is_level(vector) } {
        narf_lib::sync::without_interrupts(|| crate::x86_64::apic::raise_on_self(vector));
    }
}

/// `gic_retrigger` and `its_irq_retrigger`: the controller makes the interrupt
/// pending again.
#[cfg(target_arch = "aarch64")]
pub(crate) fn resend_edge(vector: u8) {
    let intid = u32::from(vector);
    if crate::irq_desc::is_msi(vector) {
        let _ = crate::aarch64::its::retrigger_vector(vector);
    } else if crate::aarch64::gic::spi_is_edge(intid) {
        let _ = crate::aarch64::gic::pend_spi(intid);
    }
}

/// Whether the unhandled-IRQ detector disabled `vector`.
pub fn spurious_disabled(vector: u8) -> bool {
    SLOTS[vector as usize]
        .spurious_disabled
        .load(Ordering::Relaxed)
}

// ── Counters ───────────────────────────────────────────────────────

/// Per-vector snapshot for `/proc/interrupts`.
///
/// Returns a `Vec` of `(vector, global_fire_count, per_cpu_counts,
/// handler_names)` tuples for every vector that has at least one
/// installed handler OR at least one recorded fire. Vectors with
/// zero fires and no handlers are omitted to keep the output compact.
///
/// `per_cpu` has one count per CPU id that exists
/// (`narf_lib::smp::cpu_id_bound`); the caller truncates at the CPU
/// count it renders.
///
/// Linux ref: `fs/proc/interrupts.c` `show_interrupts` +
/// `kernel/irq/proc.c` `irq_node` / `irq_domain_name`.
pub fn snapshot_counters() -> alloc::vec::Vec<IrqCounterSnapshot> {
    let mut out = alloc::vec::Vec::new();
    for (v, slot) in SLOTS.iter().enumerate() {
        let fired = slot.fired.load(Ordering::Acquire);
        let handlers: alloc::vec::Vec<&'static str> =
            slot.handlers.lock().iter().map(|h| h.name).collect();
        if fired == 0 && handlers.is_empty() {
            continue;
        }
        let per_cpu = slot.per_cpu_fired[..narf_lib::smp::cpu_id_bound()]
            .iter()
            .map(|count| count.load(Ordering::Acquire))
            .collect();
        out.push(IrqCounterSnapshot {
            vector: v as u8,
            total: fired,
            per_cpu,
            handler_names: handlers,
        });
    }
    out
}

/// One vector's snapshot for `/proc/interrupts`.
#[derive(Debug)]
pub struct IrqCounterSnapshot {
    /// IDT / LPI vector number.
    pub vector: u8,
    /// Total fires across all CPUs since boot.
    pub total: u64,
    /// Per-CPU fire counts, indexed by CPU id below
    /// `narf_lib::smp::cpu_id_bound()`.
    pub per_cpu: alloc::vec::Vec<u64>,
    /// Driver names registered on this vector.
    pub handler_names: alloc::vec::Vec<&'static str>,
}

/// Snapshot of a vector's global fire count.
#[inline]
pub fn fire_count(vector: u8) -> u64 {
    SLOTS[vector as usize].fired.load(Ordering::Acquire)
}

/// Snapshot of a vector's per-CPU fire count.
#[inline]
pub fn fire_count_on_cpu(vector: u8, cpu: usize) -> u64 {
    if cpu >= PERCPU_FIRES_MAX {
        return 0;
    }
    SLOTS[vector as usize].per_cpu_fired[cpu].load(Ordering::Acquire)
}

/// Snapshot of how many wake() / wake_by_ref() calls `on_irq`
/// has issued on registered Wakers for `vector` since boot.
/// Diagnostic: a non-zero count for a vector your test isn't
/// waiting on, paired with a zero count for the vector it IS
/// waiting on, points at a Waker that's mis-registered (or a
/// stale wheel entry firing the same payload).
#[inline]
pub fn wakes_invoked(vector: u8) -> u64 {
    SLOTS[vector as usize].wakes_invoked.load(Ordering::Acquire)
}

/// Spurious-IRQ count for `vector`. Bumped when every chained
/// handler returned `None`. Use as a real-HW diagnostic: a non-zero
/// spurious count points at a missing handler or a stuck level-
/// triggered line.
#[inline]
pub fn spurious_count(vector: u8) -> u64 {
    SLOTS[vector as usize].spurious.load(Ordering::Acquire)
}

// ── Waker registration (multi-waker) ───────────────────────────────

/// Install a waker to be invoked once on the next IRQ at this
/// vector. Multiple `set_waker` calls accumulate — every waiter
/// gets woken on the next fire. The wakers list is taken out at
/// wake time so each waiter must re-register if it wants another
/// wake.
/// Install a waker for the next IRQ on `vector`. If an equivalent
/// waker (per `Waker::will_wake`) is already queued, this is a
/// no-op — `wait_for_irq` calls `set_waker` on every re-poll, so
/// without the dedup the list would grow unbounded on real-HW
/// where IRQs come slowly relative to the executor's re-poll
/// rate. Two distinct waiters with different wakers both get
/// pushed (that's the multi-waiter contract).
#[inline]
pub fn set_waker(vector: u8, w: Waker) {
    check_no_reentry("set_waker", vector);
    let mut g = SLOTS[vector as usize].wakers.lock();
    if g.iter().any(|existing| existing.will_wake(&w)) {
        return;
    }
    g.push(w);
}

/// Drop any waker matching `target` (by `Waker::will_wake`). Used
/// by `WaitForIrq::Drop` so a cancelled wait only removes its OWN
/// waker — multiple tasks sharing a vector (the standard case for
/// shared MSI-X / level-INTx) must not have each other's wakers
/// silently wiped when one of them drops its future.
pub fn clear_waker(vector: u8, target: &Waker) {
    check_no_reentry("clear_waker", vector);
    let mut g = SLOTS[vector as usize].wakers.lock();
    g.retain(|existing| !existing.will_wake(target));
}

/// Clear ALL wakers registered on `vector`. Reserved for tear-down
/// paths where the vector itself is being released (driver unbind,
/// per-test cleanup) — anything still parked on it is about to lose
/// the device anyway. Routine cancellation should go through
/// [`clear_waker`] with the caller's own waker.
pub fn clear_all_wakers(vector: u8) {
    check_no_reentry("clear_all_wakers", vector);
    SLOTS[vector as usize].wakers.lock().clear();
}

/// Diagnostic: number of distinct wakers currently queued for
/// `vector`. Exposed for tests (set_waker dedup regression) and
/// for the panel's per-vector dignostic line.
#[inline]
pub fn wakers_len(vector: u8) -> usize {
    SLOTS[vector as usize].wakers.lock().len()
}

// ── NMI dispatch ────────────────────────────────────────────────────
//
// NMIs (x86 vector 2; aarch64 has no direct equivalent) bypass the
// normal IRQ subsystem — they're delivered with IF=0 and edge-only,
// and the standard `on_irq` machinery is overkill plus unsafe in NMI
// context (the spinlock guards don't compose with NMI re-entrancy).
//
// Instead: a tiny fixed-size table of (handler, cookie) entries that
// `on_nmi()` walks LOCK-FREELY. Handlers run with IRQs disabled (NMI
// hardware guarantee). The standard NMI consumers in a real-world
// kernel are:
//   - perf counter sample handling (PMU overflow)
//   - hard-lockup watchdog (CPU-stuck detector)
//   - crash-dump trigger (oops-on-NMI)
// All of these are short, allocate nothing, and can tolerate strict
// no-locks discipline.
//
// Limited to MAX_NMI_HANDLERS = 8 entries. Install is `add_nmi_handler`
// returning an opaque id; remove is `remove_nmi_handler(id)`.

const MAX_NMI_HANDLERS: usize = 8;

/// NMI-handler signature — same return type as the IRQ flavour
/// (Handled / None for spurious-NMI accounting). Caller cookie is
/// passed through for per-binding state.
pub type NmiHandler = fn(cookie: u64) -> IrqStatus;

struct NmiSlot {
    used: AtomicBool,
    handler: AtomicU64,
    cookie: AtomicU64,
}

static NMI_SLOTS: [NmiSlot; MAX_NMI_HANDLERS] = [const {
    NmiSlot {
        used: AtomicBool::new(false),
        handler: AtomicU64::new(0),
        cookie: AtomicU64::new(0),
    }
}; MAX_NMI_HANDLERS];

static NMI_FIRED: AtomicU64 = AtomicU64::new(0);
static NMI_SPURIOUS: AtomicU64 = AtomicU64::new(0);

/// Opaque registration id returned by `add_nmi_handler`. Pass to
/// `remove_nmi_handler` to detach.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NmiHandlerId(u8);

/// Register an NMI handler. Returns the slot id on success or
/// `None` if all MAX_NMI_HANDLERS slots are taken.
pub fn add_nmi_handler(handler: NmiHandler, cookie: u64) -> Option<NmiHandlerId> {
    for (i, slot) in NMI_SLOTS.iter().enumerate() {
        if !slot.used.swap(true, Ordering::AcqRel) {
            slot.handler
                .store(handler as usize as u64, Ordering::Release);
            slot.cookie.store(cookie, Ordering::Release);
            return Some(NmiHandlerId(i as u8));
        }
    }
    None
}

/// Remove a previously-registered NMI handler.
pub fn remove_nmi_handler(id: NmiHandlerId) {
    let i = id.0 as usize;
    if i >= MAX_NMI_HANDLERS {
        return;
    }
    NMI_SLOTS[i].handler.store(0, Ordering::Release);
    NMI_SLOTS[i].cookie.store(0, Ordering::Release);
    NMI_SLOTS[i].used.store(false, Ordering::Release);
}

/// Called from the per-arch NMI handler (x86: IDT entry 2). Walks
/// the registered handler chain and bumps the spurious counter if
/// none claim. Runs with IRQs disabled (NMI hardware contract).
/// LOCK-FREE — no spinlock guards because an NMI can interrupt
/// arbitrary code, including code holding the IRQ-side spinlocks.
#[inline]
pub fn on_nmi() {
    NMI_FIRED.fetch_add(1, Ordering::Release);
    let mut any_handled = false;
    let mut any_present = false;
    for slot in NMI_SLOTS.iter() {
        if !slot.used.load(Ordering::Acquire) {
            continue;
        }
        any_present = true;
        let h_raw = slot.handler.load(Ordering::Acquire);
        if h_raw == 0 {
            continue;
        }
        let cookie = slot.cookie.load(Ordering::Acquire);
        // SAFETY: stored as `NmiHandler as u64`; round-trip safe
        // because both are `fn(u64) -> IrqStatus`.
        // SAFETY: Valid memory or trusted environment
        let h: NmiHandler = unsafe { core::mem::transmute(h_raw as usize) };
        if h(cookie) == IrqStatus::Handled {
            any_handled = true;
        }
    }
    if any_present && !any_handled {
        NMI_SPURIOUS.fetch_add(1, Ordering::Release);
    }
}

/// Total NMIs delivered since boot.
#[inline]
pub fn nmi_fire_count() -> u64 {
    NMI_FIRED.load(Ordering::Acquire)
}

/// NMIs where no registered handler returned Handled.
#[inline]
pub fn nmi_spurious_count() -> u64 {
    NMI_SPURIOUS.load(Ordering::Acquire)
}

/// A handler chain and waker list first touched inside a driver
/// domain stay usable from FRAME: their storage is the static slot,
/// so registration allocates nothing into the registering domain's
/// keyed slab (the shared-allocation sweep; trap dispatch walks
/// these lists with FRAME + TCB + the handler's domain rights and
/// would fault on a neighbour domain's heap buffer).
fn smoke_dispatch_lists_registered_in_domain_usable_in_frame() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    fn handler(_cookie: u64) -> IrqStatus {
        IrqStatus::Handled
    }
    let Ok(vector) = crate::vector::alloc() else {
        return TestResult::Skip("no free vector");
    };
    {
        let _scope = narf_scheduler::domain_scope::BuiltinDomainScope::enter(
            narf_lib::id::DomainId::DRIVER_3,
        );
        install_handler_named_domain(vector, "domain-registered", 7, handler, 12);
    }
    let names = installed_handler_names(vector);
    let domains = installed_handler_domains(vector);
    let removed = remove_handler(vector, "domain-registered", 7);
    let _ = crate::vector::free(vector);
    if names != ["domain-registered"] || domains != [12] || !removed {
        return TestResult::Fail("a domain-registered handler is not usable from FRAME");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "interrupts/dispatch",
    smoke_dispatch_lists_registered_in_domain_usable_in_frame
);
