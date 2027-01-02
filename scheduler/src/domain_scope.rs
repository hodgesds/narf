// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Domain scopes for built-in code (#4011 S4): synchronous,
//! per-poll async, and declared stackful.
//!
//! Module code enters its domain through `modules::domain::enter` and
//! BPF through `bpf::domain::enter`; built-in subsystems that wanted
//! the same narrowing each hand-rolled it (`block::encrypted`'s
//! `KeysScope` was the third copy of the same logical-scope +
//! hardware-rights + preemption-pin dance, with the aarch64 TCO
//! subtlety re-derived each time). This is that dance, once, for
//! built-in dispatch sites: workqueue work that declares a domain,
//! spawned service tasks that declare one ([`DomainTask`]), and
//! synchronous subsystem sections like the KEYS crypto scope.
//!
//! What entering a built-in domain buys today, stated plainly: the
//! code runs with FRAME plus its own domain reachable and the other
//! fourteen denied (PKS), or on its domain's PCID clone with foreign
//! private slots and the BPF windows unmapped. FRAME stays open —
//! built-in text, stacks and the ordinary heap are FRAME — so this
//! is cross-domain isolation for built-in work, not frame
//! confinement (#4011 S5). A subsystem may only declare a domain
//! once its dispatch path is audited to not touch another domain's
//! tagged heap, private slot or confined window; the census in
//! `docs/BUILTIN_DOMAIN_SCOPING.md` records that audit per subsystem.
//!
//! The synchronous guard pins preemption for its whole lifetime: the
//! hardware rights state is per-CPU, so that scope must not migrate
//! or suspend. Async work therefore enters per poll (see
//! `workqueue::Tracked`), never across an await. A stackful task is
//! the exception that makes a declared domain possible for pumps
//! that sleep synchronously (EC/AML waits, bus transfers): its
//! rights, reported-domain byte and (aarch64) TCO are task context,
//! saved and restored by `kernel_switch` / `poll_to_yield` / direct
//! handoff, so [`StackfulDomainScope`] holds no preemption pin and
//! may span a park, a yield, a preemption and a migration.

use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll};

use narf_lib::boundary::{FrameCloseDecision, FrameCloseGate};
use narf_lib::id::DomainId;

/// An open built-in domain scope. Restores the previous logical
/// domain and hardware rights on drop, in that order reversed.
#[derive(Debug)]
#[must_use = "the domain scope ends when the guard is dropped"]
pub struct BuiltinDomainScope {
    /// What the scope displaced: the reported domain and the open
    /// shared-allocation windows. `None` for the FRAME no-op.
    /// Entering the domain that is already reported changes no rights
    /// (nested entry is legitimate, e.g. a module LED shim entered from
    /// LED work already in its domain), but still sets the caller's
    /// windows aside: the code inside allocates its own memory.
    previous: Option<narf_arch::AllocRouting>,
    saved: Option<<narf_arch::Domain as narf_arch::DomainPrimitive>::SavedState>,
    /// FRAME-closed entry only: the transition rights
    /// (FRAME+TCB+domain+stack) installed before the trap-stack swap
    /// and restored after the matching restore on drop, so no trap
    /// in either swap window lands on a stack the live rights deny.
    transition: Option<<narf_arch::Domain as narf_arch::DomainPrimitive>::SavedState>,
    trap_stacks: Option<([u64; 6], [u64; 6])>,
    /// The domain that [`run_closed`](Self::run_closed) leaves reachable, for a
    /// scope that the gate let close FRAME.
    closes: Option<DomainId>,
    #[cfg(target_arch = "aarch64")]
    tco: Option<bool>,
    _preempt: crate::PreemptGuard,
    _not_send: core::marker::PhantomData<*mut ()>,
}

/// Trap-stack swap hooks installed by frame (x86_64 TSS IST/rsp0).
pub type TrapStackSwapHook = fn(u8) -> Option<([u64; 6], [u64; 6])>;
pub type TrapStackRestoreHook = fn([u64; 6], [u64; 6]);
static TRAP_SWAP: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
static TRAP_RESTORE: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
pub fn set_trap_stack_hooks(swap: TrapStackSwapHook, restore: TrapStackRestoreHook) {
    TRAP_SWAP.store(swap as usize, core::sync::atomic::Ordering::Release);
    TRAP_RESTORE.store(restore as usize, core::sync::atomic::Ordering::Release);
}
fn trap_swap(domain: u8) -> Option<([u64; 6], [u64; 6])> {
    let f = TRAP_SWAP.load(core::sync::atomic::Ordering::Acquire);
    if f == 0 {
        return None;
    }
    // SAFETY: only set_trap_stack_hooks stores a valid fn pointer.
    let hook: TrapStackSwapHook = unsafe { core::mem::transmute(f) };
    hook(domain)
}
fn trap_restore(saved: [u64; 6], swapped: [u64; 6]) {
    let f = TRAP_RESTORE.load(core::sync::atomic::Ordering::Acquire);
    if f == 0 {
        return;
    }
    // SAFETY: as above.
    let hook: TrapStackRestoreHook = unsafe { core::mem::transmute(f) };
    hook(saved, swapped);
}

impl BuiltinDomainScope {
    /// Enter `domain`. FRAME is a no-op scope: frame code is already
    /// unscoped, and narrowing to FRAME+FRAME would deny the caller
    /// domains it legitimately held.
    pub fn enter(domain: DomainId) -> Self {
        Self::enter_inner(domain, true)
    }

    /// [`enter`](Self::enter) as a nested crossing
    /// ([`NestedDomainScope`]): FRAME is a real FRAME-only
    /// narrowing, so an executor/boot bind or shutdown section
    /// inside another domain allocates shared/FRAME objects and
    /// returns to the displaced rights on drop, pinned for the
    /// whole crossing.
    pub(crate) fn enter_crossing(domain: DomainId) -> Self {
        Self::enter_inner(domain, false)
    }

    fn enter_inner(domain: DomainId, frame_noop: bool) -> Self {
        use narf_arch::DomainPrimitive;

        let preempt = crate::preempt_disable();
        let unscoped = frame_noop && domain == DomainId::FRAME;
        if unscoped || narf_arch::current_domain_byte() == domain.raw() {
            return Self {
                previous: (!unscoped).then(|| narf_arch::enter_domain_scope(domain.raw())),
                saved: None,
                transition: None,
                trap_stacks: None,
                closes: None,
                #[cfg(target_arch = "aarch64")]
                tco: None,
                _preempt: preempt,
                _not_send: core::marker::PhantomData,
            };
        }
        let previous = crate::enter_domain_scope(domain.raw());
        #[cfg(target_arch = "x86_64")]
        let active = narf_arch::x86_64::pks::is_active() || narf_arch::x86_64::pcid::is_active();
        #[cfg(target_arch = "aarch64")]
        let active = narf_arch::aarch64::mte::supported();
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        let active = false;
        #[cfg(target_arch = "aarch64")]
        let tco = active.then(|| {
            // SAFETY: MTE is present, and preemption is pinned for
            // this scope. Exception entry sets TCO, which would mask
            // tag faults for the whole scope; clear it as module
            // entry does, and restore the observed value on drop.
            let observed = unsafe { narf_arch::aarch64::mte::tco() };
            // SAFETY: as above.
            unsafe { narf_arch::aarch64::mte::set_tco(false) };
            observed
        });
        let saved = if active {
            // SAFETY: a hardware backend is active, both domains are
            // valid, and preemption remains disabled until the
            // matching restoration in `Drop`. FRAME stays reachable
            // for built-in text, the kernel stack and the ordinary
            // heap; the other fourteen domains are denied.
            Some(unsafe { narf_arch::Domain::enter_domain(DomainId::FRAME.raw(), domain.raw()) })
        } else {
            None
        };
        Self {
            previous: Some(previous),
            saved,
            transition: None,
            trap_stacks: None,
            closes: None,
            #[cfg(target_arch = "aarch64")]
            tco,
            _preempt: preempt,
            _not_send: core::marker::PhantomData,
        }
    }
    /// Enter `domain` under the FRAME-close gate (#4165 slice 4).
    ///
    /// `Disabled`/`Refused` enter the ordinary FRAME+domain scope
    /// and return the decision so the caller logs it. The pilot
    /// dispatch (`crate::frame_close`) carries the full record
    /// and closes; other built-in dispatch stays ordinary until
    /// it runs the same shape. `Close` gets the scope ready, with
    /// FRAME still open: [`run_closed`](Self::run_closed) closes it
    /// around the work alone. A backend that cannot
    /// express closure downgrades to the ordinary scope with
    /// [`FrameCloseDecision::BackendCannotClose`], never a silent
    /// FRAME-open scope claiming closure.
    ///
    /// # Safety
    /// When the gate returns `Close`, the caller asserts the
    /// prerequisite record is verified truth for this domain —
    /// in particular that what `run_closed` runs does not touch
    /// FRAME-keyed memory (stack, globals, shared heap) except
    /// through enumerated crossings, with the built-in fault
    /// guard armed so an enforcement fault is contained and
    /// quarantined rather than panicking. Do not construct a
    /// `Close` gate from a flag alone.
    pub unsafe fn enter_gated(
        domain: DomainId,
        gate: FrameCloseGate,
    ) -> (Self, FrameCloseDecision) {
        use narf_arch::DomainPrimitive;
        let decision = gate.decide(domain);
        if decision != FrameCloseDecision::Close {
            return (Self::enter(domain), decision);
        }
        // Verify the one prerequisite this layer can check itself:
        // the executing stack must be keyed to `domain`, or the
        // first push inside the closed scope faults on a FRAME
        // stack whatever the gate record claims. A stack the
        // registry does not know (executor/boot stack) refuses
        // the same way. The trap-table half is live-verified
        // below; the rest of the record is the caller's shape.
        if !current_stack_keyed_to(domain) {
            return (Self::enter(domain), FrameCloseDecision::BackendCannotClose);
        }
        // The record is caller-asserted; the trap-table half is
        // checked against live state frame recorded at boot/AP
        // bring-up (every trap-table range tagged FRAME_TCB and
        // the swap hooks installed). A record claiming those
        // bits over an untagged IDT/GDT/TSS — or with frame
        // confinement off — refuses here instead of triple
        // faulting on the first trap in the closed scope.
        let live_missing = narf_lib::boundary::frame_close_live_missing_mask();
        if live_missing != 0 {
            return (
                Self::enter(domain),
                FrameCloseDecision::Refused {
                    missing_mask: live_missing,
                },
            );
        }
        if !can_close_frame() {
            return (Self::enter(domain), FrameCloseDecision::BackendCannotClose);
        }
        // Close: same pinning/logical-scope dance as `enter`, but
        // the hardware rights stay those of the transition until
        // `run_closed`.
        let preempt = crate::preempt_disable();
        if narf_arch::current_domain_byte() == domain.raw() {
            // Already inside this domain: its rights were set by
            // the outer scope; do not narrow further here.
            return (
                Self {
                    previous: Some(narf_arch::enter_domain_scope(domain.raw())),
                    saved: None,
                    transition: None,
                    trap_stacks: None,
                    closes: None,
                    #[cfg(target_arch = "aarch64")]
                    tco: None,
                    _preempt: preempt,
                    _not_send: core::marker::PhantomData,
                },
                FrameCloseDecision::BackendCannotClose,
            );
        }
        // Widen to transition rights (FRAME+TCB+domain+stack key)
        // BEFORE swapping the trap stacks: a trap in the swap window
        // lands on a domain-keyed IST/rsp0 stack, and the CPU pushes
        // its frame with the interrupted rights, which the outer
        // scope may not grant the domain at all. The transition
        // rights allow both the displaced (FRAME/TCB) and the domain
        // stacks, and keep the TSS writable for the swap itself.
        // SAFETY: preemption pinned above; exited in Drop after the
        // matching trap-stack restore, or below on refusal.
        let transition = unsafe { narf_arch::Domain::enter_irq_scope(domain.raw()) };
        // Swap TSS IST/rsp0 to domain-keyed trap stacks while TCB
        // is still writable; no hook/stacks = cannot close.
        let Some(trap_stacks) = trap_swap(domain.raw()) else {
            if let Some(transition) = transition {
                // SAFETY: matching entry above, same CPU pinned.
                unsafe { narf_arch::Domain::exit_domain(transition) };
            }
            drop(preempt);
            return (Self::enter(domain), FrameCloseDecision::BackendCannotClose);
        };
        let previous = crate::enter_domain_scope(domain.raw());
        #[cfg(target_arch = "aarch64")]
        let tco = None;
        (
            Self {
                previous: Some(previous),
                saved: None,
                transition,
                trap_stacks: Some(trap_stacks),
                closes: Some(domain),
                #[cfg(target_arch = "aarch64")]
                tco,
                _preempt: preempt,
                _not_send: core::marker::PhantomData,
            },
            FrameCloseDecision::Close,
        )
    }

    /// Run `body` with FRAME closed, if [`enter_gated`](Self::enter_gated)
    /// decided so, else with the rights of the scope as they are.
    ///
    /// Only `body` runs closed. A move of a value of more than a few words is a
    /// call of `memcpy`, whose address the compiler reads from a table in FRAME
    /// memory, and which picks its way by statics of FRAME. So the scope, its
    /// captures and its outcome are moved with FRAME open, and `body` returns
    /// something small.
    ///
    /// A fault that ends `body` early leaves the rights to the fault guard, which
    /// has put back those of the transition.
    #[inline(always)]
    pub fn run_closed<R>(&self, body: impl FnOnce() -> R) -> R {
        const { assert!(core::mem::size_of::<R>() <= 64) };
        // `body` is called in one place, as inline assembly in it may have labels.
        #[cfg(target_arch = "x86_64")]
        let saved = self.closes.map(|domain| {
            // SAFETY: PKS is live (`can_close_frame`), the stack and the trap
            // stacks are keyed to `domain`, the CPU is pinned, and the caller of
            // `enter_gated` vouched for what runs here.
            unsafe { narf_arch::x86_64::pks::enter_domain_only(domain.raw()) }
        });
        #[cfg(not(target_arch = "x86_64"))]
        debug_assert!(self.closes.is_none(), "only PKS closes FRAME");
        let out = body();
        #[cfg(target_arch = "x86_64")]
        if let Some(saved) = saved {
            // SAFETY: the matching entry is above, on this CPU. Which backend is
            // active is a static of FRAME, so this goes to the register directly.
            unsafe { narf_arch::x86_64::pks::exit_domain(saved) };
        }
        out
    }
}

/// The declared-domain scope of a stackful task, entered on the
/// task's own stack around each poll of its future
/// (`stackful::task_body_rust`) and dropped before the yield back
/// to the executor.
///
/// Why this needs no preemption pin, where [`BuiltinDomainScope`]
/// does: every piece of state the scope installs is task context.
/// The hardware rights ride in `KernelContext` (`domain_state` /
/// `domain_sctlr`+`domain_gcr`+`domain_tco`) and `kernel_switch`
/// saves the outgoing task's verbatim, neutralises the CPU, and
/// restores the incoming task's as its last privileged step; the
/// reported-domain byte is captured into the task and restored
/// from it by `poll_to_yield` and by direct handoff, which also
/// restores the dispatcher's byte instead of clobbering it to
/// FRAME (a nested poll from inside a scoped task's synchronous
/// wait must not un-scope the outer task). So the guard may span
/// the things a stackful pump exists to do — park on a wait queue,
/// `cooperative_yield`, sleep for the EC or a bus transfer, be
/// preempted from a trap (trap entry unions FRAME+TCB into the
/// interrupted rights and restores them on exit), and migrate —
/// and the park-violation check sees no stranded pin, because
/// there is none. What it may not span is a nested
/// [`BuiltinDomainScope`] held across the same park: that guard
/// still pins, and the existing park rule still applies to it.
///
/// Entry is forced, never the same-domain no-op
/// [`BuiltinDomainScope::enter`] takes: a declared task's byte and
/// authority are stamped with the domain at spawn, before any
/// hardware scope exists, so byte equality proves nothing about
/// the live rights. The displaced byte is normally the declared
/// domain itself, and drop restores it, so the task keeps
/// reporting its domain between polls while its rights return to
/// whatever dispatched it. A nested scope for a different domain
/// (KEYS inside a driver pump, a module call gate) saves and
/// restores the declared rights as usual; a nested scope for the
/// declared domain is the no-op, correctly, because the hardware
/// scope is already live.
///
/// The stack stays a FRAME stack, deliberately: FRAME is open
/// inside the scope, so pushes, trap frames and the guard itself
/// are reachable, and a fresh task needs no seeded stack-domain
/// rights to take its first push. Keying the stack to the domain
/// is FRAME closure's prerequisite, not cross-domain scoping's,
/// and until fresh-context rights seeding is on main it would
/// fault that first push under neutral dispatcher rights.
///
/// The audit a pump must pass before declaring is the census one
/// plus the stackful shape: no foreign tagged heap, private slot
/// or confined BPF window on the path (module callbacks and BPF
/// hooks nest their own scope); nothing allocated inside the poll
/// escapes to FRAME/syscall/another domain or lazily grows a
/// shared global — registration objects, rings and queues are
/// built before the spawn, in FRAME, and the poll reports by
/// value into them; and every callback into a subsystem that
/// owns a different domain, or that reaches shutdown/suspend,
/// nests that crossing explicitly with [`NestedDomainScope`]
/// (single-domain rights plus FRAME, displaced rights restored),
/// with cross-family data on the shared allocation seam or by
/// copy. A pump that registers its device inside its own future
/// does not pass, however stackful it is: registration is a
/// FRAME bind phase before the spawn, or a FRAME crossing whose
/// escaping objects are shared/FRAME allocated. AML evaluation
/// itself nests the ACPI domain whoever called it, so an
/// ACPI-declared pump evaluating AML is in its own domain and a
/// foreign pump crosses into ACPI for the evaluation and back.
#[derive(Debug)]
#[must_use = "the declared domain scope ends when the guard is dropped"]
pub struct StackfulDomainScope {
    previous: Option<narf_arch::AllocRouting>,
    saved: Option<<narf_arch::Domain as narf_arch::DomainPrimitive>::SavedState>,
    #[cfg(target_arch = "aarch64")]
    tco: Option<bool>,
    _not_send: core::marker::PhantomData<*mut ()>,
}

impl StackfulDomainScope {
    /// Enter `domain` for one poll of a stackful task. FRAME is a
    /// no-op. Called only from `task_body_rust`, on the task stack.
    pub(crate) fn enter_declared(domain: DomainId) -> Self {
        Self::enter_inner(domain, true)
    }

    /// Enter `domain` as a nested crossing on a stackful task
    /// ([`NestedDomainScope`]). Unlike the declared entry this is
    /// not forced: already reporting `domain` means its rights
    /// are live (the declared poll scope, or an outer crossing),
    /// so nesting only sets the caller's shared-allocation windows
    /// aside. FRAME is a real crossing here,
    /// not a no-op: a declared task's bind/registration phase and
    /// the orderly-shutdown crossing run FRAME-only, allocating
    /// shared/FRAME objects that escape, with the declared
    /// domain denied until the guard drops.
    fn enter_nested(domain: DomainId) -> Self {
        if narf_arch::current_domain_byte() == domain.raw() {
            return Self {
                previous: Some(narf_arch::enter_domain_scope(domain.raw())),
                saved: None,
                #[cfg(target_arch = "aarch64")]
                tco: None,
                _not_send: core::marker::PhantomData,
            };
        }
        Self::enter_inner(domain, false)
    }

    fn enter_inner(domain: DomainId, declared: bool) -> Self {
        use narf_arch::DomainPrimitive;

        if declared && domain == DomainId::FRAME {
            return Self {
                previous: None,
                saved: None,
                #[cfg(target_arch = "aarch64")]
                tco: None,
                _not_send: core::marker::PhantomData,
            };
        }
        // Brief pin for the entry transition only: the byte and the
        // authority update are per-CPU publications, and the task
        // must not migrate between them. The pin is dropped before
        // the poll runs; the scope itself holds none.
        let previous = {
            let _pin = crate::preempt_disable();
            crate::enter_domain_scope(domain.raw())
        };
        #[cfg(target_arch = "x86_64")]
        let active = narf_arch::x86_64::pks::is_active() || narf_arch::x86_64::pcid::is_active();
        #[cfg(target_arch = "aarch64")]
        let active = narf_arch::aarch64::mte::supported();
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        let active = false;
        #[cfg(target_arch = "aarch64")]
        let tco = active.then(|| {
            // SAFETY: MTE is present. Exception entry sets TCO,
            // which would mask tag faults for the whole poll;
            // clear it as synchronous entry does. TCO is carried
            // in KernelContext, so a park/preemption inside the
            // poll restores the dispatcher's TCO and resumes with
            // this one; drop restores the value observed here.
            let observed = unsafe { narf_arch::aarch64::mte::tco() };
            // SAFETY: as above.
            unsafe { narf_arch::aarch64::mte::set_tco(false) };
            observed
        });
        let saved = if active {
            // SAFETY: a hardware backend is active and both domains
            // are valid. Unlike the synchronous guard, restoration
            // is not pinned to this CPU: if the poll parks or is
            // preempted, kernel_switch saves these rights into the
            // task context and restores them on whichever CPU
            // resumes it, and Drop runs on that CPU against the
            // same saved state. FRAME stays reachable for built-in
            // text, the FRAME stack and the ordinary heap; the
            // other fourteen domains are denied.
            Some(unsafe { narf_arch::Domain::enter_domain(DomainId::FRAME.raw(), domain.raw()) })
        } else {
            None
        };
        Self {
            previous: Some(previous),
            saved,
            #[cfg(target_arch = "aarch64")]
            tco,
            _not_send: core::marker::PhantomData,
        }
    }
}

impl Drop for StackfulDomainScope {
    fn drop(&mut self) {
        use narf_arch::DomainPrimitive;

        if let Some(saved) = self.saved {
            // SAFETY: matching entry in enter_declared. The poll
            // has returned on the task stack; the live rights are
            // the declared scope's (kernel_switch restored them
            // after any park/preemption), so restoring the saved
            // dispatcher rights here is the matching exit.
            unsafe { narf_arch::Domain::exit_domain(saved) };
        }
        #[cfg(target_arch = "aarch64")]
        if let Some(tco) = self.tco {
            // SAFETY: restore the TCO observed on entry, on the
            // CPU this poll resumed and returned on; TCO travelled
            // with the task context across any switch inside.
            unsafe { narf_arch::aarch64::mte::set_tco(tco) };
        }
        if let Some(previous) = self.previous {
            let _pin = crate::preempt_disable();
            crate::exit_domain_scope(previous);
        }
    }
}

/// A nested domain crossing inside synchronous code (#4011 S4):
/// the guard every enumerated crossing enters — AML evaluation
/// nesting ACPI from any caller, a region/notify/cooling handler
/// nesting its family domain inside AML/thermal dispatch, a
/// declared pump's bind phase or the shutdown path crossing to
/// FRAME, a socket/mgmt caller nesting the Bluetooth pump's
/// domain around `with_core`.
///
/// Shape follows the executing context, because the rights
/// state does: on a stackful task the rights and reported byte
/// are task context, so the crossing holds no preemption pin
/// and may span the synchronous sleeps, parks and preemptions
/// the crossing exists for (EC waits, bus transfers, transport
/// `block_on`), exactly as [`StackfulDomainScope`] may. On an
/// executor poll or boot code there is no task context to carry
/// the rights, so the crossing is the pinned
/// [`BuiltinDomainScope`] and must not sleep across a park —
/// synchronous evaluation there already spins rather than parks
/// (the AML `park` path is stackful-only), and the pin is the
/// correctness-first price, stated at the call sites.
///
/// Nesting the domain already reported changes no rights (they
/// are live) and sets the caller's shared-allocation windows
/// aside; FRAME is a real narrowing to FRAME-only, not the
/// [`BuiltinDomainScope::enter`] no-op, so a declared task can
/// run an escaping-allocation phase in FRAME and return to its
/// declared rights on drop. Dropping restores the displaced
/// rights and byte, in reverse order of entry.
#[derive(Debug)]
#[must_use = "the nested domain crossing ends when the guard is dropped"]
pub struct NestedDomainScope {
    // Held only for its Drop: dropping the inner guard restores
    // the displaced rights and byte. The underscore names state
    // that; nothing reads the guard back.
    _inner: NestedInner,
}

#[derive(Debug)]
enum NestedInner {
    Stackful { _guard: StackfulDomainScope },
    Pinned { _guard: BuiltinDomainScope },
}

impl NestedDomainScope {
    /// Cross into `domain` until the guard drops. See the type
    /// docs for the stackful/executor shape and the FRAME
    /// crossing.
    pub fn enter(domain: DomainId) -> Self {
        if crate::stackful::current_stackful_stack_top() != 0 {
            Self {
                _inner: NestedInner::Stackful {
                    _guard: StackfulDomainScope::enter_nested(domain),
                },
            }
        } else {
            Self {
                _inner: NestedInner::Pinned {
                    _guard: BuiltinDomainScope::enter_crossing(domain),
                },
            }
        }
    }
}

/// A nested crossing held across `.await` points on a stackful
/// task (#4011 S4): the runtime phase of a split-phase pump
/// (I2C-HID report loop, USB supervisor runtime phases) whose
/// future must stay `Send` for `spawn_stackful`. Rights and the
/// reported byte are task context carried across parks,
/// preemption and migration, so the guard is `Send` with the
/// task; the displaced rights it restores on drop are the
/// logical outer rights, wherever the task resumes. Entering
/// off a stackful task is a programming error: there is no task
/// context to carry the rights across an await, and the pinned
/// shape ([`NestedDomainScope`]) must not span one.
#[derive(Debug)]
#[must_use = "the nested domain scope ends when the guard is dropped"]
pub struct StackfulNestedScope {
    _inner: StackfulDomainScope,
}

// SAFETY: the guard only ever exists on a stackful task (entry
// asserts it), where domain rights are task context restored by
// `kernel_switch` / direct handoff on whichever CPU resumes the
// task. Moving the future (and the guard inside it) between
// CPUs is the task migrating, which carries those rights; drop
// restores the displaced logical rights on the resuming CPU.
unsafe impl Send for StackfulNestedScope {}

impl StackfulNestedScope {
    /// Cross into `domain` until the guard drops. Stackful tasks
    /// only; same-domain nesting is the no-op and FRAME is a
    /// real FRAME-only narrowing, as [`NestedDomainScope`].
    pub fn enter(domain: DomainId) -> Self {
        assert!(
            crate::stackful::current_stackful_stack_top() != 0,
            "StackfulNestedScope::enter off a stackful task"
        );
        Self {
            _inner: StackfulDomainScope::enter_nested(domain),
        }
    }
}

/// Rights and allocation routing of the kernel itself, for work that a waiter
/// runs but that is not the waiter's: timers, pumps, other tasks.
///
/// A wait can happen in any domain scope and inside any shared-allocation
/// window. A timer of another driver would fault on its own memory under the
/// waiter's rights, and what it allocates would be the waiter's. This is what
/// the executor's idle loop runs such work with; what a scope inside needs
/// more, it enters itself. The waiter's state is back when the guard drops.
///
/// No preemption pin: where the waiter can be preempted it has a stack of its
/// own, and both halves of the state travel with it.
#[derive(Debug)]
#[must_use = "the waiter's rights are restored when the guard is dropped"]
pub struct KernelWorkScope {
    /// The waiter's rights, when they were not the kernel's already.
    saved: Option<narf_memory::DomainSavedState>,
    /// Dropped after the rights are back.
    _routing: narf_arch::NeutralRouting,
}

impl KernelWorkScope {
    pub fn enter() -> Self {
        let routing = narf_arch::NeutralRouting::enter();
        let waiter = narf_memory::save_domain_state();
        let kernel = narf_memory::DomainSavedState::neutral().on_this_stack();
        let saved = (!kernel.same_rights(&waiter)).then(|| {
            narf_memory::restore_domain_state(&kernel);
            waiter
        });
        Self {
            saved,
            _routing: routing,
        }
    }
}

impl Drop for KernelWorkScope {
    fn drop(&mut self) {
        if let Some(waiter) = &self.saved {
            narf_memory::restore_domain_state(waiter);
        }
    }
}

/// Run `work`, which is not the caller's, from the caller's wait: timers,
/// pumps, a round of the executor. Returns whether it ran.
///
/// Not with a spin lock held or in an interrupt. The work may want that very
/// lock, and the CPU would wait for itself; Linux takes no timer or softirq
/// while `spin_lock_irqsave` or a hard interrupt is on the CPU either. There
/// the wait only answers what another CPU is waiting for (TLB shootdowns,
/// `membarrier`, cross-CPU calls), and the work runs once the lock is free.
/// Masked interrupts alone do not say that a lock is held: aarch64 runs system
/// calls that way, and so does early boot.
pub fn run_kernel_work(work: impl FnOnce()) -> bool {
    if !narf_lib::context::may_sleep() {
        narf_lib::sync::service_masked_spin();
        return false;
    }
    let _scope = KernelWorkScope::enter();
    work();
    true
}

/// The shared-allocation windows that a future holds open at an `.await`:
/// those of the guards it keeps, such as a `SharedMutexGuard`.
///
/// A domain scope sets the windows of the code around it aside and ends with
/// the poll. Whoever enters one per poll keeps the windows of the code inside
/// it here, or the next poll would allocate under the guard from the domain's
/// own memory. [`resume`](Self::resume) them after the scope is entered; the
/// guard takes them off again and must drop before the scope does.
#[derive(Debug, Default)]
pub struct CarriedWindows(core::sync::atomic::AtomicU8);

impl CarriedWindows {
    pub const fn new() -> Self {
        Self(core::sync::atomic::AtomicU8::new(0))
    }

    /// Open the carried windows until the guard drops, on top of those that
    /// are open already (a FRAME scope sets none aside).
    pub fn resume(&self) -> ResumedWindows<'_> {
        use core::sync::atomic::Ordering;
        let around = narf_arch::current_routing().windows();
        let carried = self.0.load(Ordering::Relaxed);
        if carried != 0 {
            narf_arch::replace_shared_alloc_windows(around.saturating_add(carried));
        }
        ResumedWindows {
            carried: self,
            around,
        }
    }
}

/// See [`CarriedWindows::resume`].
#[derive(Debug)]
#[must_use = "the windows are taken off when the guard is dropped"]
pub struct ResumedWindows<'a> {
    carried: &'a CarriedWindows,
    around: u8,
}

impl Drop for ResumedWindows<'_> {
    fn drop(&mut self) {
        use core::sync::atomic::Ordering;
        let inside = narf_arch::replace_shared_alloc_windows(self.around);
        self.carried
            .0
            .store(inside.saturating_sub(self.around), Ordering::Relaxed);
    }
}

/// A built-in task future that runs inside a declared domain
/// (#4011 S4): the task counterpart of a workqueue work declaring
/// its domain with `new_in_domain`. The scope is entered around
/// each poll and dropped before the poll returns, never across an
/// await — the same per-poll discipline `workqueue::Tracked`
/// applies to async work, for the driver service tasks that are
/// spawned rather than queued.
///
/// The audit a subsystem must pass before declaring a domain is
/// the census one (`docs/BUILTIN_DOMAIN_SCOPING.md`): no foreign
/// tagged heap, private slot or confined BPF window on the path
/// (module callbacks and BPF hooks nest their own scope), and no
/// sleeping inside a poll while the scope pins preemption — a
/// poll that awaits is fine, the scope ends at `Pending`.
///
/// Not a stackful task's own declaration: a stackful poll switches
/// stacks and may sleep or be preempted inside the switch, while a
/// scope around it would live on the executor's stack.
/// Stackful work declares its domain with
/// `spawn_stackful_in_domain` / `StackfulOptions::declared_domain`,
/// which enters [`StackfulDomainScope`] on the task's own stack
/// around each poll. `StackfulOptions::domain` alone still only
/// stamps the reported domain (the `USERSPACE_K` user-task case).
/// A stackful task may await a `DomainTask`, though: the scope is
/// then entered on that task's stack ([`NestedDomainScope`]), with
/// no preemption pin.
///
/// The future is dropped inside `domain` as well. What it captured before the
/// spawn, a future it was boxed as, and all that a cancelled task still
/// holds are the domain's memory, while the executor drops a finished task
/// under its own rights.
#[derive(Debug)]
pub struct DomainTask<F> {
    domain: DomainId,
    // The wrapper may live on the caller's private heap. Keep everything
    // used after switching domains in the same arena as the future.
    inner: Pin<narf_lib::tcb_arena::TcbBox<(CarriedWindows, DropInDomain<F>)>>,
}

impl<F> DomainTask<F> {
    /// Wrap `f` to run each poll inside `domain`. `FRAME` is a
    /// no-op scope, so an undeclared task runs exactly as before.
    ///
    /// Code of another domain that has to await a future of `domain`
    /// awaits it through this too, a stackful task included: the scope is
    /// per poll, and the output comes back by value.
    pub fn new(f: F, domain: DomainId) -> Self {
        let f = (CarriedWindows::new(), DropInDomain::new(f, domain));
        Self {
            domain,
            // SAFETY: the arena box never moves its payload.
            inner: unsafe { Pin::new_unchecked(narf_lib::tcb_arena::TcbBox::new(f)) },
        }
    }

    /// The domain this task declared.
    pub fn domain(&self) -> DomainId {
        self.domain
    }
}

impl<F: Future> Future for DomainTask<F> {
    type Output = F::Output;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<F::Output> {
        // SAFETY: the pinned inner box is never moved out of the wrapper.
        let this = unsafe { self.get_unchecked_mut() };
        // Project while the caller's box containing DomainTask is readable.
        // SAFETY: neither component moves or leaves the pinned arena box.
        let (windows, future) = unsafe { this.inner.as_mut().get_unchecked_mut() };
        let _scope = declared_scope(this.domain);
        let _windows = windows.resume();
        // SAFETY: the future is structurally pinned as described above.
        unsafe { Pin::new_unchecked(future) }.poll(cx)
    }
}

/// End in `domain` what the last user of an object has let go of: the requests
/// of a closed file that a device still works on, a driver whose callback still
/// runs. For a `Drop` or a removal that has to wait. Returns whether `work` is
/// over.
///
/// It is if the caller may sleep, as a system call and the exit of a process
/// may: the caller waits, so that nothing of the object is in use when it goes
/// on, as after `->release` in Linux. Whoever cannot give up the CPU (a poll on
/// the executor's stack, the holder of a spin lock or of a
/// [`DeviceLock`](crate::device_lock::DeviceLock), an interrupt) leaves `work` to
/// a task of `domain`, as `fput` in Linux leaves a file to `delayed_fput`
/// (`fs/file_table.c`). So `work` owns all that it uses.
///
/// Other tasks run while the caller waits, on its CPU too, and `work` may wait for
/// one of them, but not for something that the caller holds.
pub fn finish_release<F>(work: F, domain: DomainId) -> bool
where
    F: Future<Output = ()> + Send + 'static,
{
    if !release_waits() {
        crate::spawn_in_domain(work, domain);
        return false;
    }
    let _scope = declared_scope(domain);
    crate::block_on_any(work);
    true
}

/// Whether [`finish_release`] would wait here: the caller has a stack of its
/// own and may give up the CPU.
pub fn release_waits() -> bool {
    crate::stackful::current_stackful_stack_top() != 0
        && crate::device_lock::may_run_others()
        && narf_lib::context::may_sleep()
}

/// The scope of one poll, or of the drop, of a declared future. `FRAME`
/// opens none. On a stackful task, which may await a [`DomainTask`], a poll
/// can sleep, so the scope must be the kind that holds no preemption pin.
fn declared_scope(domain: DomainId) -> Option<NestedDomainScope> {
    (domain != DomainId::FRAME).then(|| NestedDomainScope::enter(domain))
}

/// A future dropped inside `domain`, for the reason that [`DomainTask`]
/// gives; its polls are the holder's to scope. A stackful task that declares
/// a domain is one: [`StackfulDomainScope`] covers its polls, and its memory
/// goes back through RCU, in whatever domain the grace period ends.
pub(crate) struct DropInDomain<F> {
    future: core::mem::ManuallyDrop<F>,
    domain: DomainId,
}

impl<F> DropInDomain<F> {
    #[inline]
    pub(crate) fn new(future: F, domain: DomainId) -> Self {
        Self {
            future: core::mem::ManuallyDrop::new(future),
            domain,
        }
    }

    /// The future back, before it was ever polled.
    pub(crate) fn into_inner(self) -> F {
        let mut this = core::mem::ManuallyDrop::new(self);
        // SAFETY: `this` is never used or dropped again, so the future is
        // moved out once.
        unsafe { core::mem::ManuallyDrop::take(&mut this.future) }
    }
}

impl<F: Future> Future for DropInDomain<F> {
    type Output = F::Output;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<F::Output> {
        // SAFETY: `future` is structurally pinned: it is moved only by
        // `into_inner`, which takes an unpinned `Self`, and dropped in place.
        let future = unsafe { self.map_unchecked_mut(|this| &mut *this.future) };
        future.poll(cx)
    }
}

impl<F> core::fmt::Debug for DropInDomain<F> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DropInDomain")
            .field("domain", &self.domain)
            .finish_non_exhaustive()
    }
}

impl<F> Drop for DropInDomain<F> {
    fn drop(&mut self) {
        let _scope = declared_scope(self.domain);
        // SAFETY: dropped once, here; `into_inner` forgets `self`.
        unsafe { core::mem::ManuallyDrop::drop(&mut self.future) };
    }
}

/// True when the executing stack is a kernel stack keyed to
/// `domain` (`memory::kstack` registry). Lock-free; safe to call
/// with preemption pinned or not.
fn current_stack_keyed_to(domain: DomainId) -> bool {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        let sp: u64;
        #[cfg(target_arch = "x86_64")]
        // SAFETY: reading RSP has no preconditions.
        unsafe {
            core::arch::asm!("mov {}, rsp", out(reg) sp, options(nomem, nostack, preserves_flags));
        }
        #[cfg(target_arch = "aarch64")]
        // SAFETY: reading SP has no preconditions.
        unsafe {
            core::arch::asm!("mov {}, sp", out(reg) sp, options(nomem, nostack, preserves_flags));
        }
        narf_memory::kstack::stack_domain(sp) == Some(domain)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let _ = domain;
        false
    }
}

/// Whether the live backend can deny FRAME: only the protection keys of PKS can.
fn can_close_frame() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        narf_arch::x86_64::pks::is_active()
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        false
    }
}

impl Drop for BuiltinDomainScope {
    fn drop(&mut self) {
        use narf_arch::DomainPrimitive;

        if let Some(saved) = self.saved {
            // SAFETY: matching entry above, still pinned to the same
            // CPU; restore caller rights before returning to its
            // logical domain.
            unsafe { narf_arch::Domain::exit_domain(saved) };
        }
        if let Some((saved_tops, swapped_tops)) = self.trap_stacks {
            // Still under the transition rights of the entry
            // (FRAME+TCB+domain+stack): a trap in this window lands
            // on either the domain or the displaced trap stacks,
            // both of which those rights allow. Restoring the outer
            // rights first would deny the domain stacks still
            // installed in the TSS.
            trap_restore(saved_tops, swapped_tops);
        }
        if let Some(transition) = self.transition {
            // SAFETY: matching entry in enter_gated, still pinned;
            // the trap stacks are restored, so the outer rights the
            // transition saved are safe to reinstall.
            unsafe { narf_arch::Domain::exit_domain(transition) };
        }
        #[cfg(target_arch = "aarch64")]
        if let Some(tco) = self.tco {
            // SAFETY: restore this CPU's original PSTATE.TCO,
            // captured on entry.
            unsafe { narf_arch::aarch64::mte::set_tco(tco) };
        }
        if let Some(previous) = self.previous {
            crate::exit_domain_scope(previous);
        }
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// Entry reports the domain, nesting in the same domain is a
    /// no-op, a nested different domain restores the outer, and drop
    /// restores FRAME. Arch-neutral: the logical scope is recorded
    /// whether or not a hardware backend is live.
    fn smoke_builtin_domain_scope_nests_and_restores() -> TestResult {
        if narf_arch::current_domain_byte() != DomainId::FRAME.raw() {
            return TestResult::Fail("not in FRAME before any scope");
        }
        {
            let _outer = BuiltinDomainScope::enter(DomainId::DRIVER_3);
            if narf_arch::current_domain_byte() != DomainId::DRIVER_3.raw() {
                return TestResult::Fail("scope did not report its domain");
            }
            {
                let _same = BuiltinDomainScope::enter(DomainId::DRIVER_3);
                if narf_arch::current_domain_byte() != DomainId::DRIVER_3.raw() {
                    return TestResult::Fail("same-domain nesting changed the domain");
                }
            }
            if narf_arch::current_domain_byte() != DomainId::DRIVER_3.raw() {
                return TestResult::Fail("same-domain nesting restored past the outer scope");
            }
            {
                let _inner = BuiltinDomainScope::enter(DomainId::KEYS);
                if narf_arch::current_domain_byte() != DomainId::KEYS.raw() {
                    return TestResult::Fail("nested scope did not report its domain");
                }
            }
            if narf_arch::current_domain_byte() != DomainId::DRIVER_3.raw() {
                return TestResult::Fail("nested scope did not restore the outer domain");
            }
        }
        if narf_arch::current_domain_byte() != DomainId::FRAME.raw() {
            return TestResult::Fail("scope did not restore FRAME on drop");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/domain",
        smoke_builtin_domain_scope_nests_and_restores
    );

    /// A nested crossing reports its domain, nests a second
    /// domain and a FRAME crossing inside it, and restores in
    /// reverse — the shape AML evaluation, region/notify
    /// handlers and bind-phase FRAME sections rely on.
    fn smoke_nested_domain_crossing_restores() -> TestResult {
        if narf_arch::current_domain_byte() != DomainId::FRAME.raw() {
            return TestResult::Fail("not in FRAME before crossing");
        }
        {
            let _acpi = NestedDomainScope::enter(DomainId::ACPI);
            if narf_arch::current_domain_byte() != DomainId::ACPI.raw() {
                return TestResult::Fail("crossing did not report ACPI");
            }
            {
                let _same = NestedDomainScope::enter(DomainId::ACPI);
                if narf_arch::current_domain_byte() != DomainId::ACPI.raw() {
                    return TestResult::Fail("same-domain crossing changed the domain");
                }
            }
            {
                let _gpio = NestedDomainScope::enter(DomainId::DRIVER_3);
                if narf_arch::current_domain_byte() != DomainId::DRIVER_3.raw() {
                    return TestResult::Fail("handler crossing did not report DRIVER_3");
                }
            }
            if narf_arch::current_domain_byte() != DomainId::ACPI.raw() {
                return TestResult::Fail("handler crossing did not restore ACPI");
            }
            {
                let _frame = NestedDomainScope::enter(DomainId::FRAME);
                if narf_arch::current_domain_byte() != DomainId::FRAME.raw() {
                    return TestResult::Fail("FRAME crossing did not report FRAME");
                }
            }
            if narf_arch::current_domain_byte() != DomainId::ACPI.raw() {
                return TestResult::Fail("FRAME crossing did not restore ACPI");
            }
        }
        if narf_arch::current_domain_byte() != DomainId::FRAME.raw() {
            return TestResult::Fail("crossing did not restore FRAME on drop");
        }
        TestResult::Pass
    }
    kernel_test_in!("scheduler/domain", smoke_nested_domain_crossing_restores);

    /// System calls run in USERSPACE_K and allocate from the shared heap,
    /// past what the quota of one domain's slab would allow all programs
    /// together; a driver domain keeps its own pages.
    fn smoke_syscall_allocations_have_no_domain_quota() -> TestResult {
        use alloc::vec::Vec;
        use narf_memory::slab::{self, domain};

        const SIZE: usize = 4096;
        const COUNT: usize = domain::DEFAULT_LIMIT_BYTES / SIZE + 1;
        let Ok(layout) = core::alloc::Layout::from_size_align(SIZE, 8) else {
            return TestResult::Fail("bad layout");
        };
        let mut blocks = Vec::with_capacity(COUNT + 1);
        domain::mark_domains_ready();
        let enabled = domain::enabled();
        domain::set_enabled(true);
        let mut refused = false;
        {
            let _syscall = BuiltinDomainScope::enter(DomainId::USERSPACE_K);
            for _ in 0..COUNT {
                match slab::alloc(layout) {
                    Ok(block) => blocks.push(block),
                    Err(_) => {
                        refused = true;
                        break;
                    }
                }
            }
        }
        let owned = |block| domain::owner(block).map(|(domain, _)| domain);
        let shared = blocks
            .iter()
            .all(|&block| owned(block) != Some(DomainId::USERSPACE_K));
        let driver = {
            let _driver = BuiltinDomainScope::enter(DomainId::DRIVER_4);
            slab::alloc(layout)
        };
        let segregated = driver.is_ok_and(|block| {
            let own = owned(block) == Some(DomainId::DRIVER_4);
            blocks.push(block);
            own
        });
        domain::set_enabled(enabled);
        for block in blocks {
            // SAFETY: from `slab::alloc` with this layout, freed once.
            unsafe { slab::dealloc(block, layout) };
        }
        if refused {
            return TestResult::Fail("a system call's allocation met a domain quota");
        }
        if !shared {
            return TestResult::Fail("a system call's allocation came from a domain's slab");
        }
        if !segregated {
            return TestResult::Fail("a driver's allocation did not come from its own slab");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/domain",
        smoke_syscall_allocations_have_no_domain_quota
    );

    /// A declared task runs each poll inside its domain, the
    /// executor is back in FRAME between polls, and the second
    /// poll re-enters the domain after an await.
    fn smoke_domain_task_enters_per_poll() -> TestResult {
        use alloc::task::Wake;
        use core::task::{Context, Poll};

        struct Noop;
        impl Wake for Noop {
            fn wake(self: alloc::sync::Arc<Self>) {}
        }
        let waker = alloc::sync::Arc::new(Noop).into();
        let mut cx = Context::from_waker(&waker);
        let seen = alloc::sync::Arc::new(core::sync::atomic::AtomicU64::new(0));
        let record = seen.clone();
        let mut task = alloc::boxed::Box::pin(DomainTask::new(
            async move {
                record.fetch_or(
                    1u64 << narf_arch::current_domain_byte(),
                    core::sync::atomic::Ordering::AcqRel,
                );
                core::future::pending::<()>().await;
            },
            DomainId::DRIVER_2,
        ));
        // First poll: runs to the await inside DRIVER_2, then the
        // scope is dropped with the Pending return.
        if task.as_mut().poll(&mut cx) != Poll::Pending {
            return TestResult::Fail("domain task did not park at its await");
        }
        if narf_arch::current_domain_byte() != DomainId::FRAME.raw() {
            return TestResult::Fail("domain task scope leaked past its poll");
        }
        if seen.load(core::sync::atomic::Ordering::Acquire) != 1u64 << DomainId::DRIVER_2.raw() {
            return TestResult::Fail("domain task poll did not run in its domain");
        }
        // FRAME task: no-op scope, poll reports FRAME.
        let seen_frame = alloc::sync::Arc::new(core::sync::atomic::AtomicU64::new(u64::MAX));
        let record = seen_frame.clone();
        let mut frame_task = alloc::boxed::Box::pin(DomainTask::new(
            async move {
                record.store(
                    u64::from(narf_arch::current_domain_byte()),
                    core::sync::atomic::Ordering::Release,
                );
            },
            DomainId::FRAME,
        ));
        if frame_task.as_mut().poll(&mut cx) != Poll::Ready(()) {
            return TestResult::Fail("frame domain task did not complete");
        }
        if seen_frame.load(core::sync::atomic::Ordering::Acquire)
            != u64::from(DomainId::FRAME.raw())
        {
            return TestResult::Fail("frame domain task did not report FRAME");
        }
        TestResult::Pass
    }
    kernel_test_in!("scheduler/domain", smoke_domain_task_enters_per_poll);

    /// What a declared task captured, or still holds when it is cancelled,
    /// is dropped inside its domain by both kinds of task, and a future of
    /// another domain gives its output back by value.
    fn smoke_domain_task_drops_in_its_domain() -> TestResult {
        use alloc::sync::Arc;
        use core::sync::atomic::{AtomicU64, Ordering};
        use core::task::{Context, Poll};

        struct Recorder(Arc<AtomicU64>);
        impl Drop for Recorder {
            fn drop(&mut self) {
                self.0.store(
                    u64::from(narf_arch::current_domain_byte()),
                    Ordering::Release,
                );
            }
        }
        let expected = u64::from(DomainId::DRIVER_2.raw());
        let mut cx = Context::from_waker(core::task::Waker::noop());

        let seen = Arc::new(AtomicU64::new(u64::MAX));
        let held = Recorder(seen.clone());
        let mut parked = alloc::boxed::Box::pin(DomainTask::new(
            async move {
                let _held = held;
                core::future::pending::<()>().await;
            },
            DomainId::DRIVER_2,
        ));
        if parked.as_mut().poll(&mut cx) != Poll::Pending {
            return TestResult::Fail("the task did not park");
        }
        drop(parked);
        if seen.load(Ordering::Acquire) != expected {
            return TestResult::Fail("a cancelled task was dropped outside its domain");
        }

        let seen = Arc::new(AtomicU64::new(u64::MAX));
        drop(DropInDomain::new(
            Recorder(seen.clone()),
            DomainId::DRIVER_2,
        ));
        if seen.load(Ordering::Acquire) != expected {
            return TestResult::Fail("a stackful task's future was dropped outside its domain");
        }
        let seen = Arc::new(AtomicU64::new(u64::MAX));
        drop(DropInDomain::new(Recorder(seen.clone()), DomainId::DRIVER_2).into_inner());
        if seen.load(Ordering::Acquire) != u64::from(DomainId::FRAME.raw()) {
            return TestResult::Fail("a future taken back was not the caller's");
        }

        let mut answer = alloc::boxed::Box::pin(DomainTask::new(
            async { narf_arch::current_domain_byte() },
            DomainId::DRIVER_2,
        ));
        if answer.as_mut().poll(&mut cx) != Poll::Ready(DomainId::DRIVER_2.raw()) {
            return TestResult::Fail("the output of a domain's future did not come back");
        }
        if narf_arch::current_domain_byte() != DomainId::FRAME.raw() {
            return TestResult::Fail("a drop left its scope open");
        }
        TestResult::Pass
    }
    kernel_test_in!("scheduler/domain", smoke_domain_task_drops_in_its_domain);

    /// The end of an object is over when a task that may sleep goes on, and is
    /// left to a task of the domain by one that keeps its CPU. Either way it
    /// runs, and what it holds is dropped, in the domain.
    fn smoke_release_waits_where_it_may() -> TestResult {
        use alloc::sync::Arc;
        use core::sync::atomic::{AtomicU64, Ordering};

        /// Reports the domain that it is dropped in.
        struct Held(Arc<AtomicU64>);
        impl Drop for Held {
            fn drop(&mut self) {
                let here = 1 << narf_arch::current_domain_byte();
                self.0.fetch_or(here, Ordering::AcqRel);
            }
        }
        fn work(ended: &Arc<AtomicU64>) -> impl Future<Output = ()> + Send + 'static {
            let held = Held(ended.clone());
            async move {
                let _held = held;
                narf_time::sleep_ms(2).await;
            }
        }
        const FAULT: u64 = 1 << 32;
        const WAITED: u64 = 1 << 33;
        const DONE: u64 = 1 << 34;

        let kept = Arc::new(AtomicU64::new(0));
        let slept = Arc::new(AtomicU64::new(0));
        let state = Arc::new(AtomicU64::new(0));
        let (in_task, in_task_kept, in_task_slept) = (state.clone(), kept.clone(), slept.clone());
        crate::spawn_stackful_with_spec(
            async move {
                let outside = narf_arch::current_domain_byte();
                let left = {
                    let _cpu = crate::preempt_disable();
                    finish_release(work(&in_task_kept), DomainId::DRIVER_3)
                };
                let waited = finish_release(work(&in_task_slept), DomainId::DRIVER_3);
                let ended = in_task_slept.load(Ordering::Acquire) != 0;
                let mut end = DONE;
                if waited && ended {
                    end |= WAITED;
                }
                if left || narf_arch::current_domain_byte() != outside {
                    end |= FAULT;
                }
                in_task.store(end, Ordering::Release);
            },
            crate::TaskSpec::kernel_any(),
            crate::StackfulOptions::default(),
        );
        let end = narf_time::monotonic_ns() + 2_000_000_000;
        let over = || {
            state.load(Ordering::Acquire) != 0
                && kept.load(Ordering::Acquire) != 0
                && slept.load(Ordering::Acquire) != 0
        };
        while !over() && narf_time::monotonic_ns() < end {
            // Match the executor: a timer IRQ may have deferred a wake
            // between polls, and this test drives the boot CPU itself.
            let _ = narf_lib::deferred_wake::drain_and_wake();
            let _ = crate::poll_one_round();
            core::hint::spin_loop();
        }
        if !over() {
            return TestResult::Fail("timed out waiting for both releases");
        }
        let in_domain = 1 << DomainId::DRIVER_3.raw();
        if kept.load(Ordering::Acquire) != in_domain || slept.load(Ordering::Acquire) != in_domain {
            return TestResult::Fail("a release did not end in its domain");
        }
        match state.load(Ordering::Acquire) {
            end if end == DONE | WAITED => TestResult::Pass,
            0 => TestResult::Fail("the task did not finish"),
            end if end & WAITED == 0 => TestResult::Fail("a task that may sleep did not wait"),
            _ => TestResult::Fail("a task that keeps its CPU waited, or lost its domain"),
        }
    }
    kernel_test_in!("scheduler/domain", smoke_release_waits_where_it_may);

    /// Even a gate record claiming every prerequisite cannot close
    /// FRAME on a stack that is not keyed to the domain: the gated
    /// entry verifies the executing stack itself (and then the
    /// live trap-table verification) and downgrades to the
    /// ordinary scope. This is the refusal that keeps a false
    /// record from triple-faulting on the first push.
    fn smoke_gated_close_refuses_on_unkeyed_stack() -> TestResult {
        use narf_lib::boundary::{FrameCloseDecision, FrameCloseGate, FrameClosePrerequisites};
        if narf_arch::current_domain_byte() != DomainId::FRAME.raw() {
            return TestResult::Fail("not in FRAME before gated entry");
        }
        let gate = FrameCloseGate {
            enabled: true,
            prerequisites: FrameClosePrerequisites {
                per_domain_slab: true,
                domain_stack: true,
                frame_tcb_tagged: true,
                trap_entry_switch: true,
                builtin_fault_containment: true,
                abi_crossings_enumerated: true,
                boundary_types_applied: true,
            },
        };
        // SAFETY: the gate record is deliberately false about the
        // stack; the entry must refuse before narrowing, which is
        // what this asserts. The ordinary scope it falls back to
        // is the same one `enter` opens.
        let (scope, decision) =
            unsafe { BuiltinDomainScope::enter_gated(DomainId::DRIVER_1, gate) };
        let in_domain = narf_arch::current_domain_byte() == DomainId::DRIVER_1.raw();
        drop(scope);
        if decision != FrameCloseDecision::BackendCannotClose {
            return TestResult::Fail("gated close did not refuse on an unkeyed stack");
        }
        if !in_domain {
            return TestResult::Fail("refusal did not enter the ordinary domain scope");
        }
        if narf_arch::current_domain_byte() != DomainId::FRAME.raw() {
            return TestResult::Fail("scope did not restore FRAME on drop");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/domain",
        smoke_gated_close_refuses_on_unkeyed_stack
    );

    fn shared_regression_timer_fn(_: narf_time::timer::TimerRef) {}
    fn shared_regression_hrtimer_fn(
        _: &narf_time::hrtimer::HrTimer,
    ) -> narf_time::hrtimer::HrtimerRestart {
        narf_time::hrtimer::HrtimerRestart::NoRestart
    }

    /// A scope opened inside a shared-allocation window allocates from its
    /// own domain, also when that is the domain around the window; a window
    /// opened inside the scope is shared again; and each end puts back what
    /// was there.
    fn smoke_scope_and_shared_window_nest() -> TestResult {
        use narf_arch::{current_routing, AllocRouting};
        use narf_lib::sync::with_shared_alloc;

        if current_routing() != AllocRouting::NEUTRAL {
            return TestResult::Fail("not in FRAME before the scopes");
        }
        let at = |domain: DomainId, windows| {
            current_routing() == AllocRouting::new(domain.raw(), windows)
        };
        let _outer = BuiltinDomainScope::enter(DomainId::DRIVER_1);
        let nested = with_shared_alloc(|| {
            let window = at(DomainId::DRIVER_1, 1);
            let scoped = [DomainId::DRIVER_2, DomainId::DRIVER_1]
                .into_iter()
                .all(|domain| {
                    let _scope = NestedDomainScope::enter(domain);
                    at(domain, 0)
                        && narf_lib::assert::current_domain() == domain
                        && with_shared_alloc(|| {
                            at(domain, 1) && narf_lib::assert::current_domain() == DomainId::FRAME
                        })
                        && at(domain, 0)
                });
            let builtin = {
                let _scope = BuiltinDomainScope::enter(DomainId::DRIVER_1);
                at(DomainId::DRIVER_1, 0)
            };
            // FRAME code opens no scope, and stays in the window.
            let frame = {
                let _scope = BuiltinDomainScope::enter(DomainId::FRAME);
                at(DomainId::DRIVER_1, 1)
            };
            window && scoped && builtin && frame && at(DomainId::DRIVER_1, 1)
        });
        if !nested {
            return TestResult::Fail("a scope inside a shared window kept the window");
        }
        if !at(DomainId::DRIVER_1, 0) {
            return TestResult::Fail("the window did not end with its closure");
        }
        TestResult::Pass
    }
    kernel_test_in!("scheduler/domain", smoke_scope_and_shared_window_nest);

    /// A shared guard held across an `.await` keeps its window for the next
    /// poll of a declared task, and neither the executor nor a task polled in
    /// between has it.
    fn smoke_domain_task_carries_its_shared_window() -> TestResult {
        use core::sync::atomic::{AtomicU32, Ordering};
        use narf_arch::{current_routing, AllocRouting};
        use narf_lib::mutex::SharedMutex;

        static LOCK: SharedMutex<u32> = SharedMutex::new(0);
        static STEP: AtomicU32 = AtomicU32::new(0);
        STEP.store(0, Ordering::Release);
        fn note(step: u32, windows: u8) {
            if current_routing() == AllocRouting::new(DomainId::DRIVER_2.raw(), windows) {
                let _ = STEP.compare_exchange(step, step + 1, Ordering::AcqRel, Ordering::Acquire);
            }
        }

        let mut cx = Context::from_waker(core::task::Waker::noop());
        // As in an async device callback, the outer future lives on
        // the caller's private heap while awaiting a different domain.
        let _caller = BuiltinDomainScope::enter(DomainId::DRIVER_3);
        let mut task = alloc::boxed::Box::pin(DomainTask::new(
            async {
                let guard = LOCK.lock().await;
                note(0, 1);
                crate::yield_now().await;
                note(1, 1);
                drop(guard);
                note(2, 0);
                crate::yield_now().await;
                note(3, 0);
            },
            DomainId::DRIVER_2,
        ));
        let mut polls = 0;
        // The poller has a window of its own open, which the task never sees.
        let kept = narf_lib::sync::with_shared_alloc(|| loop {
            polls += 1;
            let done = task.as_mut().poll(&mut cx).is_ready();
            if current_routing() != AllocRouting::new(DomainId::DRIVER_3.raw(), 1) {
                break false;
            }
            if done || polls > 8 {
                break true;
            }
        });
        if !kept {
            return TestResult::Fail("a declared task left its routing with the poller");
        }
        match STEP.load(Ordering::Acquire) {
            4 if polls == 3 => TestResult::Pass,
            0 => TestResult::Fail("a shared guard opened no window in a declared task"),
            1 => TestResult::Fail("a shared guard lost its window across an await"),
            2 => TestResult::Fail("dropping a guard after an await left its window open"),
            _ => TestResult::Fail("the task did not run as written"),
        }
    }
    kernel_test_in!(
        "scheduler/domain",
        smoke_domain_task_carries_its_shared_window
    );

    /// What a waiter runs for others runs as the kernel, in none of the
    /// waiter's scopes and windows, and a task first polled there does not
    /// keep the waiter's rights.
    fn smoke_waiter_runs_foreign_work_as_the_kernel() -> TestResult {
        use core::sync::atomic::{AtomicU32, Ordering};
        use narf_arch::{current_routing, AllocRouting};
        use narf_memory::{save_domain_state, DomainSavedState};

        fn as_the_kernel() -> bool {
            let kernel = DomainSavedState::neutral().on_this_stack();
            current_routing() == AllocRouting::NEUTRAL && save_domain_state().same_rights(&kernel)
        }
        const RAN: u32 = 1;
        const FOREIGN: u32 = 2;
        static PUMP: AtomicU32 = AtomicU32::new(0);
        static TASK: AtomicU32 = AtomicU32::new(0);
        /// Every CPU's idle loop runs the pumps; only this one's count.
        static HERE: AtomicU32 = AtomicU32::new(u32::MAX);
        let cpu = narf_lib::percpu::current_cpu() as u32;
        fn verdict() -> u32 {
            RAN | if as_the_kernel() { 0 } else { FOREIGN }
        }
        fn pump() {
            if HERE.load(Ordering::Acquire) == narf_lib::percpu::current_cpu() as u32 {
                PUMP.fetch_or(verdict(), Ordering::AcqRel);
            }
        }
        static REGISTERED: core::sync::atomic::AtomicBool =
            core::sync::atomic::AtomicBool::new(false);
        if !REGISTERED.swap(true, Ordering::AcqRel) {
            crate::sleep_pumps::register(pump);
        }

        HERE.store(cpu, Ordering::Release);
        crate::__reset_queues_for_test();
        TASK.store(0, Ordering::Release);
        crate::spawn_with_spec(
            async { TASK.store(verdict(), Ordering::Release) },
            crate::TaskSpec {
                affinity: crate::affinity::Affinity::pinned(crate::affinity::CpuId(cpu)),
                ..crate::TaskSpec::unthrottled()
            },
        );
        let after = {
            let _waiter = BuiltinDomainScope::enter(DomainId::DRIVER_1);
            let rights = save_domain_state();
            narf_lib::sync::with_shared_alloc(|| {
                PUMP.store(0, Ordering::Release);
                crate::sleep_pumps::run();
                crate::poll_one_round_nested();
                current_routing() == AllocRouting::new(DomainId::DRIVER_1.raw(), 1)
                    && save_domain_state().same_rights(&rights)
            })
        };
        crate::__reset_queues_for_test();
        let pumped = PUMP.load(Ordering::Acquire);
        let lock = narf_lib::sync::IrqSafeSpinLock::new(());
        PUMP.store(0, Ordering::Release);
        {
            let _held = lock.lock();
            crate::sleep_pumps::run();
            let _ = crate::responsive_spin_until(|| false, narf_time::Deadline::after_ns(100_000));
            if crate::poll_one_round_nested() != 0 {
                return TestResult::Fail("a lock holder's wait polled a task");
            }
        }
        let locked = PUMP.load(Ordering::Acquire);
        HERE.store(u32::MAX, Ordering::Release);

        if !after {
            return TestResult::Fail("a waiter did not get its rights and routing back");
        }
        if pumped != RAN {
            return TestResult::Fail("a pump ran in its waiter's domain");
        }
        if TASK.load(Ordering::Acquire) != RAN {
            return TestResult::Fail("a task started with the rights of a waiter");
        }
        if locked != 0 {
            return TestResult::Fail("a lock holder's wait ran a pump");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/domain",
        smoke_waiter_runs_foreign_work_as_the_kernel
    );

    /// Kernel-global objects prepared inside one domain scope must
    /// be lockable from a foreign domain: per-CPU timer/hrtimer
    /// bases, workqueue pools and workqueues are shared
    /// (FRAME-keyed) allocations, never the preparing domain's
    /// slab window. Regression for main's #PF 0x23: bases lazily
    /// Box-allocated in the KEYS scope landed in the KEYS window,
    /// and DRIVER_3's first `mod_timer` lock faulted. Prepare a
    /// never-online CPU's bases/pools and a freezable workqueue
    /// inside KEYS, then arm/cancel timers and lock the
    /// workqueue/pool inside DRIVER_3; also assert none of the
    /// objects sits in a domain slab window.
    fn smoke_shared_globals_prepared_in_keys_usable_in_driver() -> TestResult {
        use narf_memory::slab::domain::{self, in_slab_window};
        use narf_time::{hrtimer, timer};

        if narf_arch::current_domain_byte() != DomainId::FRAME.raw() {
            return TestResult::Fail("not in FRAME before shared-globals smoke");
        }
        let ever = narf_lib::smp::ever_online_bitmap();
        let Some(dead) = (1..narf_lib::percpu::MAX_CPUS).rev().find(|&c| {
            !ever.contains(c)
                && timer::__cpu_timer_bases_addr_for_test(c) == 0
                && hrtimer::__cpu_hrtimer_base_addr_for_test(c) == 0
                && crate::workqueue::__pool_addr_for_test(c) == 0
        }) else {
            return TestResult::Skip("no unprepared never-online CPU index");
        };
        // Timer objects themselves are FRAME allocations made
        // before any scope, as a caller's would be.
        let wheel = alloc::boxed::Box::new(timer::TimerList::new(
            shared_regression_timer_fn,
            timer::TIMER_PINNED,
        ));
        let hr = alloc::boxed::Box::new(hrtimer::HrTimer::new(
            shared_regression_hrtimer_fn,
            hrtimer::ClockId::Monotonic,
            hrtimer::HrtimerMode::ABS_HARD,
        ));
        domain::mark_domains_ready();
        let enabled = domain::enabled();
        domain::set_enabled(true);
        let wq = {
            let _keys = BuiltinDomainScope::enter(DomainId::KEYS);
            timer::timers_prepare_cpu(dead);
            hrtimer::hrtimers_prepare_cpu(dead);
            crate::workqueue::workqueue_prepare_cpu(dead);
            crate::workqueue::alloc_workqueue(
                "shared-globals-smoke",
                crate::workqueue::WQ_FREEZABLE,
                0,
            )
        };
        let addrs = [
            timer::__cpu_timer_bases_addr_for_test(dead),
            hrtimer::__cpu_hrtimer_base_addr_for_test(dead),
            crate::workqueue::__pool_addr_for_test(dead),
            wq as *const _ as usize,
        ];
        let in_window = addrs.iter().any(|&a| a == 0 || in_slab_window(a));
        let foreign_ok = {
            let _driver = BuiltinDomainScope::enter(DomainId::DRIVER_3);
            let far = timer::jiffies() + 60_000;
            // SAFETY: both Boxes outlive the timers; cancelled below
            // before either drops.
            unsafe {
                timer::add_timer_on(&wheel, far, dead);
                timer::mod_timer(&wheel, far);
                hrtimer::hrtimer_start_on(
                    &hr,
                    dead,
                    narf_time::monotonic_ns() + 60_000_000_000,
                    0,
                    hrtimer::HrtimerMode::ABS_HARD,
                );
            }
            let queued = hrtimer::nr_queued_on(dead) == 1;
            timer::del_timer_sync(&wheel);
            let cancelled = hrtimer::hrtimer_cancel(&hr);
            // Lock the workqueue and the pool from the foreign domain.
            let idle = crate::workqueue::__pool_idle_workers(dead);
            let _ = crate::workqueue::freeze_workqueues_busy();
            queued && cancelled && idle == 0 && wq.name() == "shared-globals-smoke"
        };
        domain::set_enabled(enabled);
        if in_window {
            return TestResult::Fail("a shared global landed in a domain slab window");
        }
        if !foreign_ok {
            return TestResult::Fail("foreign domain could not use shared globals");
        }
        if narf_arch::current_domain_byte() != DomainId::FRAME.raw() {
            return TestResult::Fail("scope leaked past shared-globals smoke");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/domain",
        smoke_shared_globals_prepared_in_keys_usable_in_driver
    );

    /// A sleep started by a task of one domain is a link in its CPU's timer
    /// queue, which every other domain walks: arm an hrtimer sleep and a
    /// wheel timeout inside ACPI, then arm and cancel more beside them
    /// inside DRIVER_3 and in FRAME. Neither sleep may sit in a domain slab
    /// window.
    fn smoke_sleeps_of_one_domain_do_not_stop_another() -> TestResult {
        use narf_memory::slab::domain::{self, in_slab_window};
        use narf_time::{hrtimer::SleepHandle, timer};

        if narf_arch::current_domain_byte() != DomainId::FRAME.raw() {
            return TestResult::Fail("not in FRAME before the sleeps");
        }
        let waker = core::task::Waker::noop();
        let at = narf_time::monotonic_ns() + 60_000_000_000;
        let jiffy = timer::jiffies() + 60_000;
        // Same expiry throughout: the same subtree and the same wheel
        // bucket, whose head's links the next enqueue writes.
        let sleep = || {
            let coarse = timer::TimeoutHandle::new(0);
            coarse.arm(jiffy, waker);
            (SleepHandle::arm(at, 0, waker), coarse)
        };
        domain::mark_domains_ready();
        let enabled = domain::enabled();
        domain::set_enabled(true);
        let acpi = {
            let _acpi = BuiltinDomainScope::enter(DomainId::ACPI);
            sleep()
        };
        let in_window = in_slab_window(acpi.0.timer() as *const _ as usize)
            || in_slab_window(acpi.1.__node_addr_for_test());
        // Walked only when it is safe to: a keyed sleep would fault here.
        let queued = in_window || {
            let driver = {
                let _driver = BuiltinDomainScope::enter(DomainId::DRIVER_3);
                sleep()
            };
            let frame = sleep();
            let pending =
                |s: &(SleepHandle, timer::TimeoutHandle)| s.0.is_pending() && s.1.is_pending();
            let all = pending(&acpi) && pending(&driver) && pending(&frame);
            {
                let _driver = BuiltinDomainScope::enter(DomainId::DRIVER_3);
                drop(driver);
            }
            drop(frame);
            all
        };
        drop(acpi);
        domain::set_enabled(enabled);
        if in_window {
            return TestResult::Fail("a sleep landed in a domain slab window");
        }
        if !queued {
            return TestResult::Fail("a sleep was not queued beside another domain's");
        }
        if narf_arch::current_domain_byte() != DomainId::FRAME.raw() {
            return TestResult::Fail("a scope leaked past the sleeps");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/domain",
        smoke_sleeps_of_one_domain_do_not_stop_another
    );

    /// A task of one domain waits for a mutex, on a wait queue and on a waker
    /// list, and a task of another domain wakes it: what the wait enters into
    /// them may not be the waiter's alone.
    fn smoke_waits_of_one_domain_are_woken_by_another() -> TestResult {
        use alloc::sync::Arc;
        use core::future::Future;
        use core::sync::atomic::{AtomicU32, Ordering};
        use core::task::{Context, Waker};
        use narf_lib::{mutex::Mutex, readiness::WaitQueue, waker_list::WakerList};
        use narf_memory::slab::domain;

        struct Woken(AtomicU32);
        impl alloc::task::Wake for Woken {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::AcqRel);
            }
        }

        if narf_arch::current_domain_byte() != DomainId::FRAME.raw() {
            return TestResult::Fail("not in FRAME before the waits");
        }
        let woken = Arc::new(Woken(AtomicU32::new(0)));
        let waker = Waker::from(woken.clone());
        let mut cx = Context::from_waker(&waker);
        let mutex = Mutex::new(());
        let queue = WaitQueue::new();
        let list = WakerList::new();
        let Some(held) = mutex.try_lock() else {
            return TestResult::Fail("a new mutex is locked");
        };
        let mut locking = core::pin::pin!(mutex.lock());
        domain::mark_domains_ready();
        let enabled = domain::enabled();
        domain::set_enabled(true);
        let waits = {
            let _acpi = BuiltinDomainScope::enter(DomainId::ACPI);
            list.add(&waker);
            locking.as_mut().poll(&mut cx).is_pending()
                && queue.arm(1, 1, &waker, || 0).is_pending()
        };
        {
            let _driver = BuiltinDomainScope::enter(DomainId::DRIVER_3);
            drop(held);
            queue.wake(1);
            list.wake_all();
        }
        let locked = locking.as_mut().poll(&mut cx).is_ready();
        domain::set_enabled(enabled);
        if !waits {
            return TestResult::Fail("a wait ended before its wake");
        }
        if woken.0.load(Ordering::Acquire) != 3 || !locked {
            return TestResult::Fail("a wait of another domain was not woken");
        }
        if narf_arch::current_domain_byte() != DomainId::FRAME.raw() {
            return TestResult::Fail("a scope leaked past the waits");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/domain",
        smoke_waits_of_one_domain_are_woken_by_another
    );
}
