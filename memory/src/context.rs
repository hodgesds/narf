// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Allocator-context predicates — combine `narf_lib::context`'s
//! per-CPU IRQ depth with the arch-side IRQ-mask bit (RFLAGS.IF /
//! DAIF.I) to give callers a single predicate they can assert on.
//!
//! Lives here (not in narf-lib) because narf-lib can't depend on
//! narf-arch for the asm-level read of the interrupt-mask flag.
//! See `lib/src/context.rs` for the depth-tracking primitives.
//!
//! `AllocContext` mirrors Linux's GFP_KERNEL / GFP_ATOMIC split as
//! a Rust enum the slab API takes. Sleepable construction is
//! gated by a debug-build assertion that the calling context
//! actually allows it (no IRQ in flight, IRQs unmasked) — catches
//! the easy class of bug where someone calls a sleepable allocator
//! from a place that can't sleep, before it manifests as a real
//! latency problem on hardware.

/// Read the arch-level IRQ-mask bit. True iff IRQs are currently
/// unmasked at the CPU. Cheap — one register read, no atomics.
#[inline]
pub fn irqs_enabled() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        narf_arch::x86_64::asm::interrupts_enabled()
    }
    #[cfg(target_arch = "aarch64")]
    {
        narf_arch::aarch64::asm::interrupts_enabled()
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        true
    }
}

/// Whether somebody up the call chain may hold a spinlock, so that the caller
/// must not sleep. Both lock kinds are counted per CPU on both
/// architectures (plain locks by alloc-fix A, IRQ-safe locks since
/// the x86_64 count landed), so the counts answer directly --
/// including a holder that re-enabled IRQs inside its section,
/// which the flag alone would call sleepable. Where a count does
/// not exist (host builds), fall back to the flag for the IRQ-safe
/// kind: those locks disable IRQs, so with IRQs on nobody holds one.
#[inline]
pub fn may_hold_spinlock() -> bool {
    narf_lib::sync::plain_spinlocks_held().is_some_and(|held| held != 0)
        || match narf_lib::sync::irq_safe_locks_held() {
            Some(held) => held != 0,
            None => !irqs_enabled(),
        }
}

/// Whether inline (direct) reclaim must not run in this context: an IRQ
/// handler or a spinlock holder. Reclaim is not a leaf operation:
/// returning a domain slab page unmaps it, which takes the page-table
/// lock, so reclaim entered under `pt_lock` (or any lock the
/// unmap/free path may take) deadlocks against itself; entered from an
/// IRQ it can spin on a lock the interrupted context holds. Callers
/// that see `true` publish a background reclaim request instead and let
/// kswapd / the maintenance drain do the work in a clean context.
/// Both lock kinds are counted on both architectures, so a masked IRQ
/// flag alone (an aarch64 system call, the x86_64 test harness) does
/// not gate reclaim here.
#[inline]
pub fn inline_reclaim_unsafe() -> bool {
    narf_lib::context::in_irq() || may_hold_spinlock()
}

/// Global allocations entered while the caller may hold a
/// spinlock. Such an allocation must never run inline reclaim
/// (see [`inline_reclaim_unsafe`]) and is the shape the
/// allocator-deadlock programme is eliminating site by site; the
/// counter (published in `/proc/vmstat` as `alloc_under_lock`)
/// is how that burn-down is measured on a live machine instead
/// of argued from the source. Counted at `GlobalAlloc::alloc`
/// entry, before the backend takes its own locks.
static ALLOC_UNDER_LOCK: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Record one global allocation entered under a possible
/// spinlock. IRQ-context allocations are not counted: they are
/// magazine-only by construction and a different class.
#[inline]
pub(crate) fn note_alloc_under_lock() {
    if !narf_lib::context::in_irq() && may_hold_spinlock() {
        ALLOC_UNDER_LOCK.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    }
}

/// Allocations entered while a spinlock may have been held.
pub fn alloc_under_lock_count() -> u64 {
    ALLOC_UNDER_LOCK.load(core::sync::atomic::Ordering::Relaxed)
}

/// True iff the calling context can sleep — i.e. is not
/// currently servicing an IRQ.
///
/// We deliberately do NOT require IRQs to be unmasked. Linux's
/// stricter model panics on `GFP_KERNEL` with IRQs off because
/// `schedule()` needs the timer IRQ to wake you. Our kernel
/// runs much of boot with IRQs masked (they're enabled late,
/// once the LAPIC + IDT are up), so flagging IRQs-off as
/// non-sleepable would fire all over normal boot. Once the
/// scheduler is up and there's a meaningful "preempt_enabled"
/// state we can tighten this.
#[inline]
pub fn is_sleepable() -> bool {
    !narf_lib::context::in_irq()
}

/// Allocation context, passed to fallible allocator entry points.
/// Maps to the Linux GFP_KERNEL / GFP_ATOMIC split: callers
/// declare what their context permits and the allocator routes
/// accordingly. Mismatches (e.g. `Sleepable` from an IRQ handler)
/// are caught by debug-build asserts at the entry point.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum AllocContext {
    /// Process context. May sleep, may invoke shrinkers, may
    /// migrate across NUMA nodes. The "normal" mode. Roughly
    /// equivalent to GFP_KERNEL.
    Sleepable,
    /// Atomic context: IRQ handler, spinlock-held section,
    /// preempt-disabled section. MUST NOT sleep, MUST NOT invoke
    /// shrinkers, MUST NOT cross CPUs. Roughly GFP_ATOMIC.
    Atomic,
    /// IRQ-disabled but non-IRQ context. Same as Atomic plus the
    /// hot path must be lock-free (we own a spinlock; cross-CPU
    /// IPIs we'd issue could deadlock against our lock).
    IrqOff,
}

impl AllocContext {
    /// Debug-build assertion: panic if this context label is
    /// inconsistent with the actual run-time state. `Sleepable`
    /// from inside an IRQ handler, or with IRQs masked, is the
    /// classic bug class this catches.
    ///
    /// Production builds compile this away to nothing.
    #[inline]
    pub fn debug_assert_consistent(self) {
        #[cfg(debug_assertions)]
        match self {
            AllocContext::Sleepable => {
                if !is_sleepable() {
                    // Extra diagnostics for tracking which path
                    // allocates Sleepable from IRQ context. The
                    // in_irq counter being non-zero (depth N) means
                    // an IRQ handler is currently running — its
                    // allocator call needs `try_alloc_atomic` not
                    // Sleepable. Counter > 1 means nested IRQs;
                    // counter stuck > 0 outside of IRQ entry means
                    // a missing `exit_irq` somewhere.
                    panic!(
                        "AllocContext::Sleepable used from IRQ context — \
                         in_irq_depth={} irqs_enabled={} cpu={} vector={:?}",
                        if narf_lib::context::in_irq() { 1 } else { 0 },
                        irqs_enabled(),
                        narf_lib::percpu::current_cpu(),
                        narf_lib::context::current_irq_vector(),
                    );
                }
            }
            AllocContext::Atomic | AllocContext::IrqOff => {
                // Always safe — atomic / IrqOff contexts impose
                // additional restrictions on the allocator, not
                // on the caller's environment.
            }
        }
    }
}

// ── Allocation flags and the memalloc scope ─────────────────────────
//
// `AllocContext` above labels a call site; `AllocFlags` is the orthogonal
// Linux GFP-flag axis (`__GFP_FS` / `__GFP_IO` / `__GFP_ATOMIC` inverted to
// the restrictions): what reclaim work an allocation may enter. The flags
// are not threaded through every signature — like Linux's
// `memalloc_nofs_save()` / `PF_MEMALLOC`, they are ambient state a scope
// installs around a synchronous section (a filesystem transaction, kswapd's
// reclaim chunk, the OOM reap), and the allocator consults the ambient
// flags at its reclaim/compaction/OOM decision points ([`crate::slowpath`]). Without this, an
// allocation made by kswapd itself, or under a filesystem lock, could
// re-enter reclaim, request OOM, or compact — deadlocking against the very
// locks reclaim needs, or killing a process to satisfy the reclaimer.
//
// `memory` cannot see the current task, so the scope is kept by the CPU. It is the
// task's all the same, as Linux's `current->flags` is: when a task with a stack of
// its own gives up the CPU inside one, as it does for a device that is busy, or has
// it taken away by the timer, the
// scheduler takes the scope along ([`leave_scopes`], [`return_to_scopes`]). The guard
// must not be held across an
// `.await`, which can go on in another task. The guard is `!Send` so it
// cannot be moved into a spawned future; callers wrap each synchronous
// chunk, or have a whole future run in a scope ([`scoped`]), which enters it for
// each poll. An IRQ
// landing inside a scope observes the flags too: that only makes its
// allocation more restricted (no reclaim entry, reserve access it already
// has as atomic), never less.

/// Restrictions an allocation runs under, ambient via [`MemallocScope`].
/// Mirrors Linux `__GFP_FS`/`__GFP_IO`/`__GFP_ATOMIC` as the restrictions
/// they remove.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct AllocFlags(u32);

/// As Linux's `%pGg` names a `gfp_t`.
impl core::fmt::Display for AllocFlags {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{:#x}(", self.0)?;
        let mut separator = "";
        for (flag, name) in [
            (Self::NO_FS, "NOFS"),
            (Self::NO_IO, "NOIO"),
            (Self::ATOMIC, "ATOMIC"),
            (Self::MEMALLOC, "MEMALLOC"),
            (Self::NO_WAIT, "NOWAIT"),
        ] {
            if self.contains(flag) {
                write!(f, "{separator}{name}")?;
                separator = "|";
            }
        }
        if separator.is_empty() {
            f.write_str("KERNEL")?;
        }
        f.write_str(")")
    }
}

impl AllocFlags {
    /// No restriction: may enter filesystem reclaim (Linux `GFP_KERNEL`).
    pub const NONE: Self = Self(0);
    /// Linux `GFP_KERNEL`: sleepable, may reclaim. Alias of [`Self::NONE`]
    /// so call sites can spell the GFP pair symmetrically.
    pub const KERNEL: Self = Self::NONE;
    /// Linux `GFP_NOFS`. Alias of [`Self::NO_FS`].
    pub const NOFS: Self = Self::NO_FS;
    /// Linux `GFP_NOIO`. Alias of [`Self::NO_IO`].
    pub const NOIO: Self = Self::NO_IO;
    /// Reclaim for it must not enter a filesystem (`GFP_NOFS`): the caller holds a
    /// lock of one, or a transaction of one is open. Clean pages still go, and
    /// anonymous ones to swap, which never lies on a filesystem that is mounted. The
    /// OOM killer is not asked, since the process that it takes may have to wait for
    /// that filesystem to end.
    pub const NO_FS: Self = Self(1 << 0);
    /// Reclaim for it must not start or wait for I/O (`GFP_NOIO`), nor enter a
    /// filesystem: the caller is what I/O waits for. Clean pages still go.
    pub const NO_IO: Self = Self(1 << 1);
    /// Must not sleep or enter reclaim/compaction (`GFP_ATOMIC`): IRQ or
    /// spinlock-held context. May draw on the atomic reserve headroom.
    pub const ATOMIC: Self = Self(1 << 2);
    /// The caller is reclaim itself (kswapd, the OOM reaper — Linux
    /// `PF_MEMALLOC`): may draw the reserve to zero, must never request
    /// reclaim or OOM, wake kswapd, or compact.
    pub const MEMALLOC: Self = Self(1 << 3);
    /// Must not wait for memory (`GFP_NOWAIT`, but with a part of the reserve), though
    /// it may be a task that asks: work that runs on top of whoever waits, whose stack
    /// is not its own to sleep on.
    pub const NO_WAIT: Self = Self(1 << 4);

    #[inline]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    #[inline]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Whether this is the non-blocking (Linux `GFP_ATOMIC`) form.
    #[inline]
    pub const fn is_atomic(self) -> bool {
        self.contains(Self::ATOMIC)
    }

    /// Whether the allocator may reclaim for this allocation (Linux
    /// `__GFP_DIRECT_RECLAIM` without `PF_MEMALLOC`). What that may do is up to
    /// [`Self::may_start_io`] and [`Self::may_enter_fs`].
    #[inline]
    pub const fn may_reclaim(self) -> bool {
        !self.contains(Self::ATOMIC) && !self.contains(Self::MEMALLOC)
    }

    /// Whether an allocation, or a charge to a memory cgroup, may be waited for.
    #[inline]
    pub const fn may_wait(self) -> bool {
        self.may_reclaim() && !self.contains(Self::NO_WAIT)
    }

    /// Whether reclaim for this allocation may write to a device and wait for that
    /// (`__GFP_IO`), and memory may be compacted for it (`gfp_compaction_allowed`).
    #[inline]
    pub const fn may_start_io(self) -> bool {
        self.may_reclaim() && !self.contains(Self::NO_IO)
    }

    /// Whether reclaim for this allocation may enter a filesystem, and a process be
    /// killed for it (`__GFP_FS`). `NO_IO` implies `NO_FS` (`current_gfp_context`).
    #[inline]
    pub const fn may_enter_fs(self) -> bool {
        self.may_start_io() && !self.contains(Self::NO_FS)
    }
}

const SCOPE_CPUS: usize = narf_lib::percpu::MAX_CPUS;
static SCOPE_FLAGS: [core::sync::atomic::AtomicU32; SCOPE_CPUS] =
    [const { core::sync::atomic::AtomicU32::new(0) }; SCOPE_CPUS];
static SCOPE_DEPTH: [core::sync::atomic::AtomicU32; SCOPE_CPUS] =
    [const { core::sync::atomic::AtomicU32::new(0) }; SCOPE_CPUS];

fn scope_cpu() -> usize {
    narf_lib::percpu::current_cpu().min(SCOPE_CPUS - 1)
}

/// The flags of the scopes on this CPU. Masked, as they are set: a task that the timer
/// moved between the two would read those of whoever runs where it was.
fn scope_flags() -> AllocFlags {
    narf_lib::sync::without_interrupts(|| {
        AllocFlags(SCOPE_FLAGS[scope_cpu()].load(core::sync::atomic::Ordering::Acquire))
    })
}

/// The ambient allocation flags on this CPU, with `ATOMIC` folded in when
/// the execution context itself forbids sleeping (IRQ, or a spinlock may be
/// held) — a caller that forgot to declare atomicity still cannot enter
/// reclaim.
#[inline]
pub fn alloc_flags() -> AllocFlags {
    let mut flags = scope_flags();
    if narf_lib::context::in_irq() || may_hold_spinlock() {
        flags = flags.union(AllocFlags::ATOMIC);
    }
    flags
}

/// True when allocation here must not block: IRQ context, a spinlock
/// may be held, or an explicit atomic scope is installed. This is the
/// GFP_ATOMIC boundary the global allocator auto-routes on — a caller
/// that forgot to declare atomicity still never blocks.
#[inline]
pub fn is_atomic_context() -> bool {
    alloc_flags().is_atomic()
}

/// The flags a scope explicitly installed, without the inferred `ATOMIC`
/// fold-in. For decisions where lock-held context must not change policy —
/// e.g. a fault's OOM-authorized ticket published under the region lock is
/// still OOM-authorized; only an explicit atomic scope or IRQ strips it.
#[inline]
pub fn explicit_alloc_flags() -> AllocFlags {
    scope_flags()
}

/// True inside a [`MemallocScope`] (any flags), on this CPU.
#[inline]
pub fn in_memalloc_scope() -> bool {
    // Masked as in `scope_flags`.
    narf_lib::sync::without_interrupts(|| {
        SCOPE_DEPTH[scope_cpu()].load(core::sync::atomic::Ordering::Acquire) > 0
    })
}

/// The scopes of a task that is off the CPU: their flags, and how many they are.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TaskScopes {
    flags: u32,
    depth: u32,
}

/// The running task gives up this CPU: take its scopes off it. For the scheduler,
/// which puts them back with [`return_to_scopes`]. The caller cannot leave the CPU
/// meanwhile.
#[inline]
pub fn leave_scopes() -> TaskScopes {
    use core::sync::atomic::Ordering;
    let cpu = scope_cpu();
    if SCOPE_DEPTH[cpu].load(Ordering::Acquire) == 0 {
        return TaskScopes::default();
    }
    TaskScopes {
        flags: SCOPE_FLAGS[cpu].swap(0, Ordering::AcqRel),
        depth: SCOPE_DEPTH[cpu].swap(0, Ordering::AcqRel),
    }
}

/// The task that [`leave_scopes`] was called for runs again, on this CPU.
#[inline]
pub fn return_to_scopes(scopes: TaskScopes) {
    use core::sync::atomic::Ordering;
    if scopes.depth != 0 {
        let cpu = scope_cpu();
        SCOPE_FLAGS[cpu].store(scopes.flags, Ordering::Release);
        SCOPE_DEPTH[cpu].store(scopes.depth, Ordering::Release);
    }
}

/// RAII memalloc scope: installs `flags` (unioned with any outer scope) for
/// a synchronous section and restores the previous flags on drop. Nesting
/// is LIFO, including an IRQ landing inside the section. Must not be held
/// across an `.await` — see the module note above.
#[derive(Debug)]
pub struct MemallocScope {
    previous: u32,
    _not_send: core::marker::PhantomData<*mut ()>,
}

impl MemallocScope {
    pub fn enter(flags: AllocFlags) -> Self {
        use core::sync::atomic::Ordering;
        // Masked, so that the timer does not move the task between the two: from
        // then on it does not.
        let previous = narf_lib::sync::without_interrupts(|| {
            let cpu = scope_cpu();
            let previous = SCOPE_FLAGS[cpu].load(Ordering::Acquire);
            SCOPE_FLAGS[cpu].store(previous | flags.0, Ordering::Release);
            SCOPE_DEPTH[cpu].fetch_add(1, Ordering::AcqRel);
            previous
        });
        Self {
            previous,
            _not_send: core::marker::PhantomData,
        }
    }

    /// kswapd / OOM-reaper scope: `MEMALLOC | NO_FS | NO_IO`.
    pub fn reclaim() -> Self {
        Self::enter(
            AllocFlags::MEMALLOC
                .union(AllocFlags::NO_FS)
                .union(AllocFlags::NO_IO),
        )
    }

    /// Filesystem-transaction scope (`memalloc_nofs_save`).
    pub fn nofs() -> Self {
        Self::enter(AllocFlags::NO_FS)
    }

    /// Writeback scope (`memalloc_noio_save`).
    pub fn noio() -> Self {
        Self::enter(AllocFlags::NO_IO.union(AllocFlags::NO_FS))
    }

    /// For work that runs on top of whoever waits: allocations inside do not wait
    /// for memory ([`AllocFlags::NO_WAIT`]).
    pub fn no_wait() -> Self {
        Self::enter(AllocFlags::NO_WAIT)
    }

    /// Non-blocking scope (Linux `GFP_ATOMIC`): allocations inside draw
    /// only on pre-grown reserves / per-CPU magazines under try-locks —
    /// no sleeping, reclaim, compaction, writeback, or lock waits.
    /// For a synchronous section that knows it cannot block even
    /// though no IRQ/spinlock state proves it (e.g. a driver completion
    /// path about to take a device lock).
    pub fn atomic() -> Self {
        Self::enter(AllocFlags::ATOMIC)
    }
}

impl Drop for MemallocScope {
    fn drop(&mut self) {
        use core::sync::atomic::Ordering;
        narf_lib::sync::without_interrupts(|| {
            let cpu = scope_cpu();
            let depth = SCOPE_DEPTH[cpu].fetch_sub(1, Ordering::AcqRel);
            debug_assert_ne!(depth, 0, "MemallocScope held across an await");
            SCOPE_FLAGS[cpu].store(self.previous, Ordering::Release);
        });
    }
}

/// Run `future` in a scope: `flags` hold for whatever it allocates, on whichever CPU
/// and stack each of its polls runs, and for nothing between two of them.
/// `memalloc_nofs_save` and its like for a section with `.await`s in it.
pub fn scoped<F: core::future::Future>(flags: AllocFlags, future: F) -> Scoped<F> {
    Scoped { flags, future }
}

/// [`scoped`] for a section that holds a lock of a filesystem or a transaction of one
/// (`memalloc_nofs_save`).
pub fn nofs<F: core::future::Future>(future: F) -> Scoped<F> {
    scoped(AllocFlags::NO_FS, future)
}

/// [`scoped`] for a section that I/O waits for (`memalloc_noio_save`).
pub fn noio<F: core::future::Future>(future: F) -> Scoped<F> {
    scoped(AllocFlags::NO_IO.union(AllocFlags::NO_FS), future)
}

/// The future of [`scoped`].
#[must_use = "futures do nothing unless they are polled"]
#[derive(Debug)]
pub struct Scoped<F> {
    flags: AllocFlags,
    future: F,
}

impl<F: core::future::Future> core::future::Future for Scoped<F> {
    type Output = F::Output;

    fn poll(
        self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<F::Output> {
        // SAFETY: `future` is pinned with the whole: nothing here moves it, `Scoped`
        // has no `Drop`, and it is `Unpin` only if the future is.
        let this = unsafe { self.get_unchecked_mut() };
        let _scope = MemallocScope::enter(this.flags);
        // SAFETY: as above.
        unsafe { core::pin::Pin::new_unchecked(&mut this.future) }.poll(cx)
    }
}

/// Linux-style spelling of [`AllocFlags`]: `Gfp::KERNEL` / `Gfp::ATOMIC`
/// / `Gfp::NOFS` / `Gfp::NOIO`, composable with
/// [`AllocFlags::union`]. The slab entry points taking flags are
/// `slab::alloc_gfp` / `slab::try_alloc_gfp` (and the `_shared` forms);
/// the global allocator auto-routes IRQ/spinlock-held allocations onto
/// the atomic form whether or not the caller spelled it.
pub type Gfp = AllocFlags;
