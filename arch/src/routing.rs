// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Whose memory this CPU allocates from: the reported domain and the open
//! shared-allocation windows.
//!
//! One word per CPU holds both, because every change concerns both. A domain
//! scope opened inside a shared window allocates from its own domain, and the
//! window is back when the scope ends. An interrupt starts with neither the
//! domain nor the window of what it interrupted. A switch to another task
//! takes over the whole word, and with it the [`ModuleContext`] beside it.
//!
//! The word says nothing about rights: those are `IA32_PKRS`, the PCID root or
//! `SCTLR_EL1`, and [`crate::DomainPrimitive`] changes them. On a CPU where no
//! backend is active those registers say nothing at all, whereas the question
//! here is which domain's code is running.
//!
//! A change finds its CPU and touches that CPU's word with interrupts masked:
//! a task that moved between the two would change the word of a CPU where
//! another task runs. An NMI can still come between them. Its own changes are
//! undone when it returns, so it leaves the word as it found it.

use core::sync::atomic::{AtomicU16, AtomicU64, Ordering};

use narf_lib::percpu::MAX_CPUS;

/// Store `next` and return the value before, on a word that only this CPU
/// uses. Two plain accesses instead of a locked one: interrupts are masked, and
/// an NMI in between puts back what it found.
macro_rules! exchange {
    ($word:expr, $next:expr) => {{
        let word = $word;
        let before = word.load(Ordering::Acquire);
        word.store($next, Ordering::Release);
        before
    }};
}

/// The reported domain and the depth of open shared-allocation windows, as
/// one value to save and put back.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct AllocRouting(u16);

impl AllocRouting {
    /// The kernel's own state: FRAME, and no window open. Interrupt handlers,
    /// pumps and timers start here.
    pub const NEUTRAL: Self = Self(0);

    /// `domain` reported, `windows` shared-allocation windows open.
    #[must_use]
    pub const fn new(domain: u8, windows: u8) -> Self {
        Self(u16::from_le_bytes([domain, windows]))
    }

    /// The reported domain.
    #[must_use]
    pub const fn domain(self) -> u8 {
        self.0.to_le_bytes()[0]
    }

    /// How many shared-allocation windows are open.
    #[must_use]
    pub const fn windows(self) -> u8 {
        self.0.to_le_bytes()[1]
    }

    /// The domain that an allocation belongs to: FRAME inside a window, else
    /// the reported domain, masked to the 16 domains that exist.
    #[must_use]
    pub const fn allocation_domain(self) -> u8 {
        if self.windows() != 0 {
            0
        } else {
            self.domain() & 0xF
        }
    }

    /// One more window. Stops at the highest depth, which no nesting reaches:
    /// a wrap to zero would give shared objects to a domain.
    const fn opened(self) -> Self {
        Self::new(self.domain(), self.windows().saturating_add(1))
    }

    /// One window less. Without one open it changes nothing: the guard of a
    /// window can outlive the scope that it was opened in.
    const fn closed(self) -> Self {
        Self::new(self.domain(), self.windows().saturating_sub(1))
    }
}

static ROUTING: [AtomicU16; MAX_CPUS] = [const { AtomicU16::new(0) }; MAX_CPUS];

/// Which loadable module's code this CPU runs: by module id, 0 for none. What
/// an export registers or hands out belongs to that module.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct ModuleContext {
    /// The module whose callback runs through a call gate.
    pub callback: u64,
    /// The module whose `init` runs.
    pub init: u64,
}

struct ModuleCell {
    callback: AtomicU64,
    init: AtomicU64,
}

/// Beside [`ROUTING`] and carried with it: an export can sleep, and the CPU
/// then runs a task that is no module's, or another's.
static MODULE: [ModuleCell; MAX_CPUS] = [const {
    ModuleCell {
        callback: AtomicU64::new(0),
        init: AtomicU64::new(0),
    }
}; MAX_CPUS];

fn on_this_cpus_module<R: Default>(f: impl FnOnce(&ModuleCell) -> R) -> R {
    narf_lib::sync::without_interrupts(|| {
        MODULE
            .get(crate::current::cpu::current_cpu() as usize)
            .map_or_else(R::default, f)
    })
}

/// The module context in force on this CPU.
#[must_use]
pub fn module_context() -> ModuleContext {
    on_this_cpus_module(|cell| ModuleContext {
        callback: cell.callback.load(Ordering::Acquire),
        init: cell.init.load(Ordering::Acquire),
    })
}

/// Put `next` in force on this CPU and return what it displaced.
pub fn replace_module_context(next: ModuleContext) -> ModuleContext {
    on_this_cpus_module(|cell| ModuleContext {
        callback: exchange!(&cell.callback, next.callback),
        init: exchange!(&cell.init, next.init),
    })
}

/// Enter or leave a callback of module `id`; returns the one before.
pub fn swap_module_callback(id: u64) -> u64 {
    on_this_cpus_module(|cell| exchange!(&cell.callback, id))
}

/// Enter or leave the `init` of module `id`; returns the one before.
pub fn swap_module_init(id: u64) -> u64 {
    on_this_cpus_module(|cell| exchange!(&cell.init, id))
}

/// Run `f` on this CPU's word, with no way to another CPU in between.
#[inline]
fn on_this_cpu(f: impl FnOnce(&AtomicU16) -> u16) -> AllocRouting {
    narf_lib::sync::without_interrupts(|| {
        ROUTING
            .get(crate::current::cpu::current_cpu() as usize)
            .map_or(AllocRouting::NEUTRAL, |word| AllocRouting(f(word)))
    })
}

/// What this CPU allocates from now.
#[must_use]
#[inline]
pub fn current_routing() -> AllocRouting {
    on_this_cpu(|word| word.load(Ordering::Acquire))
}

/// Put `next` in force on this CPU and return what it displaced.
#[inline]
pub fn replace_routing(next: AllocRouting) -> AllocRouting {
    on_this_cpu(|word| exchange!(word, next.0))
}

/// Put back what [`current_routing`], [`replace_routing`] or
/// [`enter_domain_scope`] returned, on whichever CPU the caller runs now.
#[inline]
pub fn set_routing(saved: AllocRouting) {
    let _ = replace_routing(saved);
}

/// The domain that this CPU reports, whatever windows are open.
///
/// The *hardware* enforcement state (`IA32_PKRS`, `SCTLR_EL1`/`GCR_EL1`) is
/// saved and restored by `kernel_switch`, which keeps it in the
/// `KernelContext`. The routing word is not in that context: whoever switches
/// carries it with [`current_routing`] and [`set_routing`], or the next task
/// would report the last one's domain. Nothing faults then; the next
/// allocation comes from the wrong domain's memory, and
/// `block::encrypted`'s constructor assertion reads a domain that is not its
/// own.
#[must_use]
#[inline]
pub fn current_domain_byte() -> u8 {
    current_routing().domain()
}

/// Record that this CPU has entered `domain`'s scope and return what the scope
/// displaced, for [`exit_domain_scope`].
///
/// Nesting is real: a BPF program invoked from inside a module's `init()`
/// opens a second scope, so the exit restores instead of resetting to FRAME.
/// The windows that are open here belong to the code outside the scope. What
/// `domain`'s code allocates is its own, so the scope starts with none.
#[inline]
#[must_use = "exit_domain_scope needs what the scope displaced"]
pub fn enter_domain_scope(domain: u8) -> AllocRouting {
    replace_routing(AllocRouting::new(domain, 0))
}

/// Restore what a matching [`enter_domain_scope`] displaced.
#[inline]
pub fn exit_domain_scope(previous: AllocRouting) {
    set_routing(previous);
}

/// Open one shared-allocation window on this CPU
/// (`narf_lib::sync::with_shared_alloc`, registry guards, shared mutex
/// guards). While one is open the global allocator routes to shared
/// (FRAME-keyed) memory whatever domain is reported: the window is an
/// ownership declaration for the object being built or grown, not a domain
/// scope. Hardware rights and the reported domain are untouched, so capability
/// checks still see the true caller.
#[inline]
pub fn shared_alloc_enter() {
    let _ = on_this_cpu(|word| {
        let opened = AllocRouting(word.load(Ordering::Acquire)).opened();
        exchange!(word, opened.0)
    });
}

/// Close one window opened by [`shared_alloc_enter`].
#[inline]
pub fn shared_alloc_exit() {
    let _ = on_this_cpu(|word| {
        let closed = AllocRouting(word.load(Ordering::Acquire)).closed();
        exchange!(word, closed.0)
    });
}

/// Leave `windows` shared-allocation windows open on this CPU, and return how
/// many were. For a future that keeps a window open across an `.await`: whoever
/// polls it takes them off when the poll ends and puts them back for the next.
#[inline]
pub fn replace_shared_alloc_windows(windows: u8) -> u8 {
    on_this_cpu(|word| {
        let now = AllocRouting(word.load(Ordering::Acquire));
        exchange!(word, AllocRouting::new(now.domain(), windows).0)
    })
    .windows()
}

/// Work that does not belong to what this CPU was doing: an interrupt handler,
/// a function that another CPU asked for, a page fault served for a copy, a
/// timer or a pump that a waiter runs. It allocates as the kernel does and is no
/// module's code, and the interrupted state is back when the guard drops.
///
/// Rights are the caller's to set. The guard follows a task that moves, since
/// the scheduler carries the word; it must not outlive the context (interrupt
/// or task) that made it.
#[derive(Debug)]
#[must_use = "the interrupted routing is restored when the guard drops"]
pub struct NeutralRouting {
    displaced: AllocRouting,
    module: ModuleContext,
    _not_send: core::marker::PhantomData<*mut ()>,
}

impl NeutralRouting {
    #[inline]
    pub fn enter() -> Self {
        Self {
            displaced: replace_routing(AllocRouting::NEUTRAL),
            module: replace_module_context(ModuleContext::default()),
            _not_send: core::marker::PhantomData,
        }
    }

    /// The routing that the guard puts back.
    #[must_use]
    pub const fn displaced(&self) -> AllocRouting {
        self.displaced
    }
}

impl Drop for NeutralRouting {
    #[inline]
    fn drop(&mut self) {
        replace_module_context(self.module);
        set_routing(self.displaced);
    }
}

/// Hooks that `narf_lib` calls to avoid a dep cycle.
#[unsafe(no_mangle)]
pub extern "Rust" fn narf_arch_shared_alloc_enter() {
    shared_alloc_enter();
}

/// See [`narf_arch_shared_alloc_enter`].
#[unsafe(no_mangle)]
pub extern "Rust" fn narf_arch_shared_alloc_exit() {
    shared_alloc_exit();
}

/// Hook for `narf_lib::smp_call`: what one CPU does for another starts in the
/// kernel's own routing. Returns what [`narf_arch_routing_restore`] puts back.
#[unsafe(no_mangle)]
pub extern "Rust" fn narf_arch_routing_neutral() -> u16 {
    replace_routing(AllocRouting::NEUTRAL).0
}

/// See [`narf_arch_routing_neutral`].
#[unsafe(no_mangle)]
pub extern "Rust" fn narf_arch_routing_restore(saved: u16) {
    set_routing(AllocRouting(saved));
}

/// Hook that `narf_lib::assert::current_domain` calls to avoid a dep cycle.
///
/// This is the *routing* domain: FRAME while a shared-allocation window is
/// open, else the reported domain.
#[unsafe(no_mangle)]
pub extern "Rust" fn narf_arch_current_domain() -> u8 {
    current_routing().allocation_domain()
}

#[cfg(test)]
mod tests {
    use super::*;

    const DRIVER: u8 = 9;
    const KEYS: u8 = 6;

    #[test]
    fn a_window_routes_to_frame_and_keeps_the_domain() {
        let open = AllocRouting::new(DRIVER, 0).opened();
        assert_eq!(open.domain(), DRIVER);
        assert_eq!(open.allocation_domain(), 0);
        assert_eq!(open.closed(), AllocRouting::new(DRIVER, 0));
        assert_eq!(open.closed().allocation_domain(), DRIVER);
    }

    #[test]
    fn depth_neither_wraps_nor_goes_below_zero() {
        let deepest = AllocRouting::new(DRIVER, u8::MAX);
        assert_eq!(deepest.opened(), deepest);
        let none = AllocRouting::new(DRIVER, 0);
        assert_eq!(none.closed(), none);
    }

    /// The one test that uses the CPU's word: a hosted build has one CPU, and
    /// the tests of a crate run side by side.
    #[test]
    fn scopes_and_windows_nest_either_way() {
        set_routing(AllocRouting::NEUTRAL);
        let outer = enter_domain_scope(DRIVER);
        assert_eq!(outer, AllocRouting::NEUTRAL);
        assert_eq!(narf_arch_current_domain(), DRIVER);
        shared_alloc_enter();
        assert_eq!(narf_arch_current_domain(), 0);
        assert_eq!(current_domain_byte(), DRIVER);

        // A scope inside the window allocates from its own domain.
        let inner = enter_domain_scope(KEYS);
        assert_eq!(narf_arch_current_domain(), KEYS);
        shared_alloc_enter();
        assert_eq!(narf_arch_current_domain(), 0);
        let context = ModuleContext {
            callback: 7,
            init: 3,
        };
        assert_eq!(swap_module_init(3), 0);
        assert_eq!(swap_module_callback(7), 0);
        {
            let interrupt = NeutralRouting::enter();
            assert_eq!(current_routing(), AllocRouting::NEUTRAL);
            assert_eq!(interrupt.displaced(), AllocRouting::new(KEYS, 1));
            assert_eq!(module_context(), ModuleContext::default());
        }
        assert_eq!(replace_module_context(ModuleContext::default()), context);
        assert_eq!(current_routing(), AllocRouting::new(KEYS, 1));
        shared_alloc_exit();
        exit_domain_scope(inner);

        assert_eq!(current_routing(), AllocRouting::new(DRIVER, 1));
        assert_eq!(narf_arch_current_domain(), 0);
        shared_alloc_exit();
        assert_eq!(narf_arch_current_domain(), DRIVER);
        exit_domain_scope(outer);
        assert_eq!(current_routing(), AllocRouting::NEUTRAL);
    }
}
