// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What an interrupt handler allocates from: the domain it declared, whatever
//! the interrupt landed in.

use core::sync::atomic::{AtomicU16, AtomicU32, Ordering};

use narf_arch::AllocRouting;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::id::DomainId;
use narf_scheduler::domain_scope::BuiltinDomainScope;

const NAME: &str = "routing-test";

static HITS: AtomicU32 = AtomicU32::new(0);
/// Reported domain and open windows, as the handler found them.
static SEEN: AtomicU16 = AtomicU16::new(0);

fn pack(routing: AllocRouting) -> u16 {
    u16::from_le_bytes([routing.domain(), routing.windows()])
}

fn handler(_cookie: u64) -> crate::IrqStatus {
    SEEN.store(pack(narf_arch::current_routing()), Ordering::Release);
    HITS.fetch_add(1, Ordering::AcqRel);
    crate::IrqStatus::Handled
}

/// A vector of the test's own, and the interrupt that arrives on it.
struct Source {
    vector: u8,
    #[cfg(target_arch = "aarch64")]
    intid: u32,
}

impl Source {
    fn new(domain: DomainId) -> Option<Self> {
        #[cfg(target_arch = "x86_64")]
        let source = Self {
            vector: crate::vector::alloc().ok()?,
        };
        #[cfg(target_arch = "aarch64")]
        let source = {
            use crate::aarch64::gic;
            let intid = (200u32..240)
                .filter(|i| *i < gic::spi_limit())
                .find(|i| crate::vector::reserve(gic::spi_vector(*i)).is_ok())?;
            let source = Self {
                vector: gic::spi_vector(intid),
                intid,
            };
            gic::configure_spi(intid, gic::SpiTrigger::Edge).ok()?;
            source
        };
        crate::dispatch::install_handler_named_domain(
            source.vector,
            NAME,
            0,
            handler,
            domain.raw(),
        );
        Some(source)
    }

    /// Raise it on this CPU, where interrupts are masked.
    fn raise(&self) {
        #[cfg(target_arch = "x86_64")]
        // SAFETY: the LAPIC is up for any kernel test, and the vector has a
        // handler.
        unsafe {
            crate::x86_64::self_ipi(self.vector)
        };
        #[cfg(target_arch = "aarch64")]
        let _ = crate::aarch64::gic::pend_spi(self.intid);
    }
}

impl Drop for Source {
    fn drop(&mut self) {
        #[cfg(target_arch = "aarch64")]
        let _ = crate::aarch64::gic::mask_spi(self.intid);
        crate::dispatch::remove_handler(self.vector, NAME, 0);
        let _ = crate::vector::free(self.vector);
    }
}

/// Take the pending interrupt here, and say whether it came.
fn take() -> bool {
    HITS.store(0, Ordering::Release);
    // SAFETY: the interrupt controller is up, and the caller masked them.
    unsafe { narf_arch::enable_interrupts() };
    let start = narf_time::Instant::now();
    while HITS.load(Ordering::Acquire) == 0
        && narf_time::Instant::now().cycles_since(start) < narf_time::ns_to_cycles(500_000_000)
    {
        core::hint::spin_loop();
    }
    // SAFETY: back to the masked state that the caller expects.
    unsafe { narf_arch::disable_interrupts() };
    HITS.load(Ordering::Acquire) != 0
}

fn check(declared: DomainId) -> TestResult {
    let want = pack(AllocRouting::new(declared.raw(), 0));
    let Some(source) = Source::new(declared) else {
        return TestResult::Skip("no free interrupt vector");
    };

    source.raise();
    {
        let _scope = BuiltinDomainScope::enter(DomainId::DRIVER_1);
        if !take() {
            return TestResult::Fail("the interrupt was not delivered");
        }
        if SEEN.load(Ordering::Acquire) != want {
            return TestResult::Fail("a handler took over the domain that it interrupted");
        }
        if narf_arch::current_routing() != AllocRouting::new(DomainId::DRIVER_1.raw(), 0) {
            return TestResult::Fail("an interrupt changed the domain that it interrupted");
        }
    }

    source.raise();
    {
        let _scope = BuiltinDomainScope::enter(DomainId::DRIVER_1);
        let (came, after) =
            narf_lib::sync::with_shared_alloc(|| (take(), narf_arch::current_routing()));
        if !came {
            return TestResult::Fail("the second interrupt was not delivered");
        }
        if SEEN.load(Ordering::Acquire) != want {
            return TestResult::Fail("a handler took over a shared window that it interrupted");
        }
        if after != AllocRouting::new(DomainId::DRIVER_1.raw(), 1) {
            return TestResult::Fail("an interrupt closed the window that it interrupted");
        }
    }
    TestResult::Pass
}

/// With interrupts masked around the whole test, as the harness runs it, each
/// interrupt is pending until [`take`].
fn masked(test: impl FnOnce() -> TestResult) -> TestResult {
    let was = narf_arch::interrupts_enabled();
    // SAFETY: restored below.
    unsafe { narf_arch::disable_interrupts() };
    let result = test();
    if was {
        // SAFETY: the caller's state.
        unsafe { narf_arch::enable_interrupts() };
    }
    result
}

fn smoke_irq_handler_allocates_as_the_kernel() -> TestResult {
    masked(|| check(DomainId::FRAME))
}
kernel_test_in!(
    "interrupts/routing",
    smoke_irq_handler_allocates_as_the_kernel
);

fn smoke_irq_handler_allocates_in_its_declared_domain() -> TestResult {
    masked(|| check(DomainId::DRIVER_2))
}
kernel_test_in!(
    "interrupts/routing",
    smoke_irq_handler_allocates_in_its_declared_domain
);

/// An interrupt that arrives while a cell is filled waits until the value is
/// there, so a handler that uses the cell finds it.
fn smoke_once_for_handlers_runs_masked() -> TestResult {
    let was = narf_arch::interrupts_enabled();
    // SAFETY: the vectors are installed long before the kernel tests run, and
    // the state found above comes back below.
    unsafe { narf_arch::enable_interrupts() };
    let once = narf_lib::sync::Once::new();
    let mut inside = true;
    once.call_once_irqsafe(|| inside = narf_arch::interrupts_enabled());
    let after = narf_arch::interrupts_enabled();
    if !was {
        // SAFETY: the test was entered with interrupts off.
        unsafe { narf_arch::disable_interrupts() };
    }
    if inside || !after {
        return TestResult::Fail("the once runs with interrupts on, or leaves them off");
    }
    TestResult::Pass
}
kernel_test_in!("interrupts/routing", smoke_once_for_handlers_runs_masked);
