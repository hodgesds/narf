// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Oneshot level-triggered legacy INTx for a device whose interrupt source
//! can only be cleared by its owning task (Linux `request_threaded_irq` with
//! a NULL primary handler and `IRQF_ONESHOT`, delivered by
//! `handle_fasteoi_irq`).
//!
//! The hard half never touches the device: it masks the line at the
//! interrupt controller, counts the delivery and runs the owner's notify
//! callback (which must only wake). The trap's EOI then retires Remote IRR
//! with the line masked, so a still-asserted level line cannot re-fire.
//! The owner services the device, clears its source and calls
//! [`Line::unmask`]; a line still asserted at that point is delivered again.
//!
//! Only an exclusive line is supported: masking a line shared with handlers
//! that clear their device synchronously would stall them until this owner
//! unmasks. A live (unmasked) IOAPIC route, an already reserved GIC SPI
//! slot, or a line a [`crate::shared_intx::SharedLine`] holds therefore
//! refuses with [`Error::Shared`] (`__setup_irq`: `IRQF_ONESHOT` must match
//! across sharers); a shared line takes `IRQF_SHARED` users without
//! `IRQF_ONESHOT`. Backends: x86_64 IOAPIC GSI ([`Line::bind_exclusive`]) and
//! aarch64 GIC SPI ([`Line::bind_spi`], e.g. a PCI INTx resolved through the
//! host bridge's devicetree `interrupt-map`). On the GIC, EOI also
//! deactivates (EOImode 0), so a level SPI masked before EOI stays pending
//! and is delivered on unmask.
use crate::dispatch::{IrqAction, IrqStatus};
use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use narf_lib::id::DomainId;
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbArc;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// No IOAPIC oneshot support on this architecture.
    Unsupported,
    /// The GSI already has a live route (another owner or a shared line).
    Shared,
    /// No dispatch vector is available.
    NoVector,
    /// The GSI is outside every MADT IOAPIC.
    Route,
}

type Notify = Arc<dyn Fn() + Send + Sync>;

struct State {
    /// IOAPIC GSI (x86_64) or GIC SPI INTID (aarch64).
    source: u32,
    notify: Notify,
    /// Controller mask state; transitions are serialized so an unmask can
    /// never race a delivery that has just masked the line.
    masked: IrqSafeSpinLock<bool>,
    fires: AtomicU64,
    /// Dispatch vector, for the wake-delivery check.
    vector: u8,
    /// This owner armed the line for system wake ([`Line::set_wake`]).
    wake: AtomicBool,
}

/// An exclusively owned oneshot INTx line. Dropping it masks the route,
/// removes the handler, waits for an in-flight handler and frees the vector.
pub struct Line {
    /// Arena-backed: bound from a driver/module domain, read by
    /// the hard-IRQ half in FRAME + handler domain. The `notify`
    /// closure inside stays a caller `Arc<dyn Fn>` — a trait
    /// object cannot unsize into `TcbArc`.
    state: TcbArc<State>,
    vector: u8,
    action: IrqAction,
}
impl core::fmt::Debug for Line {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OneshotLine")
            .field("source", &self.state.source)
            .field("vector", &self.vector)
            .field("fires", &self.fires())
            .finish()
    }
}

#[cfg(target_arch = "x86_64")]
fn set_masked(gsi: u32, masked: bool) {
    // SAFETY: the line was bound from a validated MADT route this owner
    // exclusively holds; only the mask bit changes.
    unsafe {
        narf_acpi::ioapic::set_gsi_masked(gsi, masked);
    }
}
#[cfg(target_arch = "aarch64")]
fn set_masked(intid: u32, masked: bool) {
    // A single ICENABLER/ISENABLER write; no locks, IRQ-context safe. The
    // INTID was range-checked when the line was bound.
    let _ = if masked {
        crate::aarch64::gic::mask_spi(intid)
    } else {
        crate::aarch64::gic::unmask_spi(intid)
    };
}
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
fn set_masked(_: u32, _: bool) {}

/// Hard-IRQ half: mask at the controller, count, wake the owner.
fn handler(cookie: u64) -> IrqStatus {
    // SAFETY: `cookie` is the `TcbArc<State>` payload pointer the `Line` keeps alive
    // until its handler is removed and synchronized.
    let state = unsafe { &*(cookie as *const State) };
    {
        let mut masked = state.masked.lock();
        set_masked(state.source, true);
        *masked = true;
    }
    state.fires.fetch_add(1, Ordering::AcqRel);
    crate::wake::note_delivery(state.vector);
    (state.notify)();
    IrqStatus::Handled
}

/// The hard half for `state`, in the domain its `notify` closure lives in.
fn action(state: &TcbArc<State>, name: &'static str, domain: DomainId) -> IrqAction {
    IrqAction {
        name,
        cookie: &**state as *const State as u64,
        handler,
        domain,
    }
}

impl Line {
    /// Bind `gsi` level-triggered/active-low (PCI INTx) to a fresh vector,
    /// left **masked**: call [`Self::unmask`] once the device's interrupt
    /// sources are configured. `notify` runs in hard-IRQ context, in
    /// `domain`: the one the closure and what it captured were allocated in.
    ///
    /// # Safety
    /// MADT/IOAPIC initialization precedes this call, and the caller
    /// exclusively owns the device whose interrupt pin routes to `gsi`.
    pub unsafe fn bind_exclusive(
        gsi: u32,
        name: &'static str,
        domain: DomainId,
        notify: Notify,
    ) -> Result<Self, Error> {
        // SAFETY: forwarded.
        unsafe { Self::bind_exclusive_polarity(gsi, true, name, domain, notify) }
    }

    /// [`Self::bind_exclusive`] with the route's polarity from firmware (a
    /// `_PRT` link device's `_CRS` can be active high). Level-triggered
    /// only: an IOAPIC drops an edge that arrives while the pin is masked.
    ///
    /// # Safety
    /// As [`Self::bind_exclusive`].
    pub unsafe fn bind_exclusive_polarity(
        gsi: u32,
        active_low: bool,
        name: &'static str,
        domain: DomainId,
        notify: Notify,
    ) -> Result<Self, Error> {
        #[cfg(target_arch = "x86_64")]
        {
            use narf_acpi::ioapic::{
                gsi_route, MASKED, POLARITY_HIGH, POLARITY_LOW, TRIGGER_LEVEL,
            };
            let polarity = if active_low {
                POLARITY_LOW
            } else {
                POLARITY_HIGH
            };
            // SAFETY: caller-asserted live MADT/IOAPIC.
            let (_, _, low) = unsafe { gsi_route(gsi) }.ok_or(Error::Route)?;
            if low & MASKED == 0 {
                return Err(Error::Shared);
            }
            let vector = crate::vector::alloc().map_err(|_| Error::NoVector)?;
            if crate::shared_intx::claim_exclusive(gsi, vector).is_err() {
                let _ = crate::vector::free(vector);
                return Err(Error::Shared);
            }
            let state = TcbArc::new(State {
                source: gsi,
                notify,
                masked: IrqSafeSpinLock::new(true),
                fires: AtomicU64::new(0),
                vector,
                wake: AtomicBool::new(false),
            });
            let action = action(&state, name, domain);
            action.install(vector);
            // SAFETY: fresh vector with its handler installed; route masked.
            if !unsafe {
                crate::shared_intx::activate_gsi(gsi, vector, polarity | TRIGGER_LEVEL | MASKED)
            } {
                action.remove(vector);
                crate::shared_intx::release_exclusive(gsi);
                let _ = crate::vector::free(vector);
                return Err(Error::Route);
            }
            Ok(Self {
                state,
                vector,
                action,
            })
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            let _ = (gsi, active_low, name, domain, notify);
            Err(Error::Unsupported)
        }
    }
    /// Bind GIC SPI `intid` level-triggered to its dispatch slot, left
    /// **masked**: call [`Self::unmask`] once the device's sources are
    /// configured. Only INTIDs below 256 are accepted (dispatch slots are
    /// `INTID & 0xff`); a reserved slot refuses with [`Error::Shared`].
    ///
    /// # Safety
    /// The GIC is initialized, and the caller exclusively owns the device
    /// whose interrupt resolves to `intid` (a level-high SPI).
    pub unsafe fn bind_spi(
        intid: u32,
        name: &'static str,
        domain: DomainId,
        notify: Notify,
    ) -> Result<Self, Error> {
        // SAFETY: forwarded.
        unsafe { Self::bind_spi_trigger(intid, true, name, domain, notify) }
    }

    /// [`Self::bind_spi`] for an SPI of either sense (`level` false: edge
    /// rising, e.g. an `interrupt-map` entry with flags 1). A masked edge
    /// SPI stays pending in the distributor and is delivered on unmask, so
    /// the oneshot contract holds for both.
    ///
    /// # Safety
    /// As [`Self::bind_spi`].
    pub unsafe fn bind_spi_trigger(
        intid: u32,
        level: bool,
        name: &'static str,
        domain: DomainId,
        notify: Notify,
    ) -> Result<Self, Error> {
        #[cfg(target_arch = "aarch64")]
        {
            use crate::aarch64::gic::{self, SpiTrigger, SPI_BASE};
            if intid < SPI_BASE || intid >= gic::spi_limit() || intid > 255 {
                return Err(Error::Route);
            }
            let vector = gic::spi_vector(intid);
            crate::vector::reserve(vector).map_err(|_| Error::Shared)?;
            if crate::shared_intx::claim_exclusive(intid, vector).is_err() {
                let _ = crate::vector::free(vector);
                return Err(Error::Shared);
            }
            let state = TcbArc::new(State {
                source: intid,
                notify,
                masked: IrqSafeSpinLock::new(true),
                fires: AtomicU64::new(0),
                vector,
                wake: AtomicBool::new(false),
            });
            let trigger = if level {
                SpiTrigger::Level
            } else {
                SpiTrigger::Edge
            };
            // configure_spi enables the line; mask before the handler exists.
            if gic::configure_spi(intid, trigger).is_err() || gic::mask_spi(intid).is_err() {
                let _ = gic::mask_spi(intid);
                crate::shared_intx::release_exclusive(intid);
                let _ = crate::vector::free(vector);
                return Err(Error::Route);
            }
            let action = action(&state, name, domain);
            action.install(vector);
            Ok(Self {
                state,
                vector,
                action,
            })
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            let _ = (intid, level, name, domain, notify);
            Err(Error::Unsupported)
        }
    }
    /// Re-enable delivery after the owner cleared the device source.
    /// Idempotent; a still-asserted line is delivered again.
    pub fn unmask(&self) {
        let mut masked = self.state.masked.lock();
        if *masked {
            set_masked(self.state.source, false);
            *masked = false;
        }
    }
    pub fn masked(&self) -> bool {
        *self.state.masked.lock()
    }
    /// Deliveries taken by the hard half.
    pub fn fires(&self) -> u64 {
        self.state.fires.load(Ordering::Acquire)
    }
    /// The IOAPIC GSI or GIC SPI INTID.
    pub fn source(&self) -> u32 {
        self.state.source
    }
    pub fn vector(&self) -> u8 {
        self.vector
    }
    /// Linux `enable_irq_wake`/`disable_irq_wake` for this line (one wake
    /// user per owner; repeated calls are idempotent). An armed line stays
    /// unmasked across the system-PM owner's suspend window and its
    /// delivery there is a system wakeup (`crate::wake`).
    pub fn set_wake(&self, on: bool) -> Result<(), crate::wake::WakeError> {
        if self.state.wake.load(Ordering::Acquire) == on {
            return Ok(());
        }
        if on {
            crate::wake::enable_irq_wake(self.vector)?;
        } else {
            crate::wake::disable_irq_wake(self.vector)?;
        }
        self.state.wake.store(on, Ordering::Release);
        Ok(())
    }
    pub fn wake_armed(&self) -> bool {
        self.state.wake.load(Ordering::Acquire)
    }
    /// Run the hard half exactly as dispatch would (tests and diagnostics).
    pub fn deliver_for_test(&self) -> IrqStatus {
        handler(&*self.state as *const State as u64)
    }
}
impl Drop for Line {
    fn drop(&mut self) {
        // A retired owner leaves no wake user behind on a reused vector.
        let _ = self.set_wake(false);
        #[cfg(target_arch = "aarch64")]
        let _ = crate::aarch64::gic::mask_spi(self.state.source);
        #[cfg(target_arch = "x86_64")]
        // SAFETY: this owner programmed the route; masking it first stops
        // delivery before the handler is removed.
        unsafe {
            narf_acpi::ioapic::route_gsi_to_vector(
                self.state.source,
                self.vector,
                0,
                narf_acpi::ioapic::MASKED,
            );
        }
        self.action.remove(self.vector);
        crate::shared_intx::release_exclusive(self.state.source);
        let _ = crate::vector::free(self.vector);
    }
}

#[path = "oneshot_tests.rs"]
mod tests;
