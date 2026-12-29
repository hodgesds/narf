// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! HPET periodic-mode `ClockEvent` backend.
//!
//! Wires HPET periodic-mode arming (`narf_time::hpet::arm_periodic`)
//! together with IDT vector allocation and IOAPIC routing into a
//! [`ClockEvent`] implementation. Used as a fallback tick source when the LAPIC
//! timer is broken on a given platform (Phoenix HawkPoint1 / Renoir
//! confirmed: LVT_TIMER programs correctly per readback, but the
//! IRQ never reaches the trap handler).
//!
//! The HPET delivers an IRQ at a per-timer-block-selectable GSI.
//! We pick a comparator that supports periodic mode (HPET spec
//! guarantees timer 0; others may), pick a free GSI from its
//! `Tn_INT_ROUTE_CAP` mask in the safe range (≥ 16, avoiding ISA
//! IRQ block 0..15), allocate an IDT vector via `vector::alloc`,
//! install our ISR, route GSI→vector via IOAPIC, then call
//! `hpet::arm_periodic`.
//!
//! Tick counter incremented in the ISR. `clockevent::on_tick`
//! invoked to advance the timer wheel.

#![cfg(target_arch = "x86_64")]

use core::sync::atomic::{AtomicU64, AtomicU8, Ordering};

use narf_lib::sync::IrqSafeSpinLock;

/// Total HPET-clockevent IRQ deliveries observed by our ISR.
static HPET_TICKS: AtomicU64 = AtomicU64::new(0);

/// Allocated IDT vector for our HPET periodic tick, or 0 if
/// `arm_periodic` hasn't successfully completed.
static HPET_TICK_VECTOR: AtomicU8 = AtomicU8::new(0);

/// Comparator index armed in periodic mode. Stored so the ISR
/// can clear the level-status latch for THIS comparator.
static HPET_COMPARATOR: AtomicU8 = AtomicU8::new(0xFF);

/// How the running periodic tick was armed, for [`resume`].
#[derive(Copy, Clone)]
enum Armed {
    Msi {
        n: u8,
        addr: u32,
        data: u32,
        period: u64,
    },
    Gsi {
        n: u8,
        gsi: u8,
        period: u64,
    },
}

static ARMED: IrqSafeSpinLock<Option<Armed>> = IrqSafeSpinLock::new(None);

/// `hpet_clkevt_set_state_periodic` from the clock event's resume: the
/// sleep lost the comparator's programming, or [`suspend`] turned it off; the
/// handler and the route are still there. Called by
/// [`super::timer_pump::resume`] once the counter runs again, and by
/// [`super::timer_pump::tick_resume_broadcast`].
pub(super) fn resume() {
    let armed = *ARMED.lock();
    // SAFETY: `arm_periodic` succeeded with these arguments, and the
    // handler it installed stays.
    let _ = unsafe {
        match armed {
            Some(Armed::Msi {
                n,
                addr,
                data,
                period,
            }) => narf_time::hpet::arm_periodic_msi(n, addr, data, period),
            Some(Armed::Gsi { n, gsi, period }) => narf_time::hpet::arm_periodic(n, gsi, period),
            None => return,
        }
    };
}

/// `clockevents_shutdown` for a sleep: no periodic tick until [`resume`].
pub(super) fn suspend() {
    let n = match *ARMED.lock() {
        Some(Armed::Msi { n, .. } | Armed::Gsi { n, .. }) => n,
        None => return,
    };
    // SAFETY: `arm_periodic` armed this comparator, so the HPET is live.
    let _ = unsafe { narf_time::hpet::disarm(n) };
}

/// ISR for HPET periodic ticks. Increments tick counter, clears
/// the level-mode status latch (HPET spec §3.2.3), calls
/// `clockevent::on_tick` to advance the wheel.
fn hpet_tick_isr() {
    HPET_TICKS.fetch_add(1, Ordering::Relaxed);
    // Clear status latch for our comparator. Level-triggered
    // HPET timers latch the interrupt until SW writes 1 to the
    // bit in REG_INT_STS; without this the IOAPIC line stays
    // asserted and we don't get re-armed IRQs.
    let n = HPET_COMPARATOR.load(Ordering::Acquire);
    if n != 0xFF {
        // SAFETY: HPET MMIO live, n was set during successful arm.
        unsafe {
            let _ = narf_time::hpet::clear_status(n);
        }
    }
    narf_time::clockevent::on_tick();
}

/// The HPET ClockEvent backend.
#[derive(Debug)]
pub struct HpetClockEvent;

/// Global singleton for registration with the clockevent registry.
pub static HPET_CLOCKEVENT: HpetClockEvent = HpetClockEvent;

impl narf_time::clockevent::ClockEvent for HpetClockEvent {
    fn name(&self) -> &'static str {
        "hpet"
    }

    fn supported(&self) -> bool {
        if !narf_time::hpet::is_present() {
            return false;
        }
        // Need at least one comparator with periodic capability.
        for n in 0..narf_time::hpet::num_comparators() {
            if narf_time::hpet::comparator_supports_periodic(n) {
                return true;
            }
        }
        false
    }

    unsafe fn arm_periodic(
        &self,
        hz: u32,
        vector: u8,
    ) -> Result<(), narf_time::clockevent::ClockEventError> {
        use narf_time::clockevent::ClockEventError;

        if hz == 0 || hz > 10_000 {
            return Err(ClockEventError::InvalidFrequency);
        }
        let hpet_hz = narf_time::hpet::frequency_hz();
        if hpet_hz == 0 {
            return Err(ClockEventError::HardwareError);
        }
        let period_ticks = hpet_hz / (hz as u64);
        if period_ticks == 0 {
            return Err(ClockEventError::InvalidFrequency);
        }

        // Pick the lowest-numbered comparator that's NOT
        // comparator 0 (reserved for `timer_pump`'s oneshot wheel
        // arming) and supports periodic mode. Prefer FSB-MSI
        // delivery if the comparator advertises it — bypasses
        // the IOAPIC entirely, which matches Linux's modern
        // HPET path and works on platforms (Renoir) where the
        // IOAPIC silently drops HPET's GSI. Fall back to IOAPIC
        // GSI routing only if no MSI-capable comparator exists.
        let num = narf_time::hpet::num_comparators();
        let mut chosen_msi: Option<u8> = None;
        let mut chosen_gsi: Option<(u8, u8)> = None;
        for n in 1..num {
            if !narf_time::hpet::comparator_supports_periodic(n) {
                continue;
            }
            if narf_time::hpet::comparator_supports_fsb(n) && chosen_msi.is_none() {
                chosen_msi = Some(n);
            }
            if chosen_gsi.is_none() {
                let route_cap = narf_time::hpet::timer_route_cap(n);
                for gsi in (16u8..32).chain(0u8..16) {
                    if route_cap & (1u32 << gsi) != 0 {
                        chosen_gsi = Some((n, gsi));
                        break;
                    }
                }
            }
        }

        // Install ISR at the requested vector first — same for
        // both delivery paths.
        crate::install_handler(vector, hpet_tick_isr);

        // MSI delivery (modern Linux path): a physical-mode, fixed-delivery,
        // edge message to the BSP. Without remapping it is the
        // compatibility format, 0xFEE0_0000 | (apic_id << 12) with the
        // vector as data; with remapping it selects the comparator's
        // remapping entry, and an HPET no unit covers takes the GSI path
        // (Linux `hpet_msi_init` only creates the MSI domain when
        // remapping has the HPET).
        //
        // BSP APIC ID from the MADT-derived CPU map (logical CPU 0 is the
        // boot CPU; MADT entry 0 need not be). Most x86 BSPs have APIC ID
        // 0 but it's not guaranteed; Linux also reads
        // boot_cpu_data.apicid rather than hardcoding 0.
        let message = |n: u8| -> Option<(u32, u32)> {
            use crate::x86_64::remap;
            let bsp_apic = narf_acpi::apic_id_of_cpu(0).unwrap_or(0);
            let (addr, data) = if remap::enabled() {
                remap::compose_msi(remap::IrSource::Hpet(0), u32::from(n), 1, bsp_apic, vector)
                    .ok()?
            } else {
                // Fallback to APIC ID 0 when the BSP's does not fit.
                remap::compat_msi(if bsp_apic <= 0xFF { bsp_apic } else { 0 }, vector).ok()?
            };
            Some((addr as u32, data))
        };
        if let Some((n, (msi_addr, msi_data))) = chosen_msi.and_then(|n| message(n).map(|m| (n, m)))
        {
            HPET_COMPARATOR.store(n, Ordering::Release);
            HPET_TICK_VECTOR.store(vector, Ordering::Release);
            // SAFETY: vector + handler installed; HPET MMIO live
            // (supported() returned true above).
            // SAFETY: Valid memory or trusted environment
            match unsafe { narf_time::hpet::arm_periodic_msi(n, msi_addr, msi_data, period_ticks) }
            {
                Ok(()) => {
                    *ARMED.lock() = Some(Armed::Msi {
                        n,
                        addr: msi_addr,
                        data: msi_data,
                        period: period_ticks,
                    });
                    return Ok(());
                }
                Err(_) => {
                    HPET_COMPARATOR.store(0xFF, Ordering::Release);
                    HPET_TICK_VECTOR.store(0, Ordering::Release);
                    // Fall through to GSI path.
                }
            }
        }

        // GSI fallback for HPETs without FSB capability.
        let (n, gsi) = chosen_gsi.ok_or(ClockEventError::NotSupported)?;
        let flags = super::timer_pump::route_flags(gsi);
        let routed =
            // SAFETY: vector + handler installed; IOAPIC code upholds
            // its own preconditions.
            // SAFETY: Valid memory or trusted environment
            unsafe { narf_acpi::ioapic::route_gsi_to_vector(gsi as u32, vector, 0, flags) };
        if !routed {
            return Err(ClockEventError::NoFreeIrq);
        }
        HPET_COMPARATOR.store(n, Ordering::Release);
        HPET_TICK_VECTOR.store(vector, Ordering::Release);
        // SAFETY: caller upholds CPL=0; IDT vector + IOAPIC route
        // installed; HPET MMIO is live.
        // SAFETY: Valid memory or trusted environment
        match unsafe { narf_time::hpet::arm_periodic(n, gsi, period_ticks) } {
            Ok(()) => {
                *ARMED.lock() = Some(Armed::Gsi {
                    n,
                    gsi,
                    period: period_ticks,
                });
                Ok(())
            }
            Err(_) => {
                // SAFETY: only the pin routed to this vector above.
                let _ = unsafe { narf_acpi::ioapic::mask_entries_for_vector(vector) };
                HPET_COMPARATOR.store(0xFF, Ordering::Release);
                HPET_TICK_VECTOR.store(0, Ordering::Release);
                Err(ClockEventError::HardwareError)
            }
        }
    }

    unsafe fn disarm(&self) {
        let n = HPET_COMPARATOR.load(Ordering::Acquire);
        if n == 0xFF {
            return;
        }
        *ARMED.lock() = None;
        // SAFETY: caller upholds CPL=0; HPET MMIO live.
        unsafe {
            let _ = narf_time::hpet::disarm(n);
            // Another device can drive the pin (the PIT drives pin 2); with
            // the comparator off nothing would quieten it. By vector: the
            // pin may since have been routed to the timer pump.
            let vector = HPET_TICK_VECTOR.load(Ordering::Acquire);
            let _ = narf_acpi::ioapic::mask_entries_for_vector(vector);
        }
        HPET_COMPARATOR.store(0xFF, Ordering::Release);
        HPET_TICK_VECTOR.store(0, Ordering::Release);
    }

    fn tick_count(&self) -> u64 {
        HPET_TICKS.load(Ordering::Relaxed)
    }

    fn resolution_ns(&self) -> u64 {
        let hz = narf_time::hpet::frequency_hz();
        if hz == 0 {
            return u64::MAX;
        }
        // 1 second in nanoseconds / Hz = ns per tick.
        1_000_000_000 / hz
    }
}
