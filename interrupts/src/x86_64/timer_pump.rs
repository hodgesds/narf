// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! x86 hrtimer clockevent pump.
//!
//! Bridges the per-CPU `narf_time::hrtimer` bases to the selected
//! clockevent (`tick_program_event`). Each CPU's one-shot LAPIC timer
//! (TSC-deadline, or TMICT one-shot where TSC-deadline is absent) is the
//! primary path. HPET comparator 0 is the tick-broadcast device, armed only
//! when some CPU cannot rely on its own LAPIC: no one-shot LAPIC was
//! selected, or the LAPIC timer stops in deep C-states (no ARAT; Linux
//! `CLOCK_EVT_FEAT_C3STOP` → `tick-broadcast`). At boot the
//! fallback allocates one IDT vector and prefers FSB-MSI delivery; older
//! HPETs use an IOAPIC redirection. This
//! is the contrast with
//! [`crate::x86_64::hpet_oneshot`], which leaks a fresh vector on
//! every arm and is fine for one-shot calibration use but would
//! exhaust the 240-slot IDT bitmap if we used it as the executor's
//! sleep backbone.
//!
//! The handler runs from the synchronous-handler hook in
//! [`crate::dispatch::on_irq`]:
//!
//!   1. Disarm + clear HPET status latch (level-triggered line).
//!   2. Expire every CPU's due hrtimers (HPET is one global comparator
//!      with no per-CPU deadline, so it is the broadcast expiry).
//!   3. Re-arm HPET to the earliest remaining event of any CPU.
//!
//! `enter_irq`/`exit_irq` bracketing happens in `dispatch::on_irq`
//! around the synchronous handler call.
//!
//! Spec: `interrupts/specification/spec.md` (§8 — async-IRQ
//! surface; this is the implementation backing `time/`'s sleep
//! futures). HPET register layout: see
//! `time/src/hpet.rs` module header.

#![cfg(target_arch = "x86_64")]

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, Ordering};

use narf_acpi::ioapic;
use narf_lib::sync::IrqSafeSpinLock;

/// Why [`init`] failed.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TimerPumpInitError {
    /// HPET wasn't initialised — `narf_time::hpet::init` never ran
    /// or returned `Err`.
    HpetMissing,
    /// HPET reports zero comparators (impossible per spec but
    /// handled defensively).
    NoComparators,
    /// Comparator 0's `Tn_INT_ROUTE_CAP` mask had no GSI in the
    /// safe range (>= 16, to clear the legacy ISA block).
    NoSafeGsi,
    /// `vector::alloc` returned exhausted.
    NoVector,
    /// IOAPIC programming failed — usually because no MADT-known
    /// IOAPIC owns the chosen GSI.
    IoapicRoutingFailed,
    /// MADT enumerated no LAPIC, so we have no CPU to route to (or the
    /// boot CPU's APIC ID is wider than a device interrupt can name).
    NoLocalApic,
    /// Interrupt remapping could not set up comparator 0's MSI entry.
    MsiRemapFailed,
    /// `init` was called twice.
    AlreadyInitialised,
}

#[derive(Debug)]
struct PumpState {
    initialised: AtomicBool,
    /// IDT vector we allocated; cached so the handler stays installed.
    vector: AtomicU8,
    /// GSI we routed through the IOAPIC.
    gsi: AtomicU8,
    /// LAPIC id we route to (always BSP for this pass).
    dest_apic: AtomicU32,
    /// Comparator 0 delivers an MSI instead of driving a GSI.
    fsb: AtomicBool,
    /// The FSB message, composed once at init (remapped, it selects the
    /// comparator's remapping entry).
    msi_addr: AtomicU32,
    msi_data: AtomicU32,
}

static STATE: PumpState = PumpState {
    initialised: AtomicBool::new(false),
    vector: AtomicU8::new(0),
    gsi: AtomicU8::new(0),
    dest_apic: AtomicU32::new(0),
    fsb: AtomicBool::new(false),
    msi_addr: AtomicU32::new(0),
    msi_data: AtomicU32::new(0),
};

/// Whether wheel arms also need the HPET fallback. A working one-shot LAPIC
/// clockevent already targets the same deadline on its own CPU; programming
/// HPET as well routes every CPU's events to CPU0 (`hrtimer_run_all_bases`
/// in [`pump_irq`]), costs a second interrupt plus IPIs per deadline, and
/// several intercepted MMIO accesses under KVM. Default to `true` until
/// [`update_broadcast`] has positively identified a LAPIC primary that
/// needs no broadcast.
static USE_HPET_FALLBACK: AtomicBool = AtomicBool::new(true);

/// `tick_broadcast_lock`: held from the choice of the earliest event to the
/// end of programming comparator 0, and while it is shut down. Without it a
/// CPU that chose before an earlier event was queued could program after
/// the CPU that queued it, and the earlier event would be missed. Taken
/// inside an hrtimer base lock, so nothing under it may take one; the
/// comparator's own register lock nests inside.
static BROADCAST_LOCK: IrqSafeSpinLock<()> = IrqSafeSpinLock::new(());

/// The broadcast is shut down by [`tick_suspend_broadcast`]. Written under
/// [`BROADCAST_LOCK`].
static BROADCAST_SUSPENDED: AtomicBool = AtomicBool::new(false);

/// `tick_broadcast_set_event`: program comparator 0 for the earliest event
/// queued on any CPU, or for `deadline_cycles` if that is earlier
/// (`u64::MAX`: none of the caller's). Does nothing while no CPU needs the
/// broadcast.
fn broadcast_program(deadline_cycles: u64) {
    let _g = BROADCAST_LOCK.lock();
    if !STATE.initialised.load(Ordering::Acquire)
        || !USE_HPET_FALLBACK.load(Ordering::Acquire)
        || BROADCAST_SUSPENDED.load(Ordering::Acquire)
    {
        return;
    }
    // An event is published before its CPU comes here, so whoever holds the
    // lock last sees every event queued before.
    let earliest = narf_time::hrtimer::next_event_cycles_any()
        .unwrap_or(u64::MAX)
        .min(deadline_cycles);
    if earliest != u64::MAX {
        arm_hpet(earliest);
    }
}

/// `clockevents_shutdown` of the broadcast device. Caller holds
/// [`BROADCAST_LOCK`].
fn broadcast_shutdown() {
    // SAFETY: init owns comparator 0; disarming only clears its enable.
    unsafe {
        let _ = narf_time::hpet::disarm(0);
    }
}

/// Linux tick-broadcast policy (`tick_device_uses_broadcast`): the HPET
/// broadcast is needed unless every CPU runs a one-shot LAPIC clockevent
/// whose timer keeps counting in idle. `oneshot_lapic` = the selected
/// primary is the LAPIC in TSC-deadline or TMICT one-shot mode; `arat` = the
/// LAPIC timer is always running (no `CLOCK_EVT_FEAT_C3STOP`). A periodic-
/// only LAPIC cannot fire at an arbitrary deadline, and a non-ARAT LAPIC
/// can stop in a deep C-state the idle governor may pick: both need HPET.
pub(crate) const fn needs_hpet_broadcast(oneshot_lapic: bool, arat: bool) -> bool {
    !(oneshot_lapic && arat)
}

/// IOAPIC polarity and trigger flags for an HPET comparator on `gsi`,
/// matching the trigger mode [`narf_time::hpet::gsi_is_level`] gives the
/// comparator. A level line is active-low, as Linux `hpet_timer_set_irq`
/// registers it (`ACPI_LEVEL_SENSITIVE`, `ACPI_ACTIVE_LOW`): taken as
/// active-high, the line of a quiet comparator would read as asserted.
pub(super) const fn route_flags(gsi: u8) -> u32 {
    if narf_time::hpet::gsi_is_level(gsi) {
        ioapic::POLARITY_LOW | ioapic::TRIGGER_LEVEL
    } else {
        ioapic::POLARITY_HIGH | ioapic::TRIGGER_EDGE
    }
}

/// Open or mask comparator 0's IOAPIC pin. Other devices can drive the pin
/// (the PIT drives pin 2), so it is open only while the broadcast is in use:
/// nobody would quieten an interrupt that is not the comparator's.
/// Caller holds [`BROADCAST_LOCK`].
fn set_line_masked(masked: bool) {
    if STATE.fsb.load(Ordering::Acquire) {
        return;
    }
    // SAFETY: init routed this GSI to the pump's vector and owns its mask.
    let _ = unsafe { ioapic::set_gsi_masked(u32::from(STATE.gsi.load(Ordering::Acquire)), masked) };
}

/// Use the HPET broadcast, or stop comparator 0 and mask its line. Returns
/// the previous setting.
fn set_broadcast(broadcast: bool) -> bool {
    let _g = BROADCAST_LOCK.lock();
    let was = USE_HPET_FALLBACK.swap(broadcast, Ordering::AcqRel);
    if STATE.initialised.load(Ordering::Acquire) {
        if !broadcast {
            broadcast_shutdown();
        }
        set_line_masked(!broadcast);
    }
    was
}

/// Re-evaluate whether HPET must broadcast for the current primary
/// clockevent (Linux re-runs `tick_device_uses_broadcast` from
/// `tick_check_new_device` whenever a clock event device changes). Runs on
/// the boot CPU after `clockevent::select_primary`; ARAT is a package-wide
/// property, as in Linux's `boot_cpu_has` checks. Returns the new setting.
/// Turning the broadcast off shuts comparator 0 down so a stale arm cannot
/// fire (`clockevents_shutdown` of the broadcast device) and masks its line.
/// Turning it on arms it for the earliest event that is already queued.
pub fn update_broadcast() -> bool {
    let oneshot_lapic = narf_time::clockevent::primary()
        .is_some_and(|dev| dev.name() == "lapic" && dev.can_stop_idle_tick());
    // SAFETY: CPUID is always legal at CPL=0.
    let arat = unsafe { narf_arch::x86_64::Features::probe() }.arat;
    let broadcast = needs_hpet_broadcast(oneshot_lapic, arat);
    if !set_broadcast(broadcast) {
        // Events queued while the broadcast was off were programmed on a
        // LAPIC only. A CPU does not program them again, nor any later event
        // behind them, so the comparator takes over the earliest one here
        // (`tick_broadcast_setup_oneshot` → `tick_broadcast_set_event`).
        broadcast_program(u64::MAX);
    }
    broadcast
}

/// Pick a GSI in `mask`. Tries the high range first (>= `min_gsi`,
/// typically 16, to stay out of legacy ISA territory), then falls
/// back to lower GSIs skipping the well-known legacy allocations
/// (0 = PIT cascade, 1 = i8042 kbd, 2 = legacy PIC cascade,
/// 8 = RTC, 13 = FPU). On QEMU the HPET timer 0 route_cap often
/// only advertises low GSIs (4-7) — without this fallback
/// `timer_pump` init returns NoSafeGsi and async sleeps fall back
/// to busy-poll.
fn pick_gsi(mask: u32, min_gsi: u8) -> Option<u8> {
    for g in min_gsi..32 {
        if mask & (1u32 << g) != 0 {
            return Some(g);
        }
    }
    // Fallback: scan low GSIs skipping the well-known legacy
    // assignments. GSI 0 = legacy PIT, GSI 1 = i8042 kbd, GSI 8 =
    // RTC, GSI 13 = FPU. GSI 2 (historically PIC cascade / re-
    // routed PIT) is allowed because the PIT is stopped at boot, and
    // the pin is edge-triggered and masked while the broadcast is off.
    // On QEMU, HPET timer 0 route_cap is exactly 0x4 (GSI 2 only),
    // so without this allowance timer_pump init returns NoSafeGsi
    // and async sleep_cycles falls back to busy-poll.
    const LEGACY_RESERVED: u32 = (1 << 0) | (1 << 1) | (1 << 8) | (1 << 13);
    (0u8..16).find(|&g| mask & (1u32 << g) != 0 && LEGACY_RESERVED & (1u32 << g) == 0)
}

/// Convert a TSC-cycle delta to HPET ticks using the calibrated
/// ratios. Truncates toward zero — for an arming a one-tick
/// undershoot is fine (the wheel would just fire-due on the next
/// poll and re-arm one tick later).
fn cycles_delta_to_hpet_ticks(cycles: u64) -> u64 {
    let cps = narf_time::ns_to_cycles(1_000_000_000);
    let hpet_hz = narf_time::hpet::frequency_hz();
    if cps == 0 || hpet_hz == 0 {
        return 0;
    }
    ((cycles as u128) * (hpet_hz as u128) / (cps as u128)) as u64
}

/// Translate a deadline expressed in monotonic TSC cycles to an
/// absolute HPET counter target.
fn deadline_cycles_to_hpet_target(deadline_cycles: u64) -> u64 {
    let now_cycles = narf_time::now_cycles();
    let now_hpet = narf_time::hpet::read_counter();
    if deadline_cycles <= now_cycles {
        // Already past — fire ASAP. Add 1 so the comparator
        // doesn't read as exactly equal to `now` and miss.
        return now_hpet.wrapping_add(1);
    }
    let delta_hpet = cycles_delta_to_hpet_ticks(deadline_cycles - now_cycles);
    now_hpet.wrapping_add(delta_hpet.max(1))
}

/// Hrtimer clockevent programmer (`tick_program_event`) for THIS CPU's
/// base. Called from an hrtimer enqueue or expiry with IRQs disabled.
fn wheel_arm(deadline_cycles: u64) {
    // Primary: this CPU's LAPIC one-shot (TSC-deadline or TMICT; reliable
    // under KVM, where the HPET one-shot IRQ isn't promptly delivered).
    // Unconditional — must run even before the HPET pump's STATE.initialised
    // is set.
    crate::x86_64::apic::arm_hrtimer_event(deadline_cycles);
    // Secondary: HPET broadcast only when [`update_broadcast`] found a CPU
    // that cannot rely on its own LAPIC. Preserving an always-on HPET
    // duplicate after a one-shot ARAT LAPIC passed merely delivers the same
    // deadline twice, from CPU0. Checked again under the lock.
    if !STATE.initialised.load(Ordering::Acquire) || !USE_HPET_FALLBACK.load(Ordering::Acquire) {
        return;
    }
    // One comparator serves every CPU: arm it for the earliest event of
    // any base, never a later local one that would hide an earlier remote.
    broadcast_program(deadline_cycles);
}

/// Program comparator 0. Caller holds [`BROADCAST_LOCK`].
fn arm_hpet(deadline_cycles: u64) {
    let gsi = STATE.gsi.load(Ordering::Relaxed);
    let fsb = STATE.fsb.load(Ordering::Relaxed);
    let msi_addr = STATE.msi_addr.load(Ordering::Relaxed);
    let msi_data = STATE.msi_data.load(Ordering::Relaxed);
    let mut target = deadline_cycles_to_hpet_target(deadline_cycles);
    // Linux `clockevents_program_event` → `clockevents_program_min_delta`:
    // when the device reports -ETIME (the counter reached the comparator
    // before it was armed — on real HPETs every MMIO access costs about a
    // microsecond, and a match only fires on equality), re-arm at the
    // minimum delta from now, growing it until the arm holds. Without this a
    // near or past deadline left the comparator behind the counter and the
    // broadcast silent until some later arm.
    let mut delta = narf_time::hpet::MIN_PROG_TICKS;
    for _ in 0..10 {
        // SAFETY: init owns comparator 0 and installed this vector's handler
        // before publishing either the FSB-MSI or IOAPIC route.
        let armed = unsafe {
            if fsb {
                narf_time::hpet::arm_oneshot_msi_checked(0, msi_addr, msi_data, target)
            } else {
                narf_time::hpet::arm_oneshot_checked(0, gsi, target)
            }
        };
        match armed {
            Err(narf_time::hpet::ArmError::Expired) => {
                target = narf_time::hpet::read_counter().wrapping_add(delta);
                delta = delta.saturating_mul(2);
            }
            _ => return,
        }
    }
}

/// Synchronous IRQ handler installed against our IDT vector. An interrupt
/// while the broadcast is off, or on a level line with comparator 0's status
/// clear, is another device's: `IrqStatus::None` lets the
/// unhandled-interrupt detector see it (Linux `hpet_interrupt` for
/// `HPET_SHARED_IRQ`). An event is not lost when another
/// CPU reprograms the comparator, clearing the status, before the interrupt
/// is taken: [`broadcast_program`] picks the earliest event of every CPU.
fn pump_irq() -> crate::IrqStatus {
    if !STATE.initialised.load(Ordering::Acquire) || !USE_HPET_FALLBACK.load(Ordering::Acquire) {
        return crate::IrqStatus::None;
    }
    let level = !STATE.fsb.load(Ordering::Acquire)
        && narf_time::hpet::gsi_is_level(STATE.gsi.load(Ordering::Acquire));
    if level && !narf_time::hpet::status_pending(0) {
        return crate::IrqStatus::None;
    }
    // Clear the HPET status latch + comparator enable. The wheel
    // walk may immediately re-arm; arm_oneshot writes a fresh
    // enable bit, so disarming first is safe. An event another CPU programs
    // just before this is chosen again below.
    {
        let _g = BROADCAST_LOCK.lock();
        broadcast_shutdown();
    }
    // Broadcast expiry: every CPU's due hard timers run here (their
    // callbacks wake by reference and never free); due soft timers are raised
    // on their own CPU. O(1) stack.
    // The callbacks may queue timers, whose arming takes the lock.
    let _ = narf_time::hrtimer::hrtimer_run_all_bases();
    broadcast_program(u64::MAX);
    crate::IrqStatus::Handled
}

/// Bring the HPET back after a sleep that reset it (S3, or a restored
/// hibernation image): `hpet_resume_counter`, then the clock events on its
/// comparators, the periodic tick where the HPET is the primary, and the
/// broadcast (`tick_resume_broadcast`). Runs on the only CPU with
/// interrupts off, after interrupt remapping, the IOAPIC routes and the
/// clock are back.
pub fn resume() {
    // SAFETY: the syscore phase of a resume: one CPU, interrupts off.
    if unsafe { narf_time::hpet::resume() }.is_err() {
        return;
    }
    super::hpet_clockevent::resume();
    broadcast_program(u64::MAX);
}

/// `tick_suspend_local`: stop this CPU's clock event for the time it is
/// suspended to idle. Give the result to [`tick_resume_local`]. Until then a
/// timer that another CPU queues here sends no interrupt ([`kick_hrtimer`]).
///
/// # Safety
/// `init_bsp` or `init_ap` ran, and interrupts are off on this CPU up to
/// [`tick_resume_local`] but for the handlers that end a halt.
pub unsafe fn tick_suspend_local() -> super::apic::SuspendedTick {
    tick_suspended_here().store(true, Ordering::SeqCst);
    // SAFETY: the caller's contract.
    unsafe { super::apic::tick_suspend_local() }
}

/// `tick_resume_local`: this CPU's clock event runs again and looks for due
/// timers at once (`hrtimers_resume_local`).
///
/// # Safety
/// The CPU that `tick` is from, with interrupts still off.
pub unsafe fn tick_resume_local(tick: super::apic::SuspendedTick) {
    // Before the timer is started: its interrupt then finds what was queued
    // here without a kick.
    tick_suspended_here().store(false, Ordering::SeqCst);
    // SAFETY: the caller's contract.
    unsafe { super::apic::tick_resume_local(tick) };
}

/// `tick_suspend_broadcast`: stop the clock events that serve all CPUs, while
/// CLOCK_MONOTONIC stands still. An event that is due by then would never
/// expire, as its time does not come, and so raise its interrupt for ever. By
/// the CPU that stops the clock.
pub fn tick_suspend_broadcast() {
    super::hpet_clockevent::suspend();
    let _g = BROADCAST_LOCK.lock();
    BROADCAST_SUSPENDED.store(true, Ordering::Release);
    if STATE.initialised.load(Ordering::Acquire) && USE_HPET_FALLBACK.load(Ordering::Acquire) {
        broadcast_shutdown();
    }
}

/// `tick_resume_broadcast`: the clock runs again. Each of its clock events is
/// programmed for its next event.
pub fn tick_resume_broadcast() {
    {
        let _g = BROADCAST_LOCK.lock();
        BROADCAST_SUSPENDED.store(false, Ordering::Release);
    }
    broadcast_program(u64::MAX);
    super::hpet_clockevent::resume();
}

/// The CPUs between [`tick_suspend_local`] and [`tick_resume_local`].
static TICK_SUSPENDED: [AtomicBool; narf_lib::percpu::MAX_CPUS] =
    [const { AtomicBool::new(false) }; narf_lib::percpu::MAX_CPUS];

fn tick_suspended_here() -> &'static AtomicBool {
    &TICK_SUSPENDED[narf_lib::percpu::current_cpu().min(narf_lib::percpu::MAX_CPUS - 1)]
}

/// `trigger_dyntick_cpu`: have `cpu` program its clock event for a timer that
/// was queued there, or for a clock that was set. Not while its tick is
/// suspended: it looks at its timers when that resumes, and the interrupt would
/// only end its sleep.
pub fn kick_hrtimer(cpu: u32) {
    let suspended = TICK_SUSPENDED
        .get(cpu as usize)
        .is_some_and(|suspended| suspended.load(Ordering::SeqCst));
    if !suspended {
        super::apic::send_fixed_ipi_cpu(cpu as usize, crate::VECTOR_RESCHED);
    }
}

/// Initialise the timer pump. Must be called once at boot after:
///   - `narf_time::hpet::init` succeeded.
///   - `narf_interrupts::x86_64::init_bsp` ran (x2APIC + IDT live).
///   - ACPI MADT walk populated `narf_acpi::ioapic` and
///     `narf_acpi::apic_id_at`.
///
/// On success, installs the hrtimer clockevent programmer so future
/// `SleepUntil` registrations program HPET automatically.
pub fn init() -> Result<(), TimerPumpInitError> {
    if STATE
        .initialised
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return Err(TimerPumpInitError::AlreadyInitialised);
    }

    // Roll-back closure: clear `initialised` so a follow-up call
    // can retry. We can't `?` because the manual rollback path is
    // load-bearing.
    let bail = |err: TimerPumpInitError| -> TimerPumpInitError {
        STATE.initialised.store(false, Ordering::Release);
        err
    };

    if !narf_time::hpet::is_present() {
        return Err(bail(TimerPumpInitError::HpetMissing));
    }
    if narf_time::hpet::num_comparators() == 0 {
        return Err(bail(TimerPumpInitError::NoComparators));
    }

    let dest_apic = match narf_acpi::apic_id_of_cpu(0) {
        Some(id) if id <= crate::msi_max_apic_id() => id,
        _ => return Err(bail(TimerPumpInitError::NoLocalApic)),
    };

    // An HPET no remapping unit covers takes the IOAPIC path instead.
    let fsb = narf_time::hpet::comparator_supports_fsb(0)
        && super::remap::covers(super::remap::IrSource::Hpet(0));
    let route_cap = narf_time::hpet::timer_route_cap(0);
    let gsi = if fsb {
        0 // unused: MSI must not claim or alter an IOAPIC route
    } else {
        match pick_gsi(route_cap, 16) {
            Some(g) => g,
            None => {
                use core::fmt::Write as _;
                let _ = writeln!(
                    narf_console::Writer,
                    "  timer_pump: HPET timer 0 route_cap = {:#010x} \
                 (no usable GSI found)",
                    route_cap,
                );
                return Err(bail(TimerPumpInitError::NoSafeGsi));
            }
        }
    };

    let vector = match crate::vector::alloc() {
        Ok(v) => v,
        Err(_) => return Err(bail(TimerPumpInitError::NoVector)),
    };
    // A calibration user may have programmed comparator 0 since HPET takeover.
    // Quiesce it before publishing a new route and enabling delivery.
    // SAFETY: boot owns comparator 0; no timer-pump arm callback exists yet.
    unsafe {
        let _ = narf_time::hpet::disarm(0);
    }
    crate::install_handler_named(vector, "hpet-timer", 0, |_| pump_irq());
    // IRQF_TIMER: the timers of a CPU without a working one of its own, which
    // the suspend waits on too.
    crate::wake::set_no_suspend(vector, true);

    if fsb {
        match super::remap::compose_msi(super::remap::IrSource::Hpet(0), 0, 1, dest_apic, vector) {
            Ok((addr, data)) => {
                STATE.msi_addr.store(addr as u32, Ordering::Release);
                STATE.msi_data.store(data, Ordering::Release);
            }
            Err(_) => {
                crate::dispatch::remove_handler(vector, "hpet-timer", 0);
                let _ = crate::vector::free(vector);
                return Err(bail(TimerPumpInitError::MsiRemapFailed));
            }
        }
    } else {
        // Masked until `update_broadcast` below finds the broadcast in use.
        // SAFETY: vector freshly allocated, handler installed above.
        let routed = unsafe {
            ioapic::route_gsi_to_vector(
                gsi as u32,
                vector,
                dest_apic,
                route_flags(gsi) | ioapic::MASKED,
            )
        };
        if !routed {
            crate::dispatch::remove_handler(vector, "hpet-timer", 0);
            let _ = crate::vector::free(vector);
            return Err(bail(TimerPumpInitError::IoapicRoutingFailed));
        }
    }

    STATE.vector.store(vector, Ordering::Release);
    STATE.gsi.store(gsi, Ordering::Release);
    STATE.dest_apic.store(dest_apic, Ordering::Release);
    STATE.fsb.store(fsb, Ordering::Release);

    // Linux-style per-CPU clockevents: once the boot probe selected a one-shot
    // LAPIC (TSC-deadline or TMICT) whose timer keeps running in idle (ARAT),
    // every CPU programs its own events and HPET takes no interrupts. Retain
    // the HPET broadcast for a failed LAPIC probe, an HPET primary, the
    // uncalibrated periodic InitialCount mode (it cannot fire at an arbitrary
    // deadline), or a LAPIC that stops in deep C-states (no ARAT).
    let broadcast = update_broadcast();
    {
        use core::fmt::Write as _;
        if broadcast {
            let _ = writeln!(
                narf_console::Writer,
                "  timer_pump: HPET comparator 0 via {} vector {vector} apic {dest_apic} \
                 broadcasts every CPU's events",
                if fsb { "MSI" } else { "IOAPIC" },
            );
        } else {
            let _ = writeln!(
                narf_console::Writer,
                "  timer_pump: per-CPU LAPIC {} clockevents (ARAT); HPET broadcast idle",
                crate::x86_64::apic::local_timer_mode(narf_lib::percpu::current_cpu()).name(),
            );
        }
    }

    // Install the wheel callback last — it's the gate that lets
    // future `register` calls actually program HPET. Anything
    // installed before this point would race against an
    // unconfigured pump.
    narf_time::hrtimer::set_arm_callback(wheel_arm);

    // Timers queued before init: arm now so they don't sit untriggered.
    if let Some(d) = narf_time::hrtimer::next_event_cycles_local() {
        wheel_arm(d);
    }
    Ok(())
}

/// `true` once [`init`] has completed successfully.
#[inline]
pub fn is_initialised() -> bool {
    STATE.initialised.load(Ordering::Acquire)
}

/// Diagnostic: `true` when wheel deadlines are duplicated onto the HPET
/// broadcast because no one-shot LAPIC primary was selected or the LAPIC
/// timer stops in idle (no ARAT). `false` on ARAT CPUs whose LAPIC runs
/// TSC-deadline or TMICT one-shot: every CPU then expires its own timers.
pub fn uses_hpet_fallback() -> bool {
    USE_HPET_FALLBACK.load(Ordering::Acquire)
}

/// The GSI comparator 0 drives, `None` when it delivers an MSI.
#[doc(hidden)]
pub fn __gsi_for_test() -> Option<u8> {
    (!STATE.fsb.load(Ordering::Acquire)).then(|| STATE.gsi.load(Ordering::Acquire))
}

/// Move comparator 0 to `gsi`, one of its route capabilities, with the pin
/// masked: a test's way to the pin that a PC without PCI interrupt pins for
/// the HPET uses. The broadcast must be off. Returns whether it was routed.
#[doc(hidden)]
pub fn __route_for_test(gsi: u8) -> bool {
    let _g = BROADCAST_LOCK.lock();
    let usable = narf_time::hpet::timer_route_cap(0) & (1 << gsi) != 0;
    if !usable
        || USE_HPET_FALLBACK.load(Ordering::Acquire)
        || STATE.fsb.load(Ordering::Acquire)
        || !STATE.initialised.load(Ordering::Acquire)
    {
        return false;
    }
    set_line_masked(true);
    // SAFETY: init installed the vector's handler; the pin stays masked.
    let routed = unsafe {
        ioapic::route_gsi_to_vector(
            u32::from(gsi),
            STATE.vector.load(Ordering::Acquire),
            STATE.dest_apic.load(Ordering::Acquire),
            route_flags(gsi) | ioapic::MASKED,
        )
    };
    if routed {
        STATE.gsi.store(gsi, Ordering::Release);
    }
    routed
}

/// Switch the broadcast as [`update_broadcast`] would, whatever the primary
/// clockevent needs. Returns the previous setting for the test to restore.
#[doc(hidden)]
pub fn __set_broadcast_for_test(broadcast: bool) -> bool {
    let was = set_broadcast(broadcast);
    if broadcast {
        broadcast_program(u64::MAX);
    }
    was
}

#[doc(hidden)]
pub fn __vector_for_test() -> u8 {
    STATE.vector.load(Ordering::Acquire)
}
