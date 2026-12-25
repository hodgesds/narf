// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Periodic tick-source abstraction.
//!
//! Currently the kernel hardcodes the LAPIC timer as its only
//! periodic IRQ source. On hardware where the LAPIC timer is broken
//! (Phoenix HawkPoint1 / certain Renoir SKUs: LVT_TIMER programs
//! correctly per readback, but IRQs at the timer vector never reach
//! the trap handler), the kernel wedges: `fire_due` never runs, the
//! timer wheel never wakes, every kernel async task that uses
//! `sleep_cycles` parks indefinitely after one poll.
//!
//! This module decouples "wheel needs a periodic tick" from "LAPIC
//! timer is the only way to get one." Backends (LAPIC, HPET periodic
//! mode, eventually PIT / ACPI PM Timer) implement the [`ClockEvent`]
//! trait and call [`register`] at boot. [`select_primary`] picks the
//! first working backend (Phase 2 adds verification); the selected
//! backend's vector is published via [`TICK_VECTOR`] so the trap
//! dispatcher knows which IRQ counts as "tick" and invokes
//! [`on_tick`] to advance the wheel.
//!
//! Linux's equivalent infrastructure is `kernel/time/clockevents.c` +
//! `tick_broadcast.c` (per-CPU clockevents + broadcast for CPUs whose
//! local timer stops in deep C-states). Phase 6 of the bring-up plan
//! lands per-CPU + broadcast on top of this trait.

use core::sync::atomic::{AtomicU64, AtomicU8, AtomicUsize, Ordering};

use narf_lib::sync::IrqSafeSpinLock;

/// Whether a clockevent device fires once per CPU (LAPIC) or
/// globally (HPET, PIT, ACPI PM Timer). Drives the tick-broadcast
/// machinery: per-CPU devices auto-tick their own CPU; shared
/// devices iterate the broadcast mask and IPI listed CPUs.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ClockEventKind {
    /// One instance per CPU; each CPU's own local timer fires its
    /// own IRQ. Selected device is implicitly "for this CPU" only.
    /// LAPIC timer is the canonical example.
    PerCpu,
    /// One physical device; can only generate one tick stream at
    /// a time. Used as a tick-broadcast source — when a CPU's
    /// per-CPU clockevent is broken or stops in deep C-states,
    /// register that CPU into the broadcast mask and the shared
    /// device IPIs it on every tick. HPET / PIT / ACPI PM-Timer
    /// are the canonical examples.
    Shared,
}

/// A periodic tick source. The kernel arms one of these at boot
/// to drive the timer wheel + scheduler preemption.
pub trait ClockEvent: Sync + Send {
    /// Human-readable name (`"lapic"`, `"hpet"`, ...). Surfaced
    /// on the FB status panel + boot log.
    fn name(&self) -> &'static str;

    /// True iff the device is present + this CPU can arm it.
    /// Called once per backend before arming; cheap (no MMIO
    /// writes, only capability probes).
    fn supported(&self) -> bool;

    /// Arm to fire `hz` Hz, delivering IRQs to IDT vector
    /// `vector`. The backend programs its own IRQ routing
    /// (LAPIC LVT_TIMER, HPET TN_CONF + IOAPIC route, etc.).
    ///
    /// # Safety
    /// CPL=0, exclusive access to the backend's MMIO/MSRs for
    /// the duration of the call.
    unsafe fn arm_periodic(&self, hz: u32, vector: u8) -> Result<(), ClockEventError>;

    /// Disarm (mask the LVT entry / disable the comparator /
    /// stop the divider, depending on backend).
    ///
    /// # Safety
    /// Same as `arm_periodic`.
    unsafe fn disarm(&self);

    /// Monotonic count of ticks observed by the backend's ISR.
    /// Used by `probe_fires` to verify the device is actually
    /// delivering. Surfaced on the panel as the per-source
    /// liveness signal.
    fn tick_count(&self) -> u64;

    /// Coarsest-grained period this device can produce, in
    /// nanoseconds. Lower-resolution backends (PIT at 18.2 Hz =
    /// 54.9 ms) are deprioritised by `select_primary` against
    /// higher-resolution ones (LAPIC at <1 µs).
    fn resolution_ns(&self) -> u64;

    /// Per-CPU or shared. Drives the tick-broadcast machinery.
    /// Default `Shared` — most non-LAPIC tick sources are global.
    fn kind(&self) -> ClockEventKind {
        ClockEventKind::Shared
    }

    /// Whether this CPU's device can stop its periodic tick and program
    /// one-shot events for idle (Linux `CLOCK_EVT_FEAT_ONESHOT`, the
    /// precondition for NOHZ idle). A periodic-only device keeps ticking
    /// through idle.
    fn can_stop_idle_tick(&self) -> bool {
        false
    }

    /// Replace the local idle budget deadline and stop/restart the periodic
    /// tick. Returns false when this device cannot provide tickless idle.
    /// Implementations preserve IRQ state and retain independent wheel events.
    fn set_idle_tick(&self, _stop_tick: bool, _budget_deadline: Option<u64>) -> bool {
        false
    }
}

static LOCAL: [narf_lib::sync::OnceLock<&'static dyn ClockEvent>; narf_lib::percpu::MAX_CPUS] =
    [const { narf_lib::sync::OnceLock::new() }; narf_lib::percpu::MAX_CPUS];

/// Publish this CPU's clockevent during local timer initialization.
pub fn register_local(dev: &'static dyn ClockEvent) {
    let cpu = narf_lib::percpu::current_cpu();
    if let Some(slot) = LOCAL.get(cpu) {
        let _ = slot.set(dev);
    }
}

/// What a CPU remembers of its idle calls (`struct tick_sched`). Only the CPU
/// itself writes its entry.
#[repr(align(64))]
struct TickSched {
    last_tick: AtomicU64,
    idle_calls: AtomicU64,
    idle_sleeps: AtomicU64,
    idle_entrytime: AtomicU64,
    idle_waketime: AtomicU64,
    last_jiffies: AtomicU64,
    next_timer: AtomicU64,
    idle_expires: AtomicU64,
}

static TICK_SCHED: [TickSched; narf_lib::percpu::MAX_CPUS] = [const {
    TickSched {
        last_tick: AtomicU64::new(0),
        idle_calls: AtomicU64::new(0),
        idle_sleeps: AtomicU64::new(0),
        idle_entrytime: AtomicU64::new(0),
        idle_waketime: AtomicU64::new(0),
        last_jiffies: AtomicU64::new(0),
        next_timer: AtomicU64::new(0),
        idle_expires: AtomicU64::new(0),
    }
}; narf_lib::percpu::MAX_CPUS];

/// The fields of a CPU's `struct tick_sched` that `/proc/timer_list` prints.
/// Times are CLOCK_MONOTONIC in ns, [`crate::hrtimer::KTIME_MAX`] for never.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TickSchedStats {
    /// The tick can stop while the CPU is idle.
    pub nohz: bool,
    /// When the tick would have come next as it was last stopped.
    pub last_tick: u64,
    pub tick_stopped: bool,
    pub idle_calls: u64,
    /// Idle calls with the tick stopped.
    pub idle_sleeps: u64,
    pub idle_entrytime: u64,
    /// When the CPU last left an idle call whose tick was stopped.
    pub idle_waketime: u64,
    /// The jiffies of the last idle call.
    pub last_jiffies: u64,
    /// The next timer as of the last idle call.
    pub next_timer: u64,
    /// The next timer as of the last idle call with the tick stopped.
    pub idle_expires: u64,
}

/// The tick state of `cpu`.
pub fn tick_sched_stats(cpu: usize) -> TickSchedStats {
    let Some(ts) = TICK_SCHED.get(cpu) else {
        return TickSchedStats::default();
    };
    let oneshot = LOCAL
        .get(cpu)
        .and_then(|slot| slot.get())
        .is_some_and(|dev| dev.can_stop_idle_tick());
    TickSchedStats {
        nohz: oneshot && crate::nohz_idle_enabled(),
        last_tick: ts.last_tick.load(Ordering::Relaxed),
        tick_stopped: !crate::periodic_tick_wanted(cpu),
        idle_calls: ts.idle_calls.load(Ordering::Relaxed),
        idle_sleeps: ts.idle_sleeps.load(Ordering::Relaxed),
        idle_entrytime: ts.idle_entrytime.load(Ordering::Relaxed),
        idle_waketime: ts.idle_waketime.load(Ordering::Relaxed),
        last_jiffies: ts.last_jiffies.load(Ordering::Relaxed),
        next_timer: ts.next_timer.load(Ordering::Relaxed),
        idle_expires: ts.idle_expires.load(Ordering::Relaxed),
    }
}

/// A clockevent stops the tick of `cpu`, which would have come at `expires`,
/// monotonic ns (`tick_nohz_stop_tick`: "ts->last_tick = ...").
pub fn note_last_tick(cpu: usize, expires: u64) {
    if let Some(ts) = TICK_SCHED.get(cpu) {
        ts.last_tick.store(expires, Ordering::Relaxed);
    }
}

/// `tick_nohz_idle_enter` and `tick_nohz_idle_stop_tick`'s bookkeeping, once
/// the tick of this CPU, `cpu`, has stopped or goes on.
fn note_idle_call(cpu: usize) {
    let Some(ts) = TICK_SCHED.get(cpu) else {
        return;
    };
    let count = |counter: &AtomicU64| {
        counter.store(
            counter.load(Ordering::Relaxed).wrapping_add(1),
            Ordering::Relaxed,
        );
    };
    let next = crate::hrtimer::next_event_ns_of(cpu)
        .unwrap_or(crate::hrtimer::KTIME_MAX)
        .min(crate::timer::next_timer_event_ns_local());
    count(&ts.idle_calls);
    ts.idle_entrytime
        .store(crate::monotonic_ns(), Ordering::Relaxed);
    ts.last_jiffies
        .store(crate::timer::jiffies(), Ordering::Relaxed);
    ts.next_timer.store(next, Ordering::Relaxed);
    if !crate::periodic_tick_wanted(cpu) {
        count(&ts.idle_sleeps);
        ts.idle_expires.store(next, Ordering::Relaxed);
    }
}

/// Prepare the current CPU's clockevent for idle. Unsupported backends retain
/// their periodic tick. `budget_deadline` replaces the task execution deadline.
pub fn set_idle_tick(stop_tick: bool, budget_deadline: Option<u64>) -> bool {
    let supported = program_idle_tick(stop_tick, budget_deadline);
    note_idle_call(narf_lib::percpu::current_cpu());
    supported
}

fn program_idle_tick(stop_tick: bool, budget_deadline: Option<u64>) -> bool {
    let cpu = narf_lib::percpu::current_cpu();
    let dev = LOCAL.get(cpu).and_then(|slot| slot.get());
    // NOHZ idle only on a device that can stop its tick and program the
    // next event (Linux `tick_nohz_stop_tick` needs a oneshot clockevent).
    // A periodic-only tick keeps running through idle, and so does this
    // CPU's share of the global timers: it must stay active in the timer
    // migration hierarchy, or no CPU would be told to expire them.
    let stop =
        stop_tick && crate::nohz_idle_enabled() && dev.is_some_and(|dev| dev.can_stop_idle_tick());
    // Timer migration: a CPU entering tickless idle hands its global timers
    // to the active CPUs before its next event is computed.
    if stop {
        crate::timer_migration::tmigr_cpu_deactivate();
    } else {
        crate::timer_migration::tmigr_cpu_activate();
    }
    dev.is_some_and(|dev| dev.set_idle_tick(stop, budget_deadline))
}

/// Restore preemption before entering a runnable task, including nested polls.
pub fn restart_local_tick() {
    let cpu = narf_lib::percpu::current_cpu();
    crate::timer_migration::tmigr_cpu_activate();
    if !crate::periodic_tick_wanted(cpu) {
        if let Some(ts) = TICK_SCHED.get(cpu) {
            ts.idle_waketime
                .store(crate::monotonic_ns(), Ordering::Relaxed);
        }
        program_idle_tick(false, None);
    }
}

/// Why arming failed.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ClockEventError {
    /// Backend reported `supported() == false`.
    NotSupported,
    /// Requested frequency too high / too low for this backend.
    InvalidFrequency,
    /// MMIO / MSR write didn't take effect (BIOS lock, partial
    /// hardware init, etc.).
    HardwareError,
    /// Backend needs an IRQ vector but vector::alloc / IOAPIC
    /// route failed.
    NoFreeIrq,
}

/// Max simultaneously-registered backends. Today we have at
/// most LAPIC + HPET; PIT + ACPI-PM bring this to 4. Bump if
/// more land.
const MAX_BACKENDS: usize = 4;

/// Registry of all registered backends. Sized fixed-array so we
/// don't need heap allocation at boot.
static REGISTRY: IrqSafeSpinLock<[Option<&'static dyn ClockEvent>; MAX_BACKENDS]> =
    IrqSafeSpinLock::new([const { None }; MAX_BACKENDS]);

/// 1-based index into REGISTRY of the selected primary backend
/// (`0` = none selected). 1-based so the all-zero default is
/// "no selection yet."
static PRIMARY_IDX: AtomicUsize = AtomicUsize::new(0);

/// IDT vector the primary backend is programmed to deliver on.
/// 0 = no primary selected. The trap dispatcher checks this:
/// any frame.vector == TICK_VECTOR calls into [`on_tick`].
pub static TICK_VECTOR: AtomicU8 = AtomicU8::new(0);

/// Register a backend. Idempotent on the same pointer (no-op if
/// already present). Panics if MAX_BACKENDS is exceeded — that's
/// a build-config bug, not a runtime error.
pub fn register(dev: &'static dyn ClockEvent) {
    let mut slots = REGISTRY.lock();
    // Dedup by name to avoid double-registration on test reruns.
    for existing in slots.iter().flatten() {
        if existing.name() == dev.name() {
            return;
        }
    }
    for slot in slots.iter_mut() {
        if slot.is_none() {
            *slot = Some(dev);
            return;
        }
    }
    panic!(
        "clockevent::register: MAX_BACKENDS={} exceeded; bump and rebuild",
        MAX_BACKENDS
    );
}

/// Pick a working backend and arm it. Iterates registered
/// backends in registration order, calls `arm_periodic`, and
/// (in Phase 2) verifies it actually delivers ticks before
/// committing. Phase 1: picks the first `supported()` backend
/// whose arm succeeds, without verification.
///
/// On success: publishes TICK_VECTOR + PRIMARY_IDX, returns
/// the selected device. On failure (no backend worked): returns
/// None and leaves the kernel without a periodic tick — the
/// trap-handler fail-safe (`fire_due` on every IRQ) is the
/// fallback in that case.
pub fn select_primary(hz: u32, vector: u8) -> Option<&'static dyn ClockEvent> {
    use core::fmt::Write as _;
    let snapshot: [Option<&'static dyn ClockEvent>; MAX_BACKENDS] = *REGISTRY.lock();
    for (idx, slot) in snapshot.iter().enumerate() {
        let Some(dev) = slot else {
            continue;
        };
        if !dev.supported() {
            let _ = writeln!(
                narf_console::Writer,
                "  clockevent: '{}' unsupported (skipped)",
                dev.name()
            );
            continue;
        }
        // SAFETY: select_primary runs once at boot from BSP; no
        // other agent is touching backend MMIO.
        // SAFETY: Valid memory or trusted environment
        let arm_res = unsafe { dev.arm_periodic(hz, vector) };
        if let Err(e) = arm_res {
            let _ = writeln!(
                narf_console::Writer,
                "  clockevent: '{}' arm_periodic failed: {:?}",
                dev.name(),
                e
            );
            continue;
        }
        let baseline = dev.tick_count();
        if !probe_fires(*dev) {
            let after = dev.tick_count();
            let _ = writeln!(
                narf_console::Writer,
                "  clockevent: '{}' armed but probe fired 0 ticks (was {}, now {}) — IRQ not delivered",
                dev.name(),
                baseline,
                after
            );
            // SAFETY: same.
            unsafe {
                dev.disarm();
            }
            continue;
        }
        PRIMARY_IDX.store(idx + 1, Ordering::Release);
        TICK_VECTOR.store(vector, Ordering::Release);
        if dev.kind() != ClockEventKind::PerCpu {
            // A shared device ticks one CPU; the others would halt with
            // nothing to wake them but IPIs.
            crate::set_tick_reliable(false);
        }
        return Some(*dev);
    }
    // No tick at all: a halted CPU would wait for an unrelated interrupt.
    crate::set_tick_reliable(false);
    None
}

/// Return the currently-selected primary backend, if any.
pub fn primary() -> Option<&'static dyn ClockEvent> {
    let idx = PRIMARY_IDX.load(Ordering::Acquire);
    if idx == 0 {
        return None;
    }
    REGISTRY.lock()[idx - 1]
}

/// Central tick handler invoked from the trap dispatcher when an
/// IRQ matching [`TICK_VECTOR`] fires. Advances the timer wheel
/// — the backend's own ISR already incremented its `tick_count`.
///
/// For a `Shared` clockevent, also drives the broadcast machinery:
/// iterates [`BROADCAST_MASK`] and invokes the broadcast sender
/// hook (installed via [`set_broadcast_sender`]) to deliver an
/// IPI at [`TICK_VECTOR`] to each registered CPU. This is how
/// CPUs whose per-CPU LAPIC timer is broken (or stopped in deep
/// C-states) still get scheduler / wheel ticks.
///
/// The NTP discipline step does not run here: only the HPET clockevent
/// calls this, so it runs from its own timer ([`crate::ntp::start_second_timer`])
/// on every machine.
///
/// Called with IF=0 (trap context) and the backend's per-vector
/// dispatch lock NOT held; safe to call from any IRQ handler.
#[inline]
pub fn on_tick() {
    // A shared (global) clockevent has no per-CPU deadline, so its tick is
    // the broadcast expiry for every CPU's hrtimer base (Linux
    // `tick_handle_periodic_broadcast`). Only bases with a due event are
    // locked; expiry callbacks never free or allocate.
    let _ = crate::hrtimer::hrtimer_run_all_bases();
    // Broadcast to CPUs in BROADCAST_MASK if a sender's installed.
    // No-op until SMP wires `set_broadcast_sender` + per-CPU
    // registration. Single-CPU NARF: mask is always 0, no-op.
    let mask = BROADCAST_MASK.load(Ordering::Acquire);
    if !mask.is_empty() {
        let sender = BROADCAST_SENDER.load(Ordering::Acquire);
        if sender != 0 {
            let vector = TICK_VECTOR.load(Ordering::Acquire);
            // SAFETY: sender was installed via set_broadcast_sender
            // which takes a real `BroadcastSender` (fn-pointer
            // typed). The transmute reverses that.
            // SAFETY: Valid memory or trusted environment
            let f: BroadcastSender = unsafe { core::mem::transmute(sender) };
            f(&mask, vector);
        }
    }
}

/// Function signature for the broadcast IPI sender. Takes the
/// target CPUs and the vector to deliver. Backend-specific
/// implementation: on x86_64 x2APIC, iterates set CPUs, composes
/// an ICR for each, writes APIC_ICR_MSR.
pub type BroadcastSender = fn(cpus: &narf_lib::cpumask::CpuMask, vector: u8);

/// Storage for the broadcast IPI sender's fn-pointer-as-usize.
/// 0 = not installed. Set via [`set_broadcast_sender`] from the
/// platform init code that has access to APIC ICR writes.
static BROADCAST_SENDER: AtomicUsize = AtomicUsize::new(0);

/// CPUs that depend on tick broadcast (their own per-CPU
/// clockevent is unreliable or unselected). Each member receives an
/// IPI at [`TICK_VECTOR`] on every shared-clockevent tick. Linux's
/// `tick_broadcast_mask`; sized for every CPU id up to `MAX_CPUS`.
pub static BROADCAST_MASK: narf_lib::cpumask::AtomicCpuMask =
    narf_lib::cpumask::AtomicCpuMask::new();

/// Install the per-arch broadcast IPI sender. Called once at
/// boot from the arch-specific init path (currently
/// `narf_interrupts::x86_64::apic::init_bsp`'s tail when x2APIC
/// is up).
pub fn set_broadcast_sender(f: BroadcastSender) {
    BROADCAST_SENDER.store(f as usize, Ordering::Release);
}

/// Register CPU `n` as needing tick broadcast. Idempotent.
/// Future: called by per-CPU init when its local clockevent's
/// probe fails OR when it enters a sleep state that stops its
/// LAPIC timer.
pub fn broadcast_register(cpu: u32) {
    BROADCAST_MASK.set(cpu as usize, Ordering::Release);
}

/// Unregister CPU `n` from broadcast. Called when its local
/// clockevent is restored / re-armed.
pub fn broadcast_unregister(cpu: u32) {
    BROADCAST_MASK.clear(cpu as usize, Ordering::Release);
}

/// Verification probe. Arms the device, spins ~50 ms via TSC,
/// returns true iff the device's `tick_count` grew. Distinguishes
/// "arm_periodic returned Ok but IRQs aren't actually delivered"
/// (Phoenix HawkPoint1 LAPIC case) from "arm worked and ticks
/// arrive."
///
/// The probe runs with IRQs ENABLED — that's the whole point.
/// `arm_periodic` must have already programmed the device, and
/// the caller (boot path) is expected to call this AFTER
/// `enable_interrupts`. If the probe is called before IF is set,
/// no ticks deliver and the device fails the probe even when
/// it's actually working — caller is responsible for ordering.
///
/// 50 ms at the target 100 Hz tick rate = 5 ticks expected. We
/// require at least 1 tick to call it a pass — generous enough
/// for slower probes / lower-Hz arms.
fn probe_fires(dev: &dyn ClockEvent) -> bool {
    let baseline = dev.tick_count();
    // 50 ms TSC busy-wait. cpns may be uncalibrated at this point
    // in boot — use a conservative cycle count that gives at
    // least 25 ms on any plausible CPU (≥2 GHz worst case;
    // slower CPUs wait longer, which is also fine for a probe).
    let probe_cycles = crate::wall::ns_to_cycles(50_000_000);
    let start = crate::now_cycles();
    while crate::now_cycles().wrapping_sub(start) < probe_cycles {
        core::hint::spin_loop();
        if dev.tick_count() > baseline {
            return true;
        }
    }
    dev.tick_count() > baseline
}

#[doc(hidden)]
pub fn __reset_for_test() {
    let mut slots = REGISTRY.lock();
    for slot in slots.iter_mut() {
        *slot = None;
    }
    PRIMARY_IDX.store(0, Ordering::Release);
    TICK_VECTOR.store(0, Ordering::Release);
}

// ── NOHZ idle wake deadline (#675) ───────────────────────────────

/// Decide the deadline a tickless idle CPU programs: the earliest
/// of the next timer event and the idle budget, but never in the
/// past and never so far out that a dropped tick could strand a
/// sleeper past `max_sleep_ns`. `None` means do not stop the tick
/// (no future deadline to wake for, or the deadline already
/// passed) — the conservative side of the #675 phantom-time
/// trade: wake early rather than strand work.
pub fn nohz_wake_deadline(
    now_ns: u64,
    next_timer_ns: Option<u64>,
    budget_deadline_ns: Option<u64>,
    max_sleep_ns: u64,
) -> Option<u64> {
    let earliest = match (next_timer_ns, budget_deadline_ns) {
        (Some(a), Some(b)) => a.min(b),
        (Some(a), None) => a,
        (None, Some(b)) => b,
        (None, None) => return None,
    };
    if earliest <= now_ns || max_sleep_ns == 0 {
        return None;
    }
    Some(earliest.min(now_ns.saturating_add(max_sleep_ns)))
}

#[cfg(test)]
mod nohz_wake_deadline_tests {
    use super::*;

    #[test]
    fn wake_deadline_decision() {
        // Earliest of timer/budget wins.
        assert_eq!(
            nohz_wake_deadline(100, Some(500), Some(300), 10_000),
            Some(300)
        );
        // Max sleep caps a far-out timer.
        assert_eq!(
            nohz_wake_deadline(100, Some(999_999), None, 1_000),
            Some(1_100)
        );
        // Past deadline or no deadline: keep ticking.
        assert_eq!(nohz_wake_deadline(100, Some(100), None, 1_000), None);
        assert_eq!(nohz_wake_deadline(100, None, None, 1_000), None);
        assert_eq!(nohz_wake_deadline(100, Some(500), None, 0), None);
    }
}
