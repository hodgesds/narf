// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What one CPU does to the events of another.
//!
//! A counter can be read, stopped and given back only by the CPU that has it.
//! Linux sends that CPU a function (`cpu_function_call`, `task_function_call`,
//! `event_function_call`), and the function takes the locks of the contexts
//! there. Here the function goes through [`narf_lib::smp_call`], whose calls
//! every wait with interrupts masked serves too, so that two CPUs that call
//! each other, or wait for each other in any other way, get on. The function
//! may therefore run on top of code that waits with a lock held. It takes each
//! lock that such code can hold only if it is free, and answers [`AGAIN`]
//! before it changed anything if one is not; the caller then calls again.
//!
//! A counter that has to come on another CPU takes more than that: the pass
//! over the contexts there. That CPU's mux timer runs it, started at once
//! ([`super::perf_mux_kick`]), and the caller waits for it for a moment
//! ([`super::perf_mux_wait`]).
//!
//! # Linux references (GPL-2.0-or-later)
//!
//! - `kernel/events/core.c`: `remote_function`, `cpu_function_call`,
//!   `event_function_call`, `__perf_event_read`, `__perf_event_disable`,
//!   `__perf_remove_from_context`.
//! - `arch/x86/events/core.c`: `validate_event`, `perf_events_lapic_init`.

use super::*;
use narf_lib::smp_call::{call_on_cpu, CallError, CallFn};

#[cfg(target_arch = "aarch64")]
use narf_arch::aarch64::pmu::sampling as counter;
#[cfg(target_arch = "x86_64")]
use narf_arch::x86_64::pmu as counter;

pub(super) use counter::in_interrupt;

/// The function did its work.
const DONE: u64 = 0;
/// `-EAGAIN`: a lock was taken, and nothing has changed. No function answers
/// with this value otherwise.
pub(super) const AGAIN: u64 = u64::MAX;

/// `cpu_function_call`: run `func` on `cpu` with interrupts masked, wait, and
/// return its answer; on this CPU, run it here. A function that answers
/// [`AGAIN`] is called again.
///
/// The caller may hold a lock that `func` does not take and that no holder of
/// one that `func` takes waits for.
pub(super) fn cpu_function_call(cpu: usize, func: CallFn, arg: u64) -> Result<u64, CallError> {
    loop {
        match call_on_cpu(cpu as u32, func, arg) {
            Ok(AGAIN) => {
                narf_lib::sync::service_masked_spin();
                core::hint::spin_loop();
            }
            answer => return answer,
        }
    }
}

/// Repeat `step` until it finds every lock that it needs free. For a caller
/// that no code with one of those locks has been interrupted for.
pub(super) fn until(mut step: impl FnMut() -> bool) {
    while !step() {
        narf_lib::sync::service_masked_spin();
        core::hint::spin_loop();
    }
}

/// Work for the CPU that has one of an event's counters.
#[derive(Clone, Copy)]
pub(super) enum EventOp {
    /// `__perf_event_read`: bring what the event has counted up to date.
    Fold,
    /// `__perf_event_disable` of an event that is off by now: it leaves its
    /// counter, and a leader takes its group along.
    SchedOut,
}

struct EventCall {
    event: *const PerfEventFile,
    op: EventOp,
}

/// `event_function`.
fn event_function(arg: u64) -> u64 {
    // SAFETY: `event_function_call` keeps the value until its call returns, and
    // a call that it gives up is never made.
    let call = unsafe { &*(arg as *const EventCall) };
    // SAFETY: the caller has the event borrowed for as long.
    let event = unsafe { &*call.event };
    let cpu = narf_lib::percpu::current_cpu();
    // The registers are written on top of what this interrupted.
    let done = in_interrupt(|| match call.op {
        EventOp::Fold => event.try_fold_on(cpu),
        EventOp::SchedOut => {
            event.enabled.load(Ordering::Acquire) || event.try_group_sched_out(cpu)
        }
    });
    if done {
        DONE
    } else {
        AGAIN
    }
}

/// `event_function_call`: do `op` for `event` on `cpu`. An error means that it
/// was not done and will not be.
pub(super) fn event_function_call(
    cpu: usize,
    event: &PerfEventFile,
    op: EventOp,
) -> Result<(), CallError> {
    let call = EventCall { event, op };
    cpu_function_call(cpu, event_function, core::ptr::from_ref(&call) as u64).map(|_| ())
}

/// A counter that its event has left already, still on its CPU.
#[cfg(target_arch = "x86_64")]
struct LeftCounter {
    event: *const PerfEventFile,
    slot: Slot<ArchCounter>,
}

/// Stop the counter, add what it counted to the event and give it back. Returns
/// what was added.
#[cfg(target_arch = "x86_64")]
fn retire_here(arg: u64) -> u64 {
    // SAFETY: `retire_on` keeps the value until its call returns, and a call
    // that it gives up is never made.
    let left = unsafe { &*(arg as *const LeftCounter) };
    // SAFETY: the caller has the event borrowed for as long.
    let event = unsafe { &*left.event };
    // No lock but the one of the CPU's counters, under which nothing waits.
    in_interrupt(|| event.retire_slot(narf_lib::percpu::current_cpu(), left.slot))
}

/// [`PerfEventFile::retire_slot`] of a counter that `event` had on `cpu`, there.
/// For any context but an NMI: `cpu` takes no lock for it that the caller can
/// have. Returns what was folded.
#[cfg(target_arch = "x86_64")]
pub(super) fn retire_on(cpu: usize, event: &PerfEventFile, slot: Slot<ArchCounter>) -> u64 {
    let left = LeftCounter { event, slot };
    if let Ok(counted) = call_on_cpu(cpu as u32, retire_here, core::ptr::from_ref(&left) as u64) {
        return counted;
    }
    // The CPU is off, or does not answer. Its counter interrupts for no event
    // from here on, and goes when its mux timer runs next. What a sampling
    // counter counted up to its last overflow is in memory.
    let sample_slot = sample_slot_of(&slot.counter);
    let counted = if event.sample_period.load(Ordering::Acquire) != 0 {
        narf_arch::x86_64::pmu::slot_count(cpu, sample_slot).wrapping_sub(slot.prev)
    } else {
        0
    };
    event.count_accumulated.fetch_add(counted, Ordering::AcqRel);
    clear_active_sample(cpu, sample_slot, event);
    abandon_counter(cpu, slot.counter);
    counted
}

/// [`PerfEventFile::retire_slot`] of a counter that `event` had on `cpu`. An
/// arm64 counter stops and is given back on its CPU from wherever this is
/// called, and if that CPU does not answer, its next owner stops it.
#[cfg(target_arch = "aarch64")]
pub(super) fn retire_on(cpu: usize, event: &PerfEventFile, slot: Slot<ArchCounter>) -> u64 {
    event.retire_slot(cpu, slot)
}

/// `perf_events_lapic_init` on this CPU: overflows interrupt through `vector`, or
/// as an NMI. Returns 0 if the APIC cannot be reached.
#[cfg(target_arch = "x86_64")]
fn route_pmi_here(vector: u64) -> u64 {
    use narf_interrupts::x86_64::apic;
    let cpu = narf_lib::percpu::current_cpu();
    if cpu >= narf_lib::percpu::MAX_CPUS {
        return 0;
    }
    if PMI_ROUTED_CPUS.contains(cpu, Ordering::Acquire) {
        return 1;
    }
    let routed = if PMI_NMI.load(Ordering::Acquire) {
        // SAFETY: APIC bring-up is complete and this writes only this CPU's
        // LVT-PC entry.
        unsafe { apic::program_current_lvt_pc_nmi(false) }
    } else {
        // SAFETY: as above.
        unsafe { apic::program_current_lvt_pc(vector as u8, false) }
    };
    if routed {
        PMI_ROUTED_CPUS.set(cpu, Ordering::Release);
    }
    u64::from(routed)
}

/// Route the overflow interrupt of this CPU, with interrupts masked, for a
/// counter that is about to sample. Takes no lock: opening the event has made
/// the vector.
#[cfg(target_arch = "x86_64")]
pub(super) fn ensure_pmi_route() -> Result<(), ()> {
    match PMI_VECTOR_NMI.load(Ordering::Acquire) {
        0 => Err(()),
        vector if route_pmi_here(u64::from(vector)) != 0 => Ok(()),
        _ => Err(()),
    }
}

/// [`ensure_pmi_route`] on `cpu`, for `perf_event_open`: may allocate the vector.
#[cfg(target_arch = "x86_64")]
fn ensure_pmi_route_on(cpu: usize) -> Result<(), ()> {
    let vector = ensure_pmi_vector()?;
    match cpu_function_call(cpu, route_pmi_here, u64::from(vector)) {
        // One that is off is routed when it gets a sampling event.
        Ok(1..) | Err(CallError::Offline) => Ok(()),
        _ => Err(()),
    }
}

/// An event to try on the counters of a CPU.
#[cfg(target_arch = "x86_64")]
struct CounterProbe {
    event: CoreEvent,
    kernel: bool,
    user: bool,
    sampling: bool,
}

#[cfg(target_arch = "x86_64")]
impl CounterProbe {
    /// Give the event a counter of this CPU and take it back.
    fn run(&self) -> Result<(), ArchPmuError> {
        use narf_arch::x86_64::pmu;
        // SAFETY: CPL0 with interrupts masked, on the CPU that is tried.
        let counter = unsafe { alloc_core_counter(&self.event, self.kernel, self.user, true) }?;
        let armed = if self.sampling {
            // Too long a period to end before the counter is paused again.
            // SAFETY: the live counter of this CPU, whose LVT-PC is routed.
            unsafe {
                pmu::arm_sampling(&counter, 0x7fff_ffff)
                    .and_then(|()| pmu::pause_sampling(&counter))
            }
        } else {
            Ok(())
        };
        // SAFETY: the live counter of this CPU, given back once.
        unsafe { pmu::release(counter) };
        armed
    }
}

#[cfg(target_arch = "x86_64")]
fn probe_here(arg: u64) -> u64 {
    // SAFETY: `probe_counter` keeps the value until its call returns, and a call
    // that it gives up is never made.
    let probe = unsafe { &*(arg as *const CounterProbe) };
    match in_interrupt(|| probe.run()) {
        Ok(()) => 0,
        Err(ArchPmuError::NoFreeCounter) => 1,
        Err(ArchPmuError::UnsupportedEvent) => 2,
        Err(ArchPmuError::NoPmu) => 3,
    }
}

/// `validate_event`: whether `cpu` can count `event`, and with `sampling`
/// interrupt for it. `NoFreeCounter` is no refusal: the event multiplexes.
#[cfg(target_arch = "x86_64")]
pub(super) fn probe_counter(
    cpu: usize,
    event: CoreEvent,
    kernel: bool,
    user: bool,
    sampling: bool,
) -> Result<(), ArchPmuError> {
    if sampling && ensure_pmi_route_on(cpu).is_err() {
        return Err(ArchPmuError::UnsupportedEvent);
    }
    let probe = CounterProbe {
        event,
        kernel,
        user,
        sampling,
    };
    match cpu_function_call(cpu, probe_here, core::ptr::from_ref(&probe) as u64) {
        Ok(0) => Ok(()),
        Ok(2) => Err(ArchPmuError::UnsupportedEvent),
        Ok(3) => Err(ArchPmuError::NoPmu),
        // No counter is free, or the CPU did not answer: nothing is known
        // against the event.
        _ => Err(ArchPmuError::NoFreeCounter),
    }
}

/// Whether a read and a disable of `event`, which has no counter, leave it alone
/// while something has it locked, and go through when nothing has.
#[cfg(feature = "kernel-test")]
pub(super) fn locked_event_is_left_alone(event: &PerfEventFile) -> bool {
    let cpu = narf_lib::percpu::current_cpu();
    let locked = event.sched.lock();
    let left_alone = !event.try_fold_on(cpu) && !event.try_group_sched_out(cpu);
    drop(locked);
    left_alone && event.try_fold_on(cpu) && event.try_group_sched_out(cpu)
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// Another CPU that runs, for a test that calls it.
    fn other_cpu() -> Option<usize> {
        let current = narf_lib::percpu::current_cpu();
        let running = narf_lib::smp::ever_online_bitmap() & narf_lib::smp::online_bitmap();
        running.iter().find(|&cpu| cpu != current)
    }

    /// Answers [`AGAIN`] while the counter that `arg` points to is not zero, and
    /// then the CPU it runs on, plus one.
    fn busy_for_a_while(arg: u64) -> u64 {
        // SAFETY: the test keeps the counter until the call returns.
        let left = unsafe { &*(arg as *const AtomicU32) };
        let taken = left.fetch_update(Ordering::AcqRel, Ordering::Acquire, |left| {
            left.checked_sub(1)
        });
        if taken.is_ok() {
            return AGAIN;
        }
        narf_lib::percpu::current_cpu() as u64 + 1
    }

    fn a_busy_cpu_is_called_again() -> TestResult {
        let here = narf_lib::percpu::current_cpu();
        for cpu in core::iter::once(here).chain(other_cpu()) {
            let left = AtomicU32::new(3);
            let answer =
                cpu_function_call(cpu, busy_for_a_while, core::ptr::from_ref(&left) as u64);
            if left.load(Ordering::Acquire) != 0 {
                return TestResult::Fail("the call was given up while its CPU was busy");
            }
            // Where the call went to this CPU, the test may have moved since.
            if cpu != here && answer != Ok(cpu as u64 + 1) {
                return TestResult::Fail("the answer is not that of the CPU that was called");
            }
        }
        if cpu_function_call(narf_lib::percpu::MAX_CPUS, busy_for_a_while, 0)
            != Err(CallError::Offline)
        {
            return TestResult::Fail("a CPU that does not exist answered");
        }
        TestResult::Pass
    }
    kernel_test_in!("syscall_abi/perf", a_busy_cpu_is_called_again);

    /// The pass that another CPU is asked for runs there.
    fn a_pass_that_is_asked_for_is_served() -> TestResult {
        // An emulated CPU may not run for a while.
        const PATIENCE_NS: u64 = 10_000_000_000;
        let Some(cpu) = other_cpu() else {
            return TestResult::Skip("requires a second online CPU");
        };
        prepare_mux_timers();
        perf_mux_kick(cpu);
        let asked = PERF_MUX_ASKED[cpu].load(Ordering::Acquire);
        let start = narf_time::local_clock();
        while PERF_MUX_SERVED[cpu].load(Ordering::Acquire) < asked {
            if narf_time::local_clock().saturating_sub(start) > PATIENCE_NS {
                return TestResult::Fail("the CPU did not run the pass");
            }
            perf_mux_wait(&CpuMask::single(cpu));
        }
        TestResult::Pass
    }
    kernel_test_in!("syscall_abi/perf", a_pass_that_is_asked_for_is_served);

    /// A CPU without a PMU says so itself.
    #[cfg(target_arch = "x86_64")]
    fn a_probe_runs_on_the_cpu_it_is_for() -> TestResult {
        let Some(cpu) = other_cpu() else {
            return TestResult::Skip("requires a second online CPU");
        };
        let topo = narf_arch::x86_64::pmu_hybrid::topology();
        let pmu = topo
            .pmu_of_cpu(cpu)
            .unwrap_or(narf_arch::x86_64::pmu_hybrid::CorePmu::Cpu);
        let Ok(hw) = narf_arch::x86_64::pmu_events::resolve_hardware(pmu, 0) else {
            return TestResult::Fail("cycles did not resolve on the destination's PMU");
        };
        let cycles = CoreEvent {
            pmu,
            cpus: topo.cpus_of(pmu),
            class: hw.class,
            hw,
            branches: None,
        };
        let served = narf_lib::smp_call::serviced_count();
        let result = probe_counter(cpu, cycles, true, true, false);
        if narf_lib::smp_call::serviced_count() == served {
            return TestResult::Fail("the CPU was not asked");
        }
        let present = narf_arch::x86_64::pmu::detect().is_some();
        match result {
            Err(ArchPmuError::NoPmu) if !present => TestResult::Pass,
            Ok(()) | Err(ArchPmuError::NoFreeCounter) if present => TestResult::Pass,
            _ => TestResult::Fail("wrong answer about the event"),
        }
    }
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!("syscall_abi/perf", a_probe_runs_on_the_cpu_it_is_for);
}
