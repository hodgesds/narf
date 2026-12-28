// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! perf events of a CPU that goes down and comes back (Linux
//! `perf_event_exit_cpu`, `perf_event_init_cpu`).

use super::*;
use crate::perf_event::hotplug::{cpu_down_for_test, cpu_up_for_test};

const ENODEV: i64 = -crate::errno::ENODEV;

/// Brings the CPU back however the test ends.
struct Down(usize);

impl Drop for Down {
    fn drop(&mut self) {
        cpu_up_for_test(self.0);
    }
}

/// An event of `cpu` that counts page faults or time there.
fn open_on(config: u64, cpu: usize) -> Option<i64> {
    let attr = PerfEventAttr {
        type_: PERF_TYPE_SOFTWARE,
        size: core::mem::size_of::<PerfEventAttr>() as u32,
        config,
        read_format: PERF_FORMAT_TOTAL_TIME_ENABLED | PERF_FORMAT_TOTAL_TIME_RUNNING,
        ..PerfEventAttr::default()
    };
    call(
        Syscall::PerfEventOpen.raw(),
        a3(
            &attr as *const _ as u64,
            -1i64 as u64,
            cpu as u64,
            -1i32 as u64,
        ),
    )
}

/// The count, the time enabled and the time running.
fn read_times(fd: u64) -> Result<[u64; 3], &'static str> {
    let mut words = [0u64; 3];
    match call(Syscall::Read.raw(), a2(fd, words.as_mut_ptr() as u64, 24)) {
        Some(24) => Ok(words),
        _ => Err("an event with two times did not read as three words"),
    }
}

/// Some time that every clock sees pass.
fn pass_time() {
    let start = narf_time::local_clock();
    while narf_time::local_clock().saturating_sub(start) < 200_000 {
        core::hint::spin_loop();
    }
}

/// A CPU that is unplugged ends its events: they keep what they counted, and an
/// enable has them count time that they are on for and nothing else. A new event
/// is refused until the CPU is back.
fn smoke_abi_perf_unplugged_cpu_ends_its_events() -> TestResult {
    with_setup(|| {
        let cpu = narf_lib::percpu::current_cpu();
        let clock = match open_on(PERF_COUNT_SW_CPU_CLOCK, cpu) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("could not open an event of a CPU"),
        };
        pass_time();
        let down = Down(cpu);
        cpu_down_for_test(cpu, true);
        let stopped = read_times(clock)?;
        pass_time();
        if read_times(clock)? != stopped {
            return Err("an event went on after its CPU was unplugged");
        }
        if stopped[0] == 0 || stopped[1] == 0 {
            return Err("an event lost its count when its CPU was unplugged");
        }
        if open_on(PERF_COUNT_SW_CPU_CLOCK, cpu) != Some(ENODEV) {
            return Err("perf_event_open took an event of a CPU that is down");
        }
        drop(down);
        let ioctl = |request: u64| call(Syscall::Ioctl.raw(), a2(clock, request, 0));
        if ioctl(PERF_EVENT_IOC_ENABLE) != Some(0) {
            return Err("an event of a CPU that was unplugged cannot be enabled");
        }
        pass_time();
        let enabled = read_times(clock)?;
        if enabled[0] != stopped[0] || enabled[2] != stopped[2] {
            return Err("an event came back with its CPU");
        }
        if enabled[1] <= stopped[1] {
            return Err("an event that is on was not enabled");
        }
        let _ = call(Syscall::Close.raw(), a0(clock));
        match open_on(PERF_COUNT_SW_CPU_CLOCK, cpu) {
            Some(fd) if fd >= 0 => {
                let _ = call(Syscall::Close.raw(), a0(fd as u64));
                Ok(())
            }
            _ => Err("a CPU that came back takes no events"),
        }
    })
}
kernel_test_in!(
    "syscall_abi/perf",
    smoke_abi_perf_unplugged_cpu_ends_its_events
);

/// A CPU that only sleeps keeps its events.
fn smoke_abi_perf_sleeping_cpu_keeps_its_events() -> TestResult {
    with_setup(|| {
        let cpu = narf_lib::percpu::current_cpu();
        let clock = match open_on(PERF_COUNT_SW_CPU_CLOCK, cpu) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("could not open an event of a CPU"),
        };
        cpu_down_for_test(cpu, false);
        cpu_up_for_test(cpu);
        let before = read_times(clock)?;
        pass_time();
        let after = read_times(clock)?;
        let _ = call(Syscall::Close.raw(), a0(clock));
        if after[0] <= before[0] || after[2] <= before[2] {
            return Err("an event ended while its CPU slept");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/perf",
    smoke_abi_perf_sleeping_cpu_keeps_its_events
);

/// Suspend-to-idle parks the other CPUs, and their events run on meanwhile.
#[cfg(target_arch = "x86_64")]
fn smoke_abi_perf_s2idle_leaves_the_events() -> TestResult {
    use narf_power::nonboot_cpu::{disable_nonboot_cpus, enable_nonboot_cpus};
    with_setup(|| {
        let here = narf_lib::percpu::current_cpu();
        let Some(cpu) = narf_lib::smp::online_bitmap().without(here).iter().next() else {
            return Ok(());
        };
        if !narf_scheduler::user_task_smp_enabled() {
            // Such a CPU takes no interrupt while it waits.
            return Ok(());
        }
        let clock = match open_on(PERF_COUNT_SW_CPU_CLOCK, cpu) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("could not open an event of another CPU"),
        };
        if disable_nonboot_cpus(false).is_err() {
            // A CPU is busy.
            let _ = call(Syscall::Close.raw(), a0(clock));
            return Ok(());
        }
        let before = read_times(clock);
        pass_time();
        let after = read_times(clock);
        enable_nonboot_cpus();
        let _ = call(Syscall::Close.raw(), a0(clock));
        if after?[2] <= before?[2] {
            return Err("an event of a parked CPU left its counter");
        }
        Ok(())
    })
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("syscall_abi/perf", smoke_abi_perf_s2idle_leaves_the_events);

/// An event that goes on at another CPU keeps what it counted and counts there,
/// and is that CPU's from then on.
#[cfg(target_arch = "x86_64")]
fn smoke_abi_perf_event_moves_to_another_cpu() -> TestResult {
    use crate::perf_event::events_walked_for_test;
    use crate::perf_event::hotplug::move_event_for_test;
    with_setup(|| {
        let cpu = narf_lib::percpu::current_cpu();
        let online = narf_lib::smp::online_bitmap();
        let Some(other) = online.iter().find(|&other| other != cpu) else {
            // Nowhere to go.
            return Ok(());
        };
        let clock = match open_on(PERF_COUNT_SW_CPU_CLOCK, cpu) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("could not open an event of a CPU"),
        };
        pass_time();
        let events_of = |cpu: usize| events_walked_for_test(0, cpu).1;
        let before = (events_of(cpu), events_of(other));
        let counted = read_times(clock)?;
        if !move_event_for_test(clock as u32, other) {
            return Err("the event to move is not there");
        }
        let after = (events_of(cpu), events_of(other));
        pass_time();
        let moved = read_times(clock)?;
        let _ = call(Syscall::Close.raw(), a0(clock));
        if after.0 + 1 != before.0 || after.1 != before.1 + 1 {
            return Err("an event that moved is not in the context of its new CPU alone");
        }
        if counted.iter().zip(&moved).any(|(old, new)| new <= old) {
            return Err("an event that moved does not go on from its count and times");
        }
        if events_of(other) != before.1 {
            return Err("an event that moved is still there after its close");
        }
        Ok(())
    })
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "syscall_abi/perf",
    smoke_abi_perf_event_moves_to_another_cpu
);

/// A CPU that is down has no breakpoint armed. Those of its events are armed again
/// when it is back, unless it was unplugged.
fn smoke_abi_perf_breakpoints_of_a_cpu_that_comes_back() -> TestResult {
    #[cfg(target_arch = "x86_64")]
    use narf_arch::x86_64::debugreg;
    use narf_linux_perf_uapi::{HW_BREAKPOINT_W, PERF_TYPE_BREAKPOINT};
    const ADDR: u64 = 0x1_0000;
    with_setup(|| {
        let cpu = narf_lib::percpu::current_cpu();
        let attr = PerfEventAttr {
            type_: PERF_TYPE_BREAKPOINT,
            size: core::mem::size_of::<PerfEventAttr>() as u32,
            bp_type: HW_BREAKPOINT_W,
            bp_addr_or_config1: ADDR,
            bp_len_or_config2: 8,
            ..PerfEventAttr::default()
        };
        let fd = match call(
            Syscall::PerfEventOpen.raw(),
            a3(
                &attr as *const _ as u64,
                -1i64 as u64,
                cpu as u64,
                -1i32 as u64,
            ),
        ) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("could not open a breakpoint of a CPU"),
        };
        #[cfg(target_arch = "aarch64")]
        let armed = || narf_arch::aarch64::debug::watchpoints_at(ADDR, true).perf != 0;
        #[cfg(target_arch = "x86_64")]
        let armed = || {
            let enabled = debugreg::enabled(debugreg::armed());
            (0..4).any(|n| enabled & (1 << n) != 0 && debugreg::__test_read_dr(n) == ADDR)
        };
        let mut seen = [armed(), false, false, false, false];
        for (step, unplug) in [(1, false), (3, true)] {
            let down = Down(cpu);
            cpu_down_for_test(cpu, unplug);
            seen[step] = armed();
            drop(down);
            seen[step + 1] = armed();
        }
        let _ = call(Syscall::Close.raw(), a0(fd));
        if seen != [true, false, true, false, false] {
            return Err("the breakpoints of a CPU do not follow it down and up");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/perf",
    smoke_abi_perf_breakpoints_of_a_cpu_that_comes_back
);
