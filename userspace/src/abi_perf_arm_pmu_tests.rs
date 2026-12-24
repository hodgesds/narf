// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `perf_event_open` on the Arm PMUv3: which events it takes, on which CPU
//! and counter they count, and the samples of the PMU interrupt.
//!
//! The sampling tests bound both the time they wait and the interrupts they
//! take, so a PMU that interrupts without end is a failure, not a hang.

use super::*;
use narf_arch::aarch64::{pmu, sysreg};
use narf_filesystem::MmapBacking;
use narf_lib::perf_limits::{LIMITS, TICK_NSEC};
use narf_linux_perf_uapi::{
    PERF_RECORD_SAMPLE, PERF_RECORD_THROTTLE, PERF_RECORD_UNTHROTTLE, PERF_SAMPLE_IP,
    PERF_SAMPLE_PERIOD, PERF_TYPE_HARDWARE, PERF_TYPE_HW_CACHE, PERF_TYPE_RAW,
};

const PAGE: usize = 4096;
/// `perf_event_attr::flags`.
const DISABLED: u64 = 1;
/// `ARMV8_PMUV3_PERFCTR_CPU_CYCLES`.
const CPU_CYCLES: u64 = 0x11;
/// `config1:1` of the PMU, `rdpmc`.
const CONFIG1_RDPMC: u64 = 1 << 1;
const CYCLE_BIT: u64 = 1 << pmu::CYCLE_IDX;
/// `PERF_COUNT_HW_*`.
const HW_CPU_CYCLES: u64 = 0;
const HW_INSTRUCTIONS: u64 = 1;

/// A sampling period that is long against an interrupt under emulation, where
/// the cycle counter follows the clock of the host: 20 ms at 1 GHz.
const PERIOD: u64 = 20_000_000;
/// How long a test waits for something that takes milliseconds.
const DEADLINE_NS: u64 = 5_000_000_000;
/// PMU interrupts a test needs far fewer of.
const INTERRUPT_BUDGET: u32 = 20_000;

fn attr(type_: u32, config: u64) -> PerfEventAttr {
    PerfEventAttr {
        type_,
        size: core::mem::size_of::<PerfEventAttr>() as u32,
        config,
        ..PerfEventAttr::default()
    }
}

fn try_open(attr: &PerfEventAttr, pid: i32, cpu: i32, group_fd: i32) -> Option<i64> {
    call(
        Syscall::PerfEventOpen.raw(),
        a3(
            attr as *const _ as u64,
            pid as u64,
            cpu as u64,
            group_fd as u64,
        ),
    )
}

fn open(attr: &PerfEventAttr, pid: i32, cpu: i32) -> Result<u32, &'static str> {
    match try_open(attr, pid, cpu, -1) {
        Some(fd) if fd >= 0 => Ok(fd as u32),
        _ => Err("the PMU does not take an event it counts"),
    }
}

fn close(fd: u32) {
    let _ = call(Syscall::Close.raw(), a0(fd.into()));
}

fn ioctl(fd: u32, request: u64, arg: u64) -> Result<(), &'static str> {
    match call(Syscall::Ioctl.raw(), a2(fd.into(), request, arg)) {
        Some(0) => Ok(()),
        _ => Err("an ioctl of a PMU event failed"),
    }
}

fn set_period(fd: u32, period: u64) -> Result<(), &'static str> {
    ioctl(fd, PERF_EVENT_IOC_PERIOD, &period as *const u64 as u64)
}

fn count_of(fd: u32) -> Result<u64, &'static str> {
    let mut raw = [0u8; 8];
    match call(
        Syscall::Read.raw(),
        a2(fd.into(), raw.as_mut_ptr() as u64, 8),
    ) {
        Some(8) => Ok(u64::from_ne_bytes(raw)),
        _ => Err("a PMU event cannot be read"),
    }
}

fn map(fd: u32) -> Result<MmapBacking, &'static str> {
    crate::fd::with_table(FAKE_TASK, |table| {
        table.get(fd).map(|entry| entry.ops.clone())
    })
    .flatten()
    .ok_or("the perf fd is missing")?
    .mmap_backing(0, 3 * PAGE)
    .map_err(|_| "mmap of a PMU event failed")
}

/// `data_head`: what the ring has had written.
fn head(fd: u32) -> u64 {
    crate::perf_event::user_page_word_for_test(fd, 1024).unwrap_or(0)
}

/// The type and the third word of each record in the ring of the event at `fd`,
/// which nobody has read: the period of a sample of `IP | PERIOD`.
fn records(ring: &MmapBacking, fd: u32) -> alloc::vec::Vec<(u32, u64)> {
    let word = |at: usize| {
        // SAFETY: `ring` keeps the pages of the buffer. The callers stay below
        // `data_head`, which is within the two data pages while nothing is
        // read, at multiples of 8.
        unsafe {
            core::ptr::read_volatile(
                narf_memory::PhysAddr::new(ring.frames[1 + at / PAGE] + (at % PAGE) as u64)
                    .kernel_ptr::<u64>(),
            )
        }
    };
    let head = (head(fd) as usize).min(2 * PAGE);
    let mut records = alloc::vec::Vec::new();
    let mut at = 0;
    while at + 16 < head {
        let header = word(at);
        let size = (header >> 48) as usize;
        if size < 8 {
            break;
        }
        records.push((header as u32, word(at + 16)));
        at += size;
    }
    records
}

fn this_cpu() -> usize {
    narf_lib::percpu::current_cpu()
}

/// The count of the event at `fd` as libperf reads it on this CPU
/// (`perf_mmap__read_self`): `offset` and the counter that `index` names,
/// sign-extended from a `pmc_width` of 32.
fn user_count(fd: u32) -> Result<u64, &'static str> {
    narf_lib::sync::without_interrupts(|| {
        let (index, _, _, _) =
            crate::perf_event::user_page_for_test(fd).ok_or("a PMU event has no user page")?;
        let idx = index
            .checked_sub(1)
            .ok_or("the user page names no counter")?;
        if idx >= pmu::MAX_COUNTERS as u32 || pmu::used_counters(this_cpu()) & (1u64 << idx) == 0 {
            return Err("the user page names a counter that no event has");
        }
        let offset = crate::perf_event::user_page_word_for_test(fd, 16)
            .ok_or("a PMU event has no user page")?;
        // SAFETY: this CPU has a PMUv3 with this counter and runs at EL1;
        // interrupts are masked, so nothing else selects a counter.
        let raw = unsafe {
            if idx == u32::from(pmu::CYCLE_IDX) {
                sysreg::read_pmccntr_el0()
            } else {
                sysreg::write_pmselr_el0(u64::from(idx));
                sysreg::read_pmxevcntr_el0()
            }
        };
        Ok(offset.wrapping_add(raw as u32 as i32 as u64))
    })
}

/// Whether the count that user space reads lies between two that the kernel
/// reads.
fn user_count_is_right(fd: u32) -> Result<bool, &'static str> {
    let before = count_of(fd)?;
    let user = user_count(fd)?;
    let after = count_of(fd)?;
    Ok((before..=after).contains(&user))
}

/// Whether `done` becomes true before the deadline.
fn wait_until(mut done: impl FnMut() -> bool) -> bool {
    let start = narf_time::monotonic_ns();
    loop {
        if done() {
            return true;
        }
        if narf_time::monotonic_ns().saturating_sub(start) > DEADLINE_NS {
            return false;
        }
        for _ in 0..1_000 {
            core::hint::spin_loop();
        }
    }
}

/// [`wait_until`] with interrupts on, handing over the samples of the PMU
/// interrupt as they come. The kernel tests run with interrupts masked.
///
/// An interrupt takes long under emulation, for which the kernel lowers
/// `kernel.perf_event_max_sample_rate`; it is put back for the other tests.
fn wait_with_interrupts(mut done: impl FnMut() -> bool) -> Result<bool, &'static str> {
    let _ = crate::perf_event::set_pmi_budget_for_test(INTERRUPT_BUDGET);
    let rate = LIMITS.max_sample_rate();
    // A throttle ends with a tick, which needs a timer that somebody started.
    let ticks = narf_time::hrtimer::arm_callback_installed();
    let mut ticked = narf_time::monotonic_ns();
    let masked = !narf_arch::interrupts_enabled();
    if masked {
        // SAFETY: the PMU interrupt has its handler since the event was
        // opened, and no lock is held here.
        unsafe { narf_arch::enable_interrupts() };
    }
    let result = wait_until(|| {
        crate::perf_event::drain_irq_samples();
        let now = narf_time::monotonic_ns();
        if !ticks && now.saturating_sub(ticked) >= TICK_NSEC {
            ticked = now;
            crate::perf_event::end_tick_for_test();
        }
        done()
    });
    if masked {
        // SAFETY: the state the test was entered in.
        unsafe { narf_arch::disable_interrupts() };
    }
    let _ = LIMITS.set_max_sample_rate(rate);
    if crate::perf_event::set_pmi_budget_for_test(u32::MAX) {
        return Err("the PMU interrupts without end");
    }
    Ok(result)
}

/// Whether an event that sampled may have counted this much. One that lost or
/// repeated a wrap of its counter is off by 2^32 at least, and one whose
/// counter went backwards by nearly 2^64.
fn is_count(count: u64) -> bool {
    (PERIOD..=1 << 40).contains(&count)
}

/// The PMU of this CPU, or `None` for a test that has nothing to do.
fn own_pmu() -> Option<&'static pmu::ArmPmu> {
    pmu::pmus().find(|pmu| pmu.cpus.contains(this_cpu()))
}

/// A CPU-wide cycles event samples: the interrupt comes, the refresh limit
/// ends the event, and its count has the period.
fn smoke_abi_perf_pmuv3_overflow_record() -> TestResult {
    with_setup(|| {
        if own_pmu().filter(|pmu| pmu.has_irq).is_none() {
            return Ok(());
        }
        let before = pmu::used_counters(this_cpu());
        let fd = open(
            &PerfEventAttr {
                sample_period_or_freq: 2 * PERIOD,
                sample_type: 1,
                flags: DISABLED,
                ..attr(PERF_TYPE_HARDWARE, HW_CPU_CYCLES)
            },
            -1,
            this_cpu() as i32,
        )?;
        let ring = map(fd)?;
        if pmu::used_counters(this_cpu()) != before {
            return Err("an event that is off has a counter");
        }
        ioctl(fd, PERF_EVENT_IOC_REFRESH, 1)?;
        if pmu::used_counters(this_cpu()) == before {
            return Err("an event that was enabled has no counter");
        }
        set_period(fd, PERIOD)?;
        // The counter goes when the event is off: at once, or with the mux
        // timer if another CPU handed the sample over.
        let mut sampled = false;
        let freed = wait_with_interrupts(|| {
            sampled = crate::perf_event::event_refresh_state_for_test(fd) == Some((false, 0, true));
            sampled && pmu::used_counters(this_cpu()) == before
        })?;
        let (records, count) = (head(fd), count_of(fd)?);
        drop(ring);
        close(fd);
        if !sampled || records == 0 {
            return Err("an overflow makes no sample");
        }
        if !freed {
            return Err("an event whose refresh limit is used up keeps its counter");
        }
        if !is_count(count) {
            return Err("the count of a sampling event is not what it counted");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/perf", smoke_abi_perf_pmuv3_overflow_record);

/// The same event in an event counter, because another one has the cycle
/// counter. Each has its own interrupt: the count of the first goes on.
fn smoke_abi_perf_pmuv3_programmable_overflow_record() -> TestResult {
    with_setup(|| {
        let Some(own) = own_pmu() else {
            return Ok(());
        };
        if !own.has_irq || own.caps.counters == 0 || own.caps.avoid_pmccntr {
            return Ok(());
        }
        let first = open(&attr(PERF_TYPE_HARDWARE, HW_CPU_CYCLES), 0, -1)?;
        let fd = open(
            &PerfEventAttr {
                sample_period_or_freq: PERIOD,
                sample_type: 1,
                flags: DISABLED,
                ..attr(PERF_TYPE_RAW, CPU_CYCLES)
            },
            0,
            -1,
        )?;
        let ring = map(fd)?;
        let cycle = pmu::used_counters(this_cpu());
        ioctl(fd, PERF_EVENT_IOC_ENABLE, 0)?;
        let both = pmu::used_counters(this_cpu());
        let started = count_of(first)?;
        let sampled = wait_with_interrupts(|| head(fd) != 0)?;
        ioctl(fd, PERF_EVENT_IOC_DISABLE, 0)?;
        let (count, other) = (count_of(fd)?, count_of(first)?.wrapping_sub(started));
        drop(ring);
        close(fd);
        close(first);
        if cycle & CYCLE_BIT == 0 || both & !CYCLE_BIT == 0 {
            return Err("two cycles events do not have a counter each");
        }
        if !sampled {
            return Err("the overflow of an event counter makes no sample");
        }
        if !is_count(count) {
            return Err("the count of a sampling event is not what it counted");
        }
        // Read from after the start of the sampling event on, so perhaps less
        // than a period.
        if other == 0 || other > 1 << 40 {
            return Err("the interrupt of one event changes the count of another");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/perf",
    smoke_abi_perf_pmuv3_programmable_overflow_record
);

/// An event with a frequency starts with the period 1 (`perf_event_alloc`), and
/// `perf_adjust_period` moves it towards the one that the frequency asks for.
fn smoke_abi_perf_pmuv3_frequency_record() -> TestResult {
    with_setup(|| {
        if own_pmu().filter(|pmu| pmu.has_irq).is_none() {
            return Ok(());
        }
        let fd = open(
            &PerfEventAttr {
                sample_period_or_freq: 100,
                sample_type: PERF_SAMPLE_IP | PERF_SAMPLE_PERIOD,
                flags: DISABLED | PERF_ATTR_FLAG_FREQ,
                ..attr(PERF_TYPE_HARDWARE, HW_CPU_CYCLES)
            },
            0,
            -1,
        )?;
        let ring = map(fd)?;
        ioctl(fd, PERF_EVENT_IOC_ENABLE, 0)?;
        let sample = |&(kind, _): &(u32, u64)| kind == PERF_RECORD_SAMPLE;
        // 100 samples a second of a CPU that does 10^7 cycles a second.
        let grown = wait_with_interrupts(|| {
            (records(&ring, fd).iter()).any(|record| sample(record) && record.1 >= 100_000)
        })?;
        let first = records(&ring, fd).into_iter().find(sample);
        drop(ring);
        close(fd);
        match first {
            Some((_, 1)) if grown => Ok(()),
            Some((_, 1)) => Err("the period of an event with a frequency does not grow"),
            Some(_) => Err("an event with a frequency does not start with the period 1"),
            None => Err("an event with a frequency makes no samples"),
        }
    })
}
kernel_test_in!("syscall_abi/perf", smoke_abi_perf_pmuv3_frequency_record);

/// The shortest period is taken, as on Linux, and the event throttled: it stands
/// still from its last sample of a tick to the next tick, with a record of both.
fn smoke_abi_perf_pmuv3_short_period_is_throttled() -> TestResult {
    with_setup(|| {
        if own_pmu().filter(|pmu| pmu.has_irq).is_none() {
            return Ok(());
        }
        let fd = open(
            &PerfEventAttr {
                sample_period_or_freq: 1,
                sample_type: PERF_SAMPLE_IP,
                flags: DISABLED,
                ..attr(PERF_TYPE_HARDWARE, HW_CPU_CYCLES)
            },
            0,
            -1,
        )?;
        let ring = map(fd)?;
        let has = |wanted: u32| (records(&ring, fd).iter()).any(|&(kind, _)| kind == wanted);
        // The samples of a tick come with no time for a drain between them. So
        // few are staged without a loss.
        let rate = LIMITS.max_sample_rate();
        let _ = LIMITS.set_max_sample_rate(10_000);
        let throttled = (|| {
            ioctl(fd, PERF_EVENT_IOC_ENABLE, 0)?;
            wait_with_interrupts(|| {
                has(PERF_RECORD_SAMPLE) && has(PERF_RECORD_THROTTLE) && has(PERF_RECORD_UNTHROTTLE)
            })
        })();
        let _ = LIMITS.set_max_sample_rate(rate);
        drop(ring);
        close(fd);
        if !throttled? {
            return Err("an event with too many samples is not throttled until the next tick");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/perf",
    smoke_abi_perf_pmuv3_short_period_is_throttled
);

/// A CPU-wide event that is turned off and on again goes on in its period: it
/// samples although it never runs for a whole one.
fn smoke_abi_perf_pmuv3_period_outlasts_a_disable() -> TestResult {
    with_setup(|| {
        if own_pmu().filter(|pmu| pmu.has_irq).is_none() {
            return Ok(());
        }
        let fd = open(
            &PerfEventAttr {
                sample_period_or_freq: PERIOD,
                sample_type: PERF_SAMPLE_IP,
                flags: DISABLED,
                ..attr(PERF_TYPE_HARDWARE, HW_CPU_CYCLES)
            },
            -1,
            this_cpu() as i32,
        )?;
        let ring = map(fd)?;
        let result = (|| {
            // Three periods in stretches of 0.4. An overflow whose interrupt
            // comes late, after the event is off, makes no sample.
            for _ in 0..8 {
                let before = count_of(fd)?;
                ioctl(fd, PERF_EVENT_IOC_ENABLE, 0)?;
                let ran = wait_with_interrupts(|| {
                    head(fd) != 0
                        || count_of(fd)
                            .is_ok_and(|count| count.saturating_sub(before) >= PERIOD * 2 / 5)
                })?;
                ioctl(fd, PERF_EVENT_IOC_DISABLE, 0)?;
                if !ran {
                    return Err("an event that is on does not count");
                }
                if head(fd) != 0 {
                    return Ok(());
                }
            }
            Err("a disable drops what the event counted of its period")
        })();
        drop(ring);
        close(fd);
        result
    })
}
kernel_test_in!(
    "syscall_abi/perf",
    smoke_abi_perf_pmuv3_period_outlasts_a_disable
);

/// `_perf_event_period` of an event that runs, on this CPU or another: the new
/// period begins there at once, and not after the old one.
fn smoke_abi_perf_pmuv3_new_period_on_each_cpu() -> TestResult {
    with_setup(|| {
        for cpu in narf_lib::smp::online_bitmap().iter() {
            let own = pmu::pmus().find(|pmu| pmu.has_irq && pmu.cpus.contains(cpu));
            let Some(own) = own else {
                continue;
            };
            let fd = open(
                &PerfEventAttr {
                    sample_period_or_freq: 1 << 50,
                    sample_type: PERF_SAMPLE_IP,
                    ..attr(own.type_, CPU_CYCLES)
                },
                -1,
                cpu as i32,
            )?;
            let ring = map(fd)?;
            let result = (|| {
                if !wait_until(|| count_of(fd).is_ok_and(|count| count != 0)) {
                    return Err("an event of a CPU does not count there");
                }
                set_period(fd, PERIOD)?;
                wait_with_interrupts(|| head(fd) != 0)
            })();
            drop(ring);
            close(fd);
            if !result? {
                return Err("a new period does not begin on the CPU of the event");
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/perf",
    smoke_abi_perf_pmuv3_new_period_on_each_cpu
);

/// However often events come and go, the PMU interrupt has its handler once.
fn smoke_abi_perf_pmuv3_one_interrupt_handler() -> TestResult {
    with_setup(|| {
        let Some(intid) = narf_interrupts::aarch64::gic::pmu_irq(this_cpu()) else {
            return Ok(());
        };
        for _ in 0..4 {
            let fd = open(
                &PerfEventAttr {
                    sample_period_or_freq: 1 << 40,
                    sample_type: 1,
                    ..attr(PERF_TYPE_HARDWARE, HW_CPU_CYCLES)
                },
                0,
                -1,
            )?;
            for _ in 0..4 {
                ioctl(fd, PERF_EVENT_IOC_DISABLE, 0)?;
                ioctl(fd, PERF_EVENT_IOC_ENABLE, 0)?;
            }
            close(fd);
        }
        let vector = narf_interrupts::aarch64::gic::spi_vector(intid);
        let handlers = narf_interrupts::installed_handler_names(vector)
            .into_iter()
            .filter(|&name| name == "arm-pmu")
            .count();
        if handlers != 1 {
            return Err("the PMU interrupt does not have one handler");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/perf",
    smoke_abi_perf_pmuv3_one_interrupt_handler
);

/// A CPU-wide event counts on its CPU, whichever CPU opened it, and gives the
/// counter back there when it is disabled or closed.
fn smoke_abi_perf_pmuv3_event_of_each_cpu() -> TestResult {
    with_setup(|| {
        for cpu in narf_lib::smp::online_bitmap().iter() {
            let Some(own) = pmu::pmus().find(|pmu| pmu.cpus.contains(cpu)) else {
                continue;
            };
            let before = pmu::used_counters(cpu);
            // With the type of the PMU, which is what perf uses.
            let fd = open(&attr(own.type_, CPU_CYCLES), -1, cpu as i32)?;
            let result = (|| {
                if !wait_until(|| count_of(fd).is_ok_and(|count| count != 0)) {
                    return Err("an event of a CPU does not count there");
                }
                if pmu::used_counters(cpu) == before {
                    return Err("an event of a CPU has its counter elsewhere");
                }
                ioctl(fd, PERF_EVENT_IOC_DISABLE, 0)?;
                if !wait_until(|| pmu::used_counters(cpu) == before) {
                    return Err("a disabled event keeps its counter");
                }
                let stopped = count_of(fd)?;
                if stopped == 0 || count_of(fd)? != stopped {
                    return Err("a disabled event goes on counting");
                }
                ioctl(fd, PERF_EVENT_IOC_ENABLE, 0)?;
                if !wait_until(|| count_of(fd).is_ok_and(|count| count > stopped)) {
                    return Err("an event that is enabled again does not count");
                }
                Ok(())
            })();
            close(fd);
            result?;
            if !wait_until(|| pmu::used_counters(cpu) == before) {
                return Err("a closed event leaves its counter in use");
            }
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/perf", smoke_abi_perf_pmuv3_event_of_each_cpu);

/// `_perf_ioctl(PERF_EVENT_IOC_PERIOD)` on an event that is off changes its
/// period and nothing else, and an open that fails takes no counter.
fn smoke_abi_perf_pmuv3_no_counter_while_off() -> TestResult {
    with_setup(|| {
        let Some(own) = own_pmu() else {
            return Ok(());
        };
        let before = pmu::used_counters(this_cpu());
        let sampling = PerfEventAttr {
            sample_period_or_freq: 1 << 40,
            sample_type: 1,
            flags: DISABLED,
            ..attr(PERF_TYPE_HARDWARE, HW_CPU_CYCLES)
        };
        if !own.has_irq {
            // PERF_PMU_CAP_NO_INTERRUPT.
            return match try_open(&sampling, 0, -1, -1) {
                Some(EOPNOTSUPP) => Ok(()),
                _ => Err("a PMU without an interrupt takes a sampling event"),
            };
        }
        // `armpmu_event_set_period` takes any period that is one.
        for period in [1, 9_999, i64::MAX as u64] {
            let any = PerfEventAttr {
                sample_period_or_freq: period,
                ..sampling
            };
            close(open(&any, 0, -1)?);
        }
        let fd = open(&sampling, -1, this_cpu() as i32)?;
        if set_period(fd, 1 << 63).is_ok() || set_period(fd, 0).is_ok() {
            close(fd);
            return Err("PERF_EVENT_IOC_PERIOD takes a period that is none");
        }
        set_period(fd, 1)?;
        let changed = pmu::used_counters(this_cpu());
        let count = count_of(fd)?;
        close(fd);
        if changed != before || count != 0 {
            return Err("a new period starts an event that is off");
        }
        let chain = attr(PERF_TYPE_RAW, 0x1e);
        if try_open(&chain, -1, this_cpu() as i32, -1) != Some(EINVAL)
            || pmu::used_counters(this_cpu()) != before
        {
            return Err("an open that fails is not -EINVAL, or keeps a counter");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/perf",
    smoke_abi_perf_pmuv3_no_counter_while_off
);

/// `armpmu_event_init`: what PMCEID does not name is `-ENOENT`, a number out of
/// range `-EINVAL`, and a raw event is taken as it is.
fn smoke_abi_perf_pmuv3_event_maps() -> TestResult {
    with_setup(|| {
        let mut registered = pmu::pmus();
        let Some(own) = registered.next() else {
            return Ok(());
        };
        if registered.next().is_some() {
            // Which PMU takes the event is a matter of the machine.
            return Ok(());
        }
        let counted = |event: u16| if own.caps.counts(event) { 0i64 } else { ENOENT };
        let cases = [
            (PERF_TYPE_HARDWARE, HW_CPU_CYCLES, counted(0x11)),
            (PERF_TYPE_HARDWARE, HW_INSTRUCTIONS, counted(0x08)),
            // PERF_COUNT_HW_REF_CPU_CYCLES, and one too many.
            (PERF_TYPE_HARDWARE, 9, ENOENT),
            (PERF_TYPE_HARDWARE, 10, EINVAL),
            // The PMU's type in the upper half of config.
            (
                PERF_TYPE_HARDWARE,
                u64::from(own.type_) << 32,
                counted(0x11),
            ),
            // L1-dcache-loads, iTLB-load-misses, node-loads, no such cache.
            (PERF_TYPE_HW_CACHE, 0, counted(0x04)),
            (PERF_TYPE_HW_CACHE, 0x1_0004, counted(0x02)),
            (PERF_TYPE_HW_CACHE, 7, EINVAL),
            (PERF_TYPE_RAW, 0x08, 0),
            (own.type_, 0x08, 0),
        ];
        for (type_, config, expected) in cases {
            let result = try_open(
                &PerfEventAttr {
                    flags: DISABLED,
                    ..attr(type_, config)
                },
                0,
                -1,
                -1,
            );
            match result {
                Some(fd) if fd >= 0 && expected == 0 => close(fd as u32),
                Some(error) if error < 0 && error == expected => {}
                _ => return Err("an event is not taken or refused as on Linux"),
            }
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/perf", smoke_abi_perf_pmuv3_event_maps);

/// `validate_group`: a group has at most as many events as there are counters.
fn smoke_abi_perf_pmuv3_group_fits_the_counters() -> TestResult {
    with_setup(|| {
        let Some(own) = own_pmu() else {
            return Ok(());
        };
        let cycles = attr(PERF_TYPE_RAW, CPU_CYCLES);
        let leader = open(&cycles, 0, -1)?;
        let mut fds = alloc::vec![leader];
        let mut refused = None;
        for _ in 0..pmu::MAX_COUNTERS {
            match try_open(&cycles, 0, -1, leader as i32) {
                Some(fd) if fd >= 0 => fds.push(fd as u32),
                error => {
                    refused = error;
                    break;
                }
            }
        }
        let taken = fds.len();
        for fd in fds.into_iter().rev() {
            close(fd);
        }
        let counters = own.caps.counter_mask().count_ones() - u32::from(own.caps.avoid_pmccntr);
        if refused != Some(EINVAL) || taken != counters as usize {
            return Err("a group does not have as many events as there are counters");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/perf",
    smoke_abi_perf_pmuv3_group_fits_the_counters
);

/// `arch_perf_update_userpage`: an event with `config1:rdpmc` says so, how wide
/// its counter is, and, while `kernel.perf_user_access` is on, which one it
/// has. Its value and `offset` then make the count.
fn smoke_abi_perf_pmuv3_user_page() -> TestResult {
    const CAP_USER_RDPMC: u64 = 1 << 2;
    with_setup(|| {
        if own_pmu().is_none() {
            return Ok(());
        }
        let user = PerfEventAttr {
            bp_addr_or_config1: CONFIG1_RDPMC,
            ..attr(PERF_TYPE_HARDWARE, HW_CPU_CYCLES)
        };
        // "if (!(event->attach_state & PERF_ATTACH_TASK)) return -EINVAL".
        if try_open(&user, -1, this_cpu() as i32, -1) != Some(EINVAL) {
            return Err("a CPU-wide event may be read by user space");
        }
        let fd = open(&user, 0, -1)?;
        let ring = map(fd)?;
        let access = pmu::user_access();
        let page = || crate::perf_event::user_page_for_test(fd).ok_or("no user page");
        let result = (|| {
            pmu::set_user_access(false);
            ioctl(fd, PERF_EVENT_IOC_DISABLE, 0)?;
            ioctl(fd, PERF_EVENT_IOC_ENABLE, 0)?;
            let (index, caps, width, _) = page()?;
            if index != 0 || caps & CAP_USER_RDPMC == 0 || width != 32 {
                return Err("the user page is wrong without perf_user_access");
            }
            pmu::set_user_access(true);
            ioctl(fd, PERF_EVENT_IOC_DISABLE, 0)?;
            ioctl(fd, PERF_EVENT_IOC_ENABLE, 0)?;
            if !user_count_is_right(fd)? {
                return Err("offset and the counter do not make the count");
            }
            Ok(())
        })();
        pmu::set_user_access(access);
        drop(ring);
        close(fd);
        result
    })
}
kernel_test_in!("syscall_abi/perf", smoke_abi_perf_pmuv3_user_page);

/// `armpmu_event_set_period` -> `perf_event_update_userpage`: the PMU interrupt
/// programs the counter for the next period, and the user page follows.
fn smoke_abi_perf_pmuv3_user_page_after_overflow() -> TestResult {
    with_setup(|| {
        if own_pmu().filter(|pmu| pmu.has_irq).is_none() {
            return Ok(());
        }
        let fd = open(
            &PerfEventAttr {
                sample_period_or_freq: PERIOD,
                sample_type: 1,
                flags: DISABLED,
                bp_addr_or_config1: CONFIG1_RDPMC,
                ..attr(PERF_TYPE_HARDWARE, HW_CPU_CYCLES)
            },
            0,
            -1,
        )?;
        let ring = map(fd)?;
        let access = pmu::user_access();
        pmu::set_user_access(true);
        let result = (|| {
            ioctl(fd, PERF_EVENT_IOC_ENABLE, 0)?;
            let first = crate::perf_event::user_page_word_for_test(fd, 16);
            // With interrupts masked from one count to the next, no period
            // ends in between.
            wait_with_interrupts(|| {
                narf_lib::sync::without_interrupts(|| {
                    head(fd) != 0
                        && crate::perf_event::user_page_word_for_test(fd, 16) != first
                        && user_count_is_right(fd) == Ok(true)
                })
            })
        })();
        pmu::set_user_access(access);
        drop(ring);
        close(fd);
        if !result? {
            return Err("the user page does not follow the PMU interrupt");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/perf",
    smoke_abi_perf_pmuv3_user_page_after_overflow
);

/// `time_zero` for the counter frequencies of real machines, with a counter
/// that started before and after the kernel's clock.
fn smoke_abi_perf_pmuv3_time_zero() -> TestResult {
    for hz in [19_200_000u32, 24_000_000, 54_000_000, 62_500_000] {
        // clocks_calc_mult_shift for a range of an hour.
        let shift = 24u32;
        let mult = (((1_000_000_000u64 << shift) + u64::from(hz) / 2) / u64::from(hz)) as u32;
        let nanoseconds = |cycles: u64| ((u128::from(cycles) * u128::from(mult)) >> shift) as u64;
        for epoch in [0i64, 1 << 33, -(1 << 33)] {
            // User space reads `epoch` more than the counter the clock is of.
            let own = 1u64 << 36;
            let user = own.wrapping_add_signed(epoch);
            let zero = crate::perf_event::user_time_zero(epoch as u64, mult, shift);
            let time = zero.wrapping_add(nanoseconds(user));
            if time.abs_diff(nanoseconds(own)) > 1 {
                return TestResult::Fail("time_zero is wrong for a counter frequency");
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!("syscall_abi/perf", smoke_abi_perf_pmuv3_time_zero);
