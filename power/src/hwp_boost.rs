// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// (C) Copyright 2012 Intel Corporation
// Linux sources for portions of this file:
// - drivers/cpufreq/intel_pstate.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/master/drivers/cpufreq/intel_pstate.c
//   Original authors: Dirk Brandewie
// Linux kernel credits: see LICENSES.md.
// Modified for NARF, 2026-12-28. intel_pstate_hwp_boost_up,
// intel_pstate_hwp_boost_down, intel_pstate_update_util_hwp_local,
// intel_pstate_acpi_pm_profile_server and store_hwp_dynamic_boost are adapted
// from that file. The timer tick and the end of an I/O wait call them, instead
// of the scheduler's utilization hook.

//! `hwp_dynamic_boost`: more performance for a CPU whose tasks wait for I/O.
//!
//! Such a CPU is idle most of the time, so that the hardware picks a low
//! frequency, and the short work between two requests takes long. When two waits
//! end on it within two ticks, the minimum of its HWP request goes up in steps:
//! half way to the guaranteed performance, that, and then the maximum. It goes
//! back when nothing happened on the CPU for 3 ms.
//!
//! The boost is on by default where the firmware calls the machine an enterprise
//! or performance server, and `/sys/devices/system/cpu/intel_pstate/`
//! `hwp_dynamic_boost` switches it. The performance policy has no use for it.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering};

use narf_arch::x86_64::msr::wrmsr_or_gp_nested;
use narf_filesystem::FsError;
use narf_lib::percpu::MAX_CPUS;

use crate::cpufreq::Policy;
use crate::pstate::MSR_IA32_HWP_REQUEST;

/// `hwp_boost_hold_time_ns`.
const HOLD_NS: u64 = 3_000_000;

/// `hwp_boost`.
static ON: AtomicBool = AtomicBool::new(false);

/// What the boost knows of a CPU.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Boost {
    /// `hwp_req_cached`: the request without a boost.
    request: u32,
    guaranteed: u8,
    /// `hwp_boost_min`: the minimum that the CPU has now, 0 without a boost.
    boosted_min: u8,
    last_update: u64,
    last_io_update: u64,
}

impl Boost {
    /// `intel_pstate_hwp_boost_up`: the request to write.
    fn up(&mut self, now: u64) -> Option<u32> {
        let [min_limit, max_limit, ..] = self.request.to_le_bytes();
        // "If max and min are equal or already at max, nothing to boost".
        if max_limit == min_limit || self.boosted_min >= max_limit {
            return None;
        }
        if self.boosted_min == 0 {
            self.boosted_min = min_limit;
        }
        // "level at half way mark between min and guranteed".
        let half = ((u16::from(self.guaranteed) + u16::from(min_limit)) >> 1) as u8;
        self.boosted_min = if self.boosted_min < half {
            half
        } else if self.boosted_min < self.guaranteed {
            self.guaranteed
        } else if self.boosted_min == self.guaranteed && max_limit != self.guaranteed {
            max_limit
        } else {
            return None;
        };
        self.last_update = now;
        Some((self.request & !0xff) | u32::from(self.boosted_min))
    }

    /// `intel_pstate_hwp_boost_down`: the request to write.
    fn down(&mut self, now: u64) -> Option<u32> {
        let expired = now > self.last_update.saturating_add(HOLD_NS);
        self.last_update = now;
        if self.boosted_min == 0 || !expired {
            return None;
        }
        self.boosted_min = 0;
        Some(self.request)
    }

    /// `intel_pstate_update_util_hwp_local`. `io`: a wait for I/O has ended
    /// (`SCHED_CPUFREQ_IOWAIT`).
    fn update(&mut self, now: u64, io: bool) -> Option<u32> {
        if !io {
            return self.down(now);
        }
        // "If we receive at least two in two consecutive ticks, then we treat as
        // boost candidate."
        let again = now < self.last_io_update.saturating_add(2 * narf_time::TICK_NSEC);
        self.last_io_update = now;
        match again {
            true => self.up(now),
            false => None,
        }
    }
}

/// A CPU's [`Boost`]. Only the CPU itself uses it, with interrupts masked.
#[derive(Debug)]
#[repr(align(64))]
struct Slot {
    /// `update_util_set`: the policy in effect may be boosted.
    armed: AtomicBool,
    request: AtomicU32,
    guaranteed: AtomicU8,
    boosted_min: AtomicU8,
    last_update: AtomicU64,
    last_io_update: AtomicU64,
}

impl Slot {
    const fn new() -> Self {
        Self {
            armed: AtomicBool::new(false),
            request: AtomicU32::new(0),
            guaranteed: AtomicU8::new(0),
            boosted_min: AtomicU8::new(0),
            last_update: AtomicU64::new(0),
            last_io_update: AtomicU64::new(0),
        }
    }

    /// The request to write, if the boost changes.
    fn update(&self, now: u64, io: bool) -> Option<u32> {
        if !self.armed.load(Ordering::Relaxed) {
            return None;
        }
        let mut boost = Boost {
            request: self.request.load(Ordering::Relaxed),
            guaranteed: self.guaranteed.load(Ordering::Relaxed),
            boosted_min: self.boosted_min.load(Ordering::Relaxed),
            last_update: self.last_update.load(Ordering::Relaxed),
            last_io_update: self.last_io_update.load(Ordering::Relaxed),
        };
        let write = boost.update(now, io);
        self.boosted_min.store(boost.boosted_min, Ordering::Relaxed);
        self.last_update.store(boost.last_update, Ordering::Relaxed);
        self.last_io_update
            .store(boost.last_io_update, Ordering::Relaxed);
        write
    }

    /// The CPU's request is written without a boost.
    fn set_request(&self, request: u32, guaranteed: u8, armed: bool) {
        self.request.store(request, Ordering::Relaxed);
        self.guaranteed.store(guaranteed, Ordering::Relaxed);
        self.boosted_min.store(0, Ordering::Relaxed);
        self.armed.store(armed, Ordering::Relaxed);
    }
}

static SLOTS: [Slot; MAX_CPUS] = [const { Slot::new() }; MAX_CPUS];

/// `intel_pstate_update_util_hwp`.
#[inline(never)]
fn update(io: bool) {
    narf_lib::sync::without_interrupts(|| {
        let Some(slot) = SLOTS.get(narf_lib::percpu::current_cpu()) else {
            return;
        };
        if let Some(request) = slot.update(narf_time::monotonic_ns(), io) {
            let _ = wrmsr_or_gp_nested(MSR_IA32_HWP_REQUEST, u64::from(request));
        }
    });
}

/// In every tick of a CPU, in hard interrupt context.
#[inline]
pub(crate) fn tick() {
    if ON.load(Ordering::Relaxed) {
        update(false);
    }
}

/// A task goes on after it waited for I/O, on the running CPU.
fn io_wait_ended() {
    if ON.load(Ordering::Relaxed) {
        update(true);
    }
}

/// The request of the running CPU is now `request`, with interrupts masked. The
/// boost starts from there: `intel_pstate_hwp_set`,
/// `intel_pstate_set_update_util_hook` and `intel_pstate_clear_update_util_hook`.
pub(crate) fn set_request(request: u32, guaranteed: u8, policy: Policy) {
    if let Some(slot) = SLOTS.get(narf_lib::percpu::current_cpu()) {
        // The minimum is not above what userspace asked for by a speed.
        let armed = matches!(policy, Policy::Balanced | Policy::Powersave);
        slot.set_request(request, guaranteed, armed);
    }
}

/// `cpu` goes offline (`intel_pstate_clear_update_util_hook`): what it writes to
/// its request from here on, it writes before it takes another interrupt.
pub(crate) fn disarm(cpu: usize) {
    if let Some(slot) = SLOTS.get(cpu) {
        slot.armed.store(false, Ordering::Release);
    }
}

/// `intel_pstate_acpi_pm_profile_server`, for the FADT's `preferred_profile`.
fn server(preferred_profile: u8) -> bool {
    const PM_ENTERPRISE_SERVER: u8 = 4;
    const PM_PERFORMANCE_SERVER: u8 = 7;
    matches!(
        preferred_profile,
        PM_ENTERPRISE_SERVER | PM_PERFORMANCE_SERVER
    )
}

fn set(on: bool) {
    if on {
        narf_scheduler::set_io_wait_end_hook(io_wait_ended);
    }
    ON.store(on, Ordering::Relaxed);
}

/// `intel_pstate_init_cpu`: servers have it on.
pub(crate) fn init() {
    let profile = narf_acpi::fadt_pm().map_or(0, |fadt| fadt.preferred_pm_profile);
    if server(profile) {
        set(true);
    }
}

/// `hwp_dynamic_boost`.
pub(crate) fn enabled() -> bool {
    ON.load(Ordering::Relaxed)
}

/// `store_hwp_dynamic_boost`.
pub(crate) fn store(data: &[u8]) -> Result<(), FsError> {
    let input = core::str::from_utf8(data)
        .ok()
        .and_then(|text| narf_filesystem::fsopts::kstrtouint(text, 10))
        .ok_or(FsError::InvalidData)?;
    set(input != 0);
    // `intel_pstate_update_policies`: a CPU that is boosted goes back.
    crate::cpufreq::rewrite_hwp_requests();
    Ok(())
}

#[doc(hidden)]
pub(crate) fn __reset_for_test() {
    ON.store(false, Ordering::Relaxed);
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    const MS: u64 = 1_000_000;

    /// The steps of `intel_pstate_hwp_boost_up`, with the cases of its comment.
    fn smoke_intel_hwp_boost_steps_match_linux() -> TestResult {
        let steps = |min: u8, guaranteed: u8, max: u8| {
            let mut boost = Boost {
                request: u32::from_le_bytes([min, max, 0, 0x80]),
                guaranteed,
                ..Boost::default()
            };
            core::array::from_fn::<Option<[u8; 4]>, 4, _>(|_| boost.up(0).map(u32::to_le_bytes))
        };
        let to = |min: u8, max: u8| Some([min, max, 0, 0x80]);
        for (min, guaranteed, max, expected) in [
            (40, 40, 40, [None; 4]),
            (24, 24, 40, [to(40, 40), None, None, None]),
            (8, 40, 40, [to(24, 40), to(40, 40), None, None]),
            (8, 24, 40, [to(16, 40), to(24, 40), to(40, 40), None]),
        ] {
            if steps(min, guaranteed, max) != expected {
                return TestResult::Fail("the minimum does not go up in Linux's steps");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("power/hwp_boost", smoke_intel_hwp_boost_steps_match_linux);

    /// `intel_pstate_update_util_hwp_local` and `intel_pstate_hwp_boost_down`:
    /// one wait for I/O alone is nothing, and the boost ends after 3 ms without
    /// a tick.
    fn smoke_intel_hwp_boost_comes_and_goes() -> TestResult {
        let slot = Slot::new();
        let plain = u32::from_le_bytes([8, 40, 0, 0x80]);
        slot.set_request(plain, 24, false);
        if slot.update(100 * MS, true).is_some() || slot.update(100 * MS, true).is_some() {
            return TestResult::Fail("a CPU with the performance policy is boosted");
        }
        slot.set_request(plain, 24, true);
        let boosted = |min: u8| Some(u32::from_le_bytes([min, 40, 0, 0x80]));
        let ticks = 2 * narf_time::TICK_NSEC;
        for (now, io, expected) in [
            (200 * MS, true, None),
            // Two ticks later is too late.
            (200 * MS + ticks, true, None),
            (200 * MS + 2 * ticks - 1, true, boosted(16)),
            (200 * MS + 2 * ticks, true, boosted(24)),
            // Every tick starts the hold time again.
            (203 * MS + 2 * ticks, false, None),
            (206 * MS + 2 * ticks, false, None),
            (209 * MS + 2 * ticks + 1, false, Some(plain)),
            (220 * MS, false, None),
        ] {
            if slot.update(now, io) != expected {
                return TestResult::Fail("a boost does not come and go as in Linux");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("power/hwp_boost", smoke_intel_hwp_boost_comes_and_goes);

    /// `intel_pstate_acpi_pm_profile_server`.
    fn smoke_intel_hwp_boost_is_for_servers() -> TestResult {
        let servers = (0..=8).filter(|&profile| server(profile));
        if servers.ne([4, 7]) {
            return TestResult::Fail("the wrong machines have the boost on");
        }
        TestResult::Pass
    }
    kernel_test_in!("power/hwp_boost", smoke_intel_hwp_boost_is_for_servers);
}
