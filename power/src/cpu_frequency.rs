// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Read-only CPU frequency telemetry for `/proc/cpuinfo`.
//!
//! Like Linux `arch_freq_get_on_cpu` (`arch/x86/kernel/cpu/aperfmperf.c`),
//! report the CPU reference clock times delta APERF / delta MPERF over the
//! CPU's last scheduler tick: busy frequency, excluding idle time. Each CPU
//! reads its own counters in its tick ([`crate::freq_invariance`]), so every
//! figure covers about a millisecond of that CPU's busy time, and the threads
//! of one core report the frequency they share over windows that differ by
//! at most a tick, not over 100 ms windows each in a phase of its own.
//! Governor requests and the invariant TSC alone are not current CPU
//! frequency. Proc readers only copy the counts of the last tick.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use narf_arch::x86_64::{cpuid::cpuid, tsc};
use narf_lib::sync::without_interrupts;

use crate::freq_invariance::TickSample;

/// `MAX_SAMPLE_AGE`: `HZ / 50` jiffies, 20 ms. An older sample means that the
/// CPU's tick stopped (idle) or that its counters could not be read.
const MAX_SAMPLE_AGE_MS: u64 = 1000 / 50;
static STARTED: AtomicBool = AtomicBool::new(false);

/// Busy frequency in kHz over the last tick of `cpu`; unavailable before its
/// second tick, after a counter reset/read failure, or while its tick is
/// stopped (no tick in the last 20 ms). No MSR, remote call, allocation or
/// wait occurs in the reader.
pub fn current_khz(cpu: u32) -> Option<u64> {
    if !narf_lib::smp::is_online(cpu) {
        return None;
    }
    let sample = crate::freq_invariance::last_tick(cpu as usize);
    let sample = fresh(sample, narf_time::now_cycles(), tsc::frequency_hz())?;
    measured_khz(sample, reference_khz()?)
}

/// The sample, if it was taken within [`MAX_SAMPLE_AGE_MS`] of `now`. The
/// TSCs of two CPUs may differ by a little, so a sample a little ahead of
/// `now` is as good.
fn fresh(sample: Option<TickSample>, now: u64, clock_hz: u64) -> Option<TickSample> {
    let sample = sample?;
    let max_age = clock_hz.checked_mul(MAX_SAMPLE_AGE_MS)? / 1000;
    (clock_hz != 0 && now.abs_diff(sample.at) <= max_age).then_some(sample)
}

/// `cpu_khz * acnt / mcnt`.
fn measured_khz(sample: TickSample, reference_khz: u64) -> Option<u64> {
    if reference_khz == 0 || sample.aperf == 0 || sample.mperf == 0 {
        return None;
    }
    let khz = u128::from(reference_khz) * u128::from(sample.aperf) / u128::from(sample.mperf);
    u64::try_from(khz).ok().filter(|&khz| khz != 0)
}

fn supported() -> bool {
    // SAFETY: CPUID leaf 0 is architectural; leaf 6 is guarded by its maximum.
    unsafe { cpuid(0, 0).0 >= 6 && cpuid(6, 0).2 & 1 != 0 }
}

fn reference_hz() -> Option<u64> {
    // Linux uses cpu_khz, not necessarily tsc_khz. Prefer the CPU's base
    // rate (CPUID 16h or AMD P0) independently of timer calibration.
    without_interrupts(|| {
        if let Some(hz) = tsc::__from_cpuid_16h() {
            return Some(hz);
        }
        let amd_p0 = tsc::calibrate_via_amd_pstate0();
        if amd_p0 != 0 {
            return Some(amd_p0);
        }
        // A calibrated invariant TSC is the fallback reference when no
        // separate base rate is exposed. A variable TSC is not a base rate.
        // SAFETY: extended maximum is architectural; leaf 7 is guarded.
        let invariant = unsafe {
            cpuid(0x8000_0000, 0).0 >= 0x8000_0007 && cpuid(0x8000_0007, 0).3 & (1 << 8) != 0
        };
        let hz = tsc::frequency_hz();
        (invariant && hz != 0).then_some(hz)
    })
}

static REFERENCE_KHZ: AtomicU64 = AtomicU64::new(0);
static REFERENCE_KHZ_COMPUTED: AtomicBool = AtomicBool::new(false);

/// Cached reference frequency in kHz (CPUID 0x16 base / AMD P0 /
/// invariant-TSC fallback) — the nominal anchor for the Linux
/// `cppc_perf_to_khz` conversion. `None` when no reference is
/// available. Safe to call from initcall context; it is also the
/// `cpu_khz` that `/proc/cpuinfo` scales tick counts by.
pub fn reference_khz() -> Option<u64> {
    if REFERENCE_KHZ_COMPUTED.load(Ordering::Acquire) {
        let khz = REFERENCE_KHZ.load(Ordering::Acquire);
        return (khz != 0).then_some(khz);
    }
    let khz = reference_hz().map(|hz| hz / 1000).unwrap_or(0);
    REFERENCE_KHZ.store(khz, Ordering::Release);
    REFERENCE_KHZ_COMPUTED.store(true, Ordering::Release);
    (khz != 0).then_some(khz)
}

/// Test-only override for the cached reference frequency, so sysfs
/// round-trip tests do not depend on the host CPUID. Follows the
/// existing `__reset_for_test` / `__force_backend_for_test` pattern.
#[doc(hidden)]
pub fn __set_reference_khz_for_test(khz: u64) {
    REFERENCE_KHZ.store(khz, Ordering::Release);
    REFERENCE_KHZ_COMPUTED.store(true, Ordering::Release);
}

/// Test-only reset for the cached reference frequency.
#[doc(hidden)]
pub fn __reset_reference_khz_for_test() {
    REFERENCE_KHZ.store(0, Ordering::Release);
    REFERENCE_KHZ_COMPUTED.store(false, Ordering::Release);
}

// The per-CPU fields of `/proc/cpuinfo` come from CPUID on that CPU.
async fn record_cpu_info() {
    narf_filesystem::procfs::record_current_cpu_info();
}

// Register once on the BSP, so creating the shared CPU hierarchy cannot
// race another CPU. The read itself is local cache access.
fn install_sysfs_reader(
    cpu_dir: &narf_lib::tcb_arena::TcbArc<narf_filesystem::sysfs::Kobject>,
    cpu: u32,
    measure: fn(u32) -> Option<u64>,
) {
    use narf_filesystem::sysfs::kobject_add_attr;
    let policy = crate::sysfs_bridge::cpufreq_policy(cpu_dir, cpu);
    kobject_add_attr(&policy, "scaling_cur_freq", move || {
        measure(cpu).map_or_else(alloc::string::String::new, |khz| alloc::format!("{khz}\n"))
    });
}

/// Install the proc reader independently of whether a writable HWP/CPPC
/// governor backend was admitted. The counts it reads are taken in every
/// CPU's tick once [`crate::freq_invariance::install`] ran.
pub fn start() {
    narf_filesystem::procfs::install_cpu_frequency_hook(current_khz);
    if STARTED.swap(true, Ordering::AcqRel) {
        return;
    }
    narf_filesystem::procfs::record_current_cpu_info();
    // Probe the reference once here, so that readers only copy the cache.
    let _ = reference_khz();
    let cpu_dir = supported().then(|| {
        use narf_filesystem::sysfs::{get_or_create_child, get_root};
        let devices = get_or_create_child(&get_root(), "devices");
        let system = get_or_create_child(&devices, "system");
        get_or_create_child(&system, "cpu")
    });
    for cpu in 0..narf_lib::percpu::MAX_CPUS {
        if !narf_lib::smp::is_online(cpu as u32) {
            continue;
        }
        if let Some(dir) = &cpu_dir {
            install_sysfs_reader(dir, cpu as u32, current_khz);
        }
        let mut spec = narf_scheduler::TaskSpec::unthrottled();
        spec.affinity =
            narf_scheduler::Affinity::pinned(narf_scheduler::affinity::CpuId(cpu as u32));
        narf_scheduler::spawn_with_spec(record_cpu_info(), spec);
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_scaling_cur_freq_exposes_measured_khz() -> TestResult {
        let root = narf_filesystem::sysfs::Kobject::new_root("cpu");
        for cpu in [0, 1] {
            install_sysfs_reader(&root, cpu, |id| (id == 1).then_some(2_345_678));
            let target = root
                .get_child(&alloc::format!("cpu{cpu}"))
                .and_then(|dev| dev.get_symlink("cpufreq"));
            if target != Some(alloc::format!("../cpufreq/policy{cpu}")) {
                return TestResult::Fail("cpuN/cpufreq must link to that CPU's policy");
            }
            let value = root
                .get_child("cpufreq")
                .and_then(|dir| dir.get_child(&alloc::format!("policy{cpu}")))
                .and_then(|policy| policy.attr_show("scaling_cur_freq"));
            if value.as_deref() != Some(if cpu == 1 { "2345678\n" } else { "" }) {
                return TestResult::Fail("scaling_cur_freq must use this CPU's fresh kHz sample");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "power/frequency",
        smoke_scaling_cur_freq_exposes_measured_khz
    );

    fn smoke_frequency_uses_busy_counter_deltas() -> TestResult {
        // A 4.7 GHz reference with boost at 120%, then a slower 50% tick.
        // When the tick was does not matter; idle time must not dilute busy
        // MHz.
        for (aperf, mperf, at, expected) in [
            (1200, 1000, 10, 5_640_000),
            (500, 1000, 1_000_000, 2_350_000),
            (1000, 1000, 20, 4_700_000),
        ] {
            let sample = TickSample { aperf, mperf, at };
            if measured_khz(sample, 4_700_000) != Some(expected) {
                return TestResult::Fail(
                    "frequency used totals, wall time or requested performance",
                );
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("power/frequency", smoke_frequency_uses_busy_counter_deltas);

    fn smoke_frequency_rejects_invalid_and_stale_samples() -> TestResult {
        for (aperf, mperf) in [(0, 100), (100, 0), (u64::MAX, 1), (1, 4_700_001)] {
            let sample = TickSample {
                aperf,
                mperf,
                at: 20,
            };
            if measured_khz(sample, 4_700_000).is_some() {
                return TestResult::Fail("invalid frequency sample accepted");
            }
        }
        let sample = TickSample {
            aperf: 200,
            mperf: 300,
            at: 100,
        };
        if measured_khz(sample, 0).is_some() {
            return TestResult::Fail("uncalibrated reference reported a frequency");
        }
        // A 1 kHz clock: Linux's MAX_SAMPLE_AGE of 20 ms is 20 cycles. A
        // sample as old as the 100 ms of a timer of its own is stale.
        let fresh_at = |now, clock_hz| fresh(Some(sample), now, clock_hz);
        if fresh_at(120, 1000) != Some(sample)
            || fresh_at(80, 1000) != Some(sample)
            || fresh_at(121, 1000).is_some()
            || fresh_at(200, 1000).is_some()
            || fresh_at(79, 1000).is_some()
            || fresh_at(100, 0).is_some()
            || fresh(None, 100, 1000).is_some()
        {
            return TestResult::Fail("stale or absent frequency exposed");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "power/frequency",
        smoke_frequency_rejects_invalid_and_stale_samples
    );

    // `/proc/cpuinfo` reports for a CPU the counts of its own last tick, the
    // ones the scheduler scales its load by, not a sample of its own.
    fn smoke_frequency_reports_last_tick() -> TestResult {
        if !supported() {
            return TestResult::Skip("no APERF/MPERF on this CPU");
        }
        let clock_hz = tsc::frequency_hz();
        if clock_hz == 0 {
            return TestResult::Skip("TSC not calibrated");
        }
        // Run for a few ticks, so that this CPU has counts of a recent one.
        let until = narf_time::now_cycles().saturating_add(clock_hz / 50);
        while narf_time::now_cycles() < until {
            core::hint::spin_loop();
        }
        // The tick of this CPU cannot change the counts while it is masked.
        without_interrupts(|| {
            let cpu = narf_lib::percpu::current_cpu();
            let Some(sample) = crate::freq_invariance::last_tick(cpu) else {
                return TestResult::Skip("this CPU keeps no tick counts");
            };
            let now = narf_time::now_cycles();
            if now.saturating_sub(sample.at) > clock_hz / 100 {
                return TestResult::Skip("the tick of this CPU is stopped");
            }
            let Some(reference) = reference_khz() else {
                return TestResult::Skip("no reference frequency");
            };
            if current_khz(cpu as u32) != measured_khz(sample, reference) {
                return TestResult::Fail("cpu MHz is not that of the CPU's last tick");
            }
            TestResult::Pass
        })
    }
    kernel_test_in!("power/frequency", smoke_frequency_reports_last_tick);
}
