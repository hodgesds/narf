// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (ecd997b0189a):
// drivers/gpu/drm/amd/pm/swsmu/smu11/smu_v11_0.c (smu_v11_0_irq_process),
// drivers/gpu/drm/amd/pm/swsmu/smu13/smu_v13_0.c (smu_v13_0_irq_process),
// drivers/gpu/drm/amd/pm/swsmu/amdgpu_smu.c (smu_throttling_logging_work_fn),
// drivers/gpu/drm/amd/amdgpu/amdgpu_device.c (throttling_logging_rs),
// include/linux/ratelimit.h (the interval/burst contract of __ratelimit).
// Linux kernel credits: see LICENSES.md.

//! PMFW thermal-throttling interrupt accounting for the SMU generations
//! whose Linux handler takes it (`smu_v11_0_irq_process`,
//! `smu_v13_0_irq_process`; `smu_v14_0_irq_process` does not).
//!
//! Throttling is reported by PMFW through the MP1 SMU-to-driver software
//! interrupt with context `SMU_IH_INTERRUPT_CONTEXT_ID_THERMAL_THROTTLING`.
//! Linux counts every one (`smu->throttle_int_counter`) and, at most once per
//! `throttling_logging_rs` interval, queues `throttling_logging_work`, which
//! calls the ASIC's `log_thermal_throttling_event`. Nothing samples the
//! metrics table's throttler status on a timer.
//!
//! The ASIC hook exists for arcturus, aldebaran and smu_v13_0_6 only.
//! sienna_cichlid (Navi2x) and smu_v13_0_0 (Navi31) leave it NULL, so on
//! those the admitted work logs nothing; the count is the whole report.
use core::sync::atomic::{AtomicU64, Ordering};
use narf_lib::sync::SharedRegistryLock;

/// `ratelimit_state_init(&adev->throttling_logging_rs, (60 - 1) * HZ, 1)`.
// linux: n/a ((60 - 1) * HZ in amdgpu_device.c:amdgpu_device_init)
pub(crate) const LOG_INTERVAL_NS: u64 = 59 * 1_000_000_000;
// linux: n/a (burst 1 in amdgpu_device.c:amdgpu_device_init)
pub(crate) const LOG_BURST: u32 = 1;

/// A window of `interval_ns` admitting `burst` events: the contract of
/// Linux's `__ratelimit`. The window opens at the first event and reopens
/// at the first event after it has run out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Window {
    interval_ns: u64,
    burst: u32,
    /// Start of the current window; None before the first event.
    begin: Option<u64>,
    left: u32,
}
impl Window {
    const fn new(interval_ns: u64, burst: u32) -> Self {
        Self {
            interval_ns,
            burst,
            begin: None,
            left: 0,
        }
    }
    fn admit(&mut self, now_ns: u64) -> bool {
        match self.begin {
            Some(begin) if now_ns.saturating_sub(begin) <= self.interval_ns => {}
            _ => {
                self.begin = Some(now_ns);
                self.left = self.burst;
            }
        }
        if self.left == 0 {
            return false;
        }
        self.left -= 1;
        true
    }
}

/// One GPU's throttling interrupt state.
#[derive(Debug)]
pub(crate) struct Throttling {
    /// `smu->throttle_int_counter`.
    count: AtomicU64,
    /// `adev->throttling_logging_rs`.
    window: SharedRegistryLock<Window>,
}
impl Throttling {
    pub(crate) const fn new() -> Self {
        Self {
            count: AtomicU64::new(0),
            window: SharedRegistryLock::new(Window::new(LOG_INTERVAL_NS, LOG_BURST)),
        }
    }
    /// One THERMAL_THROTTLING interrupt at `now_ns`: counted always; true
    /// when the caller should run the ASIC's `log_thermal_throttling_event`
    /// (Linux `schedule_work(&smu->throttling_logging_work)`).
    pub(crate) fn interrupt(&self, now_ns: u64) -> bool {
        self.count.fetch_add(1, Ordering::Relaxed);
        self.window.lock().admit(now_ns)
    }
    /// `smu->throttle_int_counter`.
    pub(crate) fn count(&self) -> u64 {
        self.count.load(Ordering::Relaxed)
    }
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_smu_throttle_tests.rs"]
mod tests;
