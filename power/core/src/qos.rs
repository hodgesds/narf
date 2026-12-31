// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The CPU latency limits that programs and drivers may ask for: the
//! `PM_QOS_MIN` constraints of Linux v7.4 `kernel/power/qos.c`.
//!
//! - [`CPU_LATENCY`] bounds the exit latency of the idle states of a running
//!   system (`cpu_latency_qos_limit`).
//! - [`CPU_WAKEUP_LATENCY`] bounds it in a sleep of the system too
//!   (`cpu_wakeup_latency_qos_limit`): suspend-to-idle takes no deeper state.
//!
//! A limit is in microseconds. The smallest request counts. User space makes
//! one with an open `/dev/cpu_dma_latency` or `/dev/cpu_wakeup_latency`
//! (`narf_power::cpu_latency_dev`).

use core::sync::atomic::{AtomicI32, AtomicU64, Ordering};

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbVec;

/// `PM_QOS_CPU_LATENCY_DEFAULT_VALUE`.
pub const CPU_LATENCY_DEFAULT_US: i32 = 2_000_000_000;
/// `PM_QOS_RESUME_LATENCY_NO_CONSTRAINT`.
pub const NO_CONSTRAINT_US: i32 = i32::MAX;

/// `cpu_latency_constraints`.
pub static CPU_LATENCY: LatencyConstraints = LatencyConstraints::new(CPU_LATENCY_DEFAULT_US);
/// `cpu_wakeup_latency_constraints`.
pub static CPU_WAKEUP_LATENCY: LatencyConstraints = LatencyConstraints::new(NO_CONSTRAINT_US);

/// `struct pm_qos_constraints` of type `PM_QOS_MIN`.
#[derive(Debug)]
pub struct LatencyConstraints {
    /// The requests by their id.
    requests: IrqSafeSpinLock<TcbVec<(u64, i32)>>,
    /// `target_value`, for a reader without the lock.
    target: AtomicI32,
    /// `default_value`: a request without a wish of its own.
    default_value: i32,
}

impl LatencyConstraints {
    pub const fn new(default_value: i32) -> Self {
        Self {
            requests: IrqSafeSpinLock::new(TcbVec::new()),
            target: AtomicI32::new(default_value),
            default_value,
        }
    }

    /// `pm_qos_read_value`.
    #[inline]
    pub fn limit_us(&self) -> i32 {
        self.target.load(Ordering::Relaxed)
    }

    /// `pm_qos_update_target`: change the requests, and say whether the limit
    /// is another one now.
    fn change(&self, f: impl FnOnce(&mut TcbVec<(u64, i32)>)) -> bool {
        let mut requests = self.requests.lock();
        f(&mut requests);
        let limit = requests
            .iter()
            .map(|&(_, value)| value)
            .min()
            .unwrap_or(self.default_value);
        self.target.swap(limit, Ordering::Relaxed) != limit
    }

    /// `PM_QOS_ADD_REQ` with the default value, which limits nothing yet.
    pub fn add(&'static self) -> LatencyRequest {
        static NEXT_ID: AtomicU64 = AtomicU64::new(1);
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        self.change(|requests| requests.push((id, self.default_value)));
        LatencyRequest {
            constraints: self,
            id,
        }
    }
}

/// `struct pm_qos_request`: it counts until it is removed or dropped.
#[derive(Debug)]
pub struct LatencyRequest {
    constraints: &'static LatencyConstraints,
    id: u64,
}

impl LatencyRequest {
    /// `PM_QOS_UPDATE_REQ`. Returns whether the limit changed.
    pub fn update(&self, value_us: i32) -> bool {
        self.constraints.change(|requests| {
            for request in requests.iter_mut().filter(|r| r.0 == self.id) {
                request.1 = value_us;
            }
        })
    }

    /// `PM_QOS_REMOVE_REQ`. Returns whether the limit changed.
    pub fn remove(&self) -> bool {
        self.constraints
            .change(|requests| requests.retain(|r| r.0 != self.id))
    }
}

impl Drop for LatencyRequest {
    fn drop(&mut self) {
        self.remove();
    }
}

/// `cpuidle_governor_latency_req` without the CPU's own limit, in microseconds:
/// a limit for a wakeup from a sleep holds in a running system as well.
#[inline]
pub(crate) fn governor_limit_us() -> u64 {
    let limit = CPU_LATENCY.limit_us().min(CPU_WAKEUP_LATENCY.limit_us());
    u64::try_from(limit).unwrap_or(0)
}

/// `cpu_wakeup_latency_qos_limit`, in microseconds.
pub fn cpu_wakeup_latency_limit_us() -> u64 {
    u64::try_from(CPU_WAKEUP_LATENCY.limit_us()).unwrap_or(0)
}
