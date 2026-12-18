// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Watchdog timeout policy (issue #1049).
//!
//! Watchdog support is absent (WDDT parsed, consumed by
//! nothing). The policy decision every watchdog driver shares:
//! clamp the requested timeout to hardware bounds, derive a
//! ping interval with margin, and honour nowayout.

/// Hardware timeout bounds and DT request.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct WatchdogPolicy {
    /// Requested timeout seconds (DT timeout-sec), 0 = default.
    pub requested_sec: u32,
    /// Hardware minimum timeout, milliseconds.
    pub hw_min_ms: u32,
    /// Hardware maximum timeout, milliseconds.
    pub hw_max_ms: u32,
    /// Once started, cannot be stopped.
    pub nowayout: bool,
}

pub const DEFAULT_TIMEOUT_SEC: u32 = 60;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct WatchdogPlan {
    /// Timeout to program, milliseconds.
    pub timeout_ms: u32,
    /// Ping at least this often, milliseconds: half the
    /// timeout, so one missed ping is survivable.
    pub ping_interval_ms: u32,
    pub nowayout: bool,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum WatchdogError {
    /// Hardware bounds are inverted or zero.
    BadHardwareBounds,
}

pub fn plan(policy: WatchdogPolicy) -> Result<WatchdogPlan, WatchdogError> {
    if policy.hw_max_ms == 0 || policy.hw_min_ms > policy.hw_max_ms {
        return Err(WatchdogError::BadHardwareBounds);
    }
    let requested_ms = if policy.requested_sec == 0 {
        DEFAULT_TIMEOUT_SEC * 1000
    } else {
        policy.requested_sec.saturating_mul(1000)
    };
    let timeout_ms = requested_ms.clamp(policy.hw_min_ms, policy.hw_max_ms);
    Ok(WatchdogPlan {
        timeout_ms,
        ping_interval_ms: (timeout_ms / 2).max(1),
        nowayout: policy.nowayout,
    })
}

/// Whether a stop request is honoured.
pub fn may_stop(plan: WatchdogPlan) -> bool {
    !plan.nowayout
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(requested: u32) -> WatchdogPolicy {
        WatchdogPolicy {
            requested_sec: requested,
            hw_min_ms: 100,
            hw_max_ms: 120_000,
            nowayout: false,
        }
    }

    #[test]
    fn clamping_and_ping_interval() {
        let p = plan(policy(30)).expect("plan");
        assert_eq!(p.timeout_ms, 30_000);
        assert_eq!(p.ping_interval_ms, 15_000);
        assert_eq!(plan(policy(0)).expect("default").timeout_ms, 60_000);
        assert_eq!(plan(policy(9999)).expect("clamp hi").timeout_ms, 120_000);
        let mut tiny = policy(0);
        tiny.hw_min_ms = 90_000;
        tiny.hw_max_ms = 120_000;
        assert_eq!(plan(tiny).expect("clamp lo").timeout_ms, 90_000);
    }

    #[test]
    fn bounds_and_nowayout() {
        let mut bad = policy(30);
        bad.hw_min_ms = 200_000;
        assert_eq!(plan(bad), Err(WatchdogError::BadHardwareBounds));
        let mut nw = policy(30);
        nw.nowayout = true;
        assert!(!may_stop(plan(nw).expect("plan")));
        assert!(may_stop(plan(policy(30)).expect("plan")));
    }
}
