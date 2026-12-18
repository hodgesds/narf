// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! rtl8192de LPS sleep/wake execution plan (Refs #2988).
//!
//! The RF-state accounting landed; execution stays blocked on
//! the #2989 receipt protocol (no source-defined Null-PM ACK
//! producer on the DE path, matching Linux). What can be
//! completed now is the plan execution will follow the moment
//! a receipt source exists: the TIM/DTIM sleep-interval
//! decision, the Null-PM announcement, the RF sleep write,
//! and the wake path with its beacon-miss guard. Encoding the
//! plan as a checked step list means the unblocking slice is
//! wiring, not design.
//!
//! This module renders sleep and wake plans from the LPS
//! state facts. It does not authorise execution: every plan
//! carries `receipt_required`, and the executor must refuse
//! to run a sleep plan until a receipt protocol is sourced
//! (#2989 decision: design-only until then).

/// LPS state facts from the association.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LpsFacts {
    /// Associated to a BSS.
    pub associated: bool,
    /// TIM indicates buffered traffic for us.
    pub tim_buffered: bool,
    /// DTIM period in beacons.
    pub dtim_period: u8,
    /// Beacon interval in TU (1024 µs units).
    pub beacon_interval_tu: u16,
    /// Traffic recently active (TX/RX within the idle window).
    pub traffic_active: bool,
    /// Null-PM ACK receipt protocol sourced (#2989). Until
    /// true, sleep plans are design-only.
    pub receipt_sourced: bool,
}

/// One LPS execution step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LpsStep {
    /// Send Null-PM frame announcing power-save to the AP.
    SendNullPm {
        /// Power-management bit set (sleeping) or clear (awake).
        pm_bit: bool,
    },
    /// Wait for the Null-PM ACK receipt. The step #2989 blocks.
    AwaitNullPmAck {
        /// Timeout in milliseconds.
        timeout_ms: u32,
    },
    /// Write RF sleep state (rtl_ps_set_rf_state equivalent).
    RfSleep,
    /// Write RF awake state.
    RfWake,
    /// Program the wake timer for the next DTIM beacon.
    ProgramWakeTimer {
        /// Sleep interval in milliseconds.
        interval_ms: u32,
    },
    /// Re-sync TSF / beacon timing after wake.
    ResyncBeaconTiming,
}

/// A rendered LPS plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LpsPlan {
    steps: [Option<LpsStep>; 5],
    len: usize,
    /// Execution requires the #2989 receipt protocol; the
    /// executor must refuse while this is set and no receipt
    /// source exists.
    pub receipt_required: bool,
    /// Sleep interval the plan programs, when sleeping.
    pub sleep_interval_ms: Option<u32>,
}

impl LpsPlan {
    /// Steps in execution order.
    pub fn steps(&self) -> impl Iterator<Item = LpsStep> + '_ {
        self.steps[..self.len].iter().filter_map(|s| *s)
    }

    /// Number of steps.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether empty (never when rendered).
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

fn render(steps: &[LpsStep], receipt_required: bool, interval: Option<u32>) -> LpsPlan {
    let mut out = [None; 5];
    for (i, step) in steps.iter().enumerate() {
        out[i] = Some(*step);
    }
    LpsPlan {
        steps: out,
        len: steps.len(),
        receipt_required,
        sleep_interval_ms: interval,
    }
}

/// Sleep interval in ms: DTIM period × beacon interval,
/// clamped so a bogus beacon interval cannot sleep the radio
/// through association loss detection. TU = 1.024 ms.
pub fn sleep_interval_ms(facts: &LpsFacts) -> u32 {
    let dtim = facts.dtim_period.max(1) as u32;
    let beacon_ms = (facts.beacon_interval_tu as u32 * 1024) / 1000;
    (dtim * beacon_ms).clamp(10, 1_000)
}

/// Whether LPS sleep may be entered at all: associated, no
/// buffered traffic waiting, no recent traffic. (Receipt
/// sourcing gates *execution*, separately, per #2989.)
pub const fn sleep_eligible(facts: &LpsFacts) -> bool {
    facts.associated && !facts.tim_buffered && !facts.traffic_active
}

/// Plan entering LPS sleep. `None` when not eligible.
pub fn plan_lps_sleep(facts: &LpsFacts) -> Option<LpsPlan> {
    if !sleep_eligible(facts) {
        return None;
    }
    let interval = sleep_interval_ms(facts);
    Some(render(
        &[
            LpsStep::SendNullPm { pm_bit: true },
            LpsStep::AwaitNullPmAck { timeout_ms: 50 },
            LpsStep::ProgramWakeTimer {
                interval_ms: interval,
            },
            LpsStep::RfSleep,
        ],
        !facts.receipt_sourced,
        Some(interval),
    ))
}

/// Plan waking from LPS sleep: RF on, timing resync, Null-PM
/// announcing awake. Wake never requires the receipt: staying
/// asleep is the dangerous direction, waking is always safe.
pub fn plan_lps_wake() -> LpsPlan {
    render(
        &[
            LpsStep::RfWake,
            LpsStep::ResyncBeaconTiming,
            LpsStep::SendNullPm { pm_bit: false },
        ],
        false,
        None,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts() -> LpsFacts {
        LpsFacts {
            associated: true,
            tim_buffered: false,
            dtim_period: 3,
            beacon_interval_tu: 100,
            traffic_active: false,
            receipt_sourced: false,
        }
    }

    #[test]
    fn sleep_plan_shape_and_receipt_gate() {
        let plan = plan_lps_sleep(&facts()).unwrap();
        let steps: alloc::vec::Vec<_> = plan.steps().collect();
        assert_eq!(steps[0], LpsStep::SendNullPm { pm_bit: true });
        assert_eq!(steps[1], LpsStep::AwaitNullPmAck { timeout_ms: 50 });
        assert_eq!(steps.last(), Some(&LpsStep::RfSleep));
        // #2989: execution blocked until receipt sourced.
        assert!(plan.receipt_required);
        let mut sourced = facts();
        sourced.receipt_sourced = true;
        assert!(!plan_lps_sleep(&sourced).unwrap().receipt_required);
        assert!(!plan.is_empty());
    }

    #[test]
    fn eligibility_gates() {
        let mut f = facts();
        f.associated = false;
        assert!(plan_lps_sleep(&f).is_none());
        let mut f = facts();
        f.tim_buffered = true;
        assert!(plan_lps_sleep(&f).is_none());
        let mut f = facts();
        f.traffic_active = true;
        assert!(plan_lps_sleep(&f).is_none());
    }

    #[test]
    fn sleep_interval_from_dtim_and_beacon() {
        // 3 DTIM × 100 TU ≈ 307 ms.
        assert_eq!(sleep_interval_ms(&facts()), 306);
        let mut f = facts();
        f.dtim_period = 0;
        assert_eq!(sleep_interval_ms(&f), 102);
        let mut f = facts();
        f.beacon_interval_tu = 10_000;
        assert_eq!(sleep_interval_ms(&f), 1_000);
    }

    #[test]
    fn wake_plan_never_receipt_gated() {
        let plan = plan_lps_wake();
        assert!(!plan.receipt_required);
        assert_eq!(plan.sleep_interval_ms, None);
        let steps: alloc::vec::Vec<_> = plan.steps().collect();
        assert_eq!(steps[0], LpsStep::RfWake);
        assert_eq!(steps.last(), Some(&LpsStep::SendNullPm { pm_bit: false }));
    }
}
