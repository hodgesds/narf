// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! Traffic-driven low latency: VO/VI counting, the 10 s window, the
//! LOW_LATENCY_CMD layout and the receipt rules.
use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

fn check(f: impl FnOnce() -> Result<(), &'static str>) -> TestResult {
    f().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
fn require(condition: bool, why: &'static str) -> Result<(), &'static str> {
    condition.then_some(()).ok_or(why)
}

fn smoke_iwl_low_latency_command_and_tids() -> TestResult {
    check(|| {
        require(command(0, true) == [0, 0, 0, 0, 1, 1, 0, 0], "set rx/tx")?;
        require(command(2, false) == [2, 0, 0, 0, 0, 0, 0, 0], "clear")?;
        require(LOW_LATENCY_CMD == (3, 3) && CAPA_DYNAMIC_QUOTA == 44, "ids")?;
        require(
            (0..8).filter(|&tid| tid_is_vo_vi(tid)).count() == 4 && !tid_is_vo_vi(3),
            "TIDs 4-7 are VI/VO",
        )?;
        let mut qos = [0u8; 26];
        qos[0] = 0x88;
        qos[1] = 0x02;
        qos[24] = 6;
        require(qos_tid(&qos) == Some(6), "QoS FromDS TID")?;
        require(qos_tid(&[0x08, 0x02, 0, 0]).is_none(), "non-QoS")?;
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/low_latency",
    smoke_iwl_low_latency_command_and_tids
);

fn smoke_iwl_low_latency_window() -> TestResult {
    check(|| {
        for op in [OpMode::Mvm, OpMode::Mld] {
            let mut d = Detector::new(op, true, 1_000);
            require(d.pending().is_none() && !d.low_latency(), "starts off")?;
            for i in 0..101u64 {
                d.count_rx(Some(5), 1_000 + i);
            }
            d.count_rx(Some(0), 1_200);
            require(d.due(1_600), "due after 500 ms of traffic")?;
            d.evaluate(1_600);
            require(
                d.low_latency() && d.pending() == Some(true),
                "enabled at once",
            )?;
            d.complete(true, true);
            require(d.pending().is_none(), "applied")?;
            // Quiet: stays on until the window ends.
            require(!d.due(5_000), "nothing to evaluate mid-window")?;
            require(d.due(11_700), "window end re-evaluates")?;
            d.evaluate(11_700);
            require(d.low_latency(), "the full window stays above the threshold")?;
            require(d.due(21_800), "next window end")?;
            d.evaluate(21_800);
            require(!d.low_latency() && d.pending() == Some(false), "disabled")?;
        }
        // mvm counts TX; mld does not.
        let mut mvm = Detector::new(OpMode::Mvm, true, 0);
        let mut mld = Detector::new(OpMode::Mld, true, 0);
        for i in 0..150 {
            mvm.count_tx(Some(6), i);
            mld.count_tx(Some(6), i);
        }
        mvm.evaluate(600);
        mld.evaluate(600);
        require(mvm.low_latency() && !mld.low_latency(), "TX counting")?;
        // mld reverts a failed command; mvm records it.
        let mut d = Detector::new(OpMode::Mld, true, 0);
        for i in 0..101 {
            d.count_rx(Some(7), i);
        }
        d.evaluate(600);
        d.complete(true, false);
        require(!d.low_latency(), "mld revert")?;
        // Without the command (no DYNAMIC_QUOTA) nothing is sent.
        let mut d = Detector::new(OpMode::Mvm, false, 0);
        for i in 0..101 {
            d.count_rx(Some(7), i);
        }
        d.evaluate(600);
        require(d.low_latency() && d.pending().is_none(), "no command")?;
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/low_latency",
    smoke_iwl_low_latency_window
);
