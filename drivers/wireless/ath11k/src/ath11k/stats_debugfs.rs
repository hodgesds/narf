// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/ath/ath11k/. See LICENSES.md.

//! Statistics dump surface (`debugfs.c::ath11k_debugfs_pdev_create`).
//!
//! Linux exposes the SoC data-path counters as
//! `/sys/kernel/debug/ath11k/<bus>-<dev>/soc_dp_stats` (0400), e.g.
//! `ath11k/pci-0000:02:00.0/soc_dp_stats` on a WCN6855 laptop. NARF
//! mirrors that file for [`DpStats`] (Linux `soc_stats` plus NARF's
//! drop reasons) and adds `rt_stats` beside it for the runtime
//! counters Linux spreads over its NAPI/CE owners ([`RtStats`]:
//! service passes, per-group DP IRQs, RX/TX delivery and drops) —
//! the pair is the capture that separates "frames never arrived"
//! from "frames arrived and were dropped" on a lagging radio
//! (#2900, #3663).
//!
//! The counters live inside the runtime's async mutex, which a
//! synchronous debugfs read cannot take. Each service pass therefore
//! publishes a snapshot into a spinlock the files render from; the
//! snapshot `Arc` is retained by `Shared` across recovery (like the
//! radar record), so the files keep reading the live radio after a
//! firmware restart instead of the pre-crash runtime.

extern crate alloc;

use alloc::string::String;
use alloc::sync::Arc;
use core::fmt::Write as _;

use crate::ath11k::platform::IrqSafeSpinLock;

use super::dp_ring::DpStats;
use super::runtime::RtStats;

/// The published counter pair one debugfs directory renders.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StatsSnapshot {
    pub rt: RtStats,
    pub dp: DpStats,
}

/// Shared snapshot cell: written by the runtime service pass, read
/// by the debugfs show callbacks.
pub type StatsCell = Arc<IrqSafeSpinLock<StatsSnapshot>>;

pub fn new_cell() -> StatsCell {
    Arc::new(IrqSafeSpinLock::new(StatsSnapshot::default()))
}

macro_rules! lines {
    ($out:expr, $s:expr, $($field:ident),+ $(,)?) => {
        $(let _ = writeln!($out, "{} {}", stringify!($field), $s.$field);)+
    };
}

fn array_lines<T: core::fmt::Display>(out: &mut String, name: &str, values: &[T]) {
    for (i, v) in values.iter().enumerate() {
        let _ = writeln!(out, "{name}[{i}] {v}");
    }
}

/// `soc_dp_stats`: every [`DpStats`] counter, one `name value` per
/// line, arrays indexed. Field names are the struct's, so a capture
/// diffs cleanly against the source.
pub fn render_dp_stats(s: &DpStats) -> String {
    let mut out = String::new();
    lines!(
        out,
        s,
        tx_misc_fail,
        tx_completed,
        tx_unknown_msdu,
        tx_htt_unknown_status,
        tx_status_fifo_full,
        err_ring_pkts,
        invalid_rbm,
        rx_invalid_cookie,
        rx_msdu_len_err,
        rx_msdu_not_done,
        rx_no_last_buf,
        rx_invalid_len,
        rx_coalesce_err,
        rx_decap_unsupported,
        rx_fcs_err,
        rx_mic_err,
        rx_decrypt_err,
        rx_group_replay,
        rx_dup,
        rx_delivered,
        rx_buf_alloc_fail,
        rx_refill_retries,
        rx_err_frags_dropped,
        rx_defrag_reinjected,
        rx_defrag_dropped,
        rx_defrag_timeout,
        wbm_err_parse,
        reo_err_parse,
        link_desc_lookup_fail,
        link_desc_return_fail,
        reo_status_unknown,
        mon_status_reaped,
        mon_status_not_done,
        htt_unhandled,
        htt_peer_unmap_unknown
    );
    array_lines(&mut out, "tx_desc_na", &s.tx_desc_na);
    array_lines(&mut out, "hal_reo_error", &s.hal_reo_error);
    array_lines(&mut out, "reo_error", &s.reo_error);
    array_lines(&mut out, "rxdma_error", &s.rxdma_error);
    out
}

/// `rt_stats`: every [`RtStats`] counter, same shape as
/// [`render_dp_stats`].
pub fn render_rt_stats(s: &RtStats) -> String {
    let mut out = String::new();
    lines!(
        out,
        s,
        passes,
        dp_polled_without_irq,
        dp_napi_resched,
        htt_rx,
        htt_bad,
        rx_data,
        rx_eapol,
        rx_dropped_unauth,
        rx_dropped_not_ours,
        rx_dropped_echo,
        rx_dropped_eapol_da,
        rx_dropped_undecrypted,
        rx_dropped_unencrypted,
        rx_dropped_4addr,
        rx_dropped_invalid_8023,
        rx_dropped_not_port_control,
        rx_dropped_short,
        rx_queue_full,
        tx_data,
        tx_eapol,
        tx_nullfunc,
        tx_failed,
        tx_queue_dropped,
        tx_completed,
        tx_status_acked,
        tx_status_noack,
        tx_status_dropped,
        tx_retries,
        mgmt_tx,
        mgmt_tx_done,
        mgmt_tx_unknown,
        reo_status,
        fw_crash_counter,
        recoveries,
        mon_rx_unrouted,
        mon_rx_queue_full,
        ctl_failsafe_events,
        ctl_failsafe_status
    );
    array_lines(&mut out, "dp_irqs", &s.dp_irqs);
    out
}

/// `ath11k_debugfs_soc_create` + `ath11k_debugfs_pdev_create` for the
/// stats files: `ath11k/<name>/{soc_dp_stats,rt_stats}`, 0400 like
/// Linux. `name` is `<bus>-<dev>` (`pci-0000:02:00.0`). Re-registering
/// the same name (a re-probe) replaces the files so they render the
/// new radio's cell, never a stranded predecessor's.
#[cfg(feature = "builtin")]
pub fn register(name: &str, cell: StatsCell) {
    use narf_filesystem::debugfs::{DebugDir, DebugFile};
    let Some(root) = DebugDir::root().dir("ath11k") else {
        return;
    };
    let Some(dir) = root.dir(name) else {
        return;
    };
    for file in ["soc_dp_stats", "rt_stats"] {
        dir.remove(file);
    }
    let dp_cell = cell.clone();
    let _ = dir.create_file(
        "soc_dp_stats",
        DebugFile::show(0o400, move |out| {
            out.push_str(&render_dp_stats(&dp_cell.lock().dp));
            Ok(())
        }),
    );
    let _ = dir.create_file(
        "rt_stats",
        DebugFile::show(0o400, move |out| {
            out.push_str(&render_rt_stats(&cell.lock().rt));
            Ok(())
        }),
    );
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_ath11k_stats_debugfs_render() -> TestResult {
        let mut dp = DpStats {
            rx_delivered: 41,
            rx_buf_alloc_fail: 7,
            ..Default::default()
        };
        dp.tx_desc_na[2] = 3;
        dp.reo_error[15] = 9;
        let text = render_dp_stats(&dp);
        for want in [
            "rx_delivered 41\n",
            "rx_buf_alloc_fail 7\n",
            "tx_desc_na[2] 3\n",
            "reo_error[15] 9\n",
            "htt_peer_unmap_unknown 0\n",
        ] {
            if !text.contains(want) {
                return TestResult::Fail("soc_dp_stats render missing counter");
            }
        }
        // Every line is `name value`; no counter is rendered twice.
        let mut names: alloc::vec::Vec<&str> =
            text.lines().filter_map(|l| l.split(' ').next()).collect();
        let total = names.len();
        names.sort_unstable();
        names.dedup();
        if names.len() != total {
            return TestResult::Fail("soc_dp_stats render duplicates a counter");
        }

        let mut rt = RtStats {
            passes: 100,
            rx_data: 40,
            rx_queue_full: 1,
            ..Default::default()
        };
        rt.dp_irqs[7] = 55;
        let text = render_rt_stats(&rt);
        for want in [
            "passes 100\n",
            "dp_irqs[7] 55\n",
            "rx_data 40\n",
            "rx_queue_full 1\n",
            "ctl_failsafe_status 0\n",
        ] {
            if !text.contains(want) {
                return TestResult::Fail("rt_stats render missing counter");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/wireless/ath11k", smoke_ath11k_stats_debugfs_render);
}
