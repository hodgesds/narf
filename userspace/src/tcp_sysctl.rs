// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/sysctl_net_ipv4.c (ipv4_net_table,
// ipv4_sysctl_init_net), net/core/sysctl_net_core.c (netns_core_table),
// kernel/sysctl.c (proc_get_long) of v7.4.
// Linux kernel credits: see LICENSES.md.

//! `/proc/sys/net/ipv4/tcp_*` and `somaxconn`, `txrehash`, `txq_reselection_ms`,
//! `tstamp_allow_data` and `bypass_prot_mem` of `/proc/sys/net/core`, which each network
//! namespace has its own of. The values are in [`narf_lib::sysctl::tcp`].
//!
//! `tcp_mem` and `tcp_max_orphans` are the machine's: `narf-filesystem` has them.

use alloc::format;
use alloc::string::String;

use narf_filesystem::FsError;
use narf_lib::sysctl::tcp::{
    of, set_unrestricted, unrestricted_names, CongestionControlError, Tunables, Value,
    CONGESTION_CONTROLS,
};

use crate::net_sysctl::{NetSysctl, Writers};

const INT_MIN: i64 = i32::MIN as i64;
pub(crate) const INT_MAX: i64 = i32::MAX as i64;
const U8_MAX: i64 = u8::MAX as i64;
/// `proc_dointvec_jiffies`: seconds that fit an int as jiffies (`INT_MAX / HZ`, with
/// `HZ` 1000).
const SECONDS: i64 = INT_MAX / 1000;

/// `proc_get_long`: what the number at the start of `text` is without its sign, whether
/// it has a `-`, and what follows it. Digits in base 10, 16 with `0x` or 8 with a `0`,
/// then white space or the end.
fn long(text: &str) -> Option<(u64, bool, &str)> {
    let end = text.find([' ', '\t', '\n']).unwrap_or(text.len());
    let (word, rest) = text.split_at(end);
    // `TMPBUFLEN - 1`.
    if word.len() >= 21 {
        return None;
    }
    let (negative, digits) = match word.strip_prefix('-') {
        Some(digits) => (true, digits),
        None => (false, word),
    };
    let hex = digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"));
    let (base, digits) = match (hex, digits.strip_prefix('0')) {
        (Some(hex), _) => (16, hex),
        (None, Some(octal)) if !octal.is_empty() => (8, octal),
        _ => (10, digits),
    };
    if !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let value = u64::from_str_radix(digits, base).ok()?;
    Some((value, negative, rest.trim_start()))
}

/// The number at the start of `text` and what follows it.
fn number(text: &str) -> Option<(i64, &str)> {
    let (value, negative, rest) = long(text)?;
    let value = i64::try_from(value).ok()?;
    Some((if negative { -value } else { value }, rest))
}

/// Which of a namespace's numbers a file has.
type Number = fn(&Tunables) -> &Value;
type Sizes = fn(&Tunables) -> &[Value; 3];

fn show(ns: u64, of_file: Number) -> String {
    format!("{}\n", of_file(&of(ns)).get())
}

/// The first number of `text`, if it is within the bounds.
pub(crate) fn bounded(text: &str, least: i64, most: i64) -> Result<i64, FsError> {
    let value = number(text).map(|(value, _)| value);
    let value = value.filter(|value| (least..=most).contains(value));
    value.ok_or(FsError::InvalidData)
}

fn store(ns: u64, text: &str, least: i64, most: i64, of_file: Number) -> Result<(), FsError> {
    of_file(&of(ns)).set(bounded(text, least, most)?);
    Ok(())
}

fn show_long(ns: u64, of_file: Number) -> String {
    format!("{}\n", of_file(&of(ns)).unsigned_long())
}

/// `proc_doulongvec_minmax`: any `unsigned long`.
fn store_long(ns: u64, text: &str, of_file: Number) -> Result<(), FsError> {
    match long(text) {
        Some((value, false, _)) => {
            of_file(&of(ns)).set(value as i64);
            Ok(())
        }
        _ => Err(FsError::InvalidData),
    }
}

fn show_sizes(ns: u64, of_file: Sizes) -> String {
    let own = of(ns);
    let [least, first, most] = of_file(&own).each_ref().map(Value::get);
    format!("{least}\t{first}\t{most}\n")
}

/// `proc_dointvec_minmax` with three numbers, from `least`. A write may give the first
/// of them alone, and those before one that is refused stay.
fn store_sizes(ns: u64, text: &str, least: i64, of_file: Sizes) -> Result<(), FsError> {
    let own = of(ns);
    let mut rest = text;
    for size in of_file(&own) {
        let (value, after) = number(rest).ok_or(FsError::InvalidData)?;
        if !(least..=INT_MAX).contains(&value) {
            return Err(FsError::InvalidData);
        }
        size.set(value);
        rest = after;
        if rest.is_empty() {
            break;
        }
    }
    Ok(())
}

/// `proc_tcp_congestion_control`.
fn store_congestion_control(ns: u64, text: &str) -> Result<(), FsError> {
    of(ns).set_congestion_control(text).map_err(|e| match e {
        CongestionControlError::Unknown => FsError::NotFound,
        CongestionControlError::Restricted => FsError::OperationNotPermitted,
    })
}

/// Install the files (from `init_per_task_state`, which runs at boot and in
/// the kernel-test harness).
pub(crate) fn install() {
    macro_rules! install {
        ($($path:literal, $field:ident, $least:expr, $most:expr;)*) => {
            $(NetSysctl {
                path: concat!("net/", $path),
                read: |ns| show(ns, |own| &own.$field),
                write: |ns, text| store(ns, text, $least, $most, |own| &own.$field),
                append: None,
            }
            .register();)*
        };
    }
    install! {
        "core/somaxconn", somaxconn, 0, INT_MAX;
        // `proc_dou8vec_minmax`.
        "core/txrehash", txrehash, 0, 1;
        "core/tstamp_allow_data", tstamp_allow_data, 0, 1;
        "core/bypass_prot_mem", bypass_prot_mem, 0, 1;
        // `proc_dointvec_ms_jiffies`.
        "core/txq_reselection_ms", txq_reselection_ms, 0, INT_MAX;
        // `proc_dointvec`.
        "ipv4/tcp_max_syn_backlog", max_syn_backlog, INT_MIN, INT_MAX;
        "ipv4/tcp_max_tw_buckets", max_tw_buckets, INT_MIN, INT_MAX;
        "ipv4/tcp_challenge_ack_limit", challenge_ack_limit, INT_MIN, INT_MAX;
        "ipv4/tcp_limit_output_bytes", limit_output_bytes, INT_MIN, INT_MAX;
        "ipv4/tcp_base_mss", base_mss, INT_MIN, INT_MAX;
        "ipv4/tcp_probe_threshold", probe_threshold, INT_MIN, INT_MAX;
        // `proc_dointvec_ms_jiffies`.
        "ipv4/tcp_invalid_ratelimit", invalid_ratelimit, 0, INT_MAX;
        // `proc_dointvec_jiffies`.
        "ipv4/tcp_keepalive_time", keepalive_time, -SECONDS, SECONDS;
        "ipv4/tcp_keepalive_intvl", keepalive_intvl, -SECONDS, SECONDS;
        "ipv4/tcp_fin_timeout", fin_timeout, -SECONDS, SECONDS;
        // `proc_dou8vec_minmax`.
        "ipv4/tcp_keepalive_probes", keepalive_probes, 0, U8_MAX;
        "ipv4/tcp_syncookies", syncookies, 0, U8_MAX;
        "ipv4/tcp_abort_on_overflow", abort_on_overflow, 0, U8_MAX;
        "ipv4/tcp_window_scaling", window_scaling, 0, U8_MAX;
        "ipv4/tcp_timestamps", timestamps, 0, U8_MAX;
        "ipv4/tcp_sack", sack, 0, U8_MAX;
        "ipv4/tcp_dsack", dsack, 0, U8_MAX;
        "ipv4/tcp_recovery", recovery, 0, U8_MAX;
        "ipv4/tcp_frto", frto, 0, U8_MAX;
        "ipv4/tcp_retries1", retries1, 0, U8_MAX;
        "ipv4/tcp_retries2", retries2, 0, U8_MAX;
        "ipv4/tcp_orphan_retries", orphan_retries, 0, U8_MAX;
        "ipv4/tcp_synack_retries", synack_retries, 0, U8_MAX;
        "ipv4/tcp_thin_linear_timeouts", thin_linear_timeouts, 0, U8_MAX;
        "ipv4/tcp_mtu_probing", mtu_probing, 0, U8_MAX;
        "ipv4/tcp_moderate_rcvbuf", moderate_rcvbuf, 0, U8_MAX;
        "ipv4/tcp_no_metrics_save", no_metrics_save, 0, U8_MAX;
        "ipv4/tcp_no_ssthresh_metrics_save", no_ssthresh_metrics_save, 0, 1;
        "ipv4/tcp_slow_start_after_idle", slow_start_after_idle, 0, U8_MAX;
        "ipv4/tcp_retrans_collapse", retrans_collapse, 0, U8_MAX;
        "ipv4/tcp_stdurg", stdurg, 0, U8_MAX;
        "ipv4/tcp_early_demux", early_demux, 0, U8_MAX;
        "ipv4/tcp_fack", fack, 0, U8_MAX;
        "ipv4/tcp_migrate_req", migrate_req, 0, 1;
        "ipv4/tcp_min_tso_segs", min_tso_segs, 1, U8_MAX;
        "ipv4/tcp_tso_rtt_log", tso_rtt_log, 0, U8_MAX;
        "ipv4/tcp_tso_win_divisor", tso_win_divisor, 0, U8_MAX;
        "ipv4/tcp_autocorking", autocorking, 0, 1;
        "ipv4/tcp_early_retrans", early_retrans, 0, 4;
        // `MAX_TCP_SYNCNT`.
        "ipv4/tcp_syn_retries", syn_retries, 1, 127;
        "ipv4/tcp_syn_linear_timeouts", syn_linear_timeouts, 0, 127;
        // `tcp_ecn_mode_max`: 3 to 5 are those of Accurate ECN.
        "ipv4/tcp_ecn", ecn, 0, 5;
        "ipv4/tcp_fwmark_accept", fwmark_accept, 0, U8_MAX;
        "ipv4/tcp_shrink_window", shrink_window, 0, 1;
        "ipv4/tcp_workaround_signed_windows", workaround_signed_windows, 0, U8_MAX;
        "ipv4/tcp_app_win", app_win, 0, 31;
        "ipv4/tcp_rfc1337", rfc1337, 0, U8_MAX;
        "ipv4/tcp_tw_reuse", tw_reuse, 0, 2;
        "ipv4/tcp_pingpong_thresh", pingpong_thresh, 1, U8_MAX;
        "ipv4/tcp_comp_sack_nr", comp_sack_nr, 0, U8_MAX;
        "ipv4/tcp_comp_sack_rtt_percent", comp_sack_rtt_percent, 1, 1000;
        // `proc_dointvec_minmax`.
        "ipv4/tcp_adv_win_scale", adv_win_scale, -31, 31;
        "ipv4/tcp_min_snd_mss", min_snd_mss, 48, 65_535;
        "ipv4/tcp_mtu_probe_floor", mtu_probe_floor, 48, 65_535;
        "ipv4/tcp_pacing_ss_ratio", pacing_ss_ratio, 0, 1000;
        "ipv4/tcp_pacing_ca_ratio", pacing_ca_ratio, 0, 1000;
        "ipv4/tcp_min_rtt_wlen", min_rtt_wlen, 0, 24 * 60 * 60;
        "ipv4/tcp_max_reordering", max_reordering, 1, INT_MAX;
        "ipv4/tcp_rcvbuf_low_rtt", rcvbuf_low_rtt, 0, INT_MAX;
        "ipv4/tcp_rto_min_us", rto_min_us, 1, INT_MAX;
        "ipv4/tcp_rto_max_ms", rto_max_ms, 1000, 120_000;
        // `proc_douintvec`, `proc_douintvec_minmax`.
        "ipv4/tcp_notsent_lowat", notsent_lowat, 0, i64::from(u32::MAX);
        "ipv4/tcp_probe_interval", probe_interval, 0, i64::from(u32::MAX) / 1000;
        "ipv4/tcp_child_ehash_entries", child_ehash_entries, 0, 16 << 20;
        // `TCP_PAWS_MSL`.
        "ipv4/tcp_tw_reuse_delay", tw_reuse_delay, 1, 60_000;
    }
    NetSysctl {
        path: "net/ipv4/tcp_comp_sack_delay_ns",
        read: |ns| show_long(ns, |own| &own.comp_sack_delay_ns),
        write: |ns, text| store_long(ns, text, |own| &own.comp_sack_delay_ns),
        append: None,
    }
    .register();
    NetSysctl {
        path: "net/ipv4/tcp_comp_sack_slack_ns",
        read: |ns| show_long(ns, |own| &own.comp_sack_slack_ns),
        write: |ns, text| store_long(ns, text, |own| &own.comp_sack_slack_ns),
        append: None,
    }
    .register();
    NetSysctl {
        path: "net/ipv4/tcp_reordering",
        read: |ns| show(ns, |own| &own.reordering),
        // `extra2` is the namespace's own `tcp_max_reordering`.
        write: |ns, text| {
            let most = of(ns).max_reordering.get();
            store(ns, text, 1, most, |own| &own.reordering)
        },
        append: None,
    }
    .register();
    NetSysctl {
        path: "net/ipv4/tcp_rmem",
        read: |ns| show_sizes(ns, |own| &own.rmem),
        // `tcp_min_rcvbuf`.
        write: |ns, text| store_sizes(ns, text, 4096, |own| &own.rmem),
        append: None,
    }
    .register();
    NetSysctl {
        path: "net/ipv4/tcp_wmem",
        read: |ns| show_sizes(ns, |own| &own.wmem),
        write: |ns, text| store_sizes(ns, text, 1, |own| &own.wmem),
        append: None,
    }
    .register();
    NetSysctl {
        path: "net/ipv4/tcp_congestion_control",
        read: |ns| format!("{}\n", of(ns).congestion_control_name()),
        write: store_congestion_control,
        append: None,
    }
    .register();
    NetSysctl {
        path: "net/ipv4/tcp_allowed_congestion_control",
        read: |_| unrestricted_names() + "\n",
        write: |_, text| {
            set_unrestricted(text)
                .then_some(())
                .ok_or(FsError::NotFound)
        },
        append: None,
    }
    .register_for(Writers::InitialNamespace);
    NetSysctl {
        path: "net/ipv4/tcp_available_congestion_control",
        read: |_| CONGESTION_CONTROLS.join(" ") + "\n",
        write: |_, _| Err(FsError::ReadOnly),
        append: None,
    }
    .register_for(Writers::Nowhere);
    // The machine has it once (`ipv4_table`), and nothing goes by it any more.
    NetSysctl {
        path: "net/ipv4/tcp_low_latency",
        read: |_| show(0, |own| &own.low_latency),
        write: |_, text| store(0, text, INT_MIN, INT_MAX, |own| &own.low_latency),
        append: None,
    }
    .register_for(Writers::InitialNamespace);
    NetSysctl {
        path: "net/ipv4/tcp_available_ulp",
        read: |_| crate::socket::ulp::available_ulps() + "\n",
        write: |_, _| Err(FsError::ReadOnly),
        append: None,
    }
    .register_for(Writers::Nowhere);
    NetSysctl {
        path: "net/ipv4/tcp_ehash_entries",
        read: |ns| show(ns, |own| &own.ehash_entries),
        write: |_, _| Err(FsError::ReadOnly),
        append: None,
    }
    .register_for(Writers::Nowhere);
}
