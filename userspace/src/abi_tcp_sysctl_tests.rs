// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/sysctl_net_ipv4.c (ipv4_net_table),
// net/ipv4/tcp_ipv4.c (tcp_sk_init), kernel/sysctl.c (proc_get_long) of v7.4.
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance — `net.ipv4.tcp_*` and the keys of `net.core` that
//! each network namespace has for its sockets.

use alloc::format;
use alloc::string::String;

use crate::abi_proc2_tests::read_proc_file;
use crate::abi_test_support::*;

const O_WRONLY: u64 = 1;

/// What the key `name`, below `/proc/sys/net`, reads as.
fn value(name: &str) -> Result<String, &'static str> {
    let path = format!("/proc/sys/net/{name}\0");
    let mut buf = [0u8; 64];
    let len = read_proc_file(path.as_bytes(), &mut buf)?;
    core::str::from_utf8(&buf[..len])
        .ok()
        .and_then(|text| text.strip_suffix('\n'))
        .map(String::from)
        .ok_or("a key does not read as a line")
}

/// The length of `text`, or the errno.
fn set(name: &str, text: &str) -> i64 {
    let path = format!("/proc/sys/net/{name}\0");
    let fd = match call_open(path.as_ptr() as u64, O_WRONLY) {
        Some(fd) if fd >= 0 => fd as u64,
        Some(errno) => return errno,
        None => return i64::MIN,
    };
    let args = a2(fd, text.as_ptr() as u64, text.len() as u64);
    let written = call(Syscall::Write.raw(), args).unwrap_or(i64::MIN);
    let _ = call(Syscall::Close.raw(), a0(fd));
    written
}

/// Whether the key takes `text`, and has it as `shown` then.
fn takes(name: &str, text: &str, shown: &str) -> bool {
    set(name, text) == text.len() as i64 && value(name).is_ok_and(|now| now == shown)
}

/// Every key takes the least and the most that Linux's handler for it takes, and
/// refuses the numbers beyond them. A failure names the key.
fn smoke_abi_tcp_sysctl_ranges() -> TestResult {
    const INT: (i64, i64) = (i32::MIN as i64, i32::MAX as i64);
    const SECONDS: (i64, i64) = (-2_147_483, 2_147_483);
    const U8: (i64, i64) = (0, 255);
    let keys = [
        ("core/somaxconn", (0, INT.1)),
        ("core/txrehash", (0, 1)),
        ("core/tstamp_allow_data", (0, 1)),
        ("core/bypass_prot_mem", (0, 1)),
        ("core/txq_reselection_ms", (0, INT.1)),
        ("ipv4/tcp_max_syn_backlog", INT),
        ("ipv4/tcp_max_tw_buckets", INT),
        ("ipv4/tcp_challenge_ack_limit", INT),
        ("ipv4/tcp_limit_output_bytes", INT),
        // Up to `tcp_max_reordering`.
        ("ipv4/tcp_reordering", (1, 300)),
        ("ipv4/tcp_max_reordering", (1, INT.1)),
        ("ipv4/tcp_invalid_ratelimit", (0, INT.1)),
        ("ipv4/tcp_keepalive_time", SECONDS),
        ("ipv4/tcp_keepalive_intvl", SECONDS),
        ("ipv4/tcp_fin_timeout", SECONDS),
        ("ipv4/tcp_keepalive_probes", U8),
        ("ipv4/tcp_syncookies", U8),
        ("ipv4/tcp_abort_on_overflow", U8),
        ("ipv4/tcp_window_scaling", U8),
        ("ipv4/tcp_timestamps", U8),
        ("ipv4/tcp_sack", U8),
        ("ipv4/tcp_dsack", U8),
        ("ipv4/tcp_recovery", U8),
        ("ipv4/tcp_frto", U8),
        ("ipv4/tcp_retries1", U8),
        ("ipv4/tcp_retries2", U8),
        ("ipv4/tcp_orphan_retries", U8),
        ("ipv4/tcp_synack_retries", U8),
        ("ipv4/tcp_thin_linear_timeouts", U8),
        ("ipv4/tcp_mtu_probing", U8),
        ("ipv4/tcp_moderate_rcvbuf", U8),
        ("ipv4/tcp_no_metrics_save", U8),
        ("ipv4/tcp_no_ssthresh_metrics_save", (0, 1)),
        ("ipv4/tcp_retrans_collapse", U8),
        ("ipv4/tcp_stdurg", U8),
        ("ipv4/tcp_early_demux", U8),
        ("ipv4/tcp_fack", U8),
        ("ipv4/tcp_migrate_req", (0, 1)),
        ("ipv4/tcp_adv_win_scale", (-31, 31)),
        ("ipv4/tcp_low_latency", INT),
        ("ipv4/tcp_base_mss", INT),
        ("ipv4/tcp_probe_threshold", INT),
        ("ipv4/tcp_probe_interval", (0, 4_294_967)),
        ("ipv4/tcp_min_snd_mss", (48, 65_535)),
        ("ipv4/tcp_mtu_probe_floor", (48, 65_535)),
        ("ipv4/tcp_slow_start_after_idle", U8),
        ("ipv4/tcp_min_tso_segs", (1, U8.1)),
        ("ipv4/tcp_tso_rtt_log", U8),
        ("ipv4/tcp_tso_win_divisor", U8),
        ("ipv4/tcp_autocorking", (0, 1)),
        ("ipv4/tcp_pacing_ss_ratio", (0, 1000)),
        ("ipv4/tcp_pacing_ca_ratio", (0, 1000)),
        ("ipv4/tcp_min_rtt_wlen", (0, 86_400)),
        ("ipv4/tcp_rcvbuf_low_rtt", (0, INT.1)),
        ("ipv4/tcp_early_retrans", (0, 4)),
        ("ipv4/tcp_syn_retries", (1, 127)),
        ("ipv4/tcp_syn_linear_timeouts", (0, 127)),
        ("ipv4/tcp_ecn", (0, 5)),
        ("ipv4/tcp_rto_min_us", (1, INT.1)),
        ("ipv4/tcp_rto_max_ms", (1000, 120_000)),
        ("ipv4/tcp_notsent_lowat", (0, u32::MAX as i64)),
        ("ipv4/tcp_child_ehash_entries", (0, 16 << 20)),
        ("ipv4/tcp_fwmark_accept", U8),
        ("ipv4/tcp_shrink_window", (0, 1)),
        ("ipv4/tcp_workaround_signed_windows", U8),
        ("ipv4/tcp_app_win", (0, 31)),
        ("ipv4/tcp_rfc1337", U8),
        ("ipv4/tcp_tw_reuse", (0, 2)),
        ("ipv4/tcp_tw_reuse_delay", (1, 60_000)),
        ("ipv4/tcp_pingpong_thresh", (1, U8.1)),
        ("ipv4/tcp_comp_sack_nr", U8),
        ("ipv4/tcp_comp_sack_rtt_percent", (1, 1000)),
    ];
    with_setup(|| {
        for (name, (least, most)) in keys {
            let before = value(name)?;
            let right = [least, most].iter().all(|v| {
                let text = format!("{v}");
                takes(name, &text, &text)
            }) && [least - 1, most + 1]
                .iter()
                .all(|v| set(name, &format!("{v}")) == EINVAL)
                && value(name).is_ok_and(|now| now == format!("{most}"));
            if set(name, &before) < 0 || !right {
                return Err(name);
            }
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/tcp_sysctl", smoke_abi_tcp_sysctl_ranges);

/// `proc_get_long`: hexadecimal and octal numbers, white space before and behind, and
/// EINVAL for what is no number or has something else behind it.
fn smoke_abi_tcp_sysctl_numbers() -> TestResult {
    with_setup(|| {
        const KEY: &str = "ipv4/tcp_retries2";
        let before = value(KEY)?;
        let right = takes(KEY, "0x1f\n", "31")
            && takes(KEY, "017", "15")
            && takes(KEY, " \t9\n", "9")
            && takes(KEY, "7 and more", "7")
            && [
                "\n",
                "08",
                "5a",
                "+5",
                "-",
                "0x",
                "0000000000000000000000005",
            ]
            .iter()
            .all(|text| set(KEY, text) == EINVAL)
            && value(KEY)? == "7";
        if set(KEY, &before) < 0 || !right {
            return Err("a number is not read as proc_get_long reads it");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/tcp_sysctl", smoke_abi_tcp_sysctl_numbers);

/// `proc_doulongvec_minmax`: an `unsigned long` up to the largest one, none below 0.
fn smoke_abi_tcp_sysctl_long_numbers() -> TestResult {
    with_setup(|| {
        for name in ["ipv4/tcp_comp_sack_delay_ns", "ipv4/tcp_comp_sack_slack_ns"] {
            let before = value(name)?;
            let right = ["0", "18446744073709551615", "7"]
                .iter()
                .all(|text| takes(name, text, text))
                && ["-1", "18446744073709551616", "x"]
                    .iter()
                    .all(|text| set(name, text) == EINVAL)
                && value(name)? == "7";
            if set(name, &before) < 0 || !right {
                return Err(name);
            }
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/tcp_sysctl", smoke_abi_tcp_sysctl_long_numbers);

/// `tcp_rmem` and `tcp_wmem`: three numbers from 4096 and from 1, of which a write may
/// give the first ones alone.
fn smoke_abi_tcp_sysctl_buffer_sizes() -> TestResult {
    with_setup(|| {
        for (name, least) in [("ipv4/tcp_rmem", 4096), ("ipv4/tcp_wmem", 1)] {
            let before = value(name)?;
            let next = least + 1;
            let right = takes(name, "5000 60000 700000\n", "5000\t60000\t700000")
                && takes(name, "5001", "5001\t60000\t700000")
                && set(name, &format!("{least} {next} {}", least - 1)) == EINVAL
                && value(name)? == format!("{least}\t{next}\t700000")
                && set(name, &format!("{}", least - 1)) == EINVAL;
            if set(name, &before) < 0 || !right {
                return Err("tcp_rmem or tcp_wmem does not take what Linux's does");
            }
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/tcp_sysctl", smoke_abi_tcp_sysctl_buffer_sizes);

/// `tcp_congestion_control` takes an algorithm that there is, ENOENT for another; a new
/// socket has it. What `tcp_allowed_congestion_control` leaves out takes CAP_NET_ADMIN.
fn smoke_abi_tcp_congestion_control_sysctls() -> TestResult {
    const SOCK_STREAM: u64 = 1;
    const IPPROTO_TCP: u64 = 6;
    const TCP_CONGESTION: u64 = 13;
    let choose = |fd: u64, name: &str| {
        call(
            Syscall::SocketSetSockOpt.raw(),
            a4(
                fd,
                IPPROTO_TCP,
                TCP_CONGESTION,
                name.as_ptr() as u64,
                name.len() as u64,
            ),
        )
    };
    let chosen = |fd: u64| {
        let mut name = [0u8; 16];
        let mut len = name.len() as u32;
        let done = call(
            Syscall::SocketGetSockOpt.raw(),
            a4(
                fd,
                IPPROTO_TCP,
                TCP_CONGESTION,
                name.as_mut_ptr() as u64,
                &raw mut len as u64,
            ),
        );
        let end = name.iter().position(|b| *b == 0).unwrap_or(name.len());
        (done == Some(0)).then(|| String::from_utf8_lossy(&name[..end]).into_owned())
    };
    let open = || match call(Syscall::SocketOpen.raw(), a2(2, SOCK_STREAM, 0)) {
        Some(fd) if fd >= 0 => Ok(fd as u64),
        _ => Err("no socket"),
    };
    let checks = || -> Result<bool, &'static str> {
        if value("ipv4/tcp_available_ulp")? != "espintcp tls"
            || set("ipv4/tcp_available_ulp", "tls") != EACCES
        {
            return Err("tcp_available_ulp does not name the protocols");
        }
        if value("ipv4/tcp_available_congestion_control")? != "reno cubic bbr"
            || set("ipv4/tcp_available_congestion_control", "reno") != EACCES
            || set("ipv4/tcp_congestion_control", "vegas\n") != ENOENT
            || !takes("ipv4/tcp_congestion_control", "reno\n", "reno")
            || set("ipv4/tcp_allowed_congestion_control", "reno vegas") != ENOENT
            || !takes(
                "ipv4/tcp_allowed_congestion_control",
                "reno cubic",
                "reno cubic",
            )
        {
            return Ok(false);
        }
        let fd = open()?;
        let first = chosen(fd);
        let privileged = choose(fd, "bbr");
        let _ = choose(fd, "reno");
        drop_to_unprivileged_uid()?;
        let restricted = choose(fd, "bbr");
        let open_to_all = choose(fd, "cubic");
        let _ = call(Syscall::Close.raw(), a0(fd));
        Ok(first.as_deref() == Some("reno")
            && privileged == Some(0)
            && restricted == Some(EPERM)
            && open_to_all == Some(0))
    };
    let result = with_setup(|| match checks()? {
        true => Ok(()),
        false => Err("the congestion control sysctls do not do what Linux's do"),
    });
    narf_lib::sysctl::tcp::set_unrestricted("reno cubic bbr");
    let _ = narf_lib::sysctl::tcp::INITIAL.set_congestion_control("cubic");
    result
}
kernel_test_in!(
    "syscall_abi/tcp_sysctl",
    smoke_abi_tcp_congestion_control_sysctls
);

/// `tcp_sk_init`: a network namespace starts with Linux's values whatever the host's
/// are, and what its root writes stays in it. A socket goes by its own namespace.
#[cfg(feature = "container")]
fn smoke_abi_tcp_sysctls_of_a_network_namespace() -> TestResult {
    use narf_lib::sysctl::tcp::INITIAL;
    const CLONE_NEWNET: u64 = 0x4000_0000;
    const IPPROTO_TCP: u64 = 6;
    const TCP_KEEPIDLE: u64 = 4;
    let keepidle = |fd: u64| {
        let mut value = 0i32;
        let mut len = 4u32;
        let done = call(
            Syscall::SocketGetSockOpt.raw(),
            a4(
                fd,
                IPPROTO_TCP,
                TCP_KEEPIDLE,
                &raw mut value as u64,
                &raw mut len as u64,
            ),
        );
        (done == Some(0)).then_some(value)
    };
    let checks = || -> Result<(), &'static str> {
        INITIAL.somaxconn.set(77);
        INITIAL.syncookies.set(2);
        INITIAL.keepalive_time.set(100);
        let host = match call(Syscall::SocketOpen.raw(), a2(2, 1, 0)) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("no socket"),
        };
        if call(Syscall::Unshare.raw(), a0(CLONE_NEWNET)) != Some(0) {
            return Err("unshare(CLONE_NEWNET) failed");
        }
        if value("core/somaxconn")? != "4096"
            || value("core/txrehash")? != "1"
            || value("ipv4/tcp_syncookies")? != "1"
            || value("ipv4/tcp_challenge_ack_limit")? != "2147483647"
            || value("ipv4/tcp_invalid_ratelimit")? != "500"
            || value("ipv4/tcp_app_win")? != "31"
            || value("ipv4/tcp_tw_reuse")? != "2"
            || value("ipv4/tcp_tw_reuse_delay")? != "1000"
            || value("ipv4/tcp_pingpong_thresh")? != "1"
            || value("ipv4/tcp_comp_sack_nr")? != "44"
            || value("ipv4/tcp_comp_sack_rtt_percent")? != "33"
            || value("ipv4/tcp_comp_sack_delay_ns")? != "1000000"
            || value("ipv4/tcp_comp_sack_slack_ns")? != "10000"
            || !value("ipv4/tcp_ehash_entries")?.starts_with('-')
        {
            return Err("a new namespace does not start with Linux's values");
        }
        if !takes("ipv4/tcp_keepalive_time", "50", "50")
            || !takes("ipv4/tcp_challenge_ack_limit", "-1", "-1")
            || INITIAL.keepalive_time.get() != 100
            || INITIAL.challenge_ack_limit.get() == -1
        {
            return Err("the write did not reach the namespace alone");
        }
        if set("ipv4/tcp_allowed_congestion_control", "reno") != EACCES {
            return Err("a namespace may change which algorithms all may choose");
        }
        let own = match call(Syscall::SocketOpen.raw(), a2(2, 1, 0)) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("no socket in the namespace"),
        };
        let found = (keepidle(host), keepidle(own));
        for fd in [host, own] {
            let _ = call(Syscall::Close.raw(), a0(fd));
        }
        match found {
            (Some(100), Some(50)) => Ok(()),
            _ => Err("a socket does not go by its namespace"),
        }
    };
    let result = with_setup(checks);
    narf_lib::sysctl::tcp::__reset_for_test();
    result
}
#[cfg(feature = "container")]
kernel_test_in!(
    "syscall_abi/tcp_sysctl",
    smoke_abi_tcp_sysctls_of_a_network_namespace
);

/// `netns_core_table`, `preinit_net_sysctl`: each network namespace has these keys of
/// `net.core` and begins with Linux's values. A new TCP socket has the buffer and the
/// `SO_TXREHASH` of its own namespace (`inet_create`, `sk_setsockopt`).
#[cfg(feature = "container")]
fn smoke_abi_net_core_sysctls_of_a_network_namespace() -> TestResult {
    const CLONE_NEWNET: u64 = 0x4000_0000;
    const SOL_SOCKET: u64 = 1;
    const SO_SNDBUF: u64 = 7;
    const SO_TXREHASH: u64 = 74;
    const KEYS: [(&str, &str, &str); 4] = [
        ("core/txrehash", "0", "1"),
        ("core/txq_reselection_ms", "5", "1000"),
        ("core/tstamp_allow_data", "0", "1"),
        ("core/bypass_prot_mem", "1", "0"),
    ];
    let get = |fd: u64, name: u64| {
        let mut value = -1i32;
        let mut len = 4u32;
        let (to, len) = (&raw mut value as u64, &raw mut len as u64);
        let args = a4(fd, SOL_SOCKET, name, to, len);
        let done = call(Syscall::SocketGetSockOpt.raw(), args);
        (done == Some(0)).then_some(value)
    };
    let checks = || -> Result<(), &'static str> {
        for (name, other, _) in KEYS {
            if !takes(name, other, other) {
                return Err(name);
            }
        }
        if call(Syscall::Unshare.raw(), a0(CLONE_NEWNET)) != Some(0) {
            return Err("unshare(CLONE_NEWNET) failed");
        }
        for (name, _, at_first) in KEYS {
            if value(name)? != at_first {
                return Err("a new namespace does not start with Linux's values");
            }
        }
        if !takes("core/txrehash", "0", "0")
            || !takes(
                "ipv4/tcp_wmem",
                "4096 20000 4194304",
                "4096\t20000\t4194304",
            )
        {
            return Err("the namespace does not take a value of its own");
        }
        let fd = match call(Syscall::SocketOpen.raw(), a2(2, 1, 0)) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("no socket in the namespace"),
        };
        let found = (get(fd, SO_TXREHASH), get(fd, SO_SNDBUF));
        let default = -1i32;
        let changed = takes("core/txrehash", "1", "1");
        let args = a4(fd, SOL_SOCKET, SO_TXREHASH, &raw const default as u64, 4);
        let set_default = call(Syscall::SocketSetSockOpt.raw(), args);
        let now = get(fd, SO_TXREHASH);
        let _ = call(Syscall::Close.raw(), a0(fd));
        if found != (Some(0), Some(20_000)) {
            return Err("a new socket does not have what its namespace says");
        }
        if !changed || set_default != Some(0) || now != Some(1) {
            return Err("SO_TXREHASH of -1 is not what the namespace says");
        }
        Ok(())
    };
    let result = with_setup(checks);
    narf_lib::sysctl::tcp::__reset_for_test();
    result
}
#[cfg(feature = "container")]
kernel_test_in!(
    "syscall_abi/tcp_sysctl",
    smoke_abi_net_core_sysctls_of_a_network_namespace
);
