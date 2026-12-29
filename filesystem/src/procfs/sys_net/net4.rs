// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/proc/sys/net/ipv4/igmp_*`, `icmp_*` and `fwmark_reflect`, which each network namespace
//! has its own of (`ipv4_net_table`, net/ipv4/sysctl_net_ipv4.c of v7.4): the values are `narf_lib::sysctl::ipv4_net`'s.

use alloc::format;
use alloc::string::String;

use narf_lib::sysctl::ipv4_net::{self as sysctl, File, FILES};

use super::net6::{there, NetFile, NetValue};
use super::number;
use crate::FsError;

#[derive(Clone, Copy, Debug)]
struct Key4(&'static File);

impl NetValue for Key4 {
    fn show(&self, net_ns_id: u64) -> Result<String, FsError> {
        there(sysctl::has_namespace(net_ns_id))?;
        Ok(format!("{}\n", sysctl::get(net_ns_id, self.0.key)))
    }

    fn store(&self, net_ns_id: u64, text: &str) -> Result<(), FsError> {
        let taken = self.0.write(net_ns_id, number::int(text)?);
        there(taken.ok_or(FsError::InvalidData)?)
    }
}

/// Every file, for as long as the kernel runs.
static TABLE: [File; FILES.len()] = FILES;

/// Publish the files.
pub(super) fn register() {
    for file in &TABLE {
        NetFile::register(&format!("net/ipv4/{}", file.path), Key4(file));
    }
}

/// `ipv4_sysctl_init_net`: each namespace has its own values, starts with Linux's defaults,
/// and takes nothing out of their bounds.
fn net4_files_belong_to_their_namespace() -> narf_kernel_test::TestResult {
    use super::super::ProcFile;
    use narf_kernel_test::TestResult;
    const NET: u64 = 0x7636_00b0;
    let file = |net_ns_id: u64, path: &str| {
        let found = TABLE.iter().find(|file| file.path == path);
        NetFile::of(Key4(found.unwrap_or(&TABLE[0])), net_ns_id)
    };
    let run = || {
        for (path, starts_at) in [
            ("igmp_link_local_mcast_reports", "1\n"),
            ("igmp_max_memberships", "20\n"),
            ("igmp_max_msf", "10\n"),
            ("igmp_qrv", "2\n"),
            ("icmp_echo_enable_probe", "0\n"),
            ("icmp_errors_use_inbound_ifaddr", "0\n"),
            ("icmp_errors_extension_mask", "0\n"),
            ("icmp_ratelimit", "1000\n"),
            ("icmp_ratemask", "6168\n"),
            ("icmp_msgs_per_sec", "10000\n"),
            ("icmp_msgs_burst", "10000\n"),
            ("fwmark_reflect", "0\n"),
            ("icmp_echo_ignore_all", "0\n"),
            ("icmp_echo_ignore_broadcasts", "1\n"),
            ("icmp_ignore_bogus_error_responses", "1\n"),
        ] {
            if file(NET, path).read() != starts_at.as_bytes() {
                return Err("a namespace does not start with Linux's defaults");
            }
        }
        let host = file(0, "icmp_msgs_burst").read();
        if file(NET, "icmp_msgs_burst").write(b"50\n").is_err()
            || file(NET, "icmp_msgs_burst").read() != b"50\n"
            || file(0, "icmp_msgs_burst").read() != host
        {
            return Err("a namespace has not its own value");
        }
        let out_of_bounds: [(&str, &[u8]); 9] = [
            ("igmp_link_local_mcast_reports", b"256\n"),
            ("igmp_qrv", b"0\n"),
            ("icmp_msgs_per_sec", b"-1\n"),
            ("icmp_msgs_burst", b"-1\n"),
            ("icmp_errors_extension_mask", b"2\n"),
            ("icmp_echo_enable_probe", b"2\n"),
            ("icmp_ratemask", b"2147483648\n"),
            ("icmp_echo_ignore_all", b"2\n"),
            ("icmp_ignore_bogus_error_responses", b"-1\n"),
        ];
        for (path, wrong) in out_of_bounds {
            if file(NET, path).write(wrong) != Err(FsError::InvalidData) {
                return Err("a file took a value that is out of its bounds");
            }
        }
        Ok(())
    };
    narf_lib::sysctl::ipv4_conf::init_namespace(NET, 0);
    let outcome = run();
    narf_lib::sysctl::ipv4_conf::remove_namespace(NET);
    if outcome.is_ok() && file(NET, "icmp_ratemask").write(b"1\n") != Err(FsError::NotFound) {
        return TestResult::Fail("a namespace that is gone took a value");
    }
    match outcome {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
narf_kernel_test::kernel_test_in!(
    "filesystem/procfs/sys_net",
    net4_files_belong_to_their_namespace
);
