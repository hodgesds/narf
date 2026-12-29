// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/proc/sys/net/ipv4/route/*` (`ipv4_route_table` and `ipv4_route_netns_table`,
//! net/ipv4/route.c of v7.4): the values are `narf_lib::sysctl::route4`'s, for the machine
//! and in the initial namespace. `flush` is each namespace's own.

use alloc::format;
use alloc::string::String;

use narf_lib::sysctl::ipv4_net;
use narf_lib::sysctl::route4::{self as sysctl, Key, FILES};

use super::callers_net;
use super::net6::{there, NetFile, NetValue};
use super::number;
use crate::FsError;

#[derive(Clone, Copy, Debug)]
enum Route4 {
    Value(Key),
    /// Has what was learned forgotten.
    Flush,
}

impl NetValue for Route4 {
    fn show(&self, net_ns_id: u64) -> Result<String, FsError> {
        match self {
            Self::Value(key) => {
                there(net_ns_id == 0)?;
                Ok(format!("{}\n", sysctl::read(*key)))
            }
            Self::Flush => Err(FsError::InvalidData),
        }
    }

    fn store(&self, net_ns_id: u64, text: &str) -> Result<(), FsError> {
        match self {
            Self::Value(key) => {
                there(net_ns_id == 0)?;
                sysctl::write(*key, number::long(text)?).ok_or(FsError::InvalidData)
            }
            Self::Flush => {
                there(ipv4_net::has_namespace(net_ns_id))?;
                sysctl::flush(net_ns_id);
                Ok(())
            }
        }
    }

    fn mode(&self) -> u16 {
        match self {
            Self::Value(_) => 0o644,
            Self::Flush => 0o200,
        }
    }
}

/// Publish the files.
pub(super) fn register() {
    for (name, key) in &FILES {
        NetFile::register(&format!("net/ipv4/route/{name}"), Route4::Value(*key));
    }
    NetFile::register("net/ipv4/route/flush", Route4::Flush);
}

/// Whether the caller's namespace has the file or directory `path` of `net/ipv4/route`:
/// those of `ipv4_route_netns_table` are each namespace's (`sysctl_route_net_init`).
pub(super) fn is_here(path: &[&str]) -> bool {
    is_in(callers_net(), path)
}

fn is_in(net_ns_id: u64, path: &[&str]) -> bool {
    const OF_EACH: [&str; 4] = ["flush", "min_pmtu", "mtu_expires", "min_adv_mss"];
    net_ns_id == 0 || path.first().is_none_or(|name| OF_EACH.contains(name))
}

/// `gc_timeout`, `gc_interval` and `gc_min_interval` are in seconds, the others are as they
/// are, and only those of `ipv4_route_netns_table` are in another namespace than the initial
/// one.
fn route4_files_have_their_units() -> narf_kernel_test::TestResult {
    use super::super::ProcFile;
    use narf_kernel_test::TestResult;
    const NET: u64 = 0x7636_00c8;
    let file = |net_ns_id: u64, key: Key| NetFile::of(Route4::Value(key), net_ns_id);
    let starts = [
        (Key::GcTimeout, "300\n"),
        (Key::RedirectLoad, "20\n"),
        (Key::RedirectNumber, "9\n"),
        (Key::RedirectSilence, "20480\n"),
        (Key::ErrorCost, "1000\n"),
        (Key::ErrorBurst, "5000\n"),
        (Key::GcThresh, "-1\n"),
        (Key::MaxSize, "2147483647\n"),
        (Key::GcInterval, "60\n"),
        (Key::GcElasticity, "8\n"),
        (Key::GcMinIntervalMs, "500\n"),
        (Key::GcMinInterval, "0\n"),
    ];
    let right = starts
        .iter()
        .all(|(key, v)| file(0, *key).read() == v.as_bytes());
    let written = file(0, Key::GcTimeout).write(b"7\n").is_ok()
        && sysctl::get(Key::GcTimeout) == 7000
        && file(0, Key::GcTimeout).write(b"2147484\n") == Err(FsError::InvalidData)
        && file(0, Key::GcMinInterval).write(b"3\n").is_ok()
        && file(0, Key::GcMinIntervalMs).read() == b"3000\n";
    sysctl::__reset_for_test();
    if !right || !written {
        return TestResult::Fail("a file has not the value and the unit of Linux");
    }
    let mut buf = [0u8; 16];
    if file(NET, Key::RedirectLoad).read_at(0, &mut buf) != Err(FsError::NotFound)
        || NetFile::of(Route4::Flush, 0).write(b"1\n").is_err()
        || NetFile::of(Route4::Flush, 0).read_at(0, &mut buf).is_ok()
    {
        return TestResult::Fail("a file is not where it is on Linux");
    }
    let of_each = ["flush", "min_pmtu", "mtu_expires", "min_adv_mss"];
    if !is_in(NET, &[])
        || !of_each.iter().all(|name| is_in(NET, &[name]))
        || FILES
            .iter()
            .any(|(name, _)| is_in(NET, &[name]) || !is_in(0, &[name]))
    {
        return TestResult::Fail("a namespace has not the files that it has on Linux");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "filesystem/procfs/sys-net-ipv4",
    route4_files_have_their_units
);
