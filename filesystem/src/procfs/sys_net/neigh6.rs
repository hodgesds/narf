// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/proc/sys/net/ipv6/neigh/{default,<dev>}/*` (`neigh_sysctl_register`,
//! net/core/neighbour.c of v6.17): the values are `narf_lib::sysctl::neigh6`'s. `default`
//! is in the initial namespace alone, and a namespace of other users than the host's has
//! none of these files.

use alloc::format;
use alloc::string::String;

use narf_lib::sysctl::ipv6::has_device;
use narf_lib::sysctl::neigh6::{File, What, FILES};

use super::super::net::callers_net_ns_id;
use super::net6::{is_of_host_users, NetFile, NetValue};
use super::{callers_net, device_net};
use crate::FsError;

/// A file of a device, or of `default`.
#[derive(Clone, Debug)]
struct Neigh6 {
    /// The kernel's own name of the device.
    iface: Option<String>,
    file: &'static File,
}

impl Neigh6 {
    /// `grab_header`: the device of an open file may be gone, or be in another namespace
    /// now (-ENOENT).
    fn check(&self, net_ns_id: u64) -> Result<(), FsError> {
        let is_there = match &self.iface {
            Some(iface) => has_device(net_ns_id, iface),
            None => net_ns_id == 0,
        };
        is_there.then_some(()).ok_or(FsError::NotFound)
    }
}

impl NetValue for Neigh6 {
    fn show(&self, net_ns_id: u64) -> Result<String, FsError> {
        self.check(net_ns_id)?;
        let v = self.file.read(net_ns_id, self.iface.as_deref());
        Ok(format!("{v}\n"))
    }

    fn store(&self, net_ns_id: u64, text: &str) -> Result<(), FsError> {
        self.check(net_ns_id)?;
        let v = text.parse::<i64>().map_err(|_| FsError::InvalidData)?;
        self.file
            .write(net_ns_id, self.iface.as_deref(), v)
            .ok_or(FsError::InvalidData)
    }
}

/// The directory of a device, or `default`, below `/proc`.
pub(super) fn dir(iface: Option<&str>) -> String {
    format!("sys/net/ipv6/neigh/{}", iface.unwrap_or("default"))
}

/// Publish the files of the device `iface`, or those of `default`.
pub(super) fn register(iface: Option<&str>) {
    for file in &FILES {
        if iface.is_some() && matches!(file.what, What::Gc(_)) {
            continue;
        }
        let path = format!(
            "net/ipv6/neigh/{}/{}",
            iface.unwrap_or("default"),
            file.name
        );
        let iface = iface.map(String::from);
        NetFile::register(&path, Neigh6 { iface, file });
    }
}

/// Whether the caller's namespace has the file or directory `path` of `net/ipv6/neigh`.
pub(super) fn is_here(path: &[&str]) -> bool {
    let its_own = match path.first() {
        None => true,
        Some(&"default") => callers_net_ns_id().is_none_or(|id| id == 0),
        Some(&"lo") => true,
        Some(device) => device_net(device).is_none_or(|net| net == callers_net()),
    };
    its_own && is_of_host_users()
}

/// `neigh_proc_update`: a device starts with the values of `default` and follows them
/// until it is given its own; each file has its unit and its bounds.
fn neigh6_files_have_their_units() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    use narf_lib::sysctl::{ipv6, neigh6};
    const DEV: &str = "smoke-neigh6";
    const NET: u64 = 0x7636_0003;
    let file = |net_ns_id: u64, iface: Option<&str>, name: &str| {
        let file = FILES.iter().find(|file| file.name == name);
        let value = Neigh6 {
            iface: iface.map(String::from),
            // No name here is of none.
            file: file.unwrap_or(&FILES[0]),
        };
        NetFile::of(value, net_ns_id)
    };
    let run = || {
        use super::super::ProcFile;
        let dev = |name| file(0, Some(DEV), name);
        let default = |name| file(0, None, name);
        for (name, starts_at) in [
            ("mcast_solicit", "3\n"),
            ("retrans_time", "1000\n"),
            ("base_reachable_time", "30\n"),
            ("base_reachable_time_ms", "30000\n"),
            ("unres_qlen", "101\n"),
            ("proxy_delay", "80\n"),
        ] {
            if dev(name).read() != starts_at.as_bytes() {
                return Err("a device does not start with Linux's defaults");
            }
        }
        if default("gc_thresh2").read() != b"512\n" {
            return Err("gc_thresh2 is not that of nd_tbl");
        }
        if default("ucast_solicit").write(b"5\n").is_err()
            || dev("ucast_solicit").read() != b"5\n"
            || dev("ucast_solicit").write(b"4\n").is_err()
            || default("ucast_solicit").write(b"6\n").is_err()
            || dev("ucast_solicit").read() != b"4\n"
        {
            return Err("a device does not follow default until it has its own value");
        }
        if dev("proxy_delay").write(b"20\n").is_err()
            || neigh6::get(0, DEV, neigh6::Var::ProxyDelay) != 200
            || dev("unres_qlen").write(b"2\n").is_err()
            || dev("unres_qlen_bytes").read() != b"4180\n"
            || dev("retrans_time_ms").write(b"250\n").is_err()
            || dev("retrans_time").read() != b"250\n"
        {
            return Err("a file does not write in its unit");
        }
        let out_of_bounds: [(&str, &[u8]); 6] = [
            ("mcast_solicit", b"-1\n"),
            ("interval_probe_time_ms", b"0\n"),
            ("base_reachable_time", b"2147484\n"),
            ("base_reachable_time_ms", b"-1\n"),
            ("unres_qlen", b"2000000\n"),
            ("proxy_qlen", b"few\n"),
        ];
        for (name, wrong) in out_of_bounds {
            if dev(name).write(wrong) != Err(FsError::InvalidData) {
                return Err("a file took a value that is out of its bounds");
            }
        }
        let mut buf = [0u8; 16];
        if file(NET, None, "gc_interval").read_at(0, &mut buf) != Err(FsError::NotFound)
            || file(NET, Some(DEV), "proxy_qlen").write(b"1\n") != Err(FsError::NotFound)
        {
            return Err("a namespace has the files of another");
        }
        Ok(())
    };
    ipv6::init_device_conf(0, DEV, 1500);
    let outcome = run();
    ipv6::forget_device_conf(DEV);
    neigh6::__reset_for_test();
    match outcome {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
narf_kernel_test::kernel_test_in!(
    "filesystem/procfs/sys-net-ipv6",
    neigh6_files_have_their_units
);
