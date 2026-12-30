// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/proc/sys/net/{ipv4,ipv6}/neigh/{default,<dev>}/*` (`neigh_sysctl_register`,
//! net/core/neighbour.c of v7.4): the values are those of `narf_lib::sysctl::neigh4` and
//! `neigh6`, each network namespace with its own.

use alloc::format;
use alloc::string::String;

use narf_lib::sysctl::neigh::{File, Table, What};
use narf_lib::sysctl::{ipv4_net, neigh4::ARP, neigh6::ND};

use super::net6::{there, NetFile, NetValue};
use super::{callers_net, device_net};
use crate::FsError;

/// A file of a device, or of `default`.
#[derive(Clone, Debug)]
struct Neigh {
    table: &'static Table,
    /// The kernel's own name of the device.
    iface: Option<String>,
    file: &'static File,
}

impl Neigh {
    /// `grab_header`: the device of an open file may be gone, or be in another namespace
    /// now (-ENOENT).
    fn check(&self, net_ns_id: u64) -> Result<(), FsError> {
        there(match &self.iface {
            Some(iface) => self.table.has_device(net_ns_id, iface),
            None => ipv4_net::has_namespace(net_ns_id),
        })
    }
}

impl NetValue for Neigh {
    fn show(&self, net_ns_id: u64) -> Result<String, FsError> {
        self.check(net_ns_id)?;
        let v = self.table.read(self.file, net_ns_id, self.iface.as_deref());
        Ok(format!("{v}\n"))
    }

    fn store(&self, net_ns_id: u64, text: &str) -> Result<(), FsError> {
        self.check(net_ns_id)?;
        let v = super::number::long(text)?;
        self.table
            .write(self.file, net_ns_id, self.iface.as_deref(), v)
            .ok_or(FsError::InvalidData)
    }
}

fn family(v6: bool) -> (&'static str, &'static Table) {
    if v6 {
        ("ipv6", &ND)
    } else {
        ("ipv4", &ARP)
    }
}

/// The directory of a device, or `default`, below `/proc`.
pub(super) fn dir(v6: bool, iface: Option<&str>) -> String {
    let (family, _) = family(v6);
    format!("sys/net/{family}/neigh/{}", iface.unwrap_or("default"))
}

/// Publish the files of the device `iface`, or those of `default`.
pub(super) fn register(v6: bool, iface: Option<&str>) {
    let (family, table) = family(v6);
    for file in table.files {
        if iface.is_some() && matches!(file.what, What::Gc(_)) {
            continue;
        }
        let dir = iface.unwrap_or("default");
        let path = format!("net/{family}/neigh/{dir}/{}", file.name);
        let iface = iface.map(String::from);
        NetFile::register(&path, Neigh { table, iface, file });
    }
}

/// Whether the caller's namespace has the file or directory `path` of `net/*/neigh`.
pub(super) fn is_here(path: &[&str]) -> bool {
    match path.first() {
        None | Some(&"default" | &"lo") => true,
        Some(device) => device_net(device).is_none_or(|net| net == callers_net()),
    }
}

/// `neigh_proc_update`: a device starts with the values of `default` and follows them
/// until it is given its own; each file has its unit and its bounds.
fn neigh6_files_have_their_units() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    use narf_lib::sysctl::{ipv6, neigh6};
    const DEV: &str = "smoke-neigh6";
    const NET: u64 = 0x7636_0003;
    let file = |net_ns_id: u64, iface: Option<&str>, name: &str| {
        let file = ND.files.iter().find(|file| file.name == name);
        let value = Neigh {
            table: &ND,
            iface: iface.map(String::from),
            // No name here is of none.
            file: file.unwrap_or(&ND.files[0]),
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
            ("interval_probe_time_ms", b"999\n"),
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

/// `arp_net_init`, `neigh_table_inherit`: `net.ipv4.neigh` has the files too, with the
/// values of `arp_tbl`, and each namespace has its own `default`, which starts with that of
/// the initial one.
fn neigh4_files_belong_to_their_namespace() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    use narf_lib::sysctl::core::NEIGH_INHERIT_INIT_NET;
    use narf_lib::sysctl::ipv4_conf;
    const DEV: &str = "smoke-neigh4";
    const NET: u64 = 0x7636_00c0;
    let file = |net_ns_id: u64, iface: Option<&str>, name: &str| {
        let file = ARP.files.iter().find(|file| file.name == name);
        let value = Neigh {
            table: &ARP,
            iface: iface.map(String::from),
            // No name here is of none.
            file: file.unwrap_or(&ARP.files[0]),
        };
        NetFile::of(value, net_ns_id)
    };
    use super::super::ProcFile;
    let run = || {
        for (name, starts_at) in [
            ("mcast_solicit", "3\n"),
            ("retrans_time", "100\n"),
            ("retrans_time_ms", "1000\n"),
            ("locktime", "100\n"),
            ("proxy_qlen", "64\n"),
            ("unres_qlen_bytes", "212992\n"),
            ("gc_stale_time", "60\n"),
        ] {
            if file(NET, Some(DEV), name).read() != starts_at.as_bytes() {
                return Err("a device does not start with the values of arp_tbl");
            }
        }
        if file(NET, None, "gc_thresh2").read() != b"700\n" {
            return Err("a namespace does not start with what the initial one has");
        }
        if file(NET, None, "gc_thresh2").write(b"600\n").is_err()
            || file(0, None, "gc_thresh2").read() != b"700\n"
        {
            return Err("the tables of two namespaces have one gc_thresh2");
        }
        if file(NET, None, "ucast_solicit").write(b"5\n").is_err()
            || file(NET, Some(DEV), "ucast_solicit").read() != b"5\n"
            || file(0, None, "ucast_solicit").read() != b"3\n"
        {
            return Err("a device does not follow the default of its namespace");
        }
        if file(0, Some(DEV), "locktime").write(b"1\n") != Err(FsError::NotFound) {
            return Err("a namespace has the files of another");
        }
        Ok(())
    };
    ARP.set_gc(0, narf_lib::sysctl::neigh::Gc::Thresh2, 700);
    ipv4_conf::init_namespace(NET, 0);
    ipv4_conf::init_device(NET, DEV);
    let mut outcome = run();
    ipv4_conf::forget_device(DEV);
    ipv4_conf::remove_namespace(NET);
    NEIGH_INHERIT_INIT_NET.store(0, core::sync::atomic::Ordering::Relaxed);
    ipv4_conf::init_namespace(NET, 0);
    if outcome.is_ok() && file(NET, None, "gc_thresh2").read() != b"512\n" {
        outcome = Err("neigh_inherit_init_net does not say what a namespace starts with");
    }
    ipv4_conf::remove_namespace(NET);
    NEIGH_INHERIT_INIT_NET.store(1, core::sync::atomic::Ordering::Relaxed);
    ARP.__reset_for_test();
    match outcome {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
narf_kernel_test::kernel_test_in!(
    "filesystem/procfs/sys-net-ipv4",
    neigh4_files_belong_to_their_namespace
);
