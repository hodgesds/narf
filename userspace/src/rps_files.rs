// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The RPS / RFS files over `narf_net::rps`:
//! `/sys/class/net/<dev>/queues/rx-<n>/{rps_cpus, rps_flow_cnt}`
//! (Linux `net/core/net-sysfs.c` `rps_cpus_attribute`,
//! `rps_dev_flow_table_cnt_attribute`, and `rx_queue_default_mask` when a
//! queue directory is created), `/proc/sys/net/core/rps_sock_flow_entries`
//! (`rps_sock_flow_sysctl`), `rps_default_mask` (`rps_default_mask_sysctl`,
//! per network namespace), `flow_limit_cpu_bitmap` and `flow_limit_table_len`
//! (`flow_limit_cpu_sysctl`, `flow_limit_table_len_sysctl`), and
//! `/proc/net/softnet_stat` (`softnet_seq_show`).

extern crate alloc;

use alloc::string::String;

/// `CAP_NET_ADMIN`.
const CAP_NET_ADMIN: u32 = 12;

fn rx_queue_count(dev: &str) -> u16 {
    narf_net::rps::real_num_rx_queues(dev)
}

fn rx_queue_show(dev: &str, queue: u16, attr: &str) -> String {
    let Some(ifindex) = narf_net::iface::ifindex_of(dev) else {
        return String::new();
    };
    match attr {
        "rps_cpus" => narf_net::rps::show_rps_map(ifindex, queue),
        "rps_flow_cnt" => narf_net::rps::show_rps_flow_cnt(ifindex, queue),
        _ => String::new(),
    }
}

/// `store_rps_map` / `store_rps_dev_flow_table_cnt`: both start with `if
/// (!capable(CAP_NET_ADMIN)) return -EPERM;`.
fn rx_queue_store(dev: &str, queue: u16, attr: &str, data: &[u8]) -> Result<(), i32> {
    if !crate::handlers::capable(CAP_NET_ADMIN) {
        return Err(1);
    }
    let ifindex = narf_net::iface::ifindex_of(dev).ok_or(19)?;
    let text = core::str::from_utf8(data).map_err(|_| 22)?;
    match attr {
        "rps_cpus" => narf_net::rps::store_rps_map(ifindex, queue, text),
        "rps_flow_cnt" => narf_net::rps::store_rps_flow_cnt(ifindex, queue, text),
        _ => Err(22),
    }
}

/// `rx_queue_add_kobject` → `rx_queue_default_mask` for `queues/rx-<queue>`
/// of `dev`, in the device's namespace.
fn rx_queue_added(dev: &str, queue: u16) {
    if let Some(d) = narf_net::iface::lookup(dev) {
        narf_net::rps::rx_queue_default_mask(d.net_ns_id, d.ifindex, queue);
    }
}

/// The calling task's network namespace (`current->nsproxy->net_ns`), whose
/// `net.core.rps_default_mask` a read or write addresses.
fn current_net_ns_id() -> u64 {
    #[cfg(feature = "container")]
    if let Some(ns) = crate::namespaces::current_net_ns(crate::handlers::current_task_id()) {
        return ns.id();
    }
    0
}

/// The errno a sysctl write reports: `bitmap_parse`'s `-EOVERFLOW`, else
/// `-EINVAL`.
fn sysctl_errno(e: i32) -> narf_filesystem::FsError {
    match e {
        75 => narf_filesystem::FsError::Overflow,
        _ => narf_filesystem::FsError::InvalidData,
    }
}

fn default_mask_read() -> String {
    narf_net::rps::show_rps_default_mask(current_net_ns_id())
}

fn default_mask_write(value: &str) -> Result<(), narf_filesystem::FsError> {
    narf_net::rps::store_rps_default_mask(current_net_ns_id(), value).map_err(sysctl_errno)
}

fn flow_limit_cpu_read() -> String {
    narf_net::rps::show_flow_limit_cpu_bitmap()
}

fn flow_limit_cpu_write(value: &str) -> Result<(), narf_filesystem::FsError> {
    narf_net::rps::store_flow_limit_cpu_bitmap(value).map_err(sysctl_errno)
}

fn flow_limit_len_read() -> String {
    alloc::format!("{}\n", narf_net::rps::flow_limit_table_len())
}

/// `proc_dointvec`, then `flow_limit_table_len_sysctl`'s power-of-two check.
fn flow_limit_len_write(value: &str) -> Result<(), narf_filesystem::FsError> {
    let v: i64 = value
        .trim()
        .parse()
        .map_err(|_| narf_filesystem::FsError::InvalidData)?;
    if v < i64::from(i32::MIN) || v > i64::from(i32::MAX) {
        return Err(narf_filesystem::FsError::InvalidData);
    }
    narf_net::rps::set_flow_limit_table_len(v).map_err(sysctl_errno)
}

/// `/proc/net/softnet_stat`: per CPU, not per namespace (every namespace
/// shows the same lines, as `dev_proc_net_init` creates it in each).
fn render_softnet_stat(_namespace: u64) -> alloc::vec::Vec<u8> {
    narf_net::rps::render_softnet_stat().into_bytes()
}

fn sock_flow_read() -> String {
    alloc::format!("{}\n", narf_net::rps::sock_flow_entries())
}

/// `proc_dointvec` then `rps_sock_flow_sysctl`.
fn sock_flow_write(value: &str) -> Result<(), narf_filesystem::FsError> {
    let v: i64 = value
        .trim()
        .parse()
        .map_err(|_| narf_filesystem::FsError::InvalidData)?;
    if v < i64::from(i32::MIN) || v > i64::from(i32::MAX) {
        return Err(narf_filesystem::FsError::InvalidData);
    }
    narf_net::rps::set_sock_flow_entries(v).map_err(|_| narf_filesystem::FsError::InvalidData)
}

/// Install both (from `init_per_task_state`, which runs at boot and in the
/// kernel-test harness).
pub(crate) fn install() {
    narf_filesystem::sysfs::install_net_rx_queue_hooks(narf_filesystem::sysfs::NetRxQueueHooks {
        count: rx_queue_count,
        show: rx_queue_show,
        store: rx_queue_store,
        added: rx_queue_added,
    });
    narf_filesystem::procfs::sys::register_sysctl(narf_filesystem::procfs::sys::SysctlEntry {
        path: "net/core/rps_sock_flow_entries",
        read: sock_flow_read,
        write: Some(sock_flow_write),
        perms: 0o644,
    });
    for (path, read, write) in [
        (
            "net/core/rps_default_mask",
            default_mask_read as fn() -> String,
            default_mask_write as fn(&str) -> Result<(), narf_filesystem::FsError>,
        ),
        (
            "net/core/flow_limit_cpu_bitmap",
            flow_limit_cpu_read,
            flow_limit_cpu_write,
        ),
        (
            "net/core/flow_limit_table_len",
            flow_limit_len_read,
            flow_limit_len_write,
        ),
    ] {
        narf_filesystem::procfs::sys::register_sysctl(narf_filesystem::procfs::sys::SysctlEntry {
            path,
            read,
            write: Some(write),
            perms: 0o644,
        });
    }
    narf_filesystem::procfs::net::register_table("net/softnet_stat", render_softnet_stat);
}
