//! The RPS / RFS files over `narf_net::rps`:
//! `/sys/class/net/<dev>/queues/rx-<n>/{rps_cpus, rps_flow_cnt}`
//! (Linux `net/core/net-sysfs.c` `rps_cpus_attribute`,
//! `rps_dev_flow_table_cnt_attribute`) and
//! `/proc/sys/net/core/rps_sock_flow_entries` (`rps_sock_flow_sysctl`).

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
    });
    narf_filesystem::procfs::sys::register_sysctl(narf_filesystem::procfs::sys::SysctlEntry {
        path: "net/core/rps_sock_flow_entries",
        read: sock_flow_read,
        write: Some(sock_flow_write),
        perms: 0o644,
    });
}
