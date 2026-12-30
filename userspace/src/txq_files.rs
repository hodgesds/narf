// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The transmit-queue files over `narf_net::txq` / `narf_net::dql` /
//! `narf_net::xps`: `/sys/class/net/<dev>/queues/tx-<n>/`
//! `byte_queue_limits/*` (Linux `net/core/net-sysfs.c` `bql_show_*` /
//! `bql_set_*`), the queue's `xps_cpus` / `xps_rxqs` / `tx_maxrate`
//! (`show_xps_map` / `store_xps_map`, `tx_maxrate_show` /
//! `tx_maxrate_store`), and
//! `/proc/sys/net/core/{dev_weight,dev_weight_rx_bias,dev_weight_tx_bias}`
//! (`proc_do_dev_weight`). [`install`] also says what a write to an attribute of a
//! device does (`narf_net::iface::attrs`).

extern crate alloc;

use alloc::string::String;

use narf_lib::tcb_arena::TcbArc;
use narf_net::dql;

/// `HZ` of the jiffies BQL counts in.
const HZ: u64 = narf_scheduler::narf_time::timer::HZ;

fn txq_of(dev: &str, queue: u16) -> Option<TcbArc<narf_net::txq::TxQueue>> {
    narf_net::iface::lookup(dev)?
        .tx_backpressure()?
        .tx_queue(queue)
}

/// `real_num_tx_queues` of a device with a transmit-queue contract; 0 for
/// one without (it has no queue objects).
fn tx_queue_count(dev: &str) -> u16 {
    narf_net::iface::lookup(dev)
        .and_then(|d| d.tx_backpressure().map(|b| b.tx_queue_count()))
        .unwrap_or(0)
}

fn jiffies_to_msecs(j: u32) -> u64 {
    u64::from(j) * 1000 / HZ
}

fn msecs_to_jiffies(ms: u32) -> u64 {
    narf_scheduler::narf_time::timer::msecs_to_jiffies(u64::from(ms))
}

/// `CAP_NET_ADMIN`.
const CAP_NET_ADMIN: u32 = 12;

fn tx_queue_show(dev: &str, queue: u16, attr: &str) -> String {
    if matches!(attr, "xps_cpus" | "xps_rxqs" | "tx_maxrate") {
        let Some(uid) = narf_net::iface::uid_of(dev) else {
            return String::new();
        };
        return match attr {
            "xps_cpus" => narf_net::xps::show_xps_cpus(uid, queue),
            "xps_rxqs" => {
                narf_net::xps::show_xps_rxqs(uid, queue, narf_net::rps::real_num_rx_queues(dev))
            }
            _ => narf_net::xps::show_tx_maxrate(uid, queue),
        };
    }
    let Some(q) = txq_of(dev, queue) else {
        return String::new();
    };
    let d = q.dql().snapshot();
    match attr {
        "hold_time" => alloc::format!("{}\n", jiffies_to_msecs(d.hold_time)),
        "stall_thrs" => alloc::format!("{}\n", jiffies_to_msecs(d.stall_thrs)),
        "inflight" => alloc::format!("{}\n", d.inflight),
        "limit" => alloc::format!("{}\n", d.limit),
        "limit_max" => alloc::format!("{}\n", d.limit_max),
        "limit_min" => alloc::format!("{}\n", d.limit_min),
        "stall_cnt" => alloc::format!("{}\n", d.stall_cnt),
        "stall_max" => alloc::format!("{}\n", d.stall_max),
        _ => String::new(),
    }
}

/// `xps_cpus_store`, `tx_maxrate_store` and `xps_rxqs_store`: CAP_NET_ADMIN first
/// (-EPERM), for the last over the device's network namespace and for the others
/// over the host. `tx_maxrate` goes to
/// the driver first (`netdev_set_tx_maxrate` →
/// `ndo_set_tx_maxrate`); only a rate it accepts is stored.
fn xps_store(dev: &str, queue: u16, attr: &str, data: &[u8]) -> Result<(), i32> {
    let iface = narf_net::iface::lookup(dev).ok_or(19)?;
    let may = if attr == "xps_rxqs" {
        let net_ns_id = narf_net::iface::net_ns_of(dev).ok_or(19)?;
        crate::handlers::net_ns_capable(net_ns_id, CAP_NET_ADMIN)
    } else {
        crate::handlers::capable(CAP_NET_ADMIN)
    };
    if !may {
        return Err(1);
    }
    let text = core::str::from_utf8(data).map_err(|_| 22)?;
    match attr {
        "xps_cpus" => narf_net::xps::store_xps_cpus(iface.uid, queue, text),
        "xps_rxqs" => narf_net::xps::store_xps_rxqs(
            iface.uid,
            queue,
            narf_net::rps::real_num_rx_queues(dev),
            text,
        ),
        "tx_maxrate" => {
            let rate = narf_net::xps::parse_tx_maxrate(text)?;
            if let Some(driver) = iface.tx_backpressure() {
                driver.tx_set_maxrate(queue, rate)?;
            }
            narf_net::xps::set_tx_maxrate(iface.uid, queue, rate);
            Ok(())
        }
        _ => Err(22),
    }
}

/// `bql_set_*`. Linux checks no capability here: the files are 0644.
pub(crate) fn tx_queue_store(dev: &str, queue: u16, attr: &str, data: &[u8]) -> Result<(), i32> {
    if matches!(attr, "xps_cpus" | "xps_rxqs" | "tx_maxrate") {
        return xps_store(dev, queue, attr, data);
    }
    let q = txq_of(dev, queue).ok_or(19)?;
    let text = core::str::from_utf8(data).map_err(|_| 22)?;
    let d = q.dql();
    match attr {
        "limit" => d.set_limit(dql::bql_parse(text)?),
        "limit_max" => d.set_limit_max(dql::bql_parse(text)?),
        "limit_min" => d.set_limit_min(dql::bql_parse(text)?),
        "hold_time" => {
            let ms = dql::kstrtouint(text)?;
            d.set_hold_time(msecs_to_jiffies(ms).min(u64::from(u32::MAX)) as u32);
        }
        "stall_thrs" => {
            let value = msecs_to_jiffies(dql::kstrtouint(text)?);
            // `value && (value < 4 || value > 4 / 2 * BITS_PER_LONG)`.
            if value != 0 && !(4..=4 / 2 * 64).contains(&value) {
                return Err(34);
            }
            d.set_stall_thrs(value as u32);
        }
        "stall_max" => d.clear_stall_max(),
        _ => return Err(22),
    }
    Ok(())
}

/// `proc_dointvec_minmax` with `extra1 = SYSCTL_ONE`.
fn parse_weight(value: &str) -> Result<u32, narf_filesystem::FsError> {
    let v: i64 = value
        .trim()
        .parse()
        .map_err(|_| narf_filesystem::FsError::InvalidData)?;
    if v < 1 || v > i64::from(i32::MAX) {
        return Err(narf_filesystem::FsError::InvalidData);
    }
    Ok(v as u32)
}

/// Install the hooks and sysctls (from `init_per_task_state`, which runs at
/// boot and in the kernel-test harness).
pub(crate) fn install() {
    narf_filesystem::sysfs::install_net_tx_queue_hooks(narf_filesystem::sysfs::NetTxQueueHooks {
        count: tx_queue_count,
        show: tx_queue_show,
        store: tx_queue_store,
    });
    narf_filesystem::sysfs::net_attrs::install_store(|dev, attr, data| {
        narf_net::iface::attrs::store(dev, attr, data, &|over| match over {
            None => crate::handlers::capable(CAP_NET_ADMIN),
            Some(net_ns) => crate::handlers::net_ns_capable(net_ns, CAP_NET_ADMIN),
        })
    });
    use narf_filesystem::procfs::sys::{register_sysctl, SysctlEntry};
    register_sysctl(SysctlEntry {
        path: "net/core/dev_weight",
        read: || alloc::format!("{}\n", narf_net::txq::dev_weight().0),
        write: Some(|s| {
            narf_net::txq::set_dev_weight(Some(parse_weight(s)?), None, None);
            Ok(())
        }),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/core/dev_weight_rx_bias",
        read: || alloc::format!("{}\n", narf_net::txq::dev_weight().1),
        write: Some(|s| {
            narf_net::txq::set_dev_weight(None, Some(parse_weight(s)?), None);
            Ok(())
        }),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/core/dev_weight_tx_bias",
        read: || alloc::format!("{}\n", narf_net::txq::dev_weight().2),
        write: Some(|s| {
            narf_net::txq::set_dev_weight(None, None, Some(parse_weight(s)?));
            Ok(())
        }),
        perms: 0o644,
    });
}
