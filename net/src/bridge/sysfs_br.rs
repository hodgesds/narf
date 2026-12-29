// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/sys/class/net/<bridge>/bridge/` and `brforward`: `net/bridge/br_sysfs_br.c` of v7.4. The
//! files are those of `bridge_attrs` for which NARF's bridge has something to say; what it
//! does not have (statistics of VLANs, another `vlan_protocol`) has no file.

use alloc::string::String;
use alloc::vec::Vec;

use super::sysfs::bridge_id;
use super::{
    bridge_by_name, bridge_changelink, put_attr, stp, EINVAL, ENODEV, ERANGE, IFLA_BR_AGEING_TIME,
    IFLA_BR_FDB_FLUSH, IFLA_BR_FORWARD_DELAY, IFLA_BR_GROUP_ADDR, IFLA_BR_GROUP_FWD_MASK,
    IFLA_BR_HELLO_TIME, IFLA_BR_MAX_AGE, IFLA_BR_MCAST_HASH_ELASTICITY, IFLA_BR_MCAST_HASH_MAX,
    IFLA_BR_MCAST_IGMP_VERSION, IFLA_BR_MCAST_LAST_MEMBER_CNT, IFLA_BR_MCAST_LAST_MEMBER_INTVL,
    IFLA_BR_MCAST_MEMBERSHIP_INTVL, IFLA_BR_MCAST_MLD_VERSION, IFLA_BR_MCAST_QUERIER,
    IFLA_BR_MCAST_QUERIER_INTVL, IFLA_BR_MCAST_QUERY_INTVL, IFLA_BR_MCAST_QUERY_RESPONSE_INTVL,
    IFLA_BR_MCAST_QUERY_USE_IFADDR, IFLA_BR_MCAST_ROUTER, IFLA_BR_MCAST_SNOOPING,
    IFLA_BR_MCAST_STARTUP_QUERY_CNT, IFLA_BR_MCAST_STARTUP_QUERY_INTVL,
    IFLA_BR_MCAST_STATS_ENABLED, IFLA_BR_MULTI_BOOLOPT, IFLA_BR_NF_CALL_ARPTABLES,
    IFLA_BR_NF_CALL_IP6TABLES, IFLA_BR_NF_CALL_IPTABLES, IFLA_BR_PRIORITY, IFLA_BR_STP_STATE,
    IFLA_BR_VLAN_DEFAULT_PVID, IFLA_BR_VLAN_FILTERING, NO_LL_LEARN,
};
use crate::netdev_notifier as nn;
use crate::netlink_route::{link_ops, rtmsg_ifinfo, RTM_NEWLINK};

/// `bridge_attrs`, each with its mode.
pub const BRIDGE_SYSFS_ATTRS: &[(&str, u16)] = &[
    ("forward_delay", 0o644),
    ("hello_time", 0o644),
    ("max_age", 0o644),
    ("ageing_time", 0o644),
    ("stp_state", 0o644),
    ("group_fwd_mask", 0o644),
    ("priority", 0o644),
    ("bridge_id", 0o444),
    ("root_id", 0o444),
    ("root_path_cost", 0o444),
    ("root_port", 0o444),
    ("topology_change", 0o444),
    ("topology_change_detected", 0o444),
    ("hello_timer", 0o444),
    ("tcn_timer", 0o444),
    ("topology_change_timer", 0o444),
    ("gc_timer", 0o444),
    ("group_addr", 0o644),
    ("flush", 0o200),
    ("no_linklocal_learn", 0o644),
    ("multicast_router", 0o644),
    ("multicast_snooping", 0o644),
    ("multicast_querier", 0o644),
    ("multicast_query_use_ifaddr", 0o644),
    ("hash_elasticity", 0o644),
    ("hash_max", 0o644),
    ("multicast_last_member_count", 0o644),
    ("multicast_startup_query_count", 0o644),
    ("multicast_last_member_interval", 0o644),
    ("multicast_membership_interval", 0o644),
    ("multicast_querier_interval", 0o644),
    ("multicast_query_interval", 0o644),
    ("multicast_query_response_interval", 0o644),
    ("multicast_startup_query_interval", 0o644),
    ("multicast_stats_enabled", 0o644),
    ("multicast_igmp_version", 0o644),
    ("multicast_mld_version", 0o644),
    ("nf_call_iptables", 0o644),
    ("nf_call_ip6tables", 0o644),
    ("nf_call_arptables", 0o644),
    ("vlan_filtering", 0o644),
    ("default_pvid", 0o644),
];

/// The files that are settings of multicast, each with its attribute.
const MULTICAST: &[(&str, u16)] = &[
    ("multicast_router", IFLA_BR_MCAST_ROUTER),
    ("multicast_snooping", IFLA_BR_MCAST_SNOOPING),
    ("multicast_querier", IFLA_BR_MCAST_QUERIER),
    ("multicast_query_use_ifaddr", IFLA_BR_MCAST_QUERY_USE_IFADDR),
    ("hash_elasticity", IFLA_BR_MCAST_HASH_ELASTICITY),
    ("hash_max", IFLA_BR_MCAST_HASH_MAX),
    ("multicast_last_member_count", IFLA_BR_MCAST_LAST_MEMBER_CNT),
    (
        "multicast_startup_query_count",
        IFLA_BR_MCAST_STARTUP_QUERY_CNT,
    ),
    (
        "multicast_last_member_interval",
        IFLA_BR_MCAST_LAST_MEMBER_INTVL,
    ),
    (
        "multicast_membership_interval",
        IFLA_BR_MCAST_MEMBERSHIP_INTVL,
    ),
    ("multicast_querier_interval", IFLA_BR_MCAST_QUERIER_INTVL),
    ("multicast_query_interval", IFLA_BR_MCAST_QUERY_INTVL),
    (
        "multicast_query_response_interval",
        IFLA_BR_MCAST_QUERY_RESPONSE_INTVL,
    ),
    (
        "multicast_startup_query_interval",
        IFLA_BR_MCAST_STARTUP_QUERY_INTVL,
    ),
    ("multicast_stats_enabled", IFLA_BR_MCAST_STATS_ENABLED),
    ("multicast_igmp_version", IFLA_BR_MCAST_IGMP_VERSION),
    ("multicast_mld_version", IFLA_BR_MCAST_MLD_VERSION),
];

/// What the file `attr` of the bridge `name` reads as. `None` for one that cannot be read, or
/// a device that is no bridge.
pub fn bridge_sysfs_show(name: &str, attr: &str) -> Option<String> {
    let bridge = bridge_by_name(name)?;
    let timer = |timer| stp::timer_value(timer, stp::now_ms());
    // `jiffies_to_clock_t`.
    let ticks = |ms: u64| ms / 10;
    let number: u64 = match attr {
        "forward_delay" => ticks(bridge.times.forward_delay),
        "hello_time" => ticks(bridge.times.hello_time),
        "max_age" => ticks(bridge.times.max_age),
        "ageing_time" => ticks(bridge.ageing_time),
        "stp_state" => bridge.stp.into(),
        "group_fwd_mask" => return Some(alloc::format!("{:#x}\n", bridge.group_fwd_mask)),
        "priority" => u16::from_be_bytes([bridge.bridge_id[0], bridge.bridge_id[1]]).into(),
        "bridge_id" => return Some(bridge_id(&bridge.bridge_id)),
        "root_id" => return Some(bridge_id(&bridge.designated_root)),
        "root_path_cost" => bridge.root_path_cost.into(),
        "root_port" => bridge.root_port.into(),
        "topology_change" => bridge.topology_change.into(),
        "topology_change_detected" => bridge.topology_change_detected.into(),
        "hello_timer" => timer(bridge.hello_timer),
        "tcn_timer" => timer(bridge.tcn_timer),
        "topology_change_timer" => timer(bridge.topology_change_timer),
        "gc_timer" => timer(bridge.gc_timer()),
        "no_linklocal_learn" => (bridge.options & NO_LL_LEARN).into(),
        "group_addr" => {
            let [a, b, c, d, e, f] = bridge.group_addr;
            return Some(alloc::format!(
                "{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{f:02x}\n"
            ));
        }
        // No packet of a bridge goes through the tables of another layer.
        "nf_call_iptables" | "nf_call_ip6tables" | "nf_call_arptables" => 0,
        "vlan_filtering" => bridge.vlan_filtering.into(),
        "default_pvid" => bridge.vlan_default_pvid.into(),
        _ => {
            let (_, kind) = MULTICAST.iter().find(|(file, _)| *file == attr)?;
            bridge.mdb.settings().get(*kind)?
        }
    };
    Some(alloc::format!("{number}\n"))
}

/// `kstrtoul(buf, 0, &val)`: a number and at most one line break behind it.
fn kstrtoul(buf: &[u8]) -> Result<u64, i32> {
    let text = core::str::from_utf8(buf).map_err(|_| EINVAL)?;
    let text = text.strip_suffix('\n').unwrap_or(text);
    let text = text.strip_prefix('+').unwrap_or(text);
    let hex = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X"));
    let (digits, radix) = match hex {
        Some(digits) => (digits, 16),
        None if text.starts_with('0') => (text, 8),
        None => (text, 10),
    };
    if digits.is_empty() || !digits.chars().all(|c| c.is_digit(radix)) {
        return Err(EINVAL);
    }
    u64::from_str_radix(digits, radix).map_err(|_| ERANGE)
}

/// `mac_pton`: the address that `buf` begins with, two digits for each byte.
fn mac_pton(buf: &[u8]) -> Option<[u8; 6]> {
    let mut mac = [0; 6];
    for (i, byte) in mac.iter_mut().enumerate() {
        let digit = |at: usize| char::from(*buf.get(i * 3 + at)?).to_digit(16);
        *byte = (digit(0)? << 4 | digit(1)?) as u8;
        if i < 5 && buf.get(i * 3 + 2) != Some(&b':') {
            return None;
        }
    }
    Some(mac)
}

/// `brforward_read`, `br_fdb_fillbuf`: what is behind the first `offset` bytes of the
/// forwarding table of the bridge `name`, as many whole `struct __fdb_entry` as `buf` has room
/// for. Returns their length. The addresses of the ports come first.
pub fn bridge_sysfs_forward(name: &str, offset: u64, buf: &mut [u8]) -> Result<usize, i32> {
    /// `sizeof(struct __fdb_entry)`.
    const ENTRY: usize = 16;
    if offset % ENTRY as u64 != 0 {
        return Err(EINVAL);
    }
    let bridge = bridge_by_name(name).ok_or(ENODEV)?;
    let mut skip = offset / ENTRY as u64;
    let mut entries = buf.chunks_exact_mut(ENTRY);
    let mut len = 0;
    let mut put = |mac: &[u8; 6], port_no: u16, is_local: bool, age_ms: u64| {
        if skip > 0 {
            skip -= 1;
            return true;
        }
        let Some(entry) = entries.next() else {
            return false;
        };
        let [port, port_hi] = port_no.to_le_bytes();
        entry.fill(0);
        entry[..6].copy_from_slice(mac);
        entry[6] = port;
        entry[7] = is_local.into();
        entry[8..12].copy_from_slice(&((age_ms / 10) as u32).to_ne_bytes());
        entry[12] = port_hi;
        len += ENTRY;
        true
    };
    // `br_fdb_add_local`, which has one entry for each address.
    let mut own: Vec<[u8; 6]> = Vec::new();
    for port in bridge.ports.iter() {
        let Some(mac) = crate::iface::lookup_uid(port.uid).map(|dev| dev.mac) else {
            continue;
        };
        if !own.contains(&mac) {
            own.push(mac);
            put(&mac, port.port_no, true, 0);
        }
    }
    let (now, hold_time) = (crate::l2_fdb::now_ms(), bridge.hold_time());
    bridge.fdb.walk(|mac, entry| {
        let port = bridge.ports.iter().find(|port| port.uid == entry.dst);
        let Some(port) = port.filter(|_| !own.contains(mac)) else {
            return true;
        };
        match entry.is_static {
            true => put(mac, port.port_no, false, 0),
            // `has_expired`.
            false if entry.age_ms(now) >= hold_time => true,
            false => put(mac, port.port_no, false, entry.age_ms(now)),
        }
    });
    Ok(len)
}

/// `store_bridge_parm`: the setting as `ip link set <bridge> type bridge` sets it. Listeners
/// are told of the bridge then.
pub fn bridge_sysfs_store(name: &str, attr: &str, buf: &[u8]) -> Result<(), i32> {
    // `group_addr_store` alone takes no number.
    let addr = match attr {
        "group_addr" => Some(mac_pton(buf).ok_or(EINVAL)?),
        _ => None,
    };
    let value = match addr {
        Some(_) => 0,
        None => kstrtoul(buf)?,
    };
    let _rtnl = crate::rtnl::rtnl_lock();
    if let Some((_, kind)) = MULTICAST.iter().find(|(file, _)| *file == attr) {
        let bridge = bridge_by_name(name).ok_or(EINVAL)?;
        bridge.mdb.configure_setting(*kind, value)?;
    } else {
        // What is beyond 32 bits is out of range for every setting.
        let whole = u32::try_from(value).unwrap_or(u32::MAX);
        let mut data = Vec::new();
        match attr {
            "forward_delay" => put_attr(&mut data, IFLA_BR_FORWARD_DELAY, &whole.to_ne_bytes()),
            "hello_time" => put_attr(&mut data, IFLA_BR_HELLO_TIME, &whole.to_ne_bytes()),
            "max_age" => put_attr(&mut data, IFLA_BR_MAX_AGE, &whole.to_ne_bytes()),
            "ageing_time" => put_attr(&mut data, IFLA_BR_AGEING_TIME, &whole.to_ne_bytes()),
            "stp_state" => put_attr(&mut data, IFLA_BR_STP_STATE, &whole.to_ne_bytes()),
            "flush" => put_attr(&mut data, IFLA_BR_FDB_FLUSH, &[]),
            "group_addr" => put_attr(&mut data, IFLA_BR_GROUP_ADDR, &addr.unwrap_or_default()),
            "no_linklocal_learn" => {
                // `struct br_boolopt_multi`.
                let on = if value != 0 { NO_LL_LEARN } else { 0 };
                let mut options = Vec::from(on.to_ne_bytes());
                options.extend_from_slice(&NO_LL_LEARN.to_ne_bytes());
                put_attr(&mut data, IFLA_BR_MULTI_BOOLOPT, &options);
            }
            "group_fwd_mask" | "priority" | "default_pvid" => {
                let kind = match attr {
                    "group_fwd_mask" => IFLA_BR_GROUP_FWD_MASK,
                    "priority" => IFLA_BR_PRIORITY,
                    _ => IFLA_BR_VLAN_DEFAULT_PVID,
                };
                // Linux gives `priority` to a u16, and has no other mask or VLAN.
                let short = if attr == "priority" {
                    value as u16
                } else {
                    u16::try_from(value).map_err(|_| EINVAL)?
                };
                put_attr(&mut data, kind, &short.to_ne_bytes());
            }
            "vlan_filtering" => {
                let on = u8::from(value != 0);
                put_attr(&mut data, IFLA_BR_VLAN_FILTERING, &[on]);
            }
            "nf_call_iptables" | "nf_call_ip6tables" | "nf_call_arptables" => {
                let kind = match attr {
                    "nf_call_iptables" => IFLA_BR_NF_CALL_IPTABLES,
                    "nf_call_ip6tables" => IFLA_BR_NF_CALL_IP6TABLES,
                    _ => IFLA_BR_NF_CALL_ARPTABLES,
                };
                put_attr(&mut data, kind, &[u8::from(value != 0)]);
            }
            _ => return Err(EINVAL),
        }
        let _ = link_ops::take_extack();
        bridge_changelink(name, Some(&data))?;
    }
    // `netdev_state_change`.
    if let Some(dev) = crate::iface::lookup(name).filter(|dev| dev.link_up) {
        nn::call_netdevice_notifiers(nn::NETDEV_CHANGE, &dev);
        rtmsg_ifinfo(dev.net_ns_id, name, RTM_NEWLINK);
    }
    Ok(())
}
