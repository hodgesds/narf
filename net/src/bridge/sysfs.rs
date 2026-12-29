// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/sys/class/net/<port>/brport/`: `net/bridge/br_sysfs_if.c`. The files are
//! those of `brport_attrs` for which NARF's bridge has something to say; the
//! options it does not have (`proxyarp`, `backup_port`, ...) have no file.

use alloc::collections::BTreeMap;
use alloc::string::String;

use narf_lib::sync::IrqSafeSpinLock;

use super::port::{
    self, BR_BCAST_FLOOD, BR_BPDU_GUARD, BR_FLOOD, BR_HAIRPIN_MODE, BR_ISOLATED, BR_LEARNING,
    BR_MCAST_FLOOD, BR_MULTICAST_FAST_LEAVE, BR_MULTICAST_TO_UNICAST, BR_ROOT_BLOCK,
};
use super::{bridge_by_name, bridge_of_port, stp, EINVAL};

/// `brport_attrs`, each with its mode.
pub const BRPORT_SYSFS_ATTRS: &[(&str, u16)] = &[
    ("path_cost", 0o644),
    ("priority", 0o644),
    ("port_id", 0o444),
    ("port_no", 0o444),
    ("designated_root", 0o444),
    ("designated_bridge", 0o444),
    ("designated_port", 0o444),
    ("designated_cost", 0o444),
    ("state", 0o444),
    ("change_ack", 0o444),
    ("config_pending", 0o444),
    ("message_age_timer", 0o444),
    ("forward_delay_timer", 0o444),
    ("hold_timer", 0o444),
    ("flush", 0o200),
    ("hairpin_mode", 0o644),
    ("bpdu_guard", 0o644),
    ("root_block", 0o644),
    ("learning", 0o644),
    ("unicast_flood", 0o644),
    ("multicast_router", 0o644),
    ("multicast_fast_leave", 0o644),
    ("multicast_to_unicast", 0o644),
    ("multicast_flood", 0o644),
    ("broadcast_flood", 0o644),
    ("isolated", 0o644),
];

/// The files of `BRPORT_ATTR_FLAG`: the option and the flag of each.
const FLAG_FILES: &[(&str, u16, u32)] = &[
    ("hairpin_mode", port::IFLA_BRPORT_MODE, BR_HAIRPIN_MODE),
    ("bpdu_guard", port::IFLA_BRPORT_GUARD, BR_BPDU_GUARD),
    ("root_block", port::IFLA_BRPORT_PROTECT, BR_ROOT_BLOCK),
    ("learning", port::IFLA_BRPORT_LEARNING, BR_LEARNING),
    ("unicast_flood", port::IFLA_BRPORT_UNICAST_FLOOD, BR_FLOOD),
    (
        "multicast_fast_leave",
        port::IFLA_BRPORT_FAST_LEAVE,
        BR_MULTICAST_FAST_LEAVE,
    ),
    (
        "multicast_to_unicast",
        port::IFLA_BRPORT_MCAST_TO_UCAST,
        BR_MULTICAST_TO_UNICAST,
    ),
    (
        "multicast_flood",
        port::IFLA_BRPORT_MCAST_FLOOD,
        BR_MCAST_FLOOD,
    ),
    (
        "broadcast_flood",
        port::IFLA_BRPORT_BCAST_FLOOD,
        BR_BCAST_FLOOD,
    ),
    ("isolated", port::IFLA_BRPORT_ISOLATED, BR_ISOLATED),
];

static HOOK: IrqSafeSpinLock<Option<fn(&str)>> = IrqSafeSpinLock::new(None);

/// Install what gives a device its `brport/` and a bridge its `bridge/` and `brif/`, by
/// [`bridge_of_port`] and [`super::is_bridge_master`], and takes `brport/`
/// away again.
pub fn install_port_sysfs_hook(sync: fn(&str)) {
    *HOOK.lock() = Some(sync);
}

/// `br_sysfs_addif` and the end of the port's kobject, `br_sysfs_addbr` for a
/// bridge.
pub(super) fn sync(name: &str) {
    let hook = *HOOK.lock();
    if let Some(sync) = hook {
        sync(name);
    }
}

/// `br_sysfs_renameif`, and for a bridge the links that its ports have to it:
/// device `name` has another `ifname`. Sysfs itself moves what a port has.
pub(crate) fn renamed(name: &str) {
    let ports = bridge_by_name(name).map(|bridge| bridge.ports);
    for port in ports.iter().flatten() {
        sync(&port.name);
    }
}

/// `br_show_bridge_id`.
pub(super) fn bridge_id(id: &stp::BridgeId) -> String {
    alloc::format!(
        "{:02x}{:02x}.{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}\n",
        id[0],
        id[1],
        id[2],
        id[3],
        id[4],
        id[5],
        id[6],
        id[7]
    )
}

/// `brport_show`; `None` (-EINVAL) for a file that cannot be read or a device
/// that is no port.
pub fn brport_sysfs_show(name: &str, attr: &str) -> Option<String> {
    let bridge = bridge_by_name(&bridge_of_port(name)?)?;
    let port = bridge.ports.iter().find(|p| p.name == name)?;
    let timer = |timer| stp::timer_value(timer, stp::now_ms());
    let number: u64 = match attr {
        "path_cost" => port.path_cost.into(),
        "priority" => port.priority.into(),
        "port_id" => return Some(alloc::format!("{:#x}\n", port.port_id())),
        "port_no" => return Some(alloc::format!("{:#x}\n", port.port_no)),
        "designated_root" => return Some(bridge_id(&port.designated_root)),
        "designated_bridge" => return Some(bridge_id(&port.designated_bridge)),
        "designated_port" => port.designated_port.into(),
        "designated_cost" => port.designated_cost.into(),
        "state" => port.state.into(),
        "change_ack" => port.topology_change_ack.into(),
        "config_pending" => port.config_pending.into(),
        "message_age_timer" => timer(port.message_age_timer),
        "forward_delay_timer" => timer(port.forward_delay_timer),
        "hold_timer" => timer(port.hold_timer),
        "multicast_router" => bridge.mdb.port_settings(port.uid)?.router.into(),
        _ => {
            let (_, _, flag) = FLAG_FILES.iter().find(|(file, ..)| *file == attr)?;
            port.has(*flag).into()
        }
    };
    Some(alloc::format!("{number}\n"))
}

/// `simple_strtoul(buf, &endp, 0)`: the number `buf` begins with, `None`
/// without a digit.
fn strtoul(buf: &[u8]) -> Option<u64> {
    let (digits, radix) = match buf {
        [b'0', b'x' | b'X', rest @ ..] if rest.first().is_some_and(u8::is_ascii_hexdigit) => {
            (rest, 16)
        }
        [b'0', ..] => (buf, 8),
        _ => (buf, 10),
    };
    let mut value = None;
    for byte in digits {
        let Some(digit) = char::from(*byte).to_digit(radix) else {
            break;
        };
        let so_far: u64 = value.unwrap_or(0);
        value = Some(so_far.wrapping_mul(radix.into()).wrapping_add(digit.into()));
    }
    value
}

/// `brport_store`: the option as `bridge link set` sets it. A change is told
/// as one made there.
pub fn brport_sysfs_store(name: &str, attr: &str, buf: &[u8]) -> Result<(), i32> {
    let _rtnl = crate::rtnl::rtnl_lock();
    let bridge = bridge_of_port(name).ok_or(EINVAL)?;
    let value = strtoul(buf).ok_or(EINVAL)?;
    let (kind, value) = match attr {
        "path_cost" => (port::IFLA_BRPORT_COST, value),
        "priority" => (port::IFLA_BRPORT_PRIORITY, value),
        "flush" => (port::IFLA_BRPORT_FLUSH, 0),
        "multicast_router" => (port::IFLA_BRPORT_MULTICAST_ROUTER, value),
        _ => {
            let file = FLAG_FILES.iter().find(|(file, ..)| *file == attr);
            let (_, kind, _) = file.ok_or(EINVAL)?;
            (*kind, u64::from(value != 0))
        }
    };
    // What is beyond 32 bits is out of range for every option.
    let value = u32::try_from(value).unwrap_or(u32::MAX);
    let uid = port::set(&bridge, name, &BTreeMap::from([(kind, value)]))?;
    crate::netlink_route::bridge::ifinfo_notify(crate::netlink_route::RTM_NEWLINK, uid);
    Ok(())
}
