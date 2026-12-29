// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/sys/class/net/bonding_masters` and `/sys/class/net/<bond>/bonding/*`
//! (`drivers/net/bonding/bond_sysfs.c`). The filesystem side publishes the
//! files of [`BOND_SYSFS_ATTRS`] and calls the show and store functions here;
//! a store goes through the option table, as netlink does.

use alloc::string::String;
use core::fmt::Write;

use narf_lib::sync::IrqSafeSpinLock;

use super::options::{bond_opt_set, opt_by_name, opt_val_name, Input, Opt};
use super::proc::link_status;
use super::{
    ad, bond_by_name, bond_destroy, bond_newlink, bond_of_uid, bonds_in, netdev_event,
    BOND_MODE_8023AD, EINVAL, ENODEV, EPERM,
};
use crate::iface::{self, dev_valid_name, DevUid};
use crate::netdev_notifier as nn;
use crate::netlink_route::link_ops::LinkReq;
use crate::netlink_route::{rtmsg_ifinfo, RTM_NEWLINK};
use crate::rtnl::rtnl_lock;

/// `per_bond_attrs`: each file under `bonding/` and whether it can be
/// written.
pub const BOND_SYSFS_ATTRS: &[(&str, bool)] = &[
    ("slaves", true),
    ("mode", true),
    ("fail_over_mac", true),
    ("arp_validate", true),
    ("arp_all_targets", true),
    ("arp_interval", true),
    ("arp_ip_target", true),
    ("downdelay", true),
    ("updelay", true),
    ("peer_notif_delay", true),
    ("lacp_active", true),
    ("lacp_rate", true),
    ("ad_select", true),
    ("xmit_hash_policy", true),
    ("num_grat_arp", true),
    ("num_unsol_na", true),
    ("miimon", true),
    ("primary", true),
    ("primary_reselect", true),
    ("use_carrier", true),
    ("active_slave", true),
    ("mii_status", false),
    ("ad_aggregator", false),
    ("ad_num_ports", false),
    ("ad_actor_key", false),
    ("ad_partner_key", false),
    ("ad_partner_mac", false),
    ("queue_id", true),
    ("all_slaves_active", true),
    ("resend_igmp", true),
    ("min_links", true),
    ("lp_interval", true),
    ("packets_per_slave", true),
    ("tlb_dynamic_lb", true),
    ("ad_actor_sys_prio", true),
    ("ad_actor_system", true),
    ("ad_user_port_key", true),
    ("arp_missed_max", true),
];

/// `slave_attrs` (bond_sysfs_slave.c): the files under a slave's
/// `bonding_slave/`, all read-only.
pub const BOND_SLAVE_SYSFS_ATTRS: &[&str] = &[
    "state",
    "mii_status",
    "link_failure_count",
    "perm_hwaddr",
    "queue_id",
    "ad_aggregator_id",
    "ad_actor_oper_port_state",
    "ad_partner_oper_port_state",
];

static SLAVE_HOOK: IrqSafeSpinLock<Option<fn(&str)>> = IrqSafeSpinLock::new(None);

/// Install what adds `bonding_slave/` to a device that became a slave and
/// takes it from one that no longer is.
pub fn install_slave_sysfs_hook(sync: fn(&str)) {
    *SLAVE_HOOK.lock() = Some(sync);
}

/// `bond_sysfs_slave_add` / `bond_sysfs_slave_del`, by [`super::dev_flags`].
pub(super) fn slave_sync(name: &str) {
    let hook = *SLAVE_HOOK.lock();
    if let Some(sync) = hook {
        sync(name);
    }
}

/// Items separated by spaces, on one line; nothing for no item ("eat the
/// leftover space").
fn line_of(items: impl Iterator<Item = impl AsRef<str>>) -> String {
    let mut out = String::new();
    for item in items {
        out.push_str(item.as_ref());
        out.push(' ');
    }
    if out.pop().is_some() {
        out.push('\n');
    }
    out
}

/// "%pM\n".
fn mac_line(m: &[u8; 6]) -> String {
    alloc::format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}\n",
        m[0],
        m[1],
        m[2],
        m[3],
        m[4],
        m[5]
    )
}

/// `bonding_show_bonds`: the bonds of network namespace `net_ns_id`.
pub fn masters_show(net_ns_id: u64) -> String {
    let bonds = bonds_in(net_ns_id);
    line_of(bonds.iter().map(|b| iface::ifname_of(&b.name)))
}

/// `bonding_store_bonds`: the first word, `+name`, creates a bond with
/// default options in namespace `net_ns_id` (`bond_create`), `-name`
/// destroys one of that namespace; anything else is -EPERM.
pub fn masters_store(net_ns_id: u64, buf: &[u8]) -> Result<(), i32> {
    let text = core::str::from_utf8(buf).map_err(|_| EPERM)?;
    let command = text.split_ascii_whitespace().next().ok_or(EPERM)?;
    // `sscanf(buffer, "%16s", command)`.
    let command = command.get(..16).unwrap_or(command);
    if let Some(name) = command.strip_prefix('+') {
        if !dev_valid_name(name) {
            return Err(EPERM);
        }
        // `bond_destroy_sysfs`: the file ends with its namespace, though a mounted
        // sysfs stays.
        if net_ns_id != 0 && iface::namespace_loopback_snapshot(net_ns_id).is_none() {
            return Err(ENODEV);
        }
        let req = LinkReq {
            ifname: Some(name),
            net_ns_id,
            ..LinkReq::default()
        };
        // `register_netdevice`: the device as it is once set up.
        let _setup = iface::flags::Setup::begin();
        let name = bond_newlink(&req, None)?;
        rtmsg_ifinfo(net_ns_id, &name, RTM_NEWLINK);
        return Ok(());
    }
    let name = command.strip_prefix('-').ok_or(EPERM)?;
    if !dev_valid_name(name) {
        return Err(EPERM);
    }
    let _rtnl = rtnl_lock();
    // `bond_get_by_name(bn, ifname)`: no bond of another namespace.
    let bond = bonds_in(net_ns_id)
        .into_iter()
        .find(|b| *iface::ifname_of(&b.name) == *name)
        .ok_or(ENODEV)?;
    bond_destroy(&bond);
    Ok(())
}

/// The `show` functions of `per_bond_attrs`; `None` for an unknown file or a
/// bond that is gone. Without `net_admin`, the reader's
/// `capable(CAP_NET_ADMIN)`, the keys, the partner's address and the actor's
/// settings of 802.3ad read empty.
pub fn bonding_sysfs_show(bond_name: &str, attr: &str, net_admin: bool) -> Option<String> {
    let bond = bond_by_name(bond_name)?;
    let carrier = bond.dev().is_some_and(|d| d.carrier);
    let s = bond.state.lock();
    let p = &s.params;
    let ad = p.mode == BOND_MODE_8023AD;
    // `bond_3ad_get_active_agg_info`.
    let active = ad::active_agg_info(&s.slaves);
    // "%s %d\n" of an option's value.
    let named = |opt: Opt, val: u8| alloc::format!("{} {}\n", opt_val_name(opt, val.into()), val);
    let slave = |uid: DevUid| {
        s.slave_name(uid)
            .map_or_else(String::new, |name| alloc::format!("{name}\n"))
    };
    let mut out = String::new();
    let number: u32 = match attr {
        "slaves" => return Some(line_of(s.slaves.iter().map(super::Slave::ifname))),
        "queue_id" => {
            let pairs = s
                .slaves
                .iter()
                .map(|sl| alloc::format!("{}:{}", sl.ifname(), sl.queue_id));
            return Some(line_of(pairs));
        }
        "arp_ip_target" => {
            let targets = p
                .arp_targets
                .iter()
                .map(|a| alloc::format!("{}.{}.{}.{}", a[0], a[1], a[2], a[3]));
            return Some(line_of(targets));
        }
        "mode" => return Some(named(Opt::Mode, p.mode)),
        "fail_over_mac" => return Some(named(Opt::FailOverMac, p.fail_over_mac)),
        "arp_validate" => return Some(named(Opt::ArpValidate, p.arp_validate as u8)),
        "arp_all_targets" => return Some(named(Opt::ArpAllTargets, p.arp_all_targets as u8)),
        "lacp_active" => return Some(named(Opt::LacpActive, p.lacp_active)),
        "lacp_rate" => return Some(named(Opt::LacpRate, p.lacp_fast)),
        "ad_select" => return Some(named(Opt::AdSelect, p.ad_select)),
        "xmit_hash_policy" => return Some(named(Opt::XmitHash, p.xmit_policy)),
        "primary_reselect" => return Some(named(Opt::PrimaryReselect, p.primary_reselect)),
        "primary" => return Some(slave(s.primary)),
        "active_slave" => {
            // `bond_option_active_slave_get_rcu`.
            let active = if p.uses_primary() {
                s.curr_active
            } else {
                DevUid::NONE
            };
            return Some(slave(active));
        }
        "mii_status" => {
            return Some(String::from(if carrier { "up\n" } else { "down\n" }));
        }
        "ad_actor_system" if ad && net_admin => return Some(mac_line(&p.ad_actor_system)),
        // 0, and no partner, without an active aggregator.
        "ad_aggregator" if ad => active.map_or(0, |i| i.aggregator_id.into()),
        "ad_num_ports" if ad => active.map_or(0, |i| i.ports.into()),
        "ad_actor_key" if ad && net_admin => active.map_or(0, |i| i.actor_key.into()),
        "ad_partner_key" if ad && net_admin => active.map_or(0, |i| i.partner_key.into()),
        "ad_partner_mac" if ad && net_admin => {
            return Some(active.map_or(out, |i| mac_line(&i.partner_system)));
        }
        "ad_actor_sys_prio" if ad && net_admin => p.ad_actor_sys_prio.into(),
        "ad_user_port_key" if ad && net_admin => p.ad_user_port_key.into(),
        // The files of another mode, or of no administrator, read empty.
        "ad_aggregator" | "ad_num_ports" | "ad_actor_key" | "ad_partner_key" | "ad_partner_mac"
        | "ad_actor_sys_prio" | "ad_actor_system" | "ad_user_port_key" => return Some(out),
        "arp_interval" => p.arp_interval,
        "arp_missed_max" => p.missed_max.into(),
        "updelay" => p.delay_ms(p.updelay),
        "downdelay" => p.delay_ms(p.downdelay),
        "peer_notif_delay" => p.delay_ms(p.peer_notif_delay),
        "num_grat_arp" | "num_unsol_na" => p.num_peer_notif.into(),
        "miimon" => p.miimon,
        "use_carrier" => 1,
        "all_slaves_active" => p.all_slaves_active.into(),
        "resend_igmp" => p.resend_igmp,
        "min_links" => p.min_links,
        "lp_interval" => p.lp_interval,
        "packets_per_slave" => p.packets_per_slave,
        "tlb_dynamic_lb" => p.tlb_dynamic_lb.into(),
        _ => return None,
    };
    let _ = writeln!(out, "{number}");
    Some(out)
}

/// `bonding_sysfs_store_option` → `__bond_opt_set_notify`: a change is told
/// with `NETDEV_CHANGEINFODATA`. The file names are the option names.
pub fn bonding_sysfs_store(bond_name: &str, attr: &str, buf: &[u8]) -> Result<(), i32> {
    let text = core::str::from_utf8(buf).map_err(|_| EINVAL)?;
    let opt = opt_by_name(attr).ok_or(2)?;
    let _rtnl = rtnl_lock();
    let bond = bond_by_name(bond_name).ok_or(ENODEV)?;
    bond_opt_set(&bond, opt, Input::Str(text))?;
    netdev_event(&bond.name, nn::NETDEV_CHANGEINFODATA);
    Ok(())
}

/// The `show` functions of `slave_attrs`; `None` for an unknown file or a
/// device that is no slave.
pub fn bonding_slave_sysfs_show(slave: &str, attr: &str) -> Option<String> {
    let uid = iface::uid_of(slave)?;
    let bond = bond_of_uid(uid)?;
    let s = bond.state.lock();
    let sl = s.slave(uid)?;
    // The LACP state is there with an aggregator, in 802.3ad.
    let aggregator = ad::aggregator_id(&s.slaves, sl);
    let with_aggregator = |value: u16| match aggregator {
        Some(_) if s.params.mode == BOND_MODE_8023AD => alloc::format!("{value}\n"),
        _ => String::from("N/A\n"),
    };
    Some(match attr {
        "state" => String::from(if sl.backup { "backup\n" } else { "active\n" }),
        "mii_status" => alloc::format!("{}\n", link_status(sl.link)),
        "link_failure_count" => alloc::format!("{}\n", sl.link_failure_count),
        "perm_hwaddr" => mac_line(&sl.perm_hwaddr),
        "queue_id" => alloc::format!("{}\n", sl.queue_id),
        "ad_aggregator_id" => with_aggregator(aggregator.unwrap_or(0)),
        "ad_actor_oper_port_state" => with_aggregator(sl.ad.port.actor.state.into()),
        "ad_partner_oper_port_state" => with_aggregator(sl.ad.port.partner.state.into()),
        _ => return None,
    })
}
