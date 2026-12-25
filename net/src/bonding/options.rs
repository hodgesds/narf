// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The bonding options (`drivers/net/bonding/bond_options.c`): one table for
//! netlink and sysfs with each option's values, range and the modes and
//! states it may be set in, and what setting it does.
//!
//! An option whose machinery is not here is checked like the others, so that
//! a wrong value gets Linux's errno, and then refused with -EOPNOTSUPP
//! unless it asks for what the bond does anyway.

use alloc::string::String;
use alloc::sync::Arc;

use super::main::{
    bond_change_active_slave, bond_enslave, bond_release_one, bond_select_active_slave,
    bond_set_carrier, slave_dev_is_up,
};
use super::{
    monitor, BondDev, BOND_DEFAULT_MIIMON, BOND_LINK_UP, BOND_MAX_ARP_TARGETS, BOND_MODE_8023AD,
    BOND_MODE_ACTIVEBACKUP, BOND_MODE_ALB, BOND_MODE_ROUNDROBIN, BOND_MODE_TLB, BOND_TX_QUEUES,
    EACCES, EBUSY, EINVAL, ENODEV, ENOTEMPTY, EOPNOTSUPP, EPERM,
};
use crate::iface::{self, dev_valid_name, DevUid};
use crate::netlink_route::link_ops;

/// `BOND_OPT_*` (include/net/bond_options.h).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Opt {
    Mode,
    PacketsPerSlave,
    XmitHash,
    ArpValidate,
    ArpAllTargets,
    FailOverMac,
    ArpInterval,
    MissedMax,
    ArpTargets,
    NsTargets,
    Downdelay,
    Updelay,
    LacpActive,
    LacpRate,
    LacpStrict,
    MinLinks,
    AdSelect,
    NumPeerNotif,
    Miimon,
    Primary,
    PrimaryReselect,
    UseCarrier,
    ActiveSlave,
    QueueId,
    AllSlavesActive,
    ResendIgmp,
    LpInterval,
    Slaves,
    TlbDynamicLb,
    AdActorSysPrio,
    AdActorSystem,
    AdUserPortKey,
    PeerNotifDelay,
    CoupledControl,
    BroadcastNeigh,
}

/// A value as the caller gives it (`struct bond_opt_value`).
#[derive(Clone, Copy, Debug)]
pub(super) enum Input<'a> {
    /// `bond_opt_initval`.
    Val(u64),
    /// `bond_opt_initstr`.
    Str(&'a str),
    /// `bond_opt_initextra` with an IPv6 address.
    Addr6([u8; 16]),
}

const DEFAULT: u8 = 1 << 0;
const MIN: u8 = 1 << 1;
const MAX: u8 = 1 << 2;

/// One row of an option's `values` table: name, value, `BOND_VALFLAG_*`.
type Value = (&'static str, u64, u8);

/// `BOND_OPTFLAG_*`.
const NOSLAVES: u8 = 1 << 0;
const IFDOWN: u8 = 1 << 1;
const RAWVAL: u8 = 1 << 2;

const INT_MAX: u64 = i32::MAX as u64;

/// `struct bond_option`.
#[derive(Debug)]
struct BondOption {
    id: Opt,
    name: &'static str,
    flags: u8,
    /// The modes the option may be set in, by bit.
    modes: u8,
    values: &'static [Value],
}

const fn bit(mode: u8) -> u8 {
    1 << mode
}

const ALL_MODES: u8 = 0x7f;
const AD: u8 = bit(BOND_MODE_8023AD);
const LB: u8 = bit(BOND_MODE_TLB) | bit(BOND_MODE_ALB);
/// `bond_mode_uses_arp`.
const ARP_MODES: u8 = ALL_MODES & !(AD | LB);
/// `bond_mode_uses_primary`.
const PRIMARY_MODES: u8 = bit(BOND_MODE_ACTIVEBACKUP) | LB;

const MODE_TBL: &[Value] = &[
    ("balance-rr", 0, DEFAULT),
    ("active-backup", 1, 0),
    ("balance-xor", 2, 0),
    ("broadcast", 3, 0),
    ("802.3ad", 4, 0),
    ("balance-tlb", 5, 0),
    ("balance-alb", 6, 0),
];
const PPS_TBL: &[Value] = &[("default", 1, DEFAULT), ("maxval", 65535, MAX)];
const XMIT_HASHTYPE_TBL: &[Value] = &[
    ("layer2", 0, DEFAULT),
    ("layer3+4", 1, 0),
    ("layer2+3", 2, 0),
    ("encap2+3", 3, 0),
    ("encap3+4", 4, 0),
    ("vlan+srcmac", 5, 0),
];
const ARP_VALIDATE_TBL: &[Value] = &[
    ("none", 0, DEFAULT),
    ("active", 1, 0),
    ("backup", 2, 0),
    ("all", 3, 0),
    ("filter", 4, 0),
    ("filter_active", 5, 0),
    ("filter_backup", 6, 0),
];
const ARP_ALL_TARGETS_TBL: &[Value] = &[("any", 0, DEFAULT), ("all", 1, 0)];
const FAIL_OVER_MAC_TBL: &[Value] = &[("none", 0, DEFAULT), ("active", 1, 0), ("follow", 2, 0)];
const INTMAX_TBL: &[Value] = &[("off", 0, DEFAULT), ("maxval", INT_MAX, MAX)];
const OFF_ON_TBL: &[Value] = &[("off", 0, DEFAULT), ("on", 1, 0)];
const ON_OFF_TBL: &[Value] = &[("off", 0, 0), ("on", 1, DEFAULT)];
const LACP_RATE_TBL: &[Value] = &[("slow", 0, 0), ("fast", 1, 0)];
const AD_SELECT_TBL: &[Value] = &[
    ("stable", 0, DEFAULT),
    ("bandwidth", 1, 0),
    ("count", 2, 0),
    ("actor_port_prio", 3, 0),
];
const NUM_PEER_NOTIF_TBL: &[Value] =
    &[("off", 0, 0), ("maxval", 255, MAX), ("default", 1, DEFAULT)];
const PEER_NOTIF_DELAY_TBL: &[Value] = &[("off", 0, 0), ("maxval", 300_000, MAX)];
const PRIMARY_RESELECT_TBL: &[Value] =
    &[("always", 0, DEFAULT), ("better", 1, 0), ("failure", 2, 0)];
const USE_CARRIER_TBL: &[Value] = &[("on", 1, DEFAULT)];
const LP_INTERVAL_TBL: &[Value] = &[("minval", 1, MIN | DEFAULT), ("maxval", INT_MAX, MAX)];
const AD_ACTOR_SYS_PRIO_TBL: &[Value] = &[("minval", 1, MIN), ("maxval", 65535, MAX | DEFAULT)];
const AD_USER_PORT_KEY_TBL: &[Value] = &[("minval", 0, MIN | DEFAULT), ("maxval", 1023, MAX)];
const MISSED_MAX_TBL: &[Value] = &[
    ("minval", 1, MIN),
    ("maxval", 255, MAX),
    ("default", 2, DEFAULT),
];

const fn opt(
    id: Opt,
    name: &'static str,
    flags: u8,
    modes: u8,
    values: &'static [Value],
) -> BondOption {
    BondOption {
        id,
        name,
        flags,
        modes,
        values,
    }
}

/// `bond_opts[]`. `prio` and `actor_port_prio` are options of a slave and
/// come with its netlink attributes.
static BOND_OPTS: &[BondOption] = &[
    opt(Opt::Mode, "mode", NOSLAVES | IFDOWN, ALL_MODES, MODE_TBL),
    opt(
        Opt::PacketsPerSlave,
        "packets_per_slave",
        0,
        bit(BOND_MODE_ROUNDROBIN),
        PPS_TBL,
    ),
    opt(
        Opt::XmitHash,
        "xmit_hash_policy",
        0,
        ALL_MODES,
        XMIT_HASHTYPE_TBL,
    ),
    opt(
        Opt::ArpValidate,
        "arp_validate",
        0,
        ARP_MODES,
        ARP_VALIDATE_TBL,
    ),
    opt(
        Opt::ArpAllTargets,
        "arp_all_targets",
        0,
        ALL_MODES,
        ARP_ALL_TARGETS_TBL,
    ),
    opt(
        Opt::FailOverMac,
        "fail_over_mac",
        NOSLAVES,
        ALL_MODES,
        FAIL_OVER_MAC_TBL,
    ),
    opt(Opt::ArpInterval, "arp_interval", 0, ARP_MODES, INTMAX_TBL),
    opt(
        Opt::MissedMax,
        "arp_missed_max",
        0,
        ARP_MODES,
        MISSED_MAX_TBL,
    ),
    opt(Opt::ArpTargets, "arp_ip_target", RAWVAL, ALL_MODES, &[]),
    opt(Opt::NsTargets, "ns_ip6_target", RAWVAL, ALL_MODES, &[]),
    opt(Opt::Downdelay, "downdelay", 0, ALL_MODES, INTMAX_TBL),
    opt(Opt::Updelay, "updelay", 0, ALL_MODES, INTMAX_TBL),
    opt(Opt::LacpActive, "lacp_active", IFDOWN, AD, ON_OFF_TBL),
    opt(Opt::LacpRate, "lacp_rate", IFDOWN, AD, LACP_RATE_TBL),
    opt(Opt::LacpStrict, "lacp_strict", 0, AD, OFF_ON_TBL),
    opt(Opt::MinLinks, "min_links", 0, ALL_MODES, INTMAX_TBL),
    opt(Opt::AdSelect, "ad_select", IFDOWN, ALL_MODES, AD_SELECT_TBL),
    opt(
        Opt::NumPeerNotif,
        "num_unsol_na",
        0,
        ALL_MODES,
        NUM_PEER_NOTIF_TBL,
    ),
    opt(Opt::Miimon, "miimon", 0, ALL_MODES, INTMAX_TBL),
    opt(Opt::Primary, "primary", RAWVAL, PRIMARY_MODES, &[]),
    opt(
        Opt::PrimaryReselect,
        "primary_reselect",
        0,
        ALL_MODES,
        PRIMARY_RESELECT_TBL,
    ),
    opt(
        Opt::UseCarrier,
        "use_carrier",
        0,
        ALL_MODES,
        USE_CARRIER_TBL,
    ),
    opt(Opt::ActiveSlave, "active_slave", RAWVAL, PRIMARY_MODES, &[]),
    opt(Opt::QueueId, "queue_id", RAWVAL, ALL_MODES, &[]),
    opt(
        Opt::AllSlavesActive,
        "all_slaves_active",
        0,
        ALL_MODES,
        OFF_ON_TBL,
    ),
    opt(
        Opt::ResendIgmp,
        "resend_igmp",
        0,
        ALL_MODES,
        NUM_PEER_NOTIF_TBL,
    ),
    opt(
        Opt::LpInterval,
        "lp_interval",
        0,
        ALL_MODES,
        LP_INTERVAL_TBL,
    ),
    opt(Opt::Slaves, "slaves", RAWVAL, ALL_MODES, &[]),
    opt(Opt::TlbDynamicLb, "tlb_dynamic_lb", IFDOWN, LB, ON_OFF_TBL),
    opt(
        Opt::AdActorSysPrio,
        "ad_actor_sys_prio",
        0,
        AD,
        AD_ACTOR_SYS_PRIO_TBL,
    ),
    opt(Opt::AdActorSystem, "ad_actor_system", RAWVAL, AD, &[]),
    opt(
        Opt::AdUserPortKey,
        "ad_user_port_key",
        IFDOWN,
        AD,
        AD_USER_PORT_KEY_TBL,
    ),
    opt(
        Opt::NumPeerNotif,
        "num_grat_arp",
        0,
        ALL_MODES,
        NUM_PEER_NOTIF_TBL,
    ),
    opt(
        Opt::PeerNotifDelay,
        "peer_notif_delay",
        0,
        ALL_MODES,
        PEER_NOTIF_DELAY_TBL,
    ),
    opt(
        Opt::CoupledControl,
        "coupled_control",
        IFDOWN,
        AD,
        ON_OFF_TBL,
    ),
    opt(Opt::BroadcastNeigh, "broadcast_neighbor", 0, AD, OFF_ON_TBL),
];

/// `bond_opt_get_by_name`.
pub(super) fn opt_by_name(name: &str) -> Option<Opt> {
    BOND_OPTS.iter().find(|o| o.name == name).map(|o| o.id)
}

/// `bond_opt_get`.
fn opt_get(id: Opt) -> Option<&'static BondOption> {
    BOND_OPTS.iter().find(|o| o.id == id)
}

/// `bond_opt_get_val(option, val)->string`.
pub(super) fn opt_val_name(id: Opt, val: u64) -> &'static str {
    opt_get(id)
        .and_then(|o| o.values.iter().find(|(_, v, _)| *v == val))
        .map_or("", |(name, _, _)| *name)
}

/// `bond_opt_parse` for an option with a value table: the value a number or
/// a name stands for. A number must be in the table or in its range.
fn opt_parse(o: &BondOption, input: Input<'_>) -> Option<u64> {
    let number = match input {
        Input::Val(v) => v,
        Input::Str(text) => {
            let line = text.split('\n').next().unwrap_or("");
            let word = line.split_ascii_whitespace().next().unwrap_or("");
            if line
                .bytes()
                .any(|b| !b.is_ascii_digit() && !b.is_ascii_whitespace())
            {
                // `sscanf(val->string, "%32s", valstr)`.
                return o
                    .values
                    .iter()
                    .find(|(name, _, flags)| {
                        *name == word || (word == "default" && flags & DEFAULT != 0)
                    })
                    .map(|(_, v, _)| *v);
            }
            word.parse().ok()?
        }
        Input::Addr6(_) => return None,
    };
    if o.values.iter().any(|(_, v, _)| *v == number) {
        return Some(number);
    }
    // `bond_opt_check_range`: no range without a maximum.
    let bound = |flag: u8| o.values.iter().find(|(_, _, f)| f & flag != 0);
    let max = bound(MAX)?.1;
    let min = bound(MIN).map_or(0, |(_, v, _)| *v);
    (min..=max).contains(&number).then_some(number)
}

/// `__bond_opt_set`: check the option against the bond's mode and state
/// (`bond_opt_check_deps`), parse the value and set it. rtnl held.
pub(super) fn bond_opt_set(bond: &Arc<BondDev>, id: Opt, input: Input<'_>) -> Result<(), i32> {
    let o = opt_get(id).ok_or(EINVAL)?;
    let result = check_deps(bond, o).and_then(|()| {
        if o.flags & RAWVAL != 0 {
            set_raw(bond, id, input)
        } else {
            set_value(bond, id, opt_parse(o, input).ok_or(EINVAL)?)
        }
    });
    // `bond_opt_error_interpret`.
    match result {
        Err(EINVAL) => link_ops::set_extack("invalid option value"),
        Err(EACCES) => link_ops::set_extack("option not supported in mode"),
        Err(ENOTEMPTY) => {
            link_ops::set_extack("unable to set option because the bond device has slaves")
        }
        Err(EBUSY) if o.flags & IFDOWN != 0 => {
            link_ops::set_extack("unable to set option because the bond is up");
        }
        Err(ENODEV) => link_ops::set_extack("interface does not exist"),
        _ => {}
    }
    result
}

/// `bond_opt_check_deps`.
fn check_deps(bond: &BondDev, o: &BondOption) -> Result<(), i32> {
    let s = bond.state.lock();
    if o.modes & bit(s.params.mode) == 0 {
        return Err(EACCES);
    }
    if o.flags & NOSLAVES != 0 && !s.slaves.is_empty() {
        return Err(ENOTEMPTY);
    }
    if o.flags & IFDOWN != 0 && s.open {
        return Err(EBUSY);
    }
    Ok(())
}

/// A valid setting whose machinery is missing.
fn unsupported() -> Result<(), i32> {
    link_ops::set_extack("bonding: option not supported yet");
    Err(EOPNOTSUPP)
}

/// The `set` operations of the options with a value table.
fn set_value(bond: &Arc<BondDev>, id: Opt, val: u64) -> Result<(), i32> {
    // Every table's values fit: the largest maximum is INT_MAX.
    let (byte, word) = (val as u8, val as u32);
    match id {
        Opt::Mode => mode_set(bond, byte),
        Opt::Miimon => miimon_set(bond, word),
        Opt::Updelay | Opt::Downdelay | Opt::PeerNotifDelay => delay_set(bond, id, word)?,
        Opt::MinLinks => {
            bond.state.lock().params.min_links = word;
            bond_set_carrier(bond);
        }
        Opt::PrimaryReselect => {
            bond.state.lock().params.primary_reselect = byte;
            bond_select_active_slave(bond);
        }
        Opt::AllSlavesActive => all_slaves_active_set(bond, val != 0),
        // `use_carrier` can only be on.
        Opt::UseCarrier => {}
        // No ARP monitor: only its off values and its default.
        Opt::ArpInterval | Opt::ArpValidate | Opt::ArpAllTargets if val != 0 => {
            return unsupported();
        }
        Opt::MissedMax if val != 2 => return unsupported(),
        // No learning packets, which are what `lp_interval` spaces.
        Opt::LpInterval if val != 1 => return unsupported(),
        // No LACP state machine: only what the bond does without one.
        Opt::LacpActive | Opt::CoupledControl if val != 1 => return unsupported(),
        Opt::LacpRate
        | Opt::AdSelect
        | Opt::LacpStrict
        | Opt::BroadcastNeigh
        | Opt::AdUserPortKey
            if val != 0 =>
        {
            return unsupported();
        }
        Opt::AdActorSysPrio if val != 65535 => return unsupported(),
        _ => {
            let mut s = bond.state.lock();
            let p = &mut s.params;
            match id {
                Opt::PacketsPerSlave => p.packets_per_slave = word,
                Opt::XmitHash => p.xmit_policy = byte,
                Opt::FailOverMac => p.fail_over_mac = byte,
                Opt::MissedMax => p.missed_max = byte,
                Opt::LacpRate => p.lacp_fast = byte,
                Opt::AdSelect => p.ad_select = byte,
                Opt::NumPeerNotif => p.num_peer_notif = byte,
                Opt::ResendIgmp => p.resend_igmp = word,
                Opt::LpInterval => p.lp_interval = word,
                Opt::TlbDynamicLb => p.tlb_dynamic_lb = byte,
                Opt::ArpInterval => p.arp_interval = word,
                Opt::ArpValidate => p.arp_validate = word,
                Opt::ArpAllTargets => p.arp_all_targets = word,
                Opt::LacpActive => p.lacp_active = byte,
                Opt::LacpStrict => p.lacp_strict = byte,
                Opt::CoupledControl => p.coupled_control = byte,
                Opt::BroadcastNeigh => p.broadcast_neighbor = byte,
                Opt::AdUserPortKey => p.ad_user_port_key = val as u16,
                Opt::AdActorSysPrio => p.ad_actor_sys_prio = val as u16,
                // Handled above or by `set_raw`.
                _ => return Err(EINVAL),
            }
        }
    }
    Ok(())
}

/// `bond_option_mode_set`. The bond is down and has no slaves.
fn mode_set(bond: &BondDev, mode: u8) {
    let mut s = bond.state.lock();
    let p = &mut s.params;
    if ARP_MODES & bit(mode) == 0 {
        // "mode is incompatible with arp monitoring, start mii monitoring"
        p.arp_interval = 0;
        if p.miimon == 0 {
            p.miimon = BOND_DEFAULT_MIIMON;
        }
    }
    if mode == BOND_MODE_ALB {
        p.tlb_dynamic_lb = 1;
    }
    // "don't cache arp_validate between modes"
    p.arp_validate = 0;
    p.mode = mode;
    p.broadcast_neighbor = 0;
}

/// `bond_option_miimon_set`: the delays stay the same number of intervals.
fn miimon_set(bond: &Arc<BondDev>, miimon: u32) {
    let open = {
        let mut s = bond.state.lock();
        s.params.miimon = miimon;
        if miimon != 0 {
            s.params.arp_interval = 0;
            s.params.arp_validate = 0;
        }
        s.open
    };
    if open {
        monitor::cancel_mii_work(bond);
        if miimon != 0 {
            monitor::queue_mii_work(bond, 0);
        }
    }
}

/// `_bond_option_delay_set`: a delay is kept in monitor intervals, rounded
/// down; -EPERM without a monitor.
fn delay_set(bond: &BondDev, id: Opt, ms: u32) -> Result<(), i32> {
    let mut s = bond.state.lock();
    let p = &mut s.params;
    let intervals = ms.checked_div(p.miimon).ok_or(EPERM)?;
    match id {
        Opt::Updelay => p.updelay = intervals,
        Opt::Downdelay => p.downdelay = intervals,
        _ => p.peer_notif_delay = intervals,
    }
    Ok(())
}

/// `bond_option_all_slaves_active_set`.
fn all_slaves_active_set(bond: &BondDev, on: bool) {
    let mut guard = bond.state.lock();
    let s = &mut *guard;
    if s.params.all_slaves_active == on {
        return;
    }
    s.params.all_slaves_active = on;
    // "if (!bond_is_active_slave(slave))"
    for sl in s.slaves.iter_mut().filter(|sl| sl.backup) {
        sl.inactive = !on;
    }
}

/// The first word of a sysfs line, at most `max` bytes (`sscanf("%16s")`).
fn first_word(text: &str, max: usize) -> &str {
    let word = text.split_ascii_whitespace().next().unwrap_or("");
    word.get(..max).unwrap_or(word)
}

/// The `set` operations of the `BOND_OPTFLAG_RAWVAL` options.
fn set_raw(bond: &Arc<BondDev>, id: Opt, input: Input<'_>) -> Result<(), i32> {
    match (id, input) {
        (Opt::ArpTargets, input) => arp_ip_target_set(bond, input),
        (Opt::NsTargets, Input::Addr6(addr)) => {
            // `bond_is_ip6_target_ok`: not unspecified, loopback or multicast.
            let mut loopback = [0u8; 16];
            loopback[15] = 1;
            if addr == [0; 16] || addr == loopback || addr[0] == 0xff {
                return Err(EINVAL);
            }
            unsupported()
        }
        (Opt::AdActorSystem, input) => ad_actor_system_set(input),
        (Opt::Primary, Input::Str(text)) => {
            primary_set(bond, text.split('\n').next().unwrap_or(""));
            Ok(())
        }
        (Opt::ActiveSlave, Input::Str(text)) => active_slave_set(bond, text),
        (Opt::QueueId, Input::Str(text)) => queue_id_set(bond, text).ok_or(EPERM),
        (Opt::Slaves, Input::Str(text)) => slaves_set(bond, text),
        _ => Err(EINVAL),
    }
}

fn parse_ipv4(text: &str) -> Option<[u8; 4]> {
    let mut addr = [0u8; 4];
    let mut parts = text.trim_end().split('.');
    for byte in &mut addr {
        *byte = parts.next()?.parse().ok()?;
    }
    parts.next().is_none().then_some(addr)
}

/// `bond_option_arp_ip_targets_set`: `+a.b.c.d` / `-a.b.c.d`, -EPERM for
/// anything else; adding one needs the ARP monitor.
fn arp_ip_target_set(bond: &BondDev, input: Input<'_>) -> Result<(), i32> {
    let (add, target) = match input {
        Input::Val(raw) => (true, (raw as u32).to_ne_bytes()),
        Input::Str(text) => {
            let target = text.get(1..).and_then(parse_ipv4).ok_or(EPERM)?;
            match text.as_bytes()[0] {
                b'+' => (true, target),
                b'-' => (false, target),
                _ => return Err(EPERM),
            }
        }
        Input::Addr6(_) => return Err(EPERM),
    };
    // `bond_is_ip_target_ok`.
    if target == [0; 4] || target == [255; 4] {
        return Err(EINVAL);
    }
    let known = {
        let s = bond.state.lock();
        // A duplicate and a full table are both -EINVAL.
        s.params.arp_targets.contains(&target)
            || (add && s.params.arp_targets.len() >= BOND_MAX_ARP_TARGETS)
    };
    if known == add {
        return Err(EINVAL);
    }
    if add {
        return unsupported();
    }
    bond.state
        .lock()
        .params
        .arp_targets
        .retain(|t| *t != target);
    Ok(())
}

/// `bond_option_ad_actor_system_set`: not a multicast address.
fn ad_actor_system_set(input: Input<'_>) -> Result<(), i32> {
    let mut mac = [0u8; 6];
    match input {
        Input::Val(raw) => mac.copy_from_slice(&raw.to_ne_bytes()[..6]),
        Input::Str(text) => {
            // `mac_pton`: exactly "xx:xx:xx:xx:xx:xx" at the start.
            let mut parts = text.get(..17).ok_or(EINVAL)?.split(':');
            for byte in &mut mac {
                let part = parts.next().filter(|p| p.len() == 2).ok_or(EINVAL)?;
                *byte = u8::from_str_radix(part, 16).map_err(|_| EINVAL)?;
            }
        }
        Input::Addr6(_) => return Err(EINVAL),
    }
    if mac[0] & 1 != 0 {
        return Err(EINVAL);
    }
    // All zeroes is the default: the bond's own address.
    if mac != [0; 6] {
        return unsupported();
    }
    Ok(())
}

/// `bond_option_primary_set`: a name of no slave is kept until such a device
/// is enslaved; an empty one clears the primary.
fn primary_set(bond: &Arc<BondDev>, name: &str) {
    let select = {
        let mut s = bond.state.lock();
        // `strscpy_pad(bond->params.primary, primary, IFNAMSIZ)`.
        s.params.primary = String::from(name.get(..15).unwrap_or(name));
        let uid = s.slaves.iter().find(|sl| *sl.ifname() == *name);
        let uid = uid.map_or(DevUid::NONE, |sl| sl.uid);
        let had = s.primary != DevUid::NONE;
        s.primary = uid;
        if uid != DevUid::NONE {
            s.force_primary = true;
        }
        name.is_empty() || uid != DevUid::NONE || had
    };
    if select {
        bond_select_active_slave(bond);
    }
}

/// `bond_option_active_slave_set`: an empty name lets the bond choose again;
/// a slave must be up.
fn active_slave_set(bond: &Arc<BondDev>, text: &str) -> Result<(), i32> {
    let name = first_word(text, 15);
    if name.is_empty() || text.starts_with('\n') {
        bond_change_active_slave(bond, DevUid::NONE);
        bond_select_active_slave(bond);
        return Ok(());
    }
    let dev = dev_get_by_name(bond, name).ok_or(ENODEV)?;
    let (curr, link_up) = {
        let s = bond.state.lock();
        let sl = s.slave(dev.uid).ok_or(EINVAL)?;
        (s.curr_active, sl.link == BOND_LINK_UP)
    };
    if curr == dev.uid {
        return Ok(());
    }
    if curr == DevUid::NONE || !link_up || !slave_dev_is_up(&dev) {
        return Err(EINVAL);
    }
    bond_change_active_slave(bond, dev.uid);
    Ok(())
}

/// `__dev_get_by_name(dev_net(bond->dev), name)`.
fn dev_get_by_name(bond: &BondDev, name: &str) -> Option<iface::NetIfaceSnapshot> {
    let ns = bond.dev()?.net_ns_id;
    iface::dev_get_by_name(ns, name)
}

/// `bond_option_queue_id_set`: `<slave>:<queue>`, each queue but 0 for one
/// slave. `None` is -EPERM.
fn queue_id_set(bond: &BondDev, text: &str) -> Option<()> {
    let (name, queue) = text.split_once(':')?;
    let queue: u16 = first_word(queue, 5).parse().ok()?;
    if !dev_valid_name(name) || queue > BOND_TX_QUEUES {
        return None;
    }
    let dev = dev_get_by_name(bond, name)?;
    let mut s = bond.state.lock();
    let taken = |sl: &super::Slave| sl.uid != dev.uid && queue != 0 && sl.queue_id == queue;
    if s.slaves.iter().any(taken) {
        return None;
    }
    s.slave_mut(dev.uid)?.queue_id = queue;
    Some(())
}

/// `bond_option_slaves_set`: `+<name>` enslaves, `-<name>` releases.
fn slaves_set(bond: &Arc<BondDev>, text: &str) -> Result<(), i32> {
    let command = first_word(text, 16);
    let (add, name) = match command.strip_prefix('+') {
        Some(name) => (true, name),
        None => (false, command.strip_prefix('-').ok_or(EPERM)?),
    };
    if !dev_valid_name(name) {
        return Err(EPERM);
    }
    let dev = dev_get_by_name(bond, name).ok_or(ENODEV)?;
    if add {
        bond_enslave(bond, &dev.name)
    } else {
        bond_release_one(bond, dev.uid, None, None, false, false)
    }
}
