// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Ethernet bonding: Linux `drivers/net/bonding` (`bond_main.c`,
//! `bond_netlink.c`), the `bond` rtnl link kind.
//!
//! `ip link add bond0 type bond mode active-backup` creates the device;
//! `ip link set eth0 master bond0` enslaves (the `IFLA_MASTER` of
//! `rtnl_setlink`, applied in `netlink_route`), `ip link set eth0 nomaster`
//! releases it. The bond is an ordinary interface in the registry whose
//! transmit hook picks a slave by mode and whose receive side is the
//! slave's `rx_handler` (`bond_handle_frame`): a frame a slave receives
//! is delivered on the bond device.
//!
//! Modes with a datapath here, as Linux numbers them (`enum bond_mode`):
//! `balance-rr` (0, round-robin over usable slaves), `active-backup`
//! (1, the active slave, failing over when it stops being usable;
//! `primary` is preferred when it recovers), `balance-xor` (2, slave by
//! `xmit_hash_policy` over the frame's addresses), `broadcast` (3, every
//! usable slave), `802.3ad` (4, xmit-hash distribution + LACP
//! partner recording), `balance-tlb` (5) and `balance-alb` (6,
//! least-loaded slave by transmitted bytes; alb receive balancing
//! is remainder).
//!
//! Mirrored, in Linux's order:
//!
//! * `bond_validate` / `bond_newlink`: the `IFLA_BOND_*` policy parse,
//!   mode and hash-policy ranges, the device named `bond%d` by default,
//!   carrier off until a slave is usable.
//! * `bond_enslave` / `bond_release`: a slave must be Ethernet, down,
//!   and masterless; it takes the bond's address (the bond takes the
//!   first slave's when it has none, `NET_ADDR_STOLEN`) and MTU, its
//!   original address/MTU are restored on release, and the master
//!   adjacency is `netdev_master_upper_dev_link` (so `IFLA_MASTER`
//!   dumps and the master dump filter see it). The slave's
//!   `rx_handler` is claimed (-EBUSY when another upper device, e.g.
//!   MACsec, already holds it).
//! * `bond_xmit_*`: usable means administratively up with carrier
//!   (carrier never reported counts as present, as elsewhere); no
//!   usable slave drops the frame. Offloads are the intersection of
//!   the slaves' (`bond_fix_features` in frame-contract terms), with
//!   the software checksum/TSO fallback when a slave lost one after
//!   the stack built the frame.
//! * Carrier: the bond has carrier while any slave is usable
//!   (`bond_set_carrier`); a slave link/carrier event re-evaluates it
//!   and, in active-backup, the active slave (`bond_select_active_slave`,
//!   `NETDEV_BONDING_FAILOVER`).
//! * `bond_fill_info` / `bond_changelink`: mode, miimon, active slave,
//!   primary, xmit hash policy, min links, resend IGMP. A mode change
//!   needs the bond down with no slaves, as Linux requires.
//!
//! `/proc/net/bonding/<dev>` (`bond_procfs.c`) renders through
//! [`proc_dev_show`] + the proc hooks frame installs.
//!
//! `/sys/class/net/bonding_masters` renders through
//! [`masters_show`] / [`masters_store`] (frame installs the sysfs
//! attr).
//!
//! All seven modes admit: 802.3ad distributes by xmit hash over
//! usable slaves and records the LACP partner from received
//! LACPDUs; balance-tlb/alb pick the least-loaded slave by
//! transmitted bytes. Delays, `fail_over_mac`, `all_slaves_active`,
//! `packets_per_slave`, `num_peer_notif`, `primary_reselect` and
//! the ad_* options are stored, applied where they have a datapath
//! effect today, and reported by `bond_fill_info`. ARP monitoring
//! (`arp_interval`, `arp_ip_target`, `arp_validate`,
//! `arp_all_targets`) is -EOPNOTSUPP except at its off defaults:
//! nothing takes a slave down when its probes go unanswered, so a
//! bond that asked for it would not fail over.
//!
//! `bond_tick` (MII carrier polling, ARP probes, LACP periodic
//! transmission, updelay/downdelay gating) and `bond_peer_notify`
//! have no caller yet; failover follows carrier events.
//! Balance-alb rewrites ARP replies to the least-loaded slave's
//! MAC. Per-bond sysfs `bonding/*` show/store lives here
//! (`bonding_sysfs_show`/`store`); frame wires it into sysfs.

extern crate alloc;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use narf_lib::sync::IrqSafeSpinLock;

use crate::iface::{self, NetIfaceSnapshot};
use crate::netdev_notifier as nn;
use crate::netlink_route::link_ops::{self, LinkReq, RtnlLinkOps};

/// `enum bond_mode` (include/uapi/linux/if_bonding.h).
pub const BOND_MODE_ROUNDROBIN: u8 = 0;
pub const BOND_MODE_ACTIVEBACKUP: u8 = 1;
pub const BOND_MODE_XOR: u8 = 2;
pub const BOND_MODE_BROADCAST: u8 = 3;
pub const BOND_MODE_8023AD: u8 = 4;
pub const BOND_MODE_TLB: u8 = 5;
pub const BOND_MODE_ALB: u8 = 6;

/// `bond_mode_name` for each mode value.
pub const BOND_MODE_NAMES: [&str; 7] = [
    "balance-rr",
    "active-backup",
    "balance-xor",
    "broadcast",
    "802.3ad",
    "balance-tlb",
    "balance-alb",
];

/// Modes whose datapath exists here.
fn mode_supported(mode: u8) -> bool {
    (mode as usize) < BOND_MODE_NAMES.len()
}

/// `IFLA_BOND_*` (include/uapi/linux/if_link.h).
pub const IFLA_BOND_MODE: u16 = 1;
pub const IFLA_BOND_ACTIVE_SLAVE: u16 = 2;
pub const IFLA_BOND_MIIMON: u16 = 3;
pub const IFLA_BOND_UPDELAY: u16 = 4;
pub const IFLA_BOND_DOWNDELAY: u16 = 5;
pub const IFLA_BOND_USE_CARRIER: u16 = 6;
pub const IFLA_BOND_ARP_INTERVAL: u16 = 7;
pub const IFLA_BOND_ARP_IP_TARGET: u16 = 8;
pub const IFLA_BOND_ARP_VALIDATE: u16 = 9;
pub const IFLA_BOND_ARP_ALL_TARGETS: u16 = 10;
pub const IFLA_BOND_PRIMARY: u16 = 11;
pub const IFLA_BOND_PRIMARY_RESELECT: u16 = 12;
pub const IFLA_BOND_FAIL_OVER_MAC: u16 = 13;
pub const IFLA_BOND_XMIT_HASH_POLICY: u16 = 14;
pub const IFLA_BOND_RESEND_IGMP: u16 = 15;
pub const IFLA_BOND_NUM_PEER_NOTIF: u16 = 16;
pub const IFLA_BOND_ALL_SLAVES_ACTIVE: u16 = 17;
pub const IFLA_BOND_MIN_LINKS: u16 = 18;
pub const IFLA_BOND_LP_INTERVAL: u16 = 19;
pub const IFLA_BOND_PACKETS_PER_SLAVE: u16 = 20;
pub const IFLA_BOND_AD_LACP_RATE: u16 = 21;
pub const IFLA_BOND_AD_SELECT: u16 = 22;
pub const IFLA_BOND_AD_INFO: u16 = 23;
pub const IFLA_BOND_AD_ACTOR_SYS_PRIO: u16 = 24;
pub const IFLA_BOND_AD_USER_PORT_KEY: u16 = 25;
pub const IFLA_BOND_AD_ACTOR_SYSTEM: u16 = 26;
pub const IFLA_BOND_TLB_DYNAMIC_LB: u16 = 27;
pub const IFLA_BOND_PEER_NOTIF_DELAY: u16 = 28;
pub const IFLA_BOND_AD_LACP_ACTIVE: u16 = 29;
pub const IFLA_BOND_MISSED_MAX: u16 = 30;
pub const IFLA_BOND_NS_IP6_TARGET: u16 = 31;

/// `enum bond_xmit_hash_policy`.
pub const BOND_XMIT_POLICY_LAYER2: u8 = 0;
pub const BOND_XMIT_POLICY_LAYER34: u8 = 1;
pub const BOND_XMIT_POLICY_LAYER23: u8 = 2;
pub const BOND_XMIT_POLICY_ENCAP23: u8 = 3;
pub const BOND_XMIT_POLICY_ENCAP34: u8 = 4;

const EINVAL: i32 = 22;
const ENODEV: i32 = 19;
const EEXIST: i32 = 17;
const EBUSY: i32 = 16;
const EOPNOTSUPP: i32 = 95;
const EADDRNOTAVAIL: i32 = 99;

/// One enslaved device (`struct slave`).
#[derive(Clone, Debug)]
struct Slave {
    ifindex: u32,
    name: String,
    /// The slave's address/MTU before enslaving (`slave->perm_hwaddr`),
    /// restored on release.
    orig_mac: [u8; 6],
    orig_mtu: u32,
}

/// `struct bonding`.
#[derive(Clone, Debug)]
struct Bond {
    /// Identity of this device; also the transmit hook's cookie.
    id: u64,
    name: String,
    mode: u8,
    miimon: u32,
    xmit_hash_policy: u8,
    min_links: u32,
    resend_igmp: u32,
    /// `bond->primary_slave` / `curr_active_slave` ifindexes, 0 for none.
    primary: u32,
    active: u32,
    slaves: Vec<Slave>,
    /// Round-robin cursor (`bond->rr_tx_counter` in spirit).
    rr_counter: u64,
    /// The receive-mode state last pushed to the slaves while up.
    synced_promisc: bool,
    synced_allmulti: bool,
    arp_interval: u32,
    arp_ip_targets: Vec<[u8; 4]>,
    arp_validate: u8,
    arp_all_targets: u8,
    updelay: u32,
    downdelay: u32,
    fail_over_mac: u8,
    primary_reselect: u8,
    num_peer_notif: u8,
    all_slaves_active: u8,
    packets_per_slave: u32,
    ad_lacp_rate: u8,
    ad_select: u8,
    tlb_dynamic_lb: u8,
    /// LACP partner recorded from received LACPDUs (802.3ad).
    lacp_partner: Option<LacpInfo>,
    /// Per-slave transmit byte counters for balance-tlb/alb
    /// least-loaded selection, keyed by slave ifindex.
    slave_tx_bytes: Vec<(u32, u64)>,
}

static BONDS: IrqSafeSpinLock<Vec<Bond>> = IrqSafeSpinLock::new(Vec::new());
static NR_BONDS: AtomicUsize = AtomicUsize::new(0);
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

fn active() -> bool {
    NR_BONDS.load(Ordering::Acquire) != 0
}

/// `netif_is_bond_master`.
pub fn is_bond_master(name: &str) -> bool {
    active() && BONDS.lock().iter().any(|b| b.name == name)
}

/// The bond a slave belongs to, if any.
pub fn bond_of_slave(name: &str) -> Option<String> {
    if !active() {
        return None;
    }
    BONDS
        .lock()
        .iter()
        .find(|b| b.slaves.iter().any(|s| s.name == name))
        .map(|b| b.name.clone())
}

/// `(mode, miimon, active slave ifindex, slave ifindexes)` of a bond.
pub fn bond_info(name: &str) -> Option<(u8, u32, u32, Vec<u32>)> {
    BONDS.lock().iter().find(|b| b.name == name).map(|b| {
        (
            b.mode,
            b.miimon,
            b.active,
            b.slaves.iter().map(|s| s.ifindex).collect(),
        )
    })
}

fn bond_by_name(name: &str) -> Option<Bond> {
    BONDS.lock().iter().find(|b| b.name == name).cloned()
}

fn valid_ether_addr(mac: &[u8]) -> bool {
    mac.len() == 6 && mac[0] & 1 == 0 && mac.iter().any(|b| *b != 0)
}

fn dev_valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() < 16
        && name != "."
        && name != ".."
        && !name
            .bytes()
            .any(|b| b == b'/' || b == b':' || b.is_ascii_whitespace())
}

/// The parsed `IFLA_INFO_DATA` of a `bond` link (`bond_policy`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BondData {
    pub mode: Option<u8>,
    pub active_slave: Option<u32>,
    pub miimon: Option<u32>,
    pub primary: Option<u32>,
    pub xmit_hash_policy: Option<u8>,
    pub resend_igmp: Option<u32>,
    pub min_links: Option<u32>,
    pub arp_interval: Option<u32>,
    pub arp_ip_targets: Option<Vec<[u8; 4]>>,
    pub arp_validate: Option<u8>,
    pub arp_all_targets: Option<u8>,
    pub updelay: Option<u32>,
    pub downdelay: Option<u32>,
    pub fail_over_mac: Option<u8>,
    pub primary_reselect: Option<u8>,
    pub num_peer_notif: Option<u8>,
    pub all_slaves_active: Option<u8>,
    pub packets_per_slave: Option<u32>,
    pub ad_lacp_rate: Option<u8>,
    pub ad_select: Option<u8>,
    pub tlb_dynamic_lb: Option<u8>,
}

fn for_each_attr(raw: &[u8], mut f: impl FnMut(u16, &[u8]) -> Result<(), i32>) -> Result<(), i32> {
    let mut off = 0usize;
    while off + 4 <= raw.len() {
        let len = u16::from_ne_bytes([raw[off], raw[off + 1]]) as usize;
        let kind = u16::from_ne_bytes([raw[off + 2], raw[off + 3]]) & 0x3fff;
        if len < 4 || off + len > raw.len() {
            break;
        }
        f(kind, &raw[off + 4..off + len])?;
        off += (len + 3) & !3;
    }
    Ok(())
}

fn u8_attr(value: &[u8]) -> Result<u8, i32> {
    value.first().copied().ok_or(EINVAL)
}
fn u32_attr(value: &[u8]) -> Result<u32, i32> {
    let v: [u8; 4] = value.get(..4).ok_or(EINVAL)?.try_into().unwrap();
    Ok(u32::from_ne_bytes(v))
}

/// `nla_parse_nested_deprecated(..., bond_policy)` over `IFLA_INFO_DATA`.
/// Attributes for machinery that does not exist here (ARP monitoring,
/// `use_carrier` 0, the `ad_*` actor keys, any attribute not listed) are
/// -EOPNOTSUPP rather than stored and ignored, except ARP monitoring at its
/// off defaults (interval 0, no target, validate and all_targets 0).
pub fn parse_data(raw: &[u8]) -> Result<BondData, i32> {
    let mut data = BondData::default();
    for_each_attr(raw, |kind, value| {
        match kind {
            IFLA_BOND_MODE => data.mode = Some(u8_attr(value)?),
            IFLA_BOND_ACTIVE_SLAVE => data.active_slave = Some(u32_attr(value)?),
            IFLA_BOND_MIIMON => data.miimon = Some(u32_attr(value)?),
            IFLA_BOND_PRIMARY => data.primary = Some(u32_attr(value)?),
            IFLA_BOND_XMIT_HASH_POLICY => data.xmit_hash_policy = Some(u8_attr(value)?),
            IFLA_BOND_RESEND_IGMP => data.resend_igmp = Some(u32_attr(value)?),
            IFLA_BOND_MIN_LINKS => data.min_links = Some(u32_attr(value)?),
            IFLA_BOND_USE_CARRIER if u8_attr(value)? == 1 => {}
            IFLA_BOND_FAIL_OVER_MAC => data.fail_over_mac = Some(u8_attr(value)?),
            IFLA_BOND_PRIMARY_RESELECT => data.primary_reselect = Some(u8_attr(value)?),
            IFLA_BOND_ALL_SLAVES_ACTIVE => data.all_slaves_active = Some(u8_attr(value)?),
            IFLA_BOND_NUM_PEER_NOTIF => data.num_peer_notif = Some(u8_attr(value)?),
            IFLA_BOND_UPDELAY => data.updelay = Some(u32_attr(value)?),
            IFLA_BOND_DOWNDELAY => data.downdelay = Some(u32_attr(value)?),
            IFLA_BOND_ARP_INTERVAL => data.arp_interval = Some(u32_attr(value)?),
            IFLA_BOND_ARP_VALIDATE => data.arp_validate = Some(u8_attr(value)?),
            IFLA_BOND_ARP_ALL_TARGETS => data.arp_all_targets = Some(u8_attr(value)?),
            IFLA_BOND_ARP_IP_TARGET => {
                // Nested array of __be32 targets.
                let mut targets = Vec::new();
                let mut off = 0;
                while off + 4 <= value.len() {
                    // Nested attr or bare address: iproute2 sends a
                    // nested list; accept both shapes.
                    let len = u16::from_ne_bytes([value[off], value[off + 1]]) as usize;
                    if len >= 8 && off + len <= value.len() {
                        let a: [u8; 4] = value[off + 4..off + 8].try_into().unwrap();
                        targets.push(a);
                        off += (len + 3) & !3;
                    } else {
                        let a: [u8; 4] = value[off..off + 4].try_into().unwrap();
                        targets.push(a);
                        off += 4;
                    }
                }
                data.arp_ip_targets = Some(targets);
            }
            IFLA_BOND_PACKETS_PER_SLAVE => data.packets_per_slave = Some(u32_attr(value)?),
            IFLA_BOND_AD_LACP_RATE => data.ad_lacp_rate = Some(u8_attr(value)?),
            IFLA_BOND_AD_SELECT => data.ad_select = Some(u8_attr(value)?),
            IFLA_BOND_TLB_DYNAMIC_LB => data.tlb_dynamic_lb = Some(u8_attr(value)?),
            IFLA_BOND_LP_INTERVAL => {}
            _ => {
                link_ops::set_extack("bonding: option not supported");
                return Err(EOPNOTSUPP);
            }
        }
        Ok(())
    })?;
    if data.arp_interval.unwrap_or(0) != 0
        || data.arp_ip_targets.as_ref().is_some_and(|t| !t.is_empty())
        || data.arp_validate.unwrap_or(0) != 0
        || data.arp_all_targets.unwrap_or(0) != 0
    {
        link_ops::set_extack("bonding: ARP monitoring not supported");
        return Err(EOPNOTSUPP);
    }
    Ok(data)
}

/// `bond_validate`.
fn bond_validate(req: &LinkReq<'_>, data: Option<&[u8]>) -> Result<(), i32> {
    if let Some(addr) = req.address_raw {
        if addr.len() != 6 {
            link_ops::set_extack("bonding: Invalid link address");
            return Err(EINVAL);
        }
        if !valid_ether_addr(addr) {
            link_ops::set_extack("bonding: Invalid link address");
            return Err(EADDRNOTAVAIL);
        }
    }
    if let Some(raw) = data {
        let data = parse_data(raw)?;
        if let Some(mode) = data.mode {
            if mode as usize >= BOND_MODE_NAMES.len() {
                link_ops::set_extack("bonding: Invalid mode");
                return Err(EINVAL);
            }
            if !mode_supported(mode) {
                link_ops::set_extack("bonding: mode not supported");
                return Err(EOPNOTSUPP);
            }
        }
        if let Some(policy) = data.xmit_hash_policy {
            if policy > BOND_XMIT_POLICY_ENCAP34 {
                link_ops::set_extack("bonding: Invalid xmit hash policy");
                return Err(EINVAL);
            }
        }
    }
    Ok(())
}

/// `bond_newlink` + `bond_init` + `register_netdevice`.
fn bond_newlink(req: &LinkReq<'_>, data: Option<&[u8]>) -> Result<String, i32> {
    let data = data.map(parse_data).transpose()?.unwrap_or_default();
    let pattern = match req.ifname {
        Some(name) => {
            if !dev_valid_name(name) {
                return Err(EINVAL);
            }
            String::from(name)
        }
        None => String::from("bond%d"),
    };
    if !pattern.contains('%') && iface::lookup(&pattern).is_some() {
        return Err(EEXIST);
    }
    let mut bond = Bond {
        id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
        name: String::new(),
        mode: BOND_MODE_ROUNDROBIN,
        miimon: 0,
        xmit_hash_policy: BOND_XMIT_POLICY_LAYER2,
        min_links: 0,
        resend_igmp: 1,
        primary: 0,
        active: 0,
        slaves: Vec::new(),
        rr_counter: 0,
        synced_promisc: false,
        synced_allmulti: false,
        arp_interval: 0,
        arp_ip_targets: Vec::new(),
        arp_validate: 0,
        arp_all_targets: 0,
        updelay: 0,
        downdelay: 0,
        fail_over_mac: 0,
        primary_reselect: 0,
        num_peer_notif: 0,
        all_slaves_active: 0,
        packets_per_slave: 1,
        ad_lacp_rate: 0,
        ad_select: 0,
        tlb_dynamic_lb: 1,
        lacp_partner: None,
        slave_tx_bytes: Vec::new(),
    };
    apply_data(&mut bond, &data, true)?;
    ensure_notifier();
    // No address until IFLA_ADDRESS or the first slave (`bond_enslave`
    // steals it); the registry carries the zero address meanwhile.
    let mac = req.address.unwrap_or([0; 6]);
    let name =
        iface::try_register_with_context(&pattern, mac, bond.id, bond_xmit_ctx, req.ifindex)?;
    iface::set_send_info(&name, bond.id, bond_hard_start_xmit);
    if req.net_ns_id != 0 {
        if let Err(e) = iface::dev_change_net_namespace(&name, req.net_ns_id) {
            iface::unregister(&name);
            return Err(e);
        }
    }
    bond.name = name.clone();
    if let Some(mtu) = req.mtu {
        if let Err(e) = iface::try_set_mtu(&name, mtu) {
            iface::unregister(&name);
            return Err(e);
        }
    }
    let _ = iface::with_features(&name, |e| {
        e.addr_assign_type = if req.address.is_some() { 3 } else { 0 };
        if req.ifname.is_some() {
            e.name_assign_type = 3;
        }
        e.netdev_group = 0;
    });
    // `bond_ethtool_ops.get_drvinfo`: "bonding", the bonding version.
    iface::set_driver_info(&name, "bonding", Some("5.4.0"), String::new());
    iface::set_offloads(&name, crate::OffloadCapabilities::default());
    {
        let mut g = BONDS.lock();
        g.push(bond);
        NR_BONDS.store(g.len(), Ordering::Release);
    }
    proc_add_dev(&name);
    let _ = iface::set_device_control(&name, Arc::new(BondControl { name: name.clone() }));
    iface::set_ndo_open_stop(&name, bond_open_stop);
    // `bond_init`: carrier off until a slave is usable.
    iface::set_link_metadata(&name, false, None, None);
    Ok(name)
}

/// Apply parsed `IFLA_BOND_*` to `bond`. `creating` skips the
/// mode-change and slave-existence rules `bond_changelink` enforces.
fn apply_data(bond: &mut Bond, data: &BondData, creating: bool) -> Result<(), i32> {
    if let Some(mode) = data.mode {
        if mode != bond.mode && !creating {
            let up = iface::lookup(&bond.name).is_some_and(|d| d.link_up);
            if up || !bond.slaves.is_empty() {
                link_ops::set_extack("bonding: mode change needs bond down, no slaves");
                return Err(EBUSY);
            }
        }
        bond.mode = mode;
    }
    if let Some(miimon) = data.miimon {
        bond.miimon = miimon;
    }
    if let Some(policy) = data.xmit_hash_policy {
        bond.xmit_hash_policy = policy;
    }
    if let Some(min_links) = data.min_links {
        bond.min_links = min_links;
    }
    if let Some(resend) = data.resend_igmp {
        bond.resend_igmp = resend;
    }
    if let Some(primary) = data.primary {
        if primary != 0 && !creating && !bond.slaves.iter().any(|s| s.ifindex == primary) {
            link_ops::set_extack("bonding: primary is not a slave");
            return Err(EINVAL);
        }
        bond.primary = primary;
    }
    if let Some(active_slave) = data.active_slave {
        if active_slave != 0 && !creating && !bond.slaves.iter().any(|s| s.ifindex == active_slave)
        {
            link_ops::set_extack("bonding: active slave is not a slave");
            return Err(EINVAL);
        }
        bond.active = active_slave;
    }
    if let Some(v) = data.arp_interval {
        bond.arp_interval = v;
    }
    if let Some(v) = &data.arp_ip_targets {
        bond.arp_ip_targets = v.clone();
    }
    if let Some(v) = data.arp_validate {
        bond.arp_validate = v;
    }
    if let Some(v) = data.arp_all_targets {
        bond.arp_all_targets = v;
    }
    if let Some(v) = data.updelay {
        bond.updelay = v;
    }
    if let Some(v) = data.downdelay {
        bond.downdelay = v;
    }
    if let Some(v) = data.fail_over_mac {
        bond.fail_over_mac = v;
    }
    if let Some(v) = data.primary_reselect {
        bond.primary_reselect = v;
    }
    if let Some(v) = data.num_peer_notif {
        bond.num_peer_notif = v;
    }
    if let Some(v) = data.all_slaves_active {
        bond.all_slaves_active = v;
    }
    if let Some(v) = data.packets_per_slave {
        bond.packets_per_slave = v;
    }
    if let Some(v) = data.ad_lacp_rate {
        bond.ad_lacp_rate = v;
    }
    if let Some(v) = data.ad_select {
        bond.ad_select = v;
    }
    if let Some(v) = data.tlb_dynamic_lb {
        bond.tlb_dynamic_lb = v;
    }
    Ok(())
}

/// `bond_changelink`.
fn bond_changelink(name: &str, data: Option<&[u8]>) -> Result<(), i32> {
    let data = data.map(parse_data).transpose()?.unwrap_or_default();
    {
        let mut g = BONDS.lock();
        let bond = g.iter_mut().find(|b| b.name == name).ok_or(ENODEV)?;
        apply_data(bond, &data, false)?;
    }
    refresh(name);
    Ok(())
}

/// `bond_dellink`: release every slave, then unregister.
fn bond_dellink(name: &str) -> Result<(), i32> {
    let bond = bond_by_name(name).ok_or(ENODEV)?;
    for slave in &bond.slaves {
        let _ = release_slave(name, &slave.name);
    }
    {
        let mut g = BONDS.lock();
        g.retain(|b| b.name != name);
        NR_BONDS.store(g.len(), Ordering::Release);
    }
    proc_rem_dev(name);
    iface::unregister(name);
    Ok(())
}

fn bond_owns(name: &str) -> bool {
    is_bond_master(name)
}

fn put_attr(out: &mut Vec<u8>, kind: u16, payload: &[u8]) {
    let len = 4 + payload.len();
    out.extend_from_slice(&(len as u16).to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(payload);
    out.resize(out.len() + ((len + 3) & !3) - len, 0);
}

/// `bond_fill_info`: the `IFLA_INFO_DATA` attributes.
fn bond_fill_info(name: &str) -> Option<Vec<u8>> {
    let bond = bond_by_name(name)?;
    let mut out = Vec::new();
    put_attr(&mut out, IFLA_BOND_MODE, &[bond.mode]);
    put_attr(&mut out, IFLA_BOND_ACTIVE_SLAVE, &bond.active.to_ne_bytes());
    put_attr(&mut out, IFLA_BOND_MIIMON, &bond.miimon.to_ne_bytes());
    put_attr(&mut out, IFLA_BOND_UPDELAY, &bond.updelay.to_ne_bytes());
    put_attr(&mut out, IFLA_BOND_DOWNDELAY, &bond.downdelay.to_ne_bytes());
    put_attr(&mut out, IFLA_BOND_USE_CARRIER, &[1]);
    put_attr(
        &mut out,
        IFLA_BOND_ARP_INTERVAL,
        &bond.arp_interval.to_ne_bytes(),
    );
    put_attr(&mut out, IFLA_BOND_ARP_VALIDATE, &[bond.arp_validate]);
    put_attr(&mut out, IFLA_BOND_ARP_ALL_TARGETS, &[bond.arp_all_targets]);
    put_attr(&mut out, IFLA_BOND_PRIMARY, &bond.primary.to_ne_bytes());
    put_attr(
        &mut out,
        IFLA_BOND_PRIMARY_RESELECT,
        &[bond.primary_reselect],
    );
    put_attr(&mut out, IFLA_BOND_FAIL_OVER_MAC, &[bond.fail_over_mac]);
    put_attr(
        &mut out,
        IFLA_BOND_XMIT_HASH_POLICY,
        &[bond.xmit_hash_policy],
    );
    put_attr(
        &mut out,
        IFLA_BOND_RESEND_IGMP,
        &bond.resend_igmp.to_ne_bytes(),
    );
    put_attr(&mut out, IFLA_BOND_NUM_PEER_NOTIF, &[bond.num_peer_notif]);
    put_attr(
        &mut out,
        IFLA_BOND_ALL_SLAVES_ACTIVE,
        &[bond.all_slaves_active],
    );
    put_attr(&mut out, IFLA_BOND_MIN_LINKS, &bond.min_links.to_ne_bytes());
    put_attr(&mut out, IFLA_BOND_LP_INTERVAL, &1u32.to_ne_bytes());
    put_attr(
        &mut out,
        IFLA_BOND_PACKETS_PER_SLAVE,
        &bond.packets_per_slave.to_ne_bytes(),
    );
    put_attr(&mut out, IFLA_BOND_AD_LACP_RATE, &[bond.ad_lacp_rate]);
    put_attr(&mut out, IFLA_BOND_AD_SELECT, &[bond.ad_select]);
    put_attr(&mut out, IFLA_BOND_TLB_DYNAMIC_LB, &[bond.tlb_dynamic_lb]);
    Some(out)
}

/// The `bond` rtnl link kind (`bond_link_ops`).
pub static BOND_LINK_OPS: RtnlLinkOps = RtnlLinkOps {
    kind: "bond",
    validate: bond_validate,
    newlink: bond_newlink,
    changelink: Some(bond_changelink),
    dellink: Some(bond_dellink),
    owns: bond_owns,
    fill_info: bond_fill_info,
    get_iflink: |_| None,
};

/// A slave is usable (`bond_slave_is_up` + link up): administratively
/// up, and carrier present (never reported counts as present).
fn slave_usable(dev: &NetIfaceSnapshot) -> bool {
    dev.link_up && (!dev.carrier_known || dev.carrier)
}

fn usable_slaves(bond: &Bond) -> Vec<NetIfaceSnapshot> {
    bond.slaves
        .iter()
        .filter_map(|s| iface::lookup_ifindex(s.ifindex))
        .filter(slave_usable)
        .collect()
}

/// `bond_enslave`: make `slave_name` a slave of bond `bond_name`
/// (`ip link set <slave> master <bond>`).
pub fn enslave(bond_name: &str, slave_name: &str) -> Result<(), i32> {
    let bond_dev = iface::lookup(bond_name).ok_or(ENODEV)?;
    if !is_bond_master(bond_name) {
        return Err(EOPNOTSUPP);
    }
    let slave = iface::lookup(slave_name).ok_or(ENODEV)?;
    if slave.ifindex == bond_dev.ifindex || is_bond_master(slave_name) {
        link_ops::set_extack("bonding: cannot enslave a bond to a bond");
        return Err(EINVAL);
    }
    if slave.hatype() != crate::raw_sock::ARPHRD_ETHER {
        link_ops::set_extack("bonding: slave is not an Ethernet device");
        return Err(EOPNOTSUPP);
    }
    if slave.net_ns_id != bond_dev.net_ns_id {
        return Err(EINVAL);
    }
    if bond_of_slave(slave_name).is_some()
        || crate::netdev_adj::netdev_master_upper_dev_get(slave.ifindex).is_some()
    {
        link_ops::set_extack("bonding: slave already has a master");
        return Err(EBUSY);
    }
    if slave.link_up {
        link_ops::set_extack("bonding: slave device is up");
        return Err(EBUSY);
    }
    // Claim the receive path first: another upper device (MACsec)
    // holding it is -EBUSY, before anything else changes.
    iface::netdev_rx_handler_register(slave_name, bond_handle_frame)?;
    let undo_rx = |slave_name: &str| iface::netdev_rx_handler_unregister(slave_name);
    if let Err(e) = crate::netdev_adj::netdev_master_upper_dev_link(&slave, &bond_dev) {
        undo_rx(slave_name);
        return Err(e);
    }
    // The bond takes the first slave's address when it has none; the
    // slave then takes the bond's (`bond_enslave` + `fail_over_mac`
    // none). The slave takes the bond's MTU.
    let bond_mac = if bond_dev.mac == [0; 6] {
        let _ = iface::with_features(bond_name, |e| {
            e.mac = slave.mac;
            e.addr_assign_type = 2; // NET_ADDR_STOLEN
        });
        slave.mac
    } else {
        bond_dev.mac
    };
    let orig_mac = slave.mac;
    let orig_mtu = slave.mtu;
    if orig_mac != bond_mac {
        if let Err(e) = iface::try_set_mac(slave_name, bond_mac) {
            crate::netdev_adj::netdev_upper_dev_unlink(&slave, &bond_dev);
            undo_rx(slave_name);
            return Err(e);
        }
    }
    if orig_mtu != bond_dev.mtu {
        if let Err(e) = iface::try_set_mtu(slave_name, bond_dev.mtu) {
            let _ = iface::try_set_mac(slave_name, orig_mac);
            crate::netdev_adj::netdev_upper_dev_unlink(&slave, &bond_dev);
            undo_rx(slave_name);
            return Err(e);
        }
    }
    {
        let mut g = BONDS.lock();
        let Some(bond) = g.iter_mut().find(|b| b.name == bond_name) else {
            return Err(ENODEV);
        };
        bond.slaves.push(Slave {
            ifindex: slave.ifindex,
            name: String::from(slave_name),
            orig_mac,
            orig_mtu,
        });
    }
    refresh(bond_name);
    Ok(())
}

/// `bond_release`: release `slave_name` from bond `bond_name`
/// (`ip link set <slave> nomaster`), restoring its address and MTU.
pub fn release_slave(bond_name: &str, slave_name: &str) -> Result<(), i32> {
    let slave_entry = {
        let mut g = BONDS.lock();
        let bond = g.iter_mut().find(|b| b.name == bond_name).ok_or(ENODEV)?;
        let at = bond
            .slaves
            .iter()
            .position(|s| s.name == slave_name)
            .ok_or(EINVAL)?;
        let entry = bond.slaves.remove(at);
        if bond.active == entry.ifindex {
            bond.active = 0;
        }
        entry
    };
    iface::netdev_rx_handler_unregister(slave_name);
    if let (Some(slave), Some(bond_dev)) = (iface::lookup(slave_name), iface::lookup(bond_name)) {
        crate::netdev_adj::netdev_upper_dev_unlink(&slave, &bond_dev);
    }
    if iface::lookup(slave_name).is_some_and(|s| s.mac != slave_entry.orig_mac) {
        let _ = iface::try_set_mac(slave_name, slave_entry.orig_mac);
    }
    if iface::lookup(slave_name).is_some_and(|s| s.mtu != slave_entry.orig_mtu) {
        let _ = iface::try_set_mtu(slave_name, slave_entry.orig_mtu);
    }
    refresh(bond_name);
    Ok(())
}

/// Re-derive carrier, the active slave and the offload intersection
/// from the slaves as they are now (`bond_set_carrier`,
/// `bond_select_active_slave`, `bond_fix_features`).
fn refresh(bond_name: &str) {
    let Some(bond) = bond_by_name(bond_name) else {
        return;
    };
    let usable = usable_slaves(&bond);
    // `bond_set_carrier`: carrier while usable slaves exceed min_links.
    let carrier = usable.len() as u32 > bond.min_links;
    let speed = usable.iter().filter_map(|s| s.speed_mbps).max();
    let duplex = usable.iter().find_map(|s| s.duplex);
    if iface::lookup(bond_name).is_some_and(|d| d.carrier != carrier || d.speed_mbps != speed) {
        iface::set_link_metadata(bond_name, carrier, speed, duplex);
    }
    if bond.mode == BOND_MODE_ACTIVEBACKUP {
        let current_ok = usable.iter().any(|s| s.ifindex == bond.active);
        let primary_ok = usable.iter().any(|s| s.ifindex == bond.primary);
        let next = if primary_ok && bond.primary != 0 {
            bond.primary
        } else if current_ok {
            bond.active
        } else {
            usable.first().map_or(0, |s| s.ifindex)
        };
        if next != bond.active {
            if let Some(b) = BONDS.lock().iter_mut().find(|b| b.name == bond_name) {
                b.active = next;
            }
            if let Some(dev) = iface::lookup(bond_name) {
                nn::call_netdevice_notifiers(nn::NETDEV_BONDING_FAILOVER, &dev);
            }
        }
    }
    // Offload intersection over all slaves (usable or not, as
    // `bond_fix_features` walks the slave list).
    let mut offloads = crate::OffloadCapabilities {
        tx_checksum: true,
        rx_checksum: true,
        max_tso_bytes: u32::MAX,
        vlan_insert: true,
    };
    if bond.slaves.is_empty() {
        offloads = crate::OffloadCapabilities::default();
    }
    for slave in &bond.slaves {
        if let Some(dev) = iface::lookup_ifindex(slave.ifindex) {
            offloads.tx_checksum &= dev.offloads.tx_checksum;
            offloads.rx_checksum &= dev.offloads.rx_checksum;
            offloads.vlan_insert &= dev.offloads.vlan_insert;
            offloads.max_tso_bytes = offloads.max_tso_bytes.min(dev.offloads.max_tso_bytes);
        }
    }
    if offloads.max_tso_bytes == u32::MAX {
        offloads.max_tso_bytes = 0;
    }
    if !offloads.tx_checksum {
        offloads.max_tso_bytes = 0;
    }
    iface::set_offloads(bond_name, offloads);
}

/// `bond_xmit_hash`: the slave index for `frame` under `policy`
/// (`xmit_hash_policy`). Layer2 hashes the MAC addresses (Linux XORs
/// the last bytes); layer2+3 / layer3+4 fold the IP addresses (and
/// ports) in. Encap policies hash as their inner equivalents here —
/// there is no tunnel-metadata path to unwrap.
fn xmit_hash(frame: &[u8], policy: u8) -> u32 {
    if frame.len() < 14 {
        return 0;
    }
    let mut hash = u32::from(frame[5]) ^ u32::from(frame[11]);
    let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    let ip = &frame[14..];
    let layer3 = matches!(
        policy,
        BOND_XMIT_POLICY_LAYER23
            | BOND_XMIT_POLICY_LAYER34
            | BOND_XMIT_POLICY_ENCAP23
            | BOND_XMIT_POLICY_ENCAP34
    );
    if layer3 {
        match ethertype {
            0x0800 if ip.len() >= 20 => {
                let src = u32::from_be_bytes([ip[12], ip[13], ip[14], ip[15]]);
                let dst = u32::from_be_bytes([ip[16], ip[17], ip[18], ip[19]]);
                hash ^= src ^ dst;
                if matches!(policy, BOND_XMIT_POLICY_LAYER34 | BOND_XMIT_POLICY_ENCAP34) {
                    let ihl = usize::from(ip[0] & 0x0f) * 4;
                    if matches!(ip[9], 6 | 17) && ip.len() >= ihl + 4 {
                        let sport = u32::from(u16::from_be_bytes([ip[ihl], ip[ihl + 1]]));
                        let dport = u32::from(u16::from_be_bytes([ip[ihl + 2], ip[ihl + 3]]));
                        hash ^= (sport << 16) | dport;
                    }
                }
            }
            0x86dd if ip.len() >= 40 => {
                for at in [8usize, 24] {
                    for i in 0..4 {
                        hash ^= u32::from_be_bytes([
                            ip[at + i * 4],
                            ip[at + i * 4 + 1],
                            ip[at + i * 4 + 2],
                            ip[at + i * 4 + 3],
                        ]);
                    }
                }
                if matches!(policy, BOND_XMIT_POLICY_LAYER34 | BOND_XMIT_POLICY_ENCAP34)
                    && matches!(ip[6], 6 | 17)
                    && ip.len() >= 44
                {
                    let sport = u32::from(u16::from_be_bytes([ip[40], ip[41]]));
                    let dport = u32::from(u16::from_be_bytes([ip[42], ip[43]]));
                    hash ^= (sport << 16) | dport;
                }
            }
            _ => {}
        }
    }
    hash
}

/// Software fallback for an offload the chosen slave lacks (the
/// features changed after the stack built the frame):
/// `skb_gso_segment` / `skb_checksum_help`, as the VLAN device does.
fn sw_fallback(
    frame: &[u8],
    meta: &crate::TxMeta,
    allowed: &crate::OffloadCapabilities,
) -> Option<Result<Vec<Vec<u8>>, ()>> {
    if let Some(mss) = meta.tso_mss {
        if allowed.max_tso_bytes == 0 {
            let segs = match frame.get(12..14) {
                Some([0x86, 0xdd]) => crate::gso::segment_ipv6_tcp(frame, usize::from(mss)),
                _ => crate::gso::segment_ipv4_tcp(frame, usize::from(mss)),
            };
            return Some(match segs {
                Some(v) if v.len() == 1 && v[0].as_slice() == frame => {
                    checksum_help(frame, crate::L4CsumKind::Tcp).map(|f| alloc::vec![f])
                }
                Some(v) => Ok(v),
                None => Err(()),
            });
        }
        return None;
    }
    let kind = meta.csum_l4?;
    if allowed.tx_checksum {
        return None;
    }
    Some(checksum_help(frame, kind).map(|f| alloc::vec![f]))
}

fn checksum_help(frame: &[u8], kind: crate::L4CsumKind) -> Result<Vec<u8>, ()> {
    let eth = crate::pkt::ETH_HDR_LEN;
    let (l4, proto) = match frame.get(12..14).ok_or(())? {
        [0x08, 0x00] => {
            let ihl = usize::from(frame.get(eth).ok_or(())? & 0x0f) * 4;
            (eth + ihl, *frame.get(eth + 9).ok_or(())?)
        }
        [0x86, 0xdd] => (eth + 40, *frame.get(eth + 6).ok_or(())?),
        _ => return Err(()),
    };
    let field = match (kind, proto) {
        (crate::L4CsumKind::Tcp, crate::pkt::IP_PROTO_TCP) => l4 + 16,
        (crate::L4CsumKind::Udp, crate::pkt::IP_PROTO_UDP) => l4 + 6,
        _ => return Err(()),
    };
    if frame.len() < field + 2 {
        return Err(());
    }
    let mut out = frame.to_vec();
    let mut csum = crate::pkt::ip_checksum(&out[l4..]);
    if proto == crate::pkt::IP_PROTO_UDP && csum == 0 {
        csum = 0xffff;
    }
    out[field..field + 2].copy_from_slice(&csum.to_be_bytes());
    Ok(out)
}

/// Send `frame` on one slave, with the software offload fallback.
fn xmit_on_slave(
    slave: &NetIfaceSnapshot,
    frame: &[u8],
    meta: crate::TxMeta,
    info: iface::TxSkbInfo,
) -> Result<(), ()> {
    match sw_fallback(frame, &meta, &slave.offloads) {
        None => slave.xmit_meta_info(frame, meta, info),
        Some(resolved) => {
            let plain = crate::TxMeta {
                vlan_tag: meta.vlan_tag,
                more: meta.more,
                ..crate::TxMeta::plain()
            };
            let mut result = Ok(());
            for f in resolved? {
                result = result.and(slave.xmit_meta_info(&f, plain, info));
            }
            result
        }
    }
}

fn bond_xmit_ctx(cookie: u64, frame: &[u8], meta: crate::TxMeta) -> Result<(), ()> {
    bond_hard_start_xmit(cookie, frame, meta, iface::TxSkbInfo::default())
}

/// `bond_dev_queue_xmit` per mode (`bond_xmit_roundrobin`,
/// `bond_xmit_activebackup`, `bond_xmit_xor`, `bond_xmit_broadcast`).
fn bond_hard_start_xmit(
    cookie: u64,
    frame: &[u8],
    meta: crate::TxMeta,
    info: iface::TxSkbInfo,
) -> Result<(), ()> {
    let bond = {
        let mut g = BONDS.lock();
        let Some(bond) = g.iter_mut().find(|b| b.id == cookie) else {
            return Err(());
        };
        bond.rr_counter = bond.rr_counter.wrapping_add(1);
        bond.clone()
    };
    let usable = usable_slaves(&bond);
    if usable.is_empty() || frame.len() < crate::pkt::ETH_HDR_LEN {
        iface::note_tx_dropped(&bond.name, 1);
        return Err(());
    }
    match bond.mode {
        BOND_MODE_BROADCAST => {
            let mut result = Ok(());
            for slave in &usable {
                result = result.and(xmit_on_slave(slave, frame, meta, info));
            }
            result
        }
        BOND_MODE_ACTIVEBACKUP => {
            // The active slave, re-selected on the spot when it went
            // unusable without an event reaching us first.
            let slave = usable
                .iter()
                .find(|s| s.ifindex == bond.active)
                .unwrap_or(&usable[0]);
            if slave.ifindex != bond.active {
                refresh(&bond.name);
            }
            xmit_on_slave(slave, frame, meta, info)
        }
        BOND_MODE_XOR | BOND_MODE_8023AD => {
            // 802.3ad distributes by the same xmit hash over the
            // aggregator's usable slaves (`bond_3ad_xmit_xor`).
            let at = xmit_hash(frame, bond.xmit_hash_policy) as usize % usable.len();
            xmit_on_slave(&usable[at], frame, meta, info)
        }
        BOND_MODE_TLB | BOND_MODE_ALB => {
            // Least-loaded usable slave by transmitted bytes
            // (`tlb_choose_channel`); alb adds receive balancing
            // via ARP replies, which needs the ARP monitor timer
            // (remainder), so alb transmit matches tlb here.
            let slave = usable
                .iter()
                .min_by_key(|s| {
                    bond.slave_tx_bytes
                        .iter()
                        .find(|(i, _)| *i == s.ifindex)
                        .map_or(0, |(_, b)| *b)
                })
                .unwrap_or(&usable[0]);
            let ifindex = slave.ifindex;
            let result = xmit_on_slave(slave, frame, meta, info);
            if result.is_ok() {
                if let Some(b) = BONDS.lock().iter_mut().find(|b| b.id == cookie) {
                    if let Some(e) = b.slave_tx_bytes.iter_mut().find(|(i, _)| *i == ifindex) {
                        e.1 = e.1.saturating_add(frame.len() as u64);
                    } else {
                        b.slave_tx_bytes.push((ifindex, frame.len() as u64));
                    }
                }
            }
            result
        }
        _ => {
            // balance-rr
            let at = (bond.rr_counter as usize) % usable.len();
            xmit_on_slave(&usable[at], frame, meta, info)
        }
    }
}

/// `bond_handle_frame`: a frame a slave received is delivered on the
/// bond device. A bond that is down drops it; in active-backup a
/// frame on a non-active slave is dropped (`bond_should_deliver` for
/// the modes without all-slaves-active), except broadcast/multicast
/// control traffic is not special-cased here.
fn bond_handle_frame(
    slave: &NetIfaceSnapshot,
    frame: &mut [u8],
    meta: &crate::RxMeta,
    queue: Option<u16>,
) -> iface::RxHandlerResult {
    use iface::RxHandlerResult::{Consumed, Pass};
    let Some(bond_name) = bond_of_slave(&slave.name) else {
        return Pass(None);
    };
    let Some(bond) = bond_by_name(&bond_name) else {
        return Pass(None);
    };
    let Some(dev) = iface::lookup(&bond_name) else {
        return Consumed;
    };
    if !dev.link_up {
        iface::note_rx_drop(&bond_name, 1);
        return Consumed;
    }
    if bond.mode == BOND_MODE_ACTIVEBACKUP
        && bond.all_slaves_active == 0
        && bond.active != 0
        && bond.active != slave.ifindex
    {
        iface::note_rx_drop(&bond_name, 1);
        return Consumed;
    }
    // LACP slow-protocol frames (01:80:c2:00:00:02, ethertype
    // 0x8809, subtype 1) update the recorded partner and are not
    // delivered up (`bond_3ad_lacpdu_recv`).
    if bond.mode == BOND_MODE_8023AD
        && frame.len() >= crate::pkt::ETH_HDR_LEN + LACP_PDU_LEN
        && frame[12..14] == [0x88, 0x09]
    {
        if let Some((actor, _partner)) =
            lacp_pdu_decode(&frame[crate::pkt::ETH_HDR_LEN..crate::pkt::ETH_HDR_LEN + LACP_PDU_LEN])
        {
            if let Some(b) = BONDS.lock().iter_mut().find(|b| b.name == bond_name) {
                b.lacp_partner = Some(actor);
            }
            return Consumed;
        }
    }
    // Balance-alb receive balancing: an ARP reply/request for the
    // bond address is rewritten so the peer caches the
    // least-loaded slave's MAC (`bond_alb_monitor` ARP rewriting).
    if bond.mode == BOND_MODE_ALB
        && frame.len() >= crate::pkt::ETH_HDR_LEN + 28
        && frame[12..14] == [0x08, 0x06]
    {
        let usable = usable_slaves(&bond);
        if let Some(best) = usable.iter().min_by_key(|s| {
            bond.slave_tx_bytes
                .iter()
                .find(|(i, _)| *i == s.ifindex)
                .map_or(0, |(_, b)| *b)
        }) {
            let eth = crate::pkt::ETH_HDR_LEN;
            frame[6..12].copy_from_slice(&best.mac);
            frame[eth + 8..eth + 14].copy_from_slice(&best.mac);
        }
    }
    let multicast = frame.first().is_some_and(|b| b & 1 != 0);
    let bytes = frame.len().saturating_sub(crate::pkt::ETH_HDR_LEN) as u64;
    crate::tcp_stack::rx_handler_meta(Some(&dev), &bond_name, frame, meta, queue, false);
    iface::note_rx_frame(&bond_name, bytes, multicast);
    Consumed
}

/// `ndo_open` (`bond_open`: carrier from the slaves) / `ndo_stop`
/// (`bond_close`: carrier off).
fn bond_open_stop(name: &str, up: bool) -> Result<(), i32> {
    if !is_bond_master(name) {
        return Ok(());
    }
    if up {
        refresh(name);
    } else {
        iface::set_link_metadata(name, false, None, None);
    }
    Ok(())
}

/// The bond's `ndo_change_mtu` / `ndo_set_mac_address` /
/// receive-mode hooks (`bond_change_mtu`, `bond_set_mac_address`,
/// `bond_set_rx_mode`).
#[derive(Debug)]
struct BondControl {
    name: String,
}

impl iface::DeviceControl for BondControl {
    fn configure(&self, config: &iface::DeviceConfig) -> Result<(), i32> {
        let bond = bond_by_name(&self.name).ok_or(ENODEV)?;
        let dev = iface::lookup(&self.name).ok_or(ENODEV)?;
        if config.mac != dev.mac && !valid_ether_addr(&config.mac) {
            return Err(EADDRNOTAVAIL);
        }
        // MTU and address propagate to every slave; a slave refusing
        // fails the change (already-changed slaves are put back).
        let mut done: Vec<(String, [u8; 6], u32)> = Vec::new();
        for slave in &bond.slaves {
            let Some(sdev) = iface::lookup_ifindex(slave.ifindex) else {
                continue;
            };
            let mut result = Ok(());
            if config.mtu != sdev.mtu {
                result = iface::try_set_mtu(&slave.name, config.mtu);
            }
            if result.is_ok() && config.mac != sdev.mac {
                result = iface::try_set_mac(&slave.name, config.mac);
            }
            if let Err(e) = result {
                for (name, mac, mtu) in done {
                    let _ = iface::try_set_mac(&name, mac);
                    let _ = iface::try_set_mtu(&name, mtu);
                }
                return Err(e);
            }
            done.push((slave.name.clone(), sdev.mac, sdev.mtu));
        }
        // Promiscuity / allmulti follow to the slaves while up.
        if dev.link_up
            && (config.promiscuous != bond.synced_promisc
                || config.all_multicast != bond.synced_allmulti)
        {
            for slave in &bond.slaves {
                let Some(sdev) = iface::lookup_ifindex(slave.ifindex) else {
                    continue;
                };
                if config.promiscuous != bond.synced_promisc {
                    let _ = iface::dev_set_promiscuity(
                        sdev.net_ns_id,
                        sdev.ifindex,
                        if config.promiscuous { 1 } else { -1 },
                    );
                }
                if config.all_multicast != bond.synced_allmulti {
                    let _ = iface::dev_set_allmulti(
                        sdev.net_ns_id,
                        sdev.ifindex,
                        if config.all_multicast { 1 } else { -1 },
                    );
                }
            }
            if let Some(b) = BONDS.lock().iter_mut().find(|b| b.name == self.name) {
                b.synced_promisc = config.promiscuous;
                b.synced_allmulti = config.all_multicast;
            }
        }
        Ok(())
    }
}

/// `bond_netdev_event`: slave link/carrier/MTU/feature changes
/// re-derive the bond; a slave unregistering is released; the bond
/// itself unregistering by another path releases its slaves.
fn bond_device_event(event: u32, info: &nn::NetdevNotifierInfo<'_>) -> i32 {
    if !active() {
        return nn::NOTIFY_DONE;
    }
    let name = info.dev.name.as_str();
    match event {
        nn::NETDEV_UP | nn::NETDEV_DOWN | nn::NETDEV_CHANGE | nn::NETDEV_FEAT_CHANGE => {
            if let Some(bond) = bond_of_slave(name) {
                refresh(&bond);
            }
        }
        nn::NETDEV_UNREGISTER => {
            if is_bond_master(name) {
                let _ = bond_dellink(name);
            } else if let Some(bond) = bond_of_slave(name) {
                // The slave is already out of the registry; drop it
                // from the bond without touching its address/MTU.
                {
                    let mut g = BONDS.lock();
                    if let Some(b) = g.iter_mut().find(|b| b.name == bond) {
                        b.slaves.retain(|s| s.name != name);
                        if b.active == info.dev.ifindex {
                            b.active = 0;
                        }
                    }
                }
                iface::netdev_rx_handler_unregister(name);
                refresh(&bond);
            }
        }
        _ => {}
    }
    nn::NOTIFY_DONE
}

static BOND_NOTIFIER: nn::NotifierBlock = nn::NotifierBlock {
    notifier_call: bond_device_event,
    priority: 0,
};

fn ensure_notifier() {
    static REGISTERED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
    if !REGISTERED.swap(true, Ordering::AcqRel) {
        let _ = nn::register_netdevice_notifier(&BOND_NOTIFIER);
    }
}

// ── /proc/net/bonding/<dev> (`bond_procfs.c`) ─────────────────────

type ProcHooks = (fn(&str), fn(&str));
static PROC_HOOKS: IrqSafeSpinLock<Option<ProcHooks>> = IrqSafeSpinLock::new(None);

/// Install the `/proc/net/bonding/<dev>` add/remove hooks, and add
/// files for bonds that already exist (vlan shape).
pub fn install_proc_hooks(add: fn(&str), remove: fn(&str)) {
    *PROC_HOOKS.lock() = Some((add, remove));
    let names: Vec<String> = BONDS.lock().iter().map(|b| b.name.clone()).collect();
    for name in names {
        add(&name);
    }
}

fn proc_add_dev(name: &str) {
    let hooks = *PROC_HOOKS.lock();
    if let Some((add, _)) = hooks {
        add(name);
    }
}

fn proc_rem_dev(name: &str) {
    let hooks = *PROC_HOOKS.lock();
    if let Some((_, remove)) = hooks {
        remove(name);
    }
}

/// `bond_mode_name` as `bond_procfs.c` prints it.
fn proc_mode_name(mode: u8) -> &'static str {
    match mode {
        BOND_MODE_ROUNDROBIN => "load balancing (round-robin)",
        BOND_MODE_ACTIVEBACKUP => "fault-tolerance (active-backup)",
        BOND_MODE_XOR => "load balancing (xor)",
        BOND_MODE_BROADCAST => "fault-tolerance (broadcast)",
        BOND_MODE_8023AD => "IEEE 802.3ad Dynamic link aggregation",
        BOND_MODE_TLB => "transmit load balancing",
        BOND_MODE_ALB => "adaptive load balancing",
        _ => "unknown",
    }
}

/// `bond_seq_show`: `/proc/net/bonding/<dev>`.
pub fn proc_dev_show(name: &str) -> String {
    use core::fmt::Write;
    let Some(bond) = bond_by_name(name) else {
        return String::new();
    };
    let slave_name = |ifindex: u32| {
        bond.slaves
            .iter()
            .find(|s| s.ifindex == ifindex)
            .map(|s| s.name.as_str())
            .unwrap_or("None")
    };
    let any_usable = bond
        .slaves
        .iter()
        .any(|s| iface::lookup_ifindex(s.ifindex).is_some_and(|d| slave_usable(&d)));
    let mut out = String::new();
    let _ = writeln!(out, "Ethernet Channel Bonding Driver: v5.4.0");
    let _ = writeln!(out);
    let _ = writeln!(out, "Bonding Mode: {}", proc_mode_name(bond.mode));
    if bond.mode == BOND_MODE_ACTIVEBACKUP {
        let _ = writeln!(out, "Primary Slave: {}", slave_name(bond.primary));
        let _ = writeln!(out, "Currently Active Slave: {}", slave_name(bond.active));
    }
    let _ = writeln!(
        out,
        "MII Status: {}",
        if any_usable { "up" } else { "down" }
    );
    let _ = writeln!(out, "MII Polling Interval (ms): {}", bond.miimon);
    let _ = writeln!(out, "Up Delay (ms): 0");
    let _ = writeln!(out, "Down Delay (ms): 0");
    for slave in &bond.slaves {
        let dev = iface::lookup_ifindex(slave.ifindex);
        let up = dev.as_ref().is_some_and(slave_usable);
        let _ = writeln!(out);
        let _ = writeln!(out, "Slave Interface: {}", slave.name);
        let _ = writeln!(out, "MII Status: {}", if up { "up" } else { "down" });
        let _ = writeln!(out, "Speed: Unknown");
        let _ = writeln!(out, "Duplex: Unknown");
        let _ = writeln!(out, "Link Failure Count: 0");
        let mac = slave.orig_mac;
        let _ = writeln!(
            out,
            "Permanent HW addr: {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
        );
        let _ = writeln!(out, "Slave queue ID: 0");
    }
    out
}

/// `bond_masters_show` (`bond_sysfs.c`): every bond name followed
/// by a space, then a newline — `/sys/class/net/bonding_masters`.
pub fn masters_show() -> String {
    use core::fmt::Write;
    let mut out = String::new();
    for bond in BONDS.lock().iter() {
        let _ = write!(out, "{} ", bond.name);
    }
    out.push('\n');
    out
}

/// `bonding_masters_store`: `+name` creates a bond with default
/// options (`bond_create`), `-name` destroys it (`bond_destroy`);
/// anything else is -EINVAL. The name is the rest of the write,
/// trimmed of trailing whitespace/newline as sysfs stores receive it.
pub fn masters_store(buf: &[u8]) -> Result<(), i32> {
    let text = core::str::from_utf8(buf).map_err(|_| EINVAL)?;
    let text = text.trim_end();
    let (verb, name) = text.split_at(1.min(text.len()));
    if name.is_empty() || !dev_valid_name(name) {
        return Err(EINVAL);
    }
    match verb {
        "+" => {
            let req = LinkReq {
                ifname: Some(name),
                ..LinkReq::default()
            };
            bond_newlink(&req, None).map(|_| ())
        }
        "-" => bond_dellink(name),
        _ => Err(EINVAL),
    }
}

/// Every bond, for tests.
#[doc(hidden)]
pub fn __reset_for_test() {
    let names: Vec<String> = BONDS.lock().iter().map(|b| b.name.clone()).collect();
    for name in names {
        let _ = bond_dellink(&name);
    }
}

/// One per-bond sysfs attribute under `bonding/` (Linux
/// `bond_sysfs.c` `bond_attrs`): name and whether a store exists.
/// The descriptor table is the contract the sysfs projection
/// installs from; attributes whose datapath is still remainder
/// (LACP, ARP monitoring, tlb/alb) are listed read-only here so
/// the projection cannot offer a store the bond cannot honour.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct BondSysfsAttr {
    pub name: &'static str,
    pub writable: bool,
}

/// `bond_attrs` in Linux order, writability narrowed to the
/// options `bond_changelink` already applies.
pub const BOND_SYSFS_ATTRS: &[BondSysfsAttr] = &[
    BondSysfsAttr {
        name: "mode",
        writable: true,
    },
    BondSysfsAttr {
        name: "miimon",
        writable: true,
    },
    BondSysfsAttr {
        name: "updelay",
        writable: true,
    },
    BondSysfsAttr {
        name: "downdelay",
        writable: true,
    },
    BondSysfsAttr {
        name: "use_carrier",
        writable: false,
    },
    BondSysfsAttr {
        name: "arp_interval",
        writable: true,
    },
    BondSysfsAttr {
        name: "arp_ip_target",
        writable: true,
    },
    BondSysfsAttr {
        name: "arp_validate",
        writable: true,
    },
    BondSysfsAttr {
        name: "arp_all_targets",
        writable: true,
    },
    BondSysfsAttr {
        name: "primary",
        writable: true,
    },
    BondSysfsAttr {
        name: "primary_reselect",
        writable: true,
    },
    BondSysfsAttr {
        name: "fail_over_mac",
        writable: true,
    },
    BondSysfsAttr {
        name: "xmit_hash_policy",
        writable: true,
    },
    BondSysfsAttr {
        name: "resend_igmp",
        writable: true,
    },
    BondSysfsAttr {
        name: "num_peer_notif",
        writable: true,
    },
    BondSysfsAttr {
        name: "all_slaves_active",
        writable: true,
    },
    BondSysfsAttr {
        name: "min_links",
        writable: true,
    },
    BondSysfsAttr {
        name: "lp_interval",
        writable: false,
    },
    BondSysfsAttr {
        name: "packets_per_slave",
        writable: true,
    },
    BondSysfsAttr {
        name: "ad_lacp_rate",
        writable: true,
    },
    BondSysfsAttr {
        name: "ad_select",
        writable: true,
    },
    BondSysfsAttr {
        name: "ad_actor_sys_prio",
        writable: false,
    },
    BondSysfsAttr {
        name: "ad_user_port_key",
        writable: false,
    },
    BondSysfsAttr {
        name: "ad_actor_system",
        writable: false,
    },
    BondSysfsAttr {
        name: "tlb_dynamic_lb",
        writable: true,
    },
    BondSysfsAttr {
        name: "peer_notif_delay",
        writable: false,
    },
    BondSysfsAttr {
        name: "ad_lacp_active",
        writable: false,
    },
    BondSysfsAttr {
        name: "missed_max",
        writable: false,
    },
    BondSysfsAttr {
        name: "ns_ip6_target",
        writable: false,
    },
    BondSysfsAttr {
        name: "active_slave",
        writable: true,
    },
    BondSysfsAttr {
        name: "slaves",
        writable: false,
    },
];

/// Look up a `bonding/*` attribute by name.
pub fn bond_sysfs_attr(name: &str) -> Option<&'static BondSysfsAttr> {
    BOND_SYSFS_ATTRS.iter().find(|a| a.name == name)
}

#[cfg(test)]
mod lanef_bonding_sysfs_tests {
    use super::*;

    #[test]
    fn attr_table_lookup_and_writability() {
        assert_eq!(bond_sysfs_attr("mode").map(|a| a.writable), Some(true));
        assert_eq!(
            bond_sysfs_attr("arp_interval").map(|a| a.writable),
            Some(true)
        );
        assert_eq!(
            bond_sysfs_attr("ad_lacp_rate").map(|a| a.writable),
            Some(true)
        );
        assert!(bond_sysfs_attr("nope").is_none());
        let mut names: Vec<&str> = BOND_SYSFS_ATTRS.iter().map(|a| a.name).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), BOND_SYSFS_ATTRS.len());
    }
}

/// One LACP actor/partner information set (IEEE 802.3ad
/// §43.4.2.2): the identity a bond slave advertises and the
/// partner state it records. Pure codec for the 802.3ad
/// remainder (#4074); the aggregator state machine and slow-
/// protocol socket wiring are the next slice.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct LacpInfo {
    pub system_priority: u16,
    pub system: [u8; 6],
    pub key: u16,
    pub port_priority: u16,
    pub port: u16,
    /// State bits: activity/timeout/aggregation/sync/
    /// collecting/distributing/defaulted/expired.
    pub state: u8,
}

/// LACP state bits (802.3ad §43.4.2.2).
pub const LACP_STATE_ACTIVITY: u8 = 1 << 0;
pub const LACP_STATE_TIMEOUT: u8 = 1 << 1;
pub const LACP_STATE_AGGREGATION: u8 = 1 << 2;
pub const LACP_STATE_SYNC: u8 = 1 << 3;
pub const LACP_STATE_COLLECTING: u8 = 1 << 4;
pub const LACP_STATE_DISTRIBUTING: u8 = 1 << 5;
pub const LACP_STATE_DEFAULTED: u8 = 1 << 6;
pub const LACP_STATE_EXPIRED: u8 = 1 << 7;

/// Encoded LACPDU length: subtype+version, actor TLV (20),
/// partner TLV (20), collector TLV (16), terminator (2).
pub const LACP_PDU_LEN: usize = 2 + 20 + 20 + 16 + 2;

fn lacp_write_info(out: &mut [u8], tlv_type: u8, info: &LacpInfo) {
    out[0] = tlv_type;
    out[1] = 20;
    out[2..4].copy_from_slice(&info.system_priority.to_be_bytes());
    out[4..10].copy_from_slice(&info.system);
    out[10..12].copy_from_slice(&info.key.to_be_bytes());
    out[12..14].copy_from_slice(&info.port_priority.to_be_bytes());
    out[14..16].copy_from_slice(&info.port.to_be_bytes());
    out[16] = info.state;
    out[17..20].fill(0);
}

fn lacp_read_info(bytes: &[u8], tlv_type: u8) -> Option<LacpInfo> {
    if bytes.len() < 20 || bytes[0] != tlv_type || bytes[1] != 20 {
        return None;
    }
    Some(LacpInfo {
        system_priority: u16::from_be_bytes([bytes[2], bytes[3]]),
        system: bytes[4..10].try_into().ok()?,
        key: u16::from_be_bytes([bytes[10], bytes[11]]),
        port_priority: u16::from_be_bytes([bytes[12], bytes[13]]),
        port: u16::from_be_bytes([bytes[14], bytes[15]]),
        state: bytes[16],
    })
}

/// Encode an LACPDU (slow-protocols subtype 1, version 1)
/// with actor, partner and a zero collector TLV.
pub fn lacp_pdu_encode(actor: &LacpInfo, partner: &LacpInfo) -> [u8; LACP_PDU_LEN] {
    let mut out = [0u8; LACP_PDU_LEN];
    out[0] = 1;
    out[1] = 1;
    lacp_write_info(&mut out[2..22], 1, actor);
    lacp_write_info(&mut out[22..42], 2, partner);
    out[42] = 3;
    out[43] = 16;
    out
}

/// Decode an LACPDU; `None` on wrong subtype/version, TLV
/// type/length, or a missing terminator — a malformed PDU
/// must never update partner state.
pub fn lacp_pdu_decode(bytes: &[u8]) -> Option<(LacpInfo, LacpInfo)> {
    if bytes.len() < LACP_PDU_LEN || bytes[0] != 1 || bytes[1] != 1 {
        return None;
    }
    if bytes[42] != 3 || bytes[43] != 16 || bytes[58] != 0 || bytes[59] != 0 {
        return None;
    }
    Some((
        lacp_read_info(&bytes[2..22], 1)?,
        lacp_read_info(&bytes[22..42], 2)?,
    ))
}

#[cfg(test)]
mod w2l5_lacp_tests {
    use super::*;

    #[test]
    fn lacp_pdu_round_trip_and_rejects() {
        let actor = LacpInfo {
            system_priority: 0x8000,
            system: [0x02, 0, 0, 0, 0, 1],
            key: 7,
            port_priority: 0x8000,
            port: 3,
            state: LACP_STATE_ACTIVITY | LACP_STATE_AGGREGATION | LACP_STATE_SYNC,
        };
        let partner = LacpInfo {
            system: [0x02, 0, 0, 0, 0, 2],
            port: 9,
            ..actor
        };
        let pdu = lacp_pdu_encode(&actor, &partner);
        assert_eq!(lacp_pdu_decode(&pdu), Some((actor, partner)));
        let mut bad = pdu;
        bad[0] = 2;
        assert!(lacp_pdu_decode(&bad).is_none());
        bad = pdu;
        bad[22] = 1;
        assert!(lacp_pdu_decode(&bad).is_none());
        assert!(lacp_pdu_decode(&pdu[..40]).is_none());
    }
}

/// Periodic bonding work (`bond_miimon_inspect` / ARP monitor /
/// `bond_3ad_lacpdu_send` / peer notifier), for a net timer tick;
/// nothing calls it yet. `now_ms` is monotonic milliseconds; each bond
/// gates its own intervals, so calling every tick is fine.
pub fn bond_tick(now_ms: u64) {
    static LAST: IrqSafeSpinLock<Vec<(u64, u64, u64, u64)>> = IrqSafeSpinLock::new(Vec::new());
    let bonds: Vec<Bond> = BONDS.lock().clone();
    for bond in &bonds {
        let (last_mii, last_arp, last_lacp) = {
            let mut g = LAST.lock();
            let entry = g
                .iter_mut()
                .find(|(id, _, _, _)| *id == bond.id)
                .map(|e| (e.1, e.2, e.3));
            match entry {
                Some(v) => v,
                None => {
                    g.push((bond.id, 0, 0, 0));
                    (0, 0, 0)
                }
            }
        };
        let update = |slot: usize| {
            let mut g = LAST.lock();
            if let Some(e) = g.iter_mut().find(|(id, _, _, _)| *id == bond.id) {
                match slot {
                    1 => e.1 = now_ms,
                    2 => e.2 = now_ms,
                    _ => e.3 = now_ms,
                }
            }
        };
        // MII monitor: carrier poll + failover refresh, honoring
        // updelay/downdelay by only refreshing after the delay
        // since the last refresh when a delay is configured.
        if bond.miimon > 0 && now_ms.saturating_sub(last_mii) >= u64::from(bond.miimon) {
            update(1);
            let delay = u64::from(bond.updelay.max(bond.downdelay)) * u64::from(bond.miimon);
            if delay == 0 || now_ms.saturating_sub(last_mii) >= delay {
                refresh(&bond.name);
            }
        }
        // ARP monitor: probe each target on every usable slave.
        if bond.arp_interval > 0
            && !bond.arp_ip_targets.is_empty()
            && now_ms.saturating_sub(last_arp) >= u64::from(bond.arp_interval)
        {
            update(2);
            if let Some(dev) = iface::lookup(&bond.name) {
                for slave in usable_slaves(bond) {
                    for target in &bond.arp_ip_targets {
                        let mut frame = alloc::vec![0u8; 42];
                        frame[..6].copy_from_slice(&[0xff; 6]);
                        frame[6..12].copy_from_slice(&slave.mac);
                        frame[12..14].copy_from_slice(&[0x08, 0x06]);
                        let arp = &mut frame[14..];
                        arp[0..2].copy_from_slice(&1u16.to_be_bytes());
                        arp[2..4].copy_from_slice(&0x0800u16.to_be_bytes());
                        arp[4] = 6;
                        arp[5] = 4;
                        arp[6..8].copy_from_slice(&1u16.to_be_bytes());
                        arp[8..14].copy_from_slice(&slave.mac);
                        // Sender IP: bond device address if known.
                        let src = dev.ipv4;
                        arp[14..18].copy_from_slice(&src);
                        arp[24..28].copy_from_slice(target);
                        let _ = slave.xmit_meta_info(
                            &frame,
                            crate::TxMeta::plain(),
                            iface::TxSkbInfo::default(),
                        );
                    }
                }
            }
        }
        // LACP periodic transmission (fast 1s / slow 30s).
        if bond.mode == BOND_MODE_8023AD {
            let period = if bond.ad_lacp_rate != 0 {
                1_000
            } else {
                30_000
            };
            if now_ms.saturating_sub(last_lacp) >= period {
                update(3);
                if let Some(dev) = iface::lookup(&bond.name) {
                    for slave in usable_slaves(bond) {
                        let actor = LacpInfo {
                            system_priority: 0x8000,
                            system: dev.mac,
                            key: 1,
                            port_priority: 0x8000,
                            port: slave.ifindex as u16,
                            state: 0x3d,
                        };
                        let partner = bond.lacp_partner.unwrap_or(LacpInfo {
                            system_priority: 0,
                            system: [0; 6],
                            key: 0,
                            port_priority: 0,
                            port: 0,
                            state: 0,
                        });
                        let pdu = lacp_pdu_encode(&actor, &partner);
                        let mut frame = alloc::vec![0u8; 14 + LACP_PDU_LEN];
                        frame[..6].copy_from_slice(&[0x01, 0x80, 0xc2, 0, 0, 2]);
                        frame[6..12].copy_from_slice(&slave.mac);
                        frame[12..14].copy_from_slice(&[0x88, 0x09]);
                        frame[14..].copy_from_slice(&pdu);
                        let _ = slave.xmit_meta_info(
                            &frame,
                            crate::TxMeta::plain(),
                            iface::TxSkbInfo::default(),
                        );
                    }
                }
            }
        }
    }
}

/// Peer notifier: gratuitous ARP burst after failover
/// (`bond_send_peer_notif`), `num_peer_notif` copies.
pub fn bond_peer_notify(bond_name: &str) {
    let Some(bond) = bond_by_name(bond_name) else {
        return;
    };
    let Some(dev) = iface::lookup(bond_name) else {
        return;
    };
    let src = dev.ipv4;
    if src == [0; 4] {
        return;
    }
    for slave in usable_slaves(&bond) {
        for _ in 0..bond.num_peer_notif.max(1) {
            let mut frame = alloc::vec![0u8; 42];
            frame[..6].copy_from_slice(&[0xff; 6]);
            frame[6..12].copy_from_slice(&dev.mac);
            frame[12..14].copy_from_slice(&[0x08, 0x06]);
            let arp = &mut frame[14..];
            arp[0..2].copy_from_slice(&1u16.to_be_bytes());
            arp[2..4].copy_from_slice(&0x0800u16.to_be_bytes());
            arp[4] = 6;
            arp[5] = 4;
            arp[6..8].copy_from_slice(&2u16.to_be_bytes());
            arp[8..14].copy_from_slice(&dev.mac);
            arp[14..18].copy_from_slice(&src);
            arp[18..24].copy_from_slice(&[0xff; 6]);
            arp[24..28].copy_from_slice(&src);
            let _ =
                slave.xmit_meta_info(&frame, crate::TxMeta::plain(), iface::TxSkbInfo::default());
        }
    }
}

/// Per-bond sysfs `bonding/<attr>` show.
pub fn bonding_sysfs_show(bond_name: &str, attr: &str) -> Option<String> {
    let bond = bond_by_name(bond_name)?;
    let value = match attr {
        "mode" => alloc::format!(
            "{} {}",
            BOND_MODE_NAMES
                .get(bond.mode as usize)
                .copied()
                .unwrap_or("?"),
            bond.mode
        ),
        "miimon" => alloc::format!("{}", bond.miimon),
        "updelay" => alloc::format!("{}", bond.updelay),
        "downdelay" => alloc::format!("{}", bond.downdelay),
        "arp_interval" => alloc::format!("{}", bond.arp_interval),
        "arp_ip_target" => bond
            .arp_ip_targets
            .iter()
            .map(|a| alloc::format!("{}.{}.{}.{}", a[0], a[1], a[2], a[3]))
            .collect::<Vec<_>>()
            .join(" "),
        "arp_validate" => alloc::format!("{}", bond.arp_validate),
        "arp_all_targets" => alloc::format!("{}", bond.arp_all_targets),
        "fail_over_mac" => alloc::format!("{}", bond.fail_over_mac),
        "primary_reselect" => alloc::format!("{}", bond.primary_reselect),
        "num_peer_notif" => alloc::format!("{}", bond.num_peer_notif),
        "all_slaves_active" => alloc::format!("{}", bond.all_slaves_active),
        "packets_per_slave" => alloc::format!("{}", bond.packets_per_slave),
        "ad_lacp_rate" => alloc::format!("{}", bond.ad_lacp_rate),
        "ad_select" => alloc::format!("{}", bond.ad_select),
        "tlb_dynamic_lb" => alloc::format!("{}", bond.tlb_dynamic_lb),
        "xmit_hash_policy" => alloc::format!("{}", bond.xmit_hash_policy),
        "min_links" => alloc::format!("{}", bond.min_links),
        "resend_igmp" => alloc::format!("{}", bond.resend_igmp),
        "active_slave" => bond
            .slaves
            .iter()
            .find(|s| s.ifindex == bond.active)
            .map(|s| s.name.clone())
            .unwrap_or_default(),
        "primary" => bond
            .slaves
            .iter()
            .find(|s| s.ifindex == bond.primary)
            .map(|s| s.name.clone())
            .unwrap_or_default(),
        "slaves" => bond
            .slaves
            .iter()
            .map(|s| s.name.clone())
            .collect::<Vec<_>>()
            .join(" "),
        _ => return None,
    };
    Some(alloc::format!(
        "{value}
"
    ))
}

/// Per-bond sysfs `bonding/<attr>` store.
pub fn bonding_sysfs_store(bond_name: &str, attr: &str, buf: &[u8]) -> Result<(), i32> {
    let text = core::str::from_utf8(buf).map_err(|_| EINVAL)?.trim();
    let parse_u32 = |t: &str| t.parse::<u32>().map_err(|_| EINVAL);
    let mut g = BONDS.lock();
    let bond = g.iter_mut().find(|b| b.name == bond_name).ok_or(ENODEV)?;
    match attr {
        "mode" => {
            let mode = BOND_MODE_NAMES
                .iter()
                .position(|n| *n == text)
                .or_else(|| text.parse::<usize>().ok().filter(|m| *m < 7))
                .ok_or(EINVAL)? as u8;
            if !bond.slaves.is_empty() {
                return Err(EBUSY);
            }
            bond.mode = mode;
        }
        "miimon" => bond.miimon = parse_u32(text)?,
        "updelay" => bond.updelay = parse_u32(text)?,
        "downdelay" => bond.downdelay = parse_u32(text)?,
        // No ARP monitor (`parse_data`): only its off values.
        "arp_interval" | "arp_validate" | "arp_all_targets" => {
            if parse_u32(text)? != 0 {
                return Err(EOPNOTSUPP);
            }
        }
        "fail_over_mac" => bond.fail_over_mac = parse_u32(text)? as u8,
        "primary_reselect" => bond.primary_reselect = parse_u32(text)? as u8,
        "num_peer_notif" => bond.num_peer_notif = parse_u32(text)? as u8,
        "all_slaves_active" => bond.all_slaves_active = parse_u32(text)? as u8,
        "packets_per_slave" => bond.packets_per_slave = parse_u32(text)?,
        "ad_lacp_rate" => bond.ad_lacp_rate = parse_u32(text)? as u8,
        "ad_select" => bond.ad_select = parse_u32(text)? as u8,
        "tlb_dynamic_lb" => bond.tlb_dynamic_lb = parse_u32(text)? as u8,
        "xmit_hash_policy" => bond.xmit_hash_policy = parse_u32(text)? as u8,
        "min_links" => bond.min_links = parse_u32(text)?,
        "resend_igmp" => bond.resend_igmp = parse_u32(text)?,
        "arp_ip_target" => {
            if !text.is_empty() {
                return Err(EOPNOTSUPP);
            }
        }
        "active_slave" | "primary" => {
            let ifindex = bond
                .slaves
                .iter()
                .find(|s| s.name == text)
                .map(|s| s.ifindex)
                .ok_or(ENODEV)?;
            if attr == "active_slave" {
                bond.active = ifindex;
            } else {
                bond.primary = ifindex;
            }
        }
        _ => return Err(EOPNOTSUPP),
    }
    Ok(())
}
