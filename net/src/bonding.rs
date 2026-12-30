// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Ethernet bonding: Linux `drivers/net/bonding`, the `bond` rtnl link kind.
//!
//! `ip link add bond0 type bond mode active-backup miimon 100` creates the
//! device; `ip link set eth0 master bond0` enslaves, `nomaster` releases.
//! The bond is an ordinary interface of the registry whose transmit hook
//! picks a slave by mode and whose receive side is the slaves' `rx_handler`.
//!
//! The files follow Linux's: `main` (`bond_main.c`: enslave, release, active
//! slave, carrier), `xmit` (its transmit and receive paths), `hash` (its
//! transmit hash), `monitor` (its works), `options` (`bond_options.c`),
//! `netlink` (`bond_netlink.c`), `sysfs` (`bond_sysfs.c`), `proc`
//! (`bond_procfs.c`), `ad` (`bond_3ad.c`: LACP), `arp` (`bond_main.c`: the
//! ARP and NS monitor) and `alb` (`bond_alb.c`: balance-tlb, balance-alb).
//!
//! # Locking
//!
//! * [`crate::rtnl::rtnl_lock`], as in Linux, serializes every change of a
//!   bond: creation, options, enslave, release, open and close. The works
//!   only try it and come back after a jiffy.
//! * `BondDev::state` is a short spinlock over the parameters and slaves. It
//!   is never held over a transmit, an interface setter, a notifier, the
//!   adjacency lists or the proc and sysfs hooks: code takes what it needs,
//!   drops the lock and acts. Neither registry lock below is taken under it.
//!   The lock over the interface table is, for a slave's name
//!   (`Slave::ifname`); nothing that holds that one takes this one.
//! * `BONDS` (`bond_net->dev_list`) and `SLAVES` (`dev->rx_handler_data`) are
//!   looked up and released at once.
//! * A pending work holds a reference on its bond, so a bond that is deleted
//!   with works pending lives until they ran; they see `open` false and stop.
//!
//! The notifier takes `rtnl_lock` only for `NETDEV_UNREGISTER`, which
//! `iface::unregister` raises where MACsec takes it too. Carrier events come
//! from drivers and take nothing but the state lock.
//!
//! The bond's `DeviceControl::configure` never waits for rtnl. A receive mode
//! is set from the receive path, for which an rtnl holder that closes a slave
//! waits, and by code that holds locks a notifier takes. It tries rtnl, and
//! when another owner has it, [`crate::rx_mode`] passes the mode on later.
//! The MTU and the address are set with rtnl taken before the transaction
//! starts (`DeviceControl::configures_under_rtnl`).
//!
//! `resend_igmp` raises `NETDEV_RESEND_IGMP` as Linux does: the groups of the bond are
//! reported then.

extern crate alloc;

mod ad;
mod alb;
mod arp;
mod hash;
mod ioctl;
mod main;
mod monitor;
mod netlink;
mod options;
mod proc;
mod sysfs;
mod xmit;

use crate::tcb_map::TcbMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use narf_lib::tcb_arena::TcbArc;
use narf_lib::tcb_arena::TcbVec;
use narf_lib::tcb_map::{TcbChunks, TcbSet};

use narf_lib::sync::{lock_with_room, lock_with_spare, snapshot_pre_reserved, IrqSafeSpinLock};
use narf_scheduler::workqueue::{DelayedWork, Workqueue};

use crate::iface::{self, DevUid, LinkDuplex, NetIfaceSnapshot};
use crate::netdev_notifier as nn;
use crate::netlink_route::link_ops::{LinkReq, RtnlLinkOps, RtnlSlaveOps};
use crate::rtnl::rtnl_lock;

pub use ad::{
    lacp_pdu_decode, lacp_pdu_encode, LacpInfo, LACP_PDU_LEN, LACP_STATE_ACTIVITY,
    LACP_STATE_AGGREGATION, LACP_STATE_COLLECTING, LACP_STATE_DEFAULTED, LACP_STATE_DISTRIBUTING,
    LACP_STATE_EXPIRED, LACP_STATE_SYNC, LACP_STATE_TIMEOUT,
};
pub use ioctl::*;
pub use main::{enslave, release_slave};
pub use netlink::*;
pub use proc::{install_proc_hooks, proc_dev_show};
pub use sysfs::{
    bonding_slave_sysfs_show, bonding_sysfs_show, bonding_sysfs_store, install_slave_sysfs_hook,
    masters_show, masters_store, BOND_SLAVE_SYSFS_ATTRS, BOND_SYSFS_ATTRS,
};

#[cfg(any(test, feature = "kernel-test"))]
pub use arp::__advance_arp_clock_for_test;
#[cfg(any(test, feature = "kernel-test"))]
pub use monitor::{
    __ad_work_for_test, __alb_monitor_for_test, __arp_monitor_for_test, __free_workqueues_for_test,
    __mii_monitor_for_test, __set_manual_works_for_test, __works_pending_for_test,
};

/// `enum bond_mode` (include/uapi/linux/if_bonding.h).
pub const BOND_MODE_ROUNDROBIN: u8 = 0;
pub const BOND_MODE_ACTIVEBACKUP: u8 = 1;
pub const BOND_MODE_XOR: u8 = 2;
pub const BOND_MODE_BROADCAST: u8 = 3;
pub const BOND_MODE_8023AD: u8 = 4;
pub const BOND_MODE_TLB: u8 = 5;
pub const BOND_MODE_ALB: u8 = 6;

/// `enum bond_xmit_hash_policy`.
pub const BOND_XMIT_POLICY_LAYER2: u8 = 0;
pub const BOND_XMIT_POLICY_LAYER34: u8 = 1;
pub const BOND_XMIT_POLICY_LAYER23: u8 = 2;
pub const BOND_XMIT_POLICY_ENCAP23: u8 = 3;
pub const BOND_XMIT_POLICY_ENCAP34: u8 = 4;
pub const BOND_XMIT_POLICY_VLAN_SRCMAC: u8 = 5;

/// `slave->link` (include/uapi/linux/if_bonding.h).
pub const BOND_LINK_UP: u8 = 0;
pub const BOND_LINK_FAIL: u8 = 1;
pub const BOND_LINK_DOWN: u8 = 2;
pub const BOND_LINK_BACK: u8 = 3;

/// `BOND_FOM_*`, `BOND_PRI_RESELECT_*` (include/net/bonding.h).
const BOND_FOM_NONE: u8 = 0;
const BOND_FOM_ACTIVE: u8 = 1;
const BOND_FOM_FOLLOW: u8 = 2;
const BOND_PRI_RESELECT_BETTER: u8 = 1;
const BOND_PRI_RESELECT_FAILURE: u8 = 2;

/// `BOND_MAX_ARP_TARGETS` and `BOND_MAX_NS_TARGETS`.
const BOND_MAX_ARP_TARGETS: usize = 16;
/// `BOND_DEFAULT_MIIMON`.
const BOND_DEFAULT_MIIMON: u32 = 100;
/// `tx_queues` (`BOND_DEFAULT_TX_QUEUES`).
const BOND_TX_QUEUES: u16 = 16;

/// `NET_ADDR_*`.
const NET_ADDR_RANDOM: u8 = 1;
const NET_ADDR_STOLEN: u8 = 2;
const NET_ADDR_SET: u8 = 3;

const EPERM: i32 = 1;
const ENODEV: i32 = 19;
const EACCES: i32 = 13;
const EBUSY: i32 = 16;
const EINVAL: i32 = 22;
const ERANGE: i32 = 34;
const ENOTEMPTY: i32 = 39;
const EOPNOTSUPP: i32 = 95;
const EADDRNOTAVAIL: i32 = 99;

/// `struct bond_params`, with `bond_check_params`'s defaults.
#[derive(Clone, Debug)]
struct BondParams {
    mode: u8,
    xmit_policy: u8,
    miimon: u32,
    num_peer_notif: u8,
    missed_max: u8,
    arp_interval: u32,
    arp_validate: u32,
    arp_all_targets: u32,
    arp_targets: Vec<[u8; 4]>,
    ns_targets: Vec<[u8; 16]>,
    fail_over_mac: u8,
    /// `updelay`, `downdelay` and `peer_notif_delay` in `miimon` intervals.
    updelay: u32,
    downdelay: u32,
    peer_notif_delay: u32,
    lacp_active: u8,
    lacp_fast: u8,
    lacp_strict: u8,
    min_links: u32,
    ad_select: u8,
    /// The primary's name, kept while no such slave is enslaved.
    primary: String,
    primary_reselect: u8,
    all_slaves_active: bool,
    resend_igmp: u32,
    lp_interval: u32,
    packets_per_slave: u32,
    tlb_dynamic_lb: u8,
    ad_actor_sys_prio: u16,
    ad_user_port_key: u16,
    ad_actor_system: [u8; 6],
    coupled_control: u8,
    broadcast_neighbor: u8,
}

impl BondParams {
    const fn new() -> Self {
        Self {
            mode: BOND_MODE_ROUNDROBIN,
            xmit_policy: BOND_XMIT_POLICY_LAYER2,
            miimon: 0,
            num_peer_notif: 1,
            missed_max: 2,
            arp_interval: 0,
            arp_validate: 0,
            arp_all_targets: 0,
            arp_targets: Vec::new(),
            ns_targets: Vec::new(),
            fail_over_mac: BOND_FOM_NONE,
            updelay: 0,
            downdelay: 0,
            peer_notif_delay: 0,
            lacp_active: 1,
            lacp_fast: 0,
            lacp_strict: 0,
            min_links: 0,
            ad_select: 0,
            primary: String::new(),
            primary_reselect: 0,
            all_slaves_active: false,
            resend_igmp: 1,
            lp_interval: 1,
            packets_per_slave: 1,
            tlb_dynamic_lb: 1,
            ad_actor_sys_prio: 65535,
            ad_user_port_key: 0,
            ad_actor_system: [0; 6],
            coupled_control: 1,
            broadcast_neighbor: 0,
        }
    }

    /// A delay kept in monitor intervals, in milliseconds.
    fn delay_ms(&self, intervals: u32) -> u32 {
        intervals.wrapping_mul(self.miimon)
    }

    /// `bond_uses_primary`.
    fn uses_primary(&self) -> bool {
        matches!(
            self.mode,
            BOND_MODE_ACTIVEBACKUP | BOND_MODE_TLB | BOND_MODE_ALB
        )
    }

    /// `bond_is_lb`.
    fn is_lb(&self) -> bool {
        matches!(self.mode, BOND_MODE_TLB | BOND_MODE_ALB)
    }

    /// `bond_mode_can_use_xmit_hash`.
    fn can_use_xmit_hash(&self) -> bool {
        self.is_lb() || matches!(self.mode, BOND_MODE_8023AD | BOND_MODE_XOR)
    }

    /// `bond_needs_speed_duplex`.
    fn needs_speed_duplex(&self) -> bool {
        self.is_lb() || self.mode == BOND_MODE_8023AD
    }
}

/// What the bond has put into a device's receive filter, or wants there: one
/// promiscuity and one allmulti reference and one reference per address.
#[derive(Clone, Debug, Default, PartialEq)]
struct RxMode {
    promisc: bool,
    allmulti: bool,
    /// `(address, unicast)`.
    addrs: TcbSet<([u8; 6], bool)>,
}

/// One enslaved device (`struct slave`).
#[derive(Clone, Debug)]
struct Slave {
    uid: DevUid,
    name: String,
    /// The slave's address and MTU before enslaving, restored on release.
    perm_hwaddr: [u8; 6],
    original_mtu: u32,
    /// `BOND_LINK_*`.
    link: u8,
    /// What `bond_miimon_inspect` proposes (`None`: `BOND_LINK_NOCHANGE`).
    link_new_state: Option<u8>,
    /// Monitor intervals left of an up or down delay.
    delay: u32,
    /// `BOND_STATE_BACKUP`: not used for transmit.
    backup: bool,
    /// Received frames are not the bond's (`bond_is_slave_inactive`).
    inactive: bool,
    /// The 802.3ad port does not collect (`bond_is_slave_rx_disabled`).
    rx_disabled: bool,
    /// The role or `rx_disabled` changed and listeners were not told yet.
    should_notify: bool,
    should_notify_rx: bool,
    /// The same for `link`.
    should_notify_link: bool,
    /// `None` is `SPEED_UNKNOWN` / `DUPLEX_UNKNOWN`.
    speed: Option<u32>,
    duplex: Option<LinkDuplex>,
    link_failure_count: u32,
    prio: i32,
    queue_id: u16,
    /// The receive filter entries the bond holds on the device.
    rx: RxMode,
    /// The VLAN ids, `(protocol, id)`, the bond holds on the device.
    vids: TcbVec<(u16, u16)>,
    /// `tlb_info.load`: bytes per second its peers got (balance-tlb,
    /// balance-alb).
    tlb_load: u64,
    /// The port and aggregator of an 802.3ad bond's slave (`ad_info`).
    ad: ad::AdSlave,
    /// When something was last sent and received (the ARP monitor).
    arp: arp::Times,
}

/// What `BondDev::state` guards.
#[derive(Debug)]
struct BondState {
    params: BondParams,
    slaves: TcbVec<Slave>,
    /// `curr_active_slave` / `primary_slave`, [`DevUid::NONE`] for none.
    curr_active: DevUid,
    primary: DevUid,
    force_primary: bool,
    /// `current_arp_slave`: the slave that probes while none is active.
    curr_arp_slave: DevUid,
    /// `ndo_open` ran and `ndo_stop` did not since.
    open: bool,
    rr_tx_counter: u32,
    /// `usable_slaves`: what the hashing modes choose from.
    usable: TcbChunks<DevUid>,
    igmp_retrans: u32,
    /// Monitor rounds left in which the peers are told of the active slave.
    send_peer_notif: u32,
    /// The bond device's own receive mode.
    rx_mode: RxMode,
    /// `bond_sync_rx_mode` runs; it was called again meanwhile.
    rx_syncing: bool,
    rx_changed: bool,
    /// `ad_info`: 802.3ad.
    ad: ad::AdBond,
    /// `alb_info`: balance-tlb and balance-alb.
    alb: alb::Alb,
}

impl BondState {
    fn slave(&self, uid: DevUid) -> Option<&Slave> {
        self.slaves.iter().find(|s| s.uid == uid)
    }

    fn slave_mut(&mut self, uid: DevUid) -> Option<&mut Slave> {
        self.slaves.iter_mut().find(|s| s.uid == uid)
    }

    /// The name that programs see of a slave.
    fn slave_name(&self, uid: DevUid) -> Option<Arc<str>> {
        self.slave(uid).map(Slave::ifname)
    }
}

impl Slave {
    /// `slave->dev->name`.
    fn ifname(&self) -> Arc<str> {
        iface::ifname_of(&self.name)
    }
}

/// `struct bonding`.
struct BondDev {
    /// Identity of this device; also the transmit hook's cookie.
    id: u64,
    /// The kernel's own name of the device ([`iface::NetIfaceEntry::name`]).
    name: String,
    uid: DevUid,
    state: IrqSafeSpinLock<BondState>,
    /// `bond->wq`, ordered: one work of this bond at a time.
    wq: &'static Workqueue,
    mii_work: DelayedWork,
    arp_work: DelayedWork,
    alb_work: DelayedWork,
    ad_work: DelayedWork,
    mcast_work: DelayedWork,
}

impl BondDev {
    /// The bond's own device; `None` once it left the registry.
    fn dev(&self) -> Option<NetIfaceSnapshot> {
        iface::lookup_uid(self.uid)
    }
}

impl Drop for BondDev {
    fn drop(&mut self) {
        monitor::free_workqueue(self.wq);
    }
}

/// Every bond, oldest first.
static BONDS: IrqSafeSpinLock<TcbVec<TcbArc<BondDev>>> = IrqSafeSpinLock::new(TcbVec::new());
static NR_BONDS: AtomicUsize = AtomicUsize::new(0);
/// The bond of each slave (`dev->rx_handler_data`).
static SLAVES: IrqSafeSpinLock<TcbMap<DevUid, TcbArc<BondDev>>> =
    IrqSafeSpinLock::new(TcbMap::new());
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

fn active() -> bool {
    NR_BONDS.load(Ordering::Acquire) != 0
}

fn bond_by_name(name: &str) -> Option<TcbArc<BondDev>> {
    if !active() {
        return None;
    }
    BONDS.lock().iter().find(|b| b.name == name).cloned()
}

fn bond_by_id(id: u64) -> Option<TcbArc<BondDev>> {
    BONDS.lock().iter().find(|b| b.id == id).cloned()
}

/// `bond_slave_get_rcu(dev)->bond`.
fn bond_of_uid(uid: DevUid) -> Option<TcbArc<BondDev>> {
    if !active() {
        return None;
    }
    SLAVES.lock().get(&uid).cloned()
}

/// `netif_is_bond_master`.
pub fn is_bond_master(name: &str) -> bool {
    bond_by_name(name).is_some()
}

/// Whether device `name` was made by this driver (`dev->netdev_ops`). True
/// from the moment the device is in the registry, before the bond behind it
/// is set up: sysfs publishes the device's groups that early.
pub fn is_bond_netdev(name: &str) -> bool {
    iface::lookup(name)
        .and_then(|dev| dev.send_context())
        .is_some_and(|(_, send)| {
            send == xmit::bond_xmit_ctx as usize || send == xmit::bond_hard_start_xmit as usize
        })
}

/// The bond a slave belongs to, if any.
pub fn bond_of_slave(name: &str) -> Option<String> {
    if !active() {
        return None;
    }
    bond_of_uid(iface::uid_of(name)?).map(|b| b.name.clone())
}

/// `IFF_MASTER` of a bond (`bond_setup`) and `IFF_SLAVE` of a slave
/// (`bond_enslave`) in `dev->flags`.
pub fn dev_flags(name: &str, uid: DevUid) -> u32 {
    const IFF_MASTER: u32 = 0x400;
    const IFF_SLAVE: u32 = 0x800;
    let mut flags = 0;
    if is_bond_master(name) {
        flags |= IFF_MASTER;
    }
    if bond_of_uid(uid).is_some() {
        flags |= IFF_SLAVE;
    }
    flags
}

/// `(mode, miimon, active slave, slaves)` of a bond.
pub fn bond_info(name: &str) -> Option<(u8, u32, DevUid, Vec<DevUid>)> {
    let bond = bond_by_name(name)?;
    let mut slaves = Vec::new();
    let s = lock_with_room(|| bond.state.lock(), &mut slaves, |s| s.slaves.len());
    slaves.extend(s.slaves.iter().map(|s| s.uid));
    Some((s.params.mode, s.params.miimon, s.curr_active, slaves))
}

/// `(link, backup, inactive, link failure count)` of a slave.
pub fn slave_info(name: &str) -> Option<(u8, bool, bool, u32)> {
    let uid = iface::uid_of(name)?;
    let bond = bond_of_uid(uid)?;
    let s = bond.state.lock();
    let slave = s.slave(uid)?;
    Some((
        slave.link,
        slave.backup,
        slave.inactive,
        slave.link_failure_count,
    ))
}

fn valid_ether_addr(mac: &[u8]) -> bool {
    mac.len() == 6 && mac[0] & 1 == 0 && mac.iter().any(|b| *b != 0)
}

/// `eth_random_addr`: a random unicast, locally administered address.
fn eth_random_addr() -> [u8; 6] {
    let mut mac = [0u8; 6];
    crate::ip_output::get_random_bytes(&mut mac);
    mac[0] = (mac[0] & 0xfe) | 0x02;
    mac
}

/// `call_netdevice_notifiers(event, dev)`.
fn netdev_event(name: &str, event: u32) {
    let Some(dev) = iface::lookup(name) else {
        return;
    };
    nn::call_netdevice_notifiers(event, &dev);
}

/// `bond_newlink` / `bond_create`: `register_netdevice`, `bond_init`, then
/// `bond_changelink` over the attributes given, whose failure unregisters the
/// device again.
fn bond_newlink(req: &LinkReq<'_>, data: Option<&[u8]>) -> Result<String, i32> {
    let _rtnl = rtnl_lock();
    let net_ns_id = req.dev_net();
    let pattern = req.ifname.unwrap_or("bond%d");
    ensure_notifier();
    // `bond_init`: "Ensure valid dev_addr", a random one until the first
    // slave's replaces it.
    let (mac, addr_assign_type) = match req.address {
        Some(mac) => (mac, NET_ADDR_SET),
        None => (eth_random_addr(), NET_ADDR_RANDOM),
    };
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let name = iface::try_register_with_context(
        net_ns_id,
        pattern,
        mac,
        id,
        xmit::bond_xmit_ctx,
        req.ifindex,
    )?;
    iface::set_send_info(&name, id, xmit::bond_hard_start_xmit);
    let _ = iface::with_features(&name, |e| {
        e.addr_assign_type = addr_assign_type;
        if req.ifname.is_some() {
            e.name_assign_type = 3;
        }
        e.netdev_group = 0;
    });
    // `bond_ethtool_get_drvinfo`: BOND_ABI_VERSION is the firmware version.
    iface::set_driver_info(&name, "bonding", None, String::new());
    iface::set_driver_fw_version(&name, String::from("2"));
    iface::set_offloads(&name, crate::OffloadCapabilities::default());
    if let Some(mtu) = req.mtu {
        if let Err(e) = iface::try_set_mtu(&name, mtu) {
            iface::unregister(&name);
            return Err(e);
        }
    }
    let uid = iface::uid_of(&name).unwrap_or(DevUid::NONE);
    let bond = TcbArc::new(BondDev {
        id,
        name: name.clone(),
        uid,
        state: IrqSafeSpinLock::new(BondState {
            params: BondParams::new(),
            slaves: TcbVec::new(),
            curr_active: DevUid::NONE,
            primary: DevUid::NONE,
            force_primary: false,
            curr_arp_slave: DevUid::NONE,
            open: false,
            rr_tx_counter: 0,
            usable: TcbChunks::new(),
            igmp_retrans: 0,
            send_peer_notif: 0,
            rx_mode: RxMode::default(),
            rx_syncing: false,
            rx_changed: false,
            ad: ad::AdBond::default(),
            alb: alb::Alb::default(),
        }),
        wq: monitor::alloc_workqueue(),
        mii_work: monitor::mii_work(),
        arp_work: monitor::arp_work(),
        alb_work: monitor::alb_work(),
        ad_work: monitor::ad_work(),
        mcast_work: monitor::mcast_work(),
    });
    {
        let mut g = lock_with_spare(|| BONDS.lock(), 1);
        g.push(bond.clone());
        NR_BONDS.store(g.len(), Ordering::Release);
    }
    let _ = iface::set_device_control(&name, TcbArc::new(main::BondControl { id }));
    // `bond_setup`: `NETIF_F_HW_VLAN_CTAG_FILTER | NETIF_F_HW_VLAN_STAG_FILTER`,
    // by which the VLAN ids registered on the bond come to it.
    iface::set_hw_features(&name, main::BOND_VLAN_FILTER, main::BOND_VLAN_FILTER);
    iface::set_ndo_open_stop(&name, main::bond_open_stop);
    // `netif_carrier_off(bond_dev)`.
    iface::starts_with_carrier(&name);
    iface::set_link_metadata(&name, false, None, None);
    proc::proc_add_dev(&name, net_ns_id);
    if let Some(raw) = data {
        if let Err(e) = netlink::bond_changelink(&name, Some(raw)) {
            bond_destroy(&bond);
            return Err(e);
        }
    }
    Ok(name)
}

/// `bond_dellink` / `unregister_netdevice`: the device is closed, `bond_uninit`
/// releases every slave, then it goes. Works still pending hold the bond, find
/// it closed and end. Nothing happens to a bond that is already gone.
fn bond_destroy(bond: &TcbArc<BondDev>) {
    let _rtnl = rtnl_lock();
    if bond_by_id(bond.id).is_none() {
        // Deleted while this waited; the name may be another device's now.
        return;
    }
    let up = bond.dev().is_some_and(|d| d.link_up);
    if up {
        iface::set_link_state(&bond.name, false);
    }
    bond_uninit(bond, None);
    proc::proc_rem_dev(&bond.name);
    iface::unregister(&bond.name);
}

/// `bond_uninit`: "Release the bonded slaves", off the list. `gone` is the
/// bond's device when it already left the registry.
fn bond_uninit(bond: &TcbArc<BondDev>, gone: Option<&NetIfaceSnapshot>) {
    main::bond_close(bond);
    loop {
        // One at a time: releasing may run other configuration.
        let Some(uid) = bond.state.lock().slaves.last().map(|s| s.uid) else {
            break;
        };
        if main::bond_release_one(bond, uid, None, gone, true).is_err() {
            break;
        }
    }
    let mut g = BONDS.lock();
    g.retain(|b| b.id != bond.id);
    NR_BONDS.store(g.len(), Ordering::Release);
}

/// The bonds of one namespace (`bond_net->dev_list`), oldest first.
fn bonds_in(net_ns_id: u64) -> Vec<TcbArc<BondDev>> {
    let mut bonds = snapshot_pre_reserved(
        || BONDS.lock(),
        |all| all.len(),
        |all, bonds| bonds.extend(all.iter().cloned()),
    );
    bonds.retain(|b| b.dev().is_some_and(|d| d.net_ns_id == net_ns_id));
    bonds
}

/// `dev->netns_immutable` (`bond_setup`: "Don't allow bond devices to change
/// network namespaces").
pub(crate) fn netns_immutable(name: &str) -> bool {
    is_bond_master(name)
}

/// The `bond` rtnl link kind (`bond_link_ops`).
pub static BOND_LINK_OPS: RtnlLinkOps = RtnlLinkOps {
    kind: "bond",
    validate: netlink::bond_validate,
    newlink: bond_newlink,
    changelink: Some(netlink::bond_changelink),
    dellink: Some(bond_dellink),
    owns: is_bond_master,
    fill_info: netlink::bond_fill_info,
    get_iflink: |_| None,
    get_link_net: |_| None,
};

/// The slaves' side of `bond_link_ops`.
pub static BOND_SLAVE_OPS: RtnlSlaveOps = RtnlSlaveOps {
    kind: "bond",
    slave_changelink: netlink::bond_slave_changelink,
    fill_slave_info: netlink::bond_fill_slave_info,
    admin_info: &[
        IFLA_BOND_AD_ACTOR_SYS_PRIO,
        IFLA_BOND_AD_USER_PORT_KEY,
        IFLA_BOND_AD_ACTOR_SYSTEM,
    ],
    fill_linkxstats: netlink::bond_fill_linkxstats,
};

fn bond_dellink(name: &str) -> Result<(), i32> {
    let _rtnl = rtnl_lock();
    let bond = bond_by_name(name).ok_or(ENODEV)?;
    bond_destroy(&bond);
    Ok(())
}

/// `bond_netdev_event`.
fn bond_device_event(event: u32, info: &nn::NetdevNotifierInfo<'_>) -> i32 {
    if !active() {
        return nn::NOTIFY_DONE;
    }
    let dev = info.dev;
    match event {
        // `bond_slave_netdev_event`. A driver may report carrier from
        // anywhere: no rtnl here.
        nn::NETDEV_UP | nn::NETDEV_CHANGE | nn::NETDEV_DOWN => {
            if let Some(bond) = bond_of_uid(dev.uid) {
                main::bond_slave_link_event(&bond, dev.uid, event);
            }
        }
        nn::NETDEV_CHANGENAME => {
            if let Some(bond) = bond_of_uid(dev.uid) {
                main::bond_slave_renamed(&bond, dev);
            }
        }
        nn::NETDEV_FEAT_CHANGE => {
            if let Some(bond) = bond_of_uid(dev.uid) {
                main::bond_compute_features(&bond);
            }
        }
        // `inetdev_event` and `ndisc_netdev_event`.
        nn::NETDEV_NOTIFY_PEERS => send_peer_notifications(dev),
        // "Propagate to master device".
        nn::NETDEV_RESEND_IGMP => {
            if let Some(bond) = bond_of_uid(dev.uid) {
                netdev_event(&bond.name, event);
            }
        }
        nn::NETDEV_UNREGISTER => {
            if let Some(bond) = bond_by_name(&dev.name).filter(|b| b.uid == dev.uid) {
                // The registry dropped the device by another way than
                // `bond_destroy`.
                let _rtnl = rtnl_lock();
                if bond_by_id(bond.id).is_some() {
                    bond_uninit(&bond, Some(dev));
                    proc::proc_rem_dev(&bond.name);
                }
            }
            if let Some(bond) = bond_of_uid(dev.uid) {
                let _rtnl = rtnl_lock();
                let released = main::bond_release_one(&bond, dev.uid, Some(dev), None, false);
                // `bond_release_and_destroy`.
                let empty = bond.state.lock().slaves.is_empty();
                if released.is_ok() && empty && iface::flags::is_headerless(&bond.name) {
                    bond_destroy(&bond);
                }
            }
        }
        _ => {}
    }
    nn::NOTIFY_DONE
}

/// What the IP stacks do on `NETDEV_NOTIFY_PEERS`: a gratuitous ARP request
/// for each IPv4 address of the device (`inetdev_send_gratuitous_arp`) and an
/// unsolicited neighbour advertisement for each IPv6 one
/// (`ndisc_send_unsol_na`). Bonds, and the VLAN devices on them, are the only
/// devices that raise the event.
fn send_peer_notifications(dev: &NetIfaceSnapshot) {
    for (addr, _) in iface::get_addrs(&dev.name) {
        crate::arp_cache::send_gratuitous_arp(&dev.name, addr.0);
    }
    crate::ipv6_stack::send_unsolicited_na_in(dev.net_ns_id, &dev.name);
}

static BOND_NOTIFIER: nn::NotifierBlock = nn::NotifierBlock {
    notifier_call: bond_device_event,
    priority: 0,
};

fn ensure_notifier() {
    static REGISTERED: AtomicBool = AtomicBool::new(false);
    if !REGISTERED.swap(true, Ordering::AcqRel) {
        let _ = nn::register_netdevice_notifier(&BOND_NOTIFIER);
    }
}

/// Delete every bond, for tests.
#[doc(hidden)]
pub fn __reset_for_test() {
    let bonds: Vec<TcbArc<BondDev>> = BONDS.lock().iter().cloned().collect();
    for bond in bonds {
        bond_destroy(&bond);
    }
}
