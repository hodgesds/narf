// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The bond's ioctls (`drivers/net/bonding/bond_main.c`): `bond_do_ioctl`,
//! by which the old `ifenslave` works, and `bond_eth_ioctl` for `mii-tool`.
//! The socket layer copies the structures and checks `CAP_NET_ADMIN`.

use super::main::{bond_enslave, bond_release_one, bond_set_dev_addr};
use super::options::{bond_opt_set, Input, Opt};
use super::{bond_by_name, netdev_event, ENODEV, EOPNOTSUPP};
use crate::iface;
use crate::netdev_notifier as nn;
use crate::rtnl::rtnl_lock;

/// `SIOCBOND*` (include/uapi/linux/sockios.h).
pub const SIOCBONDENSLAVE: u32 = 0x8990;
pub const SIOCBONDRELEASE: u32 = 0x8991;
pub const SIOCBONDSETHWADDR: u32 = 0x8992;
pub const SIOCBONDSLAVEINFOQUERY: u32 = 0x8993;
pub const SIOCBONDINFOQUERY: u32 = 0x8994;
pub const SIOCBONDCHANGEACTIVE: u32 = 0x8995;

/// `sizeof(struct ifbond)` and `sizeof(struct ifslave)`
/// (include/uapi/linux/if_bonding.h).
pub const IFBOND_LEN: usize = 12;
pub const IFSLAVE_LEN: usize = 28;

/// `bond_siocdevprivate`: the request behind one of the old numbers
/// (`BOND_ENSLAVE_OLD` = `SIOCDEVPRIVATE`, ...).
pub fn siocdevprivate(cmd: u32) -> Option<u32> {
    const SIOCDEVPRIVATE: u32 = 0x89f0;
    match cmd.checked_sub(SIOCDEVPRIVATE)? {
        0 => Some(SIOCBONDENSLAVE),
        1 => Some(SIOCBONDRELEASE),
        2 => Some(SIOCBONDSETHWADDR),
        11 => Some(SIOCBONDSLAVEINFOQUERY),
        12 => Some(SIOCBONDINFOQUERY),
        13 => Some(SIOCBONDCHANGEACTIVE),
        _ => None,
    }
}

/// `bond_info_query`: `struct ifbond { bond_mode, num_slaves, miimon }`.
pub fn bond_info_query(name: &str) -> Option<[u8; IFBOND_LEN]> {
    let bond = bond_by_name(name)?;
    let s = bond.state.lock();
    let mut info = [0u8; IFBOND_LEN];
    info[..4].copy_from_slice(&u32::from(s.params.mode).to_ne_bytes());
    info[4..8].copy_from_slice(&(s.slaves.len() as u32).to_ne_bytes());
    info[8..].copy_from_slice(&s.params.miimon.to_ne_bytes());
    Some(info)
}

/// `bond_slave_info_query`: `struct ifslave { slave_id, slave_name, link,
/// state, link_failure_count }` of the slave with number `slave_id`, -ENODEV
/// for none.
pub fn bond_slave_info_query(name: &str, info: &mut [u8; IFSLAVE_LEN]) -> Result<(), i32> {
    let bond = bond_by_name(name).ok_or(ENODEV)?;
    let id = i32::from_ne_bytes([info[0], info[1], info[2], info[3]]);
    let id = usize::try_from(id).map_err(|_| ENODEV)?;
    let s = bond.state.lock();
    let slave = s.slaves.get(id).ok_or(ENODEV)?;
    // `strcpy`: IFNAMSIZ holds the name and its NUL.
    let ifname = slave.ifname();
    let len = ifname.len().min(15);
    info[4..4 + len].copy_from_slice(&ifname.as_bytes()[..len]);
    info[4 + len] = 0;
    info[20] = slave.link;
    info[21] = u8::from(slave.backup);
    info[24..].copy_from_slice(&slave.link_failure_count.to_ne_bytes());
    Ok(())
}

/// The changes of `bond_do_ioctl`: `slave` is `ifr_slave`, a device of the
/// bond's namespace (-ENODEV) by the name that programs give it.
pub fn bond_change_ioctl(name: &str, cmd: u32, slave: &str) -> Result<(), i32> {
    let _rtnl = rtnl_lock();
    let bond = bond_by_name(name).ok_or(EOPNOTSUPP)?;
    let ns = bond.dev().ok_or(ENODEV)?.net_ns_id;
    let dev = iface::dev_get_by_name(ns, slave).ok_or(ENODEV)?;
    match cmd {
        SIOCBONDENSLAVE => bond_enslave(&bond, &dev.name),
        SIOCBONDRELEASE => bond_release_one(&bond, dev.ifindex, None, None, false, false),
        SIOCBONDSETHWADDR => bond_set_dev_addr(&bond, dev.mac),
        SIOCBONDCHANGEACTIVE => {
            bond_opt_set(&bond, Opt::ActiveSlave, Input::Str(slave))?;
            netdev_event(&bond.name, nn::NETDEV_CHANGEINFODATA);
            Ok(())
        }
        _ => Err(EOPNOTSUPP),
    }
}

/// `bond_eth_ioctl`: `SIOCGMIIPHY` (`phy` set) and `SIOCGMIIREG` on
/// `struct mii_ioctl_data { phy_id, reg_num, val_in, val_out }`. A bond is
/// PHY 0, and the only register it has is the status with the link bit.
pub fn bond_mii_ioctl(name: &str, phy: bool, mii: &mut [u8; 8]) {
    const MII_BMSR: u16 = 1;
    const BMSR_LSTATUS: u16 = 0x0004;
    if phy {
        mii[..2].fill(0);
    }
    if u16::from_ne_bytes([mii[2], mii[3]]) == MII_BMSR {
        let carrier = iface::lookup(name).is_some_and(|d| d.carrier);
        let status = if carrier { BMSR_LSTATUS } else { 0 };
        mii[6..].copy_from_slice(&status.to_ne_bytes());
    }
}
