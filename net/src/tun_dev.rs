// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: drivers/net/tun.c (__tun_chr_ioctl, tun_link_ops,
// tun_attr_group, tun_ethtool_ops) (v7.4).
// Linux kernel credits: see LICENSES.md.

//! What programs see and set of a tun device that has nothing to do with its
//! packets: its type of link, its address, its send buffer, its files in
//! sysfs, and what link messages and ethtool say of it.

use super::*;
use crate::netlink_route::link_ops::{self, LinkReq, RtnlLinkOps};
use crate::nic;

const EOPNOTSUPP: i32 = 95;

/// `TUNSETNOCSUM`, which does nothing.
pub const TUNSETNOCSUM: u64 = 0x4004_54c8;
/// `TUNSETDEBUG`.
pub const TUNSETDEBUG: u64 = 0x4004_54c9;
/// `TUNSETLINK`.
pub const TUNSETLINK: u64 = 0x4004_54cd;
/// `TUNGETSNDBUF`.
pub const TUNGETSNDBUF: u64 = 0x8004_54d3;
/// `TUNSETSNDBUF`.
pub const TUNSETSNDBUF: u64 = 0x4004_54d4;
/// `TUNGETDEVNETNS`.
pub const TUNGETDEVNETNS: u64 = 0x54e3;
/// `SIOCGIFHWADDR`, `SIOCSIFHWADDR` and `SIOCGSKNS`.
pub const SIOCGIFHWADDR: u64 = 0x8927;
/// See [`SIOCGIFHWADDR`].
pub const SIOCSIFHWADDR: u64 = 0x8924;
/// See [`SIOCGIFHWADDR`].
pub const SIOCGSKNS: u64 = 0x894c;

/// `tun_default_link_ksettings`: `SPEED_10000`.
pub(super) const SPEED_MBPS: u32 = 10_000;
/// `NAPI_POLL_WEIGHT`.
const NAPI_POLL_WEIGHT: u32 = 64;

/// The name of the device that the file `id` is attached to.
fn name_of(id: u64) -> Result<String, i32> {
    let mut g = DEVS.lock();
    let (dev, _) = by_file(&mut g, id).ok_or(EBADFD)?;
    Ok(String::from(dev.name.as_str()))
}

/// `tun_get_addr_len`: how long the addresses of a link of type `arphrd` are.
fn addr_len(arphrd: u16) -> u8 {
    match arphrd {
        // `ARPHRD_IP6GRE` and `ARPHRD_TUNNEL6`: `struct in6_addr`.
        823 | 769 => 16,
        // `ARPHRD_IPGRE`, `ARPHRD_TUNNEL` and `ARPHRD_SIT`.
        778 | 768 | 776 => 4,
        // `ARPHRD_ETHER`; `ARPHRD_FDDI`, `ARPHRD_HIPPI` and `ARPHRD_IEEE802`.
        1 | 774 | 780 | 6 => 6,
        // `ARPHRD_ROSE`, `ARPHRD_NETROM` and `ARPHRD_LOCALTLK`.
        270 => 5,
        0 => 7,
        773 => 1,
        _ => 0,
    }
}

/// `TUNSETLINK`: what kind of link the device says it is, one of `ARPHRD_*`,
/// which only changes while it is down (-EBUSY). -EINVAL for kinds whose code
/// takes more than a number for granted.
pub fn tun_set_link(id: u64, arg: u64) -> Result<(), i32> {
    let _rtnl = crate::rtnl::rtnl_lock();
    let name = name_of(id)?;
    if iface::lookup(&name).is_some_and(|dev| dev.link_up) {
        return Err(EBUSY);
    }
    let arphrd = arg as u16;
    // `ARPHRD_IEEE802154`, `_MONITOR`, `ARPHRD_6LOWPAN`, `ARPHRD_MCTP`,
    // `ARPHRD_CAIF` and `ARPHRD_INFINIBAND`.
    if matches!(arphrd, 804 | 805 | 825 | 290 | 822 | 32) {
        return Err(EINVAL);
    }
    iface::change_dev_type(&name, arphrd, addr_len(arphrd))
}

/// `TUNSETDEBUG`: `tun->msg_enable`, which ethtool shows and sets too.
pub fn tun_set_debug(id: u64, msg_enable: u32) -> Result<(), i32> {
    let mut g = DEVS.lock();
    let (dev, _) = by_file(&mut g, id).ok_or(EBADFD)?;
    dev.msg_enable = msg_enable;
    Ok(())
}

/// `TUNGETSNDBUF`: how much of what the file `id` wrote may be on its way.
pub fn tun_get_sndbuf(id: u64) -> Result<i32, i32> {
    let mut g = DEVS.lock();
    let (dev, _) = by_file(&mut g, id).ok_or(EBADFD)?;
    let mut files = dev.files.iter().chain(dev.disabled.iter());
    let file = files.find(|file| file.id == id).ok_or(EBADFD)?;
    Ok(file.sock.sndbuf())
}

/// `TUNSETSNDBUF`: for every file that has a queue now.
pub fn tun_set_sndbuf(id: u64, sndbuf: i32) -> Result<(), i32> {
    let mut g = DEVS.lock();
    let (dev, _) = by_file(&mut g, id).ok_or(EBADFD)?;
    if sndbuf <= 0 {
        return Err(EINVAL);
    }
    for file in dev.files.iter() {
        file.sock.sndbuf.store(sndbuf, Ordering::Release);
    }
    Ok(())
}

/// `SIOCGIFHWADDR`: a `struct sockaddr` with the device's type and address.
pub fn tun_get_hwaddr(id: u64) -> Result<[u8; 16], i32> {
    let name = name_of(id)?;
    let dev = iface::lookup(&name).ok_or(EBADFD)?;
    Ok(dev.mac_address())
}

/// `SIOCSIFHWADDR`. Who has the file may, as with any other of its ioctls.
pub fn tun_set_hwaddr(id: u64, sa: [u8; 16]) -> Result<(), i32> {
    let _rtnl = crate::rtnl::rtnl_lock();
    let name = name_of(id)?;
    let dev = iface::lookup(&name).ok_or(EBADFD)?;
    let admin = crate::stack::kernel_admin(&name).ok_or(ENODEV)?;
    iface::set_mac_address(&admin, &dev, &sa).map_err(netlink_route::link_admin_errno)
}

/// `dev_net(tun->dev)`: the namespace that the device is in now
/// (`TUNGETDEVNETNS`).
pub fn tun_net_ns(id: u64) -> Result<u64, i32> {
    let name = name_of(id)?;
    let dev = iface::lookup(&name).ok_or(EBADFD)?;
    Ok(dev.net_ns_id)
}

/// `tun_attr_group`: `tun_flags`, `owner` or `group` of the device that sysfs
/// calls `key`. `None` if that is none of ours.
pub fn tun_sysfs_show(key: &str, attr: &str) -> Option<String> {
    let (driver, _, _) = iface::driver_info(key)?;
    if driver != DRV_NAME {
        return None;
    }
    let id = |id: u32| match id {
        INVALID_ID => String::from("-1\n"),
        id => alloc::format!("{id}\n"),
    };
    let g = DEVS.lock();
    // The directory is there a little before the device is ours.
    let dev = g.iter().find(|dev| dev.name == key);
    Some(match attr {
        "tun_flags" => alloc::format!("{:#x}\n", dev.map_or(0, TunDev::tun_flags)),
        "owner" => id(dev.map_or(INVALID_ID, |dev| dev.owner)),
        "group" => id(dev.map_or(INVALID_ID, |dev| dev.group)),
        _ => return None,
    })
}

/// `tun_validate`: a file has to be behind each device.
fn tun_validate(_req: &LinkReq<'_>, _data: Option<&[u8]>) -> Result<(), i32> {
    link_ops::set_extack("tun/tap creation via rtnetlink is not supported.");
    Err(EOPNOTSUPP)
}

fn tun_newlink(_req: &LinkReq<'_>, _data: Option<&[u8]>) -> Result<String, i32> {
    Err(EOPNOTSUPP)
}

/// `unregister_netdevice_queue` for a link message, whose sender announces it.
fn tun_dellink(name: &str) -> Result<(), i32> {
    forget(name)?;
    iface::unregister(name);
    Ok(())
}

/// `tun_fill_info`.
fn tun_fill_info(name: &str) -> Option<Vec<u8>> {
    /// `IFLA_TUN_*`.
    const OWNER: u16 = 1;
    const GROUP: u16 = 2;
    const TYPE: u16 = 3;
    const PI: u16 = 4;
    const VNET_HDR: u16 = 5;
    const PERSIST: u16 = 6;
    const MULTI_QUEUE: u16 = 7;
    const NUM_QUEUES: u16 = 8;
    const NUM_DISABLED_QUEUES: u16 = 9;
    let (flags, owner, group, queues, disabled) = {
        let g = DEVS.lock();
        let dev = g.iter().find(|dev| dev.name == name)?;
        (
            dev.tun_flags(),
            dev.owner,
            dev.group,
            dev.files.len() as u32,
            dev.disabled.len() as u32,
        )
    };
    let mut out = Vec::new();
    let mut put = |kind: u16, payload: &[u8]| {
        out.extend_from_slice(&(4 + payload.len() as u16).to_ne_bytes());
        out.extend_from_slice(&kind.to_ne_bytes());
        out.extend_from_slice(payload);
        out.resize(out.len().next_multiple_of(4), 0);
    };
    put(TYPE, &[(flags & TUN_TYPE_MASK) as u8]);
    if owner != INVALID_ID {
        put(OWNER, &owner.to_ne_bytes());
    }
    if group != INVALID_ID {
        put(GROUP, &group.to_ne_bytes());
    }
    let multi_queue = flags & IFF_MULTI_QUEUE != 0;
    put(PI, &[u8::from(flags & IFF_NO_PI == 0)]);
    put(VNET_HDR, &[u8::from(flags & IFF_VNET_HDR != 0)]);
    put(PERSIST, &[u8::from(flags & IFF_PERSIST != 0)]);
    put(MULTI_QUEUE, &[u8::from(multi_queue)]);
    if multi_queue {
        put(NUM_QUEUES, &queues.to_ne_bytes());
        put(NUM_DISABLED_QUEUES, &disabled.to_ne_bytes());
    }
    Some(out)
}

/// `tun_link_ops`: a link message tells what the device is, and one can delete
/// it, but not make it.
pub static TUN_LINK_OPS: RtnlLinkOps = RtnlLinkOps {
    kind: DRV_NAME,
    validate: tun_validate,
    newlink: tun_newlink,
    changelink: None,
    dellink: Some(tun_dellink),
    owns: is_tun,
    fill_info: tun_fill_info,
    get_iflink: |_| None,
    get_link_net: |_| None,
};

/// `tun_ethtool_ops` of the device with this cookie.
#[derive(Debug)]
struct TunControl(u64);

/// Give the new device `name` its [`TunControl`].
pub(super) fn set_control(name: &str, cookie: u64) {
    let control: narf_lib::tcb_arena::TcbArc<dyn iface::DeviceControl> =
        narf_lib::tcb_arena::TcbArc::new(TunControl(cookie));
    let _ = iface::set_device_control(name, control);
}

impl TunControl {
    fn with<T>(&self, get: impl FnOnce(&mut TunDev) -> T) -> nic::Result<T> {
        let mut g = DEVS.lock();
        let dev = g.iter_mut().find(|dev| dev.cookie == self.0);
        Ok(get(dev.ok_or(ENODEV)?))
    }
}

impl iface::DeviceControl for TunControl {
    /// There is no hardware behind the address, the MTU and the receive mode.
    fn configure(&self, _: &iface::DeviceConfig) -> Result<(), i32> {
        Ok(())
    }

    fn nic(&self) -> Option<&dyn nic::NicControl> {
        Some(self)
    }
}

impl nic::NicControl for TunControl {
    fn msglevel(&self) -> nic::Result<u32> {
        self.with(|dev| dev.msg_enable)
    }

    fn set_msglevel(&self, value: u32) -> nic::Result<()> {
        self.with(|dev| dev.msg_enable = value)
    }

    fn channels(&self) -> nic::Result<nic::Channels> {
        self.with(|dev| nic::Channels {
            max_combined: match dev.flags & IFF_MULTI_QUEUE {
                0 => 1,
                _ => MAX_TAP_QUEUES as u32,
            },
            combined_count: dev.files.len() as u32,
            ..nic::Channels::default()
        })
    }

    fn set_channels(&self, _: nic::Channels) -> nic::Result<()> {
        Err(EOPNOTSUPP)
    }

    fn coalesce_supported(&self) -> Option<u32> {
        Some(nic::ETHTOOL_COALESCE_RX_MAX_FRAMES)
    }

    fn coalesce(&self) -> nic::Result<nic::Coalesce> {
        self.with(|dev| nic::Coalesce {
            rx_max_frames: dev.rx_batched,
            ..nic::Coalesce::default()
        })
    }

    /// `tun->rx_batched` counts only for a writer that says that more follows,
    /// which `write` cannot.
    fn set_coalesce(&self, coalesce: nic::Coalesce) -> nic::Result<()> {
        self.with(|dev| dev.rx_batched = coalesce.rx_max_frames.min(NAPI_POLL_WEIGHT))
    }

    /// `tun_get_link_ksettings`: what was set last, and nothing depends on it.
    fn link_ksettings(&self) -> nic::Result<nic::LinkKsettings> {
        self.with(|dev| nic::LinkKsettings {
            supported: dev.ksettings.supported,
            advertising: dev.ksettings.advertising,
            lp_advertising: dev.ksettings.lp_advertising,
            port: dev.ksettings.port,
            autoneg: dev.ksettings.autoneg != nic::AUTONEG_DISABLE,
            speed_mbps: Some(dev.ksettings.speed).filter(|speed| *speed != u32::MAX),
            full_duplex: match dev.ksettings.duplex {
                nic::DUPLEX_HALF => Some(false),
                nic::DUPLEX_FULL => Some(true),
                _ => None,
            },
            lanes: dev.ksettings.lanes,
        })
    }

    fn set_link_ksettings(&self, settings: &nic::LinkKsettingsSet) -> nic::Result<()> {
        self.with(|dev| dev.ksettings = *settings)
    }
}

/// `tun_default_link_ksettings`.
pub(super) fn default_link_ksettings() -> nic::LinkKsettingsSet {
    nic::LinkKsettingsSet {
        speed: SPEED_MBPS,
        duplex: nic::DUPLEX_FULL,
        port: nic::PORT_TP,
        autoneg: nic::AUTONEG_DISABLE,
        ..nic::LinkKsettingsSet::default()
    }
}
