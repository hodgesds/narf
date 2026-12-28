// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What a macvlan device asks of its lower device, and its address:
//! `macvlan_open`, `macvlan_stop`, `macvlan_set_mac_lists`,
//! `macvlan_change_rx_flags`, `macvlan_set_mac_address` and
//! `macvlan_change_mtu` (`drivers/net/macvlan.c`), and the ethtool and VLAN
//! operations that go to the lower device.
//!
//! All of it runs with [`rtnl_lock`] held. The receive mode of a device can
//! change where nothing may wait for that lock; then it is passed on later
//! ([`crate::rx_mode`]).

use alloc::vec::Vec;
use narf_lib::tcb_arena::{TcbArc, TcbVec};

use super::port::{Mac, Port};
use super::{port_of_id, EADDRINUSE, EADDRNOTAVAIL, EBUSY, EINVAL, ENODEV, MACVLAN_FLAG_NOPROMISC};
use crate::iface::{self, DevUid, NetIfaceSnapshot};
use crate::rtnl::{rtnl_is_held, rtnl_lock, rtnl_trylock};
use crate::rx_mode::{self, note_result, retry_busy};

const ENOENT: i32 = 2;
const EOPNOTSUPP: i32 = 95;

/// `mc_filter`: the multicast and broadcast addresses that are received. It
/// lists them; Linux keeps a hash of 256 bits, which lets a few others through.
#[derive(Clone, Debug, Default)]
pub(crate) struct McFilter {
    /// `IFF_PROMISC` or `IFF_ALLMULTI`.
    all: bool,
    /// Every group of IPv4 and IPv6: the lists of a device lack those that its
    /// sockets joined ([`iface::STACK_REGISTERS_MC_GROUPS`]). The IP stack drops
    /// what is for a group that it did not join.
    ip_groups: bool,
    /// In order.
    groups: TcbVec<Mac>,
}

impl McFilter {
    /// `macvlan_compute_filter` for a device with these flags and groups.
    fn compute(all: bool, groups: impl Iterator<Item = Mac>) -> Self {
        let mut groups: TcbVec<Mac> = groups.chain(core::iter::once([0xff; 6])).collect();
        groups.sort_unstable();
        Self {
            all,
            ip_groups: false,
            groups,
        }
    }

    pub(crate) fn contains(&self, addr: &Mac) -> bool {
        self.all
            || (self.ip_groups && matches!(addr, [0x01, 0x00, 0x5e, ..] | [0x33, 0x33, ..]))
            || self.groups.binary_search(addr).is_ok()
    }
}

/// The references a macvlan or ipvlan device holds on its lower device.
#[derive(Clone, Debug, Default)]
pub(crate) struct RxMode {
    /// The device's own address, on the list of unicast addresses.
    mac: Option<Mac>,
    promisc: bool,
    allmulti: bool,
    /// The addresses of the device's lists, in order, and whether it is the
    /// unicast one.
    addrs: TcbVec<(Mac, bool)>,
}

impl PartialEq for RxMode {
    fn eq(&self, other: &Self) -> bool {
        self.mac == other.mac
            && self.promisc == other.promisc
            && self.allmulti == other.allmulti
            && self.addrs.as_slice() == other.addrs.as_slice()
    }
}

impl RxMode {
    /// The lists and `IFF_ALLMULTI` of a device with the mode `own`, without an
    /// address of its own.
    pub(crate) fn lists(own: &OwnMode) -> Self {
        Self {
            mac: None,
            promisc: false,
            allmulti: own.allmulti,
            addrs: own.addrs.clone(),
        }
    }

    /// Make these references on the lower device `dev` those of `want`. Every
    /// step that works counts, whatever became of the others.
    pub(crate) fn become_mode(&mut self, dev: DevUid, want: &Self, wait: bool) -> Result<(), i32> {
        let mut result = Ok(());
        if let Some(lower) = iface::lookup_uid(dev) {
            let (ns, index) = (lower.net_ns_id, lower.ifindex);
            if self.mac != want.mac {
                let added = want.mac.map_or(Ok(()), |mac| {
                    step(wait, || iface::dev_hw_addr_add(ns, index, mac, true))
                });
                if added.is_ok() {
                    if let Some(mac) = self.mac {
                        let _ = step(true, || iface::dev_hw_addr_del(ns, index, mac, true));
                    }
                    self.mac = want.mac;
                }
                note_result(&mut result, added);
            }
            let sign = |on: bool| if on { 1 } else { -1 };
            if self.allmulti != want.allmulti {
                let inc = sign(want.allmulti);
                let changed = step(wait, || iface::dev_set_allmulti(ns, index, inc));
                if changed.is_ok() {
                    self.allmulti = want.allmulti;
                }
                note_result(&mut result, changed);
            }
            if self.promisc != want.promisc {
                let inc = sign(want.promisc);
                let changed = step(wait, || iface::dev_set_promiscuity(ns, index, inc));
                if changed.is_ok() {
                    self.promisc = want.promisc;
                }
                note_result(&mut result, changed);
            }
            // `dev_uc_sync`, `dev_mc_sync`.
            self.addrs.retain(|addr| {
                if want.addrs.binary_search(addr).is_ok() {
                    return true;
                }
                let gone = step(wait, || iface::dev_hw_addr_del(ns, index, addr.0, addr.1));
                note_result(&mut result, gone);
                gone.is_err()
            });
            let mut new = want.addrs.clone();
            new.retain(|addr| {
                if self.addrs.binary_search(addr).is_ok() {
                    return false;
                }
                let added = step(wait, || iface::dev_hw_addr_add(ns, index, addr.0, addr.1));
                note_result(&mut result, added);
                added.is_ok()
            });
            self.addrs.append(&mut new);
            self.addrs.sort_unstable();
        } else {
            // The lower device is gone, and its lists with it.
            *self = Self::default();
        }
        result
    }
}

/// The receive mode of a macvlan or ipvlan device itself.
#[derive(Debug)]
pub(crate) struct OwnMode {
    promisc: bool,
    allmulti: bool,
    /// In order.
    addrs: TcbVec<(Mac, bool)>,
}

/// The addresses of `list` in order, and whether it is the unicast one.
fn in_order(list: &[iface::HwAddr]) -> Vec<(Mac, bool)> {
    let mut addrs: Vec<_> = list.iter().map(|a| (a.addr, a.unicast)).collect();
    addrs.sort_unstable();
    addrs
}

impl OwnMode {
    pub(crate) fn of(dev: &NetIfaceSnapshot) -> Self {
        Self {
            promisc: dev.promisc,
            allmulti: dev.allmulti,
            addrs: in_order(&iface::dev_hw_addrs(dev.net_ns_id, dev.ifindex))
                .into_iter()
                .collect(),
        }
    }

    /// The one that `config` gives a device.
    pub(crate) fn configured(config: &iface::DeviceConfig) -> Self {
        Self {
            promisc: config.promiscuous,
            allmulti: config.all_multicast,
            addrs: in_order(&config.addresses).into_iter().collect(),
        }
    }

    /// What a device with this mode receives.
    pub(crate) fn filter(&self) -> McFilter {
        McFilter {
            ip_groups: !iface::STACK_REGISTERS_MC_GROUPS,
            ..McFilter::compute(self.promisc || self.allmulti, groups(&self.addrs))
        }
    }
}

/// The multicast addresses among `addrs`.
fn groups(addrs: &[(Mac, bool)]) -> impl Iterator<Item = Mac> + '_ {
    let multicast = addrs.iter().filter(|(_, unicast)| !unicast);
    multicast.map(|(addr, _)| *addr)
}

/// One change of a lower device; with `wait`, again for as long as the device is
/// in the middle of another one. `ndo_set_rx_mode` returns nothing, so a driver
/// without such a hook, and an address that the lists lost, are no failure.
fn step(wait: bool, mut change: impl FnMut() -> Result<(), i32>) -> Result<(), i32> {
    let result = if wait { retry_busy(change) } else { change() };
    match result {
        Err(EOPNOTSUPP | ENOENT) => Ok(()),
        result => result,
    }
}

impl Port {
    /// `macvlan_recompute_bc_filter`, for a lower device with the mode `lower`:
    /// the groups that more than `bc_cutoff` devices joined. Frames that arrive
    /// wait for the lock of the state, so it covers no more than a copy of the
    /// lists; `rtnl_lock` keeps them as they are until the filter is stored.
    fn bc_filter(&self, lower: &OwnMode) -> McFilter {
        let (cutoff, running, mut joined) = {
            let state = self.state.lock();
            let mut joined = Vec::new();
            for vlan in &state.vlans {
                joined.extend(groups(&vlan.held.addrs));
            }
            let running = state.vlans.iter().filter(|vlan| vlan.up).count();
            (state.bc_cutoff, running, joined)
        };
        let Ok(cutoff) = usize::try_from(cutoff) else {
            return McFilter::default();
        };
        joined.sort_unstable();
        let many = joined.chunk_by(|a, b| a == b);
        let many = many.filter(|same| same.len() > cutoff).map(|same| same[0]);
        McFilter {
            // Any of them may have joined one that the lists lack.
            ip_groups: !iface::STACK_REGISTERS_MC_GROUPS && running > cutoff,
            ..McFilter::compute(lower.promisc || lower.allmulti, many)
        }
    }

    /// `update_port_bc_cutoff`.
    pub(super) fn set_bc_cutoff(&self, cutoff: i32) {
        if core::mem::replace(&mut self.state.lock().bc_cutoff, cutoff) == cutoff {
            return;
        }
        if let Some(lower) = iface::lookup_uid(self.dev) {
            let filter = self.bc_filter(&OwnMode::of(&lower));
            self.state.lock().bc_filter = filter;
        }
    }

    /// What the lower device has from macvlan device `id`, if that is still one
    /// of this port.
    fn held(&self, id: u64) -> Option<RxMode> {
        self.state.lock().vlan(id).map(|vlan| vlan.held.clone())
    }

    /// Make what the lower device has from macvlan device `id` what `want` says.
    fn hold(&self, id: u64, want: &RxMode, wait: bool) -> Result<(), i32> {
        let mut held = self.held(id).ok_or(ENODEV)?;
        if held == *want {
            return Ok(());
        }
        let result = held.become_mode(self.dev, want, wait);
        if let Some(vlan) = self.state.lock().vlan_mut(id) {
            vlan.held = held;
        }
        result
    }

    /// What macvlan device `id` asks of the lower device while it runs with the
    /// mode `own`: a passthru one nothing but its groups and, unless it has
    /// `MACVLAN_FLAG_NOPROMISC`, promiscuous mode.
    fn wanted(&self, id: u64, own: &OwnMode) -> Option<RxMode> {
        let addrs = own.addrs.clone();
        let state = self.state.lock();
        let vlan = state.vlan(id)?;
        Some(RxMode {
            mac: (!state.passthru).then_some(vlan.mac),
            promisc: if state.passthru {
                vlan.flags & MACVLAN_FLAG_NOPROMISC == 0
            } else {
                own.promisc
            },
            allmulti: own.allmulti,
            addrs,
        })
    }

    /// `macvlan_change_rx_flags` and `macvlan_set_mac_lists` of running device
    /// `id`, whose mode is now `own`.
    fn set_rx_mode(&self, id: u64, own: &OwnMode) -> Result<(), i32> {
        let want = self.wanted(id, own).ok_or(ENODEV)?;
        let result = self.hold(id, &want, false);
        let filter = own.filter();
        let port_filters = iface::lookup_uid(self.dev).map(|lower| {
            let lower = OwnMode::of(&lower);
            // "This is slightly inaccurate as we're including the subscription
            // list of vlan->lowerdev too."
            (lower.filter(), self.bc_filter(&lower))
        });
        let mut state = self.state.lock();
        if let Some((mc_filter, bc_filter)) = port_filters {
            state.mc_filter = mc_filter;
            state.bc_filter = bc_filter;
        }
        if let Some(vlan) = state.vlan_mut(id) {
            vlan.mc_filter = filter;
        }
        result
    }
}

/// [`Port::set_rx_mode`], and again later if the lower device is busy.
fn sync_rx_mode(port: &Port, (id, uid): (u64, DevUid), own: &OwnMode) {
    if port.set_rx_mode(id, own) == Err(EBUSY) {
        rx_mode::defer_busy(uid);
    }
}

/// `ndo_open` / `ndo_stop` of a macvlan device.
pub(super) fn macvlan_open_stop(name: &str, up: bool) -> Result<(), i32> {
    let _rtnl = rtnl_lock();
    let Some((id, uid, port)) = super::by_name(name) else {
        return Ok(());
    };
    if up {
        macvlan_open(&port, id, uid)
    } else {
        macvlan_stop(&port, id);
        Ok(())
    }
}

/// `macvlan_open`, and the `dev_set_rx_mode` that follows it.
fn macvlan_open(port: &Port, id: u64, uid: DevUid) -> Result<(), i32> {
    let dev = iface::lookup_uid(uid).ok_or(ENODEV)?;
    let lower = iface::lookup_uid(port.dev).ok_or(ENODEV)?;
    {
        let mut state = port.state.lock();
        if state.vlan(id).ok_or(ENODEV)?.up {
            return Ok(());
        }
        if !state.passthru && state.addr_busy(lower.mac, &dev.mac) {
            return Err(EADDRINUSE);
        }
        if let Some(vlan) = state.vlan_mut(id) {
            vlan.mac = dev.mac;
        }
    }
    let own = OwnMode::of(&dev);
    let mut want = port.wanted(id, &own).ok_or(ENODEV)?;
    want.addrs.clear();
    if let Err(errno) = port.hold(id, &want, true) {
        let _ = port.hold(id, &RxMode::default(), true);
        return Err(errno);
    }
    {
        let mut state = port.state.lock();
        state.by_addr.insert(dev.mac, id);
        if let Some(vlan) = state.vlan_mut(id) {
            vlan.up = true;
        }
    }
    sync_rx_mode(port, (id, uid), &own);
    Ok(())
}

/// `macvlan_stop`.
pub(super) fn macvlan_stop(port: &Port, id: u64) {
    {
        let mut state = port.state.lock();
        if let Some(vlan) = state.vlan_mut(id) {
            vlan.up = false;
        }
        state.by_addr.retain(|_, owner| *owner != id);
    }
    // Nothing remembers these references after this.
    let _ = port.hold(id, &RxMode::default(), true);
}

/// A new `MACVLAN_FLAG_NOPROMISC` for the running passthru device `id`.
pub(super) fn passthru_promisc_changed(port: &Port, id: u64, on: bool) -> Result<(), i32> {
    let mut want = port.held(id).ok_or(ENODEV)?;
    want.promisc = on;
    port.hold(id, &want, true)
}

/// `macvlan_set_mac_address` for the device `id`.
fn macvlan_set_mac_address(port: &Port, id: u64, addr: Mac) -> Result<(), i32> {
    if !super::valid_ether_addr(&addr) {
        return Err(EADDRNOTAVAIL);
    }
    let lower = iface::lookup_uid(port.dev).ok_or(ENODEV)?;
    let passthru = {
        let mut state = port.state.lock();
        if !state.passthru && state.addr_busy(lower.mac, &addr) {
            return Err(EADDRINUSE);
        }
        state.addr_change = state.passthru;
        state.passthru
    };
    if !passthru {
        return macvlan_sync_address(port, id, addr);
    }
    // The NETDEV_CHANGEADDR of the lower device brings the address here
    // ([`lower_address_changed`]).
    let changed = iface::try_set_mac(&port.dev_name, addr);
    port.state.lock().addr_change = false;
    changed
}

/// `macvlan_sync_address`: "Rehash and update the device filters" for the
/// address that the device `id` gets.
fn macvlan_sync_address(port: &Port, id: u64, addr: Mac) -> Result<(), i32> {
    let lower = iface::lookup_uid(port.dev).ok_or(ENODEV)?;
    let (up, passthru) = {
        let state = port.state.lock();
        let up = state.vlan(id).ok_or(ENODEV)?.up;
        if up && state.addr_busy(lower.mac, &addr) {
            return Err(EADDRINUSE);
        }
        (up, state.passthru)
    };
    if up && !passthru {
        let mut want = port.held(id).ok_or(ENODEV)?;
        want.mac = Some(addr);
        port.hold(id, &want, true)?;
    }
    let mut state = port.state.lock();
    if up {
        state.by_addr.retain(|_, owner| *owner != id);
        state.by_addr.insert(addr, id);
    }
    if let Some(vlan) = state.vlan_mut(id) {
        vlan.mac = addr;
    }
    if passthru && !state.addr_change {
        // "we are here due to lower device change. Save the lower-dev address
        // so we can restore it later."
        state.perm_addr = lower.mac;
    }
    state.addr_change = false;
    Ok(())
}

/// NETDEV_CHANGEADDR of the lower device of `port`: a passthru macvlan device
/// has the same address.
pub(super) fn lower_address_changed(port: &Port, addr: Mac) -> Result<(), i32> {
    let _rtnl = rtnl_lock();
    let vlan = {
        let state = port.state.lock();
        let first = state.vlans.first().filter(|_| state.passthru);
        first.map(|vlan| (vlan.id, vlan.name.clone(), vlan.mac))
    };
    let Some((id, name, _)) = vlan.filter(|(_, _, mac)| *mac != addr) else {
        return Ok(());
    };
    macvlan_sync_address(port, id, addr)?;
    let _ = iface::with_features(&name, |entry| entry.mac = addr);
    Ok(())
}

/// The device-control hook of a macvlan device, and what
/// `macvlan_ethtool_ops` and `macvlan_netdev_ops` ask the lower device.
#[derive(Debug)]
pub(super) struct MacvlanControl {
    pub(super) id: u64,
    pub(super) uid: DevUid,
}

impl iface::DeviceControl for MacvlanControl {
    fn nic(&self) -> Option<&dyn crate::nic::NicControl> {
        Some(self)
    }

    fn configures_under_rtnl(&self) -> bool {
        true
    }

    fn unicast_filter(&self) -> bool {
        true
    }

    fn configure(&self, config: &iface::DeviceConfig) -> Result<(), i32> {
        let port = port_of_id(self.id).ok_or(ENODEV)?;
        // The MTU and the address change with rtnl held since before `config`
        // was made; without it this is a receive mode, which does not wait here.
        let setter = rtnl_is_held();
        let Some(_rtnl) = rtnl_trylock() else {
            rx_mode::defer(self.uid, 1);
            return Ok(());
        };
        if setter {
            let dev = iface::lookup_uid(self.uid).ok_or(ENODEV)?;
            // `macvlan_change_mtu`.
            let lower = iface::lookup_uid(port.dev).ok_or(ENODEV)?;
            if config.mtu != dev.mtu {
                super::validate_mtu(config.mtu)?;
                if lower.mtu < config.mtu {
                    return Err(EINVAL);
                }
            }
            if config.mac != dev.mac {
                macvlan_set_mac_address(&port, self.id, config.mac)?;
            }
        }
        let up = port.state.lock().vlan(self.id).is_some_and(|vlan| vlan.up);
        if up {
            let own = OwnMode::configured(config);
            sync_rx_mode(&port, (self.id, self.uid), &own);
        }
        Ok(())
    }
}

impl MacvlanControl {
    /// `ask` about the lower device (`macvlan_dev_real_dev`), by the kernel's own
    /// name of it.
    fn lower<T>(&self, ask: impl FnOnce(&str) -> crate::nic::Result<T>) -> crate::nic::Result<T> {
        let port: TcbArc<Port> = port_of_id(self.id).ok_or(ENODEV)?;
        ask(&port.dev_name)
    }
}

impl crate::nic::NicControl for MacvlanControl {
    /// `macvlan_ethtool_get_link_ksettings`.
    fn link_ksettings(&self) -> crate::nic::Result<crate::nic::LinkKsettings> {
        self.lower(|dev| crate::nic::with_control(dev, |d| d.link_ksettings()))
    }

    /// `macvlan_ethtool_get_ts_info`: the lower device's, or
    /// `ethtool_op_get_ts_info`'s when its driver has none.
    fn timestamp_info(&self) -> (u32, u32, u32) {
        let default = ((1 << 1) | (1 << 3) | (1 << 4), 1, 1);
        self.lower(|dev| crate::nic::with_control(dev, |d| Ok(d.timestamp_info())))
            .unwrap_or(default)
    }

    fn clock_index(&self) -> i32 {
        self.lower(|dev| crate::nic::with_control(dev, |d| Ok(d.clock_index())))
            .unwrap_or(-1)
    }

    /// `macvlan_hwtstamp_get`.
    fn hwtstamp_get(&self) -> crate::nic::Result<crate::nic::HwTstampConfig> {
        self.lower(crate::nic::hwtstamp_get)
    }

    /// `macvlan_hwtstamp_set`: for a device of the initial namespace only.
    fn hwtstamp_set(
        &self,
        config: crate::nic::HwTstampConfig,
    ) -> crate::nic::Result<crate::nic::HwTstampConfig> {
        if iface::lookup_uid(self.uid).is_none_or(|dev| dev.net_ns_id != 0) {
            return Err(EOPNOTSUPP);
        }
        self.lower(|dev| crate::nic::hwtstamp_set(dev, config))
    }

    /// `macvlan_vlan_rx_add_vid`.
    fn vlan_rx_add_vid(&self, proto: u16, vid: u16) -> crate::nic::Result<()> {
        self.lower(|dev| iface::vlan_vid_add(dev, proto, vid))
    }

    /// `macvlan_vlan_rx_kill_vid`.
    fn vlan_rx_kill_vid(&self, proto: u16, vid: u16) -> crate::nic::Result<()> {
        self.lower(|dev| iface::vlan_vid_del(dev, proto, vid))
    }
}
