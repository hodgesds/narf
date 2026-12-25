// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The macvlan devices of one lower device (`struct macvlan_port`,
//! `drivers/net/macvlan.c`). A port's state is behind one short lock.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};

use narf_lib::sync::IrqSafeSpinLock;

use super::filter::RxMode;
use crate::iface::{self, DevUid, NetIfaceSnapshot, RxHandlerResult};

pub(crate) type Mac = [u8; 6];

/// `struct macvlan_dev`.
#[derive(Debug)]
pub(super) struct Vlan {
    /// The cookie of the device's transmit hook.
    pub(super) id: u64,
    pub(super) name: Arc<str>,
    pub(super) mode: u32,
    pub(super) flags: u16,
    /// `IFF_UP`: the device is in [`PortState::by_addr`].
    pub(super) up: bool,
    /// `dev->dev_addr`.
    pub(super) mac: Mac,
    /// What the lower device has from this one.
    pub(super) held: RxMode,
}

/// What changes in a [`Port`].
#[derive(Debug)]
pub(super) struct PortState {
    /// `MACVLAN_F_PASSTHRU`.
    pub(super) passthru: bool,
    /// `MACVLAN_F_ADDRCHANGE`: the macvlan device is changing the lower
    /// device's address.
    pub(super) addr_change: bool,
    /// The lower device's own address, which a passthru device gives back.
    pub(super) perm_addr: Mac,
    /// `vlans`, in the order of their creation.
    pub(super) vlans: Vec<Vlan>,
    /// `vlan_hash`: the running devices, by address.
    pub(super) by_addr: BTreeMap<Mac, u64>,
}

impl PortState {
    pub(super) fn vlan(&self, id: u64) -> Option<&Vlan> {
        self.vlans.iter().find(|vlan| vlan.id == id)
    }

    pub(super) fn vlan_mut(&mut self, id: u64) -> Option<&mut Vlan> {
        self.vlans.iter_mut().find(|vlan| vlan.id == id)
    }

    /// `macvlan_addr_busy`: the lower device, whose address is `lower`, or a
    /// running macvlan device has `addr`.
    pub(super) fn addr_busy(&self, lower: Mac, addr: &Mac) -> bool {
        (!self.passthru && !self.addr_change && lower == *addr) || self.by_addr.contains_key(addr)
    }
}

/// `struct macvlan_port`: a lower device with macvlan devices.
#[derive(Debug)]
pub(super) struct Port {
    pub(super) dev: DevUid,
    /// The kernel's own name of the lower device.
    pub(super) dev_name: String,
    pub(super) state: IrqSafeSpinLock<PortState>,
}

static PORTS: IrqSafeSpinLock<BTreeMap<DevUid, Arc<Port>>> = IrqSafeSpinLock::new(BTreeMap::new());
static NR_PORTS: AtomicUsize = AtomicUsize::new(0);

/// `macvlan_port_get_rcu`.
pub(super) fn port_of(dev: DevUid) -> Option<Arc<Port>> {
    if NR_PORTS.load(Ordering::Acquire) == 0 {
        return None;
    }
    PORTS.lock().get(&dev).cloned()
}

/// `macvlan_port_create`: `EINVAL` for a device that is not an Ethernet one,
/// `EBUSY` for one with another `rx_handler`.
pub(super) fn port_create(lower: &NetIfaceSnapshot) -> Result<Arc<Port>, i32> {
    if lower.hatype() != crate::raw_sock::ARPHRD_ETHER {
        return Err(super::EINVAL);
    }
    // `netdev_is_rx_handler_busy`.
    if iface::netdev_rx_handler(&lower.name).is_some() {
        return Err(super::EBUSY);
    }
    let port = Arc::new(Port {
        dev: lower.uid,
        dev_name: lower.name.clone(),
        state: IrqSafeSpinLock::new(PortState {
            passthru: false,
            addr_change: false,
            perm_addr: lower.mac,
            vlans: Vec::new(),
            by_addr: BTreeMap::new(),
        }),
    });
    iface::netdev_rx_handler_register(&lower.name, macvlan_handle_frame)?;
    let mut ports = PORTS.lock();
    ports.insert(lower.uid, port.clone());
    NR_PORTS.store(ports.len(), Ordering::Release);
    Ok(port)
}

/// `macvlan_port_destroy`, once the last macvlan device of `port` is gone. "If
/// the lower device address has been changed by passthru macvlan, put it back."
pub(super) fn port_destroy(port: &Port) {
    {
        let mut ports = PORTS.lock();
        if ports.remove(&port.dev).is_none() {
            return;
        }
        NR_PORTS.store(ports.len(), Ordering::Release);
    }
    iface::netdev_rx_handler_unregister(&port.dev_name);
    let perm_addr = {
        let state = port.state.lock();
        state.passthru.then_some(state.perm_addr)
    };
    if let Some(addr) = perm_addr {
        if iface::lookup_uid(port.dev).is_some_and(|lower| lower.mac != addr) {
            let _ = iface::try_set_mac(&port.dev_name, addr);
        }
    }
}

/// The lower device's `rx_handler`.
fn macvlan_handle_frame(
    _: &NetIfaceSnapshot,
    _: &mut [u8],
    _: &crate::RxMeta,
    _: Option<u16>,
) -> RxHandlerResult {
    RxHandlerResult::Pass(None)
}

/// `macvlan_start_xmit` of the device with the cookie `id`.
pub(super) fn macvlan_start_xmit(
    id: u64,
    frame: &[u8],
    meta: crate::TxMeta,
    info: iface::TxSkbInfo,
) -> Result<(), ()> {
    let port = super::port_of_id(id).ok_or(())?;
    let name = {
        let state = port.state.lock();
        state.vlan(id).map(|vlan| vlan.name.clone())
    };
    let name = name.ok_or(())?;
    let lower = iface::lookup_uid(port.dev).ok_or(())?;
    let sent = lower.xmit_meta_info(frame, meta, info);
    match sent {
        Ok(()) => iface::dev_sw_netstats_tx_add(&name, 1, frame.len()),
        Err(()) => iface::note_tx_dropped(&name, 1),
    }
    sent
}
