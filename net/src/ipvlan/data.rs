// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The ipvlan devices of one lower device (`struct ipvl_port`).

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};

use narf_lib::sync::IrqSafeSpinLock;

use super::{by_id, IPVLAN_MODE_L3};
use crate::iface::{self, DevUid, NetIfaceSnapshot, RxHandlerResult, TxSkbInfo};

/// `struct ipvl_dev`.
#[derive(Debug)]
pub(super) struct Slave {
    /// The cookie of the device's transmit hook.
    pub(super) id: u64,
    pub(super) name: Arc<str>,
    /// `dev->dev_id`: tells devices with one address apart.
    pub(super) dev_id: u32,
}

/// What changes in a [`Port`].
#[derive(Debug)]
pub(super) struct PortState {
    pub(super) mode: u16,
    pub(super) flags: u16,
    dev_id_start: u32,
    /// `ipvlans`, in the order of their creation.
    pub(super) slaves: Vec<Slave>,
}

impl PortState {
    /// `ida_alloc_range` from `dev_id_start`, which goes round.
    pub(super) fn next_dev_id(&mut self) -> Option<u32> {
        const END: u32 = 0xfffe;
        let start = self.dev_id_start;
        let used = |id: &u32| self.slaves.iter().any(|slave| slave.dev_id == *id);
        let id = (start..END).chain(1..start).find(|id| !used(id))?;
        self.dev_id_start = if id + 1 == END { 1 } else { id + 1 };
        Some(id)
    }
}

/// `struct ipvl_port`: a lower device with ipvlan devices.
#[derive(Debug)]
pub(super) struct Port {
    pub(super) dev: DevUid,
    /// The kernel's own name of the lower device.
    pub(super) dev_name: String,
    pub(super) state: IrqSafeSpinLock<PortState>,
}

static PORTS: IrqSafeSpinLock<BTreeMap<DevUid, Arc<Port>>> = IrqSafeSpinLock::new(BTreeMap::new());
static NR_PORTS: AtomicUsize = AtomicUsize::new(0);

/// `ipvlan_port_get_rcu`.
pub(super) fn port_of(dev: DevUid) -> Option<Arc<Port>> {
    if NR_PORTS.load(Ordering::Acquire) == 0 {
        return None;
    }
    PORTS.lock().get(&dev).cloned()
}

/// `ipvlan_port_create`: `EINVAL` for a device that is not an Ethernet one,
/// `EBUSY` for one with another `rx_handler`.
pub(super) fn port_create(lower: &NetIfaceSnapshot) -> Result<Arc<Port>, i32> {
    if lower.hatype() != crate::raw_sock::ARPHRD_ETHER {
        return Err(super::EINVAL);
    }
    iface::netdev_rx_handler_register(&lower.name, ipvlan_handle_frame)?;
    let port = Arc::new(Port {
        dev: lower.uid,
        dev_name: lower.name.clone(),
        state: IrqSafeSpinLock::new(PortState {
            mode: IPVLAN_MODE_L3,
            flags: 0,
            dev_id_start: 1,
            slaves: Vec::new(),
        }),
    });
    let mut ports = PORTS.lock();
    ports.insert(lower.uid, port.clone());
    NR_PORTS.store(ports.len(), Ordering::Release);
    Ok(port)
}

/// `ipvlan_port_destroy`, once the last ipvlan device of `port` is gone.
pub(super) fn port_destroy(port: &Port) {
    {
        let mut ports = PORTS.lock();
        if ports.remove(&port.dev).is_none() {
            return;
        }
        NR_PORTS.store(ports.len(), Ordering::Release);
    }
    iface::netdev_rx_handler_unregister(&port.dev_name);
}

impl Port {
    pub(super) fn mode(&self) -> (u16, u16) {
        let state = self.state.lock();
        (state.mode, state.flags)
    }

    /// The kernel's own names of the devices.
    pub(super) fn names(&self) -> Vec<Arc<str>> {
        let state = self.state.lock();
        state.slaves.iter().map(|s| s.name.clone()).collect()
    }
}

/// The lower device's `rx_handler`.
fn ipvlan_handle_frame(
    _: &NetIfaceSnapshot,
    _: &mut [u8],
    _: &crate::RxMeta,
    _: Option<u16>,
) -> RxHandlerResult {
    RxHandlerResult::Pass(None)
}

/// `ipvlan_start_xmit` of the device with the cookie `id`.
pub(super) fn ipvlan_start_xmit(
    id: u64,
    frame: &[u8],
    meta: crate::TxMeta,
    info: TxSkbInfo,
) -> Result<(), ()> {
    let dev = by_id(id).ok_or(())?;
    let lower = iface::lookup_uid(dev.port.dev).ok_or(())?;
    let sent = crate::macvlan::port::xmit_lower(&lower, frame, meta, info);
    match sent {
        Ok(()) => iface::dev_sw_netstats_tx_add(&dev.name, 1, frame.len()),
        Err(()) => iface::note_tx_dropped(&dev.name, 1),
    }
    sent
}
