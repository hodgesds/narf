// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Generation-bound raw monitor ingress. Neither the token nor this registry
//! changes userspace authority: mode controls require delegated interface
//! administration; packet socket creation requires the existing raw grant.
use super::*;
use core::sync::atomic::{AtomicBool, AtomicU64};
pub(super) static HAS_MONITOR: AtomicBool = AtomicBool::new(false);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LinkLayer {
    #[default]
    Ethernet,
    Ieee80211Radiotap,
    /// CAN bus (`ARPHRD_CAN`): no Ethernet header, frames are
    /// `can_frame`/`canfd_frame` on the PF_CAN surface only.
    Can,
}

/// Serializes capture publication with mode/down/removal/namespace changes.
/// Never held across a driver callback, an await, or ordinary Ethernet RX.
pub(super) static PUBLISH: IrqSafeSpinLock<()> = IrqSafeSpinLock::new(());
static EPOCH: AtomicU64 = AtomicU64::new(1);

pub(super) fn next_epoch() -> Option<u64> {
    EPOCH
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |old| {
            old.checked_add(1)
        })
        .ok()
}

/// A retained driver's capture generation, not a capability grant. Fields
/// are private so an old owner cannot retarget a new interface or namespace.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MonitorRxToken {
    ifindex: u32,
    net_ns_id: u64,
    registration_epoch: u64,
    ownership_epoch: u64,
    mac: [u8; 6],
    epoch: u64,
}

/// A retained driver's radiotap injection entry: `(cookie, radiotap+MPDU)`,
/// the frame mac80211 hands `ieee80211_monitor_start_xmit`. The driver
/// parses the radiotap header and applies its own emission policy.
pub type MonitorTxFn = fn(u64, &[u8]) -> Result<(), ()>;

/// The injection hook bound to one capture generation.
#[derive(Clone, Copy, Debug)]
pub(super) struct MonitorTx {
    epoch: u64,
    cookie: u64,
    send: MonitorTxFn,
}

/// Accept radiotap transmit while `token`'s capture generation is current.
/// Any retirement of that generation (DOWN, mode, MAC, namespace, rebind,
/// `end_monitor_rx`) also retires the hook: a new generation starts with
/// none.
pub fn enable_monitor_tx(token: MonitorRxToken, cookie: u64, send: MonitorTxFn) -> bool {
    let _publish = PUBLISH.lock();
    let mut interfaces = IFACES.lock();
    let Some(entry) = interfaces.as_mut().and_then(|all| {
        all.iter_mut()
            .find(|e| current(e, token) && e.link_up && e.carrier)
    }) else {
        return false;
    };
    entry.monitor_tx = Some(MonitorTx {
        epoch: token.epoch,
        cookie,
        send,
    });
    true
}

/// `ieee80211_monitor_start_xmit` at the netdev boundary: a version-0
/// radiotap header whose length fits the frame
/// (`ieee80211_validate_radiotap_len`), the outgoing packet taps
/// (`dev_queue_xmit_nit`, unless `PACKET_QDISC_BYPASS`), then the current
/// generation's hook. Without one the frame is dropped (`NET_XMIT_DROP`).
/// No lock is held across the driver call.
pub(super) fn xmit(
    dev: &NetIfaceSnapshot,
    frame: &[u8],
    protocol: u16,
    origin: Option<&crate::raw_sock::PacketSock>,
    taps: bool,
) -> Result<(), ()> {
    if frame.len() < 8 || frame[0] != 0 {
        return Err(());
    }
    if usize::from(u16::from_le_bytes([frame[2], frame[3]])) > frame.len() {
        return Err(());
    }
    let hook = {
        let interfaces = IFACES.lock();
        let entry = interfaces
            .as_ref()
            .and_then(|all| {
                all.iter().find(|e| {
                    e.ifindex == dev.ifindex
                        && e.net_ns_id == dev.net_ns_id
                        && e.registration_epoch == dev.registration_epoch
                        && e.ownership_epoch == dev.ownership_epoch
                })
            })
            .ok_or(())?;
        if !entry.link_up
            || !entry.carrier
            || entry.link_layer != LinkLayer::Ieee80211Radiotap
            || entry.monitor_epoch == 0
        {
            return Err(());
        }
        entry
            .monitor_tx
            .filter(|tx| tx.epoch == entry.monitor_epoch)
            .ok_or(())?
    };
    if taps {
        crate::raw_sock::dev_queue_xmit_nit(dev, frame, protocol, origin);
    }
    let result = (hook.send)(hook.cookie, frame);
    record_tx_result_dev(dev, frame.len(), result.is_ok());
    result
}

/// Switch a down, carrier-free interface's link representation. The caller
/// owns live interface-control authority. A real change invalidates bound
/// packet hooks, requiring an explicit bind for the new representation.
pub fn set_link_layer(name: &str, layer: LinkLayer) -> Result<(), ()> {
    let _publish = PUBLISH.lock();
    let mut interfaces = IFACES.lock();
    let entry = interfaces
        .as_mut()
        .and_then(|all| all.iter_mut().find(|e| e.name == name))
        .ok_or(())?;
    if entry.link_up || entry.carrier || entry.name == "lo" {
        return Err(());
    }
    if entry.link_layer == layer {
        return Ok(());
    }
    let old = snapshot(entry);
    let generation = next_epoch().ok_or(())?;
    let native = entry.retire_native();
    entry.link_layer = layer;
    entry.packet_generation = generation;
    if layer == LinkLayer::Ieee80211Radiotap {
        HAS_MONITOR.store(true, Ordering::Release);
    }
    entry.monitor_epoch = 0;
    drop(interfaces);
    drop(_publish);
    native.notify();
    crate::raw_sock::netdev_event(
        old.net_ns_id,
        old.ifindex,
        crate::raw_sock::NetdevEvent::Unregister,
    );
    Ok(())
}

pub(super) fn carrier(entry: &mut NetIfaceEntry, up: bool) {
    if entry.carrier != up {
        entry.carrier = up;
        entry.carrier_changes = entry.carrier_changes.saturating_add(1);
        if up {
            entry.carrier_up_count = entry.carrier_up_count.saturating_add(1);
        } else {
            entry.carrier_down_count = entry.carrier_down_count.saturating_add(1);
        }
    }
}

pub(super) fn invalidate(old: &NetIfaceSnapshot) {
    if old.link_layer == LinkLayer::Ieee80211Radiotap {
        crate::raw_sock::netdev_unregister_moved(old.net_ns_id, old.ifindex, old);
    }
}

/// Begin only after the driver's native sniffer/configuration receipts. An
/// admin-UP monitor receives a unique epoch even across an ifindex rebind.
pub fn begin_monitor_rx(expected: &NetIfaceSnapshot) -> Option<MonitorRxToken> {
    let _publish = PUBLISH.lock();
    let mut interfaces = IFACES.lock();
    let entry = interfaces.as_mut()?.iter_mut().find(|entry| {
        entry.name == expected.name
            && entry.ifindex == expected.ifindex
            && entry.net_ns_id == expected.net_ns_id
            && expected.registration_epoch != 0
            && entry.registration_epoch == expected.registration_epoch
            && expected.ownership_epoch != 0
            && entry.ownership_epoch == expected.ownership_epoch
            && entry.mac == expected.mac
            && entry.packet_generation == expected.packet_generation
    })?;
    if !entry.link_up
        || entry.link_layer != LinkLayer::Ieee80211Radiotap
        || entry.monitor_epoch != 0
    {
        return None;
    }
    let epoch = next_epoch()?;
    entry.monitor_epoch = epoch;
    carrier(entry, true);
    Some(MonitorRxToken {
        ifindex: entry.ifindex,
        net_ns_id: entry.net_ns_id,
        registration_epoch: entry.registration_epoch,
        ownership_epoch: entry.ownership_epoch,
        mac: entry.mac,
        epoch,
    })
}

pub fn monitor_rx_current(token: MonitorRxToken) -> bool {
    let _publish = PUBLISH.lock();
    IFACES.lock().as_ref().is_some_and(|all| {
        all.iter()
            .any(|entry| current(entry, token) && entry.link_up && entry.carrier)
    })
}

pub fn end_monitor_rx(token: MonitorRxToken) -> bool {
    let _publish = PUBLISH.lock();
    let mut interfaces = IFACES.lock();
    let Some(entry) = interfaces
        .as_mut()
        .and_then(|all| all.iter_mut().find(|e| current(e, token)))
    else {
        return false;
    };
    entry.monitor_epoch = 0;
    entry.packet_generation = next_epoch().unwrap_or(u64::MAX);
    carrier(entry, false);
    let old = snapshot(entry);
    drop(interfaces);
    invalidate(&old);
    true
}

fn current(entry: &NetIfaceEntry, token: MonitorRxToken) -> bool {
    entry.ifindex == token.ifindex
        && entry.net_ns_id == token.net_ns_id
        && entry.registration_epoch == token.registration_epoch
        && entry.ownership_epoch == token.ownership_epoch
        && entry.mac == token.mac
        && entry.monitor_epoch == token.epoch
        && entry.link_layer == LinkLayer::Ieee80211Radiotap
}

/// Publish a validated radiotap+MPDU buffer only to AF_PACKET. No Ethernet,
/// IP, XDP, or interface frame-ring callback is invoked. The publication
/// lock makes mode/down/removal atomic with hook delivery.
pub fn on_monitor_frame_from(token: MonitorRxToken, frame: &[u8]) -> bool {
    let _stack = crate::crossing::into_stack();
    // Radiotap version, extent and at least a frame-control word. Native
    // adapters own richer metadata/802.11 validation before reaching here.
    if frame.len() < 10 || frame[0] != 0 {
        return false;
    }
    let header = usize::from(u16::from_le_bytes([frame[2], frame[3]]));
    if header < 8 || header.checked_add(2).is_none_or(|end| end > frame.len()) {
        return false;
    }
    let _publish = PUBLISH.lock();
    let dev = {
        let mut interfaces = IFACES.lock();
        let Some(entry) = interfaces.as_mut().and_then(|all| {
            all.iter_mut()
                .find(|e| current(e, token) && e.link_up && e.carrier)
        }) else {
            return false;
        };
        entry.stats.rx_packets = entry.stats.rx_packets.saturating_add(1);
        entry.stats.rx_bytes = entry.stats.rx_bytes.saturating_add(frame.len() as u64);
        snapshot(entry)
    };
    crate::raw_sock::monitor_receive(&dev, frame);
    true
}
