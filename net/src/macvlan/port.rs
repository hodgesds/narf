// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The macvlan devices of one lower device (`struct macvlan_port`) and the
//! frames that go between them, it and the wire: `macvlan_handle_frame`,
//! `macvlan_broadcast` and `macvlan_queue_xmit` (`drivers/net/macvlan.c`).
//!
//! A port's state is behind one short lock. The devices a frame is for are
//! picked under it and get the frame after it is released.

use crate::tcb_map::TcbMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};
use narf_lib::tcb_arena::TcbArc;
use narf_lib::tcb_arena::{TcbDeque, TcbVec};
use narf_lib::tcb_map::TcbSet;

use narf_lib::sync::IrqSafeSpinLock;

use super::filter::{McFilter, RxMode};
use super::queue::Queued;
use super::{
    MACVLAN_MODE_BRIDGE, MACVLAN_MODE_PASSTHRU, MACVLAN_MODE_PRIVATE, MACVLAN_MODE_SOURCE,
    MACVLAN_MODE_VEPA,
};
use crate::iface::{self, DevUid, NetIfaceSnapshot, RxHandlerResult};
use crate::pkt::ETH_HDR_LEN;
use crate::raw_sock::{
    eth_skb_pkt_type, eth_type_vlan, PACKET_BROADCAST, PACKET_HOST, PACKET_MULTICAST,
};
use crate::rx_core::{eth_proto, RxSkb, VLAN_HLEN};
use crate::softnet;

/// `ETH_P_PAUSE`.
const ETH_P_PAUSE: u16 = 0x8808;

pub(crate) type Mac = [u8; 6];

/// `struct macvlan_dev`.
#[derive(Debug)]
pub(super) struct Vlan {
    /// The cookie of the device's transmit hook.
    pub(super) id: u64,
    pub(super) uid: DevUid,
    pub(super) name: Arc<str>,
    pub(super) mode: u32,
    pub(super) flags: u16,
    /// `bc_queue_len_req`.
    pub(super) bc_queue_len_req: u32,
    /// `IFF_UP`: the device is in [`PortState::by_addr`].
    pub(super) up: bool,
    /// `dev->dev_addr`.
    pub(super) mac: Mac,
    /// The groups the device receives.
    pub(super) mc_filter: McFilter,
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
    pub(super) vlans: TcbVec<Vlan>,
    /// `vlan_hash`: the running devices, by address.
    pub(super) by_addr: TcbMap<Mac, u64>,
    /// The groups that any of them receives.
    pub(super) mc_filter: McFilter,
    /// Those of them whose frames wait in [`Port::bc_queue`].
    pub(super) bc_filter: McFilter,
    /// A group that more devices than this joined goes through the queue; with a
    /// negative number none does.
    pub(super) bc_cutoff: i32,
    /// How many frames wait at most: what the device that asked for the longest
    /// queue wants.
    pub(super) bc_queue_len_used: u32,
    /// `vlan_source_hash`: the source devices that take a sender's frames.
    pub(super) sources: TcbMap<Mac, TcbSet<u64>>,
}

impl PortState {
    /// `macvlan_hash_lookup`.
    pub(super) fn lookup(&self, addr: &Mac) -> Option<&Vlan> {
        let id = *self.by_addr.get(addr)?;
        self.vlans.iter().find(|vlan| vlan.id == id)
    }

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
    /// `bc_queue`: broadcasts, and frames for groups that many joined.
    pub(super) bc_queue: IrqSafeSpinLock<TcbDeque<Queued>>,
}

static PORTS: IrqSafeSpinLock<TcbMap<DevUid, TcbArc<Port>>> = IrqSafeSpinLock::new(TcbMap::new());
static NR_PORTS: AtomicUsize = AtomicUsize::new(0);

/// `macvlan_port_get_rcu`.
pub(super) fn port_of(dev: DevUid) -> Option<TcbArc<Port>> {
    if NR_PORTS.load(Ordering::Acquire) == 0 {
        return None;
    }
    PORTS.lock().get(&dev).cloned()
}

/// Every port.
pub(super) fn ports() -> Vec<TcbArc<Port>> {
    narf_lib::sync::snapshot_pre_reserved(
        || PORTS.lock(),
        |ports| ports.len(),
        |ports, all| all.extend(ports.values().cloned()),
    )
}

/// `macvlan_port_create`: `EINVAL` for a device that is not an Ethernet one,
/// `EBUSY` for one with another `rx_handler`.
pub(super) fn port_create(lower: &NetIfaceSnapshot) -> Result<TcbArc<Port>, i32> {
    if lower.hatype() != crate::raw_sock::ARPHRD_ETHER {
        return Err(super::EINVAL);
    }
    // `netdev_is_rx_handler_busy`.
    if iface::netdev_rx_handler(&lower.name).is_some() {
        return Err(super::EBUSY);
    }
    let port = TcbArc::new(Port {
        dev: lower.uid,
        dev_name: lower.name.clone(),
        state: IrqSafeSpinLock::new(PortState {
            passthru: false,
            addr_change: false,
            perm_addr: lower.mac,
            vlans: TcbVec::new(),
            by_addr: TcbMap::new(),
            mc_filter: McFilter::default(),
            bc_filter: McFilter::default(),
            bc_cutoff: super::MACVLAN_DEFAULT_BC_CUTOFF,
            bc_queue_len_used: 0,
            sources: TcbMap::new(),
        }),
        bc_queue: IrqSafeSpinLock::new(TcbDeque::new()),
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
    let waiting = core::mem::take(&mut *port.bc_queue.lock());
    drop(waiting);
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

/// The address at `at` of a frame that is long enough for its MAC header.
pub(crate) fn mac_at(frame: &[u8], at: usize) -> Mac {
    let mut mac = [0; 6];
    mac.copy_from_slice(&frame[at..at + 6]);
    mac
}

/// A received or looped frame: what the `skb_clone`s of it share.
#[derive(Debug)]
pub(crate) struct Skb<'a> {
    pub(crate) frame: &'a [u8],
    pub(crate) meta: crate::RxMeta,
    pub(crate) queue: Option<u16>,
}

/// A macvlan or ipvlan device that a frame is for.
pub(crate) type Target = (DevUid, Arc<str>);

/// `macvlan_count_rx`.
pub(crate) fn count_rx(name: &str, len: usize, success: bool, multicast: bool) {
    if success {
        iface::note_rx_frame(name, len as u64, multicast);
    } else {
        // `macvlan_dev_get_stats64`: "rx_errors & rx_dropped".
        iface::note_rx_errors(name, 1);
        iface::note_rx_drop(name, 1);
    }
}

/// `is_skb_forwardable`: `dev` is up and `len` bytes, MAC header and all, are
/// at most what it takes.
fn forwardable(dev: &NetIfaceSnapshot, len: usize) -> bool {
    dev.link_up && len <= dev.mtu as usize + ETH_HDR_LEN + VLAN_HLEN
}

impl<'a> Skb<'a> {
    /// `frame`, which a device on this machine sends with the hardware tag `tag`, for
    /// a receiver on this machine.
    pub(crate) fn looped(frame: &'a [u8], tag: Option<u16>) -> Self {
        Self {
            frame,
            meta: crate::RxMeta {
                vlan_tag: tag,
                ..crate::RxMeta::default()
            },
            queue: None,
        }
    }

    /// `netif_rx` of a clone on `dev`.
    pub(super) fn netif_rx(&self, dev: &NetIfaceSnapshot, pkt_type: u8) -> bool {
        let entry = softnet::Entry::Handed {
            meta: self.meta,
            queue: self.queue,
            pkt_type,
        };
        softnet::netif_rx(dev, self.frame.to_vec(), entry)
    }

    /// `macvlan_broadcast_one` and its `netif_rx`: whether the device got the
    /// frame. `local`: another such device sends it (`__dev_forward_skb`).
    pub(crate) fn broadcast_one(&self, (uid, _): &Target, local: bool) -> bool {
        let Some(dev) = iface::lookup_uid(*uid) else {
            return false;
        };
        if local && !forwardable(&dev, self.frame.len()) {
            return false;
        }
        let pkt_type = if self.frame[..6] == [0xff; 6] {
            PACKET_BROADCAST
        } else {
            PACKET_MULTICAST
        };
        self.netif_rx(&dev, pkt_type)
    }
}

impl Port {
    /// The devices of the modes `modes`, other than `src`, that receive the
    /// group `dst`.
    fn receivers(&self, dst: &Mac, src: Option<DevUid>, modes: u32) -> Vec<Target> {
        let receives = |vlan: &Vlan| {
            vlan.up
                && Some(vlan.uid) != src
                && vlan.mode & modes != 0
                && vlan.mc_filter.contains(dst)
        };
        narf_lib::sync::snapshot_pre_reserved(
            || self.state.lock(),
            |state| state.vlans.iter().filter(|vlan| receives(vlan)).count(),
            |state, targets| {
                let receivers = state.vlans.iter().filter(|vlan| receives(vlan));
                targets.extend(receivers.map(|vlan| (vlan.uid, vlan.name.clone())));
            },
        )
    }

    /// `macvlan_broadcast`.
    fn broadcast(&self, skb: &Skb<'_>, src: Option<DevUid>, modes: u32) {
        if eth_proto(skb.frame, 12) == ETH_P_PAUSE {
            return;
        }
        let local = modes == MACVLAN_MODE_BRIDGE;
        for target in self.receivers(&mac_at(skb.frame, 0), src, modes) {
            let success = skb.broadcast_one(&target, local);
            count_rx(&target.1, skb.frame.len(), success, true);
        }
    }

    /// `macvlan_multicast_rx`: `src` is the macvlan device that has the
    /// sender's address, with its mode.
    pub(super) fn multicast_rx(&self, src: Option<(DevUid, u32)>, skb: &Skb<'_>) {
        match src {
            // "frame comes from an external address"
            None => self.broadcast(
                skb,
                None,
                MACVLAN_MODE_PRIVATE
                    | MACVLAN_MODE_VEPA
                    | MACVLAN_MODE_PASSTHRU
                    | MACVLAN_MODE_BRIDGE,
            ),
            // "flood to everyone except source"
            Some((uid, MACVLAN_MODE_VEPA)) => {
                self.broadcast(skb, Some(uid), MACVLAN_MODE_VEPA | MACVLAN_MODE_BRIDGE)
            }
            // "Flood to VEPA and bridge ports. We cannot distinguish a
            // looped-back locally-originated multicast from one sent by an
            // external source sharing the same source MAC", so the source
            // gets it too.
            Some(_) => self.broadcast(skb, None, MACVLAN_MODE_VEPA | MACVLAN_MODE_BRIDGE),
        }
    }

    /// [`macvlan_handle_frame`] for a multicast or broadcast frame.
    fn handle_multicast(&self, skb: &Skb<'_>) -> RxHandlerResult {
        let (dst, sender) = (mac_at(skb.frame, 0), mac_at(skb.frame, 6));
        let (src, waits, wanted) = {
            let state = self.state.lock();
            let src = state.lookup(&sender);
            (
                src.map(|vlan| (vlan.uid, vlan.name.clone(), vlan.mode)),
                state.bc_filter.contains(&dst),
                state.mc_filter.contains(&dst),
            )
        };
        if let Some((uid, name, mode)) = &src {
            if !matches!(*mode, MACVLAN_MODE_VEPA | MACVLAN_MODE_BRIDGE) {
                // "forward to original port."
                let target = (*uid, name.clone());
                let success = skb.broadcast_one(&target, false);
                count_rx(name, 0, success, false);
                return RxHandlerResult::Consumed;
            }
        }
        let src = src.map(|(uid, _, mode)| (uid, mode));
        if waits {
            self.broadcast_enqueue(src, skb);
        } else if wanted {
            self.multicast_rx(src, skb);
        }
        RxHandlerResult::Pass(None)
    }
}

/// `ip_check_defrag(net, skb, IP_DEFRAG_MACVLAN)`: the fragments of a multicast
/// datagram that a lower device receives go on, to the macvlan devices and to
/// its own stack, as the whole datagram. `false` for one that waits for the rest.
pub(crate) fn defrag_multicast(dev: &NetIfaceSnapshot, skb: &mut RxSkb<'_>) -> bool {
    use crate::ip_fragment::{ip_check_defrag, CheckDefrag, DefragUser};
    if skb.frame.first().is_none_or(|b| b & 1 == 0) || port_of(dev.uid).is_none() {
        return true;
    }
    match ip_check_defrag(
        dev.net_ns_id,
        &dev.name,
        &skb.frame,
        skb.net_off,
        skb.protocol,
        DefragUser::Macvlan,
    ) {
        CheckDefrag::Pass => true,
        CheckDefrag::Stolen => false,
        CheckDefrag::Whole(frame) => {
            skb.frame = alloc::borrow::Cow::Owned(frame);
            // `skb_clear_hash`.
            skb.meta.rx_hash = 0;
            skb.meta.rx_hash_type = crate::RxHashType::None;
            true
        }
    }
}

/// `macvlan_handle_frame`: the lower device's `rx_handler`.
fn macvlan_handle_frame(
    lower: &NetIfaceSnapshot,
    frame: &mut [u8],
    meta: &crate::RxMeta,
    queue: Option<u16>,
) -> RxHandlerResult {
    let Some(port) = port_of(lower.uid).filter(|_| frame.len() >= ETH_HDR_LEN) else {
        return RxHandlerResult::Pass(None);
    };
    let skb = Skb {
        frame,
        meta: *meta,
        queue,
    };
    if port.forward_source(lower, &skb) {
        return RxHandlerResult::Consumed;
    }
    let dst = mac_at(skb.frame, 0);
    if dst[0] & 1 != 0 {
        return port.handle_multicast(&skb);
    }
    let vlan = {
        let state = port.state.lock();
        let vlan = if state.passthru {
            state.vlans.first()
        } else {
            state.lookup(&dst)
        };
        vlan.filter(|vlan| vlan.mode != MACVLAN_MODE_SOURCE)
            .map(|vlan| (vlan.uid, alloc::sync::Arc::clone(&vlan.name), vlan.up))
    };
    match vlan {
        None => RxHandlerResult::Pass(None),
        Some((_, _, false)) => RxHandlerResult::Consumed,
        Some((uid, name, true)) => {
            count_rx(&name, skb.frame.len(), true, false);
            RxHandlerResult::Another(uid, Some(PACKET_HOST))
        }
    }
}

/// `dev_forward_skb`: `skb`, which a device on this machine sent, is received on
/// `dev`; `false` if that is down or the frame too long for it.
pub(crate) fn dev_forward_skb(dev: &NetIfaceSnapshot, skb: &Skb<'_>) -> bool {
    if forwardable(dev, skb.frame.len()) {
        skb.netif_rx(dev, eth_skb_pkt_type(skb.frame, dev.mac, dev.hatype()))
    } else {
        iface::note_rx_drop(&dev.name, 1);
        false
    }
}

/// `frame` as a receiver on this machine gets it: what `meta` leaves to the
/// device is done. That is about the packet after the VLAN tags that `frame`
/// itself carries.
pub(crate) fn completed(frame: &[u8], meta: &crate::TxMeta) -> Vec<Vec<u8>> {
    let nothing = crate::OffloadCapabilities::default();
    let done = |frame: &[u8]| match crate::vlan::sw_fallback(frame, meta, &nothing) {
        None => alloc::vec![frame.to_vec()],
        Some(frames) => frames.unwrap_or_default(),
    };
    let asks = meta.tso_mss.is_some() || meta.csum_l4.is_some();
    let mut tags = 12;
    while asks && frame.len() >= tags + VLAN_HLEN + 2 && eth_type_vlan(eth_proto(frame, tags)) {
        tags += VLAN_HLEN;
    }
    if tags == 12 {
        return done(frame);
    }
    let mut frames = done(&[&frame[..12], &frame[tags..]].concat());
    for untagged in &mut frames {
        untagged.splice(12..12, frame[12..tags].iter().copied());
    }
    frames
}

/// `dev_queue_xmit` on the lower device, whose `validate_xmit_skb` does what it
/// cannot.
pub(crate) fn xmit_lower(
    lower: &NetIfaceSnapshot,
    frame: &[u8],
    meta: crate::TxMeta,
    info: iface::TxSkbInfo,
) -> Result<(), ()> {
    let proto = eth_proto(frame, 12);
    let allowed = if eth_type_vlan(proto) {
        crate::vlan::tagged_offloads(lower, proto)
    } else {
        lower.offloads
    };
    crate::vlan::xmit_tagged(lower, frame, meta, info, None, &allowed)
}

/// `macvlan_queue_xmit` for the device `vlan`, of mode `mode`.
fn macvlan_queue_xmit(
    port: &Port,
    (vlan, mode): (DevUid, u32),
    frame: &[u8],
    meta: crate::TxMeta,
    info: iface::TxSkbInfo,
) -> Result<(), ()> {
    let lower = iface::lookup_uid(port.dev).ok_or(())?;
    if mode == MACVLAN_MODE_BRIDGE && frame.len() >= ETH_HDR_LEN {
        let dst = mac_at(frame, 0);
        // "send to other bridge ports directly"
        if dst[0] & 1 != 0 {
            if !port.receivers(&dst, Some(vlan), mode).is_empty() {
                for frame in completed(frame, &meta) {
                    port.broadcast(&Skb::looped(&frame, meta.vlan_tag), Some(vlan), mode);
                }
            }
        } else if port
            .state
            .lock()
            .lookup(&dst)
            .is_some_and(|dest| dest.mode == mode)
        {
            // "send to lowerdev first for its network taps"
            for frame in completed(frame, &meta) {
                dev_forward_skb(&lower, &Skb::looped(&frame, meta.vlan_tag));
            }
            return Ok(());
        }
    }
    xmit_lower(&lower, frame, meta, info)
}

/// `macvlan_start_xmit` of the device with the cookie `id`.
pub(super) fn macvlan_start_xmit(
    id: u64,
    frame: &[u8],
    meta: crate::TxMeta,
    info: iface::TxSkbInfo,
) -> Result<(), ()> {
    let port = super::port_of_id(id).ok_or(())?;
    let vlan = {
        let state = port.state.lock();
        state
            .vlan(id)
            .map(|vlan| (vlan.name.clone(), vlan.uid, vlan.mode))
    };
    let (name, uid, mode) = vlan.ok_or(())?;
    let sent = macvlan_queue_xmit(&port, (uid, mode), frame, meta, info);
    match sent {
        Ok(()) => iface::dev_sw_netstats_tx_add(&name, 1, frame.len()),
        Err(()) => iface::note_tx_dropped(&name, 1),
    }
    sent
}
