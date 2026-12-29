// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The protocol-independent receive core: Linux `__netif_receive_skb_core`
//! (net/core/dev.c), the part of the receive path between the XDP hook
//! and the protocol handlers.
//!
//! Every Ethernet frame the stack receives, by bytes or with driver
//! metadata, comes through [`netif_receive_skb`] once its XDP verdict was
//! PASS and software GRO ([`crate::gro::napi_gro_receive`]) released it,
//! merged or not; RPS may first move it to another CPU's backlog. In
//! Linux's order the core then:
//!
//! 1. sets `skb->protocol` and `skb->pkt_type` (`eth_type_trans`);
//! 2. splits an in-frame 802.1Q / 802.1ad tag into `skb->vlan_all`
//!    (`skb_vlan_untag`) unless the driver already put a stripped tag
//!    there (`__vlan_hwaccel_put_tag`), so a bytes-only driver and a
//!    tag-stripping one hand the rest of the stack the same skb;
//! 3. runs the `ptype_all` taps (AF_PACKET `ETH_P_ALL` sockets);
//! 4. resolves a tag that no VLAN device claims (`check_vlan_id`): a
//!    non-zero VID makes the frame `PACKET_OTHERHOST`, which `ip_rcv_core`,
//!    `ipv6_rcv` and `arp_rcv` drop (as they drop a frame `eth_type_trans`
//!    found addressed to another host); a priority tag (VID 0) is cleared and,
//!    when another tag follows, that one is examined in turn, at most
//!    `VLAN_MAX_DEPTH` deep;
//! 5. delivers to the protocol-specific hooks (`ptype_base` and the
//!    device lists), then to the stack's ARP / IPv4 / IPv6 handlers.

extern crate alloc;

use alloc::borrow::Cow;
use alloc::boxed::Box;
use alloc::vec::Vec;

use crate::iface::NetIfaceSnapshot;
use crate::pkt::ETH_HDR_LEN;
use crate::raw_sock::{eth_type_vlan, ETH_P_802_2, ETH_P_802_3_MIN};

/// `VLAN_HLEN`: one 802.1Q tag.
pub const VLAN_HLEN: usize = 4;
/// `VLAN_MAX_DEPTH` (include/linux/if_vlan.h): the deepest stack of
/// priority tags `__netif_receive_skb_core` strips.
pub const VLAN_MAX_DEPTH: usize = 8;
/// `VLAN_VID_MASK`.
pub const VLAN_VID_MASK: u16 = 0x0fff;

/// The `sk_buff` the receive core hands from stage to stage.
#[derive(Clone, Debug)]
pub struct RxSkb<'a> {
    /// The frame from its MAC header. A tag `skb_vlan_untag` split off is
    /// no longer in these bytes (`skb_reorder_vlan_header`).
    pub frame: Cow<'a, [u8]>,
    /// `skb_network_offset` from the MAC header.
    pub net_off: usize,
    /// `skb->protocol`, host order.
    pub protocol: u16,
    /// `skb->pkt_type`.
    pub pkt_type: u8,
    /// `skb->vlan_proto` / `skb->vlan_tci` while a tag is present
    /// (`skb_vlan_tag_present`): `(tci, tpid)`.
    pub vlan: Option<(u16, u16)>,
    /// The other fields the driver set: hash, checksum verdict, hardware
    /// timestamp.
    pub meta: crate::RxMeta,
    /// `skb_record_rx_queue`; `None` when not recorded.
    pub queue: Option<u16>,
    /// `check_vlan_id` found a tag with a non-zero VID that no VLAN device
    /// claimed: `PACKET_OTHERHOST` from the VLAN layer, whatever device the
    /// packet type was computed against.
    pub vlan_otherhost: bool,
    /// `skb->priority`: set from a VLAN device's ingress priority map
    /// (`vlan_get_ingress_priority`), else 0.
    pub priority: u32,
}

/// The tags a frame arrived with, outermost first: the hardware-stripped one
/// (`skb->vlan_all` at `napi_gro_receive`) and the in-frame ones
/// (`vlan_gro_receive`'s headers). GRO keeps flows whose tags differ apart.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TagTrail {
    tags: [(u16, u16); VLAN_MAX_DEPTH + 1],
    len: u8,
}

impl TagTrail {
    /// The trail of `tags`, outermost first (at most `VLAN_MAX_DEPTH + 1`).
    pub fn from_tags(tags: &[(u16, u16)]) -> Self {
        let mut trail = Self::default();
        for tag in tags {
            trail.push(*tag);
        }
        trail
    }

    fn push(&mut self, tag: (u16, u16)) {
        if let Some(slot) = self.tags.get_mut(usize::from(self.len)) {
            *slot = tag;
            self.len += 1;
        }
    }

    /// Whether the frame arrived untagged.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The tags, outermost first, as `(tci, tpid)`.
    pub fn as_slice(&self) -> &[(u16, u16)] {
        &self.tags[..usize::from(self.len)]
    }
}

impl<'a> RxSkb<'a> {
    /// `eth_type_trans` for `frame` received on `dev` (no device: the frame
    /// counts as addressed to this host).
    pub fn eth_type_trans(
        frame: &'a [u8],
        dev: Option<&NetIfaceSnapshot>,
        meta: &crate::RxMeta,
        queue: Option<u16>,
    ) -> Self {
        let pkt_type = dev.map_or(crate::raw_sock::PACKET_HOST, |dev| {
            crate::raw_sock::eth_skb_pkt_type(frame, dev.mac, dev.hatype())
        });
        // `__vlan_hwaccel_put_tag(skb, htons(ETH_P_8021Q), tci)`.
        let vlan = meta.vlan_tag.map(|tci| (tci, crate::raw_sock::ETH_P_8021Q));
        Self {
            frame: Cow::Borrowed(frame),
            net_off: ETH_HDR_LEN,
            protocol: eth_proto(frame, 12),
            pkt_type,
            vlan,
            meta: *meta,
            queue,
            vlan_otherhost: false,
            priority: 0,
        }
    }

    /// The network-layer bytes (`skb_network_header` onward).
    pub fn network(&self) -> &[u8] {
        self.frame.get(self.net_off..).unwrap_or(&[])
    }
}

/// `eth_type_trans`'s protocol (and `vlan_set_encap_proto`'s): the type
/// field at `type_at`, or `ETH_P_802_2` for an 802.3 length ("No
/// ethertype: this is an 802.2 LLC frame"). Linux 7.4 no longer looks
/// for Novell's raw-IPX `ff ff` in either function.
pub fn eth_proto(frame: &[u8], type_at: usize) -> u16 {
    let Some(ty) = frame.get(type_at..type_at + 2) else {
        return 0;
    };
    let ty = u16::from_be_bytes([ty[0], ty[1]]);
    if ty >= ETH_P_802_3_MIN {
        ty
    } else {
        ETH_P_802_2
    }
}

/// `skb_vlan_untag`. A tag already present (a hardware-stripped one, or
/// one split off before) is left for later and the call succeeds. Else the
/// tag at the network header becomes `skb->vlan_all`, the protocol is the
/// encapsulated one (`vlan_set_encap_proto`) and the tag leaves the bytes
/// (`skb_reorder_vlan_header`: the MAC addresses move up by `VLAN_HLEN`).
/// `false` when the frame is shorter than `VLAN_HLEN` past its network
/// header (`pskb_may_pull(skb, VLAN_HLEN)` failing): Linux frees the skb,
/// and `__netif_receive_skb_core` runs this before the `ptype_all` taps.
pub fn skb_vlan_untag(skb: &mut RxSkb<'_>) -> bool {
    if skb.vlan.is_some() {
        return true;
    }
    let off = skb.net_off;
    if skb.frame.len() < off + VLAN_HLEN || off < 2 {
        return false;
    }
    let tci = u16::from_be_bytes([skb.frame[off], skb.frame[off + 1]]);
    skb.vlan = Some((tci, skb.protocol));
    skb.protocol = eth_proto(&skb.frame, off + 2);
    // The type field in front of the tag and the TCI go; what was the
    // encapsulated type now ends the MAC header.
    let mut untagged = Vec::with_capacity(skb.frame.len() - VLAN_HLEN);
    untagged.extend_from_slice(&skb.frame[..off - 2]);
    untagged.extend_from_slice(&skb.frame[off + 2..]);
    skb.frame = Cow::Owned(untagged);
    true
}

/// What a stage of the receive core decided.
enum Next {
    /// Go on with the next stage on the same device.
    Continue,
    /// The frame is freed.
    Drop,
    /// A VLAN device took the frame (`skb->dev` changed): `another_round`.
    Steered(Box<NetIfaceSnapshot>),
}

/// `__netif_receive_skb_core` → `check_vlan_id` for a tag nothing claimed
/// on `dev`. A priority tag over another tag is stripped and the inner tag
/// offered to `vlan_do_receive` before it is examined in turn.
fn check_vlan_id(dev: Option<&NetIfaceSnapshot>, skb: &mut RxSkb<'_>) -> Next {
    let mut priority_tag_depth = 1;
    while let Some((tci, _)) = skb.vlan {
        if tci & VLAN_VID_MASK != 0 {
            // "Vlan id is non 0 and vlan_do_receive() above couldn't find
            // vlan device."
            skb.pkt_type = crate::raw_sock::PACKET_OTHERHOST;
            skb.vlan_otherhost = true;
        } else if eth_type_vlan(skb.protocol) {
            // An 802.1p priority tag over another tag: strip it and look
            // at the inner one.
            if priority_tag_depth >= VLAN_MAX_DEPTH {
                return Next::Drop;
            }
            priority_tag_depth += 1;
            skb.vlan = None;
            if !skb_vlan_untag(skb) {
                return Next::Drop;
            }
            // "After stripping off 802.1P header with vlan 0 vlan dev is
            // found for inner header."
            if let Some(dev) = dev {
                match crate::vlan::vlan_do_receive(dev, skb) {
                    crate::vlan::VlanRx::Steered(vdev) => return Next::Steered(vdev),
                    crate::vlan::VlanRx::Dropped => return Next::Drop,
                    crate::vlan::VlanRx::NotFound => {}
                }
            }
            continue;
        }
        // `__vlan_hwaccel_clear_tag`: the PCP is ignored.
        skb.vlan = None;
    }
    Next::Continue
}

/// What [`run_rx_handler`] leaves to do.
enum Handled {
    /// `RX_HANDLER_PASS`, or no handler.
    Pass,
    /// `RX_HANDLER_EXACT`.
    Exact,
    /// `RX_HANDLER_ANOTHER`.
    Another(Box<NetIfaceSnapshot>),
    /// The handler took the frame (`RX_HANDLER_CONSUMED`).
    Consumed,
}

/// `skb->dev->rx_handler`. A handler that left a window of the frame
/// (`RX_HANDLER_PASS` after decapsulation) hands that window on as the frame.
///
/// Linux hands the handler the skb, whose tag is `skb->vlan_all` whether the
/// device or `skb_vlan_untag` split it off. Here the handler sees the bytes
/// and an [`crate::RxMeta`]: an 802.1Q tag goes into `RxMeta::vlan_tag`, which
/// holds no protocol, so an 802.1ad one goes back into the bytes. A tag that
/// a VLAN device took (`vlan_do_receive`) is gone from both.
fn run_rx_handler(dev: &NetIfaceSnapshot, skb: &mut RxSkb<'_>) -> Handled {
    if crate::iface::netdev_rx_handler(&dev.name).is_none() {
        return Handled::Pass;
    }
    if !crate::macvlan::defrag_multicast(dev, skb) {
        return Handled::Consumed;
    }
    let mut meta = skb.meta;
    meta.vlan_tag = None;
    let queue = skb.queue;
    let mut retagged = None;
    match skb.vlan {
        Some((tci, crate::raw_sock::ETH_P_8021Q)) => meta.vlan_tag = Some(tci),
        Some((tci, proto)) => retagged = Some(insert_vlan_tag(&skb.frame, proto, tci)),
        None => {}
    }
    let frame = match retagged.as_mut() {
        Some(frame) => frame,
        None => skb.frame.to_mut(),
    };
    match crate::iface::run_rx_handler(dev, frame, &meta, queue) {
        crate::iface::RxHandlerResult::Consumed => Handled::Consumed,
        crate::iface::RxHandlerResult::Exact => Handled::Exact,
        crate::iface::RxHandlerResult::Another(uid, pkt_type) => match another(uid) {
            Some(dev) => {
                skb.pkt_type = pkt_type.unwrap_or(skb.pkt_type);
                Handled::Another(dev)
            }
            None => Handled::Consumed,
        },
        crate::iface::RxHandlerResult::Pass(Some((start, end))) if start <= end => {
            let end = end.min(frame.len());
            let start = start.min(end);
            let window = frame[start..end].to_vec();
            skb.protocol = eth_proto(&window, 12);
            skb.net_off = ETH_HDR_LEN;
            skb.frame = Cow::Owned(window);
            if skb.frame.len() >= ETH_HDR_LEN {
                Handled::Pass
            } else {
                Handled::Consumed
            }
        }
        crate::iface::RxHandlerResult::Pass(_) => Handled::Pass,
    }
}

/// The device of `RX_HANDLER_ANOTHER`. Out of line: a snapshot is large.
#[inline(never)]
fn another(uid: crate::iface::DevUid) -> Option<Box<NetIfaceSnapshot>> {
    crate::iface::lookup_uid(uid).map(Box::new)
}

/// `vlan_insert_tag` (`include/linux/if_vlan.h`): `frame` with the tag
/// `(tci, proto)` after its MAC addresses.
fn insert_vlan_tag(frame: &[u8], proto: u16, tci: u16) -> Vec<u8> {
    let mut tagged = Vec::with_capacity(frame.len() + VLAN_HLEN);
    let split = frame.len().min(12);
    tagged.extend_from_slice(&frame[..split]);
    tagged.extend_from_slice(&proto.to_be_bytes());
    tagged.extend_from_slice(&tci.to_be_bytes());
    tagged.extend_from_slice(&frame[split..]);
    tagged
}

/// `do_xdp_generic` for the device a VLAN device took the frame over to
/// (the receive core's `another_round`): the device's generic XDP program
/// and bypass claims run on the untagged frame. `false` when the verdict
/// was anything but PASS; a transmit verdict sends on that device (a VLAN
/// device tags it), as the stack's first round does.
fn generic_xdp(dev: &NetIfaceSnapshot, skb: &mut RxSkb<'_>) -> bool {
    use crate::bypass::classifier::{self, Verdict};
    let frame = skb.frame.to_mut();
    let (verdict, len) = classifier::classify_on(dev.net_ns_id, &dev.name, frame, skb.queue);
    let len = len.min(frame.len());
    match verdict {
        Verdict::PassThrough => {
            frame.truncate(len);
            true
        }
        Verdict::Consumed | Verdict::Dropped => false,
        Verdict::Transmit => {
            if crate::iface::send_on(&dev.name, &frame[..len]).is_err() {
                classifier::count_xdp_tx_drop();
            }
            false
        }
        // `xdp_do_generic_redirect`, as on the first round.
        Verdict::Redirect { ifindex } => {
            if classifier::xdp_do_generic_redirect(ifindex, &dev.name, &frame[..len]).is_err() {
                classifier::count_xdp_tx_drop();
            }
            false
        }
        Verdict::Broadcast => {
            let mut ports = [0u32; classifier::MAX_XDP_BROADCAST_PORTS];
            let (n, exclude_ingress) = classifier::take_xdp_broadcast(&mut ports);
            let ingress = exclude_ingress
                .then(|| crate::iface::port_of(&dev.name))
                .flatten();
            classifier::xdp_do_generic_redirect_multi(
                &ports[..n],
                ingress,
                &dev.name,
                &frame[..len],
            );
            false
        }
    }
}

/// `netif_receive_skb` for a frame whose XDP verdict was PASS: the receive
/// core, then the protocol handlers. `dev` is the ingress device (`None`
/// for a legacy caller that named none: no taps then), `name` the name the
/// stack's handlers see as ingress, `net_ns_id` its namespace.
/// With RPS configured for the frame's RX queue the frame goes to the
/// chosen CPU's backlog instead (`netif_receive_skb_internal` →
/// `get_rps_cpu` → `enqueue_to_backlog`, [`crate::rps`]).
pub fn netif_receive_skb(
    dev: Option<&NetIfaceSnapshot>,
    name: Option<&str>,
    net_ns_id: u64,
    frame: &[u8],
    meta: &crate::RxMeta,
    queue: Option<u16>,
) {
    receive_core(dev, name, net_ns_id, frame, meta, queue, Entry::Rps);
}

/// `__netif_receive_skb`: [`netif_receive_skb`] without RPS, for a frame a
/// CPU's backlog delivers (`process_backlog`).
pub fn netif_receive_skb_core(
    dev: Option<&NetIfaceSnapshot>,
    name: Option<&str>,
    net_ns_id: u64,
    frame: &[u8],
    meta: &crate::RxMeta,
    queue: Option<u16>,
) {
    receive_core(dev, name, net_ns_id, frame, meta, queue, Entry::Stack);
}

/// `__netif_receive_skb` of a frame that another device handed to `dev` with
/// `netif_rx`: `pkt_type` is the packet type it has there, and the device's
/// generic XDP program has not run yet. The caller counts the frame.
pub(crate) fn netif_receive_handed(
    dev: &NetIfaceSnapshot,
    frame: &[u8],
    meta: &crate::RxMeta,
    queue: Option<u16>,
    pkt_type: u8,
) {
    receive_core(
        Some(dev),
        Some(dev.name.as_str()),
        dev.net_ns_id,
        frame,
        meta,
        queue,
        Entry::Handed(pkt_type),
    );
}

/// Which entry the receive core runs for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Entry {
    /// `netif_receive_skb_internal`: RPS, then the core and the stack.
    Rps,
    /// `__netif_receive_skb`: the core and the stack.
    Stack,
    /// The packet hooks only (`raw_sock::netif_receive`).
    Hooks,
    /// [`netif_receive_handed`], with the packet type.
    Handed(u8),
}

/// The packet-socket half of [`netif_receive_skb`]: taps and
/// protocol-specific hooks only, no stack delivery
/// (`raw_sock::netif_receive`).
pub fn netif_receive_hooks(
    dev: &NetIfaceSnapshot,
    frame: &[u8],
    meta: &crate::RxMeta,
    queue: Option<u16>,
) {
    receive_core(
        Some(dev),
        Some(dev.name.as_str()),
        dev.net_ns_id,
        frame,
        meta,
        queue,
        Entry::Hooks,
    );
}

fn receive_core(
    dev: Option<&NetIfaceSnapshot>,
    name: Option<&str>,
    net_ns_id: u64,
    frame: &[u8],
    meta: &crate::RxMeta,
    queue: Option<u16>,
    entry: Entry,
) {
    let _stack = crate::crossing::into_stack();
    if frame.len() < ETH_HDR_LEN {
        return;
    }
    let orig = dev;
    let mut skb = RxSkb::eth_type_trans(frame, dev, meta, queue);
    if entry == Entry::Rps {
        if let Some(dev) = dev {
            if crate::rps::steer(dev, name, net_ns_id, &mut skb) {
                return;
            }
        }
    }
    let handed = match entry {
        Entry::Handed(pkt_type) => {
            skb.pkt_type = pkt_type;
            orig
        }
        _ => None,
    };
    let stack = entry != Entry::Hooks;
    // `skb->dev` once a VLAN device took the frame over.
    let mut steered: Option<Box<NetIfaceSnapshot>> = None;
    // `deliver_exact`: stays set over another round.
    let mut exact = false;
    loop {
        // `another_round`: `__this_cpu_inc(softnet_data.processed)`.
        crate::rps::note_processed();
        let next = {
            let here = steered.as_deref().or(orig);
            if let Some(dev) = steered.as_deref().or(handed) {
                if !generic_xdp(dev, &mut skb) {
                    return;
                }
            }
            if eth_type_vlan(skb.protocol) && !skb_vlan_untag(&mut skb) {
                return;
            }
            if let Some(here) = here {
                crate::raw_sock::deliver_ptype_all(here, &skb);
            }
            let mut next = Next::Continue;
            if skb.vlan.is_some() {
                if let Some(here) = here {
                    next = match crate::vlan::vlan_do_receive(here, &mut skb) {
                        crate::vlan::VlanRx::Steered(vdev) => Next::Steered(vdev),
                        crate::vlan::VlanRx::Dropped => Next::Drop,
                        crate::vlan::VlanRx::NotFound => Next::Continue,
                    };
                }
            }
            // `dev->rx_handler` (MACsec's `macsec_handle_frame`): after
            // `vlan_do_receive`, before `check_vlan_id`.
            if matches!(next, Next::Continue) {
                if let Some(here) = here {
                    match run_rx_handler(here, &mut skb) {
                        Handled::Pass => {}
                        Handled::Consumed => return,
                        Handled::Exact => exact = true,
                        Handled::Another(dev) => next = Next::Steered(dev),
                    }
                }
            }
            if matches!(next, Next::Continue) && skb.vlan.is_some() {
                next = check_vlan_id(here, &mut skb);
            }
            next
        };
        match next {
            Next::Continue => break,
            Next::Drop => return,
            Next::Steered(vdev) => steered = Some(vdev),
        }
    }
    let here = steered.as_deref().or(orig);
    if exact {
        // "deliver only exact match when indicated"
        if let Some(here) = here {
            if !crate::raw_sock::deliver_ptype_base(here, orig.unwrap_or(here), &skb, true) {
                crate::iface::record_rx_nohandler(&here.name);
            }
        }
        return;
    }
    if let Some(here) = here {
        crate::raw_sock::deliver_ptype_base(here, orig.unwrap_or(here), &skb, false);
        // The kernel's own `ptype_base` handlers of the 802 layer (MRP,
        // LLC/STP for GARP).
        if stack {
            crate::vlan::ptype_base_rcv(here, &skb);
        }
    }
    if stack {
        let (deliver_name, deliver_ns) = match steered.as_deref() {
            Some(vdev) => (Some(vdev.name.as_str()), vdev.net_ns_id),
            None => (name, net_ns_id),
        };
        let otherhost = skb.vlan_otherhost || otherhost_by_mac(here, deliver_name, &skb);
        crate::tcp_stack::l3_receive(deliver_name, deliver_ns, &skb, otherhost);
    }
}

/// `eth_type_trans` made the frame `PACKET_OTHERHOST` (a unicast destination
/// other than the device's address, `vlan_do_receive` having found no VLAN
/// device of that address either), which `ip_rcv_core`, `ipv6_rcv` and
/// `arp_rcv` drop. Only a packet type computed against the device the frame
/// is delivered on counts: a legacy caller that named no device, or named
/// one that is not registered, is classified against the primary NIC for
/// the taps only. NARF's loopback carries whatever next-hop address the
/// neighbour code produced rather than Linux's `NUD_NOARP` `dev_addr`
/// (all zeros, always `PACKET_HOST`), so `lo` is not checked.
fn otherhost_by_mac(here: Option<&NetIfaceSnapshot>, name: Option<&str>, skb: &RxSkb<'_>) -> bool {
    skb.pkt_type == crate::raw_sock::PACKET_OTHERHOST
        && here.is_some_and(|dev| {
            Some(dev.name.as_str()) == name
                && dev.hatype() != crate::raw_sock::ARPHRD_LOOPBACK
                && dev.link_layer == crate::iface::LinkLayer::Ethernet
        })
}
