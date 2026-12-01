//! The protocol-independent receive core: Linux `__netif_receive_skb_core`
//! (net/core/dev.c), the part of the receive path between the XDP hook
//! and the protocol handlers.
//!
//! Every Ethernet frame the stack receives, by bytes or with driver
//! metadata, comes through [`netif_receive_skb`] once its XDP verdict was
//! PASS. In Linux's order it:
//!
//! 1. sets `skb->protocol` and `skb->pkt_type` (`eth_type_trans`);
//! 2. splits an in-frame 802.1Q / 802.1ad tag into `skb->vlan_all`
//!    (`skb_vlan_untag`) unless the driver already put a stripped tag
//!    there (`__vlan_hwaccel_put_tag`), so a bytes-only driver and a
//!    tag-stripping one hand the rest of the stack the same skb;
//! 3. runs the `ptype_all` taps (AF_PACKET `ETH_P_ALL` sockets);
//! 4. resolves a tag that no VLAN device claims (`check_vlan_id`): a
//!    non-zero VID makes the frame `PACKET_OTHERHOST`, which `ip_rcv_core`,
//!    `ipv6_rcv` and `arp_rcv` drop; a priority tag (VID 0) is cleared and,
//!    when another tag follows, that one is examined in turn, at most
//!    `VLAN_MAX_DEPTH` deep;
//! 5. delivers to the protocol-specific hooks (`ptype_base` and the
//!    device lists), then to the stack's ARP / IPv4 / IPv6 handlers.

extern crate alloc;

use alloc::borrow::Cow;
use alloc::vec::Vec;

use crate::iface::NetIfaceSnapshot;
use crate::pkt::ETH_HDR_LEN;
use crate::raw_sock::{eth_type_vlan, ETH_P_802_2, ETH_P_802_3, ETH_P_802_3_MIN};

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
    /// claimed: `PACKET_OTHERHOST` from the VLAN layer. Only this mark
    /// drops the frame in the protocol handlers; a destination MAC that is
    /// not the device's own does not (NARF's L3 never checked it).
    pub vlan_otherhost: bool,
    /// Every tag the frame carried when it arrived, outermost first: the
    /// hardware-stripped one (`skb->vlan_all` at `napi_gro_receive`) and the
    /// in-frame ones (`vlan_gro_receive`'s headers). GRO keeps flows whose
    /// tags differ apart.
    pub wire_tags: TagTrail,
}

/// The tags a frame arrived with (see [`RxSkb::wire_tags`]).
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
        let mut wire_tags = TagTrail::default();
        if let Some(tag) = vlan {
            wire_tags.push(tag);
        }
        Self {
            frame: Cow::Borrowed(frame),
            net_off: ETH_HDR_LEN,
            protocol: eth_proto(frame, 12),
            pkt_type,
            vlan,
            meta: *meta,
            queue,
            vlan_otherhost: false,
            wire_tags,
        }
    }

    /// The network-layer bytes (`skb_network_header` onward).
    pub fn network(&self) -> &[u8] {
        self.frame.get(self.net_off..).unwrap_or(&[])
    }
}

/// `eth_type_trans`'s protocol (and `vlan_set_encap_proto`'s): the type
/// field at `type_at`, or for an 802.3 length `ETH_P_802_3` when the
/// payload starts `ff ff` (Novell raw IPX) and `ETH_P_802_2` otherwise.
pub fn eth_proto(frame: &[u8], type_at: usize) -> u16 {
    let Some(ty) = frame.get(type_at..type_at + 2) else {
        return 0;
    };
    let ty = u16::from_be_bytes([ty[0], ty[1]]);
    if ty >= ETH_P_802_3_MIN {
        return ty;
    }
    if frame.get(type_at + 2..type_at + 4) == Some(&[0xff, 0xff][..]) {
        ETH_P_802_3
    } else {
        ETH_P_802_2
    }
}

/// `skb_vlan_untag`. A tag already present (a hardware-stripped one, or
/// one split off before) is left for later and the call succeeds. Else the
/// tag at the network header becomes `skb->vlan_all`, the protocol is the
/// encapsulated one (`vlan_set_encap_proto`) and the tag leaves the bytes
/// (`skb_reorder_vlan_header`: the MAC addresses move up by `VLAN_HLEN`).
/// `false` when the frame is shorter than `VLAN_HLEN + 2` past its network
/// header (`pskb_may_pull` failing): Linux frees the skb.
pub fn skb_vlan_untag(skb: &mut RxSkb<'_>) -> bool {
    if skb.vlan.is_some() {
        return true;
    }
    let off = skb.net_off;
    if skb.frame.len() < off + VLAN_HLEN + 2 || off < 2 {
        return false;
    }
    let tci = u16::from_be_bytes([skb.frame[off], skb.frame[off + 1]]);
    skb.vlan = Some((tci, skb.protocol));
    skb.wire_tags.push((tci, skb.protocol));
    skb.protocol = eth_proto(&skb.frame, off + 2);
    // The type field in front of the tag and the TCI go; what was the
    // encapsulated type now ends the MAC header.
    let mut untagged = Vec::with_capacity(skb.frame.len() - VLAN_HLEN);
    untagged.extend_from_slice(&skb.frame[..off - 2]);
    untagged.extend_from_slice(&skb.frame[off + 2..]);
    skb.frame = Cow::Owned(untagged);
    true
}

/// `__netif_receive_skb_core` → `check_vlan_id` for a tag nothing claimed.
/// `false` when the frame is dropped (a priority-tag stack deeper than
/// `VLAN_MAX_DEPTH`, or a truncated inner tag).
fn check_vlan_id(skb: &mut RxSkb<'_>) -> bool {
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
                return false;
            }
            priority_tag_depth += 1;
            skb.vlan = None;
            if !skb_vlan_untag(skb) {
                return false;
            }
            continue;
        }
        // `__vlan_hwaccel_clear_tag`: the PCP is ignored.
        skb.vlan = None;
    }
    true
}

/// `netif_receive_skb` for a frame whose XDP verdict was PASS: the receive
/// core, then the protocol handlers. `dev` is the ingress device (`None`
/// for a legacy caller that named none: no taps then), `name` the name the
/// stack's handlers see as ingress, `net_ns_id` its namespace.
pub fn netif_receive_skb(
    dev: Option<&NetIfaceSnapshot>,
    name: Option<&str>,
    net_ns_id: u64,
    frame: &[u8],
    meta: &crate::RxMeta,
    queue: Option<u16>,
) {
    receive_core(dev, name, net_ns_id, frame, meta, queue, true);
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
        false,
    );
}

fn receive_core(
    dev: Option<&NetIfaceSnapshot>,
    name: Option<&str>,
    net_ns_id: u64,
    frame: &[u8],
    meta: &crate::RxMeta,
    queue: Option<u16>,
    stack: bool,
) {
    if frame.len() < ETH_HDR_LEN {
        return;
    }
    let mut skb = RxSkb::eth_type_trans(frame, dev, meta, queue);
    if eth_type_vlan(skb.protocol) && !skb_vlan_untag(&mut skb) {
        return;
    }
    if let Some(dev) = dev {
        crate::raw_sock::deliver_ptype_all(dev, &skb);
    }
    if skb.vlan.is_some() && !check_vlan_id(&mut skb) {
        return;
    }
    if let Some(dev) = dev {
        crate::raw_sock::deliver_ptype_base(dev, dev, &skb);
    }
    if stack {
        crate::tcp_stack::l3_receive(dev, name, net_ns_id, &skb);
    }
}
