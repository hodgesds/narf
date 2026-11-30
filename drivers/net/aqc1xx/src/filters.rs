//! RX flow / VLAN filters — Linux `atlantic/aq_filters.c`, plus the
//! `aq_ndo_vlan_rx_add_vid` / `aq_ndo_vlan_rx_kill_vid` entry points of
//! `aq_main.c`.
//!
//! The state Linux keeps in `struct aq_hw_rx_fltrs_s` is
//! [`AqHwRxFltrs`] (in `AqNicInner::aq_hw_rx_fltrs`); the rxnfc rule list
//! is kept sorted by location like Linux's `hlist`. Locations follow
//! Linux's layout: VLAN filters `AQ_RX_FIRST_LOC_FVLANID..=LAST` (0..=15),
//! ethertype / user-priority filters `AQ_RX_FIRST_LOC_FETHERT..=LAST`
//! (16..=31, the top `fet_reserved_count` taken by PTP), L3/L4 filters
//! `AQ_RX_FIRST_LOC_FL3L4..=LAST` (32..=39, the top
//! `fl3l4.reserved_count` taken by PTP; an IPv6 rule spans four and may
//! only sit at 32 or 36, and IPv4 and IPv6 rules never mix).
//!
//! The ethtool side (`aq_ethtool.c`, lane fw's `NicControl` impl) hands
//! rules over as `narf_net::nic::FlowRule` in extended mode
//! ([`AQ_RXNFC_CAPS`]); each is held here as an [`EthtoolRxFlowSpec`]
//! whose `h_u` / `m_u` are the raw `union ethtool_flow_union` bytes, so
//! every field Linux reads — including through the union views that do
//! not match the flow type — is read at Linux's offset, and
//! `aq_match_filter` is the same `memcmp`. Every function keeps its
//! Linux name; the `struct ethtool_rxnfc *cmd` arguments become the
//! rule (`aq_add_rxnfc_rule`), the location (`aq_del_rxnfc_rule`,
//! `aq_get_rxnfc_rule`) or the `rule_cnt` (`aq_get_rxnfc_all_rules`).
//!
//! Linux's `netdev_err` messages are not reproduced (the crate has no
//! netdev log sink); the errnos are.

// The ethtool entry points are called from lane fw's `NicControl` impl.
#![allow(dead_code)]

use alloc::vec::Vec;

use narf_net::nic::{
    FlowExtFields, FlowHeader, FlowRule, FlowSpec, Ip4Header, Ip6Header, RxnfcCaps, ETHER_FLOW,
    FLOW_EXT, FLOW_MAC_EXT, FLOW_RSS, IPV4_FLOW, IPV4_USER_FLOW, IPV6_FLOW, IPV6_USER_FLOW,
    RX_CLS_FLOW_DISC, SCTP_V4_FLOW, SCTP_V6_FLOW, TCP_V4_FLOW, TCP_V6_FLOW, UDP_V4_FLOW,
    UDP_V6_FLOW, VLAN_PRIO_MASK, VLAN_VID_MASK,
};

use crate::hw::{
    netif_f, AqResult, AqRxFilterL2, AqRxFilterL3l4, AqRxFilterType, AqRxFilterVlan, HwOp,
    NicError, AQ_RX_FIRST_LOC_FETHERT, AQ_RX_FIRST_LOC_FL3L4, AQ_RX_FIRST_LOC_FVLANID,
    AQ_RX_LAST_LOC_FETHERT, AQ_RX_LAST_LOC_FL3L4, AQ_RX_LAST_LOC_FVLANID, AQ_RX_MAX_RXNFC_LOC,
    AQ_RX_QUEUE_NOT_ASSIGNED, AQ_VLAN_FILTERS, AQ_VLAN_MAX_FILTERS, IFF_PROMISC,
};
use crate::hw_atl::utils_defs::{
    HW_ATL_GET_REG_LOCATION_FL3L4, HW_ATL_RX_ACTION_FL3F4_SHIFT, HW_ATL_RX_CNT_REG_ADDR_IPV6,
    HW_ATL_RX_DISCARD, HW_ATL_RX_ENABLE_CMP_DEST_ADDR_L3, HW_ATL_RX_ENABLE_CMP_DEST_PORT_L4,
    HW_ATL_RX_ENABLE_CMP_PROT_L4, HW_ATL_RX_ENABLE_CMP_SRC_ADDR_L3,
    HW_ATL_RX_ENABLE_CMP_SRC_PORT_L4, HW_ATL_RX_ENABLE_FLTR_L3L4, HW_ATL_RX_ENABLE_L3_IPV6,
    HW_ATL_RX_ENABLE_QUEUE_L3L4, HW_ATL_RX_HOST, HW_ATL_RX_QUEUE_FL3L4_SHIFT, HW_ATL_RX_SCTP,
    HW_ATL_RX_UDP,
};
use crate::nic::AqNicInner;

/// `IP_USER_FLOW` (uapi alias of `IPV4_USER_FLOW`).
pub const IP_USER_FLOW: u32 = IPV4_USER_FLOW;
/// `VLAN_N_VID`.
pub const VLAN_N_VID: u32 = 4096;
/// `VLAN_PRIO_SHIFT`.
pub const VLAN_PRIO_SHIFT: u32 = 13;
/// `IPPROTO_*` the user-flow approval accepts (`uapi/linux/in.h`).
const IPPROTO_IP: u8 = 0;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
const IPPROTO_SCTP: u8 = 132;

/// `sizeof(union ethtool_flow_union)`.
pub const ETHTOOL_FLOW_UNION_LEN: usize = 52;

/// Atlantic's RXNFC contract for `NicControl::rxnfc_caps`: locations
/// `0..=AQ_RX_MAX_RXNFC_LOC`, the lossless extended decoder (every
/// policy decision is `aq_check_rule`'s), and `ethtool_rxnfc.data`
/// left alone except by GRXCLSRLALL (`aq_get_rxnfc_all_rules`).
pub const AQ_RXNFC_CAPS: RxnfcCaps = RxnfcCaps {
    max_rules: (AQ_RX_MAX_RXNFC_LOC + 1) as u16,
    extended: true,
    table_size_in_data: false,
};

// ── struct ethtool_rx_flow_spec ─────────────────────────────────────

/// `struct ethtool_rx_flow_spec` as `aq_filters.c` keeps it
/// (`aq_rx_filter.aq_fsp`): `h_u` / `m_u` are the raw 52-byte
/// `union ethtool_flow_union` (network byte order, uapi layout);
/// `h_ext` / `m_ext` are `struct ethtool_flow_ext` with host-order
/// fields (the `be16_to_cpu` Linux applies is already done).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EthtoolRxFlowSpec {
    pub flow_type: u32,
    pub h_u: [u8; ETHTOOL_FLOW_UNION_LEN],
    pub h_ext: FlowExtFields,
    pub m_u: [u8; ETHTOOL_FLOW_UNION_LEN],
    pub m_ext: FlowExtFields,
    pub ring_cookie: u64,
    pub location: u32,
}

const FLOW_EXT_ZERO: FlowExtFields = FlowExtFields {
    h_dest: [0; 6],
    vlan_etype: 0,
    vlan_tci: 0,
    data: [0; 8],
};

fn be16(b: &[u8; ETHTOOL_FLOW_UNION_LEN], at: usize) -> u16 {
    u16::from_be_bytes([b[at], b[at + 1]])
}

fn be32(b: &[u8; ETHTOOL_FLOW_UNION_LEN], at: usize) -> u32 {
    u32::from_be_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

/// `flow_type` without the flag bits the header layout ignores.
const fn header_base(flow_type: u32) -> u32 {
    flow_type & !(FLOW_EXT | FLOW_MAC_EXT | FLOW_RSS)
}

/// The uapi `union ethtool_flow_union` bytes of `h` for `base`
/// (`ethhdr`; `ethtool_tcpip4_spec` / `_usrip4_spec`;
/// `ethtool_tcpip6_spec` / `_usrip6_spec`).
fn encode_flow_union(base: u32, h: &FlowHeader) -> [u8; ETHTOOL_FLOW_UNION_LEN] {
    let mut b = [0u8; ETHTOOL_FLOW_UNION_LEN];
    match h {
        FlowHeader::Ether { dst, src, proto } => {
            b[0..6].copy_from_slice(dst);
            b[6..12].copy_from_slice(src);
            b[12..14].copy_from_slice(&proto.to_be_bytes());
        }
        FlowHeader::Ip4(h) => {
            b[0..4].copy_from_slice(&h.src);
            b[4..8].copy_from_slice(&h.dst);
            if matches!(base, TCP_V4_FLOW | UDP_V4_FLOW | SCTP_V4_FLOW) {
                b[8..10].copy_from_slice(&h.src_port.to_be_bytes());
                b[10..12].copy_from_slice(&h.dst_port.to_be_bytes());
                b[12] = h.tos;
            } else {
                b[8..12].copy_from_slice(&h.l4_4_bytes);
                b[12] = h.tos;
                b[13] = h.ip_ver;
                b[14] = h.proto;
            }
        }
        FlowHeader::Ip6(h) => {
            b[0..16].copy_from_slice(&h.src);
            b[16..32].copy_from_slice(&h.dst);
            if matches!(base, TCP_V6_FLOW | UDP_V6_FLOW | SCTP_V6_FLOW) {
                b[32..34].copy_from_slice(&h.src_port.to_be_bytes());
                b[34..36].copy_from_slice(&h.dst_port.to_be_bytes());
                b[36] = h.tclass;
            } else {
                b[32..36].copy_from_slice(&h.l4_4_bytes);
                b[36] = h.tclass;
                b[37] = h.l4_proto;
            }
        }
    }
    b
}

/// The typed view of union bytes `b` for `base` (the inverse of
/// [`encode_flow_union`]; an unknown base reads as `ethhdr`).
fn decode_flow_union(base: u32, b: &[u8; ETHTOOL_FLOW_UNION_LEN]) -> FlowHeader {
    let a4 = |at: usize| -> [u8; 4] { [b[at], b[at + 1], b[at + 2], b[at + 3]] };
    let a16 = |at: usize| -> [u8; 16] {
        let mut a = [0u8; 16];
        a.copy_from_slice(&b[at..at + 16]);
        a
    };
    match base {
        TCP_V4_FLOW | UDP_V4_FLOW | SCTP_V4_FLOW => FlowHeader::Ip4(Ip4Header {
            src: a4(0),
            dst: a4(4),
            src_port: be16(b, 8),
            dst_port: be16(b, 10),
            tos: b[12],
            ..Ip4Header::default()
        }),
        IPV4_USER_FLOW | IPV4_FLOW => FlowHeader::Ip4(Ip4Header {
            src: a4(0),
            dst: a4(4),
            l4_4_bytes: a4(8),
            tos: b[12],
            ip_ver: b[13],
            proto: b[14],
            ..Ip4Header::default()
        }),
        TCP_V6_FLOW | UDP_V6_FLOW | SCTP_V6_FLOW => FlowHeader::Ip6(Ip6Header {
            src: a16(0),
            dst: a16(16),
            src_port: be16(b, 32),
            dst_port: be16(b, 34),
            tclass: b[36],
            ..Ip6Header::default()
        }),
        IPV6_USER_FLOW | IPV6_FLOW => FlowHeader::Ip6(Ip6Header {
            src: a16(0),
            dst: a16(16),
            l4_4_bytes: a4(32),
            tclass: b[36],
            l4_proto: b[37],
            ..Ip6Header::default()
        }),
        _ => {
            let mut dst = [0u8; 6];
            let mut src = [0u8; 6];
            dst.copy_from_slice(&b[0..6]);
            src.copy_from_slice(&b[6..12]);
            FlowHeader::Ether {
                dst,
                src,
                proto: be16(b, 12),
            }
        }
    }
}

impl EthtoolRxFlowSpec {
    /// The zeroed spec (`struct ethtool_rxnfc cmd = { 0 }`).
    pub const ZERO: Self = Self {
        flow_type: 0,
        h_u: [0; ETHTOOL_FLOW_UNION_LEN],
        h_ext: FLOW_EXT_ZERO,
        m_u: [0; ETHTOOL_FLOW_UNION_LEN],
        m_ext: FLOW_EXT_ZERO,
        ring_cookie: 0,
        location: 0,
    };

    /// The spec an extended-mode ETHTOOL_SRXCLSRLINS decoded into
    /// `rule` (`ring_cookie` = `RX_CLS_FLOW_DISC` for a drop rule, else
    /// the queue). `None` for a rule without a `spec`.
    pub fn from_rule(rule: &FlowRule) -> Option<Self> {
        let spec = rule.spec.as_ref()?;
        let base = header_base(spec.flow_type);
        Some(Self {
            flow_type: spec.flow_type,
            h_u: encode_flow_union(base, &spec.value),
            h_ext: spec.ext,
            m_u: encode_flow_union(base, &spec.mask),
            m_ext: spec.ext_mask,
            ring_cookie: if rule.drop {
                RX_CLS_FLOW_DISC
            } else {
                u64::from(rule.queue)
            },
            location: u32::from(rule.location),
        })
    }

    /// The `FlowRule` GRXCLSRULE encodes (`aq_get_rxnfc_rule`'s
    /// `memcpy`).
    pub fn to_rule(&self) -> FlowRule {
        let base = header_base(self.flow_type);
        let drop = self.ring_cookie == RX_CLS_FLOW_DISC;
        FlowRule {
            location: self.location as u16,
            queue: if drop { 0 } else { self.ring_cookie as u16 },
            drop,
            spec: Some(FlowSpec {
                flow_type: self.flow_type,
                value: decode_flow_union(base, &self.h_u),
                mask: decode_flow_union(base, &self.m_u),
                ext: self.h_ext,
                ext_mask: self.m_ext,
            }),
            ..FlowRule::default()
        }
    }

    /// `h_u.ether_spec.h_proto` (host order).
    pub fn ether_h_proto(&self) -> u16 {
        be16(&self.h_u, 12)
    }
    /// `m_u.ether_spec.h_proto` (host order).
    pub fn ether_m_proto(&self) -> u16 {
        be16(&self.m_u, 12)
    }
    /// `h_u.tcp_ip4_spec.tos`.
    pub fn tcp_ip4_tos(&self) -> u8 {
        self.h_u[12]
    }
    /// `h_u.tcp_ip6_spec.tclass`.
    pub fn tcp_ip6_tclass(&self) -> u8 {
        self.h_u[36]
    }
    /// `h_u.usr_ip4_spec.proto`.
    pub fn usr_ip4_proto(&self) -> u8 {
        self.h_u[14]
    }
    /// `h_u.usr_ip6_spec.l4_proto`.
    pub fn usr_ip6_l4_proto(&self) -> u8 {
        self.h_u[37]
    }
    /// `ntohl(h_u.tcp_ip4_spec.ip4src)` / `ip4dst`.
    pub fn tcp_ip4_src(&self) -> u32 {
        be32(&self.h_u, 0)
    }
    pub fn tcp_ip4_dst(&self) -> u32 {
        be32(&self.h_u, 4)
    }
    /// `ntohs(h_u.tcp_ip4_spec.psrc)` / `pdst`.
    pub fn tcp_ip4_psrc(&self) -> u16 {
        be16(&self.h_u, 8)
    }
    pub fn tcp_ip4_pdst(&self) -> u16 {
        be16(&self.h_u, 10)
    }
    /// `ntohl(h_u.tcp_ip6_spec.ip6src[i])` / `ip6dst[i]`.
    pub fn tcp_ip6_src(&self, i: usize) -> u32 {
        be32(&self.h_u, 4 * i)
    }
    pub fn tcp_ip6_dst(&self, i: usize) -> u32 {
        be32(&self.h_u, 16 + 4 * i)
    }
    /// `ntohs(h_u.tcp_ip6_spec.psrc)` / `pdst`.
    pub fn tcp_ip6_psrc(&self) -> u16 {
        be16(&self.h_u, 32)
    }
    pub fn tcp_ip6_pdst(&self) -> u16 {
        be16(&self.h_u, 34)
    }
}

// ── struct aq_rx_filter / aq_hw_rx_fltrs_s ──────────────────────────

/// `struct aq_rx_filter`: the rule's filter kind (set by
/// `aq_add_del_rule`) and its flow spec.
#[derive(Clone, Debug)]
pub struct AqRxFilter {
    pub type_: AqRxFilterType,
    pub aq_fsp: EthtoolRxFlowSpec,
}

/// `struct aq_hw_rx_fl3l4`.
#[derive(Copy, Clone, Debug, Default)]
pub struct AqHwRxFl3l4 {
    pub active_ipv4: u8,
    pub active_ipv6: u8,
    pub is_ipv6: u8,
    pub reserved_count: u8,
}

/// `struct aq_hw_rx_fltrs_s`.
#[derive(Clone, Debug, Default)]
pub struct AqHwRxFltrs {
    /// `filter_list`, sorted by location.
    pub filter_list: Vec<AqRxFilter>,
    pub active_filters: u16,
    /// `fl2.aq_vlans`.
    pub fl2_vlans: [AqRxFilterVlan; AQ_VLAN_FILTERS],
    pub fl3l4: AqHwRxFl3l4,
    pub fet_reserved_count: u8,
}

// ── VLAN bitmap (`unsigned long active_vlans[BITS_TO_LONGS(VLAN_N_VID)]`)

/// `test_bit`.
pub(crate) fn test_bit(nr: u32, bm: &[u64; 64]) -> bool {
    nr < VLAN_N_VID && bm[(nr / 64) as usize] >> (nr % 64) & 1 != 0
}

/// `set_bit`.
pub(crate) fn set_bit(nr: u32, bm: &mut [u64; 64]) {
    if nr < VLAN_N_VID {
        bm[(nr / 64) as usize] |= 1 << (nr % 64);
    }
}

/// `clear_bit`.
pub(crate) fn clear_bit(nr: u32, bm: &mut [u64; 64]) {
    if nr < VLAN_N_VID {
        bm[(nr / 64) as usize] &= !(1 << (nr % 64));
    }
}

/// `find_next_bit(addr, size, offset)`: `size` when none is set.
pub(crate) fn find_next_bit(bm: &[u64; 64], size: u32, offset: u32) -> u32 {
    let size = size.min(VLAN_N_VID);
    let mut i = offset;
    while i < size {
        let w = bm[(i / 64) as usize] >> (i % 64);
        if w != 0 {
            return (i + w.trailing_zeros()).min(size);
        }
        i = (i / 64 + 1) * 64;
    }
    size
}

/// `bitmap_weight(addr, VLAN_N_VID)`.
pub(crate) fn bitmap_weight(bm: &[u64; 64]) -> u32 {
    bm.iter().map(|w| w.count_ones()).sum()
}

// ── rule validation ─────────────────────────────────────────────────

/// `aq_rule_is_approve`: the flow types the filters implement; for the
/// user flows only TCP / UDP / SCTP / IP.
fn aq_rule_is_approve(fsp: &EthtoolRxFlowSpec) -> bool {
    if fsp.flow_type & FLOW_MAC_EXT != 0 {
        return false;
    }

    match fsp.flow_type & !FLOW_EXT {
        ETHER_FLOW | TCP_V4_FLOW | UDP_V4_FLOW | SCTP_V4_FLOW | TCP_V6_FLOW | UDP_V6_FLOW
        | SCTP_V6_FLOW | IPV4_FLOW | IPV6_FLOW => true,
        IP_USER_FLOW => matches!(
            fsp.usr_ip4_proto(),
            IPPROTO_TCP | IPPROTO_UDP | IPPROTO_SCTP | IPPROTO_IP
        ),
        IPV6_USER_FLOW => matches!(
            fsp.usr_ip6_l4_proto(),
            IPPROTO_TCP | IPPROTO_UDP | IPPROTO_SCTP | IPPROTO_IP
        ),
        _ => false,
    }
}

/// `aq_match_filter`: same flow type and byte-identical `h_u`, `h_ext`,
/// `m_u`, `m_ext`.
fn aq_match_filter(fsp1: &EthtoolRxFlowSpec, fsp2: &EthtoolRxFlowSpec) -> bool {
    fsp1.flow_type == fsp2.flow_type
        && fsp1.h_u == fsp2.h_u
        && fsp1.h_ext == fsp2.h_ext
        && fsp1.m_u == fsp2.m_u
        && fsp1.m_ext == fsp2.m_ext
}

/// `aq_rule_already_exists`: an identical rule at another location
/// ("ethtool: This filter is already set").
fn aq_rule_already_exists(nic: &AqNicInner, fsp: &EthtoolRxFlowSpec) -> bool {
    nic.aq_hw_rx_fltrs
        .filter_list
        .iter()
        .filter(|rule| rule.aq_fsp.location != fsp.location)
        .any(|rule| aq_match_filter(&rule.aq_fsp, fsp))
}

/// `aq_check_approve_fl3l4`: the location is inside the user L3/L4
/// range (below the PTP reservations), IPv4 and IPv6 rules do not mix
/// (flipping `is_ipv6` back on refusal, as Linux does), and an IPv6
/// rule sits at `AQ_RX_FIRST_LOC_FL3L4` or `+ 4`.
fn aq_check_approve_fl3l4(nic: &mut AqNicInner, fsp: &EthtoolRxFlowSpec) -> AqResult {
    let last_location =
        AQ_RX_LAST_LOC_FL3L4.wrapping_sub(u32::from(nic.aq_hw_rx_fltrs.fl3l4.reserved_count));
    let fl3l4 = &mut nic.aq_hw_rx_fltrs.fl3l4;

    if fsp.location < AQ_RX_FIRST_LOC_FL3L4 || fsp.location > last_location {
        // "ethtool: location must be in range [%d, %d]"
        return Err(NicError::Invalid);
    }
    if fl3l4.is_ipv6 != 0 && fl3l4.active_ipv4 != 0 {
        fl3l4.is_ipv6 = 0;
        // "ethtool: mixing ipv4 and ipv6 is not allowed"
        return Err(NicError::Invalid);
    } else if fl3l4.is_ipv6 == 0 && fl3l4.active_ipv6 != 0 {
        fl3l4.is_ipv6 = 1;
        // "ethtool: mixing ipv4 and ipv6 is not allowed"
        return Err(NicError::Invalid);
    } else if fl3l4.is_ipv6 != 0
        && fsp.location != AQ_RX_FIRST_LOC_FL3L4 + 4
        && fsp.location != AQ_RX_FIRST_LOC_FL3L4
    {
        // "ethtool: The specified location for ipv6 must be %d or %d"
        return Err(NicError::Invalid);
    }

    Ok(())
}

/// `aq_check_approve_fl2`: the location is inside the user ethertype
/// range (below the PTP reservations); a user-priority rule needs an
/// ethertype mask.
fn aq_check_approve_fl2(nic: &AqNicInner, fsp: &EthtoolRxFlowSpec) -> AqResult {
    let last_location =
        AQ_RX_LAST_LOC_FETHERT.wrapping_sub(u32::from(nic.aq_hw_rx_fltrs.fet_reserved_count));

    if fsp.location < AQ_RX_FIRST_LOC_FETHERT || fsp.location > last_location {
        // "ethtool: location must be in range [%d, %d]"
        return Err(NicError::Invalid);
    }

    if fsp.m_ext.vlan_tci == VLAN_PRIO_MASK && fsp.ether_m_proto() == 0 {
        // "ethtool: proto (ether_type) parameter must be specified"
        return Err(NicError::Invalid);
    }

    Ok(())
}

/// `aq_check_approve_fvlan`: the location is a VLAN filter, the VLAN
/// is registered when the VLAN filter feature is on, and the queue is
/// at most `num_rss_queues * tcs`.
fn aq_check_approve_fvlan(nic: &AqNicInner, fsp: &EthtoolRxFlowSpec) -> AqResult {
    let cfg = &nic.hw.cfg;

    if fsp.location < AQ_RX_FIRST_LOC_FVLANID || fsp.location > AQ_RX_LAST_LOC_FVLANID {
        // "ethtool: location must be in range [%d, %d]"
        return Err(NicError::Invalid);
    }

    if nic.ndev.features & netif_f::HW_VLAN_CTAG_FILTER != 0
        && !test_bit(
            u32::from(fsp.h_ext.vlan_tci & VLAN_VID_MASK),
            &nic.active_vlans,
        )
    {
        // "ethtool: unknown vlan-id specified"
        return Err(NicError::Invalid);
    }

    if fsp.ring_cookie > u64::from(cfg.num_rss_queues) * u64::from(cfg.tcs) {
        // "ethtool: queue number must be in range [0, %d]"
        return Err(NicError::Invalid);
    }
    Ok(())
}

/// `aq_is_ipv6_flow_type`.
fn aq_is_ipv6_flow_type(fsp: &EthtoolRxFlowSpec) -> bool {
    matches!(
        fsp.flow_type & !FLOW_EXT,
        TCP_V6_FLOW | UDP_V6_FLOW | SCTP_V6_FLOW | IPV6_FLOW | IPV6_USER_FLOW
    )
}

/// `aq_check_filter`: with `FLOW_EXT`, the `m_ext.vlan_tci` mask picks
/// a VLAN-id filter (`VLAN_VID_MASK`) or a user-priority ethertype
/// filter (`VLAN_PRIO_MASK`); otherwise the flow type picks ethertype /
/// L3L4 (IPv4) / L3L4 (IPv6), noting the family in `fl3l4.is_ipv6`.
fn aq_check_filter(nic: &mut AqNicInner, fsp: &EthtoolRxFlowSpec) -> AqResult {
    if fsp.flow_type & FLOW_EXT != 0 {
        if fsp.m_ext.vlan_tci == VLAN_VID_MASK {
            aq_check_approve_fvlan(nic, fsp)
        } else if fsp.m_ext.vlan_tci == VLAN_PRIO_MASK {
            aq_check_approve_fl2(nic, fsp)
        } else {
            // "ethtool: invalid vlan mask 0x%x specified"
            Err(NicError::Invalid)
        }
    } else {
        match fsp.flow_type & !FLOW_EXT {
            ETHER_FLOW => aq_check_approve_fl2(nic, fsp),
            TCP_V4_FLOW | UDP_V4_FLOW | SCTP_V4_FLOW | IPV4_FLOW | IP_USER_FLOW => {
                nic.aq_hw_rx_fltrs.fl3l4.is_ipv6 = 0;
                aq_check_approve_fl3l4(nic, fsp)
            }
            TCP_V6_FLOW | UDP_V6_FLOW | SCTP_V6_FLOW | IPV6_FLOW | IPV6_USER_FLOW => {
                nic.aq_hw_rx_fltrs.fl3l4.is_ipv6 = 1;
                aq_check_approve_fl3l4(nic, fsp)
            }
            // "ethtool: unknown flow-type specified"
            _ => Err(NicError::Invalid),
        }
    }
}

/// `aq_rule_is_not_support`: NTUPLE off, an unimplemented flow type, a
/// TOS / traffic class (read through both `tcp_ip4_spec.tos` and
/// `tcp_ip6_spec.tclass`, whatever the flow type), or `FLOW_MAC_EXT`.
fn aq_rule_is_not_support(nic: &AqNicInner, fsp: &EthtoolRxFlowSpec) -> bool {
    if nic.ndev.features & netif_f::NTUPLE == 0 {
        // "ethtool: Please, to enable the RX flow control: ethtool -K %s ntuple on"
        true
    } else if !aq_rule_is_approve(fsp) {
        // "ethtool: The specified flow type is not supported"
        true
    } else if fsp.flow_type & !FLOW_EXT != ETHER_FLOW
        && (fsp.tcp_ip4_tos() != 0 || fsp.tcp_ip6_tclass() != 0)
    {
        // "ethtool: The specified tos tclass are not supported"
        true
    } else {
        // "ethtool: MAC_EXT is not supported"
        fsp.flow_type & FLOW_MAC_EXT != 0
    }
}

/// `aq_rule_is_not_correct`: location past `AQ_RX_MAX_RXNFC_LOC`, a
/// filter-specific refusal, or a queue `>= num_rss_queues * tcs`.
fn aq_rule_is_not_correct(nic: &mut AqNicInner, fsp: &EthtoolRxFlowSpec) -> bool {
    if fsp.location > AQ_RX_MAX_RXNFC_LOC {
        // "ethtool: The specified number %u rule is invalid"
        true
    } else if aq_check_filter(nic, fsp).is_err() {
        true
    } else if fsp.ring_cookie != RX_CLS_FLOW_DISC {
        let cfg = &nic.hw.cfg;
        // "ethtool: The specified action is invalid."
        fsp.ring_cookie >= u64::from(cfg.num_rss_queues) * u64::from(cfg.tcs)
    } else {
        false
    }
}

/// `aq_check_rule`: `-EINVAL`, then `-EOPNOTSUPP`, then `-EEXIST`.
fn aq_check_rule(nic: &mut AqNicInner, fsp: &EthtoolRxFlowSpec) -> AqResult {
    if aq_rule_is_not_correct(nic, fsp) {
        Err(NicError::Invalid)
    } else if aq_rule_is_not_support(nic, fsp) {
        Err(NicError::NotSupported)
    } else if aq_rule_already_exists(nic, fsp) {
        Err(NicError::Exists)
    } else {
        Ok(())
    }
}

// ── L2 ethertype / user-priority filters ────────────────────────────

/// `aq_set_data_fl2`.
fn aq_set_data_fl2(fsp: &EthtoolRxFlowSpec) -> AqRxFilterL2 {
    AqRxFilterL2 {
        location: fsp.location.wrapping_sub(AQ_RX_FIRST_LOC_FETHERT) as u8,
        queue: if fsp.ring_cookie != RX_CLS_FLOW_DISC {
            fsp.ring_cookie as i8
        } else {
            -1
        },
        ethertype: fsp.ether_h_proto(),
        user_priority_en: u8::from(fsp.m_ext.vlan_tci == VLAN_PRIO_MASK),
        user_priority: ((u32::from(fsp.h_ext.vlan_tci) & u32::from(VLAN_PRIO_MASK))
            >> VLAN_PRIO_SHIFT) as u8,
    }
}

/// `aq_add_del_fether`.
fn aq_add_del_fether(nic: &mut AqNicInner, fsp: &EthtoolRxFlowSpec, add: bool) -> AqResult {
    let data = aq_set_data_fl2(fsp);
    let ops = nic.aq_hw_ops;

    if !ops.supports(HwOp::FilterL2Set) {
        return Err(NicError::NotSupported);
    }
    if !ops.supports(HwOp::FilterL2Clear) {
        return Err(NicError::NotSupported);
    }

    if add {
        ops.hw_filter_l2_set(&mut nic.hw, &data)
    } else {
        ops.hw_filter_l2_clear(&mut nic.hw, &data)
    }
}

// ── VLAN filters ────────────────────────────────────────────────────

/// `aq_fvlan_is_busy`: a rule-owned (queue-assigned) filter already
/// holds `vlan`.
fn aq_fvlan_is_busy(aq_vlans: &[AqRxFilterVlan; AQ_VLAN_FILTERS], vlan: u32) -> bool {
    aq_vlans.iter().any(|v| {
        v.enable != 0
            && u32::from(v.queue) != AQ_RX_QUEUE_NOT_ASSIGNED
            && u32::from(v.vlan_id) == vlan
    })
}

/// `aq_fvlan_rebuild`: rebuild the VLAN filter array so the filters
/// with an assigned queue (rxnfc rules) keep precedence over the plain
/// interface VLANs, which fill every other slot in VID order.
fn aq_fvlan_rebuild(active_vlans: &[u64; 64], aq_vlans: &mut [AqRxFilterVlan; AQ_VLAN_FILTERS]) {
    let mut vlan: i32 = -1;

    for i in 0..AQ_VLAN_FILTERS {
        if aq_vlans[i].enable != 0 && u32::from(aq_vlans[i].queue) != AQ_RX_QUEUE_NOT_ASSIGNED {
            continue;
        }
        // `do { ... } while (vlan_busy && vlan != VLAN_N_VID)`.
        loop {
            vlan = find_next_bit(active_vlans, VLAN_N_VID, (vlan + 1) as u32) as i32;
            if vlan == VLAN_N_VID as i32 {
                aq_vlans[i].enable = 0;
                aq_vlans[i].queue = AQ_RX_QUEUE_NOT_ASSIGNED as u8;
                aq_vlans[i].vlan_id = 0;
                // Linux's `continue` lands on the loop test, which
                // fails with `vlan == VLAN_N_VID`.
                break;
            }

            let vlan_busy = aq_fvlan_is_busy(aq_vlans, vlan as u32);
            if !vlan_busy {
                aq_vlans[i].enable = 1;
                aq_vlans[i].queue = AQ_RX_QUEUE_NOT_ASSIGNED as u8;
                aq_vlans[i].vlan_id = vlan as u16;
                break;
            }
        }
    }
}

/// `aq_set_data_fvlan`: clear the rule's slot; on add, disable any plain
/// filter for the same VID and program the slot with the rule's VID and
/// queue (`ring_cookie & 0x1F`).
fn aq_set_data_fvlan(
    fsp: &EthtoolRxFlowSpec,
    aq_vlans: &mut [AqRxFilterVlan; AQ_VLAN_FILTERS],
    add: bool,
) {
    let location = fsp.location.wrapping_sub(AQ_RX_FIRST_LOC_FVLANID) as usize;
    let Some(slot) = aq_vlans.get_mut(location) else {
        return;
    };
    *slot = AqRxFilterVlan::ZERO;

    if !add {
        return;
    }

    // Remove the VLAN if it was in the table without a queue assignment.
    let vid = fsp.h_ext.vlan_tci & VLAN_VID_MASK;
    for v in aq_vlans.iter_mut() {
        if v.vlan_id == vid {
            v.enable = 0;
        }
    }

    let v = &mut aq_vlans[location];
    v.location = location as u8;
    v.vlan_id = vid;
    v.queue = (fsp.ring_cookie & 0x1F) as u8;
    v.enable = 1;
}

/// `aq_del_fvlan_by_vlan`: delete the rxnfc rule for `vlan_id` — the
/// first rule whose `h_ext.vlan_tci` equals it, if that rule is a VLAN
/// rule; `-ENOENT` otherwise.
pub fn aq_del_fvlan_by_vlan(nic: &mut AqNicInner, vlan_id: u16) -> AqResult {
    let rule = nic
        .aq_hw_rx_fltrs
        .filter_list
        .iter()
        .find(|rule| rule.aq_fsp.h_ext.vlan_tci == vlan_id);
    if let Some(rule) = rule {
        if rule.type_ == AqRxFilterType::Vlan && rule.aq_fsp.h_ext.vlan_tci == vlan_id {
            let location = rule.aq_fsp.location;
            return aq_del_rxnfc_rule(nic, location);
        }
    }

    Err(NicError::NoEntry)
}

/// `aq_add_del_fvlan`.
fn aq_add_del_fvlan(nic: &mut AqNicInner, fsp: &EthtoolRxFlowSpec, add: bool) -> AqResult {
    if !nic.aq_hw_ops.supports(HwOp::FilterVlanSet) {
        return Err(NicError::NotSupported);
    }

    aq_set_data_fvlan(fsp, &mut nic.aq_hw_rx_fltrs.fl2_vlans, add);

    aq_filters_vlans_update(nic)
}

// ── L3/L4 filters ───────────────────────────────────────────────────

/// `aq_set_data_fl3l4`: the legacy (B0-format) L3/L4 command for `fsp`
/// at register `location` — enable, L4 protocol compare (TCP / UDP /
/// SCTP flows), the addresses (IPv6: all four words + the IPv6 bit),
/// the ports (TCP / UDP / SCTP flows), a compare bit per nonzero field,
/// and HOST to `ring_cookie`'s queue or DISCARD. A delete leaves only
/// `is_ipv6` and `location`. Exported, as in Linux, for `aq_ptp.c`.
pub fn aq_set_data_fl3l4(
    fsp: &EthtoolRxFlowSpec,
    data: &mut AqRxFilterL3l4,
    location: i32,
    add: bool,
) -> AqResult {
    let flow = fsp.flow_type & !FLOW_EXT;

    *data = AqRxFilterL3l4::ZERO;

    data.is_ipv6 = u8::from(aq_is_ipv6_flow_type(fsp));
    data.location = location as u8;

    if !add {
        return Ok(());
    }

    data.cmd |= HW_ATL_RX_ENABLE_FLTR_L3L4;

    match flow {
        TCP_V4_FLOW | TCP_V6_FLOW => {
            data.cmd |= HW_ATL_RX_ENABLE_CMP_PROT_L4;
        }
        UDP_V4_FLOW | UDP_V6_FLOW => {
            data.cmd |= HW_ATL_RX_UDP;
            data.cmd |= HW_ATL_RX_ENABLE_CMP_PROT_L4;
        }
        SCTP_V4_FLOW | SCTP_V6_FLOW => {
            data.cmd |= HW_ATL_RX_SCTP;
            data.cmd |= HW_ATL_RX_ENABLE_CMP_PROT_L4;
        }
        _ => {}
    }

    if data.is_ipv6 == 0 {
        data.ip_src[0] = fsp.tcp_ip4_src();
        data.ip_dst[0] = fsp.tcp_ip4_dst();
    } else {
        for i in 0..HW_ATL_RX_CNT_REG_ADDR_IPV6 as usize {
            data.ip_dst[i] = fsp.tcp_ip6_dst(i);
            data.ip_src[i] = fsp.tcp_ip6_src(i);
        }
        data.cmd |= HW_ATL_RX_ENABLE_L3_IPV6;
    }
    if matches!(flow, TCP_V4_FLOW | UDP_V4_FLOW | SCTP_V4_FLOW) {
        data.p_dst = fsp.tcp_ip4_pdst();
        data.p_src = fsp.tcp_ip4_psrc();
    }
    if matches!(flow, TCP_V6_FLOW | UDP_V6_FLOW | SCTP_V6_FLOW) {
        data.p_dst = fsp.tcp_ip6_pdst();
        data.p_src = fsp.tcp_ip6_psrc();
    }
    if data.ip_src[0] != 0
        || (data.is_ipv6 != 0
            && (data.ip_src[1] != 0 || data.ip_src[2] != 0 || data.ip_src[3] != 0))
    {
        data.cmd |= HW_ATL_RX_ENABLE_CMP_SRC_ADDR_L3;
    }
    if data.ip_dst[0] != 0
        || (data.is_ipv6 != 0
            && (data.ip_dst[1] != 0 || data.ip_dst[2] != 0 || data.ip_dst[3] != 0))
    {
        data.cmd |= HW_ATL_RX_ENABLE_CMP_DEST_ADDR_L3;
    }
    if data.p_dst != 0 {
        data.cmd |= HW_ATL_RX_ENABLE_CMP_DEST_PORT_L4;
    }
    if data.p_src != 0 {
        data.cmd |= HW_ATL_RX_ENABLE_CMP_SRC_PORT_L4;
    }
    if fsp.ring_cookie != RX_CLS_FLOW_DISC {
        data.cmd |= HW_ATL_RX_HOST << HW_ATL_RX_ACTION_FL3F4_SHIFT;
        data.cmd |= (fsp.ring_cookie as u32) << HW_ATL_RX_QUEUE_FL3L4_SHIFT;
        data.cmd |= HW_ATL_RX_ENABLE_QUEUE_L3L4;
    } else {
        data.cmd |= HW_ATL_RX_DISCARD << HW_ATL_RX_ACTION_FL3F4_SHIFT;
    }

    Ok(())
}

/// `aq_set_fl3l4`.
fn aq_set_fl3l4(nic: &mut AqNicInner, data: &AqRxFilterL3l4) -> AqResult {
    let ops = nic.aq_hw_ops;
    if !ops.supports(HwOp::FilterL3l4Set) {
        return Err(NicError::NotSupported);
    }

    ops.hw_filter_l3l4_set(&mut nic.hw, data)
}

/// `aq_add_del_fl3l4`: program the L3/L4 filter, then track the slot in
/// `active_ipv4` (bit per location) or `active_ipv6` (bit per four).
fn aq_add_del_fl3l4(nic: &mut AqNicInner, fsp: &EthtoolRxFlowSpec, add: bool) -> AqResult {
    if fsp.location < AQ_RX_FIRST_LOC_FL3L4 || fsp.location > AQ_RX_LAST_LOC_FL3L4 {
        return Err(NicError::Invalid);
    }

    let location = HW_ATL_GET_REG_LOCATION_FL3L4(fsp.location);

    let mut data = AqRxFilterL3l4::ZERO;
    let _ = aq_set_data_fl3l4(fsp, &mut data, location as i32, add);

    aq_set_fl3l4(nic, &data)?;

    let fl3l4 = &mut nic.aq_hw_rx_fltrs.fl3l4;
    if add {
        if data.is_ipv6 == 0 {
            fl3l4.active_ipv4 |= 1 << data.location;
        } else {
            fl3l4.active_ipv6 |= 1 << (data.location / 4);
        }
    } else if data.is_ipv6 == 0 {
        fl3l4.active_ipv4 &= !(1 << data.location);
    } else {
        fl3l4.active_ipv6 &= !(1 << (data.location / 4));
    }

    Ok(())
}

// ── the rule table ──────────────────────────────────────────────────

/// `aq_add_del_rule`: classify the rule at list index `idx` (setting its
/// `type`), then add or delete its hardware filter.
fn aq_add_del_rule(nic: &mut AqNicInner, idx: usize, add: bool) -> AqResult {
    let fsp = nic.aq_hw_rx_fltrs.filter_list[idx].aq_fsp;
    let set_type = |nic: &mut AqNicInner, t: AqRxFilterType| {
        nic.aq_hw_rx_fltrs.filter_list[idx].type_ = t;
    };

    if fsp.flow_type & FLOW_EXT != 0 {
        if fsp.m_ext.vlan_tci == VLAN_VID_MASK {
            set_type(nic, AqRxFilterType::Vlan);
            aq_add_del_fvlan(nic, &fsp, add)
        } else if fsp.m_ext.vlan_tci == VLAN_PRIO_MASK {
            set_type(nic, AqRxFilterType::Ethertype);
            aq_add_del_fether(nic, &fsp, add)
        } else {
            Err(NicError::Invalid)
        }
    } else {
        match fsp.flow_type & !FLOW_EXT {
            ETHER_FLOW => {
                set_type(nic, AqRxFilterType::Ethertype);
                aq_add_del_fether(nic, &fsp, add)
            }
            TCP_V4_FLOW | UDP_V4_FLOW | SCTP_V4_FLOW | IP_USER_FLOW | TCP_V6_FLOW | UDP_V6_FLOW
            | SCTP_V6_FLOW | IPV6_USER_FLOW => {
                set_type(nic, AqRxFilterType::L3l4);
                aq_add_del_fl3l4(nic, &fsp, add)
            }
            _ => Err(NicError::Invalid),
        }
    }
}

/// `aq_update_table_filters`: remove (hardware first, its error
/// ignored) any rule already at `index`, then insert `aq_rx_fltr` in
/// location order. Returns the new rule's list index.
fn aq_update_table_filters(nic: &mut AqNicInner, aq_rx_fltr: AqRxFilter, index: u32) -> usize {
    let list = &nic.aq_hw_rx_fltrs.filter_list;
    let pos = list
        .iter()
        .position(|rule| rule.aq_fsp.location >= index)
        .unwrap_or(list.len());

    if pos < list.len() && list[pos].aq_fsp.location == index {
        let _ = aq_add_del_rule(nic, pos, false);
        nic.aq_hw_rx_fltrs.filter_list.remove(pos);
        nic.aq_hw_rx_fltrs.active_filters = nic.aq_hw_rx_fltrs.active_filters.wrapping_sub(1);
    }

    nic.aq_hw_rx_fltrs.filter_list.insert(pos, aq_rx_fltr);
    nic.aq_hw_rx_fltrs.active_filters = nic.aq_hw_rx_fltrs.active_filters.wrapping_add(1);

    pos
}

/// `aq_get_rxnfc_count_all_rules` (ETHTOOL_GRXCLSRLCNT `rule_cnt`).
pub fn aq_get_rxnfc_count_all_rules(nic: &AqNicInner) -> u16 {
    nic.aq_hw_rx_fltrs.active_filters
}

/// `aq_get_hw_rx_fltrs`.
pub fn aq_get_hw_rx_fltrs(nic: &mut AqNicInner) -> &mut AqHwRxFltrs {
    &mut nic.aq_hw_rx_fltrs
}

/// `aq_add_rxnfc_rule` (ETHTOOL_SRXCLSRLINS): `aq_check_rule`, then
/// replace any rule at the location and program the new one; a
/// hardware refusal drops the new rule again (the replaced one stays
/// gone, as in Linux).
pub fn aq_add_rxnfc_rule(nic: &mut AqNicInner, cmd: &FlowRule) -> AqResult {
    let Some(fsp) = EthtoolRxFlowSpec::from_rule(cmd) else {
        return Err(NicError::Invalid);
    };

    aq_check_rule(nic, &fsp)?;

    // kzalloc_obj(*aq_rx_fltr) == NULL → -ENOMEM.
    if nic.aq_hw_rx_fltrs.filter_list.try_reserve(1).is_err() {
        return Err(NicError::NoMemory);
    }
    let aq_rx_fltr = AqRxFilter {
        type_: AqRxFilterType::Ethertype,
        aq_fsp: fsp,
    };

    let pos = aq_update_table_filters(nic, aq_rx_fltr, fsp.location);

    if let Err(e) = aq_add_del_rule(nic, pos, true) {
        nic.aq_hw_rx_fltrs.filter_list.remove(pos);
        nic.aq_hw_rx_fltrs.active_filters = nic.aq_hw_rx_fltrs.active_filters.wrapping_sub(1);
        return Err(e);
    }

    Ok(())
}

/// `aq_del_rxnfc_rule` (ETHTOOL_SRXCLSRLDEL, `cmd->fs.location`):
/// `-EINVAL` without a rule there; otherwise the hardware delete's
/// result, the rule being dropped either way.
pub fn aq_del_rxnfc_rule(nic: &mut AqNicInner, location: u32) -> AqResult {
    let Some(pos) = nic
        .aq_hw_rx_fltrs
        .filter_list
        .iter()
        .position(|rule| rule.aq_fsp.location == location)
    else {
        return Err(NicError::Invalid);
    };

    let err = aq_add_del_rule(nic, pos, false);
    nic.aq_hw_rx_fltrs.filter_list.remove(pos);
    nic.aq_hw_rx_fltrs.active_filters = nic.aq_hw_rx_fltrs.active_filters.wrapping_sub(1);
    err
}

/// `aq_get_rxnfc_rule` (ETHTOOL_GRXCLSRULE, `cmd->fs.location`): the
/// stored spec, `-EINVAL` without a rule there.
pub fn aq_get_rxnfc_rule(nic: &AqNicInner, location: u32) -> AqResult<FlowRule> {
    let rule = nic
        .aq_hw_rx_fltrs
        .filter_list
        .iter()
        .find(|rule| location <= rule.aq_fsp.location);

    match rule {
        Some(rule) if rule.aq_fsp.location == location => Ok(rule.aq_fsp.to_rule()),
        _ => Err(NicError::Invalid),
    }
}

/// `aq_get_rxnfc_all_rules` (ETHTOOL_GRXCLSRLALL): the rule locations
/// in order, `-EMSGSIZE` when there are more than `rule_cnt`. Linux also
/// sets `cmd->data` to [`aq_get_rxnfc_count_all_rules`] and `cmd->rule_cnt`
/// to the returned length.
pub fn aq_get_rxnfc_all_rules(nic: &AqNicInner, rule_cnt: u32) -> AqResult<Vec<u32>> {
    let mut rule_locs = Vec::new();

    for rule in nic.aq_hw_rx_fltrs.filter_list.iter() {
        if rule_locs.len() as u64 == u64::from(rule_cnt) {
            return Err(NicError::MsgSize);
        }
        rule_locs.push(rule.aq_fsp.location);
    }

    Ok(rule_locs)
}

/// `aq_clear_rxnfc_all_rules` (NTUPLE off, `aq_pci_remove`): delete every
/// rule's hardware filter and the rule, stopping at the first error.
pub fn aq_clear_rxnfc_all_rules(nic: &mut AqNicInner) -> AqResult {
    while !nic.aq_hw_rx_fltrs.filter_list.is_empty() {
        aq_add_del_rule(nic, 0, false)?;
        nic.aq_hw_rx_fltrs.filter_list.remove(0);
        nic.aq_hw_rx_fltrs.active_filters = nic.aq_hw_rx_fltrs.active_filters.wrapping_sub(1);
    }

    Ok(())
}

/// `aq_reapply_rxnfc_all_rules` (`aq_nic_start`): program every rule
/// again, stopping at the first error.
pub fn aq_reapply_rxnfc_all_rules(nic: &mut AqNicInner) -> AqResult {
    for idx in 0..nic.aq_hw_rx_fltrs.filter_list.len() {
        aq_add_del_rule(nic, idx, true)?;
    }

    Ok(())
}

// ── VLAN filter offload ─────────────────────────────────────────────

/// `aq_filters_vlans_update`: rebuild the VLAN filter array from the
/// rules and `active_vlans`; with `NETIF_F_HW_VLAN_CTAG_FILTER`, program
/// it under VLAN promiscuous mode and then leave promiscuous mode only
/// when 1..=`AQ_VLAN_MAX_FILTERS` VLANs are active (and the interface is
/// not promiscuous) — more VLANs than filters keep VLAN promiscuous on
/// (`is_vlan_force_promisc`).
pub fn aq_filters_vlans_update(nic: &mut AqNicInner) -> AqResult {
    let ops = nic.aq_hw_ops;
    let mut hweight = 0;

    if !ops.supports(HwOp::FilterVlanSet) {
        return Err(NicError::NotSupported);
    }
    if !ops.supports(HwOp::FilterVlanCtrl) {
        return Err(NicError::NotSupported);
    }

    aq_fvlan_rebuild(&nic.active_vlans, &mut nic.aq_hw_rx_fltrs.fl2_vlans);

    let ctag_filter = nic.ndev.features & netif_f::HW_VLAN_CTAG_FILTER != 0;
    if ctag_filter {
        hweight = bitmap_weight(&nic.active_vlans);

        ops.hw_filter_vlan_ctrl(&mut nic.hw, false)?;
    }

    ops.hw_filter_vlan_set(&mut nic.hw, &nic.aq_hw_rx_fltrs.fl2_vlans)?;

    let mut err = Ok(());
    if ctag_filter {
        if hweight <= AQ_VLAN_MAX_FILTERS && hweight > 0 {
            let enable = nic.packet_filter & IFF_PROMISC == 0;
            err = ops.hw_filter_vlan_ctrl(&mut nic.hw, enable);
            nic.hw.cfg.is_vlan_force_promisc = false;
        } else {
            // Otherwise left in promiscuous mode.
            nic.hw.cfg.is_vlan_force_promisc = true;
        }
    }

    err
}

/// `aq_filters_vlan_offload_off` (HW_VLAN_CTAG_FILTER turned off):
/// forget every active VLAN, rebuild, force VLAN promiscuous mode and
/// program the (now rule-only) filter array.
pub fn aq_filters_vlan_offload_off(nic: &mut AqNicInner) -> AqResult {
    let ops = nic.aq_hw_ops;

    nic.active_vlans = [0; 64];
    aq_fvlan_rebuild(&nic.active_vlans, &mut nic.aq_hw_rx_fltrs.fl2_vlans);

    if !ops.supports(HwOp::FilterVlanSet) {
        return Err(NicError::NotSupported);
    }
    if !ops.supports(HwOp::FilterVlanCtrl) {
        return Err(NicError::NotSupported);
    }

    nic.hw.cfg.is_vlan_force_promisc = true;
    ops.hw_filter_vlan_ctrl(&mut nic.hw, false)?;
    ops.hw_filter_vlan_set(&mut nic.hw, &nic.aq_hw_rx_fltrs.fl2_vlans)
}

// ── aq_main.c VLAN ndo ops ──────────────────────────────────────────

/// `aq_ndo_vlan_rx_add_vid` (`proto` is ignored, as in Linux):
/// `-EOPNOTSUPP` without a VLAN filter op, else mark `vid` active and
/// update the filters.
pub fn aq_ndo_vlan_rx_add_vid(nic: &mut AqNicInner, _proto: u16, vid: u16) -> AqResult {
    if !nic.aq_hw_ops.supports(HwOp::FilterVlanSet) {
        return Err(NicError::NotSupported);
    }

    set_bit(u32::from(vid), &mut nic.active_vlans);

    aq_filters_vlans_update(nic)
}

/// `aq_ndo_vlan_rx_kill_vid`: clear `vid`; delete its rxnfc VLAN rule,
/// or — when it has none (`-ENOENT`) — update the filters. Any other
/// result of the rule delete is not reported, as in Linux.
pub fn aq_ndo_vlan_rx_kill_vid(nic: &mut AqNicInner, _proto: u16, vid: u16) -> AqResult {
    if !nic.aq_hw_ops.supports(HwOp::FilterVlanSet) {
        return Err(NicError::NotSupported);
    }

    clear_bit(u32::from(vid), &mut nic.active_vlans);

    if aq_del_fvlan_by_vlan(nic, vid) == Err(NicError::NoEntry) {
        return aq_filters_vlans_update(nic);
    }

    Ok(())
}

/// `aq_is_ipv6_flow_type`.
// PORT(filt): stub added by ptp (`aq_set_data_fl3l4` needs it).
fn aq_is_ipv6_flow_type(fsp: &narf_net::nic::FlowSpec) -> bool {
    use narf_net::nic::{
        FLOW_EXT, IPV6_FLOW, IPV6_USER_FLOW, SCTP_V6_FLOW, TCP_V6_FLOW, UDP_V6_FLOW,
    };
    matches!(
        fsp.flow_type & !FLOW_EXT,
        TCP_V6_FLOW | UDP_V6_FLOW | SCTP_V6_FLOW | IPV6_FLOW | IPV6_USER_FLOW
    )
}

/// `aq_set_data_fl3l4(fsp, data, location, add)`: the L3/L4 filter image
/// of an ethtool flow spec. `fsp` is the `ethtool_rx_flow_spec`: the
/// match in `fsp.spec`, `ring_cookie` as `fsp.queue` / `fsp.drop`
/// (`RX_CLS_FLOW_DISC`). `data` is cleared, `is_ipv6` and `location`
/// set; with `add` the enable bit, the L4 protocol, the host-order
/// addresses / ports with their compare bits, and the host-queue or
/// discard action follow.
// PORT(filt): stub added by ptp (`aq_ptp_dpath_enable` builds the PTP
// UDP filters through it).
pub fn aq_set_data_fl3l4(
    fsp: &narf_net::nic::FlowRule,
    data: &mut crate::hw::AqRxFilterL3l4,
    location: i32,
    add: bool,
) -> AqResult {
    use crate::hw_atl::utils_defs::{
        HW_ATL_RX_ACTION_FL3F4_SHIFT, HW_ATL_RX_CNT_REG_ADDR_IPV6, HW_ATL_RX_DISCARD,
        HW_ATL_RX_ENABLE_CMP_DEST_ADDR_L3, HW_ATL_RX_ENABLE_CMP_DEST_PORT_L4,
        HW_ATL_RX_ENABLE_CMP_PROT_L4, HW_ATL_RX_ENABLE_CMP_SRC_ADDR_L3,
        HW_ATL_RX_ENABLE_CMP_SRC_PORT_L4, HW_ATL_RX_ENABLE_FLTR_L3L4, HW_ATL_RX_ENABLE_L3_IPV6,
        HW_ATL_RX_ENABLE_QUEUE_L3L4, HW_ATL_RX_HOST, HW_ATL_RX_QUEUE_FL3L4_SHIFT, HW_ATL_RX_SCTP,
        HW_ATL_RX_UDP,
    };
    use narf_net::nic::{
        FlowHeader, FLOW_EXT, SCTP_V4_FLOW, SCTP_V6_FLOW, TCP_V4_FLOW, TCP_V6_FLOW, UDP_V4_FLOW,
        UDP_V6_FLOW,
    };
    let Some(spec) = fsp.spec.as_ref() else {
        return Err(NicError::Invalid);
    };
    let flow = spec.flow_type & !FLOW_EXT;

    *data = crate::hw::AqRxFilterL3l4::ZERO;
    data.is_ipv6 = u8::from(aq_is_ipv6_flow_type(spec));
    data.location = location as u8;

    if !add {
        return Ok(());
    }

    data.cmd |= HW_ATL_RX_ENABLE_FLTR_L3L4;

    match flow {
        TCP_V4_FLOW | TCP_V6_FLOW => data.cmd |= HW_ATL_RX_ENABLE_CMP_PROT_L4,
        UDP_V4_FLOW | UDP_V6_FLOW => {
            data.cmd |= HW_ATL_RX_UDP;
            data.cmd |= HW_ATL_RX_ENABLE_CMP_PROT_L4;
        }
        SCTP_V4_FLOW | SCTP_V6_FLOW => {
            data.cmd |= HW_ATL_RX_SCTP;
            data.cmd |= HW_ATL_RX_ENABLE_CMP_PROT_L4;
        }
        _ => {}
    }

    let (mut ip_src, mut ip_dst) = ([0u32; 4], [0u32; 4]);
    let (mut p_src, mut p_dst) = (0u16, 0u16);
    match &spec.value {
        FlowHeader::Ip4(h) if data.is_ipv6 == 0 => {
            ip_src[0] = u32::from_be_bytes(h.src);
            ip_dst[0] = u32::from_be_bytes(h.dst);
            if matches!(flow, TCP_V4_FLOW | UDP_V4_FLOW | SCTP_V4_FLOW) {
                p_dst = h.dst_port;
                p_src = h.src_port;
            }
        }
        FlowHeader::Ip6(h) if data.is_ipv6 != 0 => {
            for i in 0..HW_ATL_RX_CNT_REG_ADDR_IPV6 as usize {
                let at = i * 4;
                ip_dst[i] =
                    u32::from_be_bytes([h.dst[at], h.dst[at + 1], h.dst[at + 2], h.dst[at + 3]]);
                ip_src[i] =
                    u32::from_be_bytes([h.src[at], h.src[at + 1], h.src[at + 2], h.src[at + 3]]);
            }
            if matches!(flow, TCP_V6_FLOW | UDP_V6_FLOW | SCTP_V6_FLOW) {
                p_dst = h.dst_port;
                p_src = h.src_port;
            }
        }
        _ => {}
    }
    if data.is_ipv6 != 0 {
        data.cmd |= HW_ATL_RX_ENABLE_L3_IPV6;
    }
    data.ip_src = ip_src;
    data.ip_dst = ip_dst;
    data.p_dst = p_dst;
    data.p_src = p_src;

    let v6 = data.is_ipv6 != 0;
    if ip_src[0] != 0 || (v6 && (ip_src[1] != 0 || ip_src[2] != 0 || ip_src[3] != 0)) {
        data.cmd |= HW_ATL_RX_ENABLE_CMP_SRC_ADDR_L3;
    }
    if ip_dst[0] != 0 || (v6 && (ip_dst[1] != 0 || ip_dst[2] != 0 || ip_dst[3] != 0)) {
        data.cmd |= HW_ATL_RX_ENABLE_CMP_DEST_ADDR_L3;
    }
    if p_dst != 0 {
        data.cmd |= HW_ATL_RX_ENABLE_CMP_DEST_PORT_L4;
    }
    if p_src != 0 {
        data.cmd |= HW_ATL_RX_ENABLE_CMP_SRC_PORT_L4;
    }
    if !fsp.drop {
        data.cmd |= HW_ATL_RX_HOST << HW_ATL_RX_ACTION_FL3F4_SHIFT;
        data.cmd |= u32::from(fsp.queue) << HW_ATL_RX_QUEUE_FL3L4_SHIFT;
        data.cmd |= HW_ATL_RX_ENABLE_QUEUE_L3L4;
    } else {
        data.cmd |= HW_ATL_RX_DISCARD << HW_ATL_RX_ACTION_FL3F4_SHIFT;
    }

    Ok(())
}
