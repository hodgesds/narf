//! RX flow / VLAN filters — Linux `atlantic/aq_filters.c`.
//!
//! Owner in wave 1: lane filt. The state Linux keeps in
//! `struct aq_hw_rx_fltrs_s` lives in [`AqHwRxFltrs`]; the entry points
//! `aq_nic.c` / `aq_main.c` / `aq_pci_func.c` call are here with their
//! Linux names. Until ported there are no rules, so the reapply /
//! update paths have nothing to do.

#![allow(dead_code)]

use alloc::vec::Vec;

use crate::hw::{AqResult, AqRxFilterType, AqRxFilterVlan, NicError, AQ_VLAN_FILTERS};
use crate::nic::AqNicInner;

/// `struct aq_rx_filter` (`type` + the ethtool flow spec). Lane filt
/// adds the flow spec.
#[derive(Clone, Debug)]
pub struct AqRxFilter {
    pub type_: AqRxFilterType,
    pub location: u32,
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
    pub filter_list: Vec<AqRxFilter>,
    pub active_filters: u16,
    /// `fl2.aq_vlans`.
    pub fl2_vlans: [AqRxFilterVlan; AQ_VLAN_FILTERS],
    pub fl3l4: AqHwRxFl3l4,
    pub fet_reserved_count: u8,
}

/// `aq_reapply_rxnfc_all_rules`.
// PORT(filt).
pub fn aq_reapply_rxnfc_all_rules(_nic: &mut AqNicInner) -> AqResult {
    Ok(())
}
/// `aq_clear_rxnfc_all_rules`.
// PORT(filt).
pub fn aq_clear_rxnfc_all_rules(nic: &mut AqNicInner) -> AqResult {
    nic.aq_hw_rx_fltrs.filter_list.clear();
    nic.aq_hw_rx_fltrs.active_filters = 0;
    Ok(())
}
/// `aq_filters_vlans_update`.
// PORT(filt).
pub fn aq_filters_vlans_update(_nic: &mut AqNicInner) -> AqResult {
    Ok(())
}
/// `aq_filters_vlan_offload_off`.
// PORT(filt).
pub fn aq_filters_vlan_offload_off(_nic: &mut AqNicInner) -> AqResult {
    Ok(())
}
/// `aq_del_fvlan_by_vlan`.
// PORT(filt).
pub fn aq_del_fvlan_by_vlan(_nic: &mut AqNicInner, _vlan_id: u16) -> AqResult {
    Err(NicError::NotSupported)
}
/// `aq_get_rxnfc_count_all_rules`.
pub fn aq_get_rxnfc_count_all_rules(nic: &AqNicInner) -> u16 {
    nic.aq_hw_rx_fltrs.active_filters
}
/// `aq_add_rxnfc_rule`.
// PORT(filt).
pub fn aq_add_rxnfc_rule(_nic: &mut AqNicInner) -> AqResult {
    Err(NicError::NotSupported)
}
/// `aq_del_rxnfc_rule`.
// PORT(filt).
pub fn aq_del_rxnfc_rule(_nic: &mut AqNicInner, _location: u32) -> AqResult {
    Err(NicError::NotSupported)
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
