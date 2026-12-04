// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The out-of-band filters CSME installs and the netdev hooks that apply
//! them: Linux `drivers/net/wireless/intel/iwlwifi/mei/net.c`.
//!
//! Linux runs `iwl_mei_rx_filter` as the netdev's `rx_handler` on each
//! received skb (MAC header in the headroom, data at the network header).
//! NARF's driver calls [`crate::rx_filter`] with the received Ethernet frame
//! before it reaches the network stack; the decisions here are the same
//! byte tests on the same headers. `pskb_may_pull` failures are length
//! checks on the frame.

use crate::sap::OOB_FILTERS_LEN;

/// `rx_handler_result_t`, reduced to the two values `iwl_mei_rx_filter`
/// returns.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RxHandlerResult {
    /// `RX_HANDLER_PASS`: deliver to the host stack.
    Pass,
    /// `RX_HANDLER_CONSUMED`: CSME's alone; the host drops it.
    Consumed,
}

/// `enum iwl_sap_eth_filter_flags`.
pub const SAP_ETH_FILTER_STOP: u8 = 1 << 0;
pub const SAP_ETH_FILTER_COPY: u8 = 1 << 1;
pub const SAP_ETH_FILTER_ENABLED: u8 = 1 << 2;
/// `enum iwl_sap_flex_filter_flags`.
pub const SAP_FLEX_FILTER_COPY: u8 = 1 << 0;
pub const SAP_FLEX_FILTER_ENABLED: u8 = 1 << 1;
pub const SAP_FLEX_FILTER_IPV6: u8 = 1 << 2;
pub const SAP_FLEX_FILTER_IPV4: u8 = 1 << 3;
pub const SAP_FLEX_FILTER_TCP: u8 = 1 << 4;
pub const SAP_FLEX_FILTER_UDP: u8 = 1 << 5;
/// `enum iwl_sap_ipv4_filter_flags`.
pub const SAP_IPV4_FILTER_ICMP_PASS: u32 = 1 << 0;
pub const SAP_IPV4_FILTER_ICMP_COPY: u32 = 1 << 1;
pub const SAP_IPV4_FILTER_ARP_REQ_PASS: u32 = 1 << 2;
pub const SAP_IPV4_FILTER_ARP_REQ_COPY: u32 = 1 << 3;
pub const SAP_IPV4_FILTER_ARP_RESP_PASS: u32 = 1 << 4;
pub const SAP_IPV4_FILTER_ARP_RESP_COPY: u32 = 1 << 5;
/// `enum iwl_sap_icmpv6_filter_flags`.
pub const SAP_ICMPV6_FILTER_ENABLED: u32 = 1 << 0;
pub const SAP_ICMPV6_FILTER_COPY: u32 = 1 << 1;

const ETH_HLEN: usize = 14;
const ETH_P_IP: u16 = 0x0800;
const ETH_P_ARP: u16 = 0x0806;
const ETH_P_IPV6: u16 = 0x86dd;
const IPPROTO_ICMP: u8 = 1;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
const IPPROTO_ICMPV6: u8 = 58;
const ICMP_ECHO: u8 = 8;

// struct iwl_sap_oob_filters offsets.
const FLEX: usize = 0;
const FLEX_N: usize = 14;
const ICMPV6_FLAGS: usize = FLEX + FLEX_N * 6;
const ETH: usize = ICMPV6_FLAGS + 4 + 4 * 4;
const ETH_N: usize = 5;
const IPV4: usize = ETH + ETH_N * 7 + 1;

/// `struct iwl_sap_oob_filters` as CSME sent it.
#[derive(Clone, PartialEq, Eq)]
pub struct OobFilters(pub [u8; OOB_FILTERS_LEN]);

impl core::fmt::Debug for OobFilters {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OobFilters").finish_non_exhaustive()
    }
}

impl OobFilters {
    fn le32(&self, off: usize) -> u32 {
        crate::sap::le32(&self.0, off)
    }

    /// `ipv4_filter.ipv4_addr`, network order as on the wire.
    fn ipv4_addr(&self) -> [u8; 4] {
        [
            self.0[IPV4],
            self.0[IPV4 + 1],
            self.0[IPV4 + 2],
            self.0[IPV4 + 3],
        ]
    }

    fn ipv4_flags(&self) -> u32 {
        self.le32(IPV4 + 4)
    }

    fn icmpv6_flags(&self) -> u32 {
        self.le32(ICMPV6_FLAGS)
    }

    /// `eth_filters[i]`: the 14 bytes `compare_ether_header` reads from
    /// the filter's `mac_address` on, and the entry's flags.
    fn eth(&self, i: usize) -> (&[u8], u8) {
        let o = ETH + i * 7;
        (&self.0[o..o + ETH_HLEN], self.0[o + 6])
    }

    /// `flex_filters[i]`: (src_port, dst_port, flags), ports raw big-endian.
    fn flex(&self, i: usize) -> ([u8; 2], [u8; 2], u8) {
        let o = FLEX + i * 6;
        (
            [self.0[o], self.0[o + 1]],
            [self.0[o + 2], self.0[o + 3]],
            self.0[o + 4],
        )
    }
}

fn res_of(copy: bool) -> RxHandlerResult {
    if copy {
        RxHandlerResult::Pass
    } else {
        RxHandlerResult::Consumed
    }
}

/// `iwl_mei_rx_filter_eth`: `Some(pass_to_csme)` when filtering stops.
///
/// Linux matches an entry with `compare_ether_header(filt->mac_address,
/// ethhdr->h_dest)`, which compares 14 bytes: the entry's MAC, its flags
/// and the next entry against the frame's destination, source and
/// EtherType. That is kept as is, so a multicast frame matches only in
/// the same (rare) cases it does in Linux and otherwise reaches the host
/// without a copy to CSME.
fn filter_eth(eth_hdr: &[u8], f: &OobFilters, res: &mut RxHandlerResult) -> Option<bool> {
    let dest = &eth_hdr[0..6];
    let multicast = dest[0] & 1 != 0;
    let broadcast = dest.iter().all(|&b| b == 0xff);
    // "This filter is not relevant for UCAST packet".
    if !multicast || broadcast {
        return None;
    }
    for i in 0..ETH_N {
        let (mac, flags) = f.eth(i);
        // "Assume there are no enabled filter after a disabled one".
        if flags & SAP_ETH_FILTER_ENABLED == 0 {
            break;
        }
        if mac != &eth_hdr[..ETH_HLEN] {
            continue;
        }
        *res = res_of(flags & SAP_ETH_FILTER_COPY != 0);
        if flags & SAP_ETH_FILTER_STOP != 0 {
            return Some(true);
        }
        return None;
    }
    // "MCAST frames that don't match layer 2 filters are not sent to ME".
    Some(false)
}

/// `iwl_mei_rx_filter_arp`.
fn filter_arp(l3: &[u8], f: &OobFilters, res: &mut RxHandlerResult) -> bool {
    // arp_hdr_len for Ethernet: 8 + 2 * (6 + 4).
    if l3.len() < 28 {
        return false;
    }
    let hrd = u16::from_be_bytes([l3[0], l3[1]]);
    let pro = u16::from_be_bytes([l3[2], l3[3]]);
    if hrd != 1 || pro != ETH_P_IP {
        return false;
    }
    let op = u16::from_be_bytes([l3[6], l3[7]]);
    let target_ip = &l3[24..28];
    let flags = f.ipv4_flags();
    let addr = f.ipv4_addr();
    if op == 1 && flags & SAP_IPV4_FILTER_ARP_REQ_PASS != 0 && (addr == [0; 4] || addr == target_ip)
    {
        *res = res_of(flags & SAP_IPV4_FILTER_ARP_REQ_COPY != 0);
        return true;
    }
    // "ARP reply is always forwarded to ME regardless of the IP".
    if flags & SAP_IPV4_FILTER_ARP_RESP_PASS != 0 && op == 2 {
        *res = res_of(flags & SAP_IPV4_FILTER_ARP_RESP_COPY != 0);
        return true;
    }
    false
}

/// `iwl_mei_rx_filter_tcp_udp`.
fn filter_tcp_udp(
    proto: u8,
    l4: &[u8],
    ip_match: bool,
    f: &OobFilters,
    res: &mut RxHandlerResult,
) -> bool {
    let (sport, dport) = ([l4[0], l4[1]], [l4[2], l4[3]]);
    for i in 0..FLEX_N {
        let (src, dst, flags) = f.flex(i);
        if flags & SAP_FLEX_FILTER_ENABLED == 0 {
            break;
        }
        if flags & (SAP_FLEX_FILTER_IPV4 | SAP_FLEX_FILTER_IPV6) != 0 && !ip_match {
            continue;
        }
        if flags & SAP_FLEX_FILTER_UDP != 0 && proto != IPPROTO_UDP {
            continue;
        }
        if flags & SAP_FLEX_FILTER_TCP != 0 && proto != IPPROTO_TCP {
            continue;
        }
        if (src != [0, 0] && src != sport) || (dst != [0, 0] && dst != dport) {
            continue;
        }
        *res = res_of(flags & SAP_FLEX_FILTER_COPY != 0);
        return true;
    }
    false
}

/// `iwl_mei_rx_filter_ipv4`.
fn filter_ipv4(l3: &[u8], f: &OobFilters, res: &mut RxHandlerResult) -> bool {
    if l3.len() < 20 {
        return false;
    }
    let ihl = usize::from(l3[0] & 0x0f) * 4;
    if ihl < 20 || l3.len() < ihl {
        return false;
    }
    let addr = f.ipv4_addr();
    let ip_match = addr == [0; 4] || addr == l3[16..20];
    let proto = l3[9];
    let l4 = &l3[ihl..];
    match proto {
        IPPROTO_UDP | IPPROTO_TCP => {
            // "If we have a truncated TCP packet, let CSME handle this":
            // only the UDP header's eight bytes are needed.
            if l4.len() < 8 {
                return false;
            }
            filter_tcp_udp(proto, l4, ip_match, f, res)
        }
        IPPROTO_ICMP => {
            if l4.len() < 8 {
                return false;
            }
            let flags = f.ipv4_flags();
            // "Don't pass echo requests to ME even if it wants it".
            if flags & SAP_IPV4_FILTER_ICMP_PASS != 0
                && ip_match
                && (l4[0] != ICMP_ECHO || l4[1] != 0)
            {
                *res = res_of(flags & SAP_IPV4_FILTER_ICMP_COPY != 0);
                return true;
            }
            false
        }
        IPPROTO_ICMPV6 => {
            let flags = f.icmpv6_flags();
            if flags & SAP_ICMPV6_FILTER_ENABLED != 0 && ip_match {
                *res = res_of(flags & SAP_ICMPV6_FILTER_COPY != 0);
                return true;
            }
            false
        }
        _ => false,
    }
}

/// `iwl_mei_rx_pass_to_csme`: the stack's verdict and whether CSME gets a
/// copy, for one received Ethernet frame.
pub fn rx_pass_to_csme(frame: &[u8], f: &OobFilters) -> (RxHandlerResult, bool) {
    let mut res = RxHandlerResult::Pass;
    if frame.len() < ETH_HLEN {
        return (RxHandlerResult::Pass, false);
    }
    if let Some(pass) = filter_eth(&frame[..ETH_HLEN], f, &mut res) {
        return (res, pass);
    }
    let l3 = &frame[ETH_HLEN..];
    let pass = match u16::from_be_bytes([frame[12], frame[13]]) {
        ETH_P_IP => filter_ipv4(l3, f, &mut res),
        ETH_P_ARP => filter_arp(l3, f, &mut res),
        // iwl_mei_rx_filter_ipv6: "TODO" in Linux — pass, no copy.
        ETH_P_IPV6 => {
            res = RxHandlerResult::Pass;
            false
        }
        _ => false,
    };
    (res, pass)
}

/// `iwl_mei_tx_copy_to_csme`'s DHCP test on an outgoing Ethernet frame:
/// IPv4, UDP, source port 68, destination port 67.
pub fn is_dhcp_request(frame: &[u8]) -> bool {
    if frame.len() < ETH_HLEN + 20 || u16::from_be_bytes([frame[12], frame[13]]) != ETH_P_IP {
        return false;
    }
    let l3 = &frame[ETH_HLEN..];
    let ihl = usize::from(l3[0] & 0x0f) * 4;
    if ihl < 20 || l3.len() < ihl + 8 || l3[9] != IPPROTO_UDP {
        return false;
    }
    let l4 = &l3[ihl..];
    u16::from_be_bytes([l4[0], l4[1]]) == 68 && u16::from_be_bytes([l4[2], l4[3]]) == 67
}
