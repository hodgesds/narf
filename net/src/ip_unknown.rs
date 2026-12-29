// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md (`net/ipv4/ip_input.c`).

//! A packet for this host of a protocol that nobody here speaks (`ip_protocol_deliver_rcu` of
//! Linux v7.4): its sender is told so.

use crate::ip_forward::{icmp_error_permitted, send_icmp_error_nonblocking};
use crate::ip_options::header_len;
use crate::ipv4::Ipv4Addr;
use crate::per_net::PerNet;
use crate::pkt::Ipv4Header;
use crate::pkt_icmp_extra::{build_error, DUR_PROTOCOL_UNREACHABLE, ICMP_DEST_UNREACHABLE};

/// `IPSTATS_MIB_INUNKNOWNPROTOS`.
static COUNT: PerNet<u64> = PerNet::new(0);

/// `InUnknownProtos` of `/proc/net/snmp`.
pub fn count_in(net_ns_id: u64) -> u64 {
    *COUNT.of(net_ns_id).lock()
}

pub(crate) fn remove_namespace(net_ns_id: u64) {
    COUNT.remove(net_ns_id);
}

/// `packet`, which begins with `ip`, is of no protocol that there is a receiver for. `for_us`
/// is whether its frame was for this host alone.
#[cold]
#[inline(never)]
pub(crate) fn tell_sender(net_ns_id: u64, (ip, packet): (&Ipv4Header, &[u8]), for_us: bool) {
    *COUNT.of_mut(net_ns_id).lock() += 1;
    let dst = ip.dst_ip;
    // `__icmp_send`: not about what was sent to many.
    if !for_us
        || !crate::iface::is_local_addr_in(net_ns_id, dst)
        || !icmp_error_permitted(packet, header_len(packet))
    {
        return;
    }
    let error = build_error(ICMP_DEST_UNREACHABLE, DUR_PROTOCOL_UNREACHABLE, 0, packet);
    send_icmp_error_nonblocking(net_ns_id, Ipv4Addr(ip.src_ip), Some(dst), error);
}
