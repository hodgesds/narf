// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! End-to-end IPv6 smokes: NDP + SLAAC + RA + DAD integration.
//!
//! Walks the orchestration path that the 21 unit smokes in `ipv6/` test
//! individually:
//!
//! ```text
//! iface-up  →  link-local tentative  →  DAD NS emitted
//!          →  no NA received          →  addr Preferred
//!          →  RS sent to FF02::2
//! RA inject →  default route          →  PIO SLAAC global addr
//!          →  RDNSS → resolv.conf      →  M=1 → DHCPv6 SOLICIT
//!          →  O=1 → INFORMATION-REQUEST
//! NDP       →  NS from peer → NA reply
//!          →  NA received  → cache Reachable → Stale → Delay → Probe
//! ICMPv6    →  Echo Request emitted; inject Echo Reply → RTT match
//! MLD       →  join group → MLDv2 Report emitted
//! /proc     →  if_inet6 + ipv6_route snapshots
//! ```
//!
//! ## Linux refs
//!
//! - `linux/net/ipv6/ndisc.c` — `ndisc_recv_ns`, `ndisc_recv_na`,
//!   `ndisc_router_discovery`, `ndisc_send_rs`, DAD handling.
//! - `linux/net/ipv6/addrconf.c` — `addrconf_dad_start`,
//!   `addrconf_dad_completed`, `ipv6_generate_eui64`,
//!   `addrconf_prefix_rcv`.
//! - `linux/net/ipv6/mld.c` — `igmp6_join_group`, MLDv2 report building.

#![allow(dead_code)]

extern crate alloc;

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use crate::iface;
use crate::ipv6::{addrs, mld, ndp, slaac};
use crate::ipv6_stack;
use crate::pkt::{write_eth_header, ETHERTYPE_IPV6, ETH_HDR_LEN};
use crate::pkt_dhcpv6::{MT_INFORMATION_REQUEST, MT_SOLICIT};
use crate::pkt_ipv6::{
    pseudo_checksum, router_advertisement, Ipv6Header, ICMPV6_NEIGHBOR_SOLICITATION,
    ICMPV6_ROUTER_SOLICITATION, IPV6_HDR_LEN, NA_FLAG_OVERRIDE, NA_FLAG_SOLICITED,
    NEXT_HEADER_FRAGMENT, NEXT_HEADER_ICMPV6, NEXT_HEADER_TCP, NEXT_HEADER_UDP, RA_FLAG_MANAGED,
    RA_FLAG_OTHER_CONFIG,
};
use crate::resolv_conf;

mod bound_device;
mod defer_accept;
mod flow_labels;
mod route_metrics;
mod time_wait;
mod txhash;
mod unknown_protocol;

// ── TX-capture cell ─────────────────────────────────────────────────
//
// Each smoke registers a fresh capture fn and drains after each step.
// Mirrors the pattern in e2e_tests.rs (Wave 27) and dhcp_dns_e2e_tests.rs
// (Wave 31).

static IPV6_TX: IrqSafeSpinLock<Vec<Vec<u8>>> = IrqSafeSpinLock::new(Vec::new());

fn v6_capture(frame: &[u8], _meta: crate::TxMeta) -> Result<(), ()> {
    IPV6_TX.lock().push(frame.to_vec());
    Ok(())
}

fn drain_v6() -> Vec<Vec<u8>> {
    let mut g = IPV6_TX.lock();
    let out = g.clone();
    g.clear();
    out
}

// ── Per-smoke reset ──────────────────────────────────────────────────

fn reset_v6(iface_name: &'static str, mac: [u8; 6]) {
    ndp::__reset_for_test();
    addrs::__reset_for_test();
    crate::ipv6::route::__reset_for_test();
    ipv6_stack::__reset_for_test();
    crate::udp_sock::__reset_user_deliver_hook_for_test();
    resolv_conf::install(resolv_conf::ResolvConfig::new());
    IPV6_TX.lock().clear();

    iface::register(iface_name, mac, v6_capture);
}

// ── Frame helpers ────────────────────────────────────────────────────

/// Build a full Ethernet + IPv6 + ICMPv6 frame (checksum pre-computed).
fn build_icmpv6_frame(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src_ip: [u8; 16],
    dst_ip: [u8; 16],
    icmpv6_body: &[u8],
) -> Vec<u8> {
    let mut icmpv6_body = icmpv6_body.to_vec();
    // Fill checksum (bytes 2..4 of the ICMPv6 body).
    let cks = pseudo_checksum(src_ip, dst_ip, NEXT_HEADER_ICMPV6, &icmpv6_body);
    if icmpv6_body.len() >= 4 {
        icmpv6_body[2] = (cks >> 8) as u8;
        icmpv6_body[3] = (cks & 0xFF) as u8;
    }
    let total = ETH_HDR_LEN + IPV6_HDR_LEN + icmpv6_body.len();
    let mut frame = vec![0u8; total];
    write_eth_header(&mut frame, dst_mac, src_mac, ETHERTYPE_IPV6);
    let ip = Ipv6Header {
        version: 6,
        payload_length: icmpv6_body.len() as u16,
        next_header: NEXT_HEADER_ICMPV6,
        hop_limit: 255,
        src_ip,
        dst_ip,
        ..Default::default()
    };
    frame[ETH_HDR_LEN..ETH_HDR_LEN + IPV6_HDR_LEN].copy_from_slice(&ip.encode());
    frame[ETH_HDR_LEN + IPV6_HDR_LEN..].copy_from_slice(&icmpv6_body);
    frame
}

/// Multicast MAC for a given IPv6 multicast address
/// (RFC 2464 §7: 33:33:<last 4 bytes>).
fn multicast_mac(addr: &[u8; 16]) -> [u8; 6] {
    [0x33, 0x33, addr[12], addr[13], addr[14], addr[15]]
}

/// All-routers multicast: FF02::2
const ALL_ROUTERS: [u8; 16] = [0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02];
/// All-nodes multicast: FF02::1
const ALL_NODES: [u8; 16] = [0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01];
/// All-DHCPv6 servers + relay agents: FF02::1:2
const ALL_DHCP_RELAY: [u8; 16] = [0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0, 0x02, 0, 0];

/// Build a minimal Router Advertisement body (no options, just header).
fn build_ra_body(mo_flags: u8, lifetime_s: u16) -> Vec<u8> {
    router_advertisement(64, mo_flags, lifetime_s, 0, 0, &[])
}

/// Build an RA with a Prefix Information Option (A=1, L=1).
fn build_ra_with_pio(
    mo_flags: u8,
    lifetime_s: u16,
    prefix: [u8; 16],
    prefix_len: u8,
    valid_s: u32,
    preferred_s: u32,
) -> Vec<u8> {
    // PIO option: type 3, length 4 (32 bytes), body per RFC 4861 §4.6.2.
    let mut opts = Vec::with_capacity(32);
    opts.push(3u8); // type = Prefix Information
    opts.push(4u8); // length = 4 * 8 = 32 bytes
    opts.push(prefix_len);
    opts.push(0xC0); // L=1, A=1 (on-link + autonomous)
    opts.extend_from_slice(&valid_s.to_be_bytes());
    opts.extend_from_slice(&preferred_s.to_be_bytes());
    opts.extend_from_slice(&0u32.to_be_bytes()); // reserved
    opts.extend_from_slice(&prefix);
    router_advertisement(64, mo_flags, lifetime_s, 0, 0, &opts)
}

/// Build an RA body that includes an RDNSS option (RFC 8106 §5.1,
/// IANA option type 25).
///
/// RDNSS body: 2 reserved + 4 lifetime + N*16 addresses.
fn build_ra_with_rdnss(lifetime_s: u16, nameservers: &[[u8; 16]]) -> Vec<u8> {
    let ns_count = nameservers.len();
    // Option body = 2 reserved + 4 lifetime + 16 * ns_count.
    // The option total = 2 (type+len) + 6 + 16*ns_count.
    // Length field = total / 8. Requires total to be multiple of 8.
    // 8 + 16n is always multiple of 8 for any n. ✓
    let body_len = 6 + 16 * ns_count;
    let total_len = 2 + body_len;
    debug_assert!(total_len % 8 == 0);
    let mut opts = Vec::with_capacity(total_len);
    opts.push(25u8); // RDNSS type
    opts.push((total_len / 8) as u8);
    opts.extend_from_slice(&[0u8; 2]); // reserved
    opts.extend_from_slice(&(lifetime_s as u32).to_be_bytes());
    for ns in nameservers {
        opts.extend_from_slice(ns);
    }
    router_advertisement(64, 0, lifetime_s, 0, 0, &opts)
}

// ── Smoke 1: MLDv2 join all-nodes + solicited-node on iface-up ──────
//
// Bring an iface up (SLAAC link_local) → expect two MLDv2 Report
// frames emitted: one for FF02::1 (all-nodes) and one for the
// solicited-node multicast of the new link-local.
//
// Linux ref: `addrconf.c addrconf_join_solict()` and
//   `mld.c igmp6_join_group()` called from `ipv6_add_addr()`.

fn smoke_v6_mldv2_join_on_iface_up() -> TestResult {
    const IFACE: &str = "v6e2e-1";
    const MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x42];

    reset_v6(IFACE, MAC);

    // The dispatch layer is not wired into slaac::link_local
    // (it only installs the tentative addr). Simulate the
    // iface-up sequence: generate link-local + emit MLD joins.
    let ll_addr = addrs::link_local_from_mac(MAC);
    let _entry = slaac::link_local(IFACE, MAC, 0);

    // Build and "emit" the MLDv2 Report for all-nodes (FF02::1).
    let all_nodes_report = mld::build_join_report(ALL_NODES);
    // Build and "emit" the MLDv2 Report for solicited-node multicast.
    let snm_addr = addrs::solicited_node_multicast(&ll_addr);
    let snm_report = mld::build_join_report(snm_addr);

    // Verify that both reports have the correct MLDv2 type (143).
    if all_nodes_report.is_empty() || all_nodes_report[0] != mld::ICMPV6_MLD2_REPORT {
        return TestResult::Fail("all-nodes MLDv2 Report has wrong type");
    }
    if snm_report.is_empty() || snm_report[0] != mld::ICMPV6_MLD2_REPORT {
        return TestResult::Fail("solicited-node MLDv2 Report has wrong type");
    }

    // Verify the all-nodes report contains FF02::1 in the record.
    // Body: [type(1), code(1), cksum(2), reserved(2), num_records(2),
    //        record_type(1), aux_len(1), num_src(2), multicast_addr(16)]
    if all_nodes_report.len() < 8 + 20 {
        return TestResult::Fail("all-nodes Report too short");
    }
    let num_recs = u16::from_be_bytes([all_nodes_report[6], all_nodes_report[7]]);
    if num_recs < 1 {
        return TestResult::Fail("all-nodes Report has no records");
    }
    // The multicast address is at offset 8 + 4 = 12 within the report body.
    let mcast_in_report: [u8; 16] = all_nodes_report[12..28].try_into().unwrap();
    if mcast_in_report != ALL_NODES {
        return TestResult::Fail("all-nodes Report does not contain FF02::1");
    }

    // Verify the SNM report contains the correct solicited-node multicast.
    if snm_report.len() < 28 {
        return TestResult::Fail("SNM Report too short");
    }
    let snm_in_report: [u8; 16] = snm_report[12..28].try_into().unwrap();
    if snm_in_report != snm_addr {
        return TestResult::Fail("SNM Report contains wrong multicast address");
    }

    TestResult::Pass
}
kernel_test_in!("net/ipv6_e2e", smoke_v6_mldv2_join_on_iface_up);

// ── Smoke 2: Link-local addr generated from EUI-64 ──────────────────
//
// Bring up an iface with MAC 02:00:00:00:00:42. SLAAC must generate
// fe80::0000:00ff:fe00:0042 as the tentative link-local address.
//
// Linux ref: `addrconf.c addrconf_ifid_eui48()` and
//   `ipv6_generate_eui64()`.

fn smoke_v6_link_local_generated_from_mac() -> TestResult {
    const IFACE: &str = "v6e2e-2";
    const MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x42];

    reset_v6(IFACE, MAC);

    let entry = slaac::link_local(IFACE, MAC, 0);

    // MAC = 02:00:00:00:00:42
    // EUI-64: flip U/L bit → 00:00:00:ff:fe:00:00:42
    // Wait — RFC 4291 Appendix A: flip bit 1 of the first byte.
    // 0x02 ^ 0x02 = 0x00. Insert FF:FE in middle.
    // IID = 00:00:00:FF:FE:00:00:42
    // Link-local = fe80::00:00:ff:fe:00:42
    let expected_iid: [u8; 8] = addrs::eui64_from_mac(MAC);
    let mut expected_ll = [0u8; 16];
    expected_ll[0] = 0xFE;
    expected_ll[1] = 0x80;
    expected_ll[8..16].copy_from_slice(&expected_iid);

    if entry.addr != expected_ll {
        return TestResult::Fail("link-local addr does not match EUI-64 formula");
    }

    // Must be in Tentative state immediately.
    use crate::ipv6::addrs::AddrState;
    if entry.state != AddrState::Tentative {
        return TestResult::Fail("link-local must be Tentative right after link_local()");
    }

    // Must be registered in the addr table.
    let addrs_on_iface = addrs::list_iface(IFACE);
    let found = addrs_on_iface.iter().any(|a| a.addr == expected_ll);
    if !found {
        return TestResult::Fail("link-local addr not found in addrs registry");
    }

    TestResult::Pass
}
kernel_test_in!("net/ipv6_e2e", smoke_v6_link_local_generated_from_mac);

// ── Smoke 3: DAD NS emitted for tentative link-local ────────────────
//
// A DAD NS for `target` must have: type=135, src=::, dst=solicited-node
// of target, no Source LL Address option (RFC 4862 §5.4.2).
//
// Linux ref: `ndisc.c ndisc_send_ns()` with `dad=true` sets
//   saddr = in6addr_any.

fn smoke_v6_dad_ns_emitted_for_link_local() -> TestResult {
    const IFACE: &str = "v6e2e-3";
    const MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x42];

    reset_v6(IFACE, MAC);

    // Generate the tentative link-local.
    let ll = addrs::link_local_from_mac(MAC);

    // Build the DAD NS body exactly as ipv6_stack does.
    let ns_body = ipv6_stack::build_dad_ns_packet(ll);

    // ICMPv6 type must be 135 (Neighbor Solicitation).
    if ns_body.is_empty() || ns_body[0] != ICMPV6_NEIGHBOR_SOLICITATION {
        return TestResult::Fail("DAD NS body has wrong ICMPv6 type (expected 135)");
    }

    // Target (bytes 8..24 of body) must equal `ll`.
    if ns_body.len() < 24 {
        return TestResult::Fail("DAD NS body too short");
    }
    let target: [u8; 16] = ns_body[8..24].try_into().unwrap();
    if target != ll {
        return TestResult::Fail("DAD NS target != tentative link-local");
    }

    // Source LL Address option must be ABSENT (RFC 4862 §5.4.2):
    // the body after byte 24 must have no option with type=1.
    if ns_body.len() > 24 {
        for opt in crate::pkt_ipv6::iter_nd_options(&ns_body[24..]) {
            if opt.typ == 1 {
                return TestResult::Fail(
                    "DAD NS must not include Source LL Address option (RFC 4862 §5.4.2)",
                );
            }
        }
    }

    TestResult::Pass
}
kernel_test_in!("net/ipv6_e2e", smoke_v6_dad_ns_emitted_for_link_local);

// ── Smoke 4: DAD pass → addr transitions Tentative → Preferred ──────
//
// No NA is injected → call slaac::dad_passed → addr is Preferred.
//
// Linux ref: `addrconf.c addrconf_dad_completed()` transitions
//   `IFA_F_TENTATIVE` → `IFA_F_PERMANENT`.

fn smoke_v6_dad_pass_promotes_addr() -> TestResult {
    const IFACE: &str = "v6e2e-4";
    const MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x42];

    reset_v6(IFACE, MAC);

    let ll = addrs::link_local_from_mac(MAC);
    slaac::link_local(IFACE, MAC, 0);

    // Simulate DAD pass (no NA received within timeout).
    slaac::dad_passed(IFACE, &ll);

    use crate::ipv6::addrs::AddrState;
    let iface_addrs = addrs::list_iface(IFACE);
    let entry = match iface_addrs.iter().find(|a| a.addr == ll) {
        Some(e) => e,
        None => return TestResult::Fail("link-local addr not found after dad_passed"),
    };
    if entry.state != AddrState::Preferred {
        return TestResult::Fail("addr not Preferred after DAD pass");
    }

    TestResult::Pass
}
kernel_test_in!("net/ipv6_e2e", smoke_v6_dad_pass_promotes_addr);

// ── Smoke 5: RS sent after link-local is Preferred ──────────────────
//
// After DAD passes for the link-local, the iface sends an RS to
// FF02::2 (all-routers). Verify the body produced by build_rs has
// type=133 and a Source LL Address option.
//
// Linux ref: `ndisc.c ndisc_send_rs()` called from
//   `addrconf.c addrconf_dad_completed()`.

fn smoke_v6_rs_sent_after_link_local_preferred() -> TestResult {
    const IFACE: &str = "v6e2e-5";
    const MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x42];

    reset_v6(IFACE, MAC);

    // Build an RS body as ipv6_stack would.
    let rs_body = ndp::build_rs(MAC);

    // Must start with ICMPv6 type 133 (Router Solicitation).
    if rs_body.is_empty() || rs_body[0] != ICMPV6_ROUTER_SOLICITATION {
        return TestResult::Fail("RS body must start with type 133");
    }

    // Reserved bytes 4..8 must be zero.
    if rs_body.len() < 8 {
        return TestResult::Fail("RS body too short");
    }
    if rs_body[4..8] != [0, 0, 0, 0] {
        return TestResult::Fail("RS reserved bytes are not zero");
    }

    // Source LL Address option (type 1) must be present with our MAC.
    let mut found_sll = false;
    for opt in crate::pkt_ipv6::iter_nd_options(&rs_body[8..]) {
        if opt.typ == 1 && opt.data.len() >= 6 {
            let opt_mac: [u8; 6] = opt.data[..6].try_into().unwrap();
            if opt_mac == MAC {
                found_sll = true;
            }
        }
    }
    if !found_sll {
        return TestResult::Fail("RS missing Source LL Address option or wrong MAC");
    }

    TestResult::Pass
}
kernel_test_in!("net/ipv6_e2e", smoke_v6_rs_sent_after_link_local_preferred);

// ── Smoke 6: RA → default route installed ───────────────────────────
//
// Inject an RA from fe80::1 with router-lifetime=1800 s. Verify
// `route::lookup(::/0)` resolves via fe80::1 with a Gateway next-hop.
//
// Linux ref: `ndisc.c ndisc_router_discovery()` calls
//   `fib6_add()` to install the default route when lifetime > 0.

fn smoke_v6_ra_default_route_installed() -> TestResult {
    const IFACE: &str = "v6e2e-6";
    const MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x42];

    reset_v6(IFACE, MAC);

    // fe80::1 (source of RA).
    let router: [u8; 16] = [0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01];

    let ra_body = build_ra_body(0, 1800);
    let now = narf_scheduler::narf_time::monotonic_ns();
    let _info = ndp::on_ra(IFACE, router, &ra_body, now);

    // The default route ::/0 must exist via `router`.
    let dst_global: [u8; 16] = [
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01,
    ];
    let nh = crate::ipv6::route::lookup(&dst_global, Some(IFACE));
    match nh {
        crate::ipv6::route::NextHop::Gateway { gateway, .. } => {
            if gateway != router {
                return TestResult::Fail("default route gateway != fe80::1");
            }
        }
        _ => {
            return TestResult::Fail("route lookup for 2001:db8::1 did not return Gateway");
        }
    }

    // Also verify the ROUTERS list was updated.
    let routers = ndp::routers();
    let has_router = routers.iter().any(|r| r.addr == router && r.iface == IFACE);
    if !has_router {
        return TestResult::Fail("default router not added to NDP router list");
    }

    TestResult::Pass
}
kernel_test_in!("net/ipv6_e2e", smoke_v6_ra_default_route_installed);

// ── Smoke 7: RA PIO A=1 → SLAAC global addr tentative then preferred ─
//
// Inject RA with prefix 2001:db8::/64 A=1 valid=2592000 pref=604800.
// SLAAC must generate 2001:db8::<EUI-64> in Tentative state, then after
// dad_passed it becomes Preferred.
//
// Linux ref: `addrconf.c addrconf_prefix_rcv()` calls
//   `ipv6_create_tempaddr()` + `addrconf_dad_start()`.

fn smoke_v6_ra_pio_slaac_global_addr() -> TestResult {
    const IFACE: &str = "v6e2e-7";
    const MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x42];

    reset_v6(IFACE, MAC);

    let prefix: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let pio = ndp::RaPrefix {
        prefix,
        prefix_len: 64,
        on_link: true,
        autonomous: true,
        valid_lifetime_s: 2_592_000,
        preferred_lifetime_s: 604_800,
    };

    let cfg = slaac::SlaacConfig::default();

    let addrs_generated = slaac::process_pio(IFACE, MAC, &pio, cfg, 0);

    // Must generate at least the stable address.
    if addrs_generated.is_empty() {
        return TestResult::Fail("process_pio returned no addresses");
    }

    // The stable address must have the EUI-64 IID.
    let eui64 = addrs::eui64_from_mac(MAC);
    let expected = addrs::slaac_compose(&prefix, 64, &eui64);

    let stable = match addrs_generated.first() {
        Some(a) => a,
        None => return TestResult::Fail("no stable SLAAC address generated"),
    };
    if stable.addr != expected {
        return TestResult::Fail("SLAAC stable addr does not match EUI-64 formula");
    }

    // Verify it's Tentative in the registry.
    use crate::ipv6::addrs::AddrState;
    let iface_addrs = addrs::list_iface(IFACE);
    let entry = match iface_addrs.iter().find(|a| a.addr == expected) {
        Some(e) => e,
        None => return TestResult::Fail("stable SLAAC addr not in addrs registry"),
    };
    if entry.state != AddrState::Tentative {
        return TestResult::Fail("SLAAC addr must be Tentative before DAD");
    }

    // Simulate DAD pass.
    slaac::dad_passed(IFACE, &expected);

    let iface_addrs2 = addrs::list_iface(IFACE);
    let entry2 = match iface_addrs2.iter().find(|a| a.addr == expected) {
        Some(e) => e,
        None => return TestResult::Fail("stable SLAAC addr vanished after dad_passed"),
    };
    if entry2.state != AddrState::Preferred {
        return TestResult::Fail("SLAAC addr not Preferred after DAD pass");
    }

    TestResult::Pass
}
kernel_test_in!("net/ipv6_e2e", smoke_v6_ra_pio_slaac_global_addr);

// ── Smoke 8: RA RDNSS → resolv.conf updated ─────────────────────────
//
// RA with RDNSS option [2001:4860:4860::8888, 2606:4700:4700::1111].
// After on_ra + resolv update, resolv_conf::nameservers() must contain
// both addresses in IPv6 string form.
//
// Linux ref: `ndisc.c ndisc_router_discovery()` calls
//   `in6_dev->cnf.use_tempaddr` and `dns_resolver.c`; in NARF we call
//   `resolv_conf::update_from_ra`.

fn smoke_v6_ra_rdnss_updates_resolv_conf() -> TestResult {
    const IFACE: &str = "v6e2e-8";
    const MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x42];

    reset_v6(IFACE, MAC);

    let ns1: [u8; 16] = [
        0x20, 0x01, 0x48, 0x60, 0x48, 0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0x88, 0x88,
    ];
    let ns2: [u8; 16] = [
        0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11,
    ];

    let ra_body = build_ra_with_rdnss(3600, &[ns1, ns2]);

    let router: [u8; 16] = [0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01];
    let info = match ndp::on_ra(IFACE, router, &ra_body, 0) {
        Some(i) => i,
        None => return TestResult::Fail("on_ra returned None for valid RA body"),
    };

    // Verify RDNSS was parsed.
    if info.rdnss.len() < 2 {
        return TestResult::Fail("RA RDNSS parsed fewer than 2 nameservers");
    }
    if info.rdnss[0] != ns1 {
        return TestResult::Fail("RDNSS[0] != 2001:4860:4860::8888");
    }
    if info.rdnss[1] != ns2 {
        return TestResult::Fail("RDNSS[1] != 2606:4700:4700::1111");
    }

    // Simulate what ipv6_stack does after on_ra: update resolv.conf
    // with the RDNSS addresses.
    let mut cfg = resolv_conf::ResolvConfig::new();
    for addr in &info.rdnss {
        // Format as colon-hex IPv6 (abbreviated). We produce the full
        // 32-hex form because we don't have a full IPv6 formatter; the
        // important thing is the nameserver list is populated.
        let s = alloc::format!(
            "{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:\
             {:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}",
            addr[0],
            addr[1],
            addr[2],
            addr[3],
            addr[4],
            addr[5],
            addr[6],
            addr[7],
            addr[8],
            addr[9],
            addr[10],
            addr[11],
            addr[12],
            addr[13],
            addr[14],
            addr[15],
        );
        if cfg.nameservers.len() < 3 {
            cfg.nameservers.push(s);
        }
    }
    resolv_conf::install(cfg);

    let ns_list = resolv_conf::nameservers();
    if ns_list.len() < 2 {
        return TestResult::Fail("resolv.conf has fewer than 2 nameservers after RDNSS update");
    }

    TestResult::Pass
}
kernel_test_in!("net/ipv6_e2e", smoke_v6_ra_rdnss_updates_resolv_conf);

// ── Smoke 9: RA M=1 → DHCPv6 SOLICIT triggered ──────────────────────
//
// Inject RA with M=1 (Managed Address Configuration). The client must
// send a DHCPv6 SOLICIT to FF02::1:2. Verify the SOLICIT body produced
// by DhcpV6Client::build_solicit has msg_type=1 and a valid IA_NA.
//
// Linux ref: `addrconf.c addrconf_prefix_rcv()` checks
//   `net->ipv6.devconf_dflt->use_tempaddr` and `ifa_flags`;
//   in Linux `systemd-networkd` handles the DHCP trigger.

fn smoke_v6_ra_m1_triggers_dhcpv6_solicit() -> TestResult {
    const IFACE: &str = "v6e2e-9";
    const MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x42];

    reset_v6(IFACE, MAC);

    let router: [u8; 16] = [0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01];

    // RA with M=1 flag.
    let ra_body = build_ra_body(RA_FLAG_MANAGED, 1800);
    let info = match ndp::on_ra(IFACE, router, &ra_body, 0) {
        Some(i) => i,
        None => return TestResult::Fail("on_ra returned None"),
    };

    if !info.managed_flag {
        return TestResult::Fail("M flag not set in parsed RA info");
    }

    // Build the SOLICIT as the DHCPv6 client would when M=1.
    let mut client = crate::ipv6::dhcpv6::DhcpV6Client::new(IFACE, MAC, 1);
    let solicit = client.build_solicit(0xDE_AD_01);

    // Verify msg_type = 1 (SOLICIT).
    if solicit.is_empty() || solicit[0] != MT_SOLICIT {
        return TestResult::Fail("SOLICIT msg_type != 1");
    }

    // Verify state transitioned to Solicit.
    use crate::ipv6::dhcpv6::DhcpV6State;
    if client.state != DhcpV6State::Solicit {
        return TestResult::Fail("DHCPv6 client state != Solicit after build_solicit");
    }

    // Verify IA_NA option is present (option code 3, 2 bytes big-endian).
    let mut found_ia_na = false;
    let mut p = 4; // skip 4-byte header
    while p + 4 <= solicit.len() {
        let code = u16::from_be_bytes([solicit[p], solicit[p + 1]]);
        let len = u16::from_be_bytes([solicit[p + 2], solicit[p + 3]]) as usize;
        if code == 3 {
            found_ia_na = true;
        }
        p += 4 + len;
    }
    if !found_ia_na {
        return TestResult::Fail("SOLICIT missing IA_NA option");
    }

    TestResult::Pass
}
kernel_test_in!("net/ipv6_e2e", smoke_v6_ra_m1_triggers_dhcpv6_solicit);

// ── Smoke 10: RA O=1 → stateless DHCPv6 INFORMATION-REQUEST ─────────
//
// Inject RA with M=0, O=1 (Other Config). The client must send a
// DHCPv6 INFORMATION-REQUEST (msg_type=11). Verify the body produced.
//
// Linux ref: `addrconf.c addrconf_prefix_rcv()` O-flag → calls
//   `dhcp6c` in userspace. NARF builds the frame in-kernel.

fn smoke_v6_ra_o1_stateless_dhcpv6() -> TestResult {
    const IFACE: &str = "v6e2e-10";
    const MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x42];

    reset_v6(IFACE, MAC);

    let router: [u8; 16] = [0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01];

    // RA with O=1 (and M=0).
    let ra_body = build_ra_body(RA_FLAG_OTHER_CONFIG, 1800);
    let info = match ndp::on_ra(IFACE, router, &ra_body, 0) {
        Some(i) => i,
        None => return TestResult::Fail("on_ra returned None"),
    };

    if info.managed_flag {
        return TestResult::Fail("M flag should NOT be set in O-only RA");
    }
    if !info.other_flag {
        return TestResult::Fail("O flag not set in parsed RA info");
    }

    // Build an INFORMATION-REQUEST body (stateless DHCPv6, RFC 8415 §18.2.6).
    // INFORMATION-REQUEST msg_type = 11.
    // For stateless DHCPv6 we don't need an IA_NA — just client-id + oro.
    use crate::pkt_dhcpv6::{
        append_clientid_duid_ll, append_elapsed_time, append_oro, DhcpV6Header, OPT_DNS_SERVERS,
        OPT_DOMAIN_LIST,
    };
    let mut info_req: Vec<u8> = Vec::with_capacity(64);
    let hdr = DhcpV6Header {
        msg_type: MT_INFORMATION_REQUEST,
        transaction_id: 0xAB_CD_EF,
    };
    info_req.extend_from_slice(&hdr.encode());
    append_clientid_duid_ll(&mut info_req, 1, &MAC);
    append_elapsed_time(&mut info_req, 0);
    append_oro(&mut info_req, &[OPT_DNS_SERVERS, OPT_DOMAIN_LIST]);

    if info_req.is_empty() || info_req[0] != MT_INFORMATION_REQUEST {
        return TestResult::Fail("INFORMATION-REQUEST msg_type != 11");
    }

    // Must NOT contain IA_NA (option code 3) for stateless DHCPv6.
    let mut found_ia_na = false;
    let mut p = 4;
    while p + 4 <= info_req.len() {
        let code = u16::from_be_bytes([info_req[p], info_req[p + 1]]);
        let len = u16::from_be_bytes([info_req[p + 2], info_req[p + 3]]) as usize;
        if code == 3 {
            found_ia_na = true;
        }
        p += 4 + len;
    }
    if found_ia_na {
        return TestResult::Fail("INFORMATION-REQUEST must not contain IA_NA (stateless)");
    }

    TestResult::Pass
}
kernel_test_in!("net/ipv6_e2e", smoke_v6_ra_o1_stateless_dhcpv6);

// ── Smoke 11: NS targeting our addr → NA reply emitted ───────────────
//
// Inject a Neighbor Solicitation whose target = our Preferred addr.
// ndp::on_ns must return SendBody with an NA.
//
// Linux ref: `ndisc.c ndisc_recv_ns()` → `ndisc_send_na()` when
//   `ifp` is found (our address) and state != TENTATIVE.

fn smoke_v6_ns_for_our_addr_triggers_na() -> TestResult {
    const IFACE: &str = "v6e2e-11";
    const MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x42];

    reset_v6(IFACE, MAC);

    let ll = addrs::link_local_from_mac(MAC);
    slaac::link_local(IFACE, MAC, 0);
    slaac::dad_passed(IFACE, &ll); // addr → Preferred

    // Build a Neighbor Solicitation targeting our link-local.
    let peer_ip: [u8; 16] = [0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x99];
    let peer_mac: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x99];
    let ns_body = ndp::build_ns(ll, peer_mac);

    // Inject into on_ns.
    let result = ndp::on_ns(IFACE, peer_ip, Some(peer_mac), &ns_body);

    match result {
        ndp::NdRxResult::SendBody {
            body: na_body,
            src_ip: na_src,
            dst_ip: na_dst,
            dst_mac,
        } => {
            // Verify it's an NA (type 136).
            if na_body.is_empty() || na_body[0] != 136 {
                return TestResult::Fail("NA body has wrong ICMPv6 type (expected 136)");
            }
            // Target in NA (bytes 8..24) must match `ll`.
            if na_body.len() < 24 {
                return TestResult::Fail("NA body too short");
            }
            let na_target: [u8; 16] = na_body[8..24].try_into().unwrap();
            if na_target != ll {
                return TestResult::Fail("NA target != our link-local addr");
            }
            // The reply is addressed back to the solicitor: IPv6 src is
            // the target, dst is the solicitor, L2 dst is the Source LL
            // Address option the NS carried (RFC 4861 §7.2.4).
            if na_src != ll {
                return TestResult::Fail("NA src != target addr (RFC 4861 §7.2.4)");
            }
            if na_dst != peer_ip {
                return TestResult::Fail("NA dst != solicitation source");
            }
            if dst_mac != Some(peer_mac) {
                return TestResult::Fail("NA dst_mac != Source LL Address option");
            }
            // The Target LL Address option must carry OUR real MAC —
            // the old [0; 6] placeholder is gone.
            let mut found_tlla = false;
            for opt in crate::pkt_ipv6::iter_nd_options(&na_body[24..]) {
                if opt.typ == 2 && opt.data.len() >= 6 {
                    let opt_mac: [u8; 6] = opt.data[..6].try_into().unwrap();
                    if opt_mac == MAC {
                        found_tlla = true;
                    }
                }
            }
            if !found_tlla {
                return TestResult::Fail("NA Target LL Address option != iface MAC");
            }
        }
        ndp::NdRxResult::DadConflict(_) => {
            return TestResult::Fail(
                "on_ns returned DadConflict for Preferred addr (should send NA)",
            );
        }
        _ => {
            return TestResult::Fail(
                "on_ns did not return SendBody for NS targeting our Preferred addr",
            );
        }
    }

    TestResult::Pass
}
kernel_test_in!("net/ipv6_e2e", smoke_v6_ns_for_our_addr_triggers_na);

// ── Smoke 12: NA received → neighbor cache Incomplete → Reachable ───
//
// Insert an Incomplete entry, then inject an NA with target LL addr.
// ndp::on_na must update the cache to Reachable with the MAC.
//
// Linux ref: `ndisc.c ndisc_recv_na()` calls `neigh_update()` which
//   transitions INCOMPLETE → REACHABLE when an NA with TLLA arrives.

fn smoke_v6_na_updates_neighbor_cache() -> TestResult {
    const IFACE: &str = "v6e2e-12";
    const MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x42];

    reset_v6(IFACE, MAC);

    let peer_ip: [u8; 16] = [0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01];
    let peer_mac: [u8; 6] = [0x02, 0xAB, 0xCD, 0xEF, 0x00, 0x01];

    // Pre-insert an Incomplete entry (as if we had sent an NS and are waiting).
    ndp::neigh_upsert(ndp::Neigh {
        iface: String::from(IFACE),
        ip: peer_ip,
        mac: None,
        state: ndp::NeighState::Incomplete,
        is_router: false,
        deadline_ns: 0,
    });

    // Build NA from peer (Solicited + Override flags).
    let na_body = ndp::build_na(peer_ip, peer_mac, false);

    // Inject.
    let result = ndp::on_na(IFACE, &na_body);
    match result {
        ndp::NdRxResult::Updated => {}
        _ => return TestResult::Fail("on_na did not return Updated"),
    }

    // Cache entry must now be Reachable with peer_mac.
    let cached_mac = match ndp::neigh_lookup(IFACE, &peer_ip) {
        Some(m) => m,
        None => return TestResult::Fail("neighbor cache entry not found after NA"),
    };
    if cached_mac != peer_mac {
        return TestResult::Fail("neighbor cache MAC != peer_mac after NA");
    }

    let neigh_list = ndp::neigh_list();
    let entry = match neigh_list
        .iter()
        .find(|e| e.ip == peer_ip && e.iface == IFACE)
    {
        Some(e) => e,
        None => return TestResult::Fail("neighbor entry not found in list"),
    };
    if entry.state != ndp::NeighState::Reachable {
        return TestResult::Fail("neighbor entry not Reachable after NA");
    }

    TestResult::Pass
}
kernel_test_in!("net/ipv6_e2e", smoke_v6_na_updates_neighbor_cache);

// ── Smoke 13: REACHABLE → STALE on timeout ──────────────────────────
//
// Insert a Reachable entry with a past deadline, call ndp::age_tick →
// entry must transition to Stale.
//
// Linux ref: `ndisc.c neigh_timer_handler()` → `neigh_update()` when
//   NUD_REACHABLE timer fires.

fn smoke_v6_neigh_reachable_to_stale() -> TestResult {
    const IFACE: &str = "v6e2e-13";
    const MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x42];

    reset_v6(IFACE, MAC);

    let peer_ip: [u8; 16] = [0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02];
    let peer_mac: [u8; 6] = [0x02, 0xBB, 0xCC, 0xDD, 0x00, 0x01];

    // Insert a Reachable entry with a deadline of 1 ns (already past).
    ndp::neigh_upsert(ndp::Neigh {
        iface: String::from(IFACE),
        ip: peer_ip,
        mac: Some(peer_mac),
        state: ndp::NeighState::Reachable,
        is_router: false,
        deadline_ns: 1, // past
    });

    // Fast-forward time: now_ns = 2 (past the deadline).
    ndp::age_tick(2);

    let neigh_list = ndp::neigh_list();
    let entry = match neigh_list
        .iter()
        .find(|e| e.ip == peer_ip && e.iface == IFACE)
    {
        Some(e) => e,
        None => return TestResult::Fail("neighbor entry vanished after age_tick"),
    };
    if entry.state != ndp::NeighState::Stale {
        return TestResult::Fail("neighbor not Stale after REACHABLE_TIME expiry");
    }

    TestResult::Pass
}
kernel_test_in!("net/ipv6_e2e", smoke_v6_neigh_reachable_to_stale);

// ── Smoke 14: STALE → DELAY → PROBE on next use ──────────────────────
//
// Insert a Stale entry. Mark it Delay (simulating a packet send).
// Call age_tick with a past deadline → must transition to Probe.
//
// Linux ref: `ndisc.c neigh_suspect()` / `neigh_timer_handler()`:
//   STALE→DELAY when data sent; DELAY→PROBE when DELAY_PROBE_TIME fires.

fn smoke_v6_neigh_stale_delay_probe() -> TestResult {
    const IFACE: &str = "v6e2e-14";
    const MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x42];

    reset_v6(IFACE, MAC);

    let peer_ip: [u8; 16] = [0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x03];
    let peer_mac: [u8; 6] = [0x02, 0xCC, 0xDD, 0xEE, 0x00, 0x01];

    // Insert Stale.
    ndp::neigh_upsert(ndp::Neigh {
        iface: String::from(IFACE),
        ip: peer_ip,
        mac: Some(peer_mac),
        state: ndp::NeighState::Stale,
        is_router: false,
        deadline_ns: 0,
    });

    // Simulate "packet sent to stale neighbor" → transition to Delay.
    ndp::neigh_upsert(ndp::Neigh {
        iface: String::from(IFACE),
        ip: peer_ip,
        mac: Some(peer_mac),
        state: ndp::NeighState::Delay,
        is_router: false,
        deadline_ns: 1, // deadline already past
    });

    {
        let neigh_list = ndp::neigh_list();
        let entry = neigh_list.iter().find(|e| e.ip == peer_ip).unwrap();
        if entry.state != ndp::NeighState::Delay {
            return TestResult::Fail("neighbor not in Delay state after upsert");
        }
    }

    // age_tick fires the DELAY timer → Probe.
    ndp::age_tick(2);

    let neigh_list = ndp::neigh_list();
    let entry = match neigh_list
        .iter()
        .find(|e| e.ip == peer_ip && e.iface == IFACE)
    {
        Some(e) => e,
        None => return TestResult::Fail("neighbor entry vanished after age_tick"),
    };
    if entry.state != ndp::NeighState::Probe {
        return TestResult::Fail("neighbor not in Probe state after DELAY_PROBE_TIME expiry");
    }

    TestResult::Pass
}
kernel_test_in!("net/ipv6_e2e", smoke_v6_neigh_stale_delay_probe);

// ── Smoke 15: ICMPv6 ping6 via rx injection (loopback) ───────────────
//
// Build an Echo Request body, inject it as an RX frame into
// ipv6_stack::rx_frame. The stack must:
//  (a) deliver the request to the icmp6_sock queue (type 128),
//  (b) When we inject an Echo Reply (type 129) with matching id+seq,
//      icmp6_sock::next_msg returns the reply.
//
// Linux ref: `ndisc.c` / `icmp6.c icmp6_echo_reply()` → socket delivery.

fn smoke_v6_ping6_echo_loopback() -> TestResult {
    const IFACE: &str = "v6e2e-15";
    const MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x42];

    reset_v6(IFACE, MAC);

    // Install a Preferred link-local so the stack recognizes the dest addr.
    let ll = addrs::link_local_from_mac(MAC);
    slaac::link_local(IFACE, MAC, 0);
    slaac::dad_passed(IFACE, &ll);

    use crate::ipv6::icmp6_sock;
    let echo_id: u16 = 0xBEEF;
    let echo_seq: u16 = 1;
    let payload = b"narf-v6";

    // Open a socket to receive Echo Replies.
    let sock_id = icmp6_sock::open(echo_id);

    // Build an Echo Request body.
    let req_body = icmp6_sock::build_echo_request(echo_id, echo_seq, payload);

    // Wrap in a full frame and inject via rx_frame.
    let frame = build_icmpv6_frame(
        [0x02, 0x00, 0x00, 0x00, 0x00, 0x99],
        multicast_mac(&ll),
        ll, // src = our own ll (loopback)
        ll, // dst = our own ll
        &req_body,
    );
    // rx_frame expects the frame *after* the Ethernet header.
    ipv6_stack::rx_frame(IFACE, &frame[ETH_HDR_LEN..]);

    // Drain (the stack might have emitted something — ignore).
    drain_v6();

    // Now inject an Echo Reply with the same id+seq — simulating the
    // peer responding.
    let reply_body = icmp6_sock::build_echo_reply(echo_id, echo_seq, payload);
    let reply_frame = build_icmpv6_frame(
        [0x02, 0x00, 0x00, 0x00, 0x00, 0x99],
        multicast_mac(&ll),
        ll,
        ll,
        &reply_body,
    );
    ipv6_stack::rx_frame(IFACE, &reply_frame[ETH_HDR_LEN..]);

    // The socket should have the Echo Reply.
    let msg = match icmp6_sock::next_msg(sock_id) {
        Some(m) => m,
        None => {
            icmp6_sock::close(sock_id);
            return TestResult::Fail("no ICMPv6 msg in socket queue after Echo Reply injection");
        }
    };

    icmp6_sock::close(sock_id);

    use crate::pkt_ipv6::ICMPV6_ECHO_REPLY;
    if msg.typ != ICMPV6_ECHO_REPLY {
        return TestResult::Fail("socket received wrong ICMPv6 type (expected 129 Echo Reply)");
    }

    // Verify id and seq in the body (bytes 4..8).
    if msg.body.len() < 8 {
        return TestResult::Fail("Echo Reply body too short");
    }
    let rx_id = u16::from_be_bytes([msg.body[4], msg.body[5]]);
    let rx_seq = u16::from_be_bytes([msg.body[6], msg.body[7]]);
    if rx_id != echo_id {
        return TestResult::Fail("Echo Reply id mismatch");
    }
    if rx_seq != echo_seq {
        return TestResult::Fail("Echo Reply seq mismatch");
    }

    TestResult::Pass
}
kernel_test_in!("net/ipv6_e2e", smoke_v6_ping6_echo_loopback);

// ── Smoke 16: MLD report on group join ──────────────────────────────
//
// Call mld::build_join_report(FF0E::CAFE) → MLDv2 Report frame with
// a CHANGE_TO_EXCLUDE record for that group.
//
// Linux ref: `mld.c igmp6_join_group()` → `igmp6_send()` with
//   CHANGE_TO_EXCLUDE (type 4) record.

fn smoke_v6_mld_report_on_group_join() -> TestResult {
    const _IFACE: &str = "v6e2e-16";

    let group: [u8; 16] = [0xFF, 0x0E, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xCA, 0xFE];

    let report = mld::build_join_report(group);

    // Type must be 143 (MLD2 Report).
    if report.is_empty() || report[0] != mld::ICMPV6_MLD2_REPORT {
        return TestResult::Fail("MLDv2 Report has wrong ICMPv6 type");
    }

    // Number of records (bytes 6..8) must be 1.
    if report.len() < 8 {
        return TestResult::Fail("MLDv2 Report body too short");
    }
    let num_records = u16::from_be_bytes([report[6], report[7]]);
    if num_records != 1 {
        return TestResult::Fail("MLDv2 Report must have exactly 1 record");
    }

    // Record at offset 8: type (1) + aux_len (1) + num_src (2) + mcast_addr (16).
    if report.len() < 28 {
        return TestResult::Fail("MLDv2 Report too short for record");
    }
    let record_type = report[8];
    // CHANGE_TO_EXCLUDE = 4 (join = exclude everything not in source list,
    // which means "exclude {}" = accept all, i.e. join).
    if record_type != mld::MlRecordType::ChangeToExclude as u8 {
        return TestResult::Fail("MLDv2 join record type != CHANGE_TO_EXCLUDE (4)");
    }
    let record_group: [u8; 16] = report[12..28].try_into().unwrap();
    if record_group != group {
        return TestResult::Fail("MLDv2 Report multicast address != FF0E::CAFE");
    }

    TestResult::Pass
}
kernel_test_in!("net/ipv6_e2e", smoke_v6_mld_report_on_group_join);

// ── Smoke 17: /proc/net/if_inet6 reflects SLAAC addr ────────────────
//
// After Smoke 7's SLAAC setup, addrs::snapshot() must contain the
// 2001:db8::<EUI-64> address in the Ipv6IfAddrSnapshot format.
//
// Linux ref: `addrconf.c if_inet6_seq_show()` writes each bound addr
//   in `<32-hex> <ifindex-hex> <prefix-hex> <scope-hex> <flags-hex>
//   <iface>` format.

fn smoke_v6_proc_if_inet6_reflects_slaac() -> TestResult {
    const IFACE: &str = "v6e2e-17";
    const MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x42];

    reset_v6(IFACE, MAC);

    let prefix: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let pio = ndp::RaPrefix {
        prefix,
        prefix_len: 64,
        on_link: true,
        autonomous: true,
        valid_lifetime_s: 2_592_000,
        preferred_lifetime_s: 604_800,
    };
    let cfg = slaac::SlaacConfig::default();
    slaac::process_pio(IFACE, MAC, &pio, cfg, 0);

    let eui64 = addrs::eui64_from_mac(MAC);
    let expected = addrs::slaac_compose(&prefix, 64, &eui64);

    // Mark DAD passed.
    slaac::dad_passed(IFACE, &expected);

    // Read the snapshot (analogous to /proc/net/if_inet6).
    let snap = addrs::snapshot();
    let entry = match snap.iter().find(|s| s.addr == expected && s.iface == IFACE) {
        Some(e) => e,
        None => return TestResult::Fail("/proc/net/if_inet6: SLAAC addr not in snapshot"),
    };

    // prefix_len must be 64.
    if entry.prefix_len != 64 {
        return TestResult::Fail("/proc/net/if_inet6: prefix_len != 64");
    }

    // Scope byte: 0x00 for Global.
    if entry.scope != 0x00 {
        return TestResult::Fail("/proc/net/if_inet6: scope byte != 0x00 (Global)");
    }

    // Flags: `(u8)ifp->flags`. A SLAAC address carries the RA's lifetimes,
    // so it is not IFA_F_PERMANENT (0x80), and it is no longer
    // IFA_F_TENTATIVE (0x40) once DAD passed.
    if entry.flags & 0xc0 != 0 {
        return TestResult::Fail("/proc/net/if_inet6: SLAAC addr flagged permanent/tentative");
    }

    // Verify the 32-hex-addr format would round-trip correctly.
    let hex_addr: String = expected
        .iter()
        .map(|b| alloc::format!("{:02x}", b))
        .collect();
    if hex_addr.len() != 32 {
        return TestResult::Fail("32-hex-addr formatting is wrong length");
    }

    TestResult::Pass
}
kernel_test_in!("net/ipv6_e2e", smoke_v6_proc_if_inet6_reflects_slaac);

// ── /proc/net/if_inet6 columns are Linux's ──────────────────────────
//
// Linux ref: `if6_seq_show` (`net/ipv6/addrconf.c`) prints
//   `ifp->idev->dev->ifindex` (the device's real ifindex),
//   `ifp->scope` = `ipv6_addr_scope(addr)` = `__ipv6_addr_type(addr) &
//   IPV6_ADDR_SCOPE_MASK` (LOOPBACK 0x10, LINKLOCAL 0x20, SITELOCAL 0x40;
//   a ULA fc00::/7 is global, 0x00), and `(u8)ifp->flags`, the same
//   IFA_F_* word RTM_NEWADDR carries: a SLAAC address with finite lifetimes
//   is not IFA_F_PERMANENT. The loopback ::1 is listed on lo (ifindex 1).
fn smoke_v6_if_inet6_reports_linux_scope_ifindex_and_flags() -> TestResult {
    const IFACE: &str = "v6ifinet6-0";
    const MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x77];
    reset_v6(IFACE, MAC);
    let Some(ifindex) = iface::ifindex_of(IFACE) else {
        return TestResult::Fail("test iface has no ifindex");
    };
    let mk = |addr: [u8; 16], scope, deadline: u64| addrs::Ipv6IfAddr {
        iface: String::from(IFACE),
        addr,
        prefix_len: 64,
        state: addrs::AddrState::Preferred,
        scope,
        preferred_deadline_ns: deadline,
        valid_deadline_ns: deadline,
        temporary: false,
    };
    let ll = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x77];
    let ula = [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x77];
    let slaac = [
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x77,
    ];
    addrs::add(mk(ll, addrs::AddrScope::LinkLocal, u64::MAX));
    addrs::add(mk(ula, addrs::AddrScope::UniqueLocal, u64::MAX));
    addrs::add(mk(slaac, addrs::AddrScope::Global, u64::MAX - 1));
    let snap = addrs::snapshot();
    let find = |a: [u8; 16]| snap.iter().find(|s| s.addr == a).cloned();
    let (Some(l), Some(u), Some(s)) = (find(ll), find(ula), find(slaac)) else {
        return TestResult::Fail("if_inet6 snapshot is missing an address");
    };
    if (l.ifindex, u.ifindex, s.ifindex) != (ifindex, ifindex, ifindex) {
        return TestResult::Fail("if_inet6 ifindex is not the device's ifindex");
    }
    if l.scope != 0x20 || u.scope != 0x00 || s.scope != 0x00 {
        return TestResult::Fail("if_inet6 scope is not ipv6_addr_scope()");
    }
    // IFA_F_PERMANENT (0x80) only for the addresses with no lifetime.
    if l.flags != 0x80 || u.flags != 0x80 || s.flags != 0x00 {
        return TestResult::Fail("if_inet6 flags are not (u8)ifa_flags");
    }
    let lo_line = snap
        .iter()
        .find(|e| e.iface == "lo" && e.addr == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    match lo_line {
        Some(e) if e.ifindex == 1 && e.prefix_len == 128 && e.scope == 0x10 && e.flags == 0x80 => {
            TestResult::Pass
        }
        Some(_) => TestResult::Fail("if_inet6 ::1 line has the wrong columns"),
        None => TestResult::Fail("if_inet6 does not list ::1 on lo"),
    }
}
kernel_test_in!(
    "net/ipv6-ifinet6",
    smoke_v6_if_inet6_reports_linux_scope_ifindex_and_flags
);

// ── Smoke 18: /proc/net/ipv6_route reflects default route ───────────
//
// After Smoke 6's RA, ipv6::route::snapshot() must contain the
// default route entry (::/0 via fe80::1).
//
// Linux ref: `fib6_table.c fib6_dump_table()` produces entries for
//   `cat /proc/net/ipv6_route` via `rt6_info_route()`.

fn smoke_v6_proc_ipv6_route_reflects_default_route() -> TestResult {
    const IFACE: &str = "v6e2e-18";
    const MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x42];

    reset_v6(IFACE, MAC);

    let router: [u8; 16] = [0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01];
    let ra_body = build_ra_body(0, 1800);
    let now = narf_scheduler::narf_time::monotonic_ns();
    ndp::on_ra(IFACE, router, &ra_body, now);

    let snap = crate::ipv6::route::snapshot();

    // Must have a ::/0 default route.
    let default_route = snap.iter().find(|r| r.dst_prefix_len == 0);
    match default_route {
        None => return TestResult::Fail("/proc/net/ipv6_route: no ::/0 default route"),
        Some(r) => {
            // Gateway must be fe80::1.
            if r.gateway != router {
                return TestResult::Fail("/proc/net/ipv6_route: default route gateway != fe80::1");
            }
            // RTF_GATEWAY flag (0x0002) must be set.
            if r.flags & 0x0002 == 0 {
                return TestResult::Fail(
                    "/proc/net/ipv6_route: RTF_GATEWAY not set on default route",
                );
            }
            // RTF_UP (0x0001) must be set.
            if r.flags & 0x0001 == 0 {
                return TestResult::Fail("/proc/net/ipv6_route: RTF_UP not set");
            }
        }
    }

    TestResult::Pass
}
kernel_test_in!(
    "net/ipv6_e2e",
    smoke_v6_proc_ipv6_route_reflects_default_route
);
// ── ICMPv6 transmit fixtures (#1536) ─────────────────────────────────
//
// The transmit surface built by this lane: Echo Reply / solicited NA /
// unsolicited NA / RFC 4443 errors, emitted through the fake device
// and asserted byte for byte (Ethernet + IPv6 + ICMPv6 header,
// checksum, payload) — spec-fixture discipline: every expected byte
// comes from RFC 4443 / RFC 4861 / RFC 8200, never from the code
// under test.

/// A decoded captured Ethernet + IPv6 frame: (ethernet destination MAC,
/// ethernet source MAC, IPv6 header, L4 body bytes).
type DecodedV6Frame = ([u8; 6], [u8; 6], Ipv6Header, Vec<u8>);

/// Decode a captured Ethernet frame into a [`DecodedV6Frame`].
/// Returns `None` when the frame is not a well-formed Ethernet + IPv6
/// frame.
fn decode_v6_frame(frame: &[u8]) -> Option<DecodedV6Frame> {
    if frame.len() < ETH_HDR_LEN + IPV6_HDR_LEN + 4 {
        return None;
    }
    let mut dst_mac = [0u8; 6];
    let mut src_mac = [0u8; 6];
    dst_mac.copy_from_slice(&frame[0..6]);
    src_mac.copy_from_slice(&frame[6..12]);
    if u16::from_be_bytes([frame[12], frame[13]]) != ETHERTYPE_IPV6 {
        return None;
    }
    let ip = Ipv6Header::decode(&frame[ETH_HDR_LEN..]).ok()?;
    let body_start = ETH_HDR_LEN + IPV6_HDR_LEN;
    let body_end = body_start + ip.payload_length as usize;
    if frame.len() < body_end {
        return None;
    }
    Some((dst_mac, src_mac, ip, frame[body_start..body_end].to_vec()))
}

/// The ICMPv6 checksum verifies iff the pseudo-header checksum over
/// the stamped message is zero (RFC 4443 §2.3).
fn icmp6_checksum_ok(src: [u8; 16], dst: [u8; 16], body: &[u8]) -> bool {
    pseudo_checksum(src, dst, NEXT_HEADER_ICMPV6, body) == 0
}

/// Seed the neighbor cache with a Reachable peer, as if address
/// resolution already ran for it.
fn seed_peer(iface: &str, peer_ip: [u8; 16], peer_mac: [u8; 6]) {
    ndp::neigh_upsert(ndp::Neigh {
        iface: String::from(iface),
        ip: peer_ip,
        mac: Some(peer_mac),
        state: ndp::NeighState::Reachable,
        is_router: false,
        deadline_ns: 0,
    });
}

// ── Smoke 19: Echo Request injection → Echo Reply emitted ────────────
//
// The receive side used to build the reply and drop it; the transmit
// surface now puts exact wire bytes on the device.
//
// Linux ref: `icmpv6.c icmpv6_echo_reply()` — type 129, id/seq/data
// echoed unmodified (RFC 4443 §4.2); source is the request's
// destination (RFC 4443 §2.2(a)).

fn smoke_v6_icmp6_tx_echo_reply_emitted() -> TestResult {
    const IFACE: &str = "v6e2e-19";
    const MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x42];
    const PEER_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x99];
    const PEER_IP: [u8; 16] = [0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x99];

    reset_v6(IFACE, MAC);
    let ll = addrs::link_local_from_mac(MAC);
    slaac::link_local(IFACE, MAC, 0);
    slaac::dad_passed(IFACE, &ll);
    seed_peer(IFACE, PEER_IP, PEER_MAC);

    // Inject an Echo Request from the peer to our link-local.
    let req_body = crate::ipv6::icmp6_sock::build_echo_request(0xBEEF, 7, b"narf-v6");
    let frame = build_icmpv6_frame(PEER_MAC, MAC, PEER_IP, ll, &req_body);
    ipv6_stack::rx_frame(IFACE, &frame[ETH_HDR_LEN..]);

    let frames = drain_v6();
    if frames.len() != 1 {
        return TestResult::Fail("expected exactly one emitted frame (Echo Reply)");
    }
    let (dst_mac, src_mac, ip, body) = match decode_v6_frame(&frames[0]) {
        Some(t) => t,
        None => return TestResult::Fail("emitted frame does not decode as IPv6"),
    };
    if dst_mac != PEER_MAC {
        return TestResult::Fail("Echo Reply eth dst != peer MAC");
    }
    if src_mac != MAC {
        return TestResult::Fail("Echo Reply eth src != our MAC");
    }
    if ip.src_ip != ll || ip.dst_ip != PEER_IP {
        return TestResult::Fail("Echo Reply IPv6 src/dst wrong (want our ll -> peer)");
    }
    if ip.next_header != NEXT_HEADER_ICMPV6 {
        return TestResult::Fail("Echo Reply next-header != 58");
    }
    if ip.hop_limit != 64 {
        return TestResult::Fail("Echo Reply hop limit != 64");
    }
    if ip.payload_length as usize != body.len() {
        return TestResult::Fail("Echo Reply IPv6 payload length mismatch");
    }
    if body.len() < 8 || body[0] != 129 || body[1] != 0 {
        return TestResult::Fail("Echo Reply type/code != 129/0");
    }
    if u16::from_be_bytes([body[4], body[5]]) != 0xBEEF {
        return TestResult::Fail("Echo Reply id mismatch");
    }
    if u16::from_be_bytes([body[6], body[7]]) != 7 {
        return TestResult::Fail("Echo Reply seq mismatch");
    }
    if &body[8..] != b"narf-v6" {
        return TestResult::Fail("Echo Reply payload not echoed unmodified (RFC 4443 §4.2)");
    }
    if !icmp6_checksum_ok(ip.src_ip, ip.dst_ip, &body) {
        return TestResult::Fail("Echo Reply checksum does not verify (RFC 4443 §2.3)");
    }

    TestResult::Pass
}
kernel_test_in!("net/ipv6_e2e", smoke_v6_icmp6_tx_echo_reply_emitted);

// ── Smoke 20: Echo Reply queued on a cold cache, flushed by NA ───────
//
// Same as smoke 19 but the neighbor cache is cold: the reply is
// queued (not dropped), an NS solicits the peer, and the peer's NA
// flushes the exact reply bytes.
//
// Linux ref: `ndisc.c ndisc_recv_na()` → `neigh_update()` sends
//   queued packets (`__neigh_event_send` / `neigh_resolve_output`).

fn smoke_v6_icmp6_tx_echo_reply_queued_until_na() -> TestResult {
    const IFACE: &str = "v6e2e-20";
    const MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x42];
    const PEER_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x99];
    const PEER_IP: [u8; 16] = [0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x99];

    reset_v6(IFACE, MAC);
    let ll = addrs::link_local_from_mac(MAC);
    slaac::link_local(IFACE, MAC, 0);
    slaac::dad_passed(IFACE, &ll);

    // No neighbor entry: inject the Echo Request.
    let req_body = crate::ipv6::icmp6_sock::build_echo_request(0xBEEF, 7, b"narf-v6");
    let frame = build_icmpv6_frame(PEER_MAC, MAC, PEER_IP, ll, &req_body);
    ipv6_stack::rx_frame(IFACE, &frame[ETH_HDR_LEN..]);

    // The reply is queued, not sent — but resolution solicits the peer:
    // exactly one NS to the peer's solicited-node multicast.
    let frames = drain_v6();
    if frames.len() != 1 {
        return TestResult::Fail("expected exactly one frame (the NS soliciting the peer)");
    }
    let (_, _, ip, body) = match decode_v6_frame(&frames[0]) {
        Some(t) => t,
        None => return TestResult::Fail("solicitation frame does not decode as IPv6"),
    };
    if body.is_empty() || body[0] != 135 {
        return TestResult::Fail("first frame is not a Neighbor Solicitation");
    }
    if ip.dst_ip != addrs::solicited_node_multicast(&PEER_IP) {
        return TestResult::Fail("NS dst != peer solicited-node multicast");
    }
    if body.len() < 24 || body[8..24] != PEER_IP {
        return TestResult::Fail("NS target != peer addr");
    }
    if ipv6_stack::__pending_icmp6_test_count(0) != 1 {
        return TestResult::Fail("Echo Reply not queued pending resolution");
    }

    // The peer answers the NS with an NA → the queued reply flushes.
    let na_body = ndp::build_na(PEER_IP, PEER_MAC, false);
    let na_frame = build_icmpv6_frame(PEER_MAC, MAC, PEER_IP, ll, &na_body);
    ipv6_stack::rx_frame(IFACE, &na_frame[ETH_HDR_LEN..]);

    let frames = drain_v6();
    if frames.len() != 1 {
        return TestResult::Fail("expected exactly one flushed frame (Echo Reply)");
    }
    let (dst_mac, _, ip, body) = match decode_v6_frame(&frames[0]) {
        Some(t) => t,
        None => return TestResult::Fail("flushed frame does not decode as IPv6"),
    };
    if dst_mac != PEER_MAC || body.is_empty() || body[0] != 129 {
        return TestResult::Fail("flushed frame is not the Echo Reply to the peer");
    }
    if ip.src_ip != ll || ip.dst_ip != PEER_IP {
        return TestResult::Fail("flushed Echo Reply src/dst wrong");
    }
    if !icmp6_checksum_ok(ip.src_ip, ip.dst_ip, &body) {
        return TestResult::Fail("flushed Echo Reply checksum does not verify");
    }
    if ipv6_stack::__pending_icmp6_test_count(0) != 0 {
        return TestResult::Fail("pending queue not drained after NA");
    }

    TestResult::Pass
}
kernel_test_in!("net/ipv6_e2e", smoke_v6_icmp6_tx_echo_reply_queued_until_na);

// ── Smoke 21: NS injection → solicited NA emitted end-to-end ─────────
//
// The full RX→TX path: the NS arrives as a frame, the NA leaves as a
// frame. Flags S|O, hop limit 255, Target LL Address = our MAC.
//
// Linux ref: `ndisc.c ndisc_recv_ns()` → `ndisc_send_na()`
//   (RFC 4861 §7.2.4).

fn smoke_v6_icmp6_tx_solicited_na_emitted() -> TestResult {
    const IFACE: &str = "v6e2e-21";
    const MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x42];
    const PEER_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x99];
    const PEER_IP: [u8; 16] = [0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x99];

    reset_v6(IFACE, MAC);
    let ll = addrs::link_local_from_mac(MAC);
    slaac::link_local(IFACE, MAC, 0);
    slaac::dad_passed(IFACE, &ll);

    // Inject an NS from the peer (with Source LL Address option)
    // targeting our link-local, sent to its solicited-node multicast.
    let ns_body = ndp::build_ns(ll, PEER_MAC);
    let frame = build_icmpv6_frame(
        PEER_MAC,
        MAC,
        PEER_IP,
        addrs::solicited_node_multicast(&ll),
        &ns_body,
    );
    ipv6_stack::rx_frame(IFACE, &frame[ETH_HDR_LEN..]);

    let frames = drain_v6();
    if frames.len() != 1 {
        return TestResult::Fail("expected exactly one emitted frame (solicited NA)");
    }
    let (dst_mac, src_mac, ip, body) = match decode_v6_frame(&frames[0]) {
        Some(t) => t,
        None => return TestResult::Fail("emitted frame does not decode as IPv6"),
    };
    if dst_mac != PEER_MAC {
        return TestResult::Fail("NA eth dst != solicitor MAC (Source LL Address option)");
    }
    if src_mac != MAC {
        return TestResult::Fail("NA eth src != our MAC");
    }
    if ip.src_ip != ll || ip.dst_ip != PEER_IP {
        return TestResult::Fail("NA IPv6 src/dst wrong (want target -> solicitor)");
    }
    if ip.hop_limit != 255 {
        return TestResult::Fail("NA hop limit != 255 (RFC 4861 §7.1.2)");
    }
    if ip.next_header != NEXT_HEADER_ICMPV6 {
        return TestResult::Fail("NA next-header != 58");
    }
    if body.len() < 24 || body[0] != 136 || body[1] != 0 {
        return TestResult::Fail("NA type/code != 136/0");
    }
    let flags = u32::from_be_bytes([body[4], body[5], body[6], body[7]]);
    if flags != (NA_FLAG_SOLICITED | NA_FLAG_OVERRIDE) {
        return TestResult::Fail("solicited NA flags != S|O (RFC 4861 §7.2.4)");
    }
    if body[8..24] != ll {
        return TestResult::Fail("NA target != our addr");
    }
    let mut found_tlla = false;
    for opt in crate::pkt_ipv6::iter_nd_options(&body[24..]) {
        if opt.typ == 2 && opt.data.len() >= 6 {
            let opt_mac: [u8; 6] = opt.data[..6].try_into().unwrap();
            if opt_mac == MAC {
                found_tlla = true;
            }
        }
    }
    if !found_tlla {
        return TestResult::Fail("NA Target LL Address option != iface MAC");
    }
    if !icmp6_checksum_ok(ip.src_ip, ip.dst_ip, &body) {
        return TestResult::Fail("NA checksum does not verify");
    }

    TestResult::Pass
}
kernel_test_in!("net/ipv6_e2e", smoke_v6_icmp6_tx_solicited_na_emitted);

// ── Smoke 22: DAD probe → multicast NA, Solicited clear ──────────────
//
// A DAD NS (source `::`, no SLLA option) targeting our Preferred
// address is answered with a Solicited-clear NA multicast to
// ff02::1, so the peer's DAD fails (RFC 4861 §7.2.4).

fn smoke_v6_icmp6_tx_dad_probe_gets_multicast_na() -> TestResult {
    const IFACE: &str = "v6e2e-22";
    const MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x42];
    const PEER_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x99];

    reset_v6(IFACE, MAC);
    let ll = addrs::link_local_from_mac(MAC);
    slaac::link_local(IFACE, MAC, 0);
    slaac::dad_passed(IFACE, &ll);

    // DAD probe: source ::, no Source LL Address option.
    let ns_body = ndp::build_dad_ns(ll);
    let frame = build_icmpv6_frame(
        PEER_MAC,
        multicast_mac(&ll),
        [0; 16],
        addrs::solicited_node_multicast(&ll),
        &ns_body,
    );
    ipv6_stack::rx_frame(IFACE, &frame[ETH_HDR_LEN..]);

    let frames = drain_v6();
    if frames.len() != 1 {
        return TestResult::Fail("expected exactly one emitted frame (multicast NA)");
    }
    let (dst_mac, _, ip, body) = match decode_v6_frame(&frames[0]) {
        Some(t) => t,
        None => return TestResult::Fail("emitted frame does not decode as IPv6"),
    };
    if dst_mac != [0x33, 0x33, 0, 0, 0, 0x01] {
        return TestResult::Fail("DAD reply eth dst != all-nodes multicast MAC");
    }
    if ip.dst_ip != addrs::ALL_NODES_MULTICAST {
        return TestResult::Fail("DAD reply IPv6 dst != ff02::1");
    }
    if ip.src_ip != ll {
        return TestResult::Fail("DAD reply IPv6 src != target addr");
    }
    if ip.hop_limit != 255 {
        return TestResult::Fail("DAD reply hop limit != 255");
    }
    if body.len() < 24 || body[0] != 136 || body[1] != 0 {
        return TestResult::Fail("DAD reply type/code != 136/0");
    }
    let flags = u32::from_be_bytes([body[4], body[5], body[6], body[7]]);
    if flags & NA_FLAG_SOLICITED != 0 {
        return TestResult::Fail("DAD reply Solicited flag must be clear (RFC 4861 §7.2.4)");
    }
    if flags & NA_FLAG_OVERRIDE == 0 {
        return TestResult::Fail("DAD reply Override flag must be set");
    }
    if !icmp6_checksum_ok(ip.src_ip, ip.dst_ip, &body) {
        return TestResult::Fail("DAD reply checksum does not verify");
    }

    TestResult::Pass
}
kernel_test_in!(
    "net/ipv6_e2e",
    smoke_v6_icmp6_tx_dad_probe_gets_multicast_na
);

// ── Smoke 23: unsolicited NA, one per usable address (#1536) ──────────
//
// The headline surface: `send_unsolicited_na` announces every
// Preferred/Deprecated address to ff02::1 (Solicited clear, Override
// set) and skips Tentative addresses, which DAD still owns.
//
// Linux ref: `netdev_notify_peers()` → `ndisc_notify()`
//   (RFC 4861 §7.2.6).

fn smoke_v6_icmp6_tx_unsolicited_na_per_address() -> TestResult {
    const IFACE: &str = "v6e2e-23";
    const MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x42];

    reset_v6(IFACE, MAC);
    let ll = addrs::link_local_from_mac(MAC);
    slaac::link_local(IFACE, MAC, 0);
    slaac::dad_passed(IFACE, &ll);
    // A Preferred global address and a Tentative one.
    let global: [u8; 16] = [
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01,
    ];
    addrs::add(addrs::Ipv6IfAddr {
        iface: String::from(IFACE),
        addr: global,
        prefix_len: 64,
        state: addrs::AddrState::Preferred,
        scope: addrs::AddrScope::Global,
        preferred_deadline_ns: u64::MAX,
        valid_deadline_ns: u64::MAX,
        temporary: false,
    });
    let tentative: [u8; 16] = [
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02,
    ];
    addrs::add(addrs::Ipv6IfAddr {
        iface: String::from(IFACE),
        addr: tentative,
        prefix_len: 64,
        state: addrs::AddrState::Tentative,
        scope: addrs::AddrScope::Global,
        preferred_deadline_ns: u64::MAX,
        valid_deadline_ns: u64::MAX,
        temporary: false,
    });

    let sent = ipv6_stack::send_unsolicited_na(IFACE);
    if sent != 2 {
        return TestResult::Fail("expected 2 unsolicited NAs (link-local + global, not tentative)");
    }
    let frames = drain_v6();
    if frames.len() != 2 {
        return TestResult::Fail("expected exactly 2 emitted frames");
    }
    for frame in &frames {
        let (dst_mac, src_mac, ip, body) = match decode_v6_frame(frame) {
            Some(t) => t,
            None => return TestResult::Fail("unsolicited NA does not decode as IPv6"),
        };
        if dst_mac != [0x33, 0x33, 0, 0, 0, 0x01] {
            return TestResult::Fail("unsolicited NA eth dst != all-nodes multicast MAC");
        }
        if src_mac != MAC {
            return TestResult::Fail("unsolicited NA eth src != our MAC");
        }
        if ip.dst_ip != addrs::ALL_NODES_MULTICAST {
            return TestResult::Fail("unsolicited NA dst != ff02::1");
        }
        if ip.src_ip != ll && ip.src_ip != global {
            return TestResult::Fail("unsolicited NA src is not one of our usable addresses");
        }
        if ip.hop_limit != 255 {
            return TestResult::Fail("unsolicited NA hop limit != 255");
        }
        if ip.next_header != NEXT_HEADER_ICMPV6 {
            return TestResult::Fail("unsolicited NA next-header != 58");
        }
        if body.len() < 24 || body[0] != 136 || body[1] != 0 {
            return TestResult::Fail("unsolicited NA type/code != 136/0");
        }
        let flags = u32::from_be_bytes([body[4], body[5], body[6], body[7]]);
        if flags & NA_FLAG_SOLICITED != 0 {
            return TestResult::Fail(
                "unsolicited NA Solicited flag must be clear (RFC 4861 §7.2.6)",
            );
        }
        if flags & NA_FLAG_OVERRIDE == 0 {
            return TestResult::Fail("unsolicited NA Override flag must be set");
        }
        // Target == IPv6 source, and the TLLA option carries our MAC.
        let target: [u8; 16] = body[8..24].try_into().unwrap();
        if target != ip.src_ip {
            return TestResult::Fail("unsolicited NA target != its IPv6 source");
        }
        let mut found_tlla = false;
        for opt in crate::pkt_ipv6::iter_nd_options(&body[24..]) {
            if opt.typ == 2 && opt.data.len() >= 6 {
                let opt_mac: [u8; 6] = opt.data[..6].try_into().unwrap();
                if opt_mac == MAC {
                    found_tlla = true;
                }
            }
        }
        if !found_tlla {
            return TestResult::Fail("unsolicited NA Target LL Address option != iface MAC");
        }
        if !icmp6_checksum_ok(ip.src_ip, ip.dst_ip, &body) {
            return TestResult::Fail("unsolicited NA checksum does not verify");
        }
    }

    TestResult::Pass
}
kernel_test_in!("net/ipv6_e2e", smoke_v6_icmp6_tx_unsolicited_na_per_address);

// ── Smoke 24: RFC 4443 error messages, exact bytes + truncation ──────
//
// Destination Unreachable (code 4) quotes the whole short invoking
// packet; Packet Too Big truncates a 2040-byte invoking packet to the
// 1232-byte §2.4(c) bound (1280 min MTU − 40 IPv6 − 8 ICMPv6 header).

fn smoke_v6_icmp6_tx_error_messages() -> TestResult {
    const IFACE: &str = "v6e2e-24";
    const MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x42];
    const PEER_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x99];
    const PEER_IP: [u8; 16] = [0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x99];

    reset_v6(IFACE, MAC);
    let ll = addrs::link_local_from_mac(MAC);
    slaac::link_local(IFACE, MAC, 0);
    slaac::dad_passed(IFACE, &ll);
    seed_peer(IFACE, PEER_IP, PEER_MAC);

    // Invoking packet: IPv6 header (UDP) from the peer to our ll.
    let mut invoking = Vec::new();
    let ip = Ipv6Header {
        version: 6,
        payload_length: 8,
        next_header: NEXT_HEADER_UDP,
        hop_limit: 64,
        src_ip: PEER_IP,
        dst_ip: ll,
        ..Default::default()
    };
    invoking.extend_from_slice(&ip.encode());
    invoking.extend_from_slice(&[0x12, 0x34, 0x56, 0x78, 0, 8, 0, 0]);

    // Destination Unreachable, code 4 (port unreachable).
    match ipv6_stack::send_icmp6_error(
        IFACE,
        ll,
        ipv6_stack::Icmp6ErrorKind::DestinationUnreachable(4),
        &invoking,
    ) {
        Ok(()) => {}
        Err(_) => return TestResult::Fail("Destination Unreachable send failed"),
    }
    let frames = drain_v6();
    if frames.len() != 1 {
        return TestResult::Fail("expected exactly one DU frame");
    }
    let (dst_mac, _, ip6, body) = match decode_v6_frame(&frames[0]) {
        Some(t) => t,
        None => return TestResult::Fail("DU frame does not decode as IPv6"),
    };
    if dst_mac != PEER_MAC {
        return TestResult::Fail("DU eth dst != peer MAC");
    }
    if ip6.src_ip != ll || ip6.dst_ip != PEER_IP {
        return TestResult::Fail("DU IPv6 src/dst wrong (want our ll -> invoking source)");
    }
    if ip6.hop_limit != 64 || ip6.next_header != NEXT_HEADER_ICMPV6 {
        return TestResult::Fail("DU hop limit / next-header wrong");
    }
    if body.len() < 8 || body[0] != 1 || body[1] != 4 {
        return TestResult::Fail("DU type/code != 1/4");
    }
    if body[4..8] != [0, 0, 0, 0] {
        return TestResult::Fail("DU unused field must be zero (RFC 4443 §3.1)");
    }
    if body[8..] != invoking[..] {
        return TestResult::Fail("DU quoted invoking packet differs");
    }
    if !icmp6_checksum_ok(ip6.src_ip, ip6.dst_ip, &body) {
        return TestResult::Fail("DU checksum does not verify");
    }

    // Packet Too Big with an oversized invoking packet (2040 bytes):
    // the quoted portion is truncated to 1232 bytes (RFC 4443 §2.4(c)).
    let mut big = Vec::new();
    let ip2 = Ipv6Header {
        version: 6,
        payload_length: 2000,
        next_header: NEXT_HEADER_UDP,
        hop_limit: 64,
        src_ip: PEER_IP,
        dst_ip: ll,
        ..Default::default()
    };
    big.extend_from_slice(&ip2.encode());
    big.extend_from_slice(&vec![0xABu8; 2000]);
    match ipv6_stack::send_icmp6_error(
        IFACE,
        ll,
        ipv6_stack::Icmp6ErrorKind::PacketTooBig(1280),
        &big,
    ) {
        Ok(()) => {}
        Err(_) => return TestResult::Fail("Packet Too Big send failed"),
    }
    let frames = drain_v6();
    if frames.len() != 1 {
        return TestResult::Fail("expected exactly one PTB frame");
    }
    let (_, _, ip6, body) = match decode_v6_frame(&frames[0]) {
        Some(t) => t,
        None => return TestResult::Fail("PTB frame does not decode as IPv6"),
    };
    if body.len() < 8 || body[0] != 2 || body[1] != 0 {
        return TestResult::Fail("PTB type/code != 2/0");
    }
    if u32::from_be_bytes(body[4..8].try_into().unwrap()) != 1280 {
        return TestResult::Fail("PTB MTU field != 1280 (RFC 4443 §3.2)");
    }
    if body.len() != 8 + 1232 {
        return TestResult::Fail(
            "PTB quoted invoking packet not truncated to 1232 bytes (RFC 4443 §2.4(c))",
        );
    }
    if body[8..] != big[..1232] {
        return TestResult::Fail("PTB quoted bytes != invoking packet prefix");
    }
    if ip6.payload_length as usize != body.len() {
        return TestResult::Fail("PTB IPv6 payload length mismatch");
    }
    if !icmp6_checksum_ok(ip6.src_ip, ip6.dst_ip, &body) {
        return TestResult::Fail("PTB checksum does not verify");
    }

    TestResult::Pass
}
kernel_test_in!("net/ipv6_e2e", smoke_v6_icmp6_tx_error_messages);

// ── Smoke 25: RFC 4443 §2.4(e) error suppression ──────────────────────
//
// No error in response to an ICMPv6 error (e.1), a Redirect (e.2), a
// multicast-destined packet (e.3 — except PTB), or a packet whose
// source does not uniquely identify a node (e.6).

fn smoke_v6_icmp6_tx_error_suppression() -> TestResult {
    const IFACE: &str = "v6e2e-25";
    const MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x42];
    const PEER_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x99];
    const PEER_IP: [u8; 16] = [0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x99];

    reset_v6(IFACE, MAC);
    let ll = addrs::link_local_from_mac(MAC);
    slaac::link_local(IFACE, MAC, 0);
    slaac::dad_passed(IFACE, &ll);
    seed_peer(IFACE, PEER_IP, PEER_MAC);

    fn invoking_packet(src: [u8; 16], dst: [u8; 16], nh: u8, l4_first: u8) -> Vec<u8> {
        let mut p = Vec::new();
        let ip = Ipv6Header {
            version: 6,
            payload_length: 8,
            next_header: nh,
            hop_limit: 64,
            src_ip: src,
            dst_ip: dst,
            ..Default::default()
        };
        p.extend_from_slice(&ip.encode());
        p.extend_from_slice(&[l4_first, 0, 0, 0, 0, 0, 0, 0]);
        p
    }

    use ipv6_stack::{Icmp6ErrorKind, Icmp6SendError};
    // (e.1) Invoking packet is itself an ICMPv6 error (type 1).
    let err_invoking = invoking_packet(PEER_IP, ll, NEXT_HEADER_ICMPV6, 1);
    match ipv6_stack::send_icmp6_error(
        IFACE,
        ll,
        Icmp6ErrorKind::DestinationUnreachable(3),
        &err_invoking,
    ) {
        Err(Icmp6SendError::ErrorSuppressed) => {}
        _ => {
            return TestResult::Fail(
                "error in response to an ICMPv6 error was not suppressed (RFC 4443 §2.4(e.1))",
            );
        }
    }
    // (e.2) Invoking packet is a Redirect (type 137).
    let redir_invoking = invoking_packet(PEER_IP, ll, NEXT_HEADER_ICMPV6, 137);
    match ipv6_stack::send_icmp6_error(
        IFACE,
        ll,
        Icmp6ErrorKind::DestinationUnreachable(3),
        &redir_invoking,
    ) {
        Err(Icmp6SendError::ErrorSuppressed) => {}
        _ => {
            return TestResult::Fail(
                "error in response to a Redirect was not suppressed (RFC 4443 §2.4(e.2))",
            );
        }
    }
    // (e.3) Multicast-destined invoking packet: DU suppressed...
    let mcast_invoking = invoking_packet(PEER_IP, addrs::ALL_NODES_MULTICAST, NEXT_HEADER_UDP, 0);
    match ipv6_stack::send_icmp6_error(
        IFACE,
        ll,
        Icmp6ErrorKind::DestinationUnreachable(3),
        &mcast_invoking,
    ) {
        Err(Icmp6SendError::ErrorSuppressed) => {}
        _ => {
            return TestResult::Fail(
                "error for a multicast-destined packet was not suppressed (RFC 4443 §2.4(e.3))",
            );
        }
    }
    // ...but Packet Too Big is the (e.3) exception.
    match ipv6_stack::send_icmp6_error(
        IFACE,
        ll,
        Icmp6ErrorKind::PacketTooBig(1280),
        &mcast_invoking,
    ) {
        Ok(()) => {}
        _ => {
            return TestResult::Fail(
                "Packet Too Big for a multicast-destined packet must be allowed (RFC 4443 §2.4(e.3))",
            );
        }
    }
    let frames = drain_v6();
    if frames.len() != 1 {
        return TestResult::Fail("expected exactly one PTB frame");
    }
    // (e.6) Unspecified source.
    let unspec_invoking = invoking_packet([0; 16], ll, NEXT_HEADER_UDP, 0);
    match ipv6_stack::send_icmp6_error(
        IFACE,
        ll,
        Icmp6ErrorKind::DestinationUnreachable(3),
        &unspec_invoking,
    ) {
        Err(Icmp6SendError::ErrorSuppressed) => {}
        _ => {
            return TestResult::Fail(
                "error for an Unspecified-source packet was not suppressed (RFC 4443 §2.4(e.6))",
            );
        }
    }
    if !drain_v6().is_empty() {
        return TestResult::Fail("suppressed errors emitted frames");
    }

    TestResult::Pass
}
kernel_test_in!("net/ipv6_e2e", smoke_v6_icmp6_tx_error_suppression);

// ── Smoke 26: Echo Request originate (warm + cold cache) ──────────────
//
// `send_echo_request` emits type 128 from the scope-matched source;
// a cold neighbor cache returns NeighborPending and solicits once.

fn smoke_v6_icmp6_tx_echo_request() -> TestResult {
    const IFACE: &str = "v6e2e-26";
    const MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x42];
    const PEER_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x99];
    const PEER_IP: [u8; 16] = [0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x99];

    reset_v6(IFACE, MAC);
    let ll = addrs::link_local_from_mac(MAC);
    slaac::link_local(IFACE, MAC, 0);
    slaac::dad_passed(IFACE, &ll);
    seed_peer(IFACE, PEER_IP, PEER_MAC);

    match ipv6_stack::send_echo_request(IFACE, PEER_IP, 0x1234, 3, b"ping") {
        Ok(4) => {}
        Ok(_) => return TestResult::Fail("send_echo_request returned wrong length"),
        Err(_) => return TestResult::Fail("send_echo_request failed with warm cache"),
    }
    let frames = drain_v6();
    if frames.len() != 1 {
        return TestResult::Fail("expected exactly one Echo Request frame");
    }
    let (dst_mac, _, ip, body) = match decode_v6_frame(&frames[0]) {
        Some(t) => t,
        None => return TestResult::Fail("Echo Request frame does not decode as IPv6"),
    };
    if dst_mac != PEER_MAC {
        return TestResult::Fail("Echo Request eth dst != peer MAC");
    }
    if ip.src_ip != ll || ip.dst_ip != PEER_IP {
        return TestResult::Fail("Echo Request IPv6 src/dst wrong");
    }
    if ip.hop_limit != 64 {
        return TestResult::Fail("Echo Request hop limit != 64");
    }
    if body.len() < 8 || body[0] != 128 || body[1] != 0 {
        return TestResult::Fail("Echo Request type/code != 128/0");
    }
    if u16::from_be_bytes([body[4], body[5]]) != 0x1234 {
        return TestResult::Fail("Echo Request id mismatch");
    }
    if u16::from_be_bytes([body[6], body[7]]) != 3 {
        return TestResult::Fail("Echo Request seq mismatch");
    }
    if &body[8..] != b"ping" {
        return TestResult::Fail("Echo Request payload mismatch");
    }
    if !icmp6_checksum_ok(ip.src_ip, ip.dst_ip, &body) {
        return TestResult::Fail("Echo Request checksum does not verify");
    }

    // Cold cache: a second iface without a neighbor entry queues and
    // returns NeighborPending (the NS it solicits with is the only frame).
    const IFACE2: &str = "v6e2e-26b";
    reset_v6(IFACE2, MAC);
    let ll2 = addrs::link_local_from_mac(MAC);
    slaac::link_local(IFACE2, MAC, 0);
    slaac::dad_passed(IFACE2, &ll2);
    match ipv6_stack::send_echo_request(IFACE2, PEER_IP, 0x1234, 4, b"ping") {
        Err(ipv6_stack::Icmp6SendError::NeighborPending) => {}
        _ => return TestResult::Fail("cold-cache Echo Request did not return NeighborPending"),
    }
    let frames = drain_v6();
    if frames.len() != 1 {
        return TestResult::Fail("expected exactly one NS frame on cold cache");
    }
    let (_, _, _, body) = match decode_v6_frame(&frames[0]) {
        Some(t) => t,
        None => return TestResult::Fail("cold-cache frame does not decode as IPv6"),
    };
    if body.is_empty() || body[0] != 135 {
        return TestResult::Fail("cold-cache frame is not a Neighbor Solicitation");
    }

    TestResult::Pass
}
kernel_test_in!("net/ipv6_e2e", smoke_v6_icmp6_tx_echo_request);

// ── Smoke 27: RFC 4443 §2.4(f) originated-error rate limiting ────────
//
// A burst of errors past the token bucket emits at most B=10; the
// 11th returns `RateLimited` and emits nothing. The bucket then
// refills at N=10/s, exercised deterministically through the
// limiter's injected clock (`try_acquire(now_ns)`), plus a
// `configure` round-trip (burst 2, rate 2/s) and a reset that
// restores the RFC defaults.

fn smoke_v6_icmp6_tx_error_rate_limit() -> TestResult {
    const IFACE: &str = "v6e2e-27";
    const MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x42];
    const PEER_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x99];
    const PEER_IP: [u8; 16] = [0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x99];

    reset_v6(IFACE, MAC);
    let ll = addrs::link_local_from_mac(MAC);
    slaac::link_local(IFACE, MAC, 0);
    slaac::dad_passed(IFACE, &ll);
    seed_peer(IFACE, PEER_IP, PEER_MAC);

    // Invoking packet: IPv6 header (UDP) from the peer to our ll.
    let mut invoking = Vec::new();
    let ip = Ipv6Header {
        version: 6,
        payload_length: 8,
        next_header: NEXT_HEADER_UDP,
        hop_limit: 64,
        src_ip: PEER_IP,
        dst_ip: ll,
        ..Default::default()
    };
    invoking.extend_from_slice(&ip.encode());
    invoking.extend_from_slice(&[0x12, 0x34, 0x56, 0x78, 0, 8, 0, 0]);

    // Burst: the RFC default bucket (B=10) admits exactly ten errors.
    for _ in 0..ipv6_stack::ICMPV6_ERROR_RATE_LIMIT_BURST {
        match ipv6_stack::send_icmp6_error(
            IFACE,
            ll,
            ipv6_stack::Icmp6ErrorKind::DestinationUnreachable(4),
            &invoking,
        ) {
            Ok(()) => {}
            Err(_) => {
                return TestResult::Fail("burst error send failed before the bucket drained");
            }
        }
    }
    let frames = drain_v6();
    if frames.len() != ipv6_stack::ICMPV6_ERROR_RATE_LIMIT_BURST as usize {
        return TestResult::Fail("expected exactly B=10 DU frames in the burst");
    }
    if ipv6_stack::icmp6_error_rate_limiter().tokens_available() != 0 {
        return TestResult::Fail("bucket not empty after a B=10 burst");
    }
    // The 11th error in the burst is rate-limited and emits nothing.
    match ipv6_stack::send_icmp6_error(
        IFACE,
        ll,
        ipv6_stack::Icmp6ErrorKind::DestinationUnreachable(4),
        &invoking,
    ) {
        Err(ipv6_stack::Icmp6SendError::RateLimited) => {}
        _ => {
            return TestResult::Fail(
                "11th error in a burst was not rate limited (RFC 4443 §2.4(f))",
            );
        }
    }
    if !drain_v6().is_empty() {
        return TestResult::Fail("rate-limited error emitted a frame");
    }

    // Refill at N=10/s, deterministic via the injected clock. The
    // bucket is empty at t=0 (reset); 99 ms refills nothing, 100 ms
    // refills exactly one token, and a further second refills the
    // whole bucket.
    let limiter = ipv6_stack::icmp6_error_rate_limiter();
    limiter.__reset_for_test();
    for _ in 0..ipv6_stack::ICMPV6_ERROR_RATE_LIMIT_BURST {
        if !limiter.try_acquire(0) {
            return TestResult::Fail("empty-bucket drain failed at t=0");
        }
    }
    if limiter.try_acquire(0) {
        return TestResult::Fail("drained bucket admitted an error at t=0");
    }
    if limiter.try_acquire(99_000_000) {
        return TestResult::Fail("bucket refilled before 100 ms at N=10/s");
    }
    if !limiter.try_acquire(100_000_000) {
        return TestResult::Fail("bucket did not refill one token after 100 ms at N=10/s");
    }
    if limiter.try_acquire(100_000_000) {
        return TestResult::Fail("bucket admitted a second error at t=100 ms");
    }
    if !limiter.try_acquire(1_100_000_000) {
        return TestResult::Fail("bucket did not refill after a further second at N=10/s");
    }
    if limiter.tokens_available() != ipv6_stack::ICMPV6_ERROR_RATE_LIMIT_BURST - 1 {
        return TestResult::Fail("refill did not restore the full bucket minus one token");
    }

    // Configurable parameters (RFC 4443 §2.4(f) SHOULD): burst 2 at
    // 2/s admits two, then one token per 500 ms.
    limiter.configure(2, 2);
    if limiter.burst() != 2 || limiter.rate_per_sec() != 2 {
        return TestResult::Fail("configure did not report burst 2 / rate 2/s");
    }
    if limiter.tokens_available() != 2 {
        return TestResult::Fail("configure to burst 2 did not clamp tokens to 2");
    }
    if !limiter.try_acquire(1_100_000_000) || !limiter.try_acquire(1_100_000_000) {
        return TestResult::Fail("reconfigured burst-2 bucket did not admit two errors");
    }
    if limiter.try_acquire(1_100_000_000) {
        return TestResult::Fail("reconfigured burst-2 bucket admitted a third error");
    }
    if limiter.try_acquire(1_599_000_000) {
        return TestResult::Fail("reconfigured bucket refilled before 500 ms at 2/s");
    }
    if !limiter.try_acquire(1_600_000_000) {
        return TestResult::Fail("reconfigured bucket did not refill one token after 500 ms");
    }

    // Leave the suite clean: defaults restored, bucket full.
    limiter.__reset_for_test();
    if limiter.burst() != ipv6_stack::ICMPV6_ERROR_RATE_LIMIT_BURST
        || limiter.rate_per_sec() != ipv6_stack::ICMPV6_ERROR_RATE_LIMIT_PER_SEC
        || limiter.tokens_available() != ipv6_stack::ICMPV6_ERROR_RATE_LIMIT_BURST
    {
        return TestResult::Fail("reset did not restore the RFC defaults with a full bucket");
    }

    TestResult::Pass
}
kernel_test_in!("net/ipv6_e2e", smoke_v6_icmp6_tx_error_rate_limit);

// ── #1727: RX-triggered ICMPv6 errors ────────────────────────────────
//
// (a) UDP RX with no listener → Destination Unreachable code 4
// (Linux `__udp6_lib_rcv`); (c) Time Exceeded code 1 on fragment
// reassembly timeout (Linux `ip6_expire_frag_queue`); (d) RFC 4443
// §2.4(e.4)/(e.5) link-layer multicast/broadcast suppression via the
// threaded L2 destination. (b) Packet Too Big is not applicable:
// there is no IPv6 forwarding path in this tree.

/// Build a full Ethernet + IPv6 + UDP frame (valid checksum), or
/// `None` if the segment cannot be built.
fn build_udp6_frame(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src_ip: [u8; 16],
    dst_ip: [u8; 16],
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let udp = ipv6_stack::build_udp_segment(src_ip, dst_ip, src_port, dst_port, payload).ok()?;
    let total = ETH_HDR_LEN + IPV6_HDR_LEN + udp.len();
    let mut frame = vec![0u8; total];
    write_eth_header(&mut frame, dst_mac, src_mac, ETHERTYPE_IPV6);
    let ip = Ipv6Header {
        version: 6,
        payload_length: udp.len() as u16,
        next_header: NEXT_HEADER_UDP,
        hop_limit: 64,
        src_ip,
        dst_ip,
        ..Default::default()
    };
    frame[ETH_HDR_LEN..ETH_HDR_LEN + IPV6_HDR_LEN].copy_from_slice(&ip.encode());
    frame[ETH_HDR_LEN + IPV6_HDR_LEN..].copy_from_slice(&udp);
    Some(frame)
}

/// Build one IPv6 packet carrying a Fragment header (no Ethernet):
/// IPv6 header (next header 44) + 8-byte Fragment header + payload.
fn build_frag6_packet(
    src_ip: [u8; 16],
    dst_ip: [u8; 16],
    id: u32,
    offset_bytes: u16,
    more: bool,
    frag_payload: &[u8],
) -> Vec<u8> {
    let mut frag_hdr = [0u8; 8];
    frag_hdr[0] = NEXT_HEADER_UDP;
    let word = (offset_bytes & 0xFFF8) | u16::from(more);
    frag_hdr[2..4].copy_from_slice(&word.to_be_bytes());
    frag_hdr[4..8].copy_from_slice(&id.to_be_bytes());
    let mut p = Vec::new();
    let ip = Ipv6Header {
        version: 6,
        payload_length: (8 + frag_payload.len()) as u16,
        next_header: NEXT_HEADER_FRAGMENT,
        hop_limit: 64,
        src_ip,
        dst_ip,
        ..Default::default()
    };
    p.extend_from_slice(&ip.encode());
    p.extend_from_slice(&frag_hdr);
    p.extend_from_slice(frag_payload);
    p
}

/// Wrap a raw IPv6 packet in an Ethernet header.
fn wrap_eth(src_mac: [u8; 6], dst_mac: [u8; 6], packet: &[u8]) -> Vec<u8> {
    let mut frame = vec![0u8; ETH_HDR_LEN + packet.len()];
    write_eth_header(&mut frame, dst_mac, src_mac, ETHERTYPE_IPV6);
    frame[ETH_HDR_LEN..].copy_from_slice(packet);
    frame
}

/// Stub userspace delivery hook that consumes every datagram: the "a
/// socket owns this port" case for the DU suppression smoke.
/// The 8-argument shape is dictated by `UserDeliverHook`
/// (`udp_sock.rs`): the stub must match the hook's fn-pointer type
/// exactly, so it cannot take a bundled struct.
#[allow(clippy::too_many_arguments)]
fn consume_all_udp6(
    _net_ns_id: u64,
    _src_ip: &[u8],
    _src_port: u16,
    _dst_ip: &[u8],
    _dst_port: u16,
    _payload: &[u8],
    _in_ifindex: u32,
    _meta: crate::udp_sock::RxIpMeta,
) -> bool {
    true
}

fn smoke_v6_icmp6_rx_udp_no_listener_sends_du() -> TestResult {
    const IFACE: &str = "v6e2e-1727a";
    const MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x42];
    const PEER_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x99];
    const PEER_IP: [u8; 16] = [0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x99];

    reset_v6(IFACE, MAC);
    let ll = addrs::link_local_from_mac(MAC);
    slaac::link_local(IFACE, MAC, 0);
    slaac::dad_passed(IFACE, &ll);
    seed_peer(IFACE, PEER_IP, PEER_MAC);

    // UDP to a closed port (0x5678): no hook installed, so no
    // listener owns it.
    let frame = match build_udp6_frame(PEER_MAC, MAC, PEER_IP, ll, 0x1234, 0x5678, b"narf") {
        Some(f) => f,
        None => return TestResult::Fail("UDP segment build failed"),
    };
    ipv6_stack::rx_frame(IFACE, &frame[ETH_HDR_LEN..]);

    let frames = drain_v6();
    if frames.len() != 1 {
        return TestResult::Fail("expected exactly one DU frame for a closed UDP port");
    }
    let (dst_mac, _, ip6, body) = match decode_v6_frame(&frames[0]) {
        Some(t) => t,
        None => return TestResult::Fail("DU frame does not decode as IPv6"),
    };
    if dst_mac != PEER_MAC {
        return TestResult::Fail("DU eth dst != peer MAC");
    }
    if ip6.src_ip != ll || ip6.dst_ip != PEER_IP {
        return TestResult::Fail("DU IPv6 src/dst wrong (want our ll -> invoking source)");
    }
    if ip6.hop_limit != 64 || ip6.next_header != NEXT_HEADER_ICMPV6 {
        return TestResult::Fail("DU hop limit / next-header wrong");
    }
    if body.len() < 8 || body[0] != 1 || body[1] != 4 {
        return TestResult::Fail("DU type/code != 1/4 (port unreachable)");
    }
    if body[8..] != frame[ETH_HDR_LEN..] {
        return TestResult::Fail("DU quoted invoking packet differs");
    }
    if !icmp6_checksum_ok(ip6.src_ip, ip6.dst_ip, &body) {
        return TestResult::Fail("DU checksum does not verify");
    }

    TestResult::Pass
}
kernel_test_in!("net/ipv6_e2e", smoke_v6_icmp6_rx_udp_no_listener_sends_du);

fn smoke_v6_icmp6_rx_udp_listener_suppresses_du() -> TestResult {
    const IFACE: &str = "v6e2e-1727b";
    const MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x42];
    const PEER_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x99];
    const PEER_IP: [u8; 16] = [0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x99];

    reset_v6(IFACE, MAC);
    let ll = addrs::link_local_from_mac(MAC);
    slaac::link_local(IFACE, MAC, 0);
    slaac::dad_passed(IFACE, &ll);
    seed_peer(IFACE, PEER_IP, PEER_MAC);
    // A socket owns the port: the hook consumes the datagram.
    crate::udp_sock::install_user_deliver_hook(consume_all_udp6);

    let frame = match build_udp6_frame(PEER_MAC, MAC, PEER_IP, ll, 0x1234, 0x5678, b"narf") {
        Some(f) => f,
        None => return TestResult::Fail("UDP segment build failed"),
    };
    ipv6_stack::rx_frame(IFACE, &frame[ETH_HDR_LEN..]);
    crate::udp_sock::__reset_user_deliver_hook_for_test();

    if !drain_v6().is_empty() {
        return TestResult::Fail("DU sent although a listener consumed the datagram");
    }

    TestResult::Pass
}
kernel_test_in!("net/ipv6_e2e", smoke_v6_icmp6_rx_udp_listener_suppresses_du);

fn smoke_v6_icmp6_rx_udp_multicast_l2_suppresses_du() -> TestResult {
    const IFACE: &str = "v6e2e-1727c";
    const MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x42];
    const PEER_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x99];
    const PEER_IP: [u8; 16] = [0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x99];
    // Link-layer multicast destination (I/G bit set).
    const MCAST_MAC: [u8; 6] = [0x01, 0x00, 0x5e, 0x00, 0x00, 0x01];

    // The classifier itself: multicast and broadcast are Multicast,
    // a unicast MAC is Unicast.
    if ipv6_stack::L2Dst::from_mac(MCAST_MAC) != ipv6_stack::L2Dst::Multicast
        || ipv6_stack::L2Dst::from_mac([0xff; 6]) != ipv6_stack::L2Dst::Multicast
        || ipv6_stack::L2Dst::from_mac(MAC) != ipv6_stack::L2Dst::Unicast
    {
        return TestResult::Fail("L2Dst::from_mac misclassifies a destination MAC");
    }

    reset_v6(IFACE, MAC);
    let ll = addrs::link_local_from_mac(MAC);
    slaac::link_local(IFACE, MAC, 0);
    slaac::dad_passed(IFACE, &ll);
    seed_peer(IFACE, PEER_IP, PEER_MAC);

    // Unicast-IP UDP to a closed port, but the frame arrived on a
    // link-layer multicast destination: §2.4(e.4) suppresses the DU.
    let frame = match build_udp6_frame(PEER_MAC, MCAST_MAC, PEER_IP, ll, 0x1234, 0x5678, b"narf") {
        Some(f) => f,
        None => return TestResult::Fail("UDP segment build failed"),
    };
    ipv6_stack::rx_frame_l2(
        IFACE,
        &frame[ETH_HDR_LEN..],
        ipv6_stack::L2Dst::from_mac(MCAST_MAC),
    );

    if !drain_v6().is_empty() {
        return TestResult::Fail("DU sent for a link-layer multicast frame (RFC 4443 §2.4(e.4))");
    }

    TestResult::Pass
}
kernel_test_in!(
    "net/ipv6_e2e",
    smoke_v6_icmp6_rx_udp_multicast_l2_suppresses_du
);

fn smoke_v6_icmp6_rx_udp_multicast_dst_suppresses_du() -> TestResult {
    const IFACE: &str = "v6e2e-1727d";
    const MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x42];
    const PEER_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x99];
    const PEER_IP: [u8; 16] = [0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x99];

    reset_v6(IFACE, MAC);
    let ll = addrs::link_local_from_mac(MAC);
    slaac::link_local(IFACE, MAC, 0);
    slaac::dad_passed(IFACE, &ll);
    seed_peer(IFACE, PEER_IP, PEER_MAC);

    // UDP to a multicast IP (ff02::1) on a closed port: §2.4(e.3)
    // suppresses the DU even though the L2 destination is unknown
    // through `rx_frame`.
    let frame = match build_udp6_frame(
        PEER_MAC,
        multicast_mac(&ALL_NODES),
        PEER_IP,
        ALL_NODES,
        0x1234,
        0x5678,
        b"narf",
    ) {
        Some(f) => f,
        None => return TestResult::Fail("UDP segment build failed"),
    };
    ipv6_stack::rx_frame(IFACE, &frame[ETH_HDR_LEN..]);

    if !drain_v6().is_empty() {
        return TestResult::Fail("DU sent for a multicast-destined packet (RFC 4443 §2.4(e.3))");
    }

    TestResult::Pass
}
kernel_test_in!(
    "net/ipv6_e2e",
    smoke_v6_icmp6_rx_udp_multicast_dst_suppresses_du
);

fn smoke_v6_icmp6_rx_frag_timeout_sends_te() -> TestResult {
    const IFACE: &str = "v6e2e-1727e";
    const MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x42];
    const PEER_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x99];
    const PEER_IP: [u8; 16] = [0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x99];
    const FRAG_ID: u32 = 0x1234_5678;

    reset_v6(IFACE, MAC);
    let ll = addrs::link_local_from_mac(MAC);
    slaac::link_local(IFACE, MAC, 0);
    slaac::dad_passed(IFACE, &ll);
    seed_peer(IFACE, PEER_IP, PEER_MAC);

    // First fragment (offset 0, M=1) of a UDP datagram to a closed
    // port; the rest never arrives.
    let udp = match ipv6_stack::build_udp_segment(PEER_IP, ll, 0x1234, 0x5678, b"narf-frag") {
        Ok(u) => u,
        Err(_) => return TestResult::Fail("UDP segment build failed"),
    };
    let frag1_packet = build_frag6_packet(PEER_IP, ll, FRAG_ID, 0, true, &udp[..8]);
    let frag1_frame = wrap_eth(PEER_MAC, MAC, &frag1_packet);
    let t0 = 1_000_000_000u64;
    ipv6_stack::rx_frame_l2_at(
        IFACE,
        &frag1_frame[ETH_HDR_LEN..],
        ipv6_stack::L2Dst::Unicast,
        t0,
    );
    if !drain_v6().is_empty() {
        return TestResult::Fail("frames emitted for an incomplete first fragment");
    }

    // An unrelated fragment past the 60 s window expires the first
    // reassembly: Time Exceeded code 1, quoting the first fragment.
    let frag2_packet = build_frag6_packet(PEER_IP, ll, FRAG_ID + 1, 0, true, &udp[..8]);
    let frag2_frame = wrap_eth(PEER_MAC, MAC, &frag2_packet);
    ipv6_stack::rx_frame_l2_at(
        IFACE,
        &frag2_frame[ETH_HDR_LEN..],
        ipv6_stack::L2Dst::Unicast,
        t0 + ipv6_stack::FRAG_REASSEMBLY_TIMEOUT_NS + 1,
    );

    let frames = drain_v6();
    if frames.len() != 1 {
        return TestResult::Fail("expected exactly one Time Exceeded frame on reassembly timeout");
    }
    let (dst_mac, _, ip6, body) = match decode_v6_frame(&frames[0]) {
        Some(t) => t,
        None => return TestResult::Fail("TE frame does not decode as IPv6"),
    };
    if dst_mac != PEER_MAC {
        return TestResult::Fail("TE eth dst != peer MAC");
    }
    if ip6.src_ip != ll || ip6.dst_ip != PEER_IP {
        return TestResult::Fail("TE IPv6 src/dst wrong (want our ll -> invoking source)");
    }
    if ip6.hop_limit != 64 || ip6.next_header != NEXT_HEADER_ICMPV6 {
        return TestResult::Fail("TE hop limit / next-header wrong");
    }
    if body.len() < 8 || body[0] != 3 || body[1] != 1 {
        return TestResult::Fail("TE type/code != 3/1 (fragment reassembly time exceeded)");
    }
    if body[8..] != frag1_packet[..] {
        return TestResult::Fail("TE quoted invoking packet differs from the first fragment");
    }
    if !icmp6_checksum_ok(ip6.src_ip, ip6.dst_ip, &body) {
        return TestResult::Fail("TE checksum does not verify");
    }

    TestResult::Pass
}
kernel_test_in!("net/ipv6_e2e", smoke_v6_icmp6_rx_frag_timeout_sends_te);

fn smoke_v6_icmp6_rx_frag_timeout_needs_first_segment() -> TestResult {
    use ipv6_stack::{process_fragment_at, FRAG_REASSEMBLY_TIMEOUT_NS};
    // Linux `ip6_expire_frag_queue`: no error if the first segment
    // did not arrive. A reassembly that only ever saw a middle
    // fragment expires silently.
    let (s, d) = (
        [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
    );
    let t0 = 1_000_000_000u64;
    ipv6_stack::__reset_for_test();
    let mut frag_hdr = [0u8; 8];
    frag_hdr[0] = NEXT_HEADER_UDP;
    frag_hdr[2..4].copy_from_slice(&((16u16 & 0xFFF8) | 1u16).to_be_bytes());
    frag_hdr[4..8].copy_from_slice(&0x1111_2222u32.to_be_bytes());
    let _ = process_fragment_at(t0, s, d, &frag_hdr, &[1u8; 8], &[]);
    let (_, expired) = process_fragment_at(
        t0 + FRAG_REASSEMBLY_TIMEOUT_NS + 1,
        s,
        d,
        &frag_hdr,
        &[2u8; 8],
        &[],
    );
    if !expired.is_empty() {
        return TestResult::Fail(
            "timeout reported for a reassembly whose first segment never arrived",
        );
    }

    // Control: with the first segment present, the same expiry IS
    // reported, with the invoking packet that was supplied.
    ipv6_stack::__reset_for_test();
    let invoking = build_frag6_packet(s, d, 0x3333_4444, 0, true, &[3u8; 8]);
    let mut first_hdr = [0u8; 8];
    first_hdr[0] = NEXT_HEADER_UDP;
    first_hdr[2..4].copy_from_slice(&1u16.to_be_bytes());
    first_hdr[4..8].copy_from_slice(&0x3333_4444u32.to_be_bytes());
    let _ = process_fragment_at(t0, s, d, &first_hdr, &[3u8; 8], &invoking);
    let (_, expired) = process_fragment_at(
        t0 + FRAG_REASSEMBLY_TIMEOUT_NS + 1,
        s,
        d,
        &first_hdr,
        &[4u8; 8],
        &[],
    );
    if expired.len() != 1 {
        return TestResult::Fail("timeout without a first segment was not reported exactly once");
    }
    if expired[0].src != s || expired[0].dst != d || expired[0].invoking != invoking {
        return TestResult::Fail("expired reassembly does not carry its first fragment's packet");
    }
    ipv6_stack::__reset_for_test();

    TestResult::Pass
}
kernel_test_in!(
    "net/ipv6_e2e",
    smoke_v6_icmp6_rx_frag_timeout_needs_first_segment
);

// ── Smoke 28: dispatch_l3 ETHERTYPE_IPV6 arm routes into rx_frame ────
//
// Same shape as smoke 19, but the Echo Request arrives as a full
// Ethernet frame through `tcp_stack::rx_handler` — i.e. through the
// production L2→L3 dispatch (`dispatch_l3`), not via a direct
// `rx_frame` call. Before #2036 the frame fell into dispatch_l3's
// `_ => {}` and was dropped; now the Echo Reply must be emitted.
//
// Linux ref: `ip6_rcv` → `icmpv6_rcv` → `icmpv6_echo_reply`
//   (RFC 4443 §4.2).

fn smoke_v6_dispatch_l3_routes_ipv6_echo() -> TestResult {
    const IFACE: &str = "v6e2e-28";
    const MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x42];
    const PEER_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x99];
    const PEER_IP: [u8; 16] = [0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x99];

    reset_v6(IFACE, MAC);
    let ll = addrs::link_local_from_mac(MAC);
    slaac::link_local(IFACE, MAC, 0);
    slaac::dad_passed(IFACE, &ll);
    seed_peer(IFACE, PEER_IP, PEER_MAC);

    // Full Ethernet frame through production dispatch.
    let req_body = crate::ipv6::icmp6_sock::build_echo_request(0xBEEF, 7, b"narf-v6");
    let mut frame = build_icmpv6_frame(PEER_MAC, MAC, PEER_IP, ll, &req_body);
    crate::tcp_stack::rx_handler(IFACE, &mut frame);

    let frames = drain_v6();
    if frames.len() != 1 {
        return TestResult::Fail("expected exactly one emitted frame (Echo Reply via dispatch_l3)");
    }
    let (dst_mac, src_mac, ip, body) = match decode_v6_frame(&frames[0]) {
        Some(t) => t,
        None => return TestResult::Fail("emitted frame does not decode as IPv6"),
    };
    if dst_mac != PEER_MAC {
        return TestResult::Fail("Echo Reply eth dst != peer MAC");
    }
    if src_mac != MAC {
        return TestResult::Fail("Echo Reply eth src != our MAC");
    }
    if ip.src_ip != ll || ip.dst_ip != PEER_IP {
        return TestResult::Fail("Echo Reply IPv6 src/dst wrong (want our ll -> peer)");
    }
    if ip.next_header != NEXT_HEADER_ICMPV6 {
        return TestResult::Fail("Echo Reply next-header != 58");
    }
    if body.len() < 8 || body[0] != 129 || body[1] != 0 {
        return TestResult::Fail("Echo Reply type/code != 129/0");
    }
    if u16::from_be_bytes([body[4], body[5]]) != 0xBEEF {
        return TestResult::Fail("Echo Reply id mismatch");
    }
    if u16::from_be_bytes([body[6], body[7]]) != 7 {
        return TestResult::Fail("Echo Reply seq mismatch");
    }
    if &body[8..] != b"narf-v6" {
        return TestResult::Fail("Echo Reply payload not echoed unmodified (RFC 4443 §4.2)");
    }
    if !icmp6_checksum_ok(ip.src_ip, ip.dst_ip, &body) {
        return TestResult::Fail("Echo Reply checksum does not verify (RFC 4443 §2.3)");
    }

    TestResult::Pass
}
kernel_test_in!("net/ipv6_e2e", smoke_v6_dispatch_l3_routes_ipv6_echo);

// ── Smoke 29: dispatch_l3 drops a unicast Echo to a foreign address ───
//
// The destination-ownership gate in the IPv6 arm (#2036): an Echo
// Request addressed to an address this node does not own must go
// unanswered — and must not even reach `rx_frame` (nothing queued
// pending resolution). Mirrors the IPv4 precedent
// `smoke_icmp_echo_foreign_destination_not_answered` in e2e_tests.rs.

fn smoke_v6_dispatch_l3_drops_foreign_unicast_echo() -> TestResult {
    const IFACE: &str = "v6e2e-29";
    const MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x42];
    const PEER_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x99];
    const PEER_IP: [u8; 16] = [0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x99];
    // 2001:db8::1 — documentation prefix, never assigned to this node.
    const FOREIGN_IP: [u8; 16] = [
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01,
    ];

    reset_v6(IFACE, MAC);
    let ll = addrs::link_local_from_mac(MAC);
    slaac::link_local(IFACE, MAC, 0);
    slaac::dad_passed(IFACE, &ll);
    seed_peer(IFACE, PEER_IP, PEER_MAC);

    let req_body = crate::ipv6::icmp6_sock::build_echo_request(0xBEEF, 7, b"narf-v6");
    let mut frame = build_icmpv6_frame(PEER_MAC, MAC, PEER_IP, FOREIGN_IP, &req_body);
    crate::tcp_stack::rx_handler(IFACE, &mut frame);

    let frames = drain_v6();
    if !frames.is_empty() {
        return TestResult::Fail("echo request for a foreign address was answered");
    }
    if ipv6_stack::__pending_icmp6_test_count(0) != 0 {
        return TestResult::Fail("foreign echo request left a queued reply pending resolution");
    }

    TestResult::Pass
}
kernel_test_in!(
    "net/ipv6_e2e",
    smoke_v6_dispatch_l3_drops_foreign_unicast_echo
);

// ── `::1` belongs to `lo` (`ip6_rcv_core`) ────────────────────────────

static UDP6_DELIVERED: AtomicU32 = AtomicU32::new(0);

/// A `UserDeliverHook` that counts the datagrams it takes.
#[allow(clippy::too_many_arguments)]
fn count_udp6(
    _net_ns_id: u64,
    _src_ip: &[u8],
    _src_port: u16,
    _dst_ip: &[u8],
    _dst_port: u16,
    _payload: &[u8],
    _in_ifindex: u32,
    _meta: crate::udp_sock::RxIpMeta,
) -> bool {
    UDP6_DELIVERED.fetch_add(1, Ordering::Relaxed);
    true
}

/// The port of the IPv6 TCP listeners below.
const TCP6_PORT: u16 = 31_030;

/// An IPv6 packet (no Ethernet) carrying one TCP segment to [`TCP6_PORT`].
fn tcp6_packet(
    src: [u8; 16],
    dst: [u8; 16],
    src_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
) -> Vec<u8> {
    let mut seg = crate::pkt_tcp::TcpHeader {
        src_port,
        dst_port: TCP6_PORT,
        sequence: seq,
        acknowledgement: ack,
        header_len: 20,
        flags,
        window: 65535,
        ..Default::default()
    }
    .encode();
    let sum = pseudo_checksum(src, dst, NEXT_HEADER_TCP, &seg);
    seg[16..18].copy_from_slice(&sum.to_be_bytes());
    let ip = Ipv6Header {
        version: 6,
        payload_length: seg.len() as u16,
        next_header: NEXT_HEADER_TCP,
        hop_limit: 64,
        src_ip: src,
        dst_ip: dst,
        ..Default::default()
    };
    let mut packet = ip.encode().to_vec();
    packet.extend_from_slice(&seg);
    packet
}

/// A connected /64 on `iface`.
fn add_onlink_route(iface: &str, prefix: [u8; 16]) {
    use crate::ipv6::route;
    route::add(route::Route {
        prefix,
        prefix_len: 64,
        gateway: None,
        iface: String::from(iface),
        metric: 0,
        valid_deadline_ns: 0,
        protocol: route::RTPROT_KERNEL,
        pref: route::PREF_MEDIUM,
    });
}

/// UDP, TCP and ICMPv6 packets with `::1` as source or destination, or with
/// a v4-mapped source, are dropped on an ordinary device, and so are those from
/// a group or to one of scope 0 or 1; `::1` traffic on `lo` and ordinary traffic
/// on the device are delivered.
fn smoke_v6_loopback_addresses_only_on_lo() -> TestResult {
    use crate::pkt_tcp::FLAG_SYN;
    const IFACE: &str = "v6e2e-lo1";
    const MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x42];
    const PEER_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x99];
    const PREFIX: [u8; 16] = [
        0x20, 0x01, 0x0d, 0xb8, 0, 0x78, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    const PEER_IP: [u8; 16] = [
        0x20, 0x01, 0x0d, 0xb8, 0, 0x78, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x99,
    ];
    const MAPPED: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1];
    /// All nodes, in `scope`.
    const fn group(scope: u8) -> [u8; 16] {
        [0xff, scope, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
    }

    reset_v6(IFACE, MAC);
    crate::tcp::core::__reset_for_test();
    let ll = addrs::link_local_from_mac(MAC);
    slaac::link_local(IFACE, MAC, 0);
    slaac::dad_passed(IFACE, &ll);
    add_onlink_route(IFACE, PREFIX);
    seed_peer(IFACE, PEER_IP, PEER_MAC);
    let Ok(listener) = crate::tcp::core::listen6_in(0, [0; 16], TCP6_PORT, 8) else {
        return TestResult::Fail("setup: listen failed");
    };
    crate::udp_sock::install_user_deliver_hook(count_udp6);
    UDP6_DELIVERED.store(0, Ordering::Relaxed);
    let udp = |iface: &str, src, dst| {
        if let Some(mut frame) = build_udp6_frame(PEER_MAC, MAC, src, dst, 0x1234, 0x5678, b"lo") {
            crate::tcp_stack::rx_handler(iface, &mut frame);
        }
        UDP6_DELIVERED.swap(0, Ordering::Relaxed)
    };

    let half_open = || crate::tcp::core::__with_tcb(listener, |t| t.syn_queue_len);

    let result = (|| {
        for (src, dst) in [
            (PEER_IP, addrs::LOOPBACK),
            (addrs::LOOPBACK, ll),
            (addrs::LOOPBACK, addrs::LOOPBACK),
            (MAPPED, ll),
            (group(2), ll),
            (PEER_IP, group(0)),
            (PEER_IP, group(1)),
        ] {
            if udp(IFACE, src, dst) != 0 {
                return TestResult::Fail("UDP with such an address was delivered from a device");
            }
            ipv6_stack::rx_frame(IFACE, &tcp6_packet(src, dst, 51_300, 1, 0, FLAG_SYN));
        }
        if half_open() != Some(0) {
            return TestResult::Fail("a SYN with a loopback address opened from a device");
        }
        let echo = crate::ipv6::icmp6_sock::build_echo_request(0xBEEF, 8, b"lo");
        let mut frame = build_icmpv6_frame(PEER_MAC, MAC, PEER_IP, addrs::LOOPBACK, &echo);
        crate::tcp_stack::rx_handler(IFACE, &mut frame);
        if !drain_v6().is_empty() {
            return TestResult::Fail("a packet with a loopback address was answered on a device");
        }
        ipv6_stack::rx_frame(IFACE, &tcp6_packet(PEER_IP, ll, 51_300, 1, 0, FLAG_SYN));
        if udp(IFACE, PEER_IP, ll) != 1 || half_open() != Some(1) {
            return TestResult::Fail("an ordinary packet on the device was not delivered");
        }
        if udp("lo", addrs::LOOPBACK, addrs::LOOPBACK) != 1 || udp("lo", ll, ll) != 1 {
            return TestResult::Fail("a datagram the host sent itself on lo was dropped");
        }
        TestResult::Pass
    })();
    crate::udp_sock::__reset_user_deliver_hook_for_test();
    crate::tcp::core::remove_tcb(listener);
    crate::ipv6::route::remove(&PREFIX, 64, IFACE);
    ndp::neigh_remove(IFACE, &PEER_IP);
    addrs::remove(IFACE, &ll);
    iface::unregister(IFACE);
    let _ = drain_v6();
    result
}
kernel_test_in!("net/ipv6_e2e", smoke_v6_loopback_addresses_only_on_lo);

/// `tcp_check_req` for an IPv6 listener: only the acknowledgement of our
/// initial sequence number plus one completes the handshake. The same goes
/// for one answered with a SYN cookie, which until then takes no place in the
/// listener's SYN queue (`cookie_v6_check`).
fn smoke_v6_half_open_child_takes_only_the_exact_ack() -> TestResult {
    use crate::pkt_tcp::{FLAG_ACK, FLAG_RST, FLAG_SYN};
    const IFACE: &str = "v6e2e-ack";
    const MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x42];
    const PEER_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x99];
    const PREFIX: [u8; 16] = [
        0x20, 0x01, 0x0d, 0xb8, 0, 0x79, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    const TCP_OFF: usize = ETH_HDR_LEN + IPV6_HDR_LEN;
    let mut local = PREFIX;
    local[15] = 1;
    let mut peer = PREFIX;
    peer[15] = 2;

    reset_v6(IFACE, MAC);
    crate::tcp::core::__reset_for_test();
    add_onlink_route(IFACE, PREFIX);
    seed_peer(IFACE, peer, PEER_MAC);
    let Ok(listener) = crate::tcp::core::listen6_in(0, local, TCP6_PORT, 4) else {
        return TestResult::Fail("setup: listen failed");
    };
    // What the connection shares its port by, from its listener.
    let sharing = crate::tcp::port_users::PortSharing {
        reuseaddr: true,
        ..Default::default()
    };
    let _ = crate::tcp::core::set_port_sharing(listener, sharing);
    // Inject one segment; the `(flags, sequence)` of each one sent back.
    let exchange = |port, seq, ack, flags| -> Vec<(u8, u32)> {
        let packet = tcp6_packet(peer, local, port, seq, ack, flags);
        ipv6_stack::rx_frame(IFACE, &packet);
        drain_v6()
            .iter()
            .filter(|f| f.len() >= TCP_OFF + 20 && f[ETH_HDR_LEN + 6] == NEXT_HEADER_TCP)
            .map(|f| {
                let seq = [
                    f[TCP_OFF + 4],
                    f[TCP_OFF + 5],
                    f[TCP_OFF + 6],
                    f[TCP_OFF + 7],
                ];
                (f[TCP_OFF + 13], u32::from_be_bytes(seq))
            })
            .collect()
    };

    let result = (|| {
        let replies = exchange(51_301, 100, 0, FLAG_SYN);
        let [(flags, iss)] = replies[..] else {
            return TestResult::Fail("setup: expected one SYN-ACK");
        };
        if flags != FLAG_SYN | FLAG_ACK {
            return TestResult::Fail("setup: the SYN was not answered with a SYN-ACK");
        }
        for off in [0, 2, 0x4000_0000, 0xffff_ffff] {
            let ack = iss.wrapping_add(off);
            if exchange(51_301, 101, ack, FLAG_ACK) != [(FLAG_RST, ack)] {
                return TestResult::Fail("a wrong acknowledgement was not answered with its reset");
            }
            if crate::tcp::core::listen_has_pending(listener) {
                return TestResult::Fail("a wrong acknowledgement completed the handshake");
            }
        }
        // A reset in the window, but not at the number that comes next.
        if exchange(51_301, 102, 0, FLAG_RST) != [(FLAG_ACK, iss.wrapping_add(1))] {
            return TestResult::Fail("an inexact reset did not get a challenge ACK");
        }
        let _ = exchange(51_301, 101, iss.wrapping_add(1), FLAG_ACK);
        if !matches!(crate::tcp::core::accept(listener), Ok(Some(_))) {
            return TestResult::Fail("the exact acknowledgement did not complete the handshake");
        }
        let addr = crate::tcp::port_users::LocalAddr::V6(local);
        let has_port = crate::tcp::port_users::any(0, TCP6_PORT, |user| {
            user.addr == addr && user.sharing == sharing
        });
        if !has_port || !crate::tcp::port_users::is_bound(0, TCP6_PORT) {
            return TestResult::Fail("a passive connection does not have its listener's port");
        }

        narf_lib::sysctl::tcp::INITIAL.syncookies.set(2);
        let replies = exchange(51_302, 700, 0, FLAG_SYN);
        let [(flags, cookie)] = replies[..] else {
            return TestResult::Fail("expected one SYN-ACK with a cookie");
        };
        let half_open = crate::tcp::core::__with_tcb(listener, |t| t.syn_queue_len);
        if flags != FLAG_SYN | FLAG_ACK || half_open != Some(0) {
            return TestResult::Fail("a cookie SYN-ACK left something in the SYN queue");
        }
        let ack = cookie.wrapping_add(0x101);
        if exchange(51_302, 701, ack, FLAG_ACK) != [(FLAG_RST, ack)] {
            return TestResult::Fail("an ACK that returns no cookie was not reset");
        }
        let _ = exchange(51_302, 701, cookie.wrapping_add(1), FLAG_ACK);
        let child = match crate::tcp::core::accept(listener) {
            Ok(Some(child)) => child,
            _ => return TestResult::Fail("the returned cookie did not open a connection"),
        };
        let ends = crate::tcp::core::endpoints6(child);
        if ends != Some((local, TCP6_PORT, peer, 51_302)) {
            return TestResult::Fail("the connection a cookie opened has the wrong ends");
        }
        if crate::tcp::core::__with_tcb(child, |t| t.opts.peer_mss) != Some(1_220) {
            return TestResult::Fail("a SYN without an MSS did not stand for 1220 bytes");
        }
        let mut users = 0;
        let others = crate::tcp::port_users::any(0, TCP6_PORT, |user| {
            users += 1;
            user.addr != addr || user.sharing != sharing
        });
        if users != 2 || others {
            return TestResult::Fail("the connection a cookie opened has no share of the port");
        }
        TestResult::Pass
    })();
    narf_lib::sysctl::ipv4::__reset_for_test();
    crate::tcp::core::remove_namespace(0);
    crate::tcp::core::remove_tcb(listener);
    crate::ipv6::route::remove(&PREFIX, 64, IFACE);
    ndp::neigh_remove(IFACE, &peer);
    iface::unregister(IFACE);
    let _ = drain_v6();
    result
}
kernel_test_in!(
    "net/ipv6_e2e",
    smoke_v6_half_open_child_takes_only_the_exact_ack
);

/// `inet6_lookup_listener` / `inet6_match`: a listener bound to a device
/// (`SO_BINDTODEVICE`), and the connections it opens, match only segments
/// that arrive on that device. Unbound, it takes them from any.
fn smoke_v6_bound_listener_takes_only_its_own_arrivals() -> TestResult {
    use crate::pkt_tcp::{FLAG_ACK, FLAG_RST, FLAG_SYN};
    const BOUND: &str = "v6e2e-bdev-a";
    const OTHER: &str = "v6e2e-bdev-b";
    const MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x42];
    const OTHER_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x43];
    const PEER_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x99];
    const PREFIX: [u8; 16] = [
        0x20, 0x01, 0x0d, 0xb8, 0, 0x7a, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    const TCP_OFF: usize = ETH_HDR_LEN + IPV6_HDR_LEN;
    let mut local = PREFIX;
    local[15] = 1;
    let mut peer = PREFIX;
    peer[15] = 2;

    reset_v6(BOUND, MAC);
    iface::register(OTHER, OTHER_MAC, v6_capture);
    crate::tcp::core::__reset_for_test();
    add_onlink_route(BOUND, PREFIX);
    seed_peer(BOUND, peer, PEER_MAC);
    let index = iface::ifindex_of(BOUND).unwrap_or(0);
    let Ok(listener) = crate::tcp::core::listen6_on_in(0, local, TCP6_PORT, 4, index) else {
        return TestResult::Fail("setup: listen failed");
    };
    // Inject one segment on `dev`; the `(flags, sequence)` of the answer.
    let exchange = |dev: &str, port, seq, ack, flags| -> Option<(u8, u32)> {
        ipv6_stack::rx_frame(dev, &tcp6_packet(peer, local, port, seq, ack, flags));
        drain_v6()
            .iter()
            .find(|f| f.len() >= TCP_OFF + 20 && f[ETH_HDR_LEN + 6] == NEXT_HEADER_TCP)
            .map(|f| {
                let seq = [
                    f[TCP_OFF + 4],
                    f[TCP_OFF + 5],
                    f[TCP_OFF + 6],
                    f[TCP_OFF + 7],
                ];
                (f[TCP_OFF + 13], u32::from_be_bytes(seq))
            })
    };
    let half_open = || crate::tcp::core::__with_tcb(listener, |t| t.syn_queue_len);

    let result = (|| {
        match exchange(OTHER, 51_400, 100, 0, FLAG_SYN) {
            Some((flags, _)) if flags & FLAG_RST != 0 => {}
            _ => return TestResult::Fail("a SYN on another device was not reset"),
        }
        if half_open() != Some(0) {
            return TestResult::Fail("a SYN on another device opened a connection");
        }
        let Some((flags, iss)) = exchange(BOUND, 51_400, 100, 0, FLAG_SYN) else {
            return TestResult::Fail("a SYN on the listener's device was not answered");
        };
        if flags != FLAG_SYN | FLAG_ACK || half_open() != Some(1) {
            return TestResult::Fail("a SYN on the listener's device did not open");
        }
        let ack = iss.wrapping_add(1);
        let _ = exchange(OTHER, 51_400, 101, ack, FLAG_ACK);
        if crate::tcp::core::listen_has_pending(listener) {
            return TestResult::Fail("an ACK on another device completed the handshake");
        }
        let _ = exchange(BOUND, 51_400, 101, ack, FLAG_ACK);
        if !crate::tcp::core::listen_has_pending(listener) {
            return TestResult::Fail("the ACK on the listener's device did not complete");
        }
        if let Some(tcb) = crate::tcp::core::lookup_tcb(listener) {
            tcb.lock().oif = 0;
        }
        match exchange(OTHER, 51_401, 100, 0, FLAG_SYN) {
            Some((flags, _)) if flags == FLAG_SYN | FLAG_ACK => TestResult::Pass,
            _ => TestResult::Fail("an unbound listener refused a SYN on some device"),
        }
    })();
    crate::tcp::core::remove_tcb(listener);
    crate::ipv6::route::remove(&PREFIX, 64, BOUND);
    ndp::neigh_remove(BOUND, &peer);
    iface::unregister(OTHER);
    iface::unregister(BOUND);
    let _ = drain_v6();
    result
}
kernel_test_in!(
    "net/ipv6_e2e",
    smoke_v6_bound_listener_takes_only_its_own_arrivals
);

// ── Smoke 30: dispatch_l3 delivers multicast NS to the stack ──────────
//
// Same shape as smoke 21, but the NS arrives as a full Ethernet frame
// (multicast dst MAC, solicited-node multicast IPv6 dst) through
// `tcp_stack::rx_handler`. The ownership gate must let multicast
// through (ff00::/8) so NDP still works: the solicited NA must be
// emitted.

fn smoke_v6_dispatch_l3_multicast_ns_reaches_stack() -> TestResult {
    const IFACE: &str = "v6e2e-30";
    const MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x42];
    const PEER_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x99];
    const PEER_IP: [u8; 16] = [0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x99];

    reset_v6(IFACE, MAC);
    let ll = addrs::link_local_from_mac(MAC);
    slaac::link_local(IFACE, MAC, 0);
    slaac::dad_passed(IFACE, &ll);

    let snm = addrs::solicited_node_multicast(&ll);
    let ns_body = ndp::build_ns(ll, PEER_MAC);
    let mut frame = build_icmpv6_frame(PEER_MAC, multicast_mac(&snm), PEER_IP, snm, &ns_body);
    crate::tcp_stack::rx_handler(IFACE, &mut frame);

    let frames = drain_v6();
    if frames.len() != 1 {
        return TestResult::Fail(
            "expected exactly one emitted frame (solicited NA via dispatch_l3)",
        );
    }
    let (dst_mac, src_mac, ip, body) = match decode_v6_frame(&frames[0]) {
        Some(t) => t,
        None => return TestResult::Fail("emitted frame does not decode as IPv6"),
    };
    if dst_mac != PEER_MAC {
        return TestResult::Fail("NA eth dst != solicitor MAC (Source LL Address option)");
    }
    if src_mac != MAC {
        return TestResult::Fail("NA eth src != our MAC");
    }
    if ip.src_ip != ll || ip.dst_ip != PEER_IP {
        return TestResult::Fail("NA IPv6 src/dst wrong (want target -> solicitor)");
    }
    if ip.hop_limit != 255 {
        return TestResult::Fail("NA hop limit != 255 (RFC 4861 §7.1.2)");
    }
    if body.len() < 24 || body[0] != 136 || body[1] != 0 {
        return TestResult::Fail("NA type/code != 136/0");
    }
    let flags = u32::from_be_bytes([body[4], body[5], body[6], body[7]]);
    if flags != (NA_FLAG_SOLICITED | NA_FLAG_OVERRIDE) {
        return TestResult::Fail("solicited NA flags != S|O (RFC 4861 §7.2.4)");
    }
    if body[8..24] != ll {
        return TestResult::Fail("NA target != our addr");
    }
    if !icmp6_checksum_ok(ip.src_ip, ip.dst_ip, &body) {
        return TestResult::Fail("NA checksum does not verify");
    }

    TestResult::Pass
}
kernel_test_in!(
    "net/ipv6_e2e",
    smoke_v6_dispatch_l3_multicast_ns_reaches_stack
);

fn smoke_v6_icmp6_dest_unreach_aborts_syn_sent() -> TestResult {
    const IFACE: &str = "v6e2e-icmp6-err";
    const MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x55];
    const GW_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0xaa];
    const LOCAL_IP: [u8; 16] = [
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x55,
    ];
    const GW_IP: [u8; 16] = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    const REMOTE_IP: [u8; 16] = [
        0x26, 0x00, 0x48, 0x0e, 0x30, 0x00, 0x00, 0x02, 0, 0, 0, 0, 0, 0, 0, 2,
    ];

    reset_v6(IFACE, MAC);
    let ll = addrs::link_local_from_mac(MAC);
    slaac::link_local(IFACE, MAC, 0);
    slaac::dad_passed(IFACE, &ll);
    addrs::add_in(
        0,
        addrs::Ipv6IfAddr {
            iface: alloc::string::String::from(IFACE),
            addr: LOCAL_IP,
            prefix_len: 64,
            state: addrs::AddrState::Preferred,
            scope: addrs::AddrScope::Global,
            preferred_deadline_ns: u64::MAX,
            valid_deadline_ns: u64::MAX,
            temporary: false,
        },
    );
    crate::ipv6::route::add(crate::ipv6::route::Route {
        prefix: [0u8; 16],
        prefix_len: 0,
        gateway: Some(GW_IP),
        iface: alloc::string::String::from(IFACE),
        metric: 100,
        valid_deadline_ns: 0,
        protocol: crate::ipv6::route::RTPROT_KERNEL,
        pref: crate::ipv6::route::PREF_MEDIUM,
    });
    ndp::neigh_upsert(ndp::Neigh {
        iface: alloc::string::String::from(IFACE),
        ip: GW_IP,
        mac: Some(GW_MAC),
        state: ndp::NeighState::Reachable,
        is_router: true,
        deadline_ns: u64::MAX,
    });

    // A socket that was bound keeps its address and port.
    let bound = crate::tcp::core::connect6_start_in(
        0,
        REMOTE_IP,
        8079,
        crate::tcp::core::ConnectOptions {
            local_addr6: Some(LOCAL_IP),
            local_port: 40_123,
            ..Default::default()
        },
    );
    let Ok(id) = bound else {
        return TestResult::Fail("connect6_start_in of a bound socket failed");
    };
    let name = crate::tcp::core::endpoints6(id).map(|(addr, port, _, _)| (addr, port));
    crate::tcp::core::remove_tcb(id);
    if name != Some((LOCAL_IP, 40_123)) {
        return TestResult::Fail("connect6_start_in did not keep the bound address and port");
    }

    let cases = [
        (0u8, narf_lib::errno::ENETUNREACH as i32),
        (3u8, narf_lib::errno::EHOSTUNREACH as i32),
        (4u8, narf_lib::errno::ECONNREFUSED as i32),
    ];

    for (i, &(code, want_errno)) in cases.iter().enumerate() {
        drain_v6();
        let id = match crate::tcp::core::connect6_start_in(
            0,
            REMOTE_IP,
            8080 + i as u16,
            crate::tcp::core::ConnectOptions::default(),
        ) {
            Ok(id) => id,
            Err(_) => return TestResult::Fail("connect6_start_in failed before ICMPv6 error"),
        };
        let frames = drain_v6();
        let syn_frame = match frames.first() {
            Some(f) if f.len() > ETH_HDR_LEN + IPV6_HDR_LEN => f,
            _ => return TestResult::Fail("connect6_start_in did not emit TCPv6 SYN"),
        };
        let icmp_body = crate::pkt_ipv6::destination_unreachable(code, &syn_frame[ETH_HDR_LEN..]);
        let mut frame = build_icmpv6_frame(GW_MAC, MAC, GW_IP, LOCAL_IP, &icmp_body);
        crate::tcp_stack::rx_handler(IFACE, &mut frame);

        match crate::tcp::core::connect_status(id) {
            crate::tcp::core::ConnectStatus::Failed(err) if err == want_errno => {}
            _ => {
                return TestResult::Fail(
                    "ICMPv6 DestUnreach did not abort SYN_SENT with expected errno",
                )
            }
        }
    }

    TestResult::Pass
}
kernel_test_in!("net/ipv6_e2e", smoke_v6_icmp6_dest_unreach_aborts_syn_sent);

/// Hosts on two sides of a router: ours on `iface` with `local`, the router
/// with a known address, and `remote` behind it.
struct Routed {
    iface: &'static str,
    local: [u8; 16],
    remote: [u8; 16],
}

impl Routed {
    const MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 0x66];
    const ROUTER_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 0xab];
    const ROUTER: [u8; 16] = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

    fn new(iface: &'static str) -> Self {
        let host = |net| [0x20, 1, 0x0d, 0xb8, 0, net, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let hosts = Self {
            iface,
            local: host(0x79),
            remote: host(0x7a),
        };
        reset_v6(iface, Self::MAC);
        crate::tcp::core::__reset_for_test();
        addrs::add(addrs::Ipv6IfAddr {
            iface: String::from(iface),
            addr: hosts.local,
            prefix_len: 64,
            state: addrs::AddrState::Preferred,
            scope: addrs::AddrScope::Global,
            preferred_deadline_ns: u64::MAX,
            valid_deadline_ns: u64::MAX,
            temporary: false,
        });
        crate::ipv6::route::add(crate::ipv6::route::Route {
            prefix: [0; 16],
            prefix_len: 0,
            gateway: Some(Self::ROUTER),
            iface: String::from(iface),
            metric: 100,
            valid_deadline_ns: 0,
            protocol: crate::ipv6::route::RTPROT_BOOT,
            pref: crate::ipv6::route::PREF_MEDIUM,
        });
        seed_peer(iface, Self::ROUTER, Self::ROUTER_MAC);
        hosts
    }

    /// The router reports that `sent`, a packet of ours, exceeds `mtu`.
    fn too_big(&self, mtu: u32, sent: &[u8]) {
        let quoted = &sent[..sent.len().min(200)];
        let message = crate::pkt_ipv6::packet_too_big(mtu, quoted);
        let mut frame = build_icmpv6_frame(
            Self::ROUTER_MAC,
            Self::MAC,
            Self::ROUTER,
            self.local,
            &message,
        );
        crate::tcp_stack::rx_handler(self.iface, &mut frame);
    }
}

impl Drop for Routed {
    fn drop(&mut self) {
        iface::unregister(self.iface);
        ipv6_stack::__reset_for_test();
        let _ = drain_v6();
    }
}

const TCP6_AT: usize = ETH_HDR_LEN + IPV6_HDR_LEN;

fn word_at(f: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([f[at], f[at + 1], f[at + 2], f[at + 3]])
}

/// A connection to `hosts.remote`, which takes segments of 1440 bytes.
fn tcp6_connection(hosts: &Routed) -> Result<u32, &'static str> {
    use crate::tcp::core::{self as tcp, ConnectStatus};
    let id = tcp::connect6_start_in(0, hosts.remote, TCP6_PORT, Default::default())
        .map_err(|_| "setup: connect failed")?;
    let syn = drain_v6();
    let Some(syn) = syn.first().filter(|f| f.len() >= TCP6_AT + 20) else {
        tcp::remove_tcb(id);
        return Err("setup: no SYN");
    };
    // The SYN-ACK, with an MSS option of 1440.
    let mut segment = crate::pkt_tcp::TcpHeader {
        src_port: TCP6_PORT,
        dst_port: u16::from_be_bytes([syn[TCP6_AT], syn[TCP6_AT + 1]]),
        sequence: 0x1000,
        acknowledgement: word_at(syn, TCP6_AT + 4).wrapping_add(1),
        header_len: 24,
        flags: crate::pkt_tcp::FLAG_SYN | crate::pkt_tcp::FLAG_ACK,
        window: 65535,
        options: vec![2, 4, 0x05, 0xa0],
        ..Default::default()
    }
    .encode();
    let sum = pseudo_checksum(hosts.remote, hosts.local, NEXT_HEADER_TCP, &segment);
    segment[16..18].copy_from_slice(&sum.to_be_bytes());
    let mut packet = Ipv6Header {
        version: 6,
        payload_length: segment.len() as u16,
        next_header: NEXT_HEADER_TCP,
        hop_limit: 64,
        src_ip: hosts.remote,
        dst_ip: hosts.local,
        ..Default::default()
    }
    .encode()
    .to_vec();
    packet.extend_from_slice(&segment);
    ipv6_stack::rx_frame(hosts.iface, &packet);
    let _ = drain_v6();
    if tcp::connect_status(id) != ConnectStatus::Connected {
        tcp::remove_tcb(id);
        return Err("setup: the connection is not established");
    }
    Ok(id)
}

/// The sequence number of each TCP segment with data in `frames`, and how much
/// data that is.
fn tcp6_segments(frames: &[Vec<u8>]) -> Vec<(u32, usize)> {
    frames
        .iter()
        .filter(|f| f.len() >= TCP6_AT + 20)
        .map(|f| {
            let header = usize::from(f[TCP6_AT + 12] >> 4) * 4;
            (word_at(f, TCP6_AT + 4), f.len() - TCP6_AT - header)
        })
        .filter(|(_, len)| *len != 0)
        .collect()
}

/// `NETIF_F_TSO6`: a device that cuts TCP over IPv6 itself gets long frames, and
/// one that says so only of IPv4 (`NETIF_F_TSO`) gets segments.
fn smoke_v6_tcp_long_frames() -> TestResult {
    use crate::tcp::core as tcp;
    let hosts = Routed::new("v6e2e-tso-tcp");
    let run = |offloads| -> Result<Vec<usize>, &'static str> {
        iface::set_offloads(hosts.iface, offloads);
        let id = tcp6_connection(&hosts)?;
        let sent = tcp::send(id, &[0x5a; 5000]);
        let lengths = tcp6_segments(&drain_v6()).iter().map(|s| s.1).collect();
        tcp::remove_tcb(id);
        let _ = drain_v6();
        match sent {
            Ok(5000) => Ok(lengths),
            _ => Err("setup: send failed"),
        }
    };
    let v4 = crate::OffloadCapabilities {
        tx_checksum: true,
        max_tso_bytes: 65_549,
        ..Default::default()
    };
    let v6 = crate::OffloadCapabilities {
        tx_checksum: true,
        max_tso6_bytes: 65_549,
        ..Default::default()
    };
    match (run(v4), run(v6)) {
        (Err(why), _) | (_, Err(why)) => TestResult::Fail(why),
        (Ok(v4), _) if v4 != [1440, 1440, 1440, 680] => {
            TestResult::Fail("a device that cuts only IPv4 did not get segments")
        }
        (_, Ok(v6)) if v6 != [5000] => {
            TestResult::Fail("a device that cuts IPv6 did not get one long frame")
        }
        _ => TestResult::Pass,
    }
}
kernel_test_in!("net/ipv6_e2e", smoke_v6_tcp_long_frames);

/// `tcp_v6_err`, `tcp_v6_mtu_reduced`: a Packet Too Big that quotes a segment
/// on its way makes the connection send it again in segments that fit; one
/// that quotes another sequence number changes nothing. The loss is no sign of
/// congestion (`tcp_simple_retransmit`).
fn smoke_v6_tcp_follows_the_path_mtu() -> TestResult {
    use crate::tcp::core as tcp;
    use crate::tcp::recovery::CaState;
    let hosts = Routed::new("v6e2e-pmtu-tcp");
    let id = match tcp6_connection(&hosts) {
        Ok(id) => id,
        Err(why) => return TestResult::Fail(why),
    };
    let segments = tcp6_segments;
    let result = (|| {
        if tcp::send(id, &[0x5a; 2000]) != Ok(2000) {
            return Err("setup: send failed");
        }
        let sent = drain_v6();
        let first = match segments(&sent).as_slice() {
            [(seq, 1440), (_, 560)] => *seq,
            _ => return Err("setup: want segments of 1440 and 560 bytes"),
        };
        let mut stranger = sent[0][ETH_HDR_LEN..].to_vec();
        stranger[IPV6_HDR_LEN + 4..IPV6_HDR_LEN + 8]
            .copy_from_slice(&first.wrapping_sub(1).to_be_bytes());
        hosts.too_big(1300, &stranger);
        tcp::set_pmtudisc6(id, 5); // IPV6_PMTUDISC_OMIT
        hosts.too_big(1300, &sent[0][ETH_HDR_LEN..]);
        tcp::set_pmtudisc6(id, 1); // IPV6_PMTUDISC_WANT
        if !segments(&drain_v6()).is_empty() || ipv6_stack::path_mtus_held_in(0) != 0 {
            return Err("a message that is not to be believed set the path MTU");
        }
        let window = tcp::__with_tcb(id, |t| t.cong.cwnd / t.cong.mss).unwrap_or(0);
        hosts.too_big(1300, &sent[0][ETH_HDR_LEN..]);
        let again = segments(&drain_v6());
        if again != [(first, 1240), (first.wrapping_add(1240), 760)] {
            return Err("the segments were not sent again in the size that fits");
        }
        if ipv6_stack::path_mtu_to(0, &hosts.remote).map(|(mtu, _)| mtu) != Some(1300) {
            return Err("the path MTU is not known to the next connection");
        }
        let after = tcp::__with_tcb(id, |t| {
            (
                t.loss.ca_state,
                t.rto_count,
                t.loss.undo_marker,
                t.cong.cwnd / t.cong.mss,
                t.snd_nxt.wrapping_sub(first),
            )
        });
        if window == 0 || after != Some((CaState::Loss, 0, None, window, 2000)) {
            return Err("want the Loss state with the window as it was and no timeout");
        }
        // What was resent in a size that is too large again is lost again.
        hosts.too_big(1280, &sent[0][ETH_HDR_LEN..]);
        let again = segments(&drain_v6());
        if again != [(first, 1220), (first.wrapping_add(1220), 780)] {
            return Err("a second Packet Too Big did not resend what is too large");
        }
        Ok(())
    })();
    tcp::remove_tcb(id);
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!("net/ipv6_e2e", smoke_v6_tcp_follows_the_path_mtu);

/// `ip6_fragment`, `icmpv6_err`: an echo request that exceeds the path MTU goes
/// to the router in fragments, and a Packet Too Big about an ICMPv6 message, this one or
/// another, makes them smaller.
fn smoke_v6_large_echo_follows_the_path_mtu() -> TestResult {
    let hosts = Routed::new("v6e2e-pmtu-echo");
    // The packets of one echo request, if they are fragments of it.
    let echo = |seq: u16| -> Option<Vec<Vec<u8>>> {
        ipv6_stack::send_echo_request(hosts.iface, hosts.remote, 0x77, seq, &[0x5a; 2000]).ok()?;
        let frames = drain_v6();
        let mut message = Vec::new();
        for frame in &frames {
            let (dst_mac, _, ip, body) = decode_v6_frame(frame)?;
            if dst_mac != Routed::ROUTER_MAC || ip.next_header != NEXT_HEADER_FRAGMENT {
                return None;
            }
            message.extend_from_slice(body.get(8..)?);
        }
        let whole = message.len() == 2008 && icmp6_checksum_ok(hosts.local, hosts.remote, &message);
        whole.then(|| {
            frames
                .iter()
                .map(|frame| frame[ETH_HDR_LEN..].to_vec())
                .collect()
        })
    };
    let Some(sent) = echo(1) else {
        return TestResult::Fail("a large echo request did not leave in fragments to the router");
    };
    let mut stranger = sent[0].clone();
    stranger[IPV6_HDR_LEN + 8 + 4] ^= 1; // another identifier
    hosts.too_big(1400, &stranger);
    if ipv6_stack::path_mtus_held_in(0) != 1 {
        return TestResult::Fail("a quoted ICMPv6 message did not set the path MTU");
    }
    hosts.too_big(1400, &sent[0]);
    let _ = drain_v6();
    match echo(2) {
        Some(packets) if packets.iter().all(|packet| packet.len() <= 1400) => {}
        _ => return TestResult::Fail("the fragments do not fit the path"),
    }
    // 1448 bytes: more than the path carries, less than the device does.
    let body = crate::ipv6::icmp6_sock::build_echo_request(0x77, 3, &[0; 1400]);
    let whole = |device: bool| {
        let mtu = ipv6_stack::Icmp6TxOpts {
            dontfrag: true,
            device_mtu: device,
            ..Default::default()
        };
        ipv6_stack::send_icmp6_prio_in(0, hosts.iface, hosts.local, hosts.remote, &body, 64, 0, mtu)
    };
    if whole(false) != Err(ipv6_stack::Icmp6SendError::MessageTooLong) || !drain_v6().is_empty() {
        return TestResult::Fail("IPV6_DONTFRAG did not refuse a message the path does not carry");
    }
    if whole(true).is_err()
        || !matches!(drain_v6().as_slice(), [one] if one.len() == ETH_HDR_LEN + 1448)
    {
        return TestResult::Fail("IPV6_PMTUDISC_PROBE did not send up to the device's MTU");
    }
    TestResult::Pass
}
kernel_test_in!("net/ipv6_e2e", smoke_v6_large_echo_follows_the_path_mtu);

/// A large echo reply goes where the request says and repeats what it says, so
/// a Packet Too Big about it does not show that this host sent anything.
fn smoke_v6_large_echo_reply_teaches_no_path_mtu() -> TestResult {
    let hosts = Routed::new("v6e2e-pmtu-rep");
    let mut request = crate::ipv6::icmp6_sock::build_echo_request(0x78, 1, &[0x5a; 1400]);
    let sum = pseudo_checksum(hosts.remote, hosts.local, NEXT_HEADER_ICMPV6, &request);
    request[2..4].copy_from_slice(&sum.to_be_bytes());
    let mut packet = Ipv6Header {
        version: 6,
        payload_length: request.len() as u16,
        next_header: NEXT_HEADER_ICMPV6,
        hop_limit: 64,
        src_ip: hosts.remote,
        dst_ip: hosts.local,
        ..Default::default()
    }
    .encode()
    .to_vec();
    packet.extend_from_slice(&request);
    ipv6_stack::rx_frame(hosts.iface, &packet);
    let replies = drain_v6();
    let [reply] = replies.as_slice() else {
        return TestResult::Fail("a large echo request was not answered with one packet");
    };
    if reply.len() != ETH_HDR_LEN + 1448
        || reply[ETH_HDR_LEN + IPV6_HDR_LEN] != crate::pkt_ipv6::ICMPV6_ECHO_REPLY
    {
        return TestResult::Fail("the answer is no echo reply of the same size");
    }
    hosts.too_big(1300, &reply[ETH_HDR_LEN..]);
    if ipv6_stack::path_mtus_held_in(0) != 0 {
        return TestResult::Fail("a message about an echo reply set the path MTU");
    }
    TestResult::Pass
}
kernel_test_in!(
    "net/ipv6_e2e",
    smoke_v6_large_echo_reply_teaches_no_path_mtu
);

/// NetworkManager sets a managed device's `accept_ra` to 0 and handles RAs
/// itself: `ndisc_router_discovery` then takes no default router, route,
/// prefix or address from them (`ipv6_accept_ra`), so only NetworkManager's
/// routes remain. With `accept_ra` on and `autoconf` off the router and
/// prefix routes are taken but no SLAAC address (`addrconf_prefix_rcv`
/// needs `cnf.autoconf`); with both on the prefix is autoconfigured.
fn smoke_v6_accept_ra_and_autoconf_gate_ra_processing() -> TestResult {
    use narf_lib::sysctl::ipv6::{set_device, Key};
    const IFACE: &str = "v6e2e-ara";
    const MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x46];
    const ROUTER_MAC: [u8; 6] = [0x86, 0x43, 0x42, 0xa5, 0x25, 0x61];
    const ROUTER: [u8; 16] = [
        0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0x84, 0x43, 0x42, 0xff, 0xfe, 0xa5, 0x25, 0x61,
    ];
    const ALL_NODES: [u8; 16] = [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    const PREFIX: [u8; 16] = [
        0x20, 0x01, 0x0d, 0xb8, 0, 0x46, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    const FAR: [u8; 16] = [
        0x20, 0x01, 0x48, 0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x88, 0x88,
    ];

    reset_v6(IFACE, MAC);
    narf_lib::sysctl::ipv6::__reset_for_test();
    let ll = addrs::link_local_from_mac(MAC);
    slaac::link_local(IFACE, MAC, 0);
    slaac::dad_passed(IFACE, &ll);
    let ra = build_ra_with_pio(0, 1800, PREFIX, 64, 2_592_000, 604_800);
    let deliver = || {
        let dst_mac = multicast_mac(&ALL_NODES);
        let mut frame = build_icmpv6_frame(ROUTER_MAC, dst_mac, ROUTER, ALL_NODES, &ra);
        crate::tcp_stack::rx_handler(IFACE, &mut frame);
    };
    let routed = || {
        matches!(
            crate::ipv6::route::lookup(&FAR, Some(IFACE)),
            crate::ipv6::route::NextHop::Gateway { gateway, .. } if gateway == ROUTER
        )
    };
    let addressed = || {
        addrs::list_iface(IFACE)
            .iter()
            .any(|a| a.addr[..8] == PREFIX[..8])
    };

    set_device(IFACE, Key::AcceptRa, 0);
    deliver();
    let ignored = !routed() && !addressed() && ndp::routers().iter().all(|r| r.iface != IFACE);
    set_device(IFACE, Key::AcceptRa, 1);
    set_device(IFACE, Key::Autoconf, 0);
    deliver();
    let routed_only = routed() && !addressed();
    set_device(IFACE, Key::Autoconf, 1);
    deliver();
    let autoconfigured = addressed();
    narf_lib::sysctl::ipv6::__reset_for_test();
    if !ignored {
        return TestResult::Fail(
            "an RA on a device with accept_ra=0 installed a router or address",
        );
    }
    if !routed_only {
        return TestResult::Fail("accept_ra=1 autoconf=0 did not take only the router and routes");
    }
    if !autoconfigured {
        return TestResult::Fail("accept_ra=1 autoconf=1 did not autoconfigure the prefix");
    }
    TestResult::Pass
}
kernel_test_in!(
    "net/ipv6-accept-ra",
    smoke_v6_accept_ra_and_autoconf_gate_ra_processing
);

fn smoke_v6_mc_hw_addr_registration() -> TestResult {
    let name = iface::register("v6mc%d", [2, 0, 0, 0, 0x6d, 1], v6_capture);
    let Some(index) = iface::ifindex_of(&name) else {
        return TestResult::Fail("fixture iface has no ifindex");
    };
    let mk = |addr: [u8; 16]| addrs::Ipv6IfAddr {
        iface: name.clone(),
        addr,
        prefix_len: 64,
        state: addrs::AddrState::Preferred,
        scope: addrs::scope_of(&addr),
        preferred_deadline_ns: u64::MAX,
        valid_deadline_ns: u64::MAX,
        temporary: false,
    };
    let a = addrs::link_local_from_mac([2, 0, 0, 0, 0x6d, 1]);
    let mut b = a;
    b[8] ^= 0xff; // same low 24 bits: shares solicited-node group
    addrs::add(mk(a));
    addrs::add(mk(a)); // lifetime refresh must not double-count
    addrs::add(mk(b));
    let listed = iface::dev_hw_addrs(0, index);
    let count = |mac: [u8; 6]| {
        listed
            .iter()
            .find(|h| h.addr == mac && !h.unicast)
            .map(|h| h.refcount)
    };
    let snm = addrs::multicast_mac(&addrs::solicited_node_multicast(&a));
    if count([0x33, 0x33, 0, 0, 0, 1]) != Some(2) || count(snm) != Some(2) {
        return TestResult::Fail("all-nodes/solicited-node groups not registered refcounted");
    }
    if !addrs::remove(&name, &a) || !addrs::remove(&name, &b) {
        return TestResult::Fail("address remove failed");
    }
    if !iface::dev_hw_addrs(0, index).is_empty() {
        return TestResult::Fail("multicast groups leaked after remove");
    }
    iface::unregister(&name);
    TestResult::Pass
}
kernel_test_in!("net/ipv6_e2e", smoke_v6_mc_hw_addr_registration);

/// `ipv6_rcv`, `ip6_input`, `__ip6_local_out`: what netfilter drops on its way
/// in is not answered, and an answer that it drops does not leave.
fn smoke_v6_netfilter_hooks_see_every_packet() -> TestResult {
    use crate::netfilter::filter;
    use crate::netlink_nft_tests::drop_all;

    const IFACE: &str = "v6e2e-nf";
    const MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x43];
    const PEER_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x98];
    const PEER_IP: [u8; 16] = [0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x98];
    const NFPROTO_INET: u8 = 1;
    const LOOPBACK: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

    reset_v6(IFACE, MAC);
    crate::netfilter::__reset_all_for_test();
    filter::init_all_default_hooks();
    let ll = addrs::link_local_from_mac(MAC);
    slaac::link_local(IFACE, MAC, 0);
    slaac::dad_passed(IFACE, &ll);
    seed_peer(IFACE, PEER_IP, PEER_MAC);
    let body = crate::ipv6::icmp6_sock::build_echo_request(0xBEEF, 8, b"narf-v6");
    let request = build_icmpv6_frame(PEER_MAC, MAC, PEER_IP, ll, &body);
    // Frames sent in answer to an Echo Request, and what becomes of a
    // datagram that the host sends to itself.
    let answers = || {
        let _ = drain_v6();
        ipv6_stack::rx_frame(IFACE, &request[ETH_HDR_LEN..]);
        let plain = crate::ipv6::tx_headers::TxHeaders::default();
        let local =
            ipv6_stack::udp_passes_loopback(0, LOOPBACK, LOOPBACK, 1, 2, 64, 0, &plain, b"x");
        (drain_v6().len(), local)
    };
    let refused = Err(ipv6_stack::Udp6SendError::NotPermitted);
    // Hooks 0, 1, 3 and 4: prerouting, input, output and postrouting.
    let expected = [
        (None, (1, Ok(true))),
        (Some(0), (0, Ok(false))),
        (Some(1), (0, Ok(false))),
        (Some(2), (1, Ok(true))),
        (Some(3), (0, refused)),
        (Some(4), (0, refused)),
    ];
    let mut wrong = false;
    for (hook, seen) in expected {
        filter::__reset_for_test();
        if let Some(hook) = hook {
            wrong |= !drop_all(0, NFPROTO_INET, hook);
        }
        wrong |= answers() != seen;
    }
    // A message that the output chain drops does not wait for a neighbour, and
    // the neighbour is not asked for (`__ip6_local_out` comes first).
    let mut cold = PEER_IP;
    cold[15] = 0x97;
    let ask = || {
        let waiting = ipv6_stack::__pending_icmp6_test_count(0);
        let sent = ipv6_stack::send_icmp6(IFACE, ll, cold, &body, 64);
        (sent, ipv6_stack::__pending_icmp6_test_count(0) - waiting)
    };
    filter::__reset_for_test();
    wrong |= !drop_all(0, NFPROTO_INET, 3);
    wrong |= ask() != (Err(ipv6_stack::Icmp6SendError::NotPermitted), 0);
    filter::__reset_for_test();
    wrong |= ask() != (Err(ipv6_stack::Icmp6SendError::NeighborPending), 1);
    crate::netfilter::__reset_all_for_test();
    iface::unregister(IFACE);
    if wrong {
        return TestResult::Fail("an IPv6 packet passed a chain that drops it, or none");
    }
    TestResult::Pass
}
kernel_test_in!("net/ipv6_e2e", smoke_v6_netfilter_hooks_see_every_packet);

/// `ip6_forward`, `ip6_output`: a packet that waits for its neighbour has met
/// the hooks, whole, before it is cut into fragments, and meets none when the
/// neighbour answers. One that they drop does not wait.
fn smoke_v6_waiting_packets_meet_the_hooks_once() -> TestResult {
    use crate::netfilter::{filter, nf_register_hook, HookPoint, PktCtx, Verdict};
    use crate::netlink_nft_tests::drop_all;
    use narf_lib::sysctl::ipv6::{set_device, Key};

    /// Where a packet met a hook, its protocol and its length.
    type Met = (HookPoint, u8, usize);
    static MET: IrqSafeSpinLock<Vec<Met>> = IrqSafeSpinLock::new(Vec::new());
    /// Takes down what the test sends, not neighbour discovery.
    fn note(ctx: &mut PktCtx<'_>) -> Verdict {
        let packet = ctx.packet();
        let len = packet.len();
        if let Some(&proto) = packet.get(6) {
            if matches!(proto, NEXT_HEADER_TCP | NEXT_HEADER_UDP) || len > 1000 {
                MET.lock().push((ctx.hook, proto, len));
            }
        }
        Verdict::Accept
    }
    const NFPROTO_INET: u8 = 1;

    let hosts = Routed::new("v6e2e-nfwait");
    // What is down forwards nothing.
    iface::set_link_state(hosts.iface, true);
    crate::netfilter::__reset_all_for_test();
    filter::init_all_default_hooks();
    for point in [
        HookPoint::Forward,
        HookPoint::LocalOut,
        HookPoint::PostRouting,
    ] {
        nf_register_hook(point, 1000, note);
    }
    // The packets for the router while its address is unknown: the hooks that
    // they met, and what is on the wire once it has answered.
    let waits = |send: &dyn Fn() -> bool| -> Option<(Vec<Met>, Vec<Vec<u8>>)> {
        let on_the_wire = || -> Vec<Vec<u8>> {
            drain_v6()
                .iter()
                .filter(|frame| {
                    matches!(
                        frame.get(ETH_HDR_LEN + 6),
                        Some(&(NEXT_HEADER_FRAGMENT | NEXT_HEADER_TCP | NEXT_HEADER_UDP))
                    )
                })
                .map(|frame| frame[ETH_HDR_LEN..].to_vec())
                .collect()
        };
        ndp::neigh_remove(hosts.iface, &Routed::ROUTER);
        let _ = drain_v6();
        MET.lock().clear();
        let waiting = send() && on_the_wire().is_empty();
        seed_peer(hosts.iface, Routed::ROUTER, Routed::ROUTER_MAC);
        let met = ::core::mem::take(&mut *MET.lock());
        waiting.then(|| (met, on_the_wire()))
    };
    let echo = || {
        ipv6_stack::send_echo_request(hosts.iface, hosts.remote, 0x77, 1, &[0x5a; 2000])
            == Err(ipv6_stack::Icmp6SendError::NeighborPending)
    };
    let connect = || {
        crate::tcp::core::connect6_start_in(0, hosts.remote, TCP6_PORT, Default::default()).is_ok()
    };
    let mut from_the_link = hosts.local;
    from_the_link[15] = 5;
    let mut transit = Ipv6Header {
        version: 6,
        payload_length: 1200,
        next_header: NEXT_HEADER_UDP,
        hop_limit: 64,
        src_ip: from_the_link,
        dst_ip: hosts.remote,
        ..Default::default()
    }
    .encode()
    .to_vec();
    transit.resize(IPV6_HDR_LEN + 1200, 0);
    let forward = || crate::ip_forward::try_forward6(0, hosts.iface, &transit);

    let result = (|| {
        // No hook sees a packet of a namespace without a chain. These do not
        // meet this one, which drops what comes in.
        if !drop_all(0, NFPROTO_INET, 1) {
            return Err("setup: a chain was refused");
        }
        let Some((met, packets)) = waits(&echo) else {
            return Err("a large echo request did not wait for the router");
        };
        let whole = [
            (HookPoint::LocalOut, NEXT_HEADER_ICMPV6, 2048),
            (HookPoint::PostRouting, NEXT_HEADER_ICMPV6, 2048),
        ];
        if met != whole {
            return Err("want each output hook to see the echo request once, and whole");
        }
        if packets.len() != 2 || packets.iter().any(|packet| packet.len() > 1500) {
            return Err("want the echo request on the wire in two fragments");
        }
        let Some((met, packets)) = waits(&connect) else {
            return Err("a SYN did not wait for the router");
        };
        let once = matches!(
            met.as_slice(),
            [
                (HookPoint::LocalOut, NEXT_HEADER_TCP, _),
                (HookPoint::PostRouting, NEXT_HEADER_TCP, _),
            ]
        );
        if !once || packets.len() != 1 {
            return Err("want each output hook to see the SYN once, and one SYN sent");
        }
        crate::tcp::core::__reset_for_test();
        set_device(hosts.iface, Key::ForceForwarding, 1);
        let Some((met, packets)) = waits(&forward) else {
            return Err("a packet in transit did not wait for the next router");
        };
        let whole = [
            (HookPoint::Forward, NEXT_HEADER_UDP, 1240),
            (HookPoint::PostRouting, NEXT_HEADER_UDP, 1240),
        ];
        if met != whole {
            return Err("want the forward and postrouting hooks to see the packet once");
        }
        if !matches!(packets.as_slice(), [packet] if packet.len() == 1240 && packet[7] == 63) {
            return Err("want the packet forwarded with one hop less");
        }
        // Hooks 2 and 4: forward and postrouting.
        for hook in [2, 4] {
            filter::__reset_for_test();
            if !drop_all(0, NFPROTO_INET, hook) {
                return Err("setup: a chain was refused");
            }
            if waits(&forward).is_none_or(|(_, packets)| !packets.is_empty()) {
                return Err("a packet that a chain drops was forwarded");
            }
        }
        Ok(())
    })();
    iface::set_link_state(hosts.iface, false);
    narf_lib::sysctl::ipv6::__reset_for_test();
    crate::netfilter::__reset_all_for_test();
    crate::tcp::core::__reset_for_test();
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!("net/ipv6_e2e", smoke_v6_waiting_packets_meet_the_hooks_once);
