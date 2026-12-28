// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Software GRO on the receive path (`napi_gro_receive` →
//! `dev_gro_receive`, net/core/gro.c), ahead of RPS
//! (`netif_receive_skb_internal`, net/core/dev.c) and of the receive core
//! (`__netif_receive_skb_core`): the AF_PACKET `ptype_all` taps and the
//! backlogs see the merged frame, as on Linux.
//!
//! Expected values are Linux's: one merged frame for a run of contiguous
//! segments, reported to a packet socket with `TP_STATUS_GSO_TCP |
//! TP_STATUS_CSUMNOTREADY` (`packet_recvmsg` on a `CHECKSUM_PARTIAL` GSO
//! skb); every segment on its own with GRO off (`netif_elide_gro`); one
//! backlog entry per merged frame with RPS on.

#![allow(dead_code)]

extern crate alloc;

use alloc::sync::Arc;
use narf_lib::tcb_arena::{TcbArc};
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::iface;
use crate::pkt::{set_ipv4_checksum, ETH_HDR_LEN, IPV4_HDR_LEN, IP_PROTO_TCP};
use crate::pkt_tcp::{ipv4_pseudo_checksum, FLAG_ACK, TCP_HDR_MIN};
use crate::raw_sock::{PacketSock, ETH_P_ALL, SOCK_RAW};

const IFACE: &str = "grotest0";
const MAC: [u8; 6] = [0x02, 0, 0, 0, 0x7d, 0x01];
const PEER_MAC: [u8; 6] = [0x02, 0, 0, 0, 0x7d, 0x02];
const LOCAL_IP: [u8; 4] = [10, 0, 126, 1];
const PEER_IP: [u8; 4] = [10, 0, 126, 2];

fn discard(_: &[u8], _: crate::TxMeta) -> Result<(), ()> {
    Ok(())
}

/// `IFACE` up with software GRO as `gro`; this CPU's GRO node empty.
fn setup(gro: bool) -> i32 {
    crate::tcp_stack::gro_flush();
    crate::bypass::__reset_for_test();
    iface::register(IFACE, MAC, discard);
    iface::set_link_state(IFACE, true);
    let _ = iface::set_software_gro(IFACE, gro);
    iface::ifindex_of(IFACE).map_or(0, |i| i as i32)
}

fn teardown() {
    crate::tcp_stack::gro_flush();
    let _ = iface::set_software_gro(IFACE, false);
    iface::set_link_state(IFACE, false);
}

/// An ACK data segment from the peer to this host, `payload` bytes of `b`.
fn seg(seq: u32, b: u8, payload: usize) -> Vec<u8> {
    let tcp_off = ETH_HDR_LEN + IPV4_HDR_LEN;
    let mut f = alloc::vec![0u8; tcp_off + TCP_HDR_MIN + payload];
    f[..6].copy_from_slice(&MAC);
    f[6..12].copy_from_slice(&PEER_MAC);
    f[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    f[ETH_HDR_LEN] = 0x45;
    let ip_total = (IPV4_HDR_LEN + TCP_HDR_MIN + payload) as u16;
    f[ETH_HDR_LEN + 2..ETH_HDR_LEN + 4].copy_from_slice(&ip_total.to_be_bytes());
    f[ETH_HDR_LEN + 8] = 64;
    f[ETH_HDR_LEN + 9] = IP_PROTO_TCP;
    f[ETH_HDR_LEN + 12..ETH_HDR_LEN + 16].copy_from_slice(&PEER_IP);
    f[ETH_HDR_LEN + 16..ETH_HDR_LEN + 20].copy_from_slice(&LOCAL_IP);
    set_ipv4_checksum(&mut f[ETH_HDR_LEN..ETH_HDR_LEN + IPV4_HDR_LEN]);
    f[tcp_off..tcp_off + 2].copy_from_slice(&40100u16.to_be_bytes());
    f[tcp_off + 2..tcp_off + 4].copy_from_slice(&24140u16.to_be_bytes());
    f[tcp_off + 4..tcp_off + 8].copy_from_slice(&seq.to_be_bytes());
    f[tcp_off + 12] = (TCP_HDR_MIN as u8 / 4) << 4;
    f[tcp_off + 13] = FLAG_ACK;
    f[tcp_off + 14..tcp_off + 16].copy_from_slice(&8192u16.to_be_bytes());
    f[tcp_off + TCP_HDR_MIN..].fill(b);
    let cs = ipv4_pseudo_checksum(PEER_IP, LOCAL_IP, &f[tcp_off..]);
    f[tcp_off + 16..tcp_off + 18].copy_from_slice(&cs.to_be_bytes());
    f
}

/// The driver's receive entry for one frame (`napi_gro_receive` with the
/// skb fields), without the installed handler so test order cannot matter.
fn rx(frame: &[u8]) {
    let mut f = frame.to_vec();
    crate::tcp_stack::rx_handler_meta(
        None,
        IFACE,
        &mut f,
        &crate::RxMeta::default(),
        Some(0),
        false,
    );
}

/// Two full segments and a short one: GRO merges all three and the short
/// one ends the batch (`tcp_gro_receive`: `flush = len < mss`).
fn burst() {
    rx(&seg(1000, 1, 100));
    rx(&seg(1100, 2, 100));
    rx(&seg(1200, 3, 50));
    crate::tcp_stack::gro_flush();
}

fn tap(ifindex: i32) -> TcbArc<PacketSock> {
    let s = PacketSock::create(0, SOCK_RAW, ETH_P_ALL.to_be(), 1 << 20);
    let _ = s.bind(None, ifindex, ETH_P_ALL.to_be());
    s
}

/// `__netif_receive_skb_core`'s `ptype_all` walk runs for what
/// `napi_gro_receive` released: an `ETH_P_ALL` socket on a GRO device sees
/// one merged frame, `TP_STATUS_GSO_TCP | TP_STATUS_CSUMNOTREADY` rather
/// than `TP_STATUS_CSUM_VALID` (`packet_recvmsg`), and with GRO off it sees
/// every segment as sent.
fn smoke_gro_taps_see_the_merged_frame() -> TestResult {
    let ifindex = setup(true);
    let s = tap(ifindex);
    burst();
    let mut got = Vec::new();
    while let Ok(r) = s.recv(false) {
        got.push(r);
    }
    let merged_len = ETH_HDR_LEN + IPV4_HDR_LEN + TCP_HDR_MIN + 250;
    let r = if got.len() != 1 {
        TestResult::Fail("the tap did not see exactly one merged frame")
    } else if got[0].data.len() != merged_len {
        TestResult::Fail("the tapped frame is not the merged segment")
    } else if !got[0].gso_tcp || got[0].csum_valid {
        TestResult::Fail("a merged frame was not reported as GSO TCP / CHECKSUM_PARTIAL")
    } else {
        let _ = iface::set_software_gro(IFACE, false);
        burst();
        let mut n = 0;
        let mut any_gso = false;
        while let Ok(r) = s.recv(false) {
            n += 1;
            any_gso |= r.gso_tcp;
        }
        if n != 3 || any_gso {
            TestResult::Fail("with GRO off the tap did not see every segment")
        } else {
            TestResult::Pass
        }
    };
    s.release();
    teardown();
    r
}
kernel_test_in!("net/gro", smoke_gro_taps_see_the_merged_frame);

/// `netif_receive_skb_list_internal` steers what GRO released: with an
/// `rps_cpus` map, the three segments wait in the backlog as one merged
/// frame (Linux merges on the receiving CPU, then `get_rps_cpu`).
fn smoke_gro_runs_before_rps_steering() -> TestResult {
    setup(true);
    crate::rps::__reset_for_test();
    crate::rps::__set_inline_for_test(true);
    let me = narf_lib::percpu::current_cpu();
    let uid = iface::uid_of(IFACE).unwrap_or(iface::DevUid::NONE);
    let r = if crate::rps::store_rps_map(uid, 0, &alloc::format!("{:x}", 1u64 << me)).is_err() {
        TestResult::Fail("could not install an rps_cpus map")
    } else {
        burst();
        if crate::rps::__backlog_len(me) != 1 {
            TestResult::Fail("the backlog did not hold exactly one merged frame")
        } else {
            TestResult::Pass
        }
    };
    crate::rps::__reset_for_test();
    let _ = crate::rps::__drain_backlogs_for_test();
    crate::rps::__set_inline_for_test(false);
    teardown();
    r
}
kernel_test_in!("net/gro", smoke_gro_runs_before_rps_steering);
