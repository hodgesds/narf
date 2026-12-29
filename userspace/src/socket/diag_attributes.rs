// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/inet_diag.c (inet_diag_msg_attrs_fill, inet_sk_diag_fill),
// net/core/sock_diag.c (sock_diag_save_cookie).
// Linux kernel credits: see LICENSES.md.

//! What `sock_diag` says of an AF_INET or AF_INET6 socket beside its addresses and queues:
//! its cookie, and as attributes its options, its cgroup, its memory, `TCP_INFO` and the
//! name of its congestion control.

use narf_net::netlink_diag::{put_attribute, Description, DiagQuestion};

use super::proc_sockets::inet_socket;
use super::sockopt::SO_MEMINFO;
use super::*;

const INET_DIAG_MEMINFO: u16 = 1;
const INET_DIAG_INFO: u16 = 2;
const INET_DIAG_VEGASINFO: u16 = 3;
const INET_DIAG_CONG: u16 = 4;
const INET_DIAG_TOS: u16 = 5;
const INET_DIAG_TCLASS: u16 = 6;
const INET_DIAG_SKMEMINFO: u16 = 7;
const INET_DIAG_SHUTDOWN: u16 = 8;
const INET_DIAG_SKV6ONLY: u16 = 11;
const INET_DIAG_MARK: u16 = 15;
const INET_DIAG_BBRINFO: u16 = 16;
const INET_DIAG_CLASS_ID: u16 = 17;
const INET_DIAG_CGROUP_ID: u16 = 21;
const INET_DIAG_SOCKOPT: u16 = 22;

const FIN_WAIT1: u8 = 4;
const FIN_WAIT2: u8 = 5;
const CLOSE: u8 = 7;
const CLOSE_WAIT: u8 = 8;
const LAST_ACK: u8 = 9;
const LISTEN: u8 = 10;
const CLOSING: u8 = 11;

/// `sk_shutdown`: what shutdown(2) closed, and what the FINs of a connection did.
fn shut_down(socket: &SocketFile, state: u8) -> u8 {
    let (receive, send) = (RCV_SHUTDOWN as u8, SEND_SHUTDOWN as u8);
    let by_fin = match state {
        FIN_WAIT1 | FIN_WAIT2 => send,
        CLOSE_WAIT => receive,
        CLOSING | LAST_ACK => receive | send,
        _ => 0,
    };
    socket.sk_shutdown() | by_fin
}

/// `struct inet_diag_sockopt`, a bit for each option.
fn flags(options: &SockOptions, tcp: bool) -> [u8; 2] {
    let ext = &options.ext;
    let bits = [
        ext.ip_recverr,
        // `is_icsk`.
        tcp,
        options.ip_freebind,
        ext.ip_hdrincl,
        ext.ip_mc_loop,
        ext.ip_transparent,
        ext.ip_mc_all,
        ext.ip_nodefrag,
        ext.ip_bind_address_no_port,
        ext.ip_recverr_rfc4884,
    ];
    let set = bits.iter().enumerate().filter(|(_, set)| **set);
    set.fold(0u16, |all, (at, _)| all | (1 << at)).to_le_bytes()
}

/// [`narf_net::netlink_diag::UserSockets::describe`].
pub(super) fn describe(question: &DiagQuestion) -> Option<Description> {
    let family = u16::from(question.family);
    let tcp = u32::from(question.protocol) == IPPROTO_TCP;
    let socket = match tcp {
        true => inet_socket(family, SOCK_STREAM, IPPROTO_TCP, question.inode),
        false => inet_socket(family, SOCK_DGRAM, IPPROTO_UDP, question.inode),
    }?;
    let state = question.state;
    let asks = |kind: u16| question.ext & (1 << (kind - 1)) != 0;
    let mut attributes = Vec::new();
    let mut put = |kind: u16, data: &[u8]| put_attribute(&mut attributes, kind, data);

    // `inet_diag_msg_attrs_fill`.
    put(INET_DIAG_SHUTDOWN, &[shut_down(&socket, state)]);
    let congestion_control = {
        let options = socket.options.lock();
        if asks(INET_DIAG_TOS) {
            put(INET_DIAG_TOS, &[options.ip_tos as u8]);
        }
        if family == AF_INET6 {
            if asks(INET_DIAG_TCLASS) {
                put(INET_DIAG_TCLASS, &[options.ext.ipv6_tclass as u8]);
            }
            if matches!(state, LISTEN | CLOSE) {
                put(INET_DIAG_SKV6ONLY, &[u8::from(options.ipv6_v6only)]);
            }
        }
        if question.net_admin {
            put(INET_DIAG_MARK, &options.ext.mark.to_ne_bytes());
        }
        if asks(INET_DIAG_TCLASS) {
            put(INET_DIAG_CLASS_ID, &options.ext.priority.to_ne_bytes());
        }
        if cfg!(feature = "cgroup") {
            put(INET_DIAG_CGROUP_ID, &socket.cgroup_id().to_ne_bytes());
        }
        put(INET_DIAG_SOCKOPT, &flags(&options, tcp));
        let mut name = Vec::from(options.tcp_congestion.as_bytes());
        name.push(0);
        name
    };

    // `inet_sk_diag_fill`. The queues of a listener hold connections.
    let (received, sent) = match state {
        LISTEN => (0, 0),
        _ => (question.rx_queue, question.tx_queue),
    };
    if asks(INET_DIAG_MEMINFO) {
        // `idiag_rmem`, `idiag_wmem`, `idiag_fmem` and `idiag_tmem`.
        let words = [received, sent, 0, sent];
        put(INET_DIAG_MEMINFO, &words.map(u32::to_ne_bytes).concat());
    }
    if asks(INET_DIAG_SKMEMINFO) {
        const RMEM_ALLOC: usize = 0;
        const WMEM_QUEUED: usize = 5;
        let mut memory = [0u8; 36];
        let _ = socket.handle_getsockopt(SOL_SOCKET, SO_MEMINFO, &mut memory);
        for (at, queued) in [(RMEM_ALLOC, received), (WMEM_QUEUED, sent)] {
            memory[at * 4..at * 4 + 4].copy_from_slice(&queued.to_ne_bytes());
        }
        put(INET_DIAG_SKMEMINFO, &memory);
    }
    if tcp && asks(INET_DIAG_INFO) {
        let mut info = [0u8; 512];
        let said = socket.handle_getsockopt(IPPROTO_TCP, TCP_INFO, &mut info);
        if let SocketOpResult::OptValue { n } = said {
            put(INET_DIAG_INFO, &info[..n]);
        }
    }
    if tcp && asks(INET_DIAG_CONG) {
        put(INET_DIAG_CONG, &congestion_control);
    }
    // `bbr_get_info`. A request has no bit for BBR's own attribute.
    if tcp && asks(INET_DIAG_VEGASINFO) && (1..=FIN_WAIT2).contains(&state) {
        let id = socket.kernel_tcb_id();
        let within = || socket.end_within_host()?.congestion_control_info();
        let info = id.and_then(narf_net::tcp::dst::congestion_control_info);
        if let Some(info) = info.or_else(within) {
            put(INET_DIAG_BBRINFO, &info.map(u32::to_ne_bytes).concat());
        }
    }
    Some(Description {
        cookie: socket.sock_cookie(),
        attributes,
    })
}
