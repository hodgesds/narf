// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/inet_diag.c (inet_diag_dump_icsk,
// inet_sk_diag_fill), net/ipv4/tcp_ipv4.c (get_tcp4_sock).
// Linux kernel credits: see LICENSES.md.

//! What `sock_diag` and `/proc/net/tcp` say of the TCP sockets that the network stack
//! does not know: both ends of the connections within this host, and listeners on an
//! address of `lo` alone.

use super::accept_queue::Entry;
use super::proc_sockets::{tcp_socket, tcp_sockets_behind};
use super::*;
use narf_net::netlink_diag::{
    DiagSocket, DiagTraits, UserTcpPlace, UserTcpSockets, TCP_BOUND_INACTIVE,
};

const ESTABLISHED: u8 = 1;
const SYN_RECV: u8 = 3;
const FIN_WAIT2: u8 = 5;
const CLOSE: u8 = 7;
const CLOSE_WAIT: u8 = 8;
const LISTEN: u8 = 10;

/// The state of the end of a connection within the host that receives from `rx` and
/// sends to `tx`. A FIN is there, and acknowledged, as soon as it is sent.
pub(super) fn state_of(rx: &RingBuf, tx: &RingBuf) -> u8 {
    match (tx.psock.fin(), rx.psock.fin()) {
        (false, false) => ESTABLISHED,
        (true, false) => FIN_WAIT2,
        (false, true) => CLOSE_WAIT,
        // Also TIME_WAIT, in which there is no socket.
        (true, true) => CLOSE,
    }
}

/// An IPv4 address where `inet_diag_sockid` has it.
fn widen(addr: u32) -> [u8; 16] {
    let mut wide = [0; 16];
    wide[..4].copy_from_slice(&addr.to_be_bytes());
    wide
}

/// The socket as a listing has it, `None` for one that the stack lists, one that is only
/// bound and one that is over.
pub(super) fn listed(socket: &SocketFile) -> Option<DiagSocket> {
    let mut entry = Entry::Socket;
    let (local, remote, state, rx_queue, tx_queue) = match &*socket.state.lock() {
        SocketState::InetListener {
            addr,
            port,
            listening: true,
            listen_id: None,
            pending,
            backlog,
        } => (
            (widen(*addr), *port),
            ([0; 16], 0),
            LISTEN,
            pending.len() as u32,
            *backlog,
        ),
        SocketState::Inet6Listener {
            addr,
            port,
            listening: true,
            listen_id: None,
            pending,
            backlog,
        } => (
            (*addr, *port),
            ([0; 16], 0),
            LISTEN,
            pending.len() as u32,
            *backlog,
        ),
        // What is written is with the receiver at once: nothing waits here.
        SocketState::InetConnected {
            local_addr,
            local_port,
            peer_addr,
            peer_port,
            rx,
            tx,
        } => {
            entry = rx.reader_entry();
            (
                (widen(*local_addr), *local_port),
                (widen(*peer_addr), *peer_port),
                state_of(rx, tx),
                rx.len() as u32,
                0,
            )
        }
        SocketState::Inet6Connected {
            local_addr,
            local_port,
            peer_addr,
            peer_port,
            rx,
            tx,
        } => {
            entry = rx.reader_entry();
            (
                (*local_addr, *local_port),
                (*peer_addr, *peer_port),
                state_of(rx, tx),
                rx.len() as u32,
                0,
            )
        }
        _ => return None,
    };
    if state == CLOSE {
        return None;
    }
    let mut row = row_of(socket, state, local);
    (row.remote_addr, row.remote_port) = remote;
    match entry {
        Entry::Socket => (row.rx_queue, row.tx_queue) = (rx_queue, tx_queue),
        Entry::Request(request) => {
            row.state = SYN_RECV;
            row.request = Some(request);
        }
        Entry::None => return None,
    }
    Some(row)
}

/// A socket that is bound and neither listens nor has a connection, which a request asks for
/// by a state of its own.
fn bound_only(socket: &SocketFile) -> Option<DiagSocket> {
    let local = match &*socket.state.lock() {
        SocketState::InetListener {
            addr,
            port,
            listening: false,
            ..
        } => (widen(*addr), *port),
        SocketState::Inet6Listener {
            addr,
            port,
            listening: false,
            ..
        } => (*addr, *port),
        _ => return None,
    };
    (local.1 != 0).then(|| row_of(socket, TCP_BOUND_INACTIVE, local))
}

/// The socket in `state` with the address and the port `local`, without a peer and with
/// empty queues.
fn row_of(socket: &SocketFile, state: u8, local: ([u8; 16], u16)) -> DiagSocket {
    let port_named = socket.tcp_named_port();
    let options = socket.options.lock();
    DiagSocket {
        state,
        local_addr: local.0,
        local_port: local.1,
        remote_addr: [0; 16],
        remote_port: 0,
        tx_queue: 0,
        rx_queue: 0,
        uid: socket.sk_uid(),
        // `sock_i_ino`: nobody has a descriptor for it before accept(2).
        inode: match socket.pending_accept.load(Ordering::Acquire) {
            true => 0,
            false => socket.inode.ino,
        },
        v6only: options.ipv6_v6only,
        ifindex: options.bindtodevice_index,
        request: None,
        traits: DiagTraits {
            port_named,
            mark: options.ext.mark,
            accept_queue: 0,
        },
    }
}

/// [`narf_net::netlink_diag::UserSockets::tcp`].
pub(super) fn sockets_from(net_ns_id: u64, family: u8, from: UserTcpPlace) -> UserTcpSockets {
    tcp_sockets_behind(u16::from(family), from)
        .into_iter()
        .map(|(place, socket)| {
            let ours = socket.filter(|socket| socket.net_ns_id() == net_ns_id);
            let row = ours.and_then(|socket| listed(&socket).or_else(|| bound_only(&socket)));
            (place, row)
        })
        .collect()
}

/// [`narf_net::netlink_diag::UserSockets::tcp_traits`].
pub(super) fn traits(family: u8, inode: u64) -> DiagTraits {
    let Some(socket) = tcp_socket(u16::from(family), inode) else {
        return DiagTraits::default();
    };
    let accept_queue = match &*socket.state.lock() {
        SocketState::InetListener { pending, .. } | SocketState::Inet6Listener { pending, .. } => {
            pending.len() as u32
        }
        _ => 0,
    };
    DiagTraits {
        port_named: socket.tcp_named_port(),
        mark: socket.options.lock().ext.mark,
        accept_queue,
    }
}

/// How many connections from within this host wait for accept(2) at the socket of the
/// address family `family` with the inode `inode`, a listener that the stack knows.
pub fn waiting_within_host(family: u16, inode: u64) -> u32 {
    traits(family as u8, inode).accept_queue
}
