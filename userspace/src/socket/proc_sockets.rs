// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Live Unix, loopback TCP, raw IP and ping sockets for Linux procfs sequence files.

use super::{
    tcp_diag, SocketFile, SocketState, UnixAddr, AF_INET, AF_INET6, AF_UNIX, IPPROTO_ICMP,
    IPPROTO_ICMPV6, IPPROTO_TCP, SOCK_DGRAM, SOCK_RAW, SOCK_STREAM,
};
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::ops::Bound;
use core::sync::atomic::Ordering;
use narf_filesystem::procfs::net::{Tcb6Snapshot, TcbSnapshot, TcpRow};
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::{TcbArc, TcbWeak};
use narf_net::netlink_diag::{DiagSocket, UserTcpPlace};

// Address family, socket type, IP protocol, inode.
type SocketKey = (u16, u32, u32, u64);

static SOCKETS: IrqSafeSpinLock<BTreeMap<SocketKey, TcbWeak<SocketFile>>> =
    IrqSafeSpinLock::new(BTreeMap::new());

pub(super) fn tracked(domain: u16, kind: u32, protocol: u32) -> bool {
    let inet = matches!(domain, AF_INET | AF_INET6);
    let ping = kind == SOCK_DGRAM && matches!(protocol, IPPROTO_ICMP | IPPROTO_ICMPV6);
    domain == AF_UNIX || inet && (ping || matches!(kind, SOCK_RAW | SOCK_STREAM))
}

pub(super) fn track(socket: &TcbArc<SocketFile>) {
    SOCKETS.lock().insert(
        (
            socket.domain,
            socket.kind,
            socket.protocol,
            socket.inode.ino,
        ),
        TcbArc::downgrade(socket),
    );
}

pub(super) fn forget(socket: &SocketFile) {
    SOCKETS.lock().remove(&(
        socket.domain,
        socket.kind,
        socket.protocol,
        socket.inode.ino,
    ));
}

pub(crate) fn current_net_ns_id() -> u64 {
    #[cfg(feature = "container")]
    if let Some(ns) = crate::namespaces::current_net_ns(crate::handlers::current_task_id()) {
        return ns.id();
    }
    0
}

pub(super) fn sockets_in(
    domain: u16,
    namespace: u64,
    kind: Option<u32>,
    protocol: Option<u32>,
) -> impl Iterator<Item = TcbArc<SocketFile>> {
    // The last reference can run SocketFile::drop. Release the index lock
    // before upgrading weak references, inspecting socket state or dropping them.
    let first = (domain, kind.unwrap_or(0), protocol.unwrap_or(0), 0);
    let last = (
        domain,
        kind.unwrap_or(u32::MAX),
        protocol.unwrap_or(u32::MAX),
        u64::MAX,
    );
    let sockets = narf_lib::sync::snapshot_pre_reserved(
        || SOCKETS.lock(),
        |sockets| sockets.range(first..=last).count(),
        |sockets, listed| {
            let of_them = sockets.range(first..=last);
            listed.extend(of_them.map(|(_, socket)| socket.clone()));
        },
    );
    sockets
        .into_iter()
        .filter_map(|socket| socket.upgrade())
        .filter(move |socket| socket.net_ns_id() == namespace)
}

pub(super) fn raw_sockets_in(
    namespace: u64,
    protocol: u32,
) -> impl Iterator<Item = TcbArc<SocketFile>> {
    sockets_in(AF_INET, namespace, Some(SOCK_RAW), Some(protocol))
}

/// [`raw_sockets_in`] for AF_INET6.
pub(super) fn raw6_sockets_in(
    namespace: u64,
    protocol: u32,
) -> impl Iterator<Item = TcbArc<SocketFile>> {
    sockets_in(AF_INET6, namespace, Some(SOCK_RAW), Some(protocol))
}

/// A few of the TCP sockets of the address family `family` behind `from`, by protocol
/// and inode, each with the place behind it, and none when there are no more. One that
/// is being closed is there without what it is.
pub(super) fn tcp_sockets_behind(
    family: u16,
    from: UserTcpPlace,
) -> Vec<(UserTcpPlace, Option<TcbArc<SocketFile>>)> {
    const AT_ONCE: usize = 32;
    let first = (family, SOCK_STREAM, from.protocol, from.inode);
    let last = (family, SOCK_STREAM, u32::MAX, u64::MAX);
    let behind = (Bound::Excluded(first), Bound::Included(last));
    // As in `sockets_in`, no reference is let go of under the lock.
    let sockets: Vec<_> = SOCKETS
        .lock()
        .range(behind)
        .take(AT_ONCE)
        .map(|(key, socket)| (*key, socket.clone()))
        .collect();
    let of = |((_, _, protocol, inode), socket): (SocketKey, TcbWeak<SocketFile>)| {
        (UserTcpPlace { protocol, inode }, socket.upgrade())
    };
    sockets.into_iter().map(of).collect()
}

/// The socket of the address family `family` and the kind `kind` with the inode `inode`,
/// for which `protocol` is the default.
pub(super) fn inet_socket(
    family: u16,
    kind: u32,
    protocol: u32,
    inode: u64,
) -> Option<TcbArc<SocketFile>> {
    // As socket(2) had the protocol.
    let weak = [0, protocol].into_iter().find_map(|protocol| {
        let key = (family, kind, protocol, inode);
        SOCKETS.lock().get(&key).cloned()
    });
    weak?.upgrade()
}

/// The TCP socket of the address family `family` with the inode `inode`.
pub(super) fn tcp_socket(family: u16, inode: u64) -> Option<TcbArc<SocketFile>> {
    inet_socket(family, SOCK_STREAM, IPPROTO_TCP, inode)
}

/// The row of a TCP socket that the network stack does not know, with addresses as `addr`
/// has them.
fn tcp_row<A>(socket: &DiagSocket, addr: impl Fn([u8; 16]) -> A) -> TcbSnapshot<A> {
    let row = TcbSnapshot {
        row: TcpRow::Socket,
        local_addr: addr(socket.local_addr),
        local_port: socket.local_port,
        remote_addr: addr(socket.remote_addr),
        remote_port: socket.remote_port,
        state_code: socket.state,
        // What is written is with the receiver at once: there are no
        // unacknowledged segments and no timers.
        tx_queue: 0,
        rx_queue: socket.rx_queue,
        retrnsmt: 0,
        timer_active: 0,
        timer_expires: 0,
        probes_out: 0,
        rto: 0,
        ack_timeout: 0,
        ack_mode: 0,
        snd_cwnd: 0,
        snd_ssthresh: 0,
        uid: socket.uid,
        timeout: 0,
        inode: socket.inode,
    };
    match socket.request {
        // `get_openreq4`.
        Some(request) => TcbSnapshot {
            row: TcpRow::Request,
            retrnsmt: request.timeouts,
            timer_active: 1,
            // `jiffies_delta_to_clock_t`.
            timer_expires: request.expires_ms / 10,
            ..row
        },
        None => row,
    }
}

/// The TCP sockets of `namespace` that the network stack does not know: both ends of the
/// connections within this host, and listeners that only this host reaches. A socket
/// that is only bound is in no TCP hash table and in no listing either.
pub fn tcp4_loopback_snapshot_in(namespace: u64) -> Vec<TcbSnapshot> {
    let narrow = |addr: [u8; 16]| [addr[0], addr[1], addr[2], addr[3]];
    sockets_in(AF_INET, namespace, Some(SOCK_STREAM), None)
        .filter_map(|socket| tcp_diag::listed(&socket))
        .map(|socket| tcp_row(&socket, narrow))
        .collect()
}

/// How many ends of connections within the host are in ESTABLISHED or CLOSE-WAIT in a
/// namespace, for `CurrEstab` in `/proc/net/snmp`.
pub fn tcp_established_within_host(namespace: u64) -> usize {
    [AF_INET, AF_INET6]
        .into_iter()
        .flat_map(|family| sockets_in(family, namespace, Some(SOCK_STREAM), None))
        .inspect(|socket| {
            if let Some((_, tx)) = socket.loopback_rings() {
                if let Some(end) = &tx.writer {
                    end.run_timers();
                }
            }
        })
        .filter_map(|socket| tcp_diag::listed(&socket))
        .filter(|row| tcp_diag::is_open(row.state))
        .count()
}

/// IPv6 counterpart of [`tcp4_loopback_snapshot_in`].
pub fn tcp6_loopback_snapshot_in(namespace: u64) -> Vec<Tcb6Snapshot> {
    sockets_in(AF_INET6, namespace, Some(SOCK_STREAM), None)
        .filter_map(|socket| tcp_diag::listed(&socket))
        .map(|socket| tcp_row(&socket, |addr| addr))
        .collect()
}

pub fn raw4_snapshot_in(namespace: u64) -> Vec<narf_filesystem::procfs::net::RawSocketSnapshot> {
    sockets_in(AF_INET, namespace, Some(SOCK_RAW), None)
        .filter_map(|socket| {
            let state = socket.state.lock();
            let SocketState::InetRaw {
                ref protocol,
                local_addr,
                peer,
                rx_bytes,
                ..
            } = &*state
            else {
                return None;
            };
            Some(narf_filesystem::procfs::net::RawSocketSnapshot {
                rx_queue: *rx_bytes as u32,
                drops: socket.drops(),
                local_addr: local_addr.to_be_bytes(),
                protocol: *protocol as u8,
                remote_addr: peer.map_or([0; 4], |(addr, _)| addr.to_be_bytes()),
                state_code: if peer.is_some() { 1 } else { 7 },
                uid: socket.sk_uid(),
                inode: socket.inode.ino,
            })
        })
        .collect()
}

pub fn raw6_snapshot_in(namespace: u64) -> Vec<narf_filesystem::procfs::net::Raw6SocketSnapshot> {
    sockets_in(AF_INET6, namespace, Some(SOCK_RAW), None)
        .filter_map(|socket| {
            let state = socket.state.lock();
            let SocketState::Inet6Raw {
                ref protocol,
                ref local_addr,
                peer,
                rx_bytes,
                icmp6_sock_id,
                ..
            } = &*state
            else {
                return None;
            };
            let (queued, dropped) =
                icmp6_sock_id.map_or((0, 0), narf_net::ipv6::icmp6_sock::queued_and_drops);
            Some(narf_filesystem::procfs::net::Raw6SocketSnapshot {
                rx_queue: (*rx_bytes + queued) as u32,
                drops: socket.drops().wrapping_add(dropped),
                local_addr: *local_addr,
                protocol: *protocol as u8,
                remote_addr: peer.map_or([0; 16], |(addr, _)| addr),
                state_code: if peer.is_some() { 1 } else { 7 },
                uid: socket.sk_uid(),
                inode: socket.inode.ino,
            })
        })
        .collect()
}

pub(crate) fn render_unix(namespace: u64) -> Vec<u8> {
    let mut out = b"Num       RefCount Protocol Flags    Type St Inode Path\n".to_vec();
    for socket in sockets_in(AF_UNIX, namespace, None, None) {
        let (flags, state, addr, inode) = {
            let state = socket.state.lock();
            let inode = socket.inode.ino;
            match &*state {
                SocketState::UnixListener { addr, .. } => (0x10000, 1, Some(addr.clone()), inode),
                SocketState::UnixBound { addr } => (0, 1, Some(addr.clone()), inode),
                SocketState::UnixConnected { local_addr, .. } => {
                    if socket.pending_accept.load(Ordering::Acquire) {
                        (0, 2, local_addr.clone(), 0)
                    } else {
                        (0, 3, local_addr.clone(), inode)
                    }
                }
                SocketState::UnixDgram { addr, .. } => {
                    let connected = socket.unix_dgram_established.load(Ordering::Acquire);
                    (0, if connected { 3 } else { 1 }, addr.clone(), inode)
                }
                SocketState::UnixListenerClosed => continue,
                _ => (0, 1, None, inode),
            }
        };
        // Mask the kernel address (%pK); exclude our temporary snapshot reference.
        let refs = TcbArc::strong_count(&socket) - 1;
        let prefix = alloc::format!(
            "0000000000000000: {refs:08X} 00000000 {flags:08X} {:04X} {state:02X} {inode:5}",
            socket.kind
        );
        out.extend_from_slice(prefix.as_bytes());
        match addr {
            Some(UnixAddr::Path(path)) => {
                out.push(b' ');
                out.extend_from_slice(path.as_bytes());
            }
            Some(UnixAddr::Abstract(bytes)) => {
                out.extend_from_slice(b" @");
                out.extend(bytes.into_iter().map(|b| if b == 0 { b'@' } else { b }));
            }
            _ => {}
        }
        out.push(b'\n');
    }
    out
}
