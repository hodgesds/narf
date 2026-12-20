// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Alternative socket protocols (#4092): AF_VSOCK loopback,
//! SCTP associations, DCCP connections, and MPTCP subflows.
//!
//! Each protocol gets a real endpoint registry with Linux
//! semantics at the level the datapath supports today: bind /
//! listen / connect / accept, stream byte queues (vsock, MPTCP),
//! message queues (SCTP DATA, DCCP datagrams, vsock dgram), and
//! shutdown/close teardown. Vsock CID 1 (local) and CID 2 (host,
//! looped back when no hypervisor transport is present) deliver
//! in-kernel; SCTP/DCCP endpoints keyed by (addr, port) deliver
//! to local peers and refuse non-local peers with ENETUNREACH
//! until a wire transport binds them (the SCTP chunk codec in
//! `pkt_sctp` is the wire format). MPTCP connections carry one
//! initial subflow plus MP_JOIN-added subflows sharing the data
//! sequence space.
//!
//! The syscall surface over this registry lives in
//! `userspace/src/socket/alt.rs`: `socket(AF_VSOCK, …)`,
//! `socket(AF_INET{,6}, SOCK_SEQPACKET/SOCK_STREAM, IPPROTO_SCTP)`,
//! `socket(AF_INET{,6}, SOCK_DGRAM, IPPROTO_DCCP)` and
//! `socket(AF_INET{,6}, SOCK_STREAM, IPPROTO_MPTCP)` create endpoints
//! here and bind/connect/listen/accept/send/recv/shutdown dispatch
//! onto the operations below.

extern crate alloc;

use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use narf_lib::sync::IrqSafeSpinLock;

/// Which alternative protocol an endpoint speaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AltKind {
    VsockStream,
    VsockDgram,
    Sctp,
    Dccp,
    Mptcp,
}

const EINVAL: i32 = 22;
const EADDRINUSE: i32 = 98;
const ECONNREFUSED: i32 = 111;
const ENOTCONN: i32 = 107;
const EAGAIN: i32 = 11;
const ENETUNREACH: i32 = 101;
const EISCONN: i32 = 106;

#[derive(Clone, Debug)]
struct Endpoint {
    id: u32,
    kind: AltKind,
    /// Vsock CID / IPv4 addr packed; 0 = any.
    addr: u32,
    port: u32,
    listening: bool,
    /// Explicitly (or autobind-) bound: owns its (addr, port) name.
    /// An accepted endpoint shares the listener's port without owning
    /// the name, so bind conflicts key off this, not the port alone.
    bound: bool,
    backlog: usize,
    peer: Option<u32>,
    /// Pending accepted endpoint ids (listener).
    pending: VecDeque<u32>,
    /// Stream bytes / datagram messages received.
    rx_stream: VecDeque<u8>,
    /// (source addr, source port, message) per queued message, so
    /// `recvfrom` can name the sender.
    rx_msgs: VecDeque<(u32, u32, Vec<u8>)>,
    shutdown_rd: bool,
    shutdown_wr: bool,
    /// MPTCP subflow count (initial + joins).
    subflows: u32,
    /// SCTP verification tag / DCCP service code.
    tag: u32,
}

static ENDPOINTS: IrqSafeSpinLock<Vec<Endpoint>> = IrqSafeSpinLock::new(Vec::new());
static NEXT_ID: AtomicU32 = AtomicU32::new(1);

/// Create an endpoint (`socket(AF_VSOCK/IPPROTO_SCTP/...)`).
pub fn alt_create(kind: AltKind) -> u32 {
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    ENDPOINTS.lock().push(Endpoint {
        id,
        kind,
        addr: 0,
        port: 0,
        listening: false,
        bound: false,
        backlog: 0,
        peer: None,
        pending: VecDeque::new(),
        rx_stream: VecDeque::new(),
        rx_msgs: VecDeque::new(),
        shutdown_rd: false,
        shutdown_wr: false,
        subflows: if kind == AltKind::Mptcp { 1 } else { 0 },
        // A zero SCTP verification tag is only valid in INIT;
        // keep the association tag nonzero.
        tag: id.wrapping_mul(0x9e37_79b9) | 1,
    });
    id
}

/// Bind to (addr, port); port 0 picks an ephemeral port.
pub fn alt_bind(id: u32, addr: u32, port: u32) -> Result<u32, i32> {
    let mut g = ENDPOINTS.lock();
    let (kind, already) = g
        .iter()
        .find(|e| e.id == id)
        .map(|e| (e.kind, e.bound || e.peer.is_some()))
        .ok_or(EINVAL)?;
    // A second bind (or a bind of a connected/accepted endpoint) is
    // -EINVAL (`vsock_bind` / `__inet_bind` on a bound socket).
    if already {
        return Err(EINVAL);
    }
    let port = if port == 0 {
        49152 + (id % 16384)
    } else {
        port
    };
    if g.iter().any(|e| {
        e.id != id
            && e.bound
            && e.kind == kind
            && e.port == port
            && (e.addr == addr || e.addr == 0 || addr == 0)
    }) {
        return Err(EADDRINUSE);
    }
    let ep = g.iter_mut().find(|e| e.id == id).ok_or(EINVAL)?;
    ep.addr = addr;
    ep.port = port;
    ep.bound = true;
    Ok(port)
}

/// Listen with backlog.
pub fn alt_listen(id: u32, backlog: usize) -> Result<(), i32> {
    let mut g = ENDPOINTS.lock();
    let ep = g.iter_mut().find(|e| e.id == id).ok_or(EINVAL)?;
    if ep.port == 0 {
        return Err(EINVAL);
    }
    ep.listening = true;
    ep.backlog = backlog.max(1);
    Ok(())
}

/// Connect to a local listener / bound dgram endpoint. Creates
/// the accepted peer endpoint for stream kinds.
pub fn alt_connect(id: u32, addr: u32, port: u32) -> Result<(), i32> {
    let mut g = ENDPOINTS.lock();
    let kind = g.iter().find(|e| e.id == id).ok_or(EINVAL)?.kind;
    if g.iter()
        .find(|e| e.id == id)
        .is_some_and(|e| e.peer.is_some())
    {
        return Err(EISCONN);
    }
    // Vsock host CID loops back to local listeners.
    let want_addr = if matches!(kind, AltKind::VsockStream | AltKind::VsockDgram)
        && (addr == 2 || addr == 0xffff_ffff)
    {
        1
    } else {
        addr
    };
    let listener = g
        .iter()
        .find(|e| {
            e.id != id
                && e.kind == kind
                && e.bound
                && e.port == port
                && (e.addr == want_addr || e.addr == 0 || want_addr == 0)
                && (e.listening || kind == AltKind::VsockDgram)
        })
        .map(|e| e.id);
    let Some(listener_id) = listener else {
        return Err(if addr == 0 || want_addr == 1 {
            ECONNREFUSED
        } else {
            ENETUNREACH
        });
    };
    if kind == AltKind::VsockDgram {
        // Datagram connect just records the peer. DCCP, though its
        // data is datagrams, is connection-oriented and queues an
        // accepted endpoint below like the stream kinds.
        if let Some(ep) = g.iter_mut().find(|e| e.id == id) {
            ep.peer = Some(listener_id);
            if ep.port == 0 {
                ep.port = 49152 + (id % 16384);
                ep.bound = true;
                if ep.addr == 0 {
                    ep.addr = 1; // VMADDR_CID_LOCAL
                }
            }
        }
        return Ok(());
    }
    // Stream: create the accepted endpoint.
    let accepted_id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let (laddr, lport) = g
        .iter()
        .find(|e| e.id == listener_id)
        .map_or((0, 0), |e| (e.addr, e.port));
    if g.iter()
        .find(|e| e.id == listener_id)
        .is_some_and(|e| e.pending.len() >= e.backlog)
    {
        return Err(EAGAIN);
    }
    g.push(Endpoint {
        id: accepted_id,
        kind,
        addr: laddr,
        port: lport,
        listening: false,
        bound: false,
        backlog: 0,
        peer: Some(id),
        pending: VecDeque::new(),
        rx_stream: VecDeque::new(),
        rx_msgs: VecDeque::new(),
        shutdown_rd: false,
        shutdown_wr: false,
        subflows: if kind == AltKind::Mptcp { 1 } else { 0 },
        tag: accepted_id.wrapping_mul(0x9e37_79b9) | 1,
    });
    if let Some(ep) = g.iter_mut().find(|e| e.id == id) {
        ep.peer = Some(accepted_id);
        if ep.port == 0 {
            ep.port = 49152 + (id % 16384);
            ep.bound = true;
            if ep.addr == 0 {
                ep.addr = if matches!(kind, AltKind::VsockStream | AltKind::VsockDgram) {
                    1 // VMADDR_CID_LOCAL
                } else {
                    0x7f00_0001
                };
            }
        }
    }
    if let Some(ep) = g.iter_mut().find(|e| e.id == listener_id) {
        ep.pending.push_back(accepted_id);
    }
    Ok(())
}

/// Accept a pending connection; EAGAIN when none.
pub fn alt_accept(id: u32) -> Result<u32, i32> {
    let mut g = ENDPOINTS.lock();
    let ep = g.iter_mut().find(|e| e.id == id).ok_or(EINVAL)?;
    ep.pending.pop_front().ok_or(EAGAIN)
}

/// Send stream bytes / one message to the connected peer.
pub fn alt_send(id: u32, data: &[u8]) -> Result<usize, i32> {
    let mut g = ENDPOINTS.lock();
    let (kind, peer, tag) = g
        .iter()
        .find(|e| e.id == id)
        .map(|e| (e.kind, e.peer, e.tag))
        .ok_or(EINVAL)?;
    // SCTP/DCCP data carries the association verification tag /
    // service code; a zero tag means no association was set up.
    if matches!(kind, AltKind::Sctp | AltKind::Dccp) && tag == 0 {
        return Err(ENOTCONN);
    }
    if g.iter().find(|e| e.id == id).is_some_and(|e| e.shutdown_wr) {
        return Err(32); // EPIPE
    }
    let peer = peer.ok_or(ENOTCONN)?;
    let (src_addr, src_port) = g
        .iter()
        .find(|e| e.id == id)
        .map_or((0, 0), |e| (e.addr, e.port));
    let ep = g.iter_mut().find(|e| e.id == peer).ok_or(ECONNREFUSED)?;
    if ep.shutdown_rd && matches!(kind, AltKind::VsockStream | AltKind::Mptcp) {
        return Err(32); // EPIPE: peer shut its receive half
    }
    match kind {
        AltKind::VsockStream | AltKind::Mptcp => ep.rx_stream.extend(data.iter().copied()),
        AltKind::VsockDgram | AltKind::Sctp | AltKind::Dccp => {
            ep.rx_msgs.push_back((src_addr, src_port, data.to_vec()))
        }
    }
    Ok(data.len())
}

/// Send a datagram to an explicit (addr, port) peer.
pub fn alt_sendto(id: u32, addr: u32, port: u32, data: &[u8]) -> Result<usize, i32> {
    let mut g = ENDPOINTS.lock();
    let kind = g.iter().find(|e| e.id == id).ok_or(EINVAL)?.kind;
    let want_addr = if matches!(kind, AltKind::VsockDgram) && (addr == 2 || addr == 0xffff_ffff) {
        1
    } else {
        addr
    };
    let peer = g
        .iter()
        .find(|e| {
            e.id != id
                && e.bound
                && e.kind == kind
                && e.port == port
                && (e.addr == want_addr || e.addr == 0 || want_addr == 0)
        })
        .map(|e| e.id)
        .ok_or(ECONNREFUSED)?;
    // Autobind the sender (`vsock_dgram_sendmsg` / `udp_sendmsg`
    // assign an ephemeral port) so the receiver can reply.
    let (src_addr, src_port) = {
        let me = g.iter_mut().find(|e| e.id == id).ok_or(EINVAL)?;
        if me.port == 0 {
            me.port = 49152 + (id % 16384);
            me.bound = true;
            if me.addr == 0 {
                me.addr = if kind == AltKind::VsockDgram {
                    1 // VMADDR_CID_LOCAL
                } else {
                    0x7f00_0001
                };
            }
        }
        (me.addr, me.port)
    };
    let ep = g.iter_mut().find(|e| e.id == peer).ok_or(ECONNREFUSED)?;
    ep.rx_msgs.push_back((src_addr, src_port, data.to_vec()));
    Ok(data.len())
}

/// Receive stream bytes / one message, reporting the full message
/// length (for `MSG_TRUNC`) and the source (addr, port) a datagram
/// arrived from. `peek` leaves the data queued (`MSG_PEEK`).
/// EAGAIN when empty, 0 on peer shutdown with nothing queued.
pub fn alt_recv_from(id: u32, buf: &mut [u8], peek: bool) -> Result<(usize, usize, u32, u32), i32> {
    let mut g = ENDPOINTS.lock();
    let ep = g.iter_mut().find(|e| e.id == id).ok_or(EINVAL)?;
    match ep.kind {
        AltKind::VsockStream | AltKind::Mptcp => {
            if ep.rx_stream.is_empty() {
                return if ep.shutdown_rd || ep.peer.is_none() {
                    Ok((0, 0, 0, 0))
                } else {
                    Err(EAGAIN)
                };
            }
            let n = buf.len().min(ep.rx_stream.len());
            if peek {
                for (slot, byte) in buf.iter_mut().take(n).zip(ep.rx_stream.iter()) {
                    *slot = *byte;
                }
            } else {
                for slot in buf.iter_mut().take(n) {
                    *slot = ep.rx_stream.pop_front().unwrap();
                }
            }
            Ok((n, n, 0, 0))
        }
        _ => {
            let Some((src_addr, src_port, msg)) = ep.rx_msgs.front().cloned() else {
                return if ep.shutdown_rd {
                    Ok((0, 0, 0, 0))
                } else {
                    Err(EAGAIN)
                };
            };
            if !peek {
                ep.rx_msgs.pop_front();
            }
            let n = buf.len().min(msg.len());
            buf[..n].copy_from_slice(&msg[..n]);
            Ok((n, msg.len(), src_addr, src_port))
        }
    }
}

/// Receive stream bytes / one message; EAGAIN when empty, 0 on
/// peer shutdown with nothing queued.
pub fn alt_recv(id: u32, buf: &mut [u8]) -> Result<usize, i32> {
    alt_recv_from(id, buf, false).map(|(n, _, _, _)| n)
}

/// Dissolve a datagram association (`connect(AF_UNSPEC)`).
pub fn alt_disconnect(id: u32) -> Result<(), i32> {
    let mut g = ENDPOINTS.lock();
    let ep = g.iter_mut().find(|e| e.id == id).ok_or(EINVAL)?;
    ep.peer = None;
    Ok(())
}

/// Shutdown read/write halves; peer sees EOF after draining.
pub fn alt_shutdown(id: u32, how: u32) -> Result<(), i32> {
    let mut g = ENDPOINTS.lock();
    let peer = g.iter().find(|e| e.id == id).and_then(|e| e.peer);
    if let Some(ep) = g.iter_mut().find(|e| e.id == id) {
        if how == 0 || how == 2 {
            ep.shutdown_rd = true;
        }
        if how == 1 || how == 2 {
            ep.shutdown_wr = true;
        }
    } else {
        return Err(EINVAL);
    }
    if (how == 1 || how == 2) && peer.is_some() {
        if let Some(ep) = g.iter_mut().find(|e| e.id == peer.unwrap()) {
            ep.shutdown_rd = true;
        }
    }
    Ok(())
}

/// Close and remove an endpoint; peer is disconnected.
pub fn alt_close(id: u32) {
    let mut g = ENDPOINTS.lock();
    let (peer, pending) = g
        .iter()
        .find(|e| e.id == id)
        .map_or((None, Vec::new()), |e| {
            (e.peer, e.pending.iter().copied().collect::<Vec<_>>())
        });
    // Unaccepted connections die with their listener; their clients
    // see the same receive shutdown a closed peer gives.
    let mut orphaned = Vec::new();
    for accepted in &pending {
        if let Some(p) = g.iter().find(|e| e.id == *accepted).and_then(|e| e.peer) {
            orphaned.push(p);
        }
    }
    g.retain(|e| e.id != id && !pending.contains(&e.id));
    for p in orphaned {
        if let Some(ep) = g.iter_mut().find(|e| e.id == p) {
            ep.shutdown_rd = true;
        }
    }
    if let Some(peer) = peer {
        if let Some(ep) = g.iter_mut().find(|e| e.id == peer) {
            ep.shutdown_rd = true;
        }
    }
}

/// Readable for poll.
pub fn alt_readable(id: u32) -> bool {
    ENDPOINTS.lock().iter().any(|e| {
        e.id == id
            && (!e.rx_stream.is_empty()
                || !e.rx_msgs.is_empty()
                || !e.pending.is_empty()
                || (e.shutdown_rd && e.peer.is_some()))
    })
}

/// MPTCP: add a subflow (MP_JOIN) to a connection.
pub fn mptcp_add_subflow(id: u32) -> Result<u32, i32> {
    let mut g = ENDPOINTS.lock();
    let ep = g.iter_mut().find(|e| e.id == id).ok_or(EINVAL)?;
    if ep.kind != AltKind::Mptcp {
        return Err(EINVAL);
    }
    ep.subflows = ep.subflows.saturating_add(1);
    Ok(ep.subflows)
}

/// SCTP verification tag / DCCP service code of an endpoint
/// (reported through association status queries).
pub fn alt_tag(id: u32) -> Option<u32> {
    ENDPOINTS.lock().iter().find(|e| e.id == id).map(|e| e.tag)
}

/// Local (addr, port) of an endpoint.
pub fn alt_local(id: u32) -> Option<(u32, u32)> {
    ENDPOINTS
        .lock()
        .iter()
        .find(|e| e.id == id)
        .map(|e| (e.addr, e.port))
}

/// A snapshot of one endpoint for the socket layer's getname/poll
/// and state checks.
#[derive(Clone, Copy, Debug)]
pub struct AltInfo {
    pub kind: AltKind,
    pub addr: u32,
    pub port: u32,
    pub bound: bool,
    pub listening: bool,
    /// Pending (unaccepted) connections on a listener.
    pub pending: usize,
    /// The connected peer's (addr, port), when associated.
    pub peer: Option<(u32, u32)>,
    pub shutdown_rd: bool,
    pub shutdown_wr: bool,
    /// Queued stream bytes / messages.
    pub queued: usize,
}

/// Snapshot endpoint `id`, or `None` once it has been closed.
pub fn alt_info(id: u32) -> Option<AltInfo> {
    let g = ENDPOINTS.lock();
    let ep = g.iter().find(|e| e.id == id)?;
    let peer = ep.peer.and_then(|pid| {
        g.iter()
            .find(|e| e.id == pid)
            .map(|p| (p.addr, p.port))
            // The peer endpoint is gone (closed): its name is no
            // longer known, but the association still reports EOF.
            .or(Some((0, 0)))
    });
    Some(AltInfo {
        kind: ep.kind,
        addr: ep.addr,
        port: ep.port,
        bound: ep.bound,
        listening: ep.listening,
        pending: ep.pending.len(),
        peer,
        shutdown_rd: ep.shutdown_rd,
        shutdown_wr: ep.shutdown_wr,
        queued: ep.rx_stream.len() + ep.rx_msgs.len(),
    })
}

/// The connected peer endpoint id of `id`, when associated.
pub fn alt_peer_id(id: u32) -> Option<u32> {
    ENDPOINTS
        .lock()
        .iter()
        .find(|e| e.id == id)
        .and_then(|e| e.peer)
}

/// The bound endpoint of `kind` owning (addr, port) — the listener
/// a connect just queued on, or the datagram peer a sendto just
/// delivered to — so the socket layer can wake it. Vsock host/local
/// CID spellings resolve as they do in connect/sendto.
pub fn alt_lookup(kind: AltKind, addr: u32, port: u32) -> Option<u32> {
    let want_addr = if matches!(kind, AltKind::VsockStream | AltKind::VsockDgram)
        && (addr == 2 || addr == 0xffff_ffff)
    {
        1
    } else {
        addr
    };
    ENDPOINTS
        .lock()
        .iter()
        .find(|e| {
            e.kind == kind
                && e.bound
                && e.port == port
                && (e.addr == want_addr || e.addr == 0 || want_addr == 0)
        })
        .map(|e| e.id)
}

#[cfg(any(test, feature = "kernel-test"))]
mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_alt_proto() -> TestResult {
        // Vsock stream loopback.
        let listener = alt_create(AltKind::VsockStream);
        if alt_bind(listener, 1, 5201).is_err() || alt_listen(listener, 4).is_err() {
            return TestResult::Fail("vsock bind/listen");
        }
        let client = alt_create(AltKind::VsockStream);
        if alt_connect(client, 2, 5201).is_err() {
            return TestResult::Fail("vsock connect to host CID");
        }
        let Ok(server) = alt_accept(listener) else {
            return TestResult::Fail("vsock accept");
        };
        if alt_send(client, b"ping").is_err() {
            return TestResult::Fail("vsock send");
        }
        let mut buf = [0u8; 8];
        if alt_recv(server, &mut buf) != Ok(4) || &buf[..4] != b"ping" {
            return TestResult::Fail("vsock recv");
        }
        // SCTP message boundaries.
        let sctp_l = alt_create(AltKind::Sctp);
        let _ = alt_bind(sctp_l, 0x7f00_0001, 5000);
        let _ = alt_listen(sctp_l, 4);
        let sctp_c = alt_create(AltKind::Sctp);
        if alt_connect(sctp_c, 0x7f00_0001, 5000).is_err() {
            return TestResult::Fail("sctp connect");
        }
        let Ok(sctp_s) = alt_accept(sctp_l) else {
            return TestResult::Fail("sctp accept");
        };
        let _ = alt_send(sctp_c, b"one");
        let _ = alt_send(sctp_c, b"two!");
        if alt_recv(sctp_s, &mut buf) != Ok(3) || alt_recv(sctp_s, &mut buf) != Ok(4) {
            return TestResult::Fail("sctp message boundaries");
        }
        for id in [listener, client, server, sctp_l, sctp_c, sctp_s] {
            alt_close(id);
        }
        // Vsock datagrams: sendto autobinds the sender and recvfrom
        // names it; MSG_PEEK leaves the message queued; a second
        // bind is EINVAL; connect(AF_UNSPEC) dissolves the peer.
        let dg_a = alt_create(AltKind::VsockDgram);
        let dg_b = alt_create(AltKind::VsockDgram);
        if alt_bind(dg_b, 1, 5202).is_err() || alt_bind(dg_b, 1, 5203) != Err(EINVAL) {
            return TestResult::Fail("vsock dgram bind / double bind");
        }
        if alt_sendto(dg_a, 2, 5202, b"dg!").is_err() {
            return TestResult::Fail("vsock dgram sendto host CID");
        }
        let (n, full, src_cid, src_port) = match alt_recv_from(dg_b, &mut buf, true) {
            Ok(v) => v,
            Err(_) => return TestResult::Fail("vsock dgram peek"),
        };
        if (n, full) != (3, 3) || src_port == 0 || alt_recv(dg_b, &mut buf) != Ok(3) {
            return TestResult::Fail("vsock dgram peek/source");
        }
        let _ = src_cid;
        if alt_connect(dg_a, 1, 5202).is_err()
            || alt_info(dg_a).and_then(|i| i.peer).is_none()
            || alt_disconnect(dg_a).is_err()
            || alt_info(dg_a).and_then(|i| i.peer).is_some()
        {
            return TestResult::Fail("vsock dgram connect/disconnect");
        }
        alt_close(dg_a);
        alt_close(dg_b);
        TestResult::Pass
    }
    kernel_test_in!("net/alt-proto", smoke_alt_proto);
}
