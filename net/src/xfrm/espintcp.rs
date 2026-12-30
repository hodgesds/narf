// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - net/xfrm/espintcp.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/xfrm/espintcp.c
//   Original authors: none named in the Linux source file header at v7.3-rc4 — see history: https://github.com/torvalds/linux/commits/v7.3-rc4/net/xfrm/espintcp.c
// - net/ipv4/esp4.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/ipv4/esp4.c
//   Original authors: none named in the Linux source file header at v7.3-rc4 — see history: https://github.com/torvalds/linux/commits/v7.3-rc4/net/ipv4/esp4.c
// Modified for NARF. Attribution updated 2026-12-16.
// License texts are in the repository LICENSES directory.

//! ESP and IKE over TCP (RFC 8229), Linux `espintcp.c` with the TCP
//! encapsulation of `esp4.c` / `esp6.c`.
//!
//! A kernel-TCP connection becomes an ESP-in-TCP stream when its socket
//! sets `TCP_ULP` `"espintcp"` ([`attach`]). From then on the byte stream
//! is a sequence of messages, each a 2-byte big-endian length that counts
//! itself, then either an IKE message (a 4-byte zero non-ESP marker
//! first) or an ESP packet:
//!
//! - IKE messages queue for the socket's reader, one per `recv`, the
//!   marker included ([`recv`]); a reader's `send` frames one ([`send`]).
//! - ESP packets go to the xfrm input path as if received with a
//!   `TCP_ENCAP_ESPINTCP` encapsulation from the connection's peer; an SA
//!   with that encapsulation sends its ESP packets over the connection
//!   whose ends are the SA's addresses and encapsulation ports
//!   ([`output`]).
//! - A one-byte `0xff` message is a keepalive and is dropped; other
//!   messages of four bytes or less count `XfrmInHdrError`; a length
//!   under 2 stops the parser with `EINVAL` as the socket error.
//!
//! The `"IKETCP"` stream prefix (RFC 8229 §3) is the key manager's to
//! send and strip, as with Linux.
//!
//! The TCP stack calls [`after_segment`] once a segment for an attached
//! connection is processed: it drains the received bytes, parses whole
//! messages and pushes pending output (Linux's `strparser` data-ready
//! and the `write_space` work).

use crate::tcb_map::TcbMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_map::TcbQueue;

use super::state::{XfrmState, EAGAIN, EINVAL, EMSGSIZE, ENOBUFS, ENOENT, EOPNOTSUPP};
use super::uapi::*;
use super::{Mib, NetXfrm};

/// `MAX_ESPINTCP_MSG`: the largest IKE message a `send` frames.
pub const MAX_ESPINTCP_MSG: usize = 65535 - 2;
/// `IP_MAX_MTU`: the largest ESP message, its length field included.
const IP_MAX_MTU: usize = 0xffff;
/// `sk_rcvbuf` bound on queued IKE bytes (`sk_rmem_schedule`).
const IKE_RCVBUF: usize = 131072;
/// `READ_ONCE(net_hotdata.max_backlog)`: ESP messages waiting while the
/// connection's sender is busy (`espintcp_queue_out`).
const OUT_QUEUE_MAX: usize = 1000;
/// `MSG_*` flags `recv` / `send` look at.
pub const MSG_PEEK: u32 = 2;
pub const MSG_TRUNC: u32 = 0x20;
pub const MSG_DONTWAIT: u32 = 0x40;

/// What the stream parser holds (`strparser` + `ike_queue`).
#[derive(Default)]
struct Rx {
    /// Bytes of an incomplete message.
    buf: Vec<u8>,
    ike: TcbQueue<Vec<u8>>,
    ike_bytes: usize,
    /// `sk_err` set by the parser (`strp_abort_strp`) or the connection.
    err: i32,
    /// The parser stopped on a malformed length.
    stopped: bool,
    /// `RCV_SHUTDOWN`: the peer closed its side.
    shutdown: bool,
}

/// One ESP-in-TCP connection (`struct espintcp_ctx`).
struct Ctx {
    net_ns_id: u64,
    tcb: u32,
    family: u16,
    rx: IrqSafeSpinLock<Rx>,
    /// `ctx->partial`: the rest of a message TCP has not taken yet. Taken
    /// with `try_lock` from the output path (`tx_running`).
    tx: IrqSafeSpinLock<Vec<u8>>,
    /// `ctx->out_queue`.
    out_queue: IrqSafeSpinLock<TcbQueue<Vec<u8>>>,
}

static CTXS: IrqSafeSpinLock<TcbMap<u32, Arc<Ctx>>> = IrqSafeSpinLock::new(TcbMap::new());
static COUNT: AtomicUsize = AtomicUsize::new(0);

/// Whether any connection is attached (one load on the TCP receive path).
#[inline]
pub fn any() -> bool {
    COUNT.load(Ordering::Relaxed) != 0
}

fn ctx(tcb: u32) -> Option<Arc<Ctx>> {
    if !any() {
        return None;
    }
    CTXS.lock().get(&tcb).cloned()
}

/// Whether the kernel-TCP connection `tcb` is an ESP-in-TCP stream.
pub fn attached(tcb: u32) -> bool {
    ctx(tcb).is_some()
}

/// `espintcp_init_sk` on the kernel-TCP connection `tcb` in `net_ns_id`:
/// bytes already received are parsed now. `-EEXIST` when attached.
pub fn attach(net_ns_id: u64, tcb: u32) -> Result<(), i32> {
    let family = if crate::tcp::core::endpoints(tcb).is_some() {
        AF_INET
    } else if crate::tcp::core::endpoints6(tcb).is_some() {
        AF_INET6
    } else {
        return Err(ENOENT);
    };
    let c = Arc::new(Ctx {
        net_ns_id,
        tcb,
        family,
        rx: IrqSafeSpinLock::new(Rx::default()),
        tx: IrqSafeSpinLock::new(Vec::new()),
        out_queue: IrqSafeSpinLock::new(TcbQueue::new()),
    });
    {
        let mut m = CTXS.lock();
        if m.contains_key(&tcb) {
            return Err(super::state::EEXIST);
        }
        m.insert(tcb, c);
    }
    COUNT.fetch_add(1, Ordering::Relaxed);
    after_segment(tcb, 0);
    Ok(())
}

/// `espintcp_close`: forget the connection, its queued IKE messages and
/// unsent output.
pub fn detach(tcb: u32) {
    if CTXS.lock().remove(&tcb).is_some() {
        COUNT.fetch_sub(1, Ordering::Relaxed);
    }
}

/// The TCP stack processed a segment of `tcb` (received on `dif`, 0 if
/// unknown): parse what arrived and push pending output.
pub fn after_segment(tcb: u32, dif: u32) {
    let Some(c) = ctx(tcb) else {
        return;
    };
    let n = super::net(c.net_ns_id);
    let mut esp: Vec<Vec<u8>> = Vec::new();
    let notify = {
        let mut r = c.rx.lock();
        let before = (r.ike.len(), r.err, r.shutdown);
        drain(&n, &c, &mut r, &mut esp);
        before != (r.ike.len(), r.err, r.shutdown)
    };
    if !esp.is_empty() {
        deliver(&n, &c, dif, esp);
    }
    // `espintcp_write_space` → `espintcp_tx_work`; a sender parked on a
    // pending message (`EAGAIN`) is woken once it is out.
    let pending = || c.tx.try_lock().is_some_and(|t| !t.is_empty());
    let was_pending = pending();
    tx_run(&c);
    if notify || (was_pending && !pending()) {
        crate::readiness::notify(u64::from(tcb));
    }
}

/// Read what TCP holds and parse whole messages (`strp_data_ready` →
/// `espintcp_parse` / `espintcp_rcv`); ESP messages are returned in
/// `esp` for the caller to feed to xfrm without the parser's lock.
fn drain(n: &NetXfrm, c: &Ctx, r: &mut Rx, esp: &mut Vec<Vec<u8>>) {
    // Heap, not stack: `drain` inlines into `after_segment`, which sits
    // on the worst direct-call path (frame-worst-path.txt); a 2 KiB
    // stack chunk there is 2 KiB of that path.
    let mut chunk = alloc::vec![0u8; 2048];
    while !r.stopped {
        match crate::tcp::core::recv_errno(c.tcb, &mut chunk) {
            Ok(0) => {
                r.shutdown = true;
                break;
            }
            Ok(k) => r.buf.extend_from_slice(&chunk[..k]),
            Err(e) if e == EAGAIN => break,
            Err(e) => {
                r.err = e;
                r.shutdown = true;
                break;
            }
        }
        parse(n, r, esp);
    }
}

fn parse(n: &NetXfrm, r: &mut Rx, esp: &mut Vec<Vec<u8>>) {
    while r.buf.len() >= 2 {
        let len = usize::from(u16::from_be_bytes([r.buf[0], r.buf[1]]));
        if len < 2 {
            // `strp_abort_strp(strp, -EINVAL)`.
            r.err = EINVAL;
            r.stopped = true;
            return;
        }
        if r.buf.len() < len {
            return;
        }
        let msg: Vec<u8> = r.buf.drain(..len).skip(2).collect();
        if msg.len() == 1 && msg[0] == 0xff {
            // Keepalive.
            continue;
        }
        if msg.len() <= 4 {
            n.inc(Mib::InHdrError);
            continue;
        }
        if msg[..4] == [0, 0, 0, 0] {
            // `handle_nonesp`.
            if r.ike_bytes + msg.len() > IKE_RCVBUF {
                n.inc(Mib::InError);
                continue;
            }
            r.ike_bytes += msg.len();
            r.ike.push_back(msg);
        } else {
            esp.push(msg);
        }
    }
}

/// `handle_esp`: each ESP message enters xfrm input as if it came in an
/// IP packet from the peer to the local address (`xfrm4_rcv_encap` /
/// `xfrm6_rcv_encap` with `TCP_ENCAP_ESPINTCP`); the peer's port is the
/// encapsulation source port.
fn deliver(n: &NetXfrm, c: &Ctx, dif: u32, esp: Vec<Vec<u8>>) {
    let (local, remote, rport) = if c.family == AF_INET {
        let Some((l, _, r, rp)) = crate::tcp::core::endpoints(c.tcb) else {
            return;
        };
        let mut la = [0u8; 16];
        let mut ra = [0u8; 16];
        la[..4].copy_from_slice(&l);
        ra[..4].copy_from_slice(&r);
        (la, ra, rp)
    } else {
        let Some((l, _, r, rp)) = crate::tcp::core::endpoints6(c.tcb) else {
            return;
        };
        (l, r, rp)
    };
    let iface = iface_for(c.net_ns_id, c.family, &remote, dif);
    for m in esp {
        let mut pkt;
        let off;
        if c.family == AF_INET {
            off = 20;
            pkt = alloc::vec![0u8; 20];
            pkt[0] = 0x45;
            pkt[8] = 64;
            pkt[12..16].copy_from_slice(&remote[..4]);
            pkt[16..20].copy_from_slice(&local[..4]);
            pkt.extend_from_slice(&m);
            let total = pkt.len();
            super::input::fix_v4(&mut pkt[..20], total, IPPROTO_ESP);
        } else {
            off = 40;
            pkt = alloc::vec![0u8; 40];
            pkt[0] = 0x60;
            pkt[4..6].copy_from_slice(&(m.len() as u16).to_be_bytes());
            pkt[6] = IPPROTO_ESP;
            pkt[7] = 64;
            pkt[8..24].copy_from_slice(&remote);
            pkt[24..40].copy_from_slice(&local);
            pkt.extend_from_slice(&m);
        }
        super::input::tcp_encap_rcv(n, &iface, &pkt, c.family, off, remote, rport);
    }
}

/// The device the connection's packets arrive on (`skb_iif`): the
/// segment's, else the route back to the peer.
fn iface_for(net_ns_id: u64, family: u16, remote: &XAddr, dif: u32) -> alloc::string::String {
    if dif != 0 {
        if let Some(d) = crate::iface::by_index_in(net_ns_id, dif) {
            return d.name;
        }
    }
    if family == AF_INET {
        let r = [remote[0], remote[1], remote[2], remote[3]];
        if let Some(rt) = crate::iface::ethernet_route_in(net_ns_id, r, 0) {
            return rt.dev.name;
        }
    } else {
        match crate::ipv6::route::lookup_in(net_ns_id, remote, None) {
            crate::ipv6::route::NextHop::Direct(i) => return i,
            crate::ipv6::route::NextHop::Gateway { iface, .. } => return iface,
            crate::ipv6::route::NextHop::Unreachable => {}
        }
    }
    alloc::string::String::from("lo")
}

/// `espintcp_recvmsg`: one IKE message (marker included) into `buf`.
/// Returns the bytes copied and the message's length (`MSG_TRUNC` when
/// longer); 0 at end of stream; `EAGAIN` when none is queued.
pub fn recv(tcb: u32, buf: &mut [u8], flags: u32) -> Result<(usize, usize), i32> {
    let c = ctx(tcb).ok_or(ENOENT)?;
    let mut r = c.rx.lock();
    // `sock_error` comes first, then the queue.
    if r.err != 0 {
        let e = r.err;
        r.err = 0;
        return Err(e);
    }
    let Some(m) = r.ike.front() else {
        return if r.shutdown { Ok((0, 0)) } else { Err(EAGAIN) };
    };
    let full = m.len();
    let copied = full.min(buf.len());
    buf[..copied].copy_from_slice(&m[..copied]);
    if flags & MSG_PEEK == 0 {
        r.ike_bytes -= full;
        r.ike.pop_front();
    }
    Ok((copied, full))
}

/// `espintcp_sendmsg`: frame `data` as one message. A message TCP has not
/// fully taken is kept and sent first; while one is pending a new send
/// is `EAGAIN` with `MSG_DONTWAIT`, else `ENOBUFS`. Only `MSG_DONTWAIT` is
/// accepted.
pub fn send(tcb: u32, data: &[u8], flags: u32) -> Result<usize, i32> {
    let c = ctx(tcb).ok_or(ENOENT)?;
    if flags & !MSG_DONTWAIT != 0 {
        return Err(EOPNOTSUPP);
    }
    if data.len() > MAX_ESPINTCP_MSG {
        return Err(EMSGSIZE);
    }
    let dontwait = flags & MSG_DONTWAIT != 0;
    let Some(mut tx) = c.tx.try_lock() else {
        return Err(if dontwait { EAGAIN } else { ENOBUFS });
    };
    match push(&c, &mut tx) {
        Ok(()) => {}
        Err(e) if e == EAGAIN && dontwait => return Err(EAGAIN),
        Err(_) => return Err(ENOBUFS),
    }
    let mut m = Vec::with_capacity(data.len() + 2);
    m.extend_from_slice(&((data.len() + 2) as u16).to_be_bytes());
    m.extend_from_slice(data);
    *tx = m;
    // A message TCP takes in part stays for later.
    let _ = push(&c, &mut tx);
    drop(tx);
    tx_run(&c);
    Ok(data.len())
}

/// `espintcp_push_msgs`: hand the pending message to TCP. `EAGAIN` while
/// TCP has no room for the rest.
fn push(c: &Ctx, tx: &mut Vec<u8>) -> Result<(), i32> {
    while !tx.is_empty() {
        match crate::tcp::core::send_errno(c.tcb, tx) {
            Ok(0) => return Err(EAGAIN),
            Ok(k) => {
                tx.drain(..k);
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// The pending message and the queued ESP output, when no one else is
/// sending (`espintcp_tx_work`, `espintcp_release`).
fn tx_run(c: &Ctx) {
    loop {
        let Some(mut tx) = c.tx.try_lock() else {
            return;
        };
        if push(c, &mut tx).is_err() || !tx.is_empty() {
            return;
        }
        let Some(m) = c.out_queue.lock().pop_front() else {
            return;
        };
        if !established(c.tcb) {
            continue;
        }
        *tx = m;
        let _ = push(c, &mut tx);
    }
}

fn established(tcb: u32) -> bool {
    crate::tcp::core::lookup_tcb(tcb)
        .is_some_and(|t| t.lock().state == crate::tcp::state_machine::TcpState::Established)
}

/// `esp_find_tcp_sk`: the attached connection from the SA's source
/// address and encapsulation source port to its destination and
/// encapsulation destination port.
fn find(x: &XfrmState, e: &EncapTmpl) -> Option<Arc<Ctx>> {
    if !any() {
        return None;
    }
    let all: Vec<Arc<Ctx>> = narf_lib::sync::snapshot_pre_reserved(
        || CTXS.lock(),
        |ctxs| ctxs.len(),
        |ctxs, all| all.extend(ctxs.values().cloned()),
    );
    all.into_iter().find(|c| {
        if c.net_ns_id != x.net_ns_id || c.family != x.family {
            return false;
        }
        if x.family == AF_INET {
            crate::tcp::core::endpoints(c.tcb).is_some_and(|(l, lp, r, rp)| {
                l[..] == x.saddr[..4] && lp == e.sport && r[..] == x.daddr[..4] && rp == e.dport
            })
        } else {
            crate::tcp::core::endpoints6(c.tcb).is_some_and(|(l, lp, r, rp)| {
                l == x.saddr && lp == e.sport && r == x.daddr && rp == e.dport
            })
        }
    })
}

/// Whether an attached connection exists for `x`'s encapsulation
/// (`esp_output_tcp_encap`'s check before the packet is encrypted).
pub(crate) fn has_sock(x: &XfrmState, e: &EncapTmpl) -> bool {
    find(x, e).is_some()
}

/// `esp_output_tail_tcp` for the ESP packet `esp` of `x`: the length field and
/// the packet go to the connection; the outer IP header is not sent. As in
/// Linux it is a softirq that hands them over, so that TCP's way out does not
/// add to the stack of the packet's own ([`crate::softnet::queue_esp_in_tcp`]).
/// The packet is consumed either way; an error only says why it was dropped.
pub(crate) fn output(x: &XfrmState, e: &EncapTmpl, esp: &[u8]) -> Result<(), i32> {
    let _stack = crate::crossing::into_stack();
    let len = esp.len() + 2;
    if len > IP_MAX_MTU {
        return Err(EMSGSIZE);
    }
    let to = find(x, e).ok_or(ENOENT)?;
    let mut message = Vec::with_capacity(len);
    message.extend_from_slice(&(len as u16).to_be_bytes());
    message.extend_from_slice(esp);
    if crate::softnet::queue_esp_in_tcp(Outgoing { to, message }) {
        Ok(())
    } else {
        Err(ENOBUFS)
    }
}

/// An ESP message on its way to its connection.
pub(crate) struct Outgoing {
    to: Arc<Ctx>,
    message: Vec<u8>,
}

impl core::fmt::Debug for Outgoing {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Outgoing")
            .field("tcb", &self.to.tcb)
            .field("len", &self.message.len())
            .finish()
    }
}

impl Outgoing {
    /// `esp_output_tcp_finish` → `espintcp_push_skb`.
    pub(crate) fn push(self) {
        let Self { to: c, message } = self;
        let Some(mut tx) = c.tx.try_lock() else {
            // The sender is busy (the socket is "owned by user"): queue for
            // it, then make sure someone runs the queue.
            {
                let mut q = c.out_queue.lock();
                if q.len() >= OUT_QUEUE_MAX {
                    return;
                }
                q.push_back(message);
            }
            tx_run(&c);
            return;
        };
        if !established(c.tcb) {
            return;
        }
        let _ = push(&c, &mut tx);
        if !tx.is_empty() {
            return;
        }
        *tx = message;
        let _ = push(&c, &mut tx);
        drop(tx);
        tx_run(&c);
    }
}

/// `espintcp_poll` (`datagram_poll_queue` on the IKE queue) for the TCP
/// poll of an attached connection: readable with a queued IKE message,
/// an error or end of stream; writable only with no message pending.
/// `None` when `tcb` is not attached.
pub fn poll(tcb: u32) -> Option<(bool, bool, bool)> {
    let c = ctx(tcb)?;
    // `try_lock`: a wake-up from inside the parser or a send must not
    // spin on its own lock; a busy context reports ready (the retry
    // gets `EAGAIN`).
    let (readable, err) = match c.rx.try_lock() {
        Some(r) => (!r.ike.is_empty() || r.shutdown || r.err != 0, r.err != 0),
        None => (true, false),
    };
    let tx_idle = c.tx.try_lock().is_none_or(|t| t.is_empty());
    Some((readable, tx_idle, err))
}
