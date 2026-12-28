// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) 2017 - 2018 Covalent IO, Inc. http://covalent.io
// Linux sources for portions of this file:
// - net/ipv4/tcp_bpf.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/ipv4/tcp_bpf.c
//   Original authors: Covalent IO, Inc.
//   tcp_bpf_recvmsg, tcp_bpf_recvmsg_parser, tcp_bpf_ioctl.
// - net/core/skmsg.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/core/skmsg.c
//   Original authors: Covalent IO, Inc.
//   sk_psock_verdict_data_ready / sk_psock_strp_data_ready taking the
//   socket's received stream, sk_psock_write_space, sk_msg_is_readable.
// - net/core/sock_map.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/core/sock_map.c
//   Original authors: Covalent IO, Inc.
//   sock_map_unhash.
// Modified for NARF (Rust rewrite). Attribution updated 2026-12-24.
// Linux kernel credits: see LICENSES.md.

//! A kernel-TCP connection whose socket is in a sockmap: what `tcp_bpf.c`
//! and the psock's `sk_data_ready` / `sk_write_space` / `unhash` do to it.
//!
//! The socket layer [`attach`]es the socket's psock to its connection, and
//! the TCP stack calls [`after_segment`] once a segment for a connection is
//! processed and [`unhash`] when a connection is removed. With a receive
//! verdict ([`set_rx`]) the bytes TCP queued are taken at once and judged
//! ([`skmsg::rx_take`]); what the verdict passes, and what other sockets
//! redirect to this one, waits in the connection's `ingress_msg`, which
//! [`recv`], poll ([`queued`]) and `SIOCINQ` ([`inq`]) look at first.
//!
//! A connection that reaches TIME-WAIT or CLOSED leaves every map
//! (`sock_map_unhash`, from `tcp_set_state(sk, TCP_CLOSE)`); its psock and
//! the bytes in `ingress_msg` go with the last map entry
//! (`sk_psock_drop`).

use alloc::collections::{BTreeMap, VecDeque};
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use narf_lib::{errno, sync::SharedRegistryLock};

use crate::skmsg::{self, Psock, PSOCK_BACKLOG_MAX};
use crate::tcp::core as tcp;
use crate::tcp::state_machine::TcpState;

/// Most stream bytes judged as one chunk: an skb of TCP's receive queue
/// (`tcp_try_coalesce` joins segments up to about this).
const CHUNK_MAX: usize = 64 * 1024;

/// Least memory of one chunk of `ingress_msg`, so that a stream of tiny
/// messages does not become as many allocations.
const INGRESS_CHUNK_MIN: usize = 4096;

/// `psock->ingress_msg`: at most [`PSOCK_BACKLOG_MAX`] bytes, in chunks that
/// are allocated before its lock is taken.
#[derive(Default)]
struct Ingress {
    chunks: VecDeque<Vec<u8>>,
    /// Bytes of the first chunk already read.
    off: usize,
    len: usize,
}

impl Ingress {
    /// Add `data` to the last chunk, if it has the room.
    fn join(&mut self, data: &[u8]) -> bool {
        match self.chunks.back_mut() {
            Some(last) if last.capacity() - last.len() >= data.len() => {
                last.extend_from_slice(data);
                self.len += data.len();
                true
            }
            _ => false,
        }
    }

    fn push(&mut self, chunk: Vec<u8>) -> bool {
        if self.chunks.try_reserve(1).is_err() {
            return false;
        }
        self.len += chunk.len();
        self.chunks.push_back(chunk);
        true
    }

    /// Copy the first bytes out (`sk_msg_recvmsg`).
    fn copy(&self, buf: &mut [u8]) -> usize {
        let mut n = 0;
        let mut off = self.off;
        for chunk in &self.chunks {
            if n == buf.len() {
                break;
            }
            let src = &chunk[off..];
            let k = src.len().min(buf.len() - n);
            buf[n..n + k].copy_from_slice(&src[..k]);
            n += k;
            off = 0;
        }
        n
    }

    fn consume(&mut self, mut n: usize) {
        self.len -= n;
        while n != 0 {
            let Some(front) = self.chunks.front() else {
                return;
            };
            let left = front.len() - self.off;
            if n < left {
                self.off += n;
                return;
            }
            n -= left;
            self.off = 0;
            self.chunks.pop_front();
        }
    }
}

/// One connection with a psock.
struct Conn {
    tcb: u32,
    psock: Weak<Psock>,
    /// The psock's data-ready took over (`psock->saved_data_ready` set).
    rx_on: AtomicBool,
    /// `psock->ingress_msg`; TCP's receive window bounds what waits behind
    /// it.
    ingress: SharedRegistryLock<Ingress>,
    /// One CPU at a time takes the stream, so that it is judged in order;
    /// `again` tells it that more came.
    busy: AtomicBool,
    again: AtomicBool,
    /// A reader or poller was told to wait by [`Conn::unfinished`].
    waited: AtomicBool,
    /// The receive side is about to stop: whoever takes the stream next takes
    /// all of it.
    last: AtomicBool,
    /// The connection ended: likewise, and then the psock is released.
    ended: AtomicBool,
}

impl Conn {
    /// Whether bytes of the stream may still come to this socket's reader:
    /// in TCP for want of room in the psock, taken and not judged, or judged
    /// and not yet in `ingress_msg`. Linux does all of it under the socket
    /// lock, where no reader sees it.
    fn moving(&self) -> bool {
        self.busy.load(Ordering::SeqCst)
            || self.psock.upgrade().is_some_and(|p| p.rx_pending())
            || (self.rx_on.load(Ordering::Acquire) && tcp::queued_bytes(self.tcb) != 0)
    }

    /// [`Self::moving`], for a reader that then waits: it is notified once
    /// that is over ([`Self::tell`]).
    fn unfinished(&self) -> bool {
        if !self.moving() {
            return false;
        }
        self.waited.store(true, Ordering::SeqCst);
        // It may have been over before the mark was there to see.
        self.moving()
    }

    /// `sk_psock_data_ready` for those that waited for the end of
    /// [`Self::moving`].
    fn tell(&self) {
        if self.waited.load(Ordering::SeqCst) && !self.moving() {
            self.waited.store(false, Ordering::SeqCst);
            crate::readiness::notify(u64::from(self.tcb));
        }
    }

    /// The psock left the connection, or judges its stream no more: whoever
    /// waited for it looks at TCP now.
    fn gone(&self) {
        if self.waited.swap(false, Ordering::SeqCst) {
            crate::readiness::notify(u64::from(self.tcb));
        }
    }
}

static CONNS: SharedRegistryLock<BTreeMap<u32, Arc<Conn>>> =
    SharedRegistryLock::new(BTreeMap::new());
static COUNT: AtomicUsize = AtomicUsize::new(0);

/// Whether any connection has a psock (one load on the TCP receive path).
#[inline]
pub fn any() -> bool {
    COUNT.load(Ordering::Relaxed) != 0
}

fn conn(tcb: u32) -> Option<Arc<Conn>> {
    if !any() {
        return None;
    }
    CONNS.lock().get(&tcb).cloned()
}

/// Give connection `tcb` the psock of its socket, in place of any earlier
/// one (`sock_map_init_proto`). True if someone waits for the bytes of the
/// earlier one: the caller then calls [`wake`], once it holds no lock.
#[must_use]
pub fn attach(tcb: u32, psock: &Arc<Psock>) -> bool {
    let c = Arc::new(Conn {
        tcb,
        psock: Arc::downgrade(psock),
        rx_on: AtomicBool::new(false),
        ingress: SharedRegistryLock::new(Ingress::default()),
        busy: AtomicBool::new(false),
        again: AtomicBool::new(false),
        waited: AtomicBool::new(false),
        last: AtomicBool::new(false),
        ended: AtomicBool::new(false),
    });
    let old = CONNS.lock().insert(tcb, c);
    match old {
        Some(old) => old.waited.swap(false, Ordering::SeqCst),
        None => {
            COUNT.fetch_add(1, Ordering::Relaxed);
            false
        }
    }
}

/// Wake whoever waits on connection `tcb` (see [`attach`]).
pub fn wake(tcb: u32) {
    crate::readiness::notify(u64::from(tcb));
}

/// Take `psock` off connection `tcb` (`tcp_bpf_update_proto` with
/// `restore`); the bytes it held for the reader go with it
/// (`__sk_psock_zap_ingress`).
pub fn detach(tcb: u32, psock: *const Psock) {
    let old = {
        let mut m = CONNS.lock();
        match m.get(&tcb) {
            Some(c) if c.psock.as_ptr() == psock => m.remove(&tcb),
            _ => None,
        }
    };
    if let Some(old) = old {
        COUNT.fetch_sub(1, Ordering::Relaxed);
        old.gone();
    }
}

/// `sk_psock_start_verdict` / `sk_psock_start_strp` (`on`) and their stop.
/// False when `psock` is not the connection's. Every byte TCP took came past
/// the verdict before a stop in Linux: what waits in TCP for room in a psock
/// that is released is judged first.
pub fn set_rx(tcb: u32, psock: *const Psock, on: bool) -> bool {
    let Some(c) = conn(tcb).filter(|c| c.psock.as_ptr() == psock) else {
        return false;
    };
    if on {
        c.last.store(false, Ordering::SeqCst);
        c.rx_on.store(true, Ordering::Release);
        return true;
    }
    if c.rx_on.load(Ordering::Acquire) {
        c.last.store(true, Ordering::SeqCst);
        data_ready(&c);
        c.rx_on.store(false, Ordering::Release);
    }
    // What TCP receives is ordinary data for the reader from now on.
    c.gone();
    true
}

/// `sk_psock_report_error`: `err` becomes the connection's `sk_err`.
pub fn report_error(tcb: u32, err: i32) {
    tcp::set_sk_err(tcb, err);
    crate::readiness::notify(u64::from(tcb));
}

/// The TCP stack processed a segment of `tcb`: `sk_data_ready` and
/// `sk_write_space` of a socket with a psock. A segment that ended the
/// connection (`tcp_time_wait`, `tcp_reset`) unhashed it first.
pub fn after_segment(tcb: u32) {
    let Some(c) = conn(tcb) else {
        return;
    };
    let gone = tcp::lookup_tcb(tcb)
        .is_none_or(|t| matches!(t.lock().state, TcpState::Closed | TcpState::TimeWait));
    if gone {
        unhash(tcb);
        return;
    }
    // `sk_psock_write_space`: the backlog waiting for send room moves on.
    if let Some(p) = c.psock.upgrade() {
        skmsg::pump(&p);
    }
    if c.rx_on.load(Ordering::Acquire) {
        data_ready(&c);
    }
}

/// `sock_map_unhash` and `sock_map_close`: the connection ended or its socket
/// closes, so it leaves every map, once the verdict saw all that TCP took
/// (see [`set_rx`]).
pub fn unhash(tcb: u32) {
    let Some(c) = conn(tcb) else {
        return;
    };
    c.ended.store(true, Ordering::SeqCst);
    data_ready(&c);
}

/// `sk_psock_verdict_data_ready` / `sk_psock_strp_data_ready`: judge the
/// stream bytes TCP holds, up to what the psock's backlog has room for, or all
/// of them if they are the [`Conn::last`] ones.
fn data_ready(c: &Conn) {
    c.again.store(true, Ordering::SeqCst);
    while c.again.load(Ordering::SeqCst) {
        if c.busy.swap(true, Ordering::SeqCst) {
            // The other CPU looks at `again` after it lets go.
            return;
        }
        while c.again.swap(false, Ordering::SeqCst) {
            let ended = c.ended.load(Ordering::SeqCst);
            if c.rx_on.load(Ordering::Acquire) {
                read_sock(c, ended || c.last.load(Ordering::SeqCst));
            }
            if ended {
                if let Some(p) = c.psock.upgrade() {
                    skmsg::release(&p);
                }
                detach(c.tcb, c.psock.as_ptr());
            }
        }
        c.busy.store(false, Ordering::SeqCst);
    }
    c.tell();
}

/// [`crate::skmsg::PsockSocket::psock_rx_progress`]: the psock's backlog
/// moved on. Take more of the stream, which reopens TCP's window, and tell a
/// reader that waited.
pub fn rx_progress(tcb: u32) {
    let Some(c) = conn(tcb) else {
        return;
    };
    if c.rx_on.load(Ordering::Acquire) {
        data_ready(&c);
    } else {
        c.tell();
    }
}

/// `tcp_read_skb` / `tcp_read_sock` into the psock; if this is the `last`
/// time, all that is here now, whatever room the psock has.
fn read_sock(c: &Conn, last: bool) {
    let Some(psock) = c.psock.upgrade() else {
        return;
    };
    let Some(_hold) = psock.rx_hold() else {
        return;
    };
    // The peer may go on sending as this makes room.
    let mut left = if last {
        tcp::queued_bytes(c.tcb)
    } else {
        usize::MAX
    };
    loop {
        if !last && !psock.rx_on() {
            return;
        }
        let queued = tcp::queued_bytes(c.tcb).min(CHUNK_MAX).min(left);
        if queued == 0 {
            return;
        }
        // Without room the rest stays in TCP, whose window closes; the psock
        // asks for more through [`rx_progress`].
        let len = if last { queued } else { psock.rx_room(queued) };
        if len == 0 {
            return;
        }
        let mut data = Vec::new();
        if data.try_reserve_exact(len).is_err() {
            skmsg::retry(&psock);
            return;
        }
        data.resize(len, 0);
        match tcp::recv_errno(c.tcb, &mut data) {
            Ok(n) if n > 0 => {
                data.truncate(n);
                left -= n;
            }
            _ => return,
        }
        skmsg::rx_take(&psock, data, 0);
    }
}

/// `sk_psock_queue_msg`: bytes for the socket's own reader, past every
/// program. Returns how many fit; `None` without a psock. Only the psock's
/// one drainer calls this.
pub fn ingress(tcb: u32, data: &[u8]) -> Option<usize> {
    let c = conn(tcb)?;
    let (n, joined) = {
        let mut q = c.ingress.lock();
        let n = data.len().min(PSOCK_BACKLOG_MAX.saturating_sub(q.len));
        (n, q.join(&data[..n]))
    };
    if n == 0 {
        return Some(0);
    }
    if !joined {
        let mut chunk = Vec::new();
        let ok = chunk.try_reserve_exact(n.max(INGRESS_CHUNK_MIN)).is_ok() && {
            chunk.extend_from_slice(&data[..n]);
            c.ingress.lock().push(chunk)
        };
        if !ok {
            // sk_psock_backlog: -EAGAIN, again a jiffy later.
            if let Some(p) = c.psock.upgrade() {
                skmsg::retry(&p);
            }
            return Some(0);
        }
    }
    // `sk_psock_data_ready`.
    crate::readiness::notify(u64::from(tcb));
    Some(n)
}

/// Read from `ingress_msg`, leaving the bytes there with `peek`
/// (`sk_msg_recvmsg`).
fn take(c: &Conn, buf: &mut [u8], peek: bool) -> usize {
    let mut q = c.ingress.lock();
    let n = q.copy(buf);
    if !peek {
        q.consume(n);
    }
    n
}

/// `tcp_bpf_recvmsg` and, with a receive verdict, `tcp_bpf_recvmsg_parser`.
/// `None`: there is no psock, or nothing for it to say, and TCP answers
/// (`tcp_recvmsg`). With a receive verdict only judged bytes are read. TCP's
/// error or end of stream comes after the last byte that may still be for
/// this reader: `EAGAIN` while TCP holds unjudged ones, or while some are on
/// their way through the psock.
///
/// # Errors
///
/// As `recv_errno`.
pub fn recv(tcb: u32, buf: &mut [u8], peek: bool) -> Option<Result<usize, i32>> {
    let c = conn(tcb)?;
    if buf.is_empty() {
        return Some(Ok(0));
    }
    // "We may have received data on the sk_receive_queue pre-accept": run
    // the data-ready again; a full backlog may have room now, too.
    let progress = || {
        if let Some(p) = c.psock.upgrade() {
            skmsg::pump(&p);
        }
        if c.rx_on.load(Ordering::Acquire) {
            data_ready(&c);
        }
    };
    let again = Some(Err(errno::EAGAIN as i32));
    progress();
    loop {
        let n = take(&c, buf, peek);
        if n > 0 {
            if !peek {
                progress();
            }
            return Some(Ok(n));
        }
        if c.unfinished() {
            return again;
        }
        if queued_in(&c) != 0 {
            continue;
        }
        if !c.rx_on.load(Ordering::Acquire) {
            return None;
        }
        match tcp::recv_peek_errno(tcb, &mut [0u8; 1]) {
            // Bytes that TCP gave away after the look at the psock above are
            // ahead of the end of the stream.
            Ok(0) if c.unfinished() => return again,
            Ok(0) if queued_in(&c) != 0 => {}
            Ok(0) => return Some(Ok(0)),
            // They came after that look: look again, which marks this reader
            // as waiting for them unless they are here by now.
            Ok(_) => {}
            Err(e) => return Some(Err(e)),
        }
    }
}

fn queued_in(c: &Conn) -> usize {
    c.ingress.lock().len
}

/// Bytes waiting in `ingress_msg` (`sk_msg_is_readable`).
pub fn queued(tcb: u32) -> usize {
    conn(tcb).map_or(0, |c| queued_in(&c))
}

/// What poll adds for a socket with a psock: the bytes in `ingress_msg`
/// (`sk_msg_is_readable`), and whether TCP's own bytes or end of stream
/// cannot be read yet, as [`recv`] still answers `EAGAIN`; the poller is
/// then notified when they can.
pub fn poll(tcb: u32) -> Option<(usize, bool)> {
    let c = conn(tcb)?;
    let blocked = c.unfinished();
    Some((queued_in(&c), blocked))
}

/// `tcp_bpf_ioctl` for `SIOCINQ`: the bytes in `ingress_msg`, and whether
/// TCP's own queue is left out because a verdict judges it first.
pub fn inq(tcb: u32) -> Option<(u32, bool)> {
    let c = conn(tcb)?;
    let len = queued_in(&c) as u32;
    Some((len, c.rx_on.load(Ordering::Acquire)))
}
