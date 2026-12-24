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
//! ([`skmsg::rx_input`]); what the verdict passes, and what other sockets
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

use narf_lib::{errno, sync::IrqSafeSpinLock};

use crate::skmsg::{self, Psock, PSOCK_BACKLOG_MAX};
use crate::tcp::core as tcp;
use crate::tcp::state_machine::TcpState;

/// Most stream bytes judged as one chunk: an skb of TCP's receive queue
/// (`tcp_try_coalesce` joins segments up to about this).
const CHUNK_MAX: usize = 64 * 1024;

/// One connection with a psock.
struct Conn {
    tcb: u32,
    psock: Weak<Psock>,
    /// The psock's data-ready took over (`psock->saved_data_ready` set).
    rx_on: AtomicBool,
    /// `psock->ingress_msg`, at most [`PSOCK_BACKLOG_MAX`] bytes; TCP's
    /// receive window bounds what waits behind it.
    ingress: IrqSafeSpinLock<VecDeque<u8>>,
    /// One CPU at a time takes the stream, so that it is judged in order;
    /// `again` tells it that more came.
    busy: AtomicBool,
    again: AtomicBool,
    /// Bytes taken from TCP that [`skmsg::rx_input`] had no room for, as a
    /// redirect filled the backlog meanwhile. Only the `busy` CPU looks at
    /// it.
    carry: IrqSafeSpinLock<Vec<u8>>,
}

static CONNS: IrqSafeSpinLock<BTreeMap<u32, Arc<Conn>>> = IrqSafeSpinLock::new(BTreeMap::new());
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
/// one (`sock_map_init_proto`).
pub fn attach(tcb: u32, psock: &Arc<Psock>) {
    let c = Arc::new(Conn {
        tcb,
        psock: Arc::downgrade(psock),
        rx_on: AtomicBool::new(false),
        ingress: IrqSafeSpinLock::new(VecDeque::new()),
        busy: AtomicBool::new(false),
        again: AtomicBool::new(false),
        carry: IrqSafeSpinLock::new(Vec::new()),
    });
    if CONNS.lock().insert(tcb, c).is_none() {
        COUNT.fetch_add(1, Ordering::Relaxed);
    }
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
    if old.is_some() {
        COUNT.fetch_sub(1, Ordering::Relaxed);
    }
}

/// `sk_psock_start_verdict` / `sk_psock_start_strp` (`on`) and their stop.
/// False when the connection has no psock.
pub fn set_rx(tcb: u32, on: bool) -> bool {
    let Some(c) = conn(tcb) else {
        return false;
    };
    c.rx_on.store(on, Ordering::Release);
    true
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

/// `sock_map_unhash`: the connection ended, so its socket leaves every map.
pub fn unhash(tcb: u32) {
    let Some(c) = conn(tcb) else {
        return;
    };
    if let Some(p) = c.psock.upgrade() {
        skmsg::release(&p);
    }
    detach(tcb, c.psock.as_ptr());
}

/// `sk_psock_verdict_data_ready` / `sk_psock_strp_data_ready`: judge the
/// stream bytes TCP holds, up to what the psock's backlog has room for.
fn data_ready(c: &Conn) {
    c.again.store(true, Ordering::SeqCst);
    while c.again.load(Ordering::SeqCst) {
        if c.busy.swap(true, Ordering::SeqCst) {
            // The other CPU looks at `again` after it lets go.
            return;
        }
        while c.again.swap(false, Ordering::SeqCst) {
            read_sock(c);
        }
        c.busy.store(false, Ordering::SeqCst);
    }
}

/// `tcp_read_skb` / `tcp_read_sock` into the psock.
fn read_sock(c: &Conn) {
    let Some(psock) = c.psock.upgrade() else {
        return;
    };
    loop {
        let mut data = core::mem::take(&mut *c.carry.lock());
        if data.is_empty() {
            let room = PSOCK_BACKLOG_MAX.saturating_sub(psock.backlog_bytes());
            let len = tcp::queued_bytes(c.tcb).min(room).min(CHUNK_MAX);
            if len == 0 {
                return;
            }
            data.resize(len, 0);
            match tcp::recv_errno(c.tcb, &mut data) {
                Ok(n) if n > 0 => data.truncate(n),
                _ => return,
            }
        }
        match skmsg::rx_input(&psock, &data, 0) {
            // The programs stopped after the bytes left TCP: they are
            // ordinary received data (`sk_psock_verdict_apply`, `SK_PASS`).
            None => {
                c.ingress.lock().extend(data);
                crate::readiness::notify(u64::from(c.tcb));
            }
            Some(n) if n < data.len() => {
                data.drain(..n);
                *c.carry.lock() = data;
                return;
            }
            Some(_) => {}
        }
    }
}

/// `sk_psock_queue_msg`: bytes for the socket's own reader, past every
/// program. Returns how many fit; `None` without a psock.
pub fn ingress(tcb: u32, data: &[u8]) -> Option<usize> {
    let c = conn(tcb)?;
    let n = {
        let mut q = c.ingress.lock();
        let n = data.len().min(PSOCK_BACKLOG_MAX.saturating_sub(q.len()));
        q.extend(&data[..n]);
        n
    };
    if n > 0 {
        // `sk_psock_data_ready`.
        crate::readiness::notify(u64::from(tcb));
    }
    Some(n)
}

/// Copy from `ingress_msg`, leaving the bytes there with `peek`
/// (`sk_msg_recvmsg`).
fn take(c: &Conn, buf: &mut [u8], peek: bool) -> usize {
    let mut q = c.ingress.lock();
    let n = buf.len().min(q.len());
    let (a, b) = q.as_slices();
    let first = n.min(a.len());
    buf[..first].copy_from_slice(&a[..first]);
    buf[first..n].copy_from_slice(&b[..n - first]);
    if !peek {
        q.drain(..n);
    }
    n
}

/// `tcp_bpf_recvmsg` and, with a receive verdict, `tcp_bpf_recvmsg_parser`.
/// `None`: there is no psock, or nothing for it to say, and TCP answers
/// (`tcp_recvmsg`). With a receive verdict only judged bytes are read:
/// `EAGAIN` while TCP holds unjudged ones, and TCP's error or end of stream
/// once it holds none.
///
/// # Errors
///
/// As `recv_errno`.
pub fn recv(tcb: u32, buf: &mut [u8], peek: bool) -> Option<Result<usize, i32>> {
    let c = conn(tcb)?;
    if buf.is_empty() {
        return Some(Ok(0));
    }
    let rx_on = c.rx_on.load(Ordering::Acquire);
    // "We may have received data on the sk_receive_queue pre-accept": run
    // the data-ready again; a full backlog may have room now, too.
    let progress = || {
        if let Some(p) = c.psock.upgrade() {
            skmsg::pump(&p);
        }
        if rx_on {
            data_ready(&c);
        }
    };
    progress();
    let n = take(&c, buf, peek);
    if n > 0 {
        if !peek {
            progress();
        }
        return Some(Ok(n));
    }
    if !rx_on {
        return None;
    }
    Some(match tcp::recv_peek_errno(tcb, &mut [0u8; 1]) {
        Ok(0) => Ok(0),
        Ok(_) => Err(errno::EAGAIN as i32),
        Err(e) => Err(e),
    })
}

/// Bytes waiting in `ingress_msg` (`sk_msg_is_readable`).
pub fn queued(tcb: u32) -> usize {
    conn(tcb).map_or(0, |c| c.ingress.lock().len())
}

/// `tcp_bpf_ioctl` for `SIOCINQ`: the bytes in `ingress_msg`, and whether
/// TCP's own queue is left out because a verdict judges it first.
pub fn inq(tcb: u32) -> Option<(u32, bool)> {
    let c = conn(tcb)?;
    let len = c.ingress.lock().len() as u32;
    Some((len, c.rx_on.load(Ordering::Acquire)))
}
