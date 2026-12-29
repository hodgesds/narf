// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) 2017 - 2018 Covalent IO, Inc. http://covalent.io
// Linux sources for portions of this file:
// - net/core/skmsg.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/core/skmsg.c
//   Original authors: Covalent IO, Inc.
//   sk_psock_map_verd, sk_psock_msg_verdict, sk_psock_verdict_apply,
//   sk_psock_skb_redirect and the strparser/verdict receive split.
// - net/ipv4/tcp_bpf.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/ipv4/tcp_bpf.c
//   Original authors: Covalent IO, Inc.
//   tcp_bpf_sendmsg and tcp_bpf_send_verdict: apply-bytes and cork-bytes
//   accounting, the pass / redirect / drop arms and their `copied`
//   adjustments, bpf_tcp_ingress.
// - net/core/sock_map.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/core/sock_map.c
//   Original authors: Covalent IO, Inc.
//   sock_map_link's -EBUSY program-conflict rule, sock_map_del_link,
//   sock_map_remove_links.
// Related Linux source (v7.3-rc4): include/linux/skmsg.h,
// Documentation/bpf/map_sockmap.rst.
// Modified for NARF (Rust rewrite). Attribution updated 2026-12-16.
// Linux kernel credits: see LICENSES.md.

//! `sk_psock`: the per-socket state behind sockmap and sockhash.
//!
//! A TCP socket put into a `BPF_MAP_TYPE_SOCKMAP` / `SOCKHASH` gets a
//! [`Psock`]. The map's programs are copied into it when the socket is added
//! (programs attached to a map later apply to sockets added after them, as in
//! Linux), and the psock runs them on the socket's data:
//!
//! * **Send** — [`sendmsg`] runs the `BPF_SK_MSG_VERDICT` program over each
//!   message the application writes, with `tcp_bpf_send_verdict`'s
//!   apply-bytes / cork-bytes accounting, and passes the bytes to TCP,
//!   redirects them to another socket's ingress or egress, or drops them
//!   (`-EACCES` for the dropped part).
//! * **Receive** — [`rx_input`] takes the stream bytes arriving for the
//!   socket. With a `BPF_SK_SKB_STREAM_PARSER` and a `STREAM_VERDICT` the
//!   parser cuts the stream into messages ([`crate::strparser`]) and the
//!   verdict judges each; with only a `STREAM_VERDICT` or a
//!   `BPF_SK_SKB_VERDICT`, each received chunk is judged as it arrives. A
//!   pass queues the bytes for the socket's own reader (Linux's
//!   `ingress_msg`), a redirect hands them to another psock's backlog for its
//!   ingress or egress, a drop discards them.
//!
//! The socket and the programs are reached through two traits, so this module
//! knows neither NARF's socket layer ([`PsockSocket`]) nor its BPF runtime
//! ([`PsockProg`]); the maps holding a psock are reached through
//! [`PsockMap`], so closing a socket removes it from every map
//! (`sock_map_remove_links`).
//!
//! ## Queues and bounds
//!
//! Each psock has a backlog (Linux's `ingress_skb` plus the work item that
//! drains it) in three queues that move independently of each other:
//!
//! * **input** — received stream bytes still to be judged, and in front of
//!   them the judged messages whose redirect target has no room yet;
//! * **ingress** — judged bytes for this socket's reader, its own and those
//!   other sockets redirect to it;
//! * **egress** — judged bytes to send out of this socket.
//!
//! So a socket that cannot send still has its received stream judged, and two
//! sockets that redirect to each other cannot block one another.
//!
//! The bytes of its own stream (input, and what of it passed into ingress),
//! the bytes redirected into ingress and those in egress are bounded by
//! [`PSOCK_BACKLOG_MAX`] each. A redirect to a full target waits at the head
//! of its source's input and is tried again once the target has room; stream
//! input past the bound is refused, which closes the sender's window. Linux
//! has no such bound: `sk_psock_skb_redirect` queues without one.
//!
//! The backlog is drained synchronously, by whoever puts work in it, makes
//! room for it or reads the socket ([`pump`]), one drainer at a time per
//! psock. Redirect chains recurse at most [`MAX_REDIRECT_DEPTH`] psocks deep;
//! past that, and past the item budget of one drain, the psock's work item
//! goes on (`sk_psock_backlog`).
//!
//! A psock that is released ([`release`]) judges what it took of the stream to
//! its end, as Linux did when it arrived, and its redirects still reach their
//! targets, waiting for room if they have to.

use alloc::collections::VecDeque;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use narf_lib::sync::IrqSafeSpinLock;
use narf_scheduler::workqueue::{self, DelayedWork, WorkFn, WorkRef};

use crate::strparser::{StrParser, StrpCallbacks};

/// `enum sk_action`: `SK_DROP`.
pub const SK_DROP: u32 = 0;
/// `enum sk_action`: `SK_PASS`.
pub const SK_PASS: u32 = 1;
/// `BPF_F_INGRESS`: a redirect delivers to the target's receive side.
pub const BPF_F_INGRESS: u64 = 1;

/// Largest message one SK_MSG verdict judges: `MAX_MSG_FRAGS` (17) elements,
/// rounded to sixteen 4 KiB pages. A larger write is judged in pieces of at
/// most this, as Linux's `sk_msg_alloc` returns `-ENOSPC` and the loop in
/// `tcp_bpf_sendmsg` takes the next piece.
pub const SK_MSG_MAX: usize = 16 * 4096;
/// Room past a message for `bpf_msg_push_data`. Linux allocates a page per
/// push; NARF reserves this much behind each message when it is built, so a
/// push never allocates on the program's run path and a push past it is
/// `-ENOMEM`.
pub const SK_MSG_PUSH_ROOM: usize = 4096;
/// Largest message the stream parser assembles (Linux: the socket's receive
/// buffer). A longer length is `-EMSGSIZE`.
pub const STRP_MAX_MSG: usize = 128 * 1024;
/// Bytes a psock's backlog may hold of its own received stream, of what other
/// sockets redirect to its reader, and of what waits to be sent out of it,
/// each.
pub const PSOCK_BACKLOG_MAX: usize = 256 * 1024;
/// How many psocks deep one redirect chain is drained in the same call.
pub const MAX_REDIRECT_DEPTH: u32 = 8;
/// Most bytes joined into one backlog item.
const BACKLOG_ITEM_MAX: usize = 64 * 1024;
/// Backlog items one drain handles before it leaves the rest to the work item.
const MAX_DRAIN_ROUNDS: usize = 256;

/// `-EAGAIN`.
const EAGAIN: i32 = 11;
/// `-EACCES`.
const EACCES: i32 = 13;
/// `-ENOMEM`.
const ENOMEM: i32 = 12;
/// `-EPIPE`.
const EPIPE: i32 = 32;
/// `-EBUSY`.
const EBUSY: i32 = 16;
/// `-EOPNOTSUPP`.
const EOPNOTSUPP: i32 = 95;

/// The socket fields `struct sk_msg_md` and `struct __sk_buff` expose, in
/// the byte order a BPF load of those fields sees.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct SkMeta {
    /// `AF_INET` or `AF_INET6`.
    pub family: u32,
    /// `skc_daddr`: the peer's IPv4 address in network byte order, as a
    /// native load of the `__be32` reads it.
    pub remote_ip4: u32,
    /// `skc_rcv_saddr`, likewise.
    pub local_ip4: u32,
    /// `skc_v6_daddr`, four network-order words.
    pub remote_ip6: [u32; 4],
    /// `skc_v6_rcv_saddr`, likewise.
    pub local_ip6: [u32; 4],
    /// `skc_dport`: the `__be16` peer port in the upper 16 bits on a
    /// little-endian machine, which is what Linux's context rewrite produces.
    pub remote_port: u32,
    /// `skc_num`: the local port in host byte order.
    pub local_port: u32,
}

impl SkMeta {
    /// The `remote_port` word for peer port `port` (host order).
    #[must_use]
    pub const fn remote_port_word(port: u16) -> u32 {
        (u16::from_ne_bytes(port.to_be_bytes()) as u32) << 16
    }

    /// A network-order address, as a native `__be32` load reads it.
    #[must_use]
    pub const fn ip4_word(addr: [u8; 4]) -> u32 {
        u32::from_ne_bytes(addr)
    }

    /// A network-order IPv6 address as four native `__be32` loads read it.
    #[must_use]
    pub const fn ip6_words(addr: [u8; 16]) -> [u32; 4] {
        [
            u32::from_ne_bytes([addr[0], addr[1], addr[2], addr[3]]),
            u32::from_ne_bytes([addr[4], addr[5], addr[6], addr[7]]),
            u32::from_ne_bytes([addr[8], addr[9], addr[10], addr[11]]),
            u32::from_ne_bytes([addr[12], addr[13], addr[14], addr[15]]),
        ]
    }
}

/// Where a redirect sends its bytes: the target psock, and whether to its
/// receive side (`BPF_F_INGRESS`) or out of it.
#[derive(Clone, Debug)]
pub struct Redirect {
    /// The socket a map held when the helper ran.
    pub target: Arc<Psock>,
    /// `BPF_F_INGRESS`.
    pub ingress: bool,
}

/// One message on its way through an SK_MSG verdict (`struct sk_msg`).
///
/// The bytes are contiguous. `buf` is zero-filled past `size` up to its
/// length, which is the room `bpf_msg_push_data` may grow into; the program
/// sees `[data, data_end)` and the helpers move that window.
#[derive(Debug)]
pub struct SkMsg {
    /// Backing store; `buf.len()` is the capacity.
    pub buf: Vec<u8>,
    /// Message length (`sg.size`).
    pub size: usize,
    /// The window's start (`data`), an offset into `buf`.
    pub data: usize,
    /// The window's end (`data_end`).
    pub data_end: usize,
    /// `bpf_msg_apply_bytes`.
    pub apply_bytes: u32,
    /// `bpf_msg_cork_bytes`.
    pub cork_bytes: u32,
    /// `bpf_msg_redirect_map` / `_hash`, set by the program's run.
    pub redir: Option<Redirect>,
}

impl SkMsg {
    /// An empty message (`sk_msg_init`).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            buf: Vec::new(),
            size: 0,
            data: 0,
            data_end: 0,
            apply_bytes: 0,
            cork_bytes: 0,
            redir: None,
        }
    }

    /// The message's bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.buf[..self.size]
    }

    /// Append `more`, keeping [`SK_MSG_PUSH_ROOM`] spare behind the end.
    ///
    /// # Errors
    ///
    /// `ENOMEM` if the larger buffer cannot be allocated.
    pub fn append(&mut self, more: &[u8]) -> Result<(), i32> {
        let need = self.size + more.len() + SK_MSG_PUSH_ROOM;
        if self.buf.len() < need {
            self.buf
                .try_reserve(need - self.buf.len())
                .map_err(|_| ENOMEM)?;
            self.buf.resize(need, 0);
        }
        self.buf[self.size..self.size + more.len()].copy_from_slice(more);
        self.size += more.len();
        self.reset_window();
        Ok(())
    }

    /// Drop the first `n` bytes (sent), keeping the rest.
    pub fn consume(&mut self, n: usize) {
        let n = n.min(self.size);
        self.buf.copy_within(n..self.size, 0);
        let end = self.size;
        self.size -= n;
        self.buf[self.size..end].fill(0);
        self.reset_window();
    }

    /// Free every byte (`sk_msg_free`), returning how many there were.
    pub fn free(&mut self) -> usize {
        let n = self.size;
        self.buf.fill(0);
        self.size = 0;
        self.reset_window();
        n
    }

    /// `sk_msg_compute_data_pointers`: the window covers the whole message.
    pub fn reset_window(&mut self) {
        self.data = 0;
        self.data_end = self.size;
    }
}

impl Default for SkMsg {
    fn default() -> Self {
        Self::new()
    }
}

/// One received message on its way through an SK_SKB verdict.
#[derive(Debug)]
pub struct SkSkb {
    /// The message bytes (`skb->data`, linear).
    pub data: Vec<u8>,
    /// `bpf_sk_redirect_map` / `_hash`, set by the program's run.
    pub redir: Option<Redirect>,
}

/// A program a psock runs. NARF's BPF runtime implements it for its loaded
/// programs; the psock never sees anything but this.
pub trait PsockProg: Send + Sync + core::fmt::Debug {
    /// The program's id, for `BPF_PROG_QUERY` and diagnostics.
    fn prog_id(&self) -> u32;
    /// Run a `BPF_PROG_TYPE_SK_MSG` program over `msg`, returning its 32-bit
    /// result. The program's helpers update `msg` (window, size, apply and
    /// cork bytes, redirect). A program that cannot run answers [`SK_DROP`].
    fn run_msg(&self, msg: &mut SkMsg, meta: &SkMeta) -> u32;
    /// Run a `BPF_PROG_TYPE_SK_SKB` verdict over `skb`, returning its result.
    fn run_skb_verdict(&self, skb: &mut SkSkb, meta: &SkMeta) -> u32;
    /// Run a `BPF_PROG_TYPE_SK_SKB` stream parser over the head of the
    /// message in progress, returning its length, `0` or a negative errno.
    fn run_skb_parser(&self, head: &[u8], meta: &SkMeta) -> i64;
}

/// The socket a psock belongs to.
pub trait PsockSocket: Send + Sync {
    /// Queue `data` for this socket's own reader, past every program
    /// (`sk_psock_queue_msg` onto `ingress_msg`). Returns the bytes taken;
    /// fewer than offered when the receive side is full. `None` when the
    /// socket has no receive queue a psock can feed: the bytes are dropped.
    fn psock_ingress(&self, data: &[u8]) -> Option<usize>;
    /// Send `data` out of this socket past its SK_MSG program
    /// (`tcp_bpf_push` / `skb_send_sock`). `depth` is the redirect depth the
    /// send happens at, for the receiving psock's bound. Returns the bytes
    /// TCP took; fewer than offered when it is full.
    ///
    /// # Errors
    ///
    /// A positive errno when nothing can be sent (`EPIPE`, …).
    fn psock_egress(&self, data: &[u8], depth: u32) -> Result<usize, i32>;
    /// The fields the program contexts expose.
    fn psock_meta(&self) -> SkMeta;
    /// Start (`on`) or stop delivering this socket's received stream to
    /// [`rx_input`] of `psock`. Returns whether the socket can: a socket whose
    /// receive path has no hook runs no receive programs. A stop does nothing
    /// while the stream is another psock's: a socket that left its last map
    /// may be in one again before the old psock is through with it.
    fn psock_set_rx(&self, psock: &Arc<Psock>, on: bool) -> bool;
    /// Stream input or judged bytes that this socket was told to wait for
    /// ([`Psock::rx_room`], [`Psock::rx_pending`]) have moved: there may be
    /// room for more of its stream, and a reader may look again. Called while
    /// the psock is drained; must not wait.
    fn psock_rx_progress(&self) {}
    /// `sk_psock_report_error`: a redirect out of this socket failed for good
    /// with the positive errno `err`, which the socket now has to report
    /// (`sk_err`).
    fn psock_error(&self, _err: i32) {}
    /// `psock` was released: forget it, so that adding the socket to a map
    /// again makes a fresh one.
    fn psock_detach(&self, psock: &Psock);
}

/// A map that holds psocks, reached back from a psock on removal.
pub trait PsockMap: Send + Sync {
    /// Remove the entry at `key` if it still holds `psock`
    /// (`sock_map_delete_from_link` / `sock_hash_delete_from_link`).
    fn unlink(&self, key: &[u8], psock: &Psock);
}

/// The programs one psock runs (`struct sk_psock_progs`).
#[derive(Clone, Default)]
pub struct PsockProgs {
    /// `BPF_SK_MSG_VERDICT` (Linux's `msg_parser`).
    pub msg_verdict: Option<Arc<dyn PsockProg>>,
    /// `BPF_SK_SKB_STREAM_PARSER`.
    pub stream_parser: Option<Arc<dyn PsockProg>>,
    /// `BPF_SK_SKB_STREAM_VERDICT`.
    pub stream_verdict: Option<Arc<dyn PsockProg>>,
    /// `BPF_SK_SKB_VERDICT`.
    pub skb_verdict: Option<Arc<dyn PsockProg>>,
}

impl core::fmt::Debug for PsockProgs {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let id = |p: &Option<Arc<dyn PsockProg>>| p.as_ref().map(|p| p.prog_id());
        f.debug_struct("PsockProgs")
            .field("msg_verdict", &id(&self.msg_verdict))
            .field("stream_parser", &id(&self.stream_parser))
            .field("stream_verdict", &id(&self.stream_verdict))
            .field("skb_verdict", &id(&self.skb_verdict))
            .finish()
    }
}

impl PsockProgs {
    /// Whether any receive-side program is set.
    #[must_use]
    pub fn has_rx(&self) -> bool {
        self.stream_verdict.is_some() || self.skb_verdict.is_some()
    }
}

/// One map entry holding a psock (`struct sk_psock_link`).
struct PsockLink {
    map: Weak<dyn PsockMap>,
    key: Vec<u8>,
    /// The map had a receive verdict when the socket was added, so removing
    /// this link stops the psock's receive side (`sock_map_del_link`).
    rx: bool,
}

impl core::fmt::Debug for PsockLink {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PsockLink")
            .field("key", &self.key)
            .field("rx", &self.rx)
            .finish_non_exhaustive()
    }
}

/// The verdict state of the send side (`psock->eval` and friends).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
enum Eval {
    /// `__SK_NONE`: the next message runs the program.
    #[default]
    None,
    /// `__SK_PASS`.
    Pass,
    /// `__SK_REDIRECT`.
    Redirect,
    /// `__SK_DROP`.
    Drop,
}

#[derive(Debug, Default)]
struct TxState {
    eval: Eval,
    apply_bytes: u32,
    cork_bytes: u32,
    cork: Option<SkMsg>,
    redir: Option<Redirect>,
}

/// One item of a psock's input queue.
#[derive(Debug)]
enum Input {
    /// Received stream bytes not yet judged.
    Raw(Vec<u8>),
    /// A judged message on its way to another socket.
    Redirect(Redirect, Vec<u8>),
}

#[derive(Debug, Default)]
struct PsockInner {
    progs: PsockProgs,
    links: Vec<PsockLink>,
    /// The receive side runs (`saved_data_ready` set).
    rx_on: bool,
    /// The stream parser, while a parser and a stream verdict are set.
    strp: Option<StrParser>,
    /// This socket's received stream, in order.
    input: VecDeque<Input>,
    /// Bytes of its own stream here: `input`, and what passed into `ingress`.
    input_bytes: usize,
    /// Judged bytes for this socket's reader; `true` for its own stream's.
    ingress: VecDeque<(Vec<u8>, bool)>,
    /// Bytes other sockets redirected into `ingress`.
    ingress_bytes: usize,
    /// Judged bytes to send out of this socket.
    egress: VecDeque<Vec<u8>>,
    egress_bytes: usize,
    /// Raw input and ingress items not yet dealt with, the one being worked
    /// on included: what this socket's reader may still get.
    for_reader: usize,
    /// The socket waits for [`PsockSocket::psock_rx_progress`].
    rx_wait: bool,
    /// Psocks whose input is blocked by a redirect to this one. They stay
    /// alive for it: what a released one still has is this one's in Linux.
    waiters: Vec<Arc<Psock>>,
    /// `SK_PSOCK_TX_ENABLED` is clear: a redirect out of the socket failed
    /// for good, and nothing more is taken.
    broken: bool,
    /// Holders of [`Psock::rx_hold`].
    holds: usize,
    /// What the programs see of the socket, for bytes judged once it is gone.
    /// The addresses of a connection do not change.
    meta: SkMeta,
}

/// What [`PsockInner::zap`] took out of a psock.
struct Zapped {
    ingress: VecDeque<(Vec<u8>, bool)>,
    egress: VecDeque<Vec<u8>>,
    waiters: Vec<Arc<Psock>>,
}

impl Zapped {
    fn bytes(&self) -> usize {
        let ingress: usize = self.ingress.iter().map(|(data, _)| data.len()).sum();
        ingress + self.egress.iter().map(Vec::len).sum::<usize>()
    }
}

impl PsockInner {
    /// `data` left `ingress` for the reader, or was dropped.
    fn uncharge_ingress(&mut self, own: bool, n: usize) {
        let bytes = if own {
            &mut self.input_bytes
        } else {
            &mut self.ingress_bytes
        };
        *bytes = bytes.saturating_sub(n);
    }

    /// Queue judged bytes for the reader, joining them to the last item where
    /// that is cheap: a reader sees one stream (`__sk_msg_recvmsg`).
    fn push_ingress(&mut self, data: Vec<u8>, own: bool) {
        if own {
            self.input_bytes += data.len();
        } else {
            self.ingress_bytes += data.len();
        }
        if let Some((last, last_own)) = self.ingress.back_mut() {
            if *last_own == own {
                if let Err(data) = join(last, data) {
                    self.ingress.push_back((data, own));
                    self.for_reader += 1;
                }
                return;
            }
        }
        self.ingress.push_back((data, own));
        self.for_reader += 1;
    }

    fn push_egress(&mut self, data: Vec<u8>) {
        self.egress_bytes += data.len();
        match self.egress.back_mut() {
            Some(last) => {
                if let Err(data) = join(last, data) {
                    self.egress.push_back(data);
                }
            }
            None => self.egress.push_back(data),
        }
    }

    /// `__sk_psock_zap_ingress`: take out the judged bytes that wait for the
    /// reader and to be sent, and the psocks that waited for room.
    fn zap(&mut self) -> Zapped {
        let ingress = core::mem::take(&mut self.ingress);
        for (data, own) in &ingress {
            self.uncharge_ingress(*own, data.len());
        }
        self.for_reader = self.for_reader.saturating_sub(ingress.len());
        self.egress_bytes = 0;
        Zapped {
            ingress,
            egress: core::mem::take(&mut self.egress),
            waiters: core::mem::take(&mut self.waiters),
        }
    }
}

/// Why [`Psock::enqueue`] did not take a message.
enum Refused {
    /// There is no room now. The message, for later.
    Full(Vec<u8>),
    /// The psock takes none any more (`SK_PSOCK_TX_ENABLED` is clear).
    Closed,
}

/// Append the small `data` to `last` if they fit one backlog item, so that a
/// stream of tiny messages does not become as many allocations.
fn join(last: &mut Vec<u8>, data: Vec<u8>) -> Result<(), Vec<u8>> {
    if last.len() + data.len() > BACKLOG_ITEM_MAX || last.try_reserve(data.len()).is_err() {
        return Err(data);
    }
    last.extend_from_slice(&data);
    Ok(())
}

/// A copy of `data`, or `None` without the memory for it.
fn copy_of(data: &[u8]) -> Option<Vec<u8>> {
    let mut v = Vec::new();
    v.try_reserve_exact(data.len()).ok()?;
    v.extend_from_slice(data);
    Some(v)
}

/// Counters for one psock.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct PsockStats {
    /// Bytes lost to a dead target or a socket that cannot send any more, or
    /// left for the reader when the psock was released.
    pub drops: u64,
    /// Messages the stream parser delivered to the verdict.
    pub strp_msgs: u64,
    /// The errno that stopped the stream parser, or `0`.
    pub strp_err: i32,
}

/// Psock ids, `1..`. 0 is never handed out.
static NEXT_ID: AtomicU32 = AtomicU32::new(1);

/// The per-socket sockmap state (`struct sk_psock`).
pub struct Psock {
    id: u32,
    cookie: u64,
    listener: bool,
    sock: narf_lib::tcb_arena::TcbWeak<dyn PsockSocket>,
    inner: IrqSafeSpinLock<PsockInner>,
    tx: IrqSafeSpinLock<TxState>,
    /// One sender at a time runs the send verdict (`lock_sock`).
    tx_busy: AtomicBool,
    /// One drainer at a time works the backlog; `rx_again` tells it that
    /// there is something new to look at.
    rx_busy: AtomicBool,
    rx_again: AtomicBool,
    /// `psock->work`. Queued, it holds a strong reference to the psock.
    work: DelayedWork,
    /// The last reference to the socket, left to the work item by
    /// [`put_socket`].
    last_ref: IrqSafeSpinLock<Option<narf_lib::tcb_arena::TcbArc<dyn PsockSocket>>>,
    /// Id of the psock whose `waiters` hold this one, or 0.
    parked_on: AtomicU32,
    /// Released: the socket closed or left every map.
    dead: AtomicBool,
    drops: AtomicU64,
    strp_msgs: AtomicU64,
    strp_err: AtomicU32,
}

impl core::fmt::Debug for Psock {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Psock")
            .field("id", &self.id)
            .field("cookie", &self.cookie)
            .field("listener", &self.listener)
            .field("dead", &self.dead.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl Psock {
    /// A psock for `sock` (`sk_psock_init`). `cookie` is the socket's
    /// `SO_COOKIE`, which a syscall lookup returns; `listener` marks a TCP
    /// listener, which a redirect may not target.
    #[must_use]
    pub fn new(
        sock: narf_lib::tcb_arena::TcbWeak<dyn PsockSocket>,
        cookie: u64,
        listener: bool,
    ) -> Arc<Self> {
        let mut id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        if id == 0 {
            id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        }
        Arc::new(Self {
            id,
            cookie,
            listener,
            sock,
            inner: IrqSafeSpinLock::new(PsockInner::default()),
            tx: IrqSafeSpinLock::new(TxState::default()),
            tx_busy: AtomicBool::new(false),
            rx_busy: AtomicBool::new(false),
            rx_again: AtomicBool::new(false),
            work: DelayedWork::new(WorkFn::Sync(backlog_work), false),
            last_ref: IrqSafeSpinLock::new(None),
            parked_on: AtomicU32::new(0),
            dead: AtomicBool::new(false),
            drops: AtomicU64::new(0),
            strp_msgs: AtomicU64::new(0),
            strp_err: AtomicU32::new(0),
        })
    }

    /// This psock's id.
    #[must_use]
    pub const fn id(&self) -> u32 {
        self.id
    }

    /// The socket's cookie.
    #[must_use]
    pub const fn cookie(&self) -> u64 {
        self.cookie
    }

    /// Whether the socket is a TCP listener.
    #[must_use]
    pub const fn is_listener(&self) -> bool {
        self.listener
    }

    /// Whether the psock still belongs to a live socket in some map.
    #[must_use]
    pub fn is_live(&self) -> bool {
        !self.dead.load(Ordering::Acquire)
    }

    /// `sock_map_redirect_allowed`: a live socket that is not a listener.
    #[must_use]
    pub fn redirect_allowed(&self) -> bool {
        self.is_live() && !self.listener
    }

    /// The socket, while it is open.
    #[must_use]
    pub fn socket(&self) -> Option<narf_lib::tcb_arena::TcbArc<dyn PsockSocket>> {
        self.sock.upgrade()
    }

    /// The counters.
    #[must_use]
    pub fn stats(&self) -> PsockStats {
        PsockStats {
            drops: self.drops.load(Ordering::Relaxed),
            strp_msgs: self.strp_msgs.load(Ordering::Relaxed),
            strp_err: self.strp_err.load(Ordering::Relaxed) as i32,
        }
    }

    /// The SK_MSG verdict program, if one runs on this socket's sends.
    #[must_use]
    pub fn msg_prog(&self) -> Option<Arc<dyn PsockProg>> {
        if !self.is_live() {
            return None;
        }
        self.inner.lock().progs.msg_verdict.clone()
    }

    /// Whether the receive side runs programs.
    #[must_use]
    pub fn rx_on(&self) -> bool {
        self.is_live() && self.inner.lock().rx_on
    }

    /// A snapshot of the programs.
    #[must_use]
    pub fn progs(&self) -> PsockProgs {
        self.inner.lock().progs.clone()
    }

    /// Number of map entries holding this psock.
    #[must_use]
    pub fn link_count(&self) -> usize {
        self.inner.lock().links.len()
    }

    /// `sock_map_link` and `sock_map_add_link`: take `progs` (a map's
    /// programs) for this socket and record that the map holds it at `key`.
    ///
    /// # Errors
    ///
    /// `EBUSY` if this psock already runs a program of a kind `progs` sets,
    /// including the stream and skb verdicts, which exclude each other;
    /// `EOPNOTSUPP` if a receive verdict cannot run as the socket's receive
    /// path takes none (its connection ended). The psock is left as it was.
    pub fn link(
        self: &Arc<Self>,
        map: Weak<dyn PsockMap>,
        key: Vec<u8>,
        progs: &PsockProgs,
    ) -> Result<(), i32> {
        if !self.is_live() {
            return Err(EPIPE);
        }
        // `sock_map_link`: a listener only holds a place for redirects by
        // reuseport programs; it takes no programs (`no_progs`).
        let none = PsockProgs::default();
        let progs = if self.listener { &none } else { progs };
        let undo = (map.as_ptr() as *const (), key.clone());
        let meta = self
            .socket()
            .filter(|_| progs.has_rx())
            .map(|sock| sock.psock_meta());
        let start_rx = {
            let mut g = self.inner.lock();
            let have = &g.progs;
            let conflict = (progs.msg_verdict.is_some() && have.msg_verdict.is_some())
                || (progs.stream_parser.is_some() && have.stream_parser.is_some())
                || (progs.skb_verdict.is_some() && have.stream_verdict.is_some())
                || (progs.skb_verdict.is_some() && have.skb_verdict.is_some())
                || (progs.stream_verdict.is_some() && have.skb_verdict.is_some())
                || (progs.stream_verdict.is_some() && have.stream_verdict.is_some());
            if conflict {
                return Err(EBUSY);
            }
            let p = &mut g.progs;
            if progs.msg_verdict.is_some() {
                p.msg_verdict.clone_from(&progs.msg_verdict);
            }
            if progs.stream_parser.is_some() {
                p.stream_parser.clone_from(&progs.stream_parser);
            }
            if progs.stream_verdict.is_some() {
                p.stream_verdict.clone_from(&progs.stream_verdict);
            }
            if progs.skb_verdict.is_some() {
                p.skb_verdict.clone_from(&progs.skb_verdict);
            }
            g.links.push(PsockLink {
                map,
                key,
                rx: progs.has_rx(),
            });
            if let Some(meta) = meta {
                g.meta = meta;
            }
            // sk_psock_start_strp / sk_psock_start_verdict, once.
            let start = !g.rx_on && g.progs.has_rx();
            if start {
                g.rx_on = true;
                g.strp = (g.progs.stream_parser.is_some() && g.progs.stream_verdict.is_some())
                    .then(|| StrParser::new(STRP_MAX_MSG));
            }
            start
        };
        if start_rx
            && self
                .socket()
                .is_some_and(|sock| !sock.psock_set_rx(self, true))
        {
            // No receive hook on this socket: its programs would never run,
            // and the caller must hear of it.
            self.undo_link(undo.0, &undo.1, progs);
            return Err(EOPNOTSUPP);
        }
        Ok(())
    }

    /// Take back a [`Self::link`] whose receive side could not start.
    fn undo_link(&self, map: *const (), key: &[u8], progs: &PsockProgs) {
        let mut old = PsockProgs::default();
        {
            let mut g = self.inner.lock();
            if let Some(i) = g
                .links
                .iter()
                .rposition(|l| l.map.as_ptr() as *const () == map && l.key == key)
            {
                g.links.remove(i);
            }
            g.rx_on = false;
            g.strp = None;
            let p = &mut g.progs;
            if progs.msg_verdict.is_some() {
                old.msg_verdict = p.msg_verdict.take();
            }
            if progs.stream_parser.is_some() {
                old.stream_parser = p.stream_parser.take();
            }
            if progs.stream_verdict.is_some() {
                old.stream_verdict = p.stream_verdict.take();
            }
            if progs.skb_verdict.is_some() {
                old.skb_verdict = p.skb_verdict.take();
            }
        }
        // As in [`finish`]: no lock is held while a program goes.
        drop(old);
    }

    /// `sock_map_del_link`: the map entry at `key` of `map` no longer holds
    /// this psock. Stops the receive side if that map brought a receive
    /// verdict. Returns whether the psock has no links left — the caller then
    /// releases it from its socket.
    pub fn unlink_from(self: &Arc<Self>, map: *const (), key: &[u8]) -> bool {
        // Dropped with no lock held, as in [`finish`].
        let mut old = PsockProgs::default();
        let (stop_rx, empty) = {
            let mut g = self.inner.lock();
            let mut stop_rx = false;
            if let Some(i) = g
                .links
                .iter()
                .position(|l| l.map.as_ptr() as *const () == map && l.key == key)
            {
                let link = g.links.remove(i);
                if link.rx && g.rx_on {
                    g.rx_on = false;
                    if let Some(mut s) = g.strp.take() {
                        s.stop();
                    }
                    // sk_psock_stop_strp / sk_psock_stop_verdict: the slots
                    // are free for another map's programs.
                    old.stream_parser = g.progs.stream_parser.take();
                    old.stream_verdict = g.progs.stream_verdict.take();
                    old.skb_verdict = g.progs.skb_verdict.take();
                    stop_rx = true;
                }
            }
            (stop_rx, g.links.is_empty())
        };
        if stop_rx {
            if let Some(sock) = self.socket() {
                let _ = sock.psock_set_rx(self, false);
                put_socket(self, sock);
            }
        }
        empty
    }

    /// `sk_psock_skb_redirect`'s queueing: `data` for this socket's reader
    /// (`ingress`) or to send out of it. Hands `data` back when that queue is
    /// full; `from` is then drained again once there is room.
    fn enqueue(
        &self,
        data: Vec<u8>,
        ingress: bool,
        from: Option<&Arc<Psock>>,
    ) -> Result<(), Refused> {
        let mut g = self.inner.lock();
        // Under the lock: what comes before a release is dealt with there.
        if g.broken || !self.is_live() {
            return Err(Refused::Closed);
        }
        let held = if ingress {
            g.ingress_bytes
        } else {
            g.egress_bytes
        };
        // An empty queue takes a message of any length.
        if held != 0 && held + data.len() > PSOCK_BACKLOG_MAX {
            if let Some(from) = from {
                if from.parked_on.swap(self.id, Ordering::AcqRel) != self.id {
                    g.waiters.push(Arc::clone(from));
                }
            }
            return Err(Refused::Full(data));
        }
        if ingress {
            g.push_ingress(data, false);
        } else {
            g.push_egress(data);
        }
        Ok(())
    }

    /// Keep the receive programs while the caller moves bytes from the
    /// socket's receive queue to [`rx_take`]: a release meanwhile waits for
    /// these bytes and judges them. `None` when no receive program runs.
    #[must_use]
    pub fn rx_hold(self: &Arc<Self>) -> Option<RxHold<'_>> {
        let mut g = self.inner.lock();
        if !g.rx_on {
            return None;
        }
        g.holds += 1;
        Some(RxHold(self))
    }

    fn idle(&self) -> bool {
        let g = self.inner.lock();
        g.input.is_empty() && g.ingress.is_empty() && g.egress.is_empty()
    }

    /// Bytes waiting in the backlog.
    #[must_use]
    pub fn backlog_bytes(&self) -> usize {
        let g = self.inner.lock();
        g.input_bytes + g.ingress_bytes + g.egress_bytes
    }

    /// How much of `want` stream bytes the backlog has room for. When that is
    /// less, the socket hears [`PsockSocket::psock_rx_progress`] later.
    #[must_use]
    pub fn rx_room(&self, want: usize) -> usize {
        let mut g = self.inner.lock();
        let room = PSOCK_BACKLOG_MAX.saturating_sub(g.input_bytes);
        g.rx_wait |= room < want;
        room.min(want)
    }

    /// Whether bytes that this socket's reader may still get are here: not
    /// judged yet, or judged and not handed over. The socket then hears
    /// [`PsockSocket::psock_rx_progress`] when they move.
    #[must_use]
    pub fn rx_pending(&self) -> bool {
        let mut g = self.inner.lock();
        let pending = g.for_reader != 0;
        g.rx_wait |= pending;
        pending
    }

    /// Off the waiters of psock `id`.
    fn unpark(&self, id: u32) {
        let _ = self
            .parked_on
            .compare_exchange(id, 0, Ordering::AcqRel, Ordering::Relaxed);
    }

    fn drop_bytes(&self, n: usize) {
        self.drops.fetch_add(n as u64, Ordering::Relaxed);
    }
}

/// See [`Psock::rx_hold`].
#[derive(Debug)]
pub struct RxHold<'a>(&'a Arc<Psock>);

impl Drop for RxHold<'_> {
    fn drop(&mut self) {
        let last = {
            let mut g = self.0.inner.lock();
            g.holds = g.holds.saturating_sub(1);
            g.holds == 0
        };
        if last && !self.0.is_live() {
            drain(self.0, 0);
        }
    }
}

/// Release `psock` from its socket: the socket closed (`sock_map_close`,
/// `sock_map_unhash`) or the last map entry holding it went away. Removes it
/// from every map still holding it and stops its receive side. Its backlog is
/// left to its one drainer, here or on the CPU that has it ([`finish`]).
pub fn release(psock: &Arc<Psock>) {
    if psock.dead.swap(true, Ordering::AcqRel) {
        return;
    }
    let (links, msg_verdict) = {
        let mut g = psock.inner.lock();
        (core::mem::take(&mut g.links), g.progs.msg_verdict.take())
    };
    let (cork, redir) = {
        let mut tx = psock.tx.lock();
        tx.eval = Eval::None;
        (tx.cork.take(), tx.redir.take())
    };
    // sock_map_remove_links, with no psock lock held: a map takes its own
    // lock to remove the entry.
    for link in links {
        if let Some(map) = link.map.upgrade() {
            map.unlink(&link.key, psock);
        }
    }
    if let Some(sock) = psock.socket() {
        let _ = sock.psock_set_rx(psock, false);
        sock.psock_detach(psock);
        put_socket(psock, sock);
    }
    drain(psock, 0);
    // As in [`finish`]: no lock is held while a program goes.
    drop((msg_verdict, cork, redir));
}

/// What `sk_psock_destroy` does to the queues of a released psock, by its one
/// drainer. Nobody reads from the socket or sends out of it through the psock
/// any more: what waits for that is dropped. The stream it took is judged to
/// its end, as Linux does when it arrives, and a redirect goes to its target,
/// where it is in Linux from then on (`ingress_skb`). One that finds no room
/// waits there, with this psock.
fn finish(psock: &Arc<Psock>, depth: u32, budget: &mut usize) {
    let zapped = psock.inner.lock().zap();
    psock.drop_bytes(zapped.bytes());
    // Redirects that waited for this socket are dropped by their sources.
    for source in &zapped.waiters {
        source.unpark(psock.id);
        schedule(source, 0);
    }
    drop(zapped);
    let _ = drain_input(psock, depth, budget);
    let old = {
        let mut g = psock.inner.lock();
        if g.input.is_empty() && g.holds == 0 {
            g.rx_on = false;
            (g.strp.take(), core::mem::take(&mut g.progs))
        } else {
            (None, PsockProgs::default())
        }
    };
    // sk_psock_destroy (net/core/skmsg.c) puts the programs from a work item,
    // holding nothing. Here too no lock may be held: a redirect program owns
    // the map it names, so the last program can free the last map, whose free
    // takes the lock of every psock still in it, this one's included.
    drop(old);
}

/// Give back the reference to `psock`'s socket that kept it open while its
/// backlog was worked on. If the socket was closed meanwhile this is the last
/// one, and closing may be far too much for where it happens, TCP's receive
/// path say: the work item does it, as `sk_psock_destroy` runs from one.
///
/// A close(2) on another CPU between the look at the count and the drop makes
/// this the last reference after all. The socket is then closed here, which
/// takes this path longer but is no more than that: nobody who drains a psock
/// holds a lock, and the close leaves the backlog and the connection to the
/// drainer it runs in.
fn put_socket(psock: &Arc<Psock>, sock: narf_lib::tcb_arena::TcbArc<dyn PsockSocket>) {
    if narf_lib::tcb_arena::TcbArc::strong_count(&sock) == 1 {
        *psock.last_ref.lock() = Some(sock);
        schedule(psock, 0);
    }
}

/// `sk_psock_map_verd`: a pass with a redirect is a redirect.
fn map_verdict(ret: u32, redirected: bool) -> Eval {
    match ret {
        SK_PASS if redirected => Eval::Redirect,
        SK_PASS => Eval::Pass,
        _ => Eval::Drop,
    }
}

// ── Send ───────────────────────────────────────────────────────────

/// `tcp_bpf_sendmsg`: send `buf` from the socket `psock` belongs to through
/// its SK_MSG verdict. Returns the bytes the application may count as sent.
///
/// # Errors
///
/// `EACCES` when a verdict dropped everything, `EAGAIN` when TCP took
/// nothing or another sender is in the verdict, or the error a destination
/// reported.
pub fn sendmsg(psock: &Arc<Psock>, buf: &[u8], depth: u32) -> Result<usize, i32> {
    let Some(sock) = psock.socket() else {
        return Err(EPIPE);
    };
    let Some(prog) = psock.msg_prog() else {
        return sock.psock_egress(buf, depth);
    };
    // lock_sock: one sender in the verdict. A second concurrent sender sees
    // a busy socket rather than spinning on the first.
    if psock.tx_busy.swap(true, Ordering::AcqRel) {
        return Err(EAGAIN);
    }
    let meta = sock.psock_meta();
    let mut st = core::mem::take(&mut *psock.tx.lock());
    let size = buf.len();
    let mut copied: i64 = 0;
    let mut err = 0;
    let mut off = 0;
    while off < size {
        let from_cork = st.cork.is_some();
        let mut msg = st.cork.take().unwrap_or_default();
        let room = SK_MSG_MAX.saturating_sub(msg.size);
        let left = size - off;
        let copy = left.min(room);
        // sk_msg_alloc's -ENOSPC: the message cannot take all of the rest.
        let enospc = copy < left;
        if let Err(e) = msg.append(&buf[off..off + copy]) {
            st.cork = (msg.size > 0).then_some(msg);
            err = e;
            break;
        }
        off += copy;
        copied += copy as i64;
        if st.cork_bytes != 0 {
            if size > st.cork_bytes as usize {
                st.cork_bytes = 0;
            } else {
                st.cork_bytes -= size as u32;
            }
            if st.cork_bytes != 0 && !enospc {
                // Still corked: hold the bytes, report them sent.
                st.cork = Some(msg);
                break;
            }
            // Every cork byte is here: rerun the program on the whole
            // message.
            st.eval = Eval::None;
            st.cork_bytes = 0;
        }
        if let Err(e) = send_verdict(
            sock.as_ref(),
            prog.as_ref(),
            &meta,
            &mut st,
            msg,
            &mut copied,
            enospc,
            from_cork,
            depth,
        ) {
            err = e;
            break;
        }
    }
    *psock.tx.lock() = st;
    psock.tx_busy.store(false, Ordering::Release);
    if copied > 0 {
        Ok(copied as usize)
    } else if err != 0 {
        Err(err)
    } else {
        Ok(0)
    }
}

/// `sk_msg_apply_bytes`.
fn apply_bytes(st: &mut TxState, bytes: usize) {
    if st.apply_bytes != 0 {
        st.apply_bytes = st.apply_bytes.saturating_sub(bytes as u32);
    }
}

/// `tcp_bpf_push`: all of `data` to TCP, or the bytes it took and why it
/// stopped.
fn push(sock: &dyn PsockSocket, data: &[u8], depth: u32) -> Result<(), (usize, i32)> {
    let mut sent = 0;
    while sent < data.len() {
        match sock.psock_egress(&data[sent..], depth) {
            Ok(0) => return Err((sent, EAGAIN)),
            Ok(n) => sent += n,
            Err(e) => return Err((sent, e)),
        }
    }
    Ok(())
}

/// `tcp_bpf_sendmsg_redir`: hand `data` to `r.target`'s ingress
/// (`bpf_tcp_ingress`) or egress (`tcp_bpf_push_locked`). Returns the bytes
/// it took and the error, if any, that stopped it.
fn redirect_send(r: &Redirect, data: &[u8], depth: u32) -> (usize, Option<i32>) {
    let Some(target) = r.target.socket().filter(|_| r.target.is_live()) else {
        return (0, Some(EPIPE));
    };
    let done = if r.ingress {
        match copy_of(data).map(|v| r.target.enqueue(v, true, None)) {
            Some(Ok(())) => {
                drain(&r.target, depth + 1);
                (data.len(), None)
            }
            // bpf_tcp_ingress: what sk_psock_queue_msg refuses is freed, and
            // the sender hears nothing of it.
            Some(Err(Refused::Closed)) => {
                r.target.drop_bytes(data.len());
                (data.len(), None)
            }
            // bpf_tcp_ingress: -ENOMEM past the receive buffer
            // (sk_rmem_schedule).
            Some(Err(Refused::Full(_))) | None => (0, Some(ENOMEM)),
        }
    } else {
        match push(target.as_ref(), data, depth + 1) {
            Ok(()) => (data.len(), None),
            Err((sent, e)) => (sent, Some(e)),
        }
    };
    put_socket(&r.target, target);
    done
}

/// `tcp_bpf_send_verdict`.
#[allow(clippy::too_many_arguments)]
fn send_verdict(
    sock: &dyn PsockSocket,
    prog: &dyn PsockProg,
    meta: &SkMeta,
    st: &mut TxState,
    mut msg: SkMsg,
    copied: &mut i64,
    enospc: bool,
    from_cork: bool,
    depth: u32,
) -> Result<(), i32> {
    loop {
        let mut delta: i64 = 0;
        if st.eval == Eval::None {
            // Track the program's change to the size, so a drop does not
            // leave the application with a positive count for bytes it
            // pushed or a negative one for bytes it popped.
            delta = msg.size as i64;
            msg.reset_window();
            msg.redir = None;
            let ret = prog.run_msg(&mut msg, meta);
            st.eval = map_verdict(ret, msg.redir.is_some());
            st.apply_bytes = msg.apply_bytes;
            st.redir = if st.eval == Eval::Redirect {
                msg.redir.take()
            } else {
                None
            };
            delta -= msg.size as i64;
        }
        if msg.cork_bytes != 0 && msg.cork_bytes as usize > msg.size && !enospc {
            st.cork_bytes = msg.cork_bytes - msg.size as u32;
            st.cork = Some(msg);
            return Ok(());
        }
        let mut tosend = msg.size;
        if st.apply_bytes != 0 && (st.apply_bytes as usize) < tosend {
            tosend = st.apply_bytes as usize;
        }
        let mut ret: Result<(), i32> = Ok(());
        match st.eval {
            Eval::Pass => match push(sock, &msg.bytes()[..tosend], depth) {
                Ok(()) => {
                    apply_bytes(st, tosend);
                    msg.consume(tosend);
                }
                Err((sent, e)) => {
                    msg.consume(sent);
                    *copied -= msg.free() as i64;
                    ret = Err(e);
                }
            },
            Eval::Redirect => {
                let Some(r) = st.redir.clone() else {
                    // Unreachable: a redirect verdict always carries its
                    // target. Fail as a drop.
                    msg.free();
                    *copied -= tosend as i64 + delta;
                    return Err(EACCES);
                };
                apply_bytes(st, tosend);
                if st.apply_bytes == 0 {
                    st.eval = Eval::None;
                    st.redir = None;
                }
                // A message that was corked is consumed whole by its
                // redirect, as Linux frees `psock->cork` after it.
                let cork = from_cork;
                let (sent, e) = redirect_send(&r, &msg.bytes()[..tosend], depth);
                msg.consume(sent);
                if let Some(e) = e {
                    let free = msg.free();
                    if !cork {
                        *copied -= free as i64;
                    }
                    ret = Err(e);
                }
                if cork {
                    msg.free();
                    ret = Ok(());
                }
            }
            Eval::Drop | Eval::None => {
                msg.free();
                apply_bytes(st, tosend);
                *copied -= tosend as i64 + delta;
                return Err(EACCES);
            }
        }
        if ret.is_ok() {
            if st.apply_bytes == 0 {
                st.eval = Eval::None;
                st.redir = None;
            }
            if msg.size > 0 {
                continue;
            }
        }
        return ret;
    }
}

// ── Receive ────────────────────────────────────────────────────────

/// `sk_data_ready` for a socket with a receive verdict: take `data`, the next
/// bytes of its received stream, judge them and deliver the result. Returns
/// how many bytes were taken, which is fewer than offered (possibly none)
/// only when the backlog is full; `None` when the psock runs no receive
/// programs and the caller should deliver the bytes as usual.
pub fn rx_input(psock: &Arc<Psock>, data: &[u8], depth: u32) -> Option<usize> {
    if !psock.rx_on() {
        return None;
    }
    let mut n = psock.rx_room(data.len());
    if n < data.len() {
        // Something may have room again by now.
        drain(psock, depth);
        n = psock.rx_room(data.len());
    }
    if n == 0 {
        return Some(0);
    }
    let Some(raw) = copy_of(&data[..n]) else {
        retry(psock);
        return Some(0);
    };
    if !rx_push(psock, raw) {
        // Released since: these are ordinary received bytes.
        return None;
    }
    drain(psock, depth);
    Some(n)
}

/// Queue received stream bytes to be judged. False once the psock is
/// released and through with its stream.
fn rx_push(psock: &Psock, data: Vec<u8>) -> bool {
    let mut g = psock.inner.lock();
    if !psock.is_live() && !g.rx_on {
        return false;
    }
    g.input_bytes += data.len();
    g.for_reader += 1;
    g.input.push_back(Input::Raw(data));
    true
}

/// [`rx_input`] of bytes that already left the socket's receive queue, for
/// which the caller saw [`Psock::rx_room`] and has a [`Psock::rx_hold`]. If
/// the programs stopped meanwhile, the bytes are ordinary received data and
/// go to the reader (`sk_psock_verdict_apply`, `SK_PASS`).
pub fn rx_take(psock: &Arc<Psock>, data: Vec<u8>, depth: u32) {
    let n = data.len();
    if n == 0 {
        return;
    }
    if rx_push(psock, data) {
        drain(psock, depth);
    } else {
        psock.drop_bytes(n);
    }
}

/// Drain `psock`'s backlog now: called when its socket is read or written,
/// and when the ring its socket sends into is read, so work parked behind a
/// full destination moves on.
pub fn pump(psock: &Arc<Psock>) {
    if !psock.idle() {
        drain(psock, 0);
    }
}

/// `schedule_delayed_work(&psock->work, delay)`: drain `psock`'s backlog from
/// its work item, `delay` jiffies from now.
pub fn schedule(psock: &Arc<Psock>, delay: u64) {
    // The work's own reference comes first: the work may run, and give it
    // back, before this function goes on.
    let queued = Arc::into_raw(Arc::clone(psock));
    // SAFETY: the work lives in the psock's `Arc` allocation, which the
    // reference just taken keeps until the work function gives it back.
    if !unsafe { workqueue::schedule_delayed_work(&psock.work, delay) } {
        // Queued already, with a reference of its own.
        // SAFETY: `queued` is from `Arc::into_raw` above, and the work did
        // not take it.
        drop(unsafe { Arc::from_raw(queued) });
    }
}

/// There was no memory to move `psock`'s stream on: try again a jiffy from
/// now, the socket's own part included ([`PsockSocket::psock_rx_progress`]).
pub fn retry(psock: &Arc<Psock>) {
    psock.inner.lock().rx_wait = true;
    schedule(psock, 1);
}

/// `sk_psock_backlog`.
fn backlog_work(r: WorkRef) {
    // SAFETY: only `Psock::work` runs this function. `WorkRef` points to the
    // first field of that `DelayedWork`, and the queued work held the strong
    // reference that is taken over here.
    let psock = unsafe {
        Arc::from_raw(
            (r.as_ptr() as *const u8).sub(core::mem::offset_of!(Psock, work)) as *const Psock,
        )
    };
    let last = psock.last_ref.lock().take();
    drop(last);
    let told = core::mem::take(&mut psock.inner.lock().rx_wait);
    drain(&psock, 0);
    if let Some(sock) = psock.socket().filter(|_| told && psock.is_live()) {
        sock.psock_rx_progress();
    }
}

/// The receive-side outputs of one judged chunk, in order.
struct RxOut {
    own: Vec<Vec<u8>>,
    redirects: Vec<(Redirect, Vec<u8>)>,
}

/// The strparser upcalls for a psock: the stream parser program measures,
/// the stream verdict judges.
struct StrpCb<'a> {
    parser: &'a dyn PsockProg,
    verdict: &'a dyn PsockProg,
    psock: &'a Psock,
    meta: &'a SkMeta,
    out: &'a mut RxOut,
    msgs: u64,
}

impl StrpCallbacks for StrpCb<'_> {
    fn parse_msg(&mut self, head: &[u8]) -> i64 {
        self.parser.run_skb_parser(head, self.meta)
    }

    fn rcv_msg(&mut self, msg: Vec<u8>) {
        self.msgs += 1;
        judge_skb(self.psock, self.verdict, self.meta, msg, self.out);
    }
}

/// `sk_psock_verdict_apply`, collecting rather than delivering. A redirect
/// to the ingress of the socket itself is a pass.
fn judge_skb(
    psock: &Psock,
    verdict: &dyn PsockProg,
    meta: &SkMeta,
    data: Vec<u8>,
    out: &mut RxOut,
) {
    let mut skb = SkSkb { data, redir: None };
    let ret = verdict.run_skb_verdict(&mut skb, meta);
    let redir = skb.redir.take();
    let data = skb.data;
    if data.is_empty() {
        return;
    }
    match (map_verdict(ret, redir.is_some()), redir) {
        (Eval::Redirect, Some(r)) if !(r.ingress && r.target.id == psock.id) => {
            if let Some((last_r, last)) = out.redirects.last_mut() {
                if last_r.ingress == r.ingress && last_r.target.id == r.target.id {
                    if let Err(data) = join(last, data) {
                        out.redirects.push((r, data));
                    }
                    return;
                }
            }
            out.redirects.push((r, data));
        }
        (Eval::Pass | Eval::Redirect, _) => match out.own.last_mut() {
            Some(last) => {
                if let Err(data) = join(last, data) {
                    out.own.push(data);
                }
            }
            None => out.own.push(data),
        },
        (Eval::Drop | Eval::None, _) => {}
    }
}

/// Judge one chunk of received stream bytes.
fn judge_raw(psock: &Psock, data: Vec<u8>) -> RxOut {
    let mut out = RxOut {
        own: Vec::new(),
        redirects: Vec::new(),
    };
    let (progs, strp, meta) = {
        let mut g = psock.inner.lock();
        if !g.rx_on {
            // The receive side stopped since the bytes were queued: they are
            // ordinary received data now.
            drop(g);
            out.own.push(data);
            return out;
        }
        (g.progs.clone(), g.strp.take(), g.meta)
    };
    let verdict = progs.stream_verdict.as_ref().or(progs.skb_verdict.as_ref());
    match (strp, progs.stream_parser.as_ref(), verdict) {
        (Some(mut strp), Some(parser), Some(verdict)) => {
            let mut cb = StrpCb {
                parser: parser.as_ref(),
                verdict: verdict.as_ref(),
                psock,
                meta: &meta,
                out: &mut out,
                msgs: 0,
            };
            let _ = strp.process(&data, &mut cb);
            let msgs = cb.msgs;
            psock.strp_msgs.fetch_add(msgs, Ordering::Relaxed);
            if strp.stopped() {
                // strp_abort_strp: the stream is unusable from here on; the
                // bytes that follow are dropped rather than misframed.
                psock.strp_err.store(strp.error() as u32, Ordering::Relaxed);
            }
            let mut g = psock.inner.lock();
            if g.rx_on && g.strp.is_none() {
                g.strp = Some(strp);
            }
        }
        (_, _, Some(verdict)) => judge_skb(psock, verdict.as_ref(), &meta, data, &mut out),
        _ => out.own.push(data),
    }
    out
}

/// Work `psock`'s backlog until nothing in it can move. One drainer at a
/// time; a caller that finds the psock busy leaves its work for the drainer,
/// which looks again before and after it lets go. A drain that runs out of
/// its item budget, or is too deep in a redirect chain, leaves the rest to
/// the work item.
///
/// It runs again for the next psock of a redirect chain, from
/// [`deliver_redirect`], and for the psocks parked on this one, from
/// [`drain_lanes`]. All three are out of line, so that none calls itself.
#[inline(never)]
fn drain(psock: &Arc<Psock>, depth: u32) {
    if depth > MAX_REDIRECT_DEPTH {
        schedule(psock, 0);
        return;
    }
    let mut budget = MAX_DRAIN_ROUNDS;
    psock.rx_again.store(true, Ordering::SeqCst);
    while psock.rx_again.load(Ordering::SeqCst) {
        if psock.rx_busy.swap(true, Ordering::SeqCst) {
            return;
        }
        while psock.rx_again.swap(false, Ordering::SeqCst) {
            if !psock.is_live() {
                finish(psock, depth, &mut budget);
            } else if let Some(sock) = psock.socket() {
                drain_lanes(psock, sock.as_ref(), depth, &mut budget);
                put_socket(psock, sock);
            }
            // Otherwise the socket is closing, and [`release`] drains again.
            if budget == 0 {
                psock.rx_busy.store(false, Ordering::SeqCst);
                schedule(psock, 0);
                return;
            }
        }
        psock.rx_busy.store(false, Ordering::SeqCst);
    }
}

/// One drainer's work: each queue as far as it goes, until none moves.
#[inline(never)]
fn drain_lanes(psock: &Arc<Psock>, sock: &dyn PsockSocket, depth: u32, budget: &mut usize) {
    loop {
        let sent = drain_egress(psock, sock, depth, budget);
        let read = drain_ingress(psock, sock, budget);
        let judged = drain_input(psock, depth, budget);
        if !(sent || read || judged) {
            return;
        }
        // Room was made: tell the socket, and the psocks whose redirects
        // waited for it.
        let (told, waiters) = {
            let mut g = psock.inner.lock();
            (
                core::mem::take(&mut g.rx_wait),
                core::mem::take(&mut g.waiters),
            )
        };
        if told {
            sock.psock_rx_progress();
        }
        for source in waiters {
            source.unpark(psock.id);
            drain(&source, depth + 1);
        }
        if *budget == 0 {
            return;
        }
    }
}

/// Send out of the socket. Whether anything moved.
fn drain_egress(
    psock: &Arc<Psock>,
    sock: &dyn PsockSocket,
    depth: u32,
    budget: &mut usize,
) -> bool {
    let mut moved = false;
    while *budget != 0 {
        let Some(mut data) = psock.inner.lock().egress.pop_front() else {
            break;
        };
        *budget -= 1;
        let n = match sock.psock_egress(&data, depth + 1) {
            Ok(n) => n.min(data.len()),
            // No memory now, as Linux's -EAGAIN: again a jiffy later.
            Err(ENOMEM) => {
                retry(psock);
                0
            }
            Err(e) => {
                // sk_psock_backlog: "Hard errors break pipe and stop xmit."
                let rest = {
                    let mut g = psock.inner.lock();
                    g.broken = true;
                    g.egress_bytes = 0;
                    core::mem::take(&mut g.egress)
                };
                let rest: usize = rest.iter().map(Vec::len).sum();
                psock.drop_bytes(data.len() + rest);
                sock.psock_error(e);
                return true;
            }
        };
        moved |= n != 0;
        let mut g = psock.inner.lock();
        g.egress_bytes = g.egress_bytes.saturating_sub(n);
        if n < data.len() {
            data.drain(..n);
            g.egress.push_front(data);
            break;
        }
    }
    moved
}

/// Hand judged bytes to the socket's reader. Whether anything moved.
fn drain_ingress(psock: &Psock, sock: &dyn PsockSocket, budget: &mut usize) -> bool {
    let mut moved = false;
    while *budget != 0 {
        let Some((mut data, own)) = psock.inner.lock().ingress.pop_front() else {
            break;
        };
        *budget -= 1;
        let n = match sock.psock_ingress(&data) {
            Some(n) => n.min(data.len()),
            None => {
                psock.drop_bytes(data.len());
                data.len()
            }
        };
        moved |= n != 0;
        let mut g = psock.inner.lock();
        g.uncharge_ingress(own, n);
        if n < data.len() {
            data.drain(..n);
            g.ingress.push_front((data, own));
            break;
        }
        g.for_reader = g.for_reader.saturating_sub(1);
    }
    moved
}

/// Judge the received stream and pass on its redirects, up to one whose
/// target has no room. Whether anything moved.
fn drain_input(psock: &Arc<Psock>, depth: u32, budget: &mut usize) -> bool {
    let mut moved = false;
    while *budget != 0 {
        let Some(item) = psock.inner.lock().input.pop_front() else {
            break;
        };
        *budget -= 1;
        match item {
            Input::Raw(data) => {
                let n = data.len();
                let out = judge_raw(psock, data);
                let mut lost = 0;
                let mut g = psock.inner.lock();
                g.input_bytes = g.input_bytes.saturating_sub(n);
                // sk_psock_verdict_apply: no pass without a socket, or with
                // SK_PSOCK_TX_ENABLED clear.
                let closed = !psock.is_live() || (g.broken && g.rx_on);
                for own in out.own {
                    if closed {
                        lost += own.len();
                    } else {
                        g.push_ingress(own, true);
                    }
                }
                for (r, data) in out.redirects.into_iter().rev() {
                    g.input_bytes += data.len();
                    g.input.push_front(Input::Redirect(r, data));
                }
                g.for_reader = g.for_reader.saturating_sub(1);
                drop(g);
                psock.drop_bytes(lost);
            }
            Input::Redirect(r, data) => {
                let n = data.len();
                if let Err(data) = deliver_redirect(psock, &r, data, depth) {
                    let mut g = psock.inner.lock();
                    g.input.push_front(Input::Redirect(r, data));
                    break;
                }
                let mut g = psock.inner.lock();
                g.input_bytes = g.input_bytes.saturating_sub(n);
            }
        }
        moved = true;
    }
    moved
}

/// `sk_psock_skb_redirect`: queue judged bytes on the target psock. Hands
/// them back when the target has no room; `from` is drained again once it
/// has.
#[inline(never)]
fn deliver_redirect(
    from: &Arc<Psock>,
    r: &Redirect,
    data: Vec<u8>,
    depth: u32,
) -> Result<(), Vec<u8>> {
    let n = data.len();
    let taken = if r.target.sock.strong_count() == 0 {
        Err(Refused::Closed)
    } else {
        r.target.enqueue(data, r.ingress, Some(from))
    };
    match taken {
        Ok(()) => {}
        Err(Refused::Full(data)) => return Err(data),
        // The target must still be in a map, open and able to send
        // (`SK_PSOCK_TX_ENABLED`).
        Err(Refused::Closed) => {
            from.drop_bytes(n);
            return Ok(());
        }
    }
    // To itself: the bytes stay in this drain, behind what is queued.
    if !Arc::ptr_eq(from, &r.target) {
        drain(&r.target, depth + 1);
    }
    Ok(())
}
