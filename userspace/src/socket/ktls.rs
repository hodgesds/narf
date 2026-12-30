// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) 2016-2017, Mellanox Technologies. All rights reserved.
// Copyright (c) 2016-2017, Dave Watson <davejwatson@fb.com>. All rights reserved.
// Copyright (c) 2016-2017, Lance Chao <lancerchao@fb.com>. All rights reserved.
// Copyright (c) 2016, Fridolin Pokorny <fridolin.pokorny@gmail.com>. All rights reserved.
// Copyright (c) 2016, Nikos Mavrogiannopoulos <nmav@gnutls.org>. All rights reserved.
// Copyright (c) 2018, Covalent IO, Inc. http://covalent.io
// Linux sources for portions of this file:
// - net/tls/tls_main.c (GPL-2.0 OR Linux-OpenIB)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/tls/tls_main.c
//   Original authors: Mellanox Technologies, Dave Watson
//   tls_init / tls_setsockopt / tls_getsockopt option rules and errnos, rekey and statistics accounting, tls_disconnect.
// - net/tls/tls_sw.c (GPL-2.0 OR Linux-OpenIB)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/tls/tls_sw.c
//   Original authors: Mellanox Technologies, Dave Watson, Lance Chao, Fridolin Pokorny, Nikos Mavrogiannopoulos, Covalent IO
//   tls_sw_sendmsg / tls_sw_recvmsg / tls_sw_splice_read / tls_sw_splice_eof / tls_sk_poll semantics, tls_process_cmsg, tls_rx_rec_wait, tls_check_pending_rekey.
// - net/tls/tls_device.c (GPL-2.0 OR Linux-OpenIB)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/tls/tls_device.c
//   Original authors: Mellanox Technologies
//   Which sockets try device offload first (do_tls_setsockopt_conf),
//   tls_device_sendmsg / tls_decrypt_device placement, cleanup at close.
// - net/ipv4/tcp_ulp.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/ipv4/tcp_ulp.c
//   Original authors: Mellanox Technologies, Dave Watson
//   tcp_set_ulp lookup and attach errnos.
// The net/tls files above are dual-licensed; this file takes their GPL-2.0
// option. Related Linux source (v7.3-rc4): net/ipv4/tcp.c (TCP_ULP
// getsockopt), Documentation/networking/tls.rst.
// Modified for NARF (Rust rewrite). 2026-12-15; device offload, async
// crypto and TLS_INFO 2026-12-16.
// Linux kernel credits: see LICENSES.md.

//! Kernel TLS on a TCP socket: the `tls` upper-layer protocol.
//!
//! `setsockopt(IPPROTO_TCP, TCP_ULP, "tls")` on an established TCP socket
//! attaches a [`Ktls`] context; `setsockopt(SOL_TLS, TLS_TX / TLS_RX)`
//! then installs one direction's keys ([`narf_net::ktls::RecordCipher`]).
//! From there the socket's send and receive operations go through this
//! file instead of straight to TCP:
//!
//! - **TX** (`tls_sw_sendmsg`): plaintext fills an open record up to
//!   `TLS_TX_MAX_PAYLOAD_LEN`; a record is sealed when full or when the send
//!   ends without `MSG_MORE`. `TLS_SET_RECORD_TYPE` sends one record of
//!   another content type after closing the open one. Sealed bytes TCP has
//!   not taken yet wait in `pending` and are pushed by every later TLS
//!   operation (send, receive, poll, shutdown, close).
//! - **RX** (`tls_sw_recvmsg`): ciphertext is pulled from TCP into `raw`,
//!   cut at record boundaries with Linux's header checks, and decrypted into
//!   `list` (Linux's `rx_list` plus its strparser record). A receive returns
//!   records of one content type, reports it with `TLS_GET_RECORD_TYPE`,
//!   stops after a non-data record, fails a non-data record with `EIO` when
//!   the caller has no room for the control message, and sets `MSG_EOR` when
//!   it consumed a whole record. Decrypt failures are `EBADMSG` and stay
//!   (the record is never skipped); parser failures are reported once
//!   (`EMSGSIZE` / `EBADMSG` / `EINVAL`) and stop the parser. After a TLS 1.3
//!   KeyUpdate handshake message, receives fail with `EKEYEXPIRED` until
//!   `TLS_RX` is set again.
//! - **poll**: `POLLIN` only with a whole record buffered (or a decrypted
//!   one waiting), never for a partial one (`tls_sk_poll`).
//!
//! A blocking receive cannot sleep inside the socket operation here. The
//! syscall layer runs it as a row of passes ([`SocketFile::ktls_recv_pass`]):
//! each takes the records that are there, their bytes go to the user, and
//! the next runs at once or after a sleep on readiness. A receive that
//! cannot keep bytes between passes (one that peeks, one message of a
//! `recvmmsg`, one that does not come from the syscall layer) and would have
//! to wait mid-way (`MSG_WAITALL`, `SO_RCVLOWAT`) consumes nothing, returns
//! `WouldBlock`, and leaves a mark so readiness reports `POLLIN` only once
//! another whole record has arrived.
//!
//! Decrypted records wait in `list` only up to `SO_RCVBUF` (or, for a receive
//! that leaves them there, what it asks for). Past that, records stay
//! encrypted in `raw` and then in TCP's queue, which closes the window; a run
//! of empty data records takes the place of one.
//!
//! Keys, IVs and decrypted plaintext live in `Zeroizing` buffers, scrubbed
//! when the context is dropped (socket close) or a direction is rekeyed.

use super::*;
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU16, Ordering};
use narf_lib::errno;
use narf_lib::sync::IrqSafeSpinLock;
use narf_net::ktls::{
    self as k,
    async_crypto::{self, RxBatch, TxQueue},
    device::{self as kdev, TlsDevCtx},
    info::{TlsInfo, TLS_CONF_BASE, TLS_CONF_HW, TLS_CONF_SW},
    stats::{self, Stat},
    RecordCipher, Zeroizing,
};

/// TLS contexts of kernel-TCP sockets by connection, for `sock_diag`.
static BY_TCB: IrqSafeSpinLock<BTreeMap<u32, alloc::sync::Weak<Ktls>>> =
    IrqSafeSpinLock::new(BTreeMap::new());

/// `tcp_diag_put_ulp` for connection `tcb`: the `INET_DIAG_ULP_INFO`
/// attribute (`"tls"` + `tls_get_info`) when it runs the TLS ULP.
pub(crate) fn diag_ulp_info(tcb: u32) -> Option<Vec<u8>> {
    let ctx = BY_TCB
        .lock()
        .get(&tcb)
        .and_then(alloc::sync::Weak::upgrade)?;
    Some(narf_net::ktls::info::ulp_info_attr(&ctx.info()))
}

/// The completion callback of an asynchronous AEAD request
/// (`tls_encrypt_done` / `tls_decrypt_done`): wake the socket's pollers,
/// whose next poll or socket call transmits the records that became ready
/// (NARF's stand-in for `tx_work`).
struct NotifyWake(u64);

impl alloc::task::Wake for NotifyWake {
    fn wake(self: Arc<Self>) {
        narf_net::readiness::notify(self.0);
    }
    fn wake_by_ref(self: &Arc<Self>) {
        narf_net::readiness::notify(self.0);
    }
}

/// The control messages (`(level, type, data)`) and `msg_flags` bits a
/// TLS `recvmsg` adds.
pub(crate) type RecvCmsgs = (Vec<(i32, i32, Vec<u8>)>, u32);

const MSG_DONTWAIT_: u32 = 0x40;
const MSG_WAITALL_: u32 = 0x100;
const MSG_EOR_: u32 = 0x80;
const MSG_MORE_: u32 = 0x8000;
const MSG_SENDPAGE_NOPOLICY: u32 = 0x10000;
const MSG_SPLICE_PAGES: u32 = 0x0800_0000;
const MSG_CMSG_COMPAT: u32 = 0x8000_0000;
const MSG_ERRQUEUE_: u32 = 0x2000;
/// `CMSG_LEN(1)`: room `put_cmsg` needs for the record-type byte.
const CMSG_LEN_1: usize = 17;
/// Ciphertext pulled ahead of the reader: about four maximal records.
const RAW_CAP: usize = 4 * (k::TLS_HEADER_SIZE + k::TLS_MAX_PAYLOAD_SIZE + 64);
/// `TCP_ULP_NAME_MAX`.
const TCP_ULP_NAME_MAX: usize = 16;

fn err(e: i64) -> SockError {
    SockError::from_stack(e as i32)
}

/// The `SocketFile` field: the attached TLS context, if any.
pub(crate) struct KtlsSlot {
    /// Fast path: a ULP is attached (never cleared; Linux cannot detach).
    on: AtomicBool,
    ctx: IrqSafeSpinLock<Option<Arc<Ktls>>>,
}

impl KtlsSlot {
    pub(crate) const fn new() -> Self {
        Self {
            on: AtomicBool::new(false),
            ctx: IrqSafeSpinLock::new(None),
        }
    }

    fn get(&self) -> Option<Arc<Ktls>> {
        if !self.on.load(Ordering::Acquire) {
            return None;
        }
        self.ctx.lock().clone()
    }
}

/// What the receive that ran on a task reports to `recvmsg`.
#[derive(Clone, Copy, Default)]
struct RecvMeta {
    /// `TLS_GET_RECORD_TYPE` value, if a record was looked at.
    record_type: Option<u8>,
    /// `MSG_EOR`: a whole record was returned.
    eor: bool,
}

/// A receive of `len` bytes that runs in passes, `done` bytes in.
#[derive(Clone, Copy, Debug)]
pub(crate) struct TlsRecv {
    pub(crate) len: usize,
    pub(crate) done: usize,
    pub(crate) flags: u32,
    pub(crate) nonblock: bool,
}

/// What one pass of a [`TlsRecv`] did.
#[derive(Debug)]
pub(crate) enum TlsPass {
    /// It got `n` bytes and the receive goes on with another pass, with
    /// `wait` only once the socket is readable.
    More { n: usize, wait: bool },
    /// It got `n` bytes and the receive is complete.
    Done(usize),
    /// It got nothing: the receive ends with what it has, or with this error.
    Failed(SockError),
}

/// One decrypted record.
struct RxRec {
    content_type: u8,
    data: Zeroizing<Vec<u8>>,
    off: usize,
    /// On Linux's `rx_list` (peeked or partly read) rather than at the
    /// strparser: `process_rx_list` handles it.
    listed: bool,
    /// A TLS 1.3 KeyUpdate; `seen` once a reader decrypted it on Linux.
    key_update: bool,
    seen: bool,
}

impl RxRec {
    fn left(&self) -> usize {
        self.data.len() - self.off
    }

    /// What the record holds of kernel memory (its `skb->truesize`).
    fn charge(&self) -> usize {
        self.data.capacity() + core::mem::size_of::<Self>()
    }

    /// An empty data record, which gives a reader nothing but `MSG_EOR`.
    fn is_empty_data(&self) -> bool {
        self.content_type == k::TLS_RECORD_TYPE_DATA && self.data.is_empty()
    }
}

/// What follows the decrypted records.
#[derive(Clone, Copy, PartialEq, Eq)]
enum RxStop {
    /// Need more bytes.
    More,
    /// The record at the head of `raw` fails to decrypt (`EBADMSG`).
    Decrypt,
    /// The parser stopped with this errno; `reported` once returned.
    Strp { errno: i32, reported: bool },
}

struct TxState {
    cipher: Option<RecordCipher>,
    /// Records an asynchronous AEAD is encrypting (`tx_list`).
    queue: Option<TxQueue>,
    /// Plaintext of the open (`MSG_MORE`) record.
    open: Zeroizing<Vec<u8>>,
    /// Sealed records TCP has not taken, and how much of the first it has.
    pending: TcbQueue<Vec<u8>>,
    pending_sent: usize,
    /// `tx_max_payload_len`.
    max_payload: usize,
}

struct RxState {
    cipher: Option<RecordCipher>,
    raw: Vec<u8>,
    /// With device RX offload: the TCP sequence number of `raw[0]`.
    dev_seq: u32,
    /// The `RxStop::Decrypt` failure was counted when its asynchronous
    /// request completed (`tls_decrypt_done`).
    decrypt_counted: bool,
    list: TcbQueue<RxRec>,
    /// What `list` holds of kernel memory ([`RxRec::charge`]).
    held: usize,
    stop: RxStop,
    eof: bool,
    /// A TCP error the pull hit, reported when the reader reaches it.
    transport: Option<SockError>,
    key_update_pending: bool,
    /// Decryption stopped after a KeyUpdate record (later records use the
    /// next key).
    ku_blocked: bool,
    no_pad: bool,
    /// Records decrypted so far, and the count a parked reader saw.
    records: u64,
    wait_mark: Option<u64>,
}

/// One socket's TLS context (`struct tls_context` + the software
/// contexts).
pub(crate) struct Ktls {
    ns: u64,
    /// `prot_info.version`: set by the first configured direction.
    version: AtomicU16,
    tx_on: AtomicBool,
    rx_on: AtomicBool,
    zc_ro: AtomicBool,
    /// `sk->sk_err` as TLS latches it.
    sk_err: AtomicI32,
    /// `tx_conf` / `rx_conf` (`TLS_CONF_*`).
    tx_conf: AtomicU16,
    rx_conf: AtomicU16,
    /// The device offload context, once a direction is offloaded.
    dev: IrqSafeSpinLock<Option<Arc<TlsDevCtx>>>,
    /// Readiness key for asynchronous completions (the TCP connection).
    wake_key: u64,
    tx: IrqSafeSpinLock<TxState>,
    rx: IrqSafeSpinLock<RxState>,
    /// `recvmsg` control-buffer room, per task, for the call in flight.
    recv_room: IrqSafeSpinLock<BTreeMap<u64, usize>>,
    recv_meta: IrqSafeSpinLock<BTreeMap<u64, RecvMeta>>,
    /// The `SOL_TLS` part of a `sendmsg` control buffer, per task.
    send_cmsg: IrqSafeSpinLock<BTreeMap<u64, Result<u8, i32>>>,
}

impl Ktls {
    fn new(ns: u64, wake_key: u64) -> Self {
        Self {
            ns,
            version: AtomicU16::new(0),
            tx_on: AtomicBool::new(false),
            rx_on: AtomicBool::new(false),
            zc_ro: AtomicBool::new(false),
            sk_err: AtomicI32::new(0),
            tx_conf: AtomicU16::new(TLS_CONF_BASE),
            rx_conf: AtomicU16::new(TLS_CONF_BASE),
            dev: IrqSafeSpinLock::new(None),
            wake_key,
            tx: IrqSafeSpinLock::new(TxState {
                cipher: None,
                queue: None,
                open: Zeroizing::new(Vec::new()),
                pending: TcbQueue::new(),
                pending_sent: 0,
                max_payload: k::TLS_MAX_PAYLOAD_SIZE,
            }),
            rx: IrqSafeSpinLock::new(RxState {
                cipher: None,
                raw: Vec::new(),
                dev_seq: 0,
                decrypt_counted: false,
                list: TcbQueue::new(),
                held: 0,
                stop: RxStop::More,
                eof: false,
                transport: None,
                key_update_pending: false,
                ku_blocked: false,
                no_pad: false,
                records: 0,
                wait_mark: None,
            }),
            recv_room: IrqSafeSpinLock::new(BTreeMap::new()),
            recv_meta: IrqSafeSpinLock::new(BTreeMap::new()),
            send_cmsg: IrqSafeSpinLock::new(BTreeMap::new()),
        }
    }

    fn tls13(&self) -> bool {
        self.version.load(Ordering::Acquire) == k::TLS_1_3_VERSION
    }

    fn tx_hw(&self) -> bool {
        self.tx_conf.load(Ordering::Acquire) == TLS_CONF_HW
    }

    fn rx_hw(&self) -> bool {
        self.rx_conf.load(Ordering::Acquire) == TLS_CONF_HW
    }

    fn waker(&self) -> core::task::Waker {
        core::task::Waker::from(Arc::new(NotifyWake(self.wake_key)))
    }

    /// `tls_get_info`'s view of this context.
    fn info(&self) -> TlsInfo {
        let ((version, cipher), rx_no_pad, tx_max_payload_len) = {
            let tx = self.tx.lock();
            let rx = self.rx.lock();
            let id = tx
                .cipher
                .as_ref()
                .or(rx.cipher.as_ref())
                .map_or((0, 0), |c| c.id());
            (id, rx.no_pad, tx.max_payload as u16)
        };
        TlsInfo {
            version,
            cipher,
            tx_conf: self.tx_conf.load(Ordering::Acquire),
            rx_conf: self.rx_conf.load(Ordering::Acquire),
            zerocopy_sendfile: self.zc_ro.load(Ordering::Acquire),
            rx_no_pad,
            tx_max_payload_len,
        }
    }
}

impl Drop for Ktls {
    fn drop(&mut self) {
        // `tls_sk_proto_close` → `tls_sk_proto_cleanup`: the gauges drop
        // and the keys are scrubbed (Zeroizing / RecordCipher drop). A
        // device-offloaded direction's gauge drops with its driver
        // context (`TlsDevCtx::cleanup_*`, run at release).
        if self.tx_conf.load(Ordering::Acquire) == TLS_CONF_SW {
            stats::dec(self.ns, Stat::CurrTxSw);
        }
        if self.rx_conf.load(Ordering::Acquire) == TLS_CONF_SW {
            stats::dec(self.ns, Stat::CurrRxSw);
        }
        let dev = self.dev.lock().take();
        if let Some(dev) = dev {
            dev.cleanup_tx();
            dev.cleanup_rx();
        }
    }
}

impl RxState {
    /// Append a decrypted record to `list`.
    fn push_record(&mut self, rec: RxRec) {
        self.held += rec.charge();
        self.list.push_back(rec);
    }

    /// Drop record `i` of `list`, which was read.
    fn drop_record(&mut self, i: usize) {
        if let Some(rec) = self.list.remove(i) {
            self.held -= rec.charge();
        }
    }

    /// A whole record (or a parser error) at the head of `raw`.
    fn raw_ready(&self) -> bool {
        let Some(c) = &self.cipher else {
            return false;
        };
        match k::parse_header(&c.prot(), &self.raw) {
            Ok(Some(n)) => self.raw.len() >= n,
            Ok(None) => false,
            Err(_) => true,
        }
    }

    /// Whether more records may follow the decrypted ones at once: `raw`
    /// starts with a whole one, or was `full` when it was last filled, so
    /// that TCP can hold the rest of the next.
    fn more_undecrypted(&self, full: bool) -> bool {
        self.stop == RxStop::More && !self.ku_blocked && (full || self.raw_ready())
    }

    /// `tls_strp_msg_ready` past the decrypted records a reader walked.
    fn msg_ready_after(&self, j: usize) -> bool {
        j < self.list.len() || self.stop == RxStop::Decrypt || (self.ku_blocked && self.raw_ready())
    }
}

impl SocketFile {
    fn ktls(&self) -> Option<Arc<Ktls>> {
        self.ktls.get()
    }

    /// The kernel-TCP connection id for the syscall fast paths that read and
    /// write TCP directly, `None` once a ULP (TLS, `socket/ulp.rs`) owns the
    /// data path.
    pub(crate) fn kernel_tcb_stream_id(&self) -> Option<u32> {
        if self.ktls.on.load(Ordering::Acquire) || self.ulp_owns_stream() {
            None
        } else {
            self.kernel_tcb_id()
        }
    }

    /// The TLS receive path owns `recv` (TLS_RX configured).
    pub(crate) fn ktls_rx_active(&self) -> bool {
        self.ktls().is_some_and(|c| c.rx_on.load(Ordering::Acquire))
    }

    /// Whether the TCP connection is ESTABLISHED (`tls_init`).
    pub(super) fn tcp_established(&self) -> bool {
        let wired = match &*self.state.lock() {
            SocketState::InetConnected { tx, rx, .. }
            | SocketState::Inet6Connected { tx, rx, .. } => {
                return !rx.is_closed() && !tx.is_closed();
            }
            SocketState::InetWired { tcb_id, .. } | SocketState::Inet6Wired { tcb_id, .. } => {
                *tcb_id
            }
            _ => return false,
        };
        narf_net::tcp_stack::lookup_tcb(wired)
            .is_some_and(|t| t.lock().state == narf_net::tcp_stack::TcpState::Established)
    }

    /// `setsockopt` hook: `TCP_ULP` and `SOL_TLS`. `None` = not ours.
    pub(super) fn ktls_setsockopt(
        &self,
        level: u32,
        name: u32,
        value: &[u8],
    ) -> Option<SocketOpResult> {
        let inet_stream = matches!(self.domain, AF_INET | AF_INET6) && self.kind == SOCK_STREAM;
        if level == IPPROTO_TCP && name == TCP_ULP && inet_stream {
            return Some(match self.ktls_set_ulp(value) {
                Ok(()) => SocketOpResult::Ok(0),
                Err(e) => SocketOpResult::Err(e),
            });
        }
        if level != SOL_TLS {
            return None;
        }
        // No ULP: the foreign level reaches `ip_setsockopt`.
        let Some(ctx) = self.ktls() else {
            return Some(SocketOpResult::Err(SockError::NoProtoOpt));
        };
        Some(match self.ktls_set_tls_opt(&ctx, name, value) {
            Ok(()) => SocketOpResult::Ok(0),
            Err(e) => SocketOpResult::Err(e),
        })
    }

    /// `do_tcp_setsockopt(TCP_ULP)` → `tcp_set_ulp` → `tls_init`.
    fn ktls_set_ulp(&self, value: &[u8]) -> Result<(), SockError> {
        if value.is_empty() {
            return Err(SockError::InvalidArg);
        }
        let raw = &value[..value.len().min(TCP_ULP_NAME_MAX - 1)];
        let name = raw.split(|&b| b == 0).next().unwrap_or(&[]);
        // NARF registers one ULP; `__tcp_ulp_find_autoload` misses others.
        if name != b"tls" {
            return Err(SockError::NoEntry);
        }
        let mut slot = self.ktls.ctx.lock();
        if slot.is_some() {
            return Err(err(errno::EEXIST));
        }
        drop(slot);
        if !self.tcp_established() {
            return Err(SockError::NotConnected);
        }
        slot = self.ktls.ctx.lock();
        if slot.is_some() {
            return Err(err(errno::EEXIST));
        }
        let tcb = self.kernel_tcb_id();
        let ctx = Arc::new(Ktls::new(self.net_ns_id(), tcb.map_or(0, u64::from)));
        if let Some(id) = tcb {
            BY_TCB.lock().insert(id, Arc::downgrade(&ctx));
        }
        *slot = Some(ctx);
        self.ktls.on.store(true, Ordering::Release);
        Ok(())
    }

    /// `do_tls_setsockopt`.
    fn ktls_set_tls_opt(&self, ctx: &Ktls, name: u32, value: &[u8]) -> Result<(), SockError> {
        match name {
            k::TLS_TX | k::TLS_RX => self.ktls_set_conf(ctx, value, name == k::TLS_TX),
            k::TLS_TX_ZEROCOPY_RO => {
                if value.len() != 4 {
                    return Err(SockError::InvalidArg);
                }
                let v = u32::from_ne_bytes([value[0], value[1], value[2], value[3]]);
                if v > 1 {
                    return Err(SockError::InvalidArg);
                }
                ctx.zc_ro.store(v == 1, Ordering::Release);
                Ok(())
            }
            k::TLS_RX_EXPECT_NO_PAD => {
                if !ctx.tls13() || value.len() < 4 {
                    return Err(SockError::InvalidArg);
                }
                let v = u32::from_ne_bytes([value[0], value[1], value[2], value[3]]);
                if v > 1 || value[4..].iter().any(|&b| b != 0) {
                    return Err(SockError::InvalidArg);
                }
                let mut rx = ctx.rx.lock();
                if rx.cipher.is_none() {
                    return Err(SockError::InvalidArg);
                }
                rx.no_pad = v == 1;
                Ok(())
            }
            k::TLS_TX_MAX_PAYLOAD_LEN => {
                let mut tx = ctx.tx.lock();
                if tx.cipher.is_some() && !tx.open.is_empty() {
                    return Err(SockError::Busy);
                }
                if value.len() != 2 {
                    return Err(SockError::InvalidArg);
                }
                let v = usize::from(u16::from_ne_bytes([value[0], value[1]]));
                let min = k::TLS_MIN_RECORD_SIZE_LIM - usize::from(ctx.tls13());
                if !(min..=k::TLS_MAX_PAYLOAD_SIZE).contains(&v) {
                    return Err(SockError::InvalidArg);
                }
                tx.max_payload = v;
                Ok(())
            }
            _ => Err(SockError::NoProtoOpt),
        }
    }

    /// Whether a BPF psock is attached to this socket (`sk_psock(sk)`): some
    /// sockmap or sockhash holds it (`socket/sockmap.rs`). In Linux v7.3 TLS
    /// and sockmap are mutually exclusive: `do_tls_setsockopt_conf` and
    /// `tls_sw_recvmsg` refuse a socket with a psock with `EINVAL`, and
    /// `sk_psock_init` refuses a socket with a ULP
    /// (`SocketFile::psock_for_map`).
    fn ktls_psock_attached(&self) -> bool {
        self.psock().is_some()
    }

    /// `tls_set_device_offload` / `tls_set_device_offload_rx` for a
    /// kernel-TCP socket. `Err` when the direction stays in software.
    fn ktls_try_device(
        &self,
        ctx: &Ktls,
        value: &[u8],
        tx_dir: bool,
    ) -> Result<Arc<TlsDevCtx>, i32> {
        let tcb = self.kernel_tcb_id().ok_or(errno::EOPNOTSUPP as i32)?;
        let info = narf_net::tcp_stack::tls_sock_info(tcb).ok_or(errno::EINVAL as i32)?;
        // `get_netdev_for_sock`: no route, no device.
        let netdev = info.egress.as_ref().ok_or(errno::EINVAL as i32)?;
        let dev = ctx
            .dev
            .lock()
            .get_or_insert_with(|| TlsDevCtx::new(ctx.ns, info.flow))
            .clone();
        if tx_dir {
            dev.set_tx_offload(netdev, value, info.write_seq)?;
            // `sk_validate_xmit_skb` + `icsk_clean_acked`.
            narf_net::tcp_stack::set_tls_tx(tcb, Some(dev.clone()));
        } else {
            dev.set_rx_offload(netdev, value, info.copied_seq)?;
        }
        Ok(dev)
    }

    /// `do_tls_setsockopt_conf`: device offload first (TLS 1.2 AES-GCM on a
    /// device with `tls-hw-{tx,rx}-offload`), else `tls_set_sw_offload`.
    fn ktls_set_conf(&self, ctx: &Ktls, value: &[u8], tx_dir: bool) -> Result<(), SockError> {
        if self.ktls_psock_attached() {
            return Err(SockError::InvalidArg);
        }
        let (rekey_ok, rekey_err) = if tx_dir {
            (Stat::TxRekeyOk, Stat::TxRekeyError)
        } else {
            (Stat::RxRekeyOk, Stat::RxRekeyError)
        };
        // The ciphertext of a few records, for as long as the socket lives: under
        // the lock there may be no memory for so much in one piece.
        let mut raw = Vec::new();
        if !tx_dir && raw.try_reserve_exact(RAW_CAP).is_err() {
            return Err(SockError::NoMemory);
        }
        // Lock order: tx before rx.
        let mut tx = ctx.tx.lock();
        let mut rx = ctx.rx.lock();
        if rx.raw.capacity() < raw.capacity() {
            raw.append(&mut rx.raw);
            core::mem::swap(&mut rx.raw, &mut raw);
        }
        let (this, alt) = if tx_dir {
            (
                tx.cipher.as_ref().map(|c| c.id()),
                rx.cipher.as_ref().map(|c| c.id()),
            )
        } else {
            (
                rx.cipher.as_ref().map(|c| c.id()),
                tx.cipher.as_ref().map(|c| c.id()),
            )
        };
        let (desc, update) = match k::validate_conf(value, this, alt) {
            Ok(v) => v,
            Err(e) => {
                if e.rekey {
                    stats::inc(ctx.ns, rekey_err);
                }
                return Err(err(e.errno.into()));
            }
        };
        let cipher = match RecordCipher::new(desc, value) {
            Ok(c) => c,
            Err(e) => {
                if update {
                    stats::inc(ctx.ns, rekey_err);
                }
                return Err(err(e.into()));
            }
        };
        let version = cipher.prot().version;
        // A rekey (TLS 1.3 only) never reaches a device.
        let hw = !update && self.ktls_try_device(ctx, value, tx_dir).is_ok();
        if tx_dir {
            // A rekeyed asynchronous direction finishes the old key's
            // records first (`tls_sw_release_resources_tx` of the old one).
            if let Some(mut q) = tx.queue.take() {
                if let Ok(recs) = q.wait() {
                    tx.pending.extend(recs);
                }
            }
            tx.cipher = Some(cipher);
        } else {
            rx.cipher = Some(cipher);
            // `tls_finish_key_update`: the reader may continue.
            rx.key_update_pending = false;
            rx.ku_blocked = false;
        }
        ctx.version.store(version, Ordering::Release);
        if !tx_dir && hw {
            // `copied_seq` when the device took over: `raw` is empty, no
            // TLS receive has run yet.
            rx.dev_seq = self
                .kernel_tcb_id()
                .and_then(narf_net::tcp_stack::tls_sock_info)
                .map_or(0, |i| i.copied_seq.wrapping_sub(rx.raw.len() as u32));
        }
        let conf = if hw { TLS_CONF_HW } else { TLS_CONF_SW };
        if update {
            stats::inc(ctx.ns, rekey_ok);
        } else if tx_dir {
            // `TlsTxDevice` / `TlsCurrTxDevice` counted by the offload.
            ctx.tx_conf.store(conf, Ordering::Release);
            ctx.tx_on.store(true, Ordering::Release);
            if !hw {
                stats::inc(ctx.ns, Stat::TxSw);
                stats::inc(ctx.ns, Stat::CurrTxSw);
            }
        } else {
            ctx.rx_conf.store(conf, Ordering::Release);
            ctx.rx_on.store(true, Ordering::Release);
            if !hw {
                stats::inc(ctx.ns, Stat::RxSw);
                stats::inc(ctx.ns, Stat::CurrRxSw);
            }
        }
        Ok(())
    }

    /// `getsockopt` hook: `TCP_ULP` and `SOL_TLS`. `None` = not ours.
    pub(super) fn ktls_getsockopt(
        &self,
        level: u32,
        name: u32,
        buf: &mut [u8],
    ) -> Option<SocketOpResult> {
        let inet_stream = matches!(self.domain, AF_INET | AF_INET6) && self.kind == SOCK_STREAM;
        if level == IPPROTO_TCP && name == TCP_ULP && inet_stream {
            // `do_tcp_getsockopt(TCP_ULP)`: `min(len, TCP_ULP_NAME_MAX)`
            // bytes of the NUL-padded name, or an empty answer.
            if self.ktls().is_none() {
                return Some(SocketOpResult::OptValue { n: 0 });
            }
            let n = buf.len().min(TCP_ULP_NAME_MAX);
            let mut name = [0u8; TCP_ULP_NAME_MAX];
            name[..3].copy_from_slice(b"tls");
            buf[..n].copy_from_slice(&name[..n]);
            return Some(SocketOpResult::OptValue { n });
        }
        if level != SOL_TLS {
            return None;
        }
        let Some(ctx) = self.ktls() else {
            return Some(SocketOpResult::Err(SockError::NoProtoOpt));
        };
        Some(match Self::ktls_get_tls_opt(&ctx, name, buf) {
            Ok(n) => SocketOpResult::OptValue { n },
            Err(e) => SocketOpResult::Err(e),
        })
    }

    /// `do_tls_getsockopt`.
    fn ktls_get_tls_opt(ctx: &Ktls, name: u32, buf: &mut [u8]) -> Result<usize, SockError> {
        match name {
            k::TLS_TX | k::TLS_RX => {
                if buf.len() < k::CRYPTO_INFO_HDR {
                    return Err(SockError::InvalidArg);
                }
                let info = if name == k::TLS_TX {
                    ctx.tx.lock().cipher.as_ref().map(|c| c.crypto_info())
                } else {
                    ctx.rx.lock().cipher.as_ref().map(|c| c.crypto_info())
                };
                let info = info.ok_or(SockError::Busy)?;
                if buf.len() == k::CRYPTO_INFO_HDR {
                    buf.copy_from_slice(&info[..k::CRYPTO_INFO_HDR]);
                    return Ok(k::CRYPTO_INFO_HDR);
                }
                if buf.len() != info.len() {
                    return Err(SockError::InvalidArg);
                }
                buf.copy_from_slice(&info);
                Ok(info.len())
            }
            k::TLS_TX_ZEROCOPY_RO => {
                if buf.len() != 4 {
                    return Err(SockError::InvalidArg);
                }
                let v = u32::from(ctx.zc_ro.load(Ordering::Acquire));
                buf.copy_from_slice(&v.to_ne_bytes());
                Ok(4)
            }
            k::TLS_RX_EXPECT_NO_PAD => {
                if !ctx.tls13() || buf.len() < 4 {
                    return Err(SockError::InvalidArg);
                }
                let rx = ctx.rx.lock();
                if rx.cipher.is_none() {
                    return Err(SockError::InvalidArg);
                }
                buf[..4].copy_from_slice(&u32::from(rx.no_pad).to_ne_bytes());
                Ok(4)
            }
            k::TLS_TX_MAX_PAYLOAD_LEN => {
                if buf.len() < 2 {
                    return Err(SockError::InvalidArg);
                }
                let v = ctx.tx.lock().max_payload as u16;
                buf[..2].copy_from_slice(&v.to_ne_bytes());
                Ok(2)
            }
            _ => Err(SockError::NoProtoOpt),
        }
    }

    /// `dispatch_op` hook: send / receive / disconnect / shutdown of a TLS
    /// socket. Hands back the op when TLS does not own it.
    pub(super) fn ktls_dispatch<'a>(
        &self,
        op: SocketOp<'a>,
    ) -> Result<SocketOpResult, SocketOp<'a>> {
        let Some(ctx) = self.ktls() else {
            return Err(op);
        };
        match op {
            SocketOp::Send { buf, flags, .. } if ctx.tx_on.load(Ordering::Acquire) => {
                Ok(match self.ktls_send(&ctx, buf, flags) {
                    Ok(n) => SocketOpResult::Ok(n as u64),
                    Err(e) => SocketOpResult::Err(e),
                })
            }
            SocketOp::Recv { buf, flags }
                if ctx.rx_on.load(Ordering::Acquire) && flags & MSG_ERRQUEUE_ == 0 =>
            {
                let _ = self.ktls_flush(&ctx);
                Ok(match self.ktls_recv(&ctx, buf, flags) {
                    Ok(n) => SocketOpResult::Received { n, peer: None },
                    Err(e) => SocketOpResult::Err(e),
                })
            }
            // `tls_disconnect`: `connect(AF_UNSPEC)` is refused.
            SocketOp::Connect { addr } if addr.family == 0 => {
                Ok(SocketOpResult::Err(SockError::NotSupported))
            }
            SocketOp::Shutdown { how } => {
                let _ = self.ktls_flush(&ctx);
                Err(SocketOp::Shutdown { how })
            }
            other => {
                let _ = self.ktls_flush(&ctx);
                Err(other)
            }
        }
    }

    /// Push sealed bytes TCP has not taken. `Ok(true)` when none remain.
    fn ktls_flush(&self, ctx: &Ktls) -> Result<bool, SockError> {
        let mut tx = ctx.tx.lock();
        let r = self.ktls_flush_locked(&mut tx);
        // A failed asynchronous encryption (`tls_err_abort`).
        if let Some(e) = tx.queue.as_ref().map(|q| q.error()).filter(|&e| e != 0) {
            ctx.sk_err.store(e, Ordering::Release);
        }
        r
    }

    fn ktls_flush_locked(&self, tx: &mut TxState) -> Result<bool, SockError> {
        // `tls_tx_records`: asynchronously encrypted records whose turn
        // came. A failed completion was latched on the socket by
        // `ktls_push_open`'s caller path (`tls_err_abort`).
        if let Some(q) = tx.queue.as_mut() {
            match q.ready() {
                Ok(recs) => {
                    tx.pending.extend(recs);
                }
                Err(e) => return Err(err(e.into())),
            }
        }
        while let Some(record) = tx.pending.front() {
            let rest = record.get(tx.pending_sent..).unwrap_or(&[]);
            if rest.is_empty() {
                // An asynchronous record is queued with its bytes later.
                tx.pending.pop_front();
                tx.pending_sent = 0;
                continue;
            }
            match self.do_send(rest, MSG_NOSIGNAL, None) {
                Ok(0) | Err(SockError::WouldBlock) => return Ok(false),
                Ok(n) => tx.pending_sent += n,
                Err(e) => return Err(e),
            }
        }
        Ok(true)
    }

    /// Seal the open record as `content_type` and queue it. A wrapped
    /// sequence number drops the record and latches `EBADMSG`
    /// (`tls_advance_record_sn` → `tls_err_abort`); returns the bytes lost.
    fn ktls_push_open(&self, ctx: &Ktls, tx: &mut TxState, content_type: u8) -> Result<(), usize> {
        let Some(cipher) = tx.cipher.as_mut() else {
            return Ok(());
        };
        let lost = tx.open.len();
        let dev = if ctx.tx_hw() {
            ctx.dev.lock().clone()
        } else {
            None
        };
        let sealed = if let Some(dev) = dev {
            // `tls_device_sendmsg`: a plaintext record on the offload list;
            // the device (or the fallback) encrypts it on its way out.
            kdev::tx_push(&dev, cipher, content_type, &tx.open)
                .map(|(rec, wrapped)| (rec.to_vec(), wrapped))
        } else if cipher.async_capable() {
            // `tls_do_encryption` on an asynchronous AEAD: queued in order,
            // sent as completions arrive (`tls_encrypt_done`).
            let waker = ctx.waker();
            let q = tx.queue.get_or_insert_with(|| TxQueue::new(waker));
            q.submit(cipher, content_type, &tx.open)
                .map(|wrapped| (Vec::new(), wrapped))
        } else {
            cipher
                .seal(content_type, &tx.open)
                .map(|s| (s.wire, s.seq_wrapped))
        };
        tx.open.fill(0);
        tx.open.clear();
        match sealed {
            Ok((wire, false)) => {
                tx.pending.push_back(wire);
                let _ = self.ktls_flush_locked(tx);
                // `tls_encrypt_done` → `tls_err_abort`.
                if let Some(e) = tx.queue.as_ref().map(|q| q.error()).filter(|&e| e != 0) {
                    ctx.sk_err.store(e, Ordering::Release);
                }
                Ok(())
            }
            Err(e) if tx.queue.as_ref().is_some_and(|q| q.error() == e) => {
                ctx.sk_err.store(e, Ordering::Release);
                Err(lost)
            }
            _ => {
                ctx.sk_err.store(errno::EBADMSG as i32, Ordering::Release);
                Err(lost)
            }
        }
    }

    /// `tls_sw_splice_eof`: the open record goes as it is. Whether this socket sends TLS.
    pub(super) fn ktls_splice_eof(&self) -> bool {
        let Some(ctx) = self.ktls().filter(|ctx| ctx.tx_on.load(Ordering::Acquire)) else {
            return false;
        };
        let mut tx = ctx.tx.lock();
        if !tx.open.is_empty() && ctx.sk_err.load(Ordering::Acquire) == 0 {
            let _ = self.ktls_push_open(&ctx, &mut tx, k::TLS_RECORD_TYPE_DATA);
        }
        true
    }

    /// `tls_sw_sendmsg`.
    fn ktls_send(&self, ctx: &Ktls, buf: &[u8], flags: u32) -> Result<usize, SockError> {
        let allowed = MSG_MORE_
            | MSG_DONTWAIT_
            | MSG_NOSIGNAL
            | MSG_CMSG_COMPAT
            | MSG_SPLICE_PAGES
            | MSG_EOR_
            | MSG_SENDPAGE_NOPOLICY;
        let cmsg = ctx
            .send_cmsg
            .lock()
            .remove(&crate::handlers::current_task_id());
        if flags & !allowed != 0 {
            return Err(SockError::NotSupported);
        }
        let more = flags & MSG_MORE_ != 0;
        if more && flags & MSG_EOR_ != 0 {
            return Err(SockError::InvalidArg);
        }
        let mut tx = ctx.tx.lock();
        let mut content_type = k::TLS_RECORD_TYPE_DATA;
        if let Some(c) = cmsg {
            // `tls_process_cmsg`: no SOL_TLS record, a short one, an unknown
            // type, or one with MSG_MORE is EINVAL; the open record is
            // closed first (`tls_handle_open_record`).
            let t = c.map_err(|e| err(e.into()))?;
            if more {
                return Err(SockError::InvalidArg);
            }
            if !tx.open.is_empty()
                && self
                    .ktls_push_open(ctx, &mut tx, k::TLS_RECORD_TYPE_DATA)
                    .is_err()
            {
                return Err(err(errno::EBADMSG));
            }
            content_type = t;
        }
        let mut copied = 0usize;
        let mut failure = None;
        while copied < buf.len() {
            let sk_err = ctx.sk_err.load(Ordering::Acquire);
            if sk_err != 0 {
                failure = Some(err(sk_err.into()));
                break;
            }
            match self.ktls_flush_locked(&mut tx) {
                Ok(true) => {}
                Ok(false) => {
                    failure = Some(SockError::WouldBlock);
                    break;
                }
                Err(e) => {
                    failure = Some(e);
                    break;
                }
            }
            let room = tx.max_payload.saturating_sub(tx.open.len());
            let take = room.min(buf.len() - copied);
            tx.open.extend_from_slice(&buf[copied..copied + take]);
            copied += take;
            let full = tx.open.len() >= tx.max_payload;
            if full || (copied == buf.len() && !more) {
                if let Err(lost) = self.ktls_push_open(ctx, &mut tx, content_type) {
                    copied = copied.saturating_sub(lost);
                    failure = Some(err(errno::EBADMSG));
                    break;
                }
            }
        }
        if copied > 0 || buf.is_empty() {
            return Ok(copied);
        }
        // `sk_stream_error`: EPIPE becomes the pending socket error.
        Err(failure.unwrap_or(SockError::WouldBlock))
    }

    /// Pull ciphertext from TCP into `raw`.
    fn ktls_pull(&self, rx: &mut RxState) {
        if rx.eof || rx.transport.is_some() {
            return;
        }
        const PIECE: usize = 16 * 1024;
        let mut tmp = Zeroizing::new(Vec::new());
        if tmp.try_reserve_exact(PIECE).is_err() {
            // The data stays in TCP, and the socket readable.
            return;
        }
        while rx.raw.len() < RAW_CAP {
            tmp.resize(PIECE.min(RAW_CAP - rx.raw.len()), 0);
            match self.do_recv(&mut tmp, 0) {
                Ok((0, _)) => {
                    rx.eof = true;
                    break;
                }
                Ok((n, _)) => rx.raw.extend_from_slice(&tmp[..n]),
                Err(SockError::WouldBlock) => break,
                Err(e) => {
                    rx.transport = Some(e);
                    break;
                }
            }
        }
    }

    /// Cut and decrypt every whole record in `raw` into `list`, stopping at
    /// a parser or decrypt failure, after a KeyUpdate, or once `list` holds
    /// `limit` bytes.
    fn ktls_prefetch(ctx: &Ktls, rx: &mut RxState, limit: usize) {
        let dev = if ctx.rx_hw() {
            ctx.dev.lock().clone()
        } else {
            None
        };
        while rx.stop == RxStop::More && !rx.ku_blocked && rx.held < limit {
            let Some(cipher) = rx.cipher.as_mut() else {
                return;
            };
            if dev.is_none() && async_crypto::rx_async_capable(cipher) {
                // `tls_sw_recvmsg` with `async_capable`: submit the data
                // records at hand together, then wait for all of them
                // (`tls_decrypt_async_wait`).
                if !Self::ktls_prefetch_async(ctx, rx) {
                    return;
                }
                continue;
            }
            let prot = cipher.prot();
            let n = match k::parse_header(&prot, &rx.raw) {
                Ok(Some(n)) if rx.raw.len() >= n => n,
                Ok(_) => return,
                Err(e) => {
                    // `tls_strp_abort_strp`.
                    ctx.sk_err.store(e, Ordering::Release);
                    rx.stop = RxStop::Strp {
                        errno: e,
                        reported: false,
                    };
                    return;
                }
            };
            let opened = match &dev {
                // `tls_rx_one_record` → `tls_decrypt_device`: the device
                // may have decrypted the record (or part of it). `raw` is
                // all the socket holds: TCP was read dry into it.
                Some(dev) => {
                    let seq = rx.dev_seq;
                    let inq = rx.raw.len() as u32;
                    dev.rx_resync_new_rec(n as u32, seq, cipher.rec_seq(), inq);
                    let mut rec = Zeroizing::new(rx.raw[..n].to_vec());
                    kdev::rx_record(dev, cipher, seq, &mut rec, inq).map(|(o, _)| o)
                }
                None => cipher.open(&rx.raw[..n]),
            };
            let opened = match opened {
                Ok(o) => o,
                Err(_) => {
                    rx.stop = RxStop::Decrypt;
                    return;
                }
            };
            rx.raw[..n].fill(0);
            rx.raw.drain(..n);
            rx.dev_seq = rx.dev_seq.wrapping_add(n as u32);
            Self::ktls_list_record(ctx, rx, prot, opened);
        }
    }

    /// Queue one decrypted record for readers.
    fn ktls_list_record(ctx: &Ktls, rx: &mut RxState, prot: k::Prot, opened: k::Opened) {
        if prot.tls13() && rx.no_pad {
            // The optimistic no-padding decrypt had to be redone.
            if opened.content_type != k::TLS_RECORD_TYPE_DATA || opened.padded {
                if opened.padded {
                    stats::inc(ctx.ns, Stat::RxNoPadViolation);
                }
                stats::inc(ctx.ns, Stat::DecryptRetry);
            }
        }
        let key_update = opened.content_type == k::TLS_RECORD_TYPE_HANDSHAKE
            && opened.data.first() == Some(&k::TLS_HANDSHAKE_KEYUPDATE);
        let mut data = Zeroizing::new(opened.data);
        if data.capacity() > 2 * data.len() {
            // Keep none of the room the record's padding took.
            data = Zeroizing::new(data.to_vec());
        }
        let rec = RxRec {
            content_type: opened.content_type,
            data,
            off: 0,
            listed: false,
            key_update,
            seen: false,
        };
        rx.records += 1;
        // To a reader two empty data records in a row are one.
        if rec.is_empty_data() && rx.list.back().is_some_and(RxRec::is_empty_data) {
            return;
        }
        rx.push_record(rec);
        if key_update {
            rx.ku_blocked = true;
        }
    }

    /// The asynchronous batch of [`Self::ktls_prefetch`] (TLS 1.2 only):
    /// every whole data record at the head of `raw` goes to the engine; a
    /// control record decrypts alone. Returns whether records were taken.
    fn ktls_prefetch_async(ctx: &Ktls, rx: &mut RxState) -> bool {
        const BATCH: usize = 16;
        let Some(cipher) = rx.cipher.as_mut() else {
            return false;
        };
        let prot = cipher.prot();
        let mut lens = Vec::new();
        let mut at = 0;
        let mut batch = RxBatch::new(ctx.waker());
        while lens.len() < BATCH {
            let n = match k::parse_header(&prot, &rx.raw[at..]) {
                Ok(Some(n)) if rx.raw.len() - at >= n => n,
                Ok(_) => break,
                Err(e) => {
                    if lens.is_empty() {
                        ctx.sk_err.store(e, Ordering::Release);
                        rx.stop = RxStop::Strp {
                            errno: e,
                            reported: false,
                        };
                    }
                    break;
                }
            };
            // `darg.async` only for data records; anything else waits
            // for its predecessors and goes alone.
            if rx.raw[at] != k::TLS_RECORD_TYPE_DATA && !lens.is_empty() {
                break;
            }
            if batch.submit(cipher, &rx.raw[at..at + n]).is_err() {
                break;
            }
            lens.push(n);
            at += n;
            if rx.raw[at - n] != k::TLS_RECORD_TYPE_DATA {
                break;
            }
        }
        if lens.is_empty() {
            return false;
        }
        let results = batch.wait(ctx.ns);
        for (n, r) in lens.into_iter().zip(results) {
            match r {
                Ok(opened) => {
                    rx.raw[..n].fill(0);
                    rx.raw.drain(..n);
                    Self::ktls_list_record(ctx, rx, prot, opened);
                }
                Err(e) => {
                    // Counted by the completion; the socket is dead
                    // (`tls_err_abort`), later records stay unread.
                    rx.decrypt_counted = e == errno::EBADMSG as i32;
                    rx.stop = RxStop::Decrypt;
                    return false;
                }
            }
        }
        true
    }

    /// `sock_rcvlowat`.
    fn ktls_target(&self, len: usize, waitall: bool) -> usize {
        let lowat = if waitall {
            len
        } else {
            (self.options.lock().ext.rcvlowat.max(1) as usize).min(len)
        };
        lowat.max(1)
    }

    /// A blocking receive would sleep before it reached `target`: every
    /// decrypted record is data and they fall short, with nothing that
    /// would end the wait (an error, EOF, KeyUpdate, or no room for more
    /// than `limit` bytes of records).
    fn ktls_would_wait(ctx: &Ktls, rx: &RxState, target: usize, limit: usize) -> bool {
        if rx
            .list
            .iter()
            .any(|r| r.content_type != k::TLS_RECORD_TYPE_DATA)
        {
            return false;
        }
        let have: usize = rx.list.iter().map(RxRec::left).sum();
        have < target
            && rx.held < limit
            && !rx.key_update_pending
            && !rx.ku_blocked
            && rx.stop == RxStop::More
            && rx.transport.is_none()
            && !rx.eof
            && ctx.sk_err.load(Ordering::Acquire) == 0
    }

    /// The kernel memory decrypted records may hold: `sk_rcvbuf`, or twice
    /// the `len` bytes of a receive that leaves its records in the list while
    /// it waits (`MSG_WAITALL`) or peeks.
    fn ktls_rx_limit(&self, len: usize) -> usize {
        (self.options.lock().rcvbuf as usize)
            .max(len.saturating_mul(2))
            .max(1)
    }

    /// `tls_sw_recvmsg` in one step, for a receive that keeps nothing between
    /// attempts.
    fn ktls_recv(&self, ctx: &Ktls, buf: &mut [u8], flags: u32) -> Result<usize, SockError> {
        let call = TlsRecv {
            len: buf.len(),
            done: 0,
            flags,
            nonblock: flags & MSG_DONTWAIT_ != 0 || self.is_nonblock(),
        };
        match self.ktls_recv_with(ctx, buf, call, false) {
            TlsPass::More { n, .. } | TlsPass::Done(n) => Ok(n),
            TlsPass::Failed(e) => Err(e),
        }
    }

    /// One pass of the receive `call` into `buf`, which holds at most what is
    /// left of it. The caller keeps the bytes; `MSG_PEEK` is not for passes.
    pub(crate) fn ktls_recv_pass(&self, buf: &mut [u8], call: TlsRecv) -> TlsPass {
        let Some(ctx) = self.ktls() else {
            return TlsPass::Failed(SockError::InvalidArg);
        };
        let _ = self.ktls_flush(&ctx);
        self.ktls_recv_with(&ctx, buf, call, true)
    }

    /// Take back `bytes`, what the last pass got and the user could not be
    /// given (`put_on_rx_list_err`): the next receive starts with them. One
    /// pass gets records of one type only.
    #[cold]
    #[inline(never)]
    pub(crate) fn ktls_recv_undo(&self, bytes: &[u8]) {
        let Some(ctx) = self.ktls() else {
            return;
        };
        let task = crate::handlers::current_task_id();
        let content_type = ctx
            .recv_meta
            .lock()
            .get(&task)
            .and_then(|meta| meta.record_type)
            .unwrap_or(k::TLS_RECORD_TYPE_DATA);
        let rec = RxRec {
            content_type,
            data: Zeroizing::new(bytes.to_vec()),
            off: 0,
            listed: true,
            key_update: false,
            seen: true,
        };
        let mut rx = ctx.rx.lock();
        rx.held += rec.charge();
        rx.list.push_front(rec);
    }

    /// `tls_sw_recvmsg`, as one pass of `call` when it `keeps` the bytes it
    /// gets, else as all of it.
    fn ktls_recv_with(&self, ctx: &Ktls, buf: &mut [u8], call: TlsRecv, keeps: bool) -> TlsPass {
        let TlsRecv {
            done,
            flags,
            nonblock,
            ..
        } = call;
        let task = crate::handlers::current_task_id();
        let room = ctx.recv_room.lock().remove(&task);
        ctx.recv_meta.lock().remove(&task);
        // `tls_sw_recvmsg`: no TLS reads through a psock.
        if self.ktls_psock_attached() {
            return TlsPass::Failed(SockError::InvalidArg);
        }
        let peek = flags & MSG_PEEK != 0;
        let len = buf.len();
        // What the receive is still short of.
        let target = self
            .ktls_target(call.len, flags & MSG_WAITALL_ != 0)
            .saturating_sub(done);
        let limit = self.ktls_rx_limit(if keeps { 0 } else { len });
        let mut rx = ctx.rx.lock();
        rx.wait_mark = None;
        self.ktls_pull(&mut rx);
        // TCP may hold more than fits beside the socket.
        let full = rx.raw.len() >= RAW_CAP;
        let records = rx.records;
        Self::ktls_prefetch(ctx, &mut rx, limit);
        let fresh = rx.records != records;
        if len == 0 {
            return TlsPass::Done(0);
        }
        if !keeps && !nonblock && Self::ktls_would_wait(ctx, &rx, target, limit) {
            rx.wait_mark = Some(rx.records);
            return TlsPass::Failed(SockError::WouldBlock);
        }
        let mut meta = RecvMeta::default();
        if done > 0 {
            // Every pass before this one ended at least one data record.
            meta.record_type = Some(k::TLS_RECORD_TYPE_DATA);
            meta.eor = true;
        }
        // `tls_record_content_type` with `put_cmsg` into `room`.
        let control_ok = room.is_some_and(|r| r >= CMSG_LEN_1);
        let content = |meta: &mut RecvMeta, ty: u8| -> Result<bool, SockError> {
            match meta.record_type {
                None => {
                    meta.record_type = Some(ty);
                    if ty != k::TLS_RECORD_TYPE_DATA && !control_ok {
                        return Err(err(errno::EIO));
                    }
                    Ok(true)
                }
                Some(c) => Ok(c == ty),
            }
        };
        let mut copied = 0usize;
        let mut failure: Option<SockError> = None;
        // `process_rx_list`: records already on Linux's rx_list.
        let mut i = 0usize;
        let mut more = false;
        while copied < len && i < rx.list.len() && rx.list[i].listed {
            match content(&mut meta, rx.list[i].content_type) {
                Err(e) => {
                    more = true;
                    if copied == 0 {
                        failure = Some(e);
                    }
                    break;
                }
                Ok(false) => {
                    more = true;
                    break;
                }
                Ok(true) => {}
            }
            let rec = &mut rx.list[i];
            let chunk = rec.left().min(len - copied);
            buf[copied..copied + chunk].copy_from_slice(&rec.data[rec.off..rec.off + chunk]);
            copied += chunk;
            if peek {
                meta.eor = true;
                i += 1;
                continue;
            }
            rec.off += chunk;
            if rec.left() > 0 {
                break;
            }
            meta.eor = true;
            rx.drop_record(i);
        }
        let control = meta.record_type;
        if let Some(e) = failure {
            if meta.record_type.is_some() {
                ctx.recv_meta.lock().insert(task, meta);
            }
            return TlsPass::Failed(e);
        }
        if more || control.is_some_and(|c| c != k::TLS_RECORD_TYPE_DATA) {
            ctx.recv_meta.lock().insert(task, meta);
            return TlsPass::Done(copied);
        }
        // The decrypt loop: fresh records, while short of `target` or while
        // another whole record is ready.
        let mut j = i;
        let mut decrypted = 0usize;
        let mut eor = false;
        // Whether something ended the receive, whatever it is short of.
        let mut over = false;
        while copied + decrypted < len && (copied + decrypted < target || rx.msg_ready_after(j)) {
            let has_copied = done + copied + decrypted > 0;
            if j >= rx.list.len() {
                if keeps && (fresh || copied + decrypted > 0) && rx.more_undecrypted(full) {
                    // Another pass has room for them.
                    break;
                }
                over = true;
                // `tls_rx_rec_wait`.
                if rx.key_update_pending {
                    failure = Some(err(errno::EKEYEXPIRED));
                    break;
                }
                match rx.stop {
                    RxStop::Decrypt => {
                        if !core::mem::take(&mut rx.decrypt_counted) {
                            stats::inc(ctx.ns, Stat::DecryptError);
                        }
                        ctx.sk_err.store(errno::EBADMSG as i32, Ordering::Release);
                        failure = Some(err(errno::EBADMSG));
                        break;
                    }
                    RxStop::Strp {
                        errno: e,
                        reported: false,
                    } => {
                        if !has_copied {
                            rx.stop = RxStop::Strp {
                                errno: e,
                                reported: true,
                            };
                            ctx.sk_err.store(0, Ordering::Release);
                            failure = Some(err(e.into()));
                        }
                        break;
                    }
                    _ => {}
                }
                let sk_err = ctx.sk_err.load(Ordering::Acquire);
                if sk_err != 0 {
                    // `sock_error` consumes it unless bytes were copied.
                    if !has_copied {
                        ctx.sk_err.store(0, Ordering::Release);
                        failure = Some(err(sk_err.into()));
                    }
                    break;
                }
                if let Some(e) = rx.transport {
                    if !has_copied {
                        rx.transport = None;
                        rx.eof = true;
                        failure = Some(e);
                    }
                    break;
                }
                if !rx.eof {
                    failure = Some(SockError::WouldBlock);
                    over = false;
                }
                break;
            }
            // Decrypting a KeyUpdate arms `key_update_pending`
            // (`tls_check_pending_rekey`).
            let rec = &mut rx.list[j];
            let fresh_ku = rec.key_update && !rec.seen;
            rec.seen = true;
            if fresh_ku {
                rx.key_update_pending = true;
                stats::inc(ctx.ns, Stat::RxRekeyReceived);
            }
            let rec = &mut rx.list[j];
            let ty = rec.content_type;
            match content(&mut meta, ty) {
                Err(e) => {
                    rec.listed = true;
                    if !has_copied {
                        failure = Some(e);
                    }
                    over = true;
                    break;
                }
                Ok(false) => {
                    rec.listed = true;
                    over = true;
                    break;
                }
                Ok(true) => {}
            }
            let at = copied + decrypted;
            let chunk = rec.left().min(len - at);
            buf[at..at + chunk].copy_from_slice(&rec.data[rec.off..rec.off + chunk]);
            decrypted += chunk;
            if peek {
                rec.listed = true;
                j += 1;
            } else if chunk < rec.left() {
                // Partly read: back on rx_list; `len` is exhausted.
                rec.off += chunk;
                rec.listed = true;
            } else {
                rx.drop_record(j);
                eor = true;
            }
            if ty != k::TLS_RECORD_TYPE_DATA {
                over = true;
                break;
            }
        }
        meta.eor |= eor;
        let total = copied + decrypted;
        ctx.recv_meta.lock().insert(task, meta);
        if keeps && !over && done + total < call.len {
            // Linux reads on while a record is ready, and waits for the next
            // one while short of the target.
            let ready = j < rx.list.len() || ((fresh || total > 0) && rx.more_undecrypted(full));
            if ready || (total < target && !nonblock) {
                return TlsPass::More {
                    n: total,
                    wait: !ready,
                };
            }
        }
        match failure {
            Some(e) if total == 0 => TlsPass::Failed(e),
            _ => TlsPass::Done(total),
        }
    }

    /// The control messages and `msg_flags` bits a TLS `recvmsg` adds:
    /// `TLS_GET_RECORD_TYPE` and `MSG_EOR`. `None` when TLS RX is off.
    pub(crate) fn ktls_recv_cmsgs(&self) -> Option<RecvCmsgs> {
        let ctx = self.ktls()?;
        if !ctx.rx_on.load(Ordering::Acquire) {
            return None;
        }
        let meta = ctx
            .recv_meta
            .lock()
            .remove(&crate::handlers::current_task_id())
            .unwrap_or_default();
        let mut records = Vec::new();
        if let Some(t) = meta.record_type {
            records.push((SOL_TLS as i32, k::TLS_GET_RECORD_TYPE, alloc::vec![t]));
        }
        Some((records, if meta.eor { MSG_EOR_ } else { 0 }))
    }

    /// Record the caller's `recvmsg` control buffer before the receive
    /// runs (`put_cmsg` needs `CMSG_LEN(1)` for a non-data record).
    pub(crate) fn ktls_recv_control(&self, control: u64, controllen: u64) {
        let Some(ctx) = self.ktls() else {
            return;
        };
        let room = if control == 0 { 0 } else { controllen as usize };
        ctx.recv_room
            .lock()
            .insert(crate::handlers::current_task_id(), room);
    }

    /// `sendmsg` with a control buffer on a TLS transmit socket: stash
    /// what `tls_process_cmsg` makes of it for the send about to run.
    /// `tls` is the record type of the last `TLS_SET_RECORD_TYPE`, or the
    /// errno of the first bad `SOL_TLS` record; `None` with no `SOL_TLS`
    /// record. Returns whether anything was stashed.
    pub(crate) fn ktls_send_control(
        &self,
        controllen: usize,
        tls: Option<Result<u8, i64>>,
    ) -> bool {
        let Some(ctx) = self.ktls() else {
            return false;
        };
        if controllen == 0 || !ctx.tx_on.load(Ordering::Acquire) {
            return false;
        }
        let v = match tls {
            Some(Ok(t)) => Ok(t),
            Some(Err(e)) => Err(e as i32),
            None => Err(errno::EINVAL as i32),
        };
        ctx.send_cmsg
            .lock()
            .insert(crate::handlers::current_task_id(), v);
        true
    }

    /// Drop a stash [`ktls_send_control`](Self::ktls_send_control) left.
    pub(crate) fn ktls_send_control_done(&self) {
        if let Some(ctx) = self.ktls() {
            ctx.send_cmsg
                .lock()
                .remove(&crate::handlers::current_task_id());
        }
    }

    /// `tls_sw_splice_read`: move up to `max` bytes of the next data record
    /// into `sink`. Control records cannot be spliced (`EINVAL`).
    pub(crate) fn ktls_splice_read(
        &self,
        max: usize,
        sink: &mut dyn FnMut(&[u8]) -> Result<usize, SockError>,
    ) -> Result<usize, SockError> {
        let ctx = self.ktls().ok_or(SockError::InvalidArg)?;
        let _ = self.ktls_flush(&ctx);
        let limit = self.ktls_rx_limit(0);
        let mut rx = ctx.rx.lock();
        rx.wait_mark = None;
        self.ktls_pull(&mut rx);
        Self::ktls_prefetch(&ctx, &mut rx, limit);
        if rx.list.is_empty() {
            if rx.key_update_pending {
                return Err(err(errno::EKEYEXPIRED));
            }
            match rx.stop {
                RxStop::Decrypt => {
                    if !core::mem::take(&mut rx.decrypt_counted) {
                        stats::inc(ctx.ns, Stat::DecryptError);
                    }
                    ctx.sk_err.store(errno::EBADMSG as i32, Ordering::Release);
                    return Err(err(errno::EBADMSG));
                }
                RxStop::Strp {
                    errno: e,
                    reported: false,
                } => {
                    rx.stop = RxStop::Strp {
                        errno: e,
                        reported: true,
                    };
                    ctx.sk_err.store(0, Ordering::Release);
                    return Err(err(e.into()));
                }
                _ => {}
            }
            if let Some(e) = rx.transport.take() {
                rx.eof = true;
                return Err(e);
            }
            if rx.eof || max == 0 {
                return Ok(0);
            }
            return Err(SockError::WouldBlock);
        }
        let rec = &mut rx.list[0];
        let fresh_ku = rec.key_update && !rec.seen;
        rec.seen = true;
        rec.listed = true;
        if fresh_ku {
            rx.key_update_pending = true;
            stats::inc(ctx.ns, Stat::RxRekeyReceived);
        }
        let rec = &mut rx.list[0];
        if rec.content_type != k::TLS_RECORD_TYPE_DATA {
            return Err(SockError::InvalidArg);
        }
        let chunk = rec.left().min(max);
        let n = sink(&rec.data[rec.off..rec.off + chunk])?;
        rec.off += n.min(chunk);
        if rec.left() == 0 {
            rx.drop_record(0);
        }
        Ok(n)
    }

    /// `tls_sk_poll` over the TCP mask `base`.
    pub(super) fn ktls_poll_adjust(&self, base: u32) -> u32 {
        use narf_filesystem::{POLL_ERR, POLL_HUP, POLL_IN, POLL_RDNORM};
        let Some(ctx) = self.ktls() else {
            return base;
        };
        let _ = self.ktls_flush(&ctx);
        let mut mask = base;
        if ctx.sk_err.load(Ordering::Acquire) != 0 {
            mask |= POLL_ERR;
        }
        if !ctx.rx_on.load(Ordering::Acquire) || base & (POLL_HUP | crate::epoll::EPOLLRDHUP) != 0 {
            return mask;
        }
        let mut rx = ctx.rx.lock();
        self.ktls_pull(&mut rx);
        let head = rx
            .cipher
            .as_ref()
            .map(|c| k::parse_header(&c.prot(), &rx.raw));
        if let Some(head) = head {
            if let (Err(e), RxStop::More) = (head, rx.stop) {
                if rx.list.is_empty() {
                    ctx.sk_err.store(e, Ordering::Release);
                    rx.stop = RxStop::Strp {
                        errno: e,
                        reported: false,
                    };
                    mask |= POLL_ERR;
                }
            }
        }
        let decrypted = !rx.list.is_empty() && rx.wait_mark.is_none();
        let fresh_record = rx.raw_ready() && !matches!(rx.stop, RxStop::Strp { .. });
        let ended = rx.eof || rx.transport.is_some();
        if (decrypted || fresh_record || ended) && !rx.key_update_pending {
            mask |= POLL_IN | POLL_RDNORM;
        } else {
            mask &= !(POLL_IN | POLL_RDNORM);
        }
        mask
    }

    /// `arm_cells` hook for a TLS receiver: register on the transport's cells
    /// for wakeups, but report readiness from [`ktls_poll_adjust`], so a
    /// partial record never reads as `POLLIN`.
    pub(super) fn ktls_arm(
        &self,
        interest: u32,
        arm_one: &mut dyn FnMut(&narf_lib::readiness::Readiness, u32) -> u32,
        one_shot_id: Option<u64>,
    ) -> Option<u32> {
        use narf_filesystem::{POLL_ERR, POLL_HUP, POLL_IN, POLL_OUT};
        let ctx = self.ktls()?;
        if !ctx.rx_on.load(Ordering::Acquire) && {
            let tx = ctx.tx.lock();
            tx.pending.is_empty() && tx.queue.as_ref().is_none_or(|q| q.is_empty())
        } {
            return None;
        }
        enum Cells {
            Rings(Arc<RingBuf>, Arc<RingBuf>),
            Tcb(u32),
        }
        let cells = match &*self.state.lock() {
            SocketState::InetConnected { tx, rx, .. }
            | SocketState::Inet6Connected { tx, rx, .. } => Cells::Rings(rx.clone(), tx.clone()),
            SocketState::InetWired { tcb_id, .. } | SocketState::Inet6Wired { tcb_id, .. } => {
                Cells::Tcb(*tcb_id)
            }
            _ => return None,
        };
        // Sealed bytes waiting on TCP room must wake this waiter too.
        let out = POLL_OUT | POLL_ERR | POLL_HUP;
        let tcb_cell;
        let registered: [(&narf_lib::readiness::Readiness, u32); 2] = match &cells {
            Cells::Rings(rx, tx) => [(rx.readiness(), POLL_IN | POLL_HUP), (tx.readiness(), out)],
            Cells::Tcb(id) => {
                tcb_cell = crate::handlers::tcb_cell(*id);
                [(&*tcb_cell, POLL_IN | out), (&*tcb_cell, 0)]
            }
        };
        for (cell, mask) in registered {
            if mask != 0 {
                let _ = arm_one(cell, mask);
            }
        }
        let live = self.poll_readiness() & (interest | POLL_ERR | POLL_HUP);
        if live != 0 {
            if let Some(id) = one_shot_id {
                for (cell, mask) in registered {
                    if mask != 0 {
                        cell.disarm(id);
                    }
                }
            }
        }
        Some(live)
    }

    /// Close: push what TCP will take now and drop the context (keys and
    /// buffered plaintext are scrubbed; an open `MSG_MORE` record is
    /// discarded, as `tls_sw_release_resources_tx` does).
    pub(super) fn ktls_release(&self) {
        if !self.ktls.on.load(Ordering::Acquire) {
            return;
        }
        let ctx = self.ktls.ctx.lock().take();
        if let Some(id) = self.kernel_tcb_id() {
            BY_TCB.lock().remove(&id);
        }
        if let Some(ctx) = ctx {
            {
                // `tls_sw_release_resources_tx`: wait for the encryptions
                // in flight (`tls_encrypt_async_wait`) and send them.
                let mut tx = ctx.tx.lock();
                if let Some(q) = tx.queue.as_mut() {
                    if let Ok(recs) = q.wait() {
                        tx.pending.extend(recs);
                    }
                }
            }
            let _ = self.ktls_flush(&ctx);
            // `tls_device_sk_destruct` / `tls_device_offload_cleanup_rx`:
            // the device contexts go with the socket. The TCP hook stays
            // until then: a retransmission of an offloaded record still
            // needs the record list, so it is removed only once the
            // records are no longer reachable from the socket.
            let dev = ctx.dev.lock().take();
            if let Some(dev) = dev {
                if let Some(tcb) = self.kernel_tcb_id() {
                    narf_net::tcp_stack::set_tls_tx(tcb, None);
                }
                dev.cleanup_tx();
                dev.cleanup_rx();
            }
        }
    }
}

/// `/proc/net/tls_stat` for one network namespace.
pub(crate) fn render_tls_stat(namespace: u64) -> Vec<u8> {
    stats::render(namespace)
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// The keys of `tls_crypto_info_init(TLS 1.3, AES-GCM-128)`.
    fn cipher() -> Option<RecordCipher> {
        let desc = k::cipher_desc(k::TLS_CIPHER_AES_GCM_128)?;
        let mut info = alloc::vec![0u8; desc.info_len];
        info[..2].copy_from_slice(&k::TLS_1_3_VERSION.to_ne_bytes());
        info[2..4].copy_from_slice(&k::TLS_CIPHER_AES_GCM_128.to_ne_bytes());
        RecordCipher::new(desc, &info).ok()
    }

    /// A receiver, and the sender's half of the keys.
    fn receiver() -> Option<(Ktls, RecordCipher)> {
        let ctx = Ktls::new(0, 0);
        ctx.rx.lock().cipher = Some(cipher()?);
        Some((ctx, cipher()?))
    }

    fn feed(ctx: &Ktls, sender: &mut RecordCipher, content_type: u8, data: &[u8]) -> bool {
        let Ok(sealed) = sender.seal(content_type, data) else {
            return false;
        };
        ctx.rx.lock().raw.extend_from_slice(&sealed.wire);
        true
    }

    /// Empty data records take the place of one between other records, and a
    /// reader waiting for data goes on waiting.
    fn smoke_ktls_empty_records_take_one_place() -> TestResult {
        let Some((ctx, mut sender)) = receiver() else {
            return TestResult::Fail("setup: no AES-GCM-128");
        };
        const LIMIT: usize = 1 << 20;
        for _ in 0..4 {
            for _ in 0..500 {
                if !feed(&ctx, &mut sender, k::TLS_RECORD_TYPE_DATA, &[]) {
                    return TestResult::Fail("setup: seal failed");
                }
            }
            let mut rx = ctx.rx.lock();
            SocketFile::ktls_prefetch(&ctx, &mut rx, LIMIT);
            if !rx.raw.is_empty() || rx.list.len() != 1 {
                return TestResult::Fail("empty records were not taken as one");
            }
            if !SocketFile::ktls_would_wait(&ctx, &rx, 1, LIMIT) {
                return TestResult::Fail("empty records ended the wait for data");
            }
        }
        let records: [(u8, &[u8]); 5] = [
            (k::TLS_RECORD_TYPE_DATA, b"data"),
            (k::TLS_RECORD_TYPE_DATA, &[]),
            (k::TLS_RECORD_TYPE_DATA, &[]),
            (k::TLS_RECORD_TYPE_ALERT, &[1, 0]),
            (k::TLS_RECORD_TYPE_DATA, &[]),
        ];
        for (content_type, data) in records {
            if !feed(&ctx, &mut sender, content_type, data) {
                return TestResult::Fail("setup: seal failed");
            }
        }
        let mut rx = ctx.rx.lock();
        SocketFile::ktls_prefetch(&ctx, &mut rx, LIMIT);
        let lens: Vec<usize> = rx.list.iter().map(RxRec::left).collect();
        if lens != [0, 4, 0, 2, 0] {
            return TestResult::Fail("records around empty ones were lost or moved");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/ktls", smoke_ktls_empty_records_take_one_place);

    /// Decryption stops when the unread records hold the limit, leaves the
    /// rest encrypted, and goes on where it stopped once they were read.
    fn smoke_ktls_unread_records_are_bounded() -> TestResult {
        let Some((ctx, mut sender)) = receiver() else {
            return TestResult::Fail("setup: no AES-GCM-128");
        };
        const LIMIT: usize = 8192;
        const RECORDS: u8 = 40;
        for n in 0..RECORDS {
            if !feed(&ctx, &mut sender, k::TLS_RECORD_TYPE_DATA, &[n; 1000]) {
                return TestResult::Fail("setup: seal failed");
            }
        }
        let mut rx = ctx.rx.lock();
        let mut next = 0;
        while next < RECORDS {
            // Again and again, as a reader that only peeks does.
            for _ in 0..8 {
                SocketFile::ktls_prefetch(&ctx, &mut rx, LIMIT);
            }
            if rx.list.is_empty() || rx.list.len() * 1000 > LIMIT + 1000 {
                return TestResult::Fail("unread records are not held to the limit");
            }
            if !rx.raw.is_empty() && SocketFile::ktls_would_wait(&ctx, &rx, 1 << 20, LIMIT) {
                return TestResult::Fail("a full list waits for a record it cannot take");
            }
            while let Some(rec) = rx.list.front() {
                if rec.data[..] != [next; 1000] {
                    return TestResult::Fail("a record was lost or changed");
                }
                rx.drop_record(0);
                next += 1;
            }
        }
        if rx.held != 0 || !rx.raw.is_empty() {
            return TestResult::Fail("reading everything left something held");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/ktls", smoke_ktls_unread_records_are_bounded);
}
