// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) 2018, Mellanox Technologies All rights reserved.
// Linux sources for portions of this file:
// - net/tls/tls_device.c (GPL-2.0 OR Linux-OpenIB)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/tls/tls_device.c
//   Original authors: Mellanox Technologies
//   TX record list (tls_get_record, tls_tcp_clean_acked, tls_push_record,
//   the start-marker record), TX/RX resync (tls_device_resync_tx,
//   tls_device_rx_resync_new_rec, tls_device_rx_resync_async,
//   tls_device_core_ctrl_rx_resync), tls_device_decrypted /
//   tls_device_reencrypt, tls_set_device_offload{,_rx}, tls_device_down and
//   tls_dev_event.
// - net/tls/tls_device_fallback.c (GPL-2.0 OR Linux-OpenIB)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/tls/tls_device_fallback.c
//   Original authors: Mellanox Technologies
//   tls_validate_xmit_skb / tls_sw_fallback: which segments bypass, which
//   are encrypted in software and which are dropped.
// - include/net/tls.h (GPL-2.0 OR Linux-OpenIB)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/include/net/tls.h
//   Original authors: Mellanox Technologies, Dave Watson
//   tlsdev_ops, tls_offload_ctx_dir, tls_offload_sync_type, RESYNC_REQ*,
//   the resync request encodings and context flag meanings.
// - include/linux/netdev_features.h (GPL-2.0-or-later)
//   NETIF_F_HW_TLS_TX_BIT / NETIF_F_HW_TLS_RX_BIT.
// The tls_device files are dual-licensed; this file takes the GPL-2.0 option.
// Modified for NARF (Rust rewrite). Attribution updated 2026-12-16.
// Linux kernel credits: see LICENSES.md.

//! NIC kTLS offload (`tls_device.c` + `tls_device_fallback.c`).
//!
//! A device that sets [`NETIF_F_HW_TLS_TX`] / [`NETIF_F_HW_TLS_RX`] and
//! registers [`TlsDevOps`] ([`set_tlsdev_ops`]) takes over AES-GCM record
//! crypto of a TLS 1.2 socket:
//!
//! - **TX.** The record layer frames plaintext records with a placeholder
//!   tag ([`tx_push`]) and keeps each on the context's record list until
//!   TCP acknowledges it ([`TlsDevCtx::clean_acked`]). TCP hands every
//!   payload-carrying segment to [`TlsDevCtx::validate_xmit`]
//!   (`sk_validate_xmit_skb`): a segment leaving through the offloading
//!   device goes to the driver ([`TlsDevOps::tls_dev_xmit`], which may look
//!   up the record of a retransmission with [`TlsDevCtx::tx_sync_info`]);
//!   one routed elsewhere, or sent after the device went down, is
//!   encrypted in software from the record list (`tls_sw_fallback`), and a
//!   segment sent before offload started passes through.
//! - **RX.** The driver decrypts in place and marks the TCP sequence
//!   ranges it decrypted ([`TlsDevCtx::mark_decrypted`], NARF's stand-in for
//!   `skb->decrypted`). For each record the record layer asks
//!   [`rx_record`], which opens a fully decrypted record without the AEAD,
//!   re-encrypts the decrypted parts of a mixed one before the software
//!   decrypt (`tls_device_reencrypt`) and runs the resync machinery:
//!   driver-requested ([`SyncType::DriverReq`], [`SyncType::DriverReqAsync`])
//!   or core next-record hints ([`SyncType::CoreNextHint`]).
//! - **Teardown.** `NETDEV_DOWN` / `NETDEV_UNREGISTER` move every context
//!   bound to the device to software (`tls_device_down`): TX falls back,
//!   RX is degraded, the driver's contexts are deleted.
//!
//! Linux passes the `struct sock` to the driver and lets it find the
//! context; NARF's transmit hooks carry no socket, so the driver step of
//! `ndo_start_xmit` is [`TlsDevOps::tls_dev_xmit`], called with the
//! context and the segment's sequence number.

use super::{stats, Opened, RecordCipher, Zeroizing, TLS_1_2_VERSION, TLS_HEADER_SIZE};
use crate::iface::NetIfaceSnapshot;
use crate::netdev_notifier as nn;
use alloc::{
    collections::VecDeque,
    string::String,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use narf_crypto::api::{alloc_aead_sync, AeadTfm};
use narf_lib::{errno, sync::IrqSafeSpinLock};

/// `NETIF_F_HW_TLS_TX_BIT` (ethtool `tls-hw-tx-offload`).
pub const NETIF_F_HW_TLS_TX_BIT: u32 = 53;
/// `NETIF_F_HW_TLS_RX_BIT` (ethtool `tls-hw-rx-offload`).
pub const NETIF_F_HW_TLS_RX_BIT: u32 = 54;
/// `NETIF_F_HW_TLS_TX`.
pub const NETIF_F_HW_TLS_TX: u64 = 1 << NETIF_F_HW_TLS_TX_BIT;
/// `NETIF_F_HW_TLS_RX`.
pub const NETIF_F_HW_TLS_RX: u64 = 1 << NETIF_F_HW_TLS_RX_BIT;

/// `enum tls_offload_ctx_dir`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum OffloadDir {
    /// `TLS_OFFLOAD_CTX_DIR_RX`.
    Rx = 0,
    /// `TLS_OFFLOAD_CTX_DIR_TX`.
    Tx = 1,
}

/// `enum tls_offload_sync_type`: who drives RX resynchronisation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SyncType {
    /// `TLS_OFFLOAD_SYNC_TYPE_DRIVER_REQ`: the driver names the header
    /// it wants confirmed ([`TlsDevCtx::rx_resync_request`]).
    DriverReq = 0,
    /// `TLS_OFFLOAD_SYNC_TYPE_CORE_NEXT_HINT`: the core tells the device
    /// where the next record starts after records arrive undecrypted.
    CoreNextHint = 1,
    /// `TLS_OFFLOAD_SYNC_TYPE_DRIVER_REQ_ASYNC`: the driver opens a window
    /// in which the core logs record headers, then names one of them.
    DriverReqAsync = 2,
}

/// `RESYNC_REQ`: a request is pending.
pub const RESYNC_REQ: u64 = 1 << 0;
/// `RESYNC_REQ_ASYNC`: the request is in its logging stage.
pub const RESYNC_REQ_ASYNC: u64 = 1 << 1;
/// `TLS_DEVICE_RESYNC_NH_START_IVAL`.
pub const TLS_DEVICE_RESYNC_NH_START_IVAL: u32 = 2;
/// `TLS_DEVICE_RESYNC_NH_MAX_IVAL`.
pub const TLS_DEVICE_RESYNC_NH_MAX_IVAL: u32 = 128;
/// `TLS_DEVICE_RESYNC_ASYNC_LOGMAX`.
pub const TLS_DEVICE_RESYNC_ASYNC_LOGMAX: usize = 13;

/// `TLS_RX_DEV_DEGRADED`: the device went down under an RX offload.
const RX_DEV_DEGRADED: u32 = 1 << 0;
/// `TLS_TX_SYNC_SCHED`: the driver asked for a TX resync.
const TX_SYNC_SCHED: u32 = 1 << 1;

/// The driver holds the RX context (bit [`OffloadDir`]): `rx_conf ==
/// TLS_HW` without `TLS_RX_DEV_CLOSED`.
const DEV_CTX_RX: u32 = 1 << OffloadDir::Rx as u32;
/// The driver holds the TX context.
const DEV_CTX_TX: u32 = 1 << OffloadDir::Tx as u32;

/// `struct tlsdev_ops`, plus NARF's transmit step.
///
/// Called without any kTLS lock held, from socket context (add, del,
/// resync) or the TCP transmit path with the connection locked (xmit,
/// TX resync): an implementation must not call back into TCP.
pub trait TlsDevOps: Send + Sync {
    /// `tls_dev_add`: install the keys of one direction of `ctx`.
    /// `crypto_info` is the socket's `tls12_crypto_info_aes_gcm_*`;
    /// `start_tcp_sn` the TCP sequence number of the first offloaded byte
    /// (`write_seq` for TX, `copied_seq` for RX). The implementation copies
    /// what it needs and scrubs its copies on [`TlsDevOps::tls_dev_del`].
    fn tls_dev_add(
        &self,
        netdev: &str,
        ctx: &Arc<TlsDevCtx>,
        dir: OffloadDir,
        crypto_info: &[u8],
        start_tcp_sn: u32,
    ) -> Result<(), i32>;

    /// `tls_dev_del`: release one direction.
    fn tls_dev_del(&self, netdev: &str, ctx: &Arc<TlsDevCtx>, dir: OffloadDir);

    /// `tls_dev_resync`: the record with sequence number `rcd_sn` starts
    /// at TCP sequence `seq`.
    fn tls_dev_resync(
        &self,
        netdev: &str,
        ctx: &Arc<TlsDevCtx>,
        seq: u32,
        rcd_sn: [u8; 8],
        dir: OffloadDir,
    ) -> Result<(), i32>;

    /// The TLS step of the driver's `ndo_start_xmit`
    /// (`mlx5e_ktls_handle_tx_skb` and its peers): `payload` is the
    /// plaintext TCP payload starting at sequence `seq`, with placeholder
    /// tags. A device that encrypts at DMA time leaves it as is; a model
    /// encrypts it here. An error drops the segment.
    fn tls_dev_xmit(
        &self,
        netdev: &str,
        ctx: &Arc<TlsDevCtx>,
        seq: u32,
        payload: &mut [u8],
    ) -> Result<(), i32>;
}

struct OpsEntry {
    ns: u64,
    ifindex: u32,
    ops: Arc<dyn TlsDevOps>,
    /// Changes when the device goes down or gets other ops, so that
    /// [`TlsDevCtx::attach`] notices it (`device_offload_lock`).
    epoch: u64,
}

/// A value no [`OpsEntry::epoch`] had before.
fn next_epoch() -> u64 {
    static EPOCH: AtomicU64 = AtomicU64::new(0);
    EPOCH.fetch_add(1, Ordering::Relaxed)
}

static OPS: IrqSafeSpinLock<Vec<OpsEntry>> = IrqSafeSpinLock::new(Vec::new());
static LIVE: IrqSafeSpinLock<Vec<Weak<TlsDevCtx>>> = IrqSafeSpinLock::new(Vec::new());
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

/// `netdev->tlsdev_ops = ops` for interface `name` (in the initial
/// namespace). Returns `false` when `name` is not registered. The entry
/// goes with the interface's `NETDEV_UNREGISTER`.
pub fn set_tlsdev_ops(name: &str, ops: Arc<dyn TlsDevOps>) -> bool {
    let Some(dev) = crate::iface::lookup(name) else {
        return false;
    };
    let mut g = OPS.lock();
    g.retain(|e| !(e.ns == dev.net_ns_id && e.ifindex == dev.ifindex));
    g.push(OpsEntry {
        ns: dev.net_ns_id,
        ifindex: dev.ifindex,
        ops,
        epoch: next_epoch(),
    });
    true
}

/// Remove `name`'s ops and move the contexts bound to it to software (as
/// for `NETDEV_DOWN`). Returns whether ops were registered.
pub fn clear_tlsdev_ops(name: &str) -> bool {
    let Some(dev) = crate::iface::lookup(name) else {
        return false;
    };
    remove_ops(dev.net_ns_id, dev.ifindex)
}

/// The ops go first: an offload under way then finds them gone in
/// [`TlsDevCtx::attach`], or its context is among those moved here.
fn remove_ops(ns: u64, ifindex: u32) -> bool {
    let removed = {
        let mut g = OPS.lock();
        let before = g.len();
        g.retain(|e| !(e.ns == ns && e.ifindex == ifindex));
        g.len() != before
    };
    tls_device_down(ns, ifindex);
    removed
}

/// The device's ops and their [`OpsEntry::epoch`].
fn ops_for(ns: u64, ifindex: u32) -> Option<(Arc<dyn TlsDevOps>, u64)> {
    OPS.lock()
        .iter()
        .find(|e| e.ns == ns && e.ifindex == ifindex)
        .map(|e| (e.ops.clone(), e.epoch))
}

/// Whether `dev` has registered [`TlsDevOps`].
pub fn has_tlsdev_ops(dev: &NetIfaceSnapshot) -> bool {
    ops_for(dev.net_ns_id, dev.ifindex).is_some()
}

/// `tls_dev_event`.
fn tls_dev_event(event: u32, info: &nn::NetdevNotifierInfo<'_>) -> i32 {
    let dev = info.dev;
    match event {
        nn::NETDEV_REGISTER | nn::NETDEV_FEAT_CHANGE => {
            // A device advertising TLS offload must carry the ops
            // (`tls_dev_add`, `tls_dev_del`, and for RX `tls_dev_resync`;
            // the trait has all three).
            if crate::bonding::is_bond_master(&dev.name) {
                return nn::NOTIFY_DONE;
            }
            let features = crate::iface::active_features(&dev.name).unwrap_or(0);
            if features & (NETIF_F_HW_TLS_TX | NETIF_F_HW_TLS_RX) != 0 && !has_tlsdev_ops(dev) {
                return nn::NOTIFY_BAD;
            }
            nn::NOTIFY_DONE
        }
        nn::NETDEV_DOWN => {
            tls_device_down(dev.net_ns_id, dev.ifindex);
            nn::NOTIFY_DONE
        }
        nn::NETDEV_UNREGISTER => {
            remove_ops(dev.net_ns_id, dev.ifindex);
            nn::NOTIFY_DONE
        }
        _ => nn::NOTIFY_DONE,
    }
}

static TLS_DEV_NOTIFIER: nn::NotifierBlock = nn::NotifierBlock {
    notifier_call: tls_dev_event,
    priority: 0,
};

/// `tls_device_init`: register the notifier, once at network init, before
/// any device can advertise TLS offload. A second call changes nothing
/// (`EEXIST`). Linux's `tls_register` fails on any other error; NARF has no
/// module to refuse, so it says that offload will not follow the devices.
pub fn tls_device_init() {
    match nn::register_netdevice_notifier(&TLS_DEV_NOTIFIER) {
        Ok(()) => {}
        Err(e) if e == narf_lib::errno::EEXIST as i32 => {}
        Err(e) => narf_console::klog!("tls: netdevice notifier not registered: errno {}", e),
    }
}

/// `tls_device_down`: every context bound to device `ifindex` stops
/// offloading. TX switches to the software fallback, RX is degraded (no
/// more resyncs; decrypted bytes still in flight are re-encrypted), and
/// the driver's contexts are deleted. Returns how many contexts moved.
pub fn tls_device_down(ns: u64, ifindex: u32) -> usize {
    // Before the walk: an offload that is not listed yet sees it.
    for e in OPS.lock().iter_mut() {
        if e.ns == ns && e.ifindex == ifindex {
            e.epoch = next_epoch();
        }
    }
    let ctxs: Vec<Arc<TlsDevCtx>> = {
        let mut live = LIVE.lock();
        live.retain(|w| w.strong_count() > 0);
        live.iter().filter_map(Weak::upgrade).collect()
    };
    ctxs.iter()
        .filter(|ctx| ctx.device_down(ns, ifindex))
        .count()
}

/// The connection a context belongs to (what a driver reads from the
/// `struct sock` to steer and match its flow).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TlsFlow {
    /// IPv6 addresses (IPv4 ones are in the first four bytes).
    pub ipv6: bool,
    /// Local address.
    pub saddr: [u8; 16],
    /// Remote address.
    pub daddr: [u8; 16],
    /// Local port.
    pub sport: u16,
    /// Remote port.
    pub dport: u16,
}

struct Bound {
    ns: u64,
    ifindex: u32,
    name: String,
    ops: Arc<dyn TlsDevOps>,
}

impl Clone for Bound {
    fn clone(&self) -> Self {
        Self {
            ns: self.ns,
            ifindex: self.ifindex,
            name: self.name.clone(),
            ops: self.ops.clone(),
        }
    }
}

/// `struct tls_record_info`: one record on the TX list. `data` is the
/// whole plaintext record (header, explicit nonce, data, tag placeholder).
struct TxRecord {
    end_seq: u32,
    data: Zeroizing<Vec<u8>>,
}

impl TxRecord {
    fn start_seq(&self) -> u32 {
        self.end_seq.wrapping_sub(self.data.len() as u32)
    }
}

/// `struct tls_offload_context_tx`.
struct TxOffload {
    records: VecDeque<TxRecord>,
    /// `unacked_record_sn`: sequence number of the list's first record
    /// (the start marker's is the first record's minus one).
    unacked_record_sn: u64,
    /// TCP sequence of the next record (`tp->write_seq` as records are
    /// pushed; NARF's record layer is the connection's only writer).
    write_seq: u32,
    /// `tls_sw_fallback_init`'s synchronous AEAD and implicit salt.
    fallback: AeadTfm,
    salt: Zeroizing<[u8; 4]>,
}

/// `struct tls_offload_resync_async`.
#[derive(Default)]
struct ResyncAsync {
    log: [u32; TLS_DEVICE_RESYNC_ASYNC_LOGMAX],
    loglen: usize,
    rcd_delta: u16,
}

/// `struct tls_offload_context_rx` (the parts not in the atomics).
struct RxOffload {
    resync_type: SyncType,
    nh_reset: bool,
    nh_do_now: bool,
    decrypted_failed: u32,
    decrypted_tgt: u32,
    resync_async: ResyncAsync,
    /// Decrypted TCP ranges `[start, end)` not yet consumed by a record.
    decrypted: Vec<(u32, u32)>,
}

/// A socket's offload state (`tls_context` with `priv_ctx_tx` /
/// `priv_ctx_rx` of a device). One per socket, shared by both directions,
/// kept by the record layer and, for TX, by the TCP connection.
pub struct TlsDevCtx {
    id: u64,
    ns: u64,
    flow: TlsFlow,
    bound: IrqSafeSpinLock<Option<Bound>>,
    /// `sk->sk_destruct == tls_device_sk_destruct`: a direction has been
    /// offloaded once.
    attached: AtomicBool,
    /// The directions the driver holds a context for ([`DEV_CTX_RX`],
    /// [`DEV_CTX_TX`]). Whoever clears a bit calls `tls_dev_del` for it.
    dev_ctx: AtomicU32,
    flags: AtomicU32,
    tx_hw: AtomicBool,
    rx_hw: AtomicBool,
    tx: IrqSafeSpinLock<Option<TxOffload>>,
    rx: IrqSafeSpinLock<Option<RxOffload>>,
    /// `rx_ctx->resync_req`.
    resync_req: AtomicU64,
    /// `resync_async->req`.
    resync_async_req: AtomicU64,
}

impl core::fmt::Debug for TlsDevCtx {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TlsDevCtx")
            .field("id", &self.id)
            .field("tx_hw", &self.tx_hw.load(Ordering::Relaxed))
            .field("rx_hw", &self.rx_hw.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

/// What [`TlsDevCtx::tx_sync_info`] reports for a retransmission
/// (`tls_get_record` + the record bytes before the segment, as
/// `mlx5e_ktls_tx_handle_ooo` collects them for its DUMP WQEs).
pub struct TxSyncInfo {
    /// The record's sequence number.
    pub rcd_sn: u64,
    /// TCP sequence of the record's first byte.
    pub record_start: u32,
    /// The record's plaintext bytes from its start up to the segment.
    pub prefix: Zeroizing<Vec<u8>>,
    /// The segment starts before offload did (`tls_record_is_start_marker`).
    pub before_offload: bool,
}

impl core::fmt::Debug for TxSyncInfo {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // The prefix is plaintext: only its length is printed.
        f.debug_struct("TxSyncInfo")
            .field("rcd_sn", &self.rcd_sn)
            .field("record_start", &self.record_start)
            .field("prefix_len", &self.prefix.len())
            .field("before_offload", &self.before_offload)
            .finish()
    }
}

/// How a record arrived (`tls_device_decrypted`'s classification).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RxVerdict {
    /// Every byte was decrypted by the device.
    Decrypted,
    /// No byte was decrypted: software decrypts.
    Encrypted,
    /// Some ranges (offsets into the record) were decrypted: they are
    /// re-encrypted, then software decrypts (`tls_device_reencrypt`).
    Mixed(Vec<(usize, usize)>),
}

fn before(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

fn after(a: u32, b: u32) -> bool {
    before(b, a)
}

/// `between(seq, lo, hi)`: `lo <= seq <= hi` in sequence space.
fn between(seq: u32, lo: u32, hi: u32) -> bool {
    hi.wrapping_sub(lo) >= seq.wrapping_sub(lo)
}

impl TlsDevCtx {
    /// A context for the connection `flow` in namespace `ns`, not yet
    /// offloading anything.
    pub fn new(ns: u64, flow: TlsFlow) -> Arc<Self> {
        Arc::new(Self {
            id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
            ns,
            flow,
            bound: IrqSafeSpinLock::new(None),
            attached: AtomicBool::new(false),
            dev_ctx: AtomicU32::new(0),
            flags: AtomicU32::new(0),
            tx_hw: AtomicBool::new(false),
            rx_hw: AtomicBool::new(false),
            tx: IrqSafeSpinLock::new(None),
            rx: IrqSafeSpinLock::new(None),
            resync_req: AtomicU64::new(0),
            resync_async_req: AtomicU64::new(0),
        })
    }

    /// A unique id drivers key their per-context state by.
    pub fn id(&self) -> u64 {
        self.id
    }

    /// The connection.
    pub fn flow(&self) -> TlsFlow {
        self.flow
    }

    /// Namespace of the socket.
    pub fn ns(&self) -> u64 {
        self.ns
    }

    /// `tx_conf == TLS_HW`.
    pub fn tx_offloaded(&self) -> bool {
        self.tx_hw.load(Ordering::Acquire)
    }

    /// `rx_conf == TLS_HW`.
    pub fn rx_offloaded(&self) -> bool {
        self.rx_hw.load(Ordering::Acquire)
    }

    /// The device the context is bound to (`tls_ctx->netdev`); `None`
    /// before offload and after `tls_device_down`.
    pub fn netdev(&self) -> Option<(u32, String)> {
        self.bound
            .lock()
            .as_ref()
            .map(|b| (b.ifindex, b.name.clone()))
    }

    /// `TLS_RX_DEV_DEGRADED`.
    pub fn rx_degraded(&self) -> bool {
        self.flags.load(Ordering::Acquire) & RX_DEV_DEGRADED != 0
    }

    /// The device's side of an offload: `feature` must be active and the
    /// ops there. The epoch is read before the caller checks that the
    /// device is up, for [`Self::attach`].
    fn bind(dev: &NetIfaceSnapshot, feature: u64) -> Result<(Bound, u64), i32> {
        let ops = ops_for(dev.net_ns_id, dev.ifindex);
        let features = crate::iface::active_features(&dev.name).unwrap_or(0);
        let (true, Some((ops, epoch))) = (features & feature != 0, ops) else {
            return Err(errno::EOPNOTSUPP as i32);
        };
        Ok((
            Bound {
                ns: dev.net_ns_id,
                ifindex: dev.ifindex,
                name: dev.name.clone(),
                ops,
            },
            epoch,
        ))
    }

    /// The checks of `tls_set_device_offload{,_rx}` under
    /// `device_offload_lock`: `EINVAL` for a device that is down;
    /// `EOPNOTSUPP` when the other direction was offloaded through another
    /// device or its device went down (`tls_device_can_attach`).
    fn may_attach(&self, dev: &NetIfaceSnapshot) -> Result<(), i32> {
        if !crate::iface::by_index_in(dev.net_ns_id, dev.ifindex).is_some_and(|d| d.link_up) {
            return Err(errno::EINVAL as i32);
        }
        let same = || {
            self.bound
                .lock()
                .as_ref()
                .is_some_and(|b| b.ns == dev.net_ns_id && b.ifindex == dev.ifindex)
        };
        if self.attached.load(Ordering::Acquire) && !same() {
            return Err(errno::EOPNOTSUPP as i32);
        }
        Ok(())
    }

    /// `tls_device_attach` of the directions `added` (`tls_dev_add` took
    /// them). Linux holds `device_offload_lock` from its check that the
    /// device is up to here, so a device going down waits and then finds
    /// the context. NARF calls the driver without a lock: `epoch`, read
    /// before that check, differs if the device went down since, and its
    /// `tls_device_down` may have missed this context, so it is run here.
    fn attach(self: &Arc<Self>, b: Bound, epoch: u64, added: u32) {
        let (ns, ifindex) = (b.ns, b.ifindex);
        self.dev_ctx.fetch_or(added, Ordering::AcqRel);
        self.attached.store(true, Ordering::Release);
        *self.bound.lock() = Some(b);
        {
            let mut live = LIVE.lock();
            live.retain(|w| w.strong_count() > 0);
            if !live
                .iter()
                .any(|w| core::ptr::eq(w.as_ptr(), Arc::as_ptr(self)))
            {
                live.push(Arc::downgrade(self));
            }
        }
        if ops_for(ns, ifindex).is_none_or(|(_, now)| now != epoch) {
            self.device_down(ns, ifindex);
        }
    }

    /// `tls_device_down` for one context; false when it is not bound to
    /// the device.
    fn device_down(self: &Arc<Self>, ns: u64, ifindex: u32) -> bool {
        let bound = {
            let mut b = self.bound.lock();
            match b.as_ref() {
                Some(d) if d.ns == ns && d.ifindex == ifindex => b.take(),
                _ => None,
            }
        };
        let Some(dev) = bound else { return false };
        self.flags.fetch_or(RX_DEV_DEGRADED, Ordering::AcqRel);
        self.dev_del(&dev, DEV_CTX_TX);
        self.dev_del(&dev, DEV_CTX_RX);
        true
    }

    /// `tls_dev_del` of one direction, if the driver still has it.
    fn dev_del(self: &Arc<Self>, dev: &Bound, bit: u32) {
        if self.dev_ctx.fetch_and(!bit, Ordering::AcqRel) & bit == 0 {
            return;
        }
        let dir = if bit == DEV_CTX_TX {
            OffloadDir::Tx
        } else {
            OffloadDir::Rx
        };
        dev.ops.tls_dev_del(&dev.name, self, dir);
    }

    /// `tls_set_device_offload`: offload TX of a socket whose egress
    /// device is `dev`. `crypto_info` is the validated `TLS_TX` struct,
    /// `write_seq` TCP's next unwritten sequence number. Errors as Linux:
    /// `EEXIST` already offloaded, `EOPNOTSUPP` no TLS TX feature (or
    /// ops) on the device, not TLS 1.2, or RX offloaded elsewhere
    /// (`tls_device_can_attach`), `EINVAL` not an offloadable cipher or
    /// device down, else the driver's errno. On an error the
    /// caller falls back to software (`do_tls_setsockopt_conf`).
    pub fn set_tx_offload(
        self: &Arc<Self>,
        dev: &NetIfaceSnapshot,
        crypto_info: &[u8],
        write_seq: u32,
    ) -> Result<(), i32> {
        if self.tx.lock().is_some() {
            return Err(errno::EEXIST as i32);
        }
        let (b, epoch) = Self::bind(dev, NETIF_F_HW_TLS_TX)?;
        let (version, cipher) = super::info_header(crypto_info).ok_or(errno::EINVAL as i32)?;
        if version != TLS_1_2_VERSION {
            return Err(errno::EOPNOTSUPP as i32);
        }
        let desc = super::cipher_desc(cipher)
            .filter(|d| d.offloadable() && crypto_info.len() == d.info_len)
            .ok_or(errno::EINVAL as i32)?;
        // `tls_sw_fallback_init`: a synchronous AEAD keyed like the device.
        let mut fallback = alloc_aead_sync(desc.alg).map_err(super::crypto_errno)?;
        fallback
            .setkey(&crypto_info[desc.key_offset()..desc.salt_offset()])
            .map_err(super::crypto_errno)?;
        fallback
            .set_tag_len(desc.tag)
            .map_err(super::crypto_errno)?;
        let mut salt = Zeroizing::new([0u8; 4]);
        salt.copy_from_slice(&crypto_info[desc.salt_offset()..desc.rec_seq_offset()]);
        let mut rec_seq = [0u8; 8];
        rec_seq.copy_from_slice(&crypto_info[desc.rec_seq_offset()..desc.rec_seq_offset() + 8]);
        self.may_attach(dev)?;
        // The start marker: a zero-length record ending where offload
        // starts, so earlier bytes bypass the fallback.
        let mut records = VecDeque::new();
        records.push_back(TxRecord {
            end_seq: write_seq,
            data: Zeroizing::new(Vec::new()),
        });
        *self.tx.lock() = Some(TxOffload {
            records,
            unacked_record_sn: u64::from_be_bytes(rec_seq).wrapping_sub(1),
            write_seq,
            fallback,
            salt,
        });
        if let Err(e) = b
            .ops
            .tls_dev_add(&b.name, self, OffloadDir::Tx, crypto_info, write_seq)
        {
            *self.tx.lock() = None;
            return Err(e);
        }
        self.attach(b, epoch, DEV_CTX_TX);
        self.tx_hw.store(true, Ordering::Release);
        stats::inc(self.ns, stats::Stat::TxDevice);
        stats::inc(self.ns, stats::Stat::CurrTxDevice);
        Ok(())
    }

    /// `tls_set_device_offload_rx`: offload RX on `dev` from TCP sequence
    /// `copied_seq` (the next byte the record layer reads). The record
    /// layer keeps its software cipher for records the device did not
    /// decrypt. Errors as [`TlsDevCtx::set_tx_offload`].
    pub fn set_rx_offload(
        self: &Arc<Self>,
        dev: &NetIfaceSnapshot,
        crypto_info: &[u8],
        copied_seq: u32,
    ) -> Result<(), i32> {
        let (version, cipher) = super::info_header(crypto_info).ok_or(errno::EINVAL as i32)?;
        if version != TLS_1_2_VERSION {
            return Err(errno::EOPNOTSUPP as i32);
        }
        if self.rx.lock().is_some() {
            return Err(errno::EEXIST as i32);
        }
        let (b, epoch) = Self::bind(dev, NETIF_F_HW_TLS_RX)?;
        if !super::cipher_desc(cipher).is_some_and(|d| d.offloadable()) {
            return Err(errno::EOPNOTSUPP as i32);
        }
        self.may_attach(dev)?;
        *self.rx.lock() = Some(RxOffload {
            resync_type: SyncType::DriverReq,
            nh_reset: true,
            nh_do_now: false,
            decrypted_failed: 0,
            decrypted_tgt: 0,
            resync_async: ResyncAsync::default(),
            decrypted: Vec::new(),
        });
        if let Err(e) = b
            .ops
            .tls_dev_add(&b.name, self, OffloadDir::Rx, crypto_info, copied_seq)
        {
            *self.rx.lock() = None;
            return Err(e);
        }
        self.attach(b, epoch, DEV_CTX_RX);
        self.rx_hw.store(true, Ordering::Release);
        stats::inc(self.ns, stats::Stat::RxDevice);
        stats::inc(self.ns, stats::Stat::CurrRxDevice);
        Ok(())
    }

    // ---- TX ----------------------------------------------------------

    /// `tls_push_record`: append a framed record (from
    /// [`RecordCipher::frame_plain`]) whose sequence number is `rcd_sn`.
    /// Returns the TCP sequence of its first byte. A pending TX resync
    /// request is answered here, at a record boundary.
    pub fn push_record(
        self: &Arc<Self>,
        rcd_sn: [u8; 8],
        data: Zeroizing<Vec<u8>>,
    ) -> Result<u32, i32> {
        let start = {
            let mut g = self.tx.lock();
            let tx = g.as_mut().ok_or(errno::EINVAL as i32)?;
            let start = tx.write_seq;
            tx.write_seq = start.wrapping_add(data.len() as u32);
            tx.records.push_back(TxRecord {
                end_seq: tx.write_seq,
                data,
            });
            start
        };
        if self.flags.load(Ordering::Acquire) & TX_SYNC_SCHED != 0 {
            self.resync_tx(start, rcd_sn);
        }
        Ok(start)
    }

    /// `tls_device_resync_tx`.
    fn resync_tx(self: &Arc<Self>, seq: u32, rcd_sn: [u8; 8]) {
        let bound = self.bound.lock().clone();
        let err = match bound {
            Some(b) => b
                .ops
                .tls_dev_resync(&b.name, self, seq, rcd_sn, OffloadDir::Tx)
                .err(),
            None => None,
        };
        if err.is_none() {
            self.flags.fetch_and(!TX_SYNC_SCHED, Ordering::AcqRel);
        }
    }

    /// `tls_offload_tx_resync_request`: the driver lost track of the
    /// stream (it saw `got_seq`, expected `exp_seq`); the next record
    /// pushed carries a resync.
    pub fn tx_resync_request(&self, _got_seq: u32, _exp_seq: u32) {
        self.flags.fetch_or(TX_SYNC_SCHED, Ordering::AcqRel);
    }

    /// `tls_offload_tx_resync_pending`.
    pub fn tx_resync_pending(&self) -> bool {
        self.flags.load(Ordering::Acquire) & TX_SYNC_SCHED != 0
    }

    /// `tls_tcp_clean_acked`: TCP acknowledged everything before
    /// `acked_seq`; drop the records it covers.
    pub fn clean_acked(&self, acked_seq: u32) {
        let mut g = self.tx.lock();
        let Some(tx) = g.as_mut() else { return };
        let mut deleted = 0u64;
        while tx
            .records
            .front()
            .is_some_and(|r| !before(acked_seq, r.end_seq))
        {
            tx.records.pop_front();
            deleted += 1;
        }
        tx.unacked_record_sn = tx.unacked_record_sn.wrapping_add(deleted);
    }

    /// Records still waiting for their acknowledgement (start marker
    /// included).
    pub fn tx_records(&self) -> usize {
        self.tx.lock().as_ref().map_or(0, |t| t.records.len())
    }

    /// `tls_get_record`: index and sequence number of the record holding
    /// TCP sequence `seq`.
    fn get_record(tx: &TxOffload, seq: u32) -> Option<(usize, u64)> {
        let first = tx.records.front()?;
        if !first.data.is_empty() {
            let last = tx.records.back()?;
            if !between(seq, first.start_seq(), last.end_seq) {
                return None;
            }
        }
        let mut sn = tx.unacked_record_sn;
        for (i, r) in tx.records.iter().enumerate() {
            if before(seq, r.end_seq) {
                return Some((i, sn));
            }
            sn = sn.wrapping_add(1);
        }
        None
    }

    /// The record holding TCP sequence `seq` and its bytes up to `seq`:
    /// what a driver needs to resynchronise its crypto state before an
    /// out-of-order (retransmitted) segment. `None` when no record holds
    /// `seq` (already acknowledged).
    pub fn tx_sync_info(&self, seq: u32) -> Option<TxSyncInfo> {
        let g = self.tx.lock();
        let tx = g.as_ref()?;
        let (i, sn) = Self::get_record(tx, seq)?;
        let r = &tx.records[i];
        if r.data.is_empty() {
            return Some(TxSyncInfo {
                rcd_sn: sn,
                record_start: r.end_seq,
                prefix: Zeroizing::new(Vec::new()),
                before_offload: true,
            });
        }
        let off = seq.wrapping_sub(r.start_seq()) as usize;
        Some(TxSyncInfo {
            rcd_sn: sn,
            record_start: r.start_seq(),
            prefix: Zeroizing::new(r.data[..off.min(r.data.len())].to_vec()),
            before_offload: false,
        })
    }

    /// Encrypt one listed record the way the device would (`tls_enc_record`
    /// over the whole record).
    fn seal_record(tx: &TxOffload, rec: &[u8], rcd_sn: u64) -> Result<Zeroizing<Vec<u8>>, i32> {
        let pre = TLS_HEADER_SIZE + 8;
        let tag = 16;
        if rec.len() < pre + tag {
            return Err(errno::EINVAL as i32);
        }
        let pt = &rec[pre..rec.len() - tag];
        let mut iv = Zeroizing::new([0u8; 12]);
        iv[..4].copy_from_slice(&tx.salt[..]);
        iv[4..].copy_from_slice(&rec[TLS_HEADER_SIZE..pre]);
        let mut aad = Vec::with_capacity(13);
        aad.extend_from_slice(&rcd_sn.to_be_bytes());
        aad.extend_from_slice(&[rec[0], rec[1], rec[2]]);
        aad.extend_from_slice(&(pt.len() as u16).to_be_bytes());
        let sealed = Zeroizing::new(
            tx.fallback
                .seal_sync(&iv[..], &aad, pt)
                .map_err(super::crypto_errno)?,
        );
        let mut out = Zeroizing::new(Vec::with_capacity(rec.len()));
        out.extend_from_slice(&rec[..pre]);
        out.extend_from_slice(&sealed);
        Ok(out)
    }

    /// `tls_sw_fallback`: encrypt the segment `[seq, seq + payload.len())`
    /// in software from the record list. `Ok(None)`: the segment predates
    /// offload and leaves as is. `Err`: drop it (its record was already
    /// acknowledged; TCP retransmits what still matters).
    pub fn sw_fallback(&self, seq: u32, payload: &[u8]) -> Result<Option<Vec<u8>>, i32> {
        let g = self.tx.lock();
        let tx = g.as_ref().ok_or(errno::EINVAL as i32)?;
        let einval = errno::EINVAL as i32;
        let (mut i, mut sn) = Self::get_record(tx, seq).ok_or(einval)?;
        let first = &tx.records[i];
        let sync = seq.wrapping_sub(first.start_seq()) as i32;
        if sync < 0 {
            // Only the start marker can start after `seq`.
            if first.data.is_empty() && payload.len() <= (-sync) as usize {
                return Ok(None);
            }
            return Err(einval);
        }
        let mut out = payload.to_vec();
        let end = seq.wrapping_add(payload.len() as u32);
        let mut at = seq;
        while before(at, end) {
            let r = tx.records.get(i).ok_or(einval)?;
            if r.data.is_empty() {
                // A start marker inside the segment: bytes from before
                // offload; they go out unchanged.
                i += 1;
                sn = sn.wrapping_add(1);
                at = r.end_seq;
                continue;
            }
            let ct = Self::seal_record(tx, &r.data, sn)?;
            let rec_off = at.wrapping_sub(r.start_seq()) as usize;
            let out_off = at.wrapping_sub(seq) as usize;
            let n = (r.data.len() - rec_off).min(out.len() - out_off);
            out[out_off..out_off + n].copy_from_slice(&ct[rec_off..rec_off + n]);
            at = at.wrapping_add(n as u32);
            i += 1;
            sn = sn.wrapping_add(1);
        }
        Ok(Some(out))
    }

    /// `sk_validate_xmit_skb` (`tls_validate_xmit_skb`): the payload a TCP
    /// segment `[seq, seq + payload.len())` leaving through `dev` carries.
    /// The offloading device gets the plaintext through its driver step;
    /// any other device (a route change, a device that went down) gets the
    /// software fallback. `Ok(None)` sends `payload` unchanged; `Err`
    /// drops the segment.
    pub fn validate_xmit(
        self: &Arc<Self>,
        dev: &NetIfaceSnapshot,
        seq: u32,
        payload: &[u8],
    ) -> Result<Option<Vec<u8>>, i32> {
        if !self.tx_offloaded() || payload.is_empty() {
            return Ok(None);
        }
        let bound = self.bound.lock().clone();
        match bound {
            Some(b) if b.ns == dev.net_ns_id && b.ifindex == dev.ifindex => {
                let mut buf = payload.to_vec();
                b.ops.tls_dev_xmit(&b.name, self, seq, &mut buf)?;
                Ok(Some(buf))
            }
            _ => self.sw_fallback(seq, payload),
        }
    }

    // ---- RX ----------------------------------------------------------

    /// `skb->decrypted` for TCP bytes `[seq, seq + len)`: the driver
    /// decrypted them in place.
    pub fn mark_decrypted(&self, seq: u32, len: u32) {
        if len == 0 {
            return;
        }
        let mut g = self.rx.lock();
        let Some(rx) = g.as_mut() else { return };
        let end = seq.wrapping_add(len);
        if let Some(last) = rx.decrypted.last_mut() {
            if last.1 == seq {
                last.1 = end;
                return;
            }
        }
        rx.decrypted.push((seq, end));
    }

    /// `tls_offload_rx_resync_set_type`.
    pub fn set_resync_type(&self, ty: SyncType) {
        if let Some(rx) = self.rx.lock().as_mut() {
            rx.resync_type = ty;
        }
    }

    /// `tls_offload_rx_resync_request`: the driver found what it takes
    /// for a record header whose last byte is at TCP sequence `seq`.
    pub fn rx_resync_request(&self, seq: u32) {
        self.resync_req
            .store((u64::from(seq) << 32) | RESYNC_REQ, Ordering::Release);
    }

    /// `tls_offload_rx_resync_async_request_start`: log the record headers
    /// in `[seq, seq + len]` until the driver names one.
    pub fn rx_resync_async_start(&self, seq: u32, len: u16) {
        if let Some(rx) = self.rx.lock().as_mut() {
            rx.resync_async.loglen = 0;
            rx.resync_async.rcd_delta = 0;
        }
        self.resync_async_req.store(
            (u64::from(seq) << 32) | (u64::from(len) << 16) | RESYNC_REQ | RESYNC_REQ_ASYNC,
            Ordering::Release,
        );
    }

    /// `tls_offload_rx_resync_async_request_end`: the record at `seq` is
    /// the one.
    pub fn rx_resync_async_end(&self, seq: u32) {
        self.resync_async_req
            .store((u64::from(seq) << 32) | RESYNC_REQ, Ordering::Release);
    }

    /// `tls_offload_rx_resync_async_request_cancel`.
    pub fn rx_resync_async_cancel(&self) {
        self.resync_async_req.store(0, Ordering::Release);
    }

    /// `tls_device_resync_rx`.
    fn resync_rx(self: &Arc<Self>, seq: u32, rcd_sn: [u8; 8]) {
        let bound = self.bound.lock().clone();
        if let Some(b) = bound {
            let _ = b
                .ops
                .tls_dev_resync(&b.name, self, seq, rcd_sn, OffloadDir::Rx);
        }
        stats::inc(self.ns, stats::Stat::RxDeviceResync);
    }

    /// `tls_device_rx_resync_async`.
    fn rx_resync_async(
        &self,
        ra: &mut ResyncAsync,
        req: u64,
        seq: &mut u32,
        rcd_delta: &mut u16,
    ) -> bool {
        let req_seq = (req >> 32) as u32;
        let req_end = req_seq.wrapping_add(((req >> 16) & 0xffff) as u32);
        *rcd_delta = 0;
        if req & RESYNC_REQ_ASYNC != 0 {
            if ra.rcd_delta == u16::MAX {
                self.resync_async_req.store(0, Ordering::Release);
                return false;
            }
            if before(*seq, req_seq) {
                return false;
            }
            if !after(*seq, req_end) && ra.loglen < TLS_DEVICE_RESYNC_ASYNC_LOGMAX {
                ra.log[ra.loglen] = *seq;
                ra.loglen += 1;
            }
            ra.rcd_delta += 1;
            return false;
        }
        for i in 0..ra.loglen {
            if req_seq == ra.log[i]
                && self
                    .resync_async_req
                    .compare_exchange(req, 0, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
            {
                *rcd_delta = ra.rcd_delta - i as u16;
                *seq = req_seq;
                ra.loglen = 0;
                ra.rcd_delta = 0;
                return true;
            }
        }
        ra.loglen = 0;
        ra.rcd_delta = 0;
        req_seq == *seq
            && self
                .resync_async_req
                .compare_exchange(req, 0, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
    }

    /// `tls_device_rx_resync_new_rec`: the record layer parsed the header
    /// of a record of `rcd_len` bytes (header included) at TCP sequence
    /// `seq`, whose sequence number is `rcd_sn`; `inq` bytes are readable
    /// on the socket counting this record (`tcp_inq`).
    pub fn rx_resync_new_rec(self: &Arc<Self>, rcd_len: u32, seq: u32, rcd_sn: [u8; 8], inq: u32) {
        if !self.rx_offloaded() || self.rx_degraded() {
            return;
        }
        let mut seq = seq;
        let mut sn = rcd_sn;
        {
            let mut g = self.rx.lock();
            let Some(rx) = g.as_mut() else { return };
            match rx.resync_type {
                SyncType::DriverReq => {
                    let req = self.resync_req.load(Ordering::Acquire);
                    seq = seq.wrapping_add(TLS_HEADER_SIZE as u32 - 1);
                    if req == 0
                        || (req >> 32) as u32 != seq
                        || self
                            .resync_req
                            .compare_exchange(req, 0, Ordering::AcqRel, Ordering::Acquire)
                            .is_err()
                    {
                        return;
                    }
                }
                SyncType::CoreNextHint => {
                    if !rx.nh_do_now || inq > rcd_len {
                        return;
                    }
                    rx.nh_do_now = false;
                    seq = seq.wrapping_add(rcd_len);
                    let _ = super::bigint_increment(&mut sn);
                }
                SyncType::DriverReqAsync => {
                    let req = self.resync_async_req.load(Ordering::Acquire);
                    if req == 0 {
                        return;
                    }
                    let mut delta = 0u16;
                    if !self.rx_resync_async(&mut rx.resync_async, req, &mut seq, &mut delta) {
                        return;
                    }
                    let v = u64::from_be_bytes(sn).wrapping_sub(u64::from(delta));
                    sn = v.to_be_bytes();
                }
            }
        }
        self.resync_rx(seq, sn);
    }

    /// `tls_device_core_ctrl_rx_resync`: a record arrived entirely
    /// encrypted. `full_len` is its length, `rcd_sn` its sequence number,
    /// `copied_seq` the TCP sequence of its first byte.
    fn core_ctrl_rx_resync(
        self: &Arc<Self>,
        full_len: u32,
        rcd_sn: [u8; 8],
        copied_seq: u32,
        inq: u32,
    ) {
        let resync = {
            let mut g = self.rx.lock();
            let Some(rx) = g.as_mut() else { return };
            if rx.resync_type != SyncType::CoreNextHint || rx.nh_do_now {
                return;
            }
            if rx.nh_reset {
                rx.nh_reset = false;
                rx.decrypted_failed = 1;
                rx.decrypted_tgt = TLS_DEVICE_RESYNC_NH_START_IVAL;
                return;
            }
            rx.decrypted_failed += 1;
            if rx.decrypted_failed <= rx.decrypted_tgt {
                return;
            }
            if rx.decrypted_tgt < TLS_DEVICE_RESYNC_NH_MAX_IVAL {
                rx.decrypted_tgt *= 2;
            } else {
                rx.decrypted_tgt += TLS_DEVICE_RESYNC_NH_MAX_IVAL;
            }
            if inq > full_len {
                rx.nh_do_now = true;
                false
            } else {
                true
            }
        };
        if resync {
            let mut sn = rcd_sn;
            let _ = super::bigint_increment(&mut sn);
            self.resync_rx(copied_seq.wrapping_add(full_len), sn);
        }
    }

    /// Which bytes of the record `[seq, seq + len)` the device decrypted;
    /// consumes the marks up to the record's end.
    fn classify(&self, seq: u32, len: u32) -> RxVerdict {
        let mut g = self.rx.lock();
        let Some(rx) = g.as_mut() else {
            return RxVerdict::Encrypted;
        };
        let end = seq.wrapping_add(len);
        let mut parts = Vec::new();
        for &(s, e) in rx.decrypted.iter() {
            let lo = if before(s, seq) { seq } else { s };
            let hi = if after(e, end) { end } else { e };
            if before(lo, hi) {
                parts.push((lo.wrapping_sub(seq) as usize, hi.wrapping_sub(lo) as usize));
            }
        }
        rx.decrypted.retain_mut(|r| {
            if !after(r.1, end) {
                return false;
            }
            if before(r.0, end) {
                r.0 = end;
            }
            true
        });
        let covered: usize = parts.iter().map(|p| p.1).sum();
        if parts.is_empty() {
            RxVerdict::Encrypted
        } else if covered == len as usize {
            RxVerdict::Decrypted
        } else {
            RxVerdict::Mixed(parts)
        }
    }

    /// `tls_device_decrypted`: classify the record at TCP sequence `seq`
    /// (`rcd_sn` its sequence number, `inq` as for
    /// [`TlsDevCtx::rx_resync_new_rec`]) and run the core resync logic.
    pub fn rx_decrypted(
        self: &Arc<Self>,
        seq: u32,
        len: u32,
        rcd_sn: [u8; 8],
        inq: u32,
    ) -> RxVerdict {
        let v = self.classify(seq, len);
        if self.rx_degraded() {
            return v;
        }
        match &v {
            RxVerdict::Decrypted | RxVerdict::Mixed(_) => {
                if let Some(rx) = self.rx.lock().as_mut() {
                    rx.nh_reset = true;
                }
            }
            RxVerdict::Encrypted => self.core_ctrl_rx_resync(len, rcd_sn, seq, inq),
        }
        v
    }

    /// `tls_device_offload_cleanup_rx`: RX offload ends (rekey or close);
    /// the driver's RX context goes.
    pub fn cleanup_rx(self: &Arc<Self>) {
        if !self.rx_hw.swap(false, Ordering::AcqRel) {
            return;
        }
        let bound = self.bound.lock().clone();
        if let Some(b) = bound {
            self.dev_del(&b, DEV_CTX_RX);
            if !self.tx_offloaded() {
                *self.bound.lock() = None;
            }
        }
        *self.rx.lock() = None;
        stats::dec(self.ns, stats::Stat::CurrRxDevice);
    }

    /// `tls_device_free_ctx` for TX (close): the driver's TX context goes
    /// and the record list (plaintext) is scrubbed.
    pub fn cleanup_tx(self: &Arc<Self>) {
        if !self.tx_hw.swap(false, Ordering::AcqRel) {
            return;
        }
        let bound = self.bound.lock().clone();
        if let Some(b) = bound {
            self.dev_del(&b, DEV_CTX_TX);
            if !self.rx_offloaded() {
                *self.bound.lock() = None;
            }
        }
        *self.tx.lock() = None;
        stats::dec(self.ns, stats::Stat::CurrTxDevice);
    }
}

/// TX for an offloaded socket (`tls_device_sendmsg` /
/// `tls_push_record`): frame `data` as a record of `content_type` with
/// `cipher` (which only advances its sequence) and put it on `ctx`'s
/// list. Returns the plaintext record bytes the caller writes to TCP.
pub fn tx_push(
    ctx: &Arc<TlsDevCtx>,
    cipher: &mut RecordCipher,
    content_type: u8,
    data: &[u8],
) -> Result<(Zeroizing<Vec<u8>>, bool), i32> {
    let rcd_sn = cipher.rec_seq();
    let (rec, wrapped) = cipher.frame_plain(content_type, data)?;
    ctx.push_record(rcd_sn, Zeroizing::new(rec.to_vec()))?;
    Ok((rec, wrapped))
}

/// RX for an offloaded socket (`tls_rx_one_record` with
/// `tls_decrypt_device`): `record` is the whole record at TCP sequence
/// `seq` as it sits in the socket (device-decrypted ranges in clear);
/// `inq` the bytes readable on the socket counting it. Decrypted records
/// skip the AEAD, mixed ones are re-encrypted and decrypted in software,
/// the rest decrypt in software. `EBADMSG` as [`RecordCipher::open`].
pub fn rx_record(
    ctx: &Arc<TlsDevCtx>,
    cipher: &mut RecordCipher,
    seq: u32,
    record: &mut [u8],
    inq: u32,
) -> Result<(Opened, RxVerdict), i32> {
    let rcd_sn = cipher.rec_seq();
    let v = ctx.rx_decrypted(seq, record.len() as u32, rcd_sn, inq);
    let opened = match &v {
        RxVerdict::Decrypted => cipher.open_decrypted(record)?,
        RxVerdict::Encrypted => cipher.open(record)?,
        RxVerdict::Mixed(parts) => {
            // `tls_device_reencrypt`: XOR the keystream back over the
            // decrypted data bytes; header, nonce and tag are untouched.
            let ks = cipher.keystream(record)?;
            let pre = cipher.prot().prepend_size();
            for &(off, n) in parts {
                for i in off..off + n {
                    if i >= pre && i - pre < ks.len() {
                        record[i] ^= ks[i - pre];
                    }
                }
            }
            cipher.open(record)?
        }
    };
    Ok((opened, v))
}
