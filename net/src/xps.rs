// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Transmit Packet Steering and per-queue transmit rate limits: Linux
//! `net/core/dev.c` (`get_xps_queue`, `__get_xps_queue_idx`,
//! `netdev_pick_tx`, `netdev_set_tx_maxrate`), `net/core/net-sysfs.c`
//! (`store_xps_map`, `show_xps_map`, `tx_maxrate_store`,
//! `tx_maxrate_show`) and `Documentation/networking/scaling.rst` (XPS).
//!
//! * Each `(device, TX queue)` may carry an `xps_cpus` bitmap (the CPUs
//!   that may transmit on that queue) and an `xps_rxqs` bitmap (the
//!   receive queues whose traffic may transmit on that queue). The
//!   reverse maps Linux maintains (`xps_dev_maps`) are derived here on
//!   lookup from the per-queue bitmaps, so a store is the whole update:
//!   there is no second copy to keep in sync.
//! * [`get_xps_queue`] is `get_xps_queue`: the receive-queue map first
//!   (when the frame carries a recorded RX queue — a forwarded frame's
//!   `skb_get_rx_queue`), then the CPU map keyed by the sending CPU
//!   (`skb->sender_cpu`). When several TX queues claim the key, the flow
//!   hash picks among them (`reciprocal_scale(skb_get_hash(skb), len)`;
//!   the stack's flow hash, [`crate::rss::tx_queue_for_frame`], stands
//!   in for `skb_get_hash` as it does for the Atlantic driver). No map,
//!   or a key no queue claims, is `None` and the caller falls back to
//!   the driver's queue selection (`skb_tx_hash` / `ndo_select_queue`).
//! * `xps_needed` / `xps_rxqs_needed` count the configured maps: while
//!   both are zero the transmit path does nothing here, exactly as
//!   Linux's static keys gate `get_xps_queue`.
//! * `tx_maxrate` is the queue's rate ceiling in Mbit/s (0 = unlimited),
//!   stored per queue and handed to the driver
//!   (`TxBackpressure::tx_set_maxrate`, Linux's `ndo_set_tx_maxrate`);
//!   the generic stack does not pace to it, as on Linux, where only a
//!   driver that programs a hardware rate limiter acts on the value.
//!
//! A queue a channel change removed keeps no state:
//! [`netif_set_real_num_tx_queues`] drops maps and rate limits at or
//! past the new count (`netif_set_real_num_tx_queues` →
//! `xps_dev_maps` resize), and a device that goes away drops all of it
//! ([`netdev_xps_release`]).

extern crate alloc;

use crate::tcb_map::TcbMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};

use narf_lib::cpumask::CpuMask;
use narf_lib::sync::IrqSafeSpinLock;

use crate::iface::DevUid;

/// One TX queue's XPS bitmaps and rate limit (`struct netdev_queue`'s
/// `xps_cpus` / `xps_rxqs` reverse-map inputs and `tx_maxrate`).
#[derive(Clone, Copy, Debug, Default)]
struct TxQueueXps {
    cpus: CpuMask,
    rxqs: CpuMask,
    tx_maxrate: u32,
}

static QUEUES: IrqSafeSpinLock<TcbMap<(DevUid, u16), TxQueueXps>> =
    IrqSafeSpinLock::new(TcbMap::new());
/// `xps_needed`: queues with a non-empty `xps_cpus` map.
static XPS_NEEDED: AtomicUsize = AtomicUsize::new(0);
/// `xps_rxqs_needed`: queues with a non-empty `xps_rxqs` map.
static XPS_RXQS_NEEDED: AtomicUsize = AtomicUsize::new(0);

/// Whether any CPU map is configured (`static_key_false(&xps_needed)`).
pub fn xps_needed() -> bool {
    XPS_NEEDED.load(Ordering::Acquire) != 0
}

/// Whether any receive-queue map is configured
/// (`static_key_false(&xps_rxqs_needed)`).
pub fn xps_rxqs_needed() -> bool {
    XPS_RXQS_NEEDED.load(Ordering::Acquire) != 0
}

fn recount_locked(queues: &crate::tcb_map::TcbMap<(DevUid, u16), TxQueueXps>) {
    XPS_NEEDED.store(
        queues.values().filter(|q| !q.cpus.is_empty()).count(),
        Ordering::Release,
    );
    XPS_RXQS_NEEDED.store(
        queues.values().filter(|q| !q.rxqs.is_empty()).count(),
        Ordering::Release,
    );
}

/// `show_xps_map` for `queues/tx-<queue>/xps_cpus` of device `uid`:
/// the bitmap over `nr_cpu_ids` bits.
pub fn show_xps_cpus(uid: DevUid, queue: u16) -> String {
    let mask = QUEUES
        .lock()
        .get(&(uid, queue))
        .map_or(CpuMask::EMPTY, |q| q.cpus);
    crate::rps::bitmap_print_n(&mask, crate::rps::nr_cpu_ids())
}

/// `store_xps_map` (CPUs): `bitmap_parse` over `nr_cpu_ids`; an empty
/// mask removes the queue from the CPU map. The caller checks
/// CAP_NET_ADMIN (`-EPERM`), as `store_xps_map` does.
pub fn store_xps_cpus(uid: DevUid, queue: u16, buf: &str) -> Result<(), i32> {
    let mask = crate::rps::bitmap_parse(buf, crate::rps::nr_cpu_ids())?;
    let mut g = QUEUES.lock();
    g.entry((uid, queue)).or_default().cpus = mask;
    recount_locked(&g);
    Ok(())
}

/// `show_xps_map` for `queues/tx-<queue>/xps_rxqs`: the bitmap over
/// `num_rx_queues` bits (the device's RX queue count).
pub fn show_xps_rxqs(uid: DevUid, queue: u16, num_rx_queues: u16) -> String {
    let mask = QUEUES
        .lock()
        .get(&(uid, queue))
        .map_or(CpuMask::EMPTY, |q| q.rxqs);
    crate::rps::bitmap_print_n(&mask, u32::from(num_rx_queues.max(1)))
}

/// `store_xps_map` (receive queues): `bitmap_parse` over
/// `num_rx_queues`; a bit at or past the RX queue count is
/// `-EOVERFLOW`, as `bitmap_parse` reports a mask wider than its
/// `nbits`. The caller checks CAP_NET_ADMIN.
pub fn store_xps_rxqs(uid: DevUid, queue: u16, num_rx_queues: u16, buf: &str) -> Result<(), i32> {
    let mask = crate::rps::bitmap_parse(buf, u32::from(num_rx_queues.max(1)))?;
    let mut g = QUEUES.lock();
    g.entry((uid, queue)).or_default().rxqs = mask;
    recount_locked(&g);
    Ok(())
}

/// `tx_maxrate_show`: the queue's rate ceiling in Mbit/s, 0 unlimited.
pub fn show_tx_maxrate(uid: DevUid, queue: u16) -> String {
    let rate = QUEUES.lock().get(&(uid, queue)).map_or(0, |q| q.tx_maxrate);
    alloc::format!("{rate}\n")
}

/// The queue's stored `tx_maxrate` in Mbit/s.
pub fn tx_maxrate(uid: DevUid, queue: u16) -> u32 {
    QUEUES.lock().get(&(uid, queue)).map_or(0, |q| q.tx_maxrate)
}

/// `tx_maxrate_store`'s parse (`kstrtouint(buf, 0, &rate)`): decimal,
/// `0x` hex or `0` octal, one trailing newline; anything else
/// `-EINVAL`, a value past `u32` `-ERANGE`. The caller checks
/// CAP_NET_ADMIN and hands the rate to the driver
/// (`netdev_set_tx_maxrate` → `ndo_set_tx_maxrate`) before recording
/// it with [`set_tx_maxrate`], so a driver refusal leaves the stored
/// value unchanged.
pub fn parse_tx_maxrate(buf: &str) -> Result<u32, i32> {
    let v = crate::rps::kstrtoul(buf)?;
    u32::try_from(v).map_err(|_| 34) // ERANGE
}

/// Record a rate the driver accepted (`txq->tx_maxrate = rate`).
pub fn set_tx_maxrate(uid: DevUid, queue: u16, rate: u32) {
    QUEUES.lock().entry((uid, queue)).or_default().tx_maxrate = rate;
}

/// The TX queues of `uid` below `num_tx_queues` whose bitmap (the
/// CPU or the receive-queue one) claims `key`, in queue order: one
/// entry of Linux's reverse map (`xps_map->queues`).
fn queues_claiming(
    queues: &crate::tcb_map::TcbMap<(DevUid, u16), TxQueueXps>,
    uid: DevUid,
    num_tx_queues: u16,
    key: usize,
    rxqs: bool,
) -> Vec<u16> {
    queues
        .range((uid, 0)..(uid, num_tx_queues))
        .filter(|(_, q)| {
            if rxqs {
                q.rxqs.contains(key)
            } else {
                q.cpus.contains(key)
            }
        })
        .map(|(&(_, queue), _)| queue)
        .collect()
}

/// `__get_xps_queue_idx`: among the queues claiming `key`, the flow
/// hash picks one, `hash` if that is not 0; a single claimant needs no hash.
fn pick_among(candidates: &[u16], frame: &[u8], hash: u32) -> Option<u16> {
    match (candidates, hash) {
        ([], _) => None,
        ([only], _) => Some(*only),
        (many, 0) => Some(many[crate::rss::tx_queue_for_frame(frame, many.len())]),
        (many, hash) => Some(many[reciprocal_scale(hash, many.len())]),
    }
}

/// `reciprocal_scale`: the high bits of `hash` choose one of `count`.
fn reciprocal_scale(hash: u32, count: usize) -> usize {
    ((u64::from(hash) * count as u64) >> 32) as usize
}

/// `skb_tx_hash` for a frame of `priority` with the hash `hash`: one of the queues that the
/// driver has for that priority.
fn skb_tx_hash(driver: &dyn crate::txq::TxBackpressure, priority: u32, hash: u32) -> Option<u16> {
    let queues = || {
        (0..driver.tx_queue_count()).filter(|q| driver.tx_queue_valid_for_priority(*q, priority))
    };
    let chosen = reciprocal_scale(hash, queues().count());
    queues().nth(chosen)
}

/// `get_xps_queue(dev, sb_dev, skb)` for a frame leaving device
/// `uid` with `num_tx_queues` real TX queues: the receive-queue
/// map first when `rx_queue` is the recorded receive queue and it is
/// within the device's RX queues, then the CPU map keyed by the
/// sending CPU. `None` when XPS is unconfigured or no queue claims
/// the key — the caller falls back to the driver's selection, as
/// `netdev_pick_tx` falls back to `skb_tx_hash`.
pub fn get_xps_queue(
    uid: DevUid,
    num_tx_queues: u16,
    rx_queue: Option<u16>,
    frame: &[u8],
) -> Option<u16> {
    get_xps_queue_by(uid, num_tx_queues, rx_queue, frame, 0)
}

/// [`get_xps_queue`] for a frame that its connection gave the hash `hash`, 0 for none.
fn get_xps_queue_by(
    uid: DevUid,
    num_tx_queues: u16,
    rx_queue: Option<u16>,
    frame: &[u8],
    hash: u32,
) -> Option<u16> {
    if num_tx_queues <= 1 || (!xps_needed() && !xps_rxqs_needed()) {
        return None;
    }
    let queues = QUEUES.lock();
    if xps_rxqs_needed() {
        if let Some(rxq) = rx_queue {
            let candidates = queues_claiming(&queues, uid, num_tx_queues, usize::from(rxq), true);
            if let Some(queue) = pick_among(&candidates, frame, hash) {
                return Some(queue);
            }
        }
    }
    if xps_needed() {
        let cpu = narf_lib::percpu::current_cpu();
        let candidates = queues_claiming(&queues, uid, num_tx_queues, cpu, false);
        return pick_among(&candidates, frame, hash);
    }
    None
}

/// `netif_set_real_num_tx_queues`: a channel change to `new` queues
/// drops the maps and rate limits of queues at or past `new`, so a
/// queue that comes back starts unconfigured, as Linux's resized
/// `xps_dev_maps` does.
pub fn netif_set_real_num_tx_queues(uid: DevUid, new: u16) {
    let mut g = QUEUES.lock();
    g.retain(|&(dev, queue), _| dev != uid || queue < new);
    recount_locked(&g);
}

/// A device that goes away (`unregister_netdevice` →
/// `xps_dev_maps` freed): drop every queue's state.
pub fn netdev_xps_release(uid: DevUid) {
    let mut g = QUEUES.lock();
    g.retain(|&(dev, _), _| dev != uid);
    recount_locked(&g);
}

/// Clear every map and rate limit (kernel tests).
#[cfg(any(test, feature = "kernel-test"))]
pub fn __reset_for_test() {
    let mut g = QUEUES.lock();
    g.clear();
    recount_locked(&g);
}

/// `netdev_pick_tx` as the stack runs it for a device with a
/// transmit-queue contract: the queue that the frame's connection is on
/// (`sk_tx_queue_get`), else XPS ([`get_xps_queue`], a queue
/// outside the frame priority's traffic class refused), then the hash
/// that the connection gave the frame (`skb_tx_hash`), and without one the
/// driver's own selection (`ndo_select_queue` / `skb_tx_hash`, the
/// driver's [`crate::txq::TxBackpressure::tx_select_queue_skb`]).
pub fn netdev_pick_tx(
    uid: DevUid,
    driver: &dyn crate::txq::TxBackpressure,
    frame: &[u8],
    info: crate::txq::TxSkbInfo,
) -> u16 {
    let count = driver.tx_queue_count();
    if let Some(queue) = info.queue.filter(|queue| *queue < count) {
        return queue;
    }
    if let Some(queue) = get_xps_queue_by(uid, count, info.rx_queue, frame, info.hash) {
        if driver.tx_queue(queue).is_some()
            && driver.tx_queue_valid_for_priority(queue, info.priority)
        {
            return queue;
        }
    }
    let hashed = (info.hash != 0 && info.rx_queue.is_none())
        .then(|| skb_tx_hash(driver, info.priority, info.hash))
        .flatten();
    hashed.unwrap_or_else(|| driver.tx_select_queue_skb(frame, info))
}
