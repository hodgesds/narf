// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.

//! The module build's registry adapter: `narf_net::registry()` and the
//! ring consumers' copies, over `narf_netif_publish_rings` and the queue /
//! ring exports (kernel side `modules/src/kabi_data_rx.rs`).
//!
//! Built in, `register_netdev` registers `AqNetIf` as the interface's
//! `narf_net::Interface`; ring consumers take its aggregate RX ring
//! (`rx_ring`, which turns the RX mirror on) or a queue's own
//! (`rx_queue_ring`, Linux's per-vector NAPI delivery), and post owned frames
//! on its TX ring. Here the kernel holds the adapter and its rings, and the
//! driver's `AqNetIf` stays the source of the answers:
//!
//! - registration publishes the adapter, and every poller pass ([`poll`])
//!   pushes the driver's queue counts, and periodically its RSS
//!   configuration and per-queue affinity, when they changed;
//! - a ring a consumer took in the kernel is attached before the driver's
//!   next receive pass decides what to mirror (its `rx_mirror_attached`
//!   query, made outside the NIC lock at the start of every pass, asks the
//!   kernel which rings were taken), and on the poller pass: the driver's
//!   own accessor runs (`AqNetIf::rx_ring` / `rx_queue_ring`, so its mirror
//!   decision is the built-in one), and the module ring it returns is
//!   bridged — every frame the driver posts there is pushed to the kernel
//!   ring at once (`narf_netif_ring_rx`), with its skb fields. The first
//!   frame received after a take is mirrored, as built in (the kernel
//!   adapter itself cannot call into the module: registry consumers hold
//!   the registry lock);
//! - the kernel drains the TX ring into the owned-frame path
//!   (`super::data`), so nothing here sees it.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_module_rt::sync::SpinLock;

use super::data_ffi as ffi;
use super::net::narf_net::{Frame, Interface, RxHashType, RxMeta};

/// Passes between pushes of the RSS configuration and the affinity
/// (queue counts go every pass).
const INFO_PERIOD: u32 = 128;

/// One published adapter.
struct RingNetif {
    dev: u64,
    ifindex: u32,
    name: &'static str,
    iface: Arc<dyn Interface>,
    /// The aggregate ring is bridged.
    all: bool,
    /// Bit per queue whose ring is bridged.
    queues: u64,
    /// The last queue counts pushed, and passes since the last full push.
    counts: (u16, u16),
    since_info: u32,
}

static RINGS: SpinLock<Vec<RingNetif>> = SpinLock::new(Vec::new());

/// Interfaces whose aggregate RX mirror a consumer attached
/// (`note_rx_mirror_attached`).
static MIRRORED: SpinLock<Vec<&'static str>> = SpinLock::new(Vec::new());

/// `publish::note_rx_mirror_attached`.
pub(crate) fn note_rx_mirror_attached(name: &'static str) {
    let mut g = MIRRORED.lock();
    if !g.contains(&name) {
        g.push(name);
    }
}

/// `publish::clear_rx_mirror_attached`.
pub(crate) fn clear_rx_mirror_attached(name: &str) {
    MIRRORED.lock().retain(|n| *n != name);
}

/// `publish::rx_mirror_attached`: what the kernel's consumers took is
/// attached first ([`attach_taken`]), so the pass asking sees it.
pub(crate) fn rx_mirror_attached(name: &str) -> bool {
    attach_taken(name);
    MIRRORED.lock().contains(&name)
}

/// Attach the rings consumers took in the kernel since the last look, for
/// the adapter of interface `name` (outside every driver lock).
fn attach_taken(name: &str) {
    let entry = RINGS
        .lock()
        .iter()
        .find(|r| r.name == name)
        .map(|r| (r.dev, r.ifindex, r.name, r.iface.clone(), r.all, r.queues));
    let Some((dev, ifindex, name, iface, all, queues)) = entry else {
        return;
    };
    let (now_all, now_queues) = attach(dev, ifindex, &*iface, all, queues);
    if (now_all, now_queues) != (all, queues) {
        mark_attached(dev, name, now_all, now_queues);
    }
}

/// The kernel adapter's attach state against what is bridged: bridge the
/// aggregate ring and each queue ring a consumer took since. Returns the
/// bridged `(aggregate, queue bits)`.
fn attach(dev: u64, ifindex: u32, iface: &dyn Interface, all: bool, queues: u64) -> (bool, u64) {
    let (mut want_all, mut want_queues) = (0u32, 0u64);
    // SAFETY: two live outputs.
    let r =
        unsafe { ffi::narf_netif_ring_attach_state(dev, ifindex, &mut want_all, &mut want_queues) };
    let (mut now_all, mut now_queues) = (all, queues);
    if r != 0 {
        return (now_all, now_queues);
    }
    if want_all != 0 && !all && bridge(dev, ifindex, iface.rx_ring(), ffi::RING_ALL) {
        now_all = true;
    }
    let fresh = want_queues & !queues;
    for q in (0..64u16).filter(|q| fresh & (1u64 << q) != 0) {
        if let Some(lock) = iface.rx_queue_ring(q) {
            if bridge(dev, ifindex, lock, u32::from(q)) {
                now_queues |= 1u64 << q;
            }
        }
    }
    (now_all, now_queues)
}

/// Record bridged rings (bits only accumulate: a pass and the poller may
/// both attach).
fn mark_attached(dev: u64, name: &str, all: bool, queues: u64) {
    if let Some(e) = RINGS
        .lock()
        .iter_mut()
        .find(|e| e.dev == dev && e.name == name)
    {
        e.all |= all;
        e.queues |= queues;
    }
}

/// `narf_netif_rx_meta`'s flat skb-field words for `meta`: VLAN, checksum,
/// hash, hash type, timestamp.
pub(crate) fn rx_meta_words(meta: &RxMeta) -> (u32, u32, u32, u32, u64) {
    let vlan = meta.vlan_tag.map_or(0, |t| (1 << 16) | u32::from(t));
    let csum = u32::from(meta.csum_l3)
        | (u32::from(meta.csum_l4) << 1)
        | (meta.csum_level.map_or(0, |l| u32::from(l) + 1) << 4)
        | (u32::from(meta.gro_segs) << 16);
    let hash_type = match meta.rx_hash_type {
        RxHashType::None => 0,
        RxHashType::L2 => 1,
        RxHashType::L3 => 2,
        RxHashType::L4 => 3,
    };
    (
        vlan,
        csum,
        meta.rx_hash,
        hash_type,
        meta.timestamp_ns.unwrap_or(u64::MAX),
    )
}

/// `registry().register(auth, iface)`: publish the driver's adapter for its
/// interface (`narf_netif_publish_rings`).
pub(crate) fn register(iface: Arc<dyn Interface>) -> Result<(), ()> {
    let name = iface.name();
    let Some((dev, ifindex)) = super::data::netif_of(name) else {
        return Err(());
    };
    let name: &'static str =
        alloc::boxed::Box::leak(alloc::string::String::from(name).into_boxed_str());
    // SAFETY: plain values; the kernel validates the owner.
    if unsafe { ffi::narf_netif_publish_rings(dev, ifindex) } != 0 {
        return Err(());
    }
    RINGS.lock().push(RingNetif {
        dev,
        ifindex,
        name,
        iface,
        all: false,
        queues: 0,
        counts: (0, 0),
        since_info: INFO_PERIOD,
    });
    poll(dev);
    Ok(())
}

/// `registry().unregister(name)`: the kernel adapter goes with the device
/// context; the driver's adapter is forgotten here.
pub(crate) fn unregister(name: &str) {
    RINGS.lock().retain(|r| r.name != name);
    clear_rx_mirror_attached(name);
}

/// Push queue info (when changed) and attach the rings consumers took since
/// the last pass, for every adapter of `dev` (the per-device poller).
pub(crate) fn poll(dev: u64) {
    let work: Vec<(
        u32,
        &'static str,
        Arc<dyn Interface>,
        bool,
        u64,
        (u16, u16),
        u32,
    )> = RINGS
        .lock()
        .iter()
        .filter(|r| r.dev == dev)
        .map(|r| {
            (
                r.ifindex,
                r.name,
                r.iface.clone(),
                r.all,
                r.queues,
                r.counts,
                r.since_info,
            )
        })
        .collect();
    for (ifindex, name, iface, all, queues, counts, since) in work {
        let (nrx, ntx) = (iface.num_rx_queues().max(1), iface.num_tx_queues().max(1));
        let changed = (nrx, ntx) != counts;
        if changed {
            // SAFETY: plain values.
            let _ = unsafe {
                ffi::narf_netif_set_queue_info(dev, ifindex, u32::from(nrx), u32::from(ntx))
            };
        }
        let full = changed || since + 1 >= INFO_PERIOD;
        if full {
            push_rss_affinity(dev, ifindex, &*iface, nrx);
        }
        let (now_all, now_queues) = attach(dev, ifindex, &*iface, all, queues);
        mark_attached(dev, name, now_all, now_queues);
        if let Some(e) = RINGS
            .lock()
            .iter_mut()
            .find(|e| e.dev == dev && e.name == name)
        {
            e.counts = (nrx, ntx);
            e.since_info = if full { 0 } else { since + 1 };
        }
    }
}

/// The RSS key and table, and each RX queue's affinity, to the adapter.
fn push_rss_affinity(dev: u64, ifindex: u32, iface: &dyn Interface, nrx: u16) {
    let (key, table) = iface
        .rss()
        .map_or((Vec::new(), Vec::new()), |r| (r.key, r.indirection));
    // SAFETY: both vectors are live for the call.
    let _ = unsafe {
        ffi::narf_netif_set_rss(
            dev,
            ifindex,
            key.as_ptr(),
            key.len(),
            table.as_ptr(),
            table.len(),
        )
    };
    for q in 0..nrx.min(64) {
        let a = iface.queue_affinity(q);
        let irq = a
            .irq
            .and_then(|v| super::rt::vec_kernel(v))
            .unwrap_or(u32::MAX);
        // SAFETY: plain values.
        let _ =
            unsafe { ffi::narf_netif_set_queue_affinity(dev, ifindex, u32::from(q), a.core, irq) };
    }
}

/// Take the driver's ring consumer out of `lock` and bridge its ring to
/// kernel ring `ring` of `(dev, ifindex)`. `false` when a consumer of the
/// module already took it.
fn bridge(
    dev: u64,
    ifindex: u32,
    lock: &SpinLock<
        Option<super::net::narf_ipc::Consumer<Frame, { super::net::narf_net::RX_RING_N }>>,
    >,
    ring: u32,
) -> bool {
    let Some(cons) = lock.lock().take() else {
        return false;
    };
    cons.bridge(Box::new(move |frame: Frame| {
        let (vlan, csum, hash, hash_type, ts) = rx_meta_words(&frame.rx_meta());
        let (queue, offset, len) = (u32::from(frame.queue()), frame.offset(), frame.len());
        if len == 0 {
            return Ok(());
        }
        // The driver's copy (`aq_ndev_rx_mirror`'s coherent buffer) becomes
        // the consumer's frame: one copy, as built in.
        let (buf, _) = frame.into_parts();
        if let Some((dma_dev, dma)) = buf.module_handle() {
            // SAFETY: plain values; the kernel validates both handles.
            let r = unsafe {
                ffi::narf_netif_ring_rx_dma(
                    dev, ifindex, ring, dma_dev, dma, offset, len, queue, vlan, csum, hash,
                    hash_type, ts,
                )
            };
            if r == 0 || r == ffi::RING_RX_FULL {
                // The kernel owns the buffer now.
                core::mem::forget(buf);
                return Ok(());
            }
        }
        let s = buf.as_slice();
        let start = (offset as usize).min(s.len());
        let bytes = &s[start..(start + len as usize).min(s.len())];
        if !bytes.is_empty() {
            // SAFETY: `bytes` is live for the call; the kernel copies it.
            let _ = unsafe {
                ffi::narf_netif_ring_rx(
                    dev,
                    ifindex,
                    ring,
                    bytes.as_ptr(),
                    bytes.len(),
                    queue,
                    vlan,
                    csum,
                    hash,
                    hash_type,
                    ts,
                )
            };
        }
        Ok(())
    }));
    true
}
