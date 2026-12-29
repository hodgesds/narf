// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! XSK map targets — Linux `net/xdp/xskmap.c` (`xsk_map_update_elem`,
//! `__xsk_map_lookup_elem`, `xsk_map_redirect`) and `net/xdp/xsk.c`
//! (`xsk_rcv_check`, `xsk_rcv`, `__xsk_rcv`, `__xsk_map_redirect`,
//! `xsk_generic_rcv`).
//!
//! A `BPF_MAP_TYPE_XSKMAP` slot names an AF_XDP socket. Linux stores the
//! `struct xdp_sock *`; NARF's map storage is plain bytes, so a slot holds
//! the socket's id here ([`xsk_map_id`]), which [`xsk_by_id`] turns back into
//! the socket while it is open. `bpf_redirect_map(xsks, queue, flags)` arms
//! that id, the program's `XDP_REDIRECT` becomes
//! [`super::classifier::XdpAction::RedirectXsk`], and the driver (or the
//! stack, for generic XDP) hands the frame to [`xsk_rcv`].
//!
//! [`xsk_rcv`] is the copy mode (`__xsk_rcv`): a FILL chunk is taken, the
//! frame copied into it and its descriptor published on the RX ring. A
//! zero-copy queue (a driver that received into the UMEM itself) publishes
//! its own buffer instead (`xsk_rcv_zc`).

use alloc::sync::{Arc, Weak};
use core::sync::atomic::{AtomicU32, Ordering};
use narf_lib::tcb_arena::TcbVec;

use narf_lib::sync::{lock_with_spare, IrqSafeSpinLock};

use super::xdp::{UmemSlot, XdpSocket};

const ENXIO: i32 = 6;
const ENOMEM: i32 = 12;
const EINVAL: i32 = 22;
const ENOSPC: i32 = 28;
const ENOBUFS: i32 = 105;

/// The sockets XSK map slots name, by id (never 0).
static XSKS: IrqSafeSpinLock<TcbVec<(u32, Weak<XdpSocket>)>> = IrqSafeSpinLock::new(TcbVec::new());
static NEXT_ID: AtomicU32 = AtomicU32::new(1);

/// The id an XSK map slot stores for `xs` (`rcu_assign_pointer(*map_entry,
/// xs)`): the same socket always has the same id.
pub fn xsk_map_id(xs: &Arc<XdpSocket>) -> u32 {
    let mut g = lock_with_spare(|| XSKS.lock(), 1);
    g.retain(|(_, w)| w.strong_count() != 0);
    if let Some((id, _)) = g
        .iter()
        .find(|(_, w)| w.upgrade().is_some_and(|s| Arc::ptr_eq(&s, xs)))
    {
        return *id;
    }
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed).max(1);
    g.push((id, Arc::downgrade(xs)));
    id
}

/// `__xsk_map_lookup_elem`'s socket: `None` once it closed
/// (`xsk_delete_from_maps` at release).
pub fn xsk_by_id(id: u32) -> Option<Arc<XdpSocket>> {
    if id == 0 {
        return None;
    }
    XSKS.lock()
        .iter()
        .find(|(i, _)| *i == id)
        .and_then(|(_, w)| w.upgrade())
        .filter(|s| !s.is_closed())
}

/// `xsk_rcv_check`: `-ENXIO` for a socket not bound (`xsk_is_bound`),
/// `-EINVAL` when the frame arrived on another device or queue
/// (`xsk_dev_queue_valid`), `-ENOSPC` (counted as `rx_dropped`) for a frame
/// longer than a chunk (`__xsk_pool_get_rx_frame_size`; NARF's UMEM chunks
/// keep no `XDP_PACKET_HEADROOM`, and its sockets have no `XDP_USE_SG`).
pub fn xsk_rcv_check(xs: &XdpSocket, iface: &str, queue: u32, len: usize) -> Result<(), i32> {
    if !xs.is_bound() || xs.is_closed() {
        return Err(-ENXIO);
    }
    if xs.bound_iface().as_deref() != Some(iface) || xs.queue_id() != queue {
        return Err(-EINVAL);
    }
    if len > xs.umem().frame_size() as usize {
        xs.count_rx_dropped();
        return Err(-ENOSPC);
    }
    Ok(())
}

/// `__xsk_map_redirect` → `xsk_rcv` (copy mode, `__xsk_rcv`) for a frame
/// received on `iface` queue `queue`, its linear bytes `data` (a frame with
/// frags arrives linearised: one descriptor, as `__xsk_rcv` copies a frags
/// frame that fits one chunk): [`xsk_rcv_check`], then a FILL chunk
/// (`xsk_buff_alloc`; `-ENOMEM` and `rx_dropped` when FILL is empty), the
/// copy, and the RX descriptor (`__xsk_rcv_zc`: `-ENOBUFS` when the RX ring
/// is full). `-ENXIO` for an id whose socket is gone.
pub fn xsk_rcv(id: u32, iface: &str, queue: u32, data: &[u8]) -> Result<(), i32> {
    let xs = xsk_by_id(id).ok_or(-ENXIO)?;
    xsk_rcv_check(&xs, iface, queue, data.len())?;
    let Some(slot) = xs.pop_fill() else {
        xs.count_rx_dropped();
        return Err(-ENOMEM);
    };
    let umem = xs.umem();
    if !umem.frame_in_bounds(slot.frame_idx) {
        return Err(-EINVAL);
    }
    let Ok(mut lease) = umem.lease(slot.frame_idx) else {
        return Err(-ENOMEM);
    };
    if data.len() > lease.capacity() as usize {
        xs.count_rx_dropped();
        return Err(-ENOSPC);
    }
    // SAFETY: this path exclusively owns the chunk's lease, and the copy
    // finishes before the descriptor publishes it.
    unsafe { lease.bytes_mut(data.len()) }.copy_from_slice(data);
    drop(lease);
    xs.push_rx(UmemSlot {
        frame_idx: slot.frame_idx,
        len: data.len() as u32,
    })
    .map_err(|_| -ENOBUFS)
}

/// `xsk_generic_rcv` — the stack's (generic XDP) redirect into an XSK map:
/// as [`xsk_rcv`] on the skb's bytes. The device is the one with the key
/// `iface` in `net_ns_id`: a socket that is bound in another namespace is bound
/// to another device (`xs->dev != xdp->rxq->dev`), such as that one's `lo`.
pub fn xsk_generic_rcv(
    id: u32,
    net_ns_id: u64,
    iface: &str,
    queue: u32,
    data: &[u8],
) -> Result<(), i32> {
    if xsk_by_id(id).is_some_and(|xs| xs.is_bound() && xs.net_ns_id() != net_ns_id) {
        return Err(-EINVAL);
    }
    xsk_rcv(id, iface, queue, data)
}

/// Test-only: forget every id.
#[doc(hidden)]
pub fn __reset_for_test() {
    XSKS.lock().clear();
}
