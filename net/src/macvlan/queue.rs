// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The queue of broadcasts that a lower device received: a frame that goes to
//! many devices is copied to them by a work, not where it arrived
//! (`macvlan_broadcast_enqueue`, `macvlan_process_broadcast`).

use alloc::vec::Vec;

use narf_scheduler::workqueue::{self, WorkFn, WorkRef, WorkStruct};

use super::port::{ports, Port, PortState, Skb};
use crate::iface::{self, DevUid};

/// A frame in the queue (`MACVLAN_SKB_CB`).
#[derive(Debug)]
pub(super) struct Queued {
    /// The macvlan device that has the sender's address, and its mode.
    src: Option<(DevUid, u32)>,
    frame: Vec<u8>,
    meta: crate::RxMeta,
    queue: Option<u16>,
}

/// `bc_work`, one for every port.
static WORK: WorkStruct = WorkStruct::new(WorkFn::Sync(macvlan_process_broadcast));

impl PortState {
    /// `update_port_bc_queue_len`.
    pub(super) fn update_bc_queue_len(&mut self) {
        let wanted = self.vlans.iter().map(|vlan| vlan.bc_queue_len_req);
        self.bc_queue_len_used = wanted.max().unwrap_or(0);
    }
}

impl Port {
    /// `macvlan_broadcast_enqueue`: a frame that finds the queue full is one that
    /// the lower device dropped.
    pub(super) fn broadcast_enqueue(&self, src: Option<(DevUid, u32)>, skb: &Skb<'_>) {
        let limit = self.state.lock().bc_queue_len_used as usize;
        let full = self.bc_queue.lock().len() >= limit;
        let queued = (!full).then(|| Queued {
            src,
            frame: skb.frame.to_vec(),
            meta: skb.meta,
            queue: skb.queue,
        });
        let dropped = match queued {
            None => true,
            Some(queued) => {
                let mut queue = self.bc_queue.lock();
                let room = queue.len() < limit;
                if room {
                    queue.push_back(queued);
                }
                !room
            }
        };
        if dropped {
            iface::note_rx_drop(&self.dev_name, 1);
        }
        // SAFETY: a static work stays in place for ever.
        let _ = unsafe { workqueue::queue_work(workqueue::system_unbound_wq(), &WORK) };
    }
}

/// `macvlan_process_broadcast` for every port.
fn macvlan_process_broadcast(_: WorkRef) {
    #[cfg(any(test, feature = "kernel-test"))]
    if held() {
        return;
    }
    process_broadcasts();
}

fn process_broadcasts() {
    for port in ports() {
        let list = core::mem::take(&mut *port.bc_queue.lock());
        for queued in list.iter() {
            let skb = Skb {
                frame: &queued.frame,
                meta: queued.meta,
                queue: queued.queue,
            };
            port.multicast_rx(queued.src, &skb);
        }
    }
}

/// Leave the queues to [`__process_for_test`], so that a test sees what waits.
#[cfg(any(test, feature = "kernel-test"))]
static HOLD: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Whether the works leave the queues alone, here and in [`crate::ipvlan`].
#[cfg(any(test, feature = "kernel-test"))]
pub(crate) fn held() -> bool {
    HOLD.load(core::sync::atomic::Ordering::Acquire)
}

/// See [`HOLD`].
#[cfg(any(test, feature = "kernel-test"))]
#[doc(hidden)]
pub(crate) fn __hold_for_test(hold: bool) {
    HOLD.store(hold, core::sync::atomic::Ordering::Release);
}

/// Deliver what waits now, not from the work (tests).
#[cfg(any(test, feature = "kernel-test"))]
#[doc(hidden)]
pub(crate) fn __process_for_test() {
    process_broadcasts();
}
