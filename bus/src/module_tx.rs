// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Opt-in, nonblocking copy-mode TX queues for module netdevs.
//! The admission lock spans the short module enqueue callback and host record
//! publication, so a completion on another CPU cannot overtake its charge.
use super::*;
use alloc::{collections::VecDeque, sync::Arc};
use narf_net::txq::{TxBackpressure, TxCharge, TxQueue, TxQueueGeometry, TxRefusal};

struct Pending {
    bytes: u32,
    _charge: Option<TxCharge>,
}
struct State {
    running: bool,
    dead: bool,
    pending: VecDeque<Pending>,
}
pub(super) struct ModuleTxQueue {
    owner: u64,
    token: u64,
    cap: Cap<BusDeviceCap, Write>,
    capacity: usize,
    queue: Arc<TxQueue>,
    state: IrqSafeSpinLock<State>,
}
impl core::fmt::Debug for ModuleTxQueue {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ModuleTxQueue")
            .field("token", &self.token)
            .finish_non_exhaustive()
    }
}
impl ModuleTxQueue {
    pub(super) fn send(
        &self,
        frame: &[u8],
        meta: narf_net::TxMeta,
        charge: &mut Option<TxCharge>,
        check_stop: bool,
    ) -> Result<(), TxRefusal> {
        self.send_with(frame, meta, charge, check_stop, |callback| {
            let rc = call_module_tx(self.owner, callback, self.token, frame, meta);
            record_module_tx(self.owner, self.token, rc);
            rc
        })
    }
    fn send_with(
        &self,
        frame: &[u8],
        meta: narf_net::TxMeta,
        charge: &mut Option<TxCharge>,
        check_stop: bool,
        enqueue: impl FnOnce(ModuleTxCallback) -> i32,
    ) -> Result<(), TxRefusal> {
        // A module can install its offload callback after enabling the queue.
        let callback = DEVICE_CTXS
            .lock()
            .iter()
            .find(|c| c.token == self.token && c.owner == self.owner)
            .and_then(|c| c.net_iface.as_ref())
            .map(|iface| iface.tx_callback)
            .ok_or(TxRefusal::Dropped)?;
        let metadata = callback.supports_metadata();
        if (!metadata && meta != narf_net::TxMeta::plain())
            || !(14..=if metadata { 16384 } else { 1514 }).contains(&frame.len())
            || self.cap.invoke(DeviceOp(|| ())).is_err()
        {
            return Err(TxRefusal::Dropped);
        }
        let mut state = self.state.lock();
        if state.dead {
            return Err(TxRefusal::Dropped);
        }
        if !state.running
            || state.pending.len() == self.capacity
            || (check_stop && self.queue.is_stopped())
        {
            self.queue.refused();
            return Err(TxRefusal::Busy);
        }
        // Opt-in contract: callback only copies/enqueues. No waits, stack
        // callbacks, completions or recovery may run from this callback.
        let rc = enqueue(callback);
        match rc {
            0 => {
                state.pending.push_back(Pending {
                    bytes: frame.len() as u32,
                    _charge: charge.take(),
                });
                self.queue.sent(frame.len() as u32, || {
                    (self.capacity - state.pending.len()) as u32
                });
                Ok(())
            }
            -11 => {
                self.queue.refused();
                Err(TxRefusal::Busy)
            }
            _ => Err(TxRefusal::Dropped),
        }
    }
    fn complete(&self, packets: u32, bytes: u64) -> i32 {
        let mut state = self.state.lock();
        if !state.running
            || packets as usize > state.pending.len()
            || state
                .pending
                .iter()
                .take(packets as usize)
                .map(|p| u64::from(p.bytes))
                .sum::<u64>()
                != bytes
        {
            return -22;
        }
        for _ in 0..packets {
            state.pending.pop_front();
        }
        self.queue
            .completed(packets, bytes, (self.capacity - state.pending.len()) as u32);
        drop(state);
        self.queue.run_wakeups();
        0
    }
    pub(super) fn reset(&self, running: bool) {
        let _ = self.reset_inner(running, false);
    }
    fn reset_inner(&self, running: bool, require_quiesced: bool) -> i32 {
        let mut state = self.state.lock();
        if require_quiesced && state.running {
            return -16;
        }
        if running && state.dead {
            return -19;
        }
        state.pending.clear();
        state.running = running;
        state.dead = !running;
        self.queue.reset();
        drop(state);
        self.queue.run_wakeups();
        0
    }
}
impl TxBackpressure for ModuleTxQueue {
    fn tx_queue_count(&self) -> u16 {
        1
    }
    fn tx_queue(&self, q: u16) -> Option<Arc<TxQueue>> {
        (q == 0).then(|| self.queue.clone())
    }
    fn tx_select_queue(&self, _: &[u8]) -> u16 {
        0
    }
    fn tx_link_speed_mbps(&self) -> u32 {
        0
    }
    fn tx_uses_picked_queue(&self) -> bool {
        true
    }
    fn try_xmit(
        &self,
        q: u16,
        frame: narf_net::Frame,
        meta: narf_net::TxMeta,
    ) -> Result<(), TxRefusal> {
        self.try_xmit_requeue(q, frame, meta)
            .map_err(|(reason, _)| reason)
    }
    fn try_xmit_requeue(
        &self,
        q: u16,
        mut frame: narf_net::Frame,
        meta: narf_net::TxMeta,
    ) -> Result<(), (TxRefusal, Option<narf_net::Frame>)> {
        if q != 0 {
            return Err((TxRefusal::Dropped, Some(frame)));
        }
        let mut charge = frame.take_tx_charge();
        if let Err(reason) = self.send(frame.payload(), meta, &mut charge, true) {
            if let Some(charge) = charge {
                frame.set_tx_charge(charge);
            }
            return Err((reason, Some(frame)));
        }
        Ok(())
    }
    fn try_xmit_copy(
        &self,
        q: u16,
        frame: &[u8],
        meta: narf_net::TxMeta,
        mut charge: Option<TxCharge>,
    ) -> Result<(), TxRefusal> {
        if q != 0 {
            return Err(TxRefusal::Dropped);
        }
        self.send(frame, meta, &mut charge, true)
    }
}

/// Opt into one FIFO copy-mode TX queue. `ring_len - 1` packets may be
/// outstanding. The module's TX callback must never wait or call the stack.
pub fn module_netif_enable_tx_queue(owner: u64, token: u64, ifindex: u32, ring_len: u32) -> i32 {
    if !(3..=4096).contains(&ring_len) {
        return -22;
    }
    let (name, queue) = {
        let mut contexts = DEVICE_CTXS.lock();
        let Some(ctx) = contexts
            .iter_mut()
            .find(|c| c.owner == owner && c.token == token)
        else {
            return -19;
        };
        if ctx.cap.invoke(DeviceOp(|| ())).is_err() {
            return -19;
        }
        let Some(iface) = ctx.net_iface.as_mut().filter(|i| i.ifindex == ifindex) else {
            return -22;
        };
        if iface.tx_queue.is_some() {
            return -16;
        }
        let capacity = ring_len as usize - 1;
        let mut pending = VecDeque::new();
        if pending.try_reserve_exact(capacity).is_err() {
            return -12;
        }
        let queue = Arc::new(ModuleTxQueue {
            owner,
            token,
            cap: ctx.cap,
            capacity,
            queue: TxQueue::new(TxQueueGeometry {
                ring_len,
                max_frame_descs: 1,
            }),
            state: IrqSafeSpinLock::new(State {
                running: true,
                dead: false,
                pending,
            }),
        });
        iface.tx_queue = Some(queue.clone());
        (iface.name.clone(), queue)
    };
    if narf_net::iface::set_tx_backpressure(&name, queue.clone()) {
        0
    } else {
        queue.reset(false);
        -19
    }
}
fn lookup(owner: u64, token: u64, ifindex: u32) -> Result<Arc<ModuleTxQueue>, i32> {
    let contexts = DEVICE_CTXS.lock();
    let ctx = contexts
        .iter()
        .find(|c| c.owner == owner && c.token == token)
        .ok_or(-19)?;
    ctx.cap.invoke(DeviceOp(|| ())).map_err(|_| -19)?;
    ctx.net_iface
        .as_ref()
        .filter(|i| i.ifindex == ifindex)
        .and_then(|i| i.tx_queue.clone())
        .ok_or(-22)
}
/// Report an ordered completion batch. Counts/bytes must match submitted frames.
pub fn module_netif_tx_complete(
    owner: u64,
    token: u64,
    ifindex: u32,
    packets: u32,
    bytes: u64,
) -> i32 {
    match lookup(owner, token, ifindex) {
        Ok(q) => q.complete(packets, bytes),
        Err(e) => e,
    }
}
/// Close admissions and drain racing callbacks before touching the DMA rings.
pub fn module_netif_tx_quiesce(owner: u64, token: u64, ifindex: u32) -> i32 {
    let q = match lookup(owner, token, ifindex) {
        Ok(q) => q,
        Err(e) => return e,
    };
    let mut state = q.state.lock();
    if state.dead {
        return -19;
    }
    state.running = false;
    q.queue.refused();
    0
}
/// Discard pending accounting after recovery. `running=false` fails the queue
/// permanently; retain DMA independently if hardware did not stop.
pub fn module_netif_tx_reset(owner: u64, token: u64, ifindex: u32, running: bool) -> i32 {
    let q = match lookup(owner, token, ifindex) {
        Ok(q) => q,
        Err(e) => return e,
    };
    q.reset_inner(running, true)
}

/// Discard reset descriptors while retaining a resumable stopped queue.
pub fn module_netif_tx_suspend(owner: u64, token: u64, ifindex: u32) -> i32 {
    let q = match lookup(owner, token, ifindex) {
        Ok(q) => q,
        Err(e) => return e,
    };
    let mut state = q.state.lock();
    if state.dead {
        return -19;
    }
    if state.running {
        return -16;
    }
    state.pending.clear();
    q.queue.reset();
    q.queue.refused();
    drop(state);
    q.queue.run_wakeups();
    0
}

fn smoke_module_tx_queue() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    use narf_net::txq::TxAccount;
    const OWNER: u64 = 0xffff_ffe0;
    const TOKEN: u64 = 0xffff_ffe1;
    let Some((_, index)) = __install_module_netif_for_test(OWNER, TOKEN, [2, 5, 6, 8, 10, 12])
    else {
        return TestResult::Fail("TX queue fixture unavailable");
    };
    // Run in a closure so even an assertion failure withdraws the fixture.
    let result = (|| {
        use narf_kernel_test::kt_assert_eq;
        kt_assert_eq!(
            module_netif_enable_tx_queue(OWNER + 1, TOKEN, index, 4),
            -19
        );
        kt_assert_eq!(
            module_netif_enable_tx_queue(OWNER, TOKEN, index + 1, 4),
            -22
        );
        kt_assert_eq!(module_netif_enable_tx_queue(OWNER, TOKEN, index, 1), -22);
        kt_assert_eq!(module_netif_enable_tx_queue(OWNER, TOKEN, index, 4), 0);
        kt_assert_eq!(module_netif_enable_tx_queue(OWNER, TOKEN, index, 4), -16);
        let q = lookup(OWNER, TOKEN, index).unwrap();
        let account = TxAccount::new(u32::MAX, q.queue.clone());
        let frame = [0xabu8; 60];
        let meta = narf_net::TxMeta::plain();
        for _ in 0..3 {
            let rc = q.send_with(&frame, meta, &mut Some(account.charge(60)), true, |_| {
                // Completion must be excluded until admission accounting is
                // published, even when hardware completes inside enqueue.
                if q.state.try_lock().is_some() {
                    -5
                } else {
                    0
                }
            });
            kt_assert_eq!(rc, Ok(()));
        }
        let Ok(buf) = narf_io::alloc_coherent(60, narf_lib::id::DomainId::DRIVER_0) else {
            return TestResult::Fail("no frame for busy qdisc");
        };
        let mut owned = narf_net::Frame::new(buf, 60);
        owned.payload_mut().copy_from_slice(&frame);
        owned.set_tx_charge(account.charge(60));
        let Err((TxRefusal::Busy, Some(retry))) = q.try_xmit_requeue(0, owned, meta) else {
            return TestResult::Fail("busy queue lost its owned frame");
        };
        kt_assert_eq!(retry.payload(), frame.as_slice());
        kt_assert_eq!(account.queued(), 240);
        drop(retry);
        kt_assert_eq!(account.queued(), 180);
        kt_assert_eq!(q.queue.is_stopped(), true);
        kt_assert_eq!(
            q.send_with(&frame, meta, &mut Some(account.charge(60)), true, |_| 0),
            Err(TxRefusal::Busy)
        );
        kt_assert_eq!(account.queued(), 180);
        kt_assert_eq!(
            module_netif_tx_complete(OWNER + 1, TOKEN, index, 1, 60),
            -19
        );
        kt_assert_eq!(module_netif_tx_complete(OWNER, TOKEN, index, 4, 240), -22);
        kt_assert_eq!(module_netif_tx_complete(OWNER, TOKEN, index, 1, 59), -22);
        kt_assert_eq!(account.queued(), 180);
        kt_assert_eq!(module_netif_tx_complete(OWNER, TOKEN, index, 1, 60), 0);
        kt_assert_eq!(q.queue.is_stopped(), true); // only one slot, wake needs two
        kt_assert_eq!(module_netif_tx_complete(OWNER, TOKEN, index, 1, 60), 0);
        kt_assert_eq!(q.queue.is_stopped(), false);
        kt_assert_eq!(account.queued(), 60);
        kt_assert_eq!(module_netif_tx_reset(OWNER, TOKEN, index, true), -16);
        kt_assert_eq!(module_netif_tx_quiesce(OWNER, TOKEN, index), 0);
        // ARP and other direct stack transmits share queue admission with qdisc.
        let before = __module_netif_stats_for_test(OWNER);
        kt_assert_eq!(module_net_tx_bridge(TOKEN, &frame, meta), Err(()));
        kt_assert_eq!(__module_netif_stats_for_test(OWNER), before);
        kt_assert_eq!(
            q.send_with(&frame, meta, &mut None, false, |_| 0),
            Err(TxRefusal::Busy)
        );
        kt_assert_eq!(module_netif_tx_reset(OWNER, TOKEN, index, true), 0);
        kt_assert_eq!(account.queued(), 0);
        kt_assert_eq!(q.queue.is_stopped(), false);
        kt_assert_eq!(module_netif_tx_quiesce(OWNER, TOKEN, index), 0);
        kt_assert_eq!(module_netif_tx_suspend(OWNER, TOKEN, index), 0);
        kt_assert_eq!(
            q.send_with(&frame, meta, &mut None, false, |_| 0),
            Err(TxRefusal::Busy)
        );
        kt_assert_eq!(module_netif_tx_reset(OWNER, TOKEN, index, true), 0);
        // Module refusal must return a charge and stop the queue; a subsequent
        // completion/reset is the only wake, never a spin in the send callback.
        kt_assert_eq!(
            q.send_with(&frame, meta, &mut Some(account.charge(60)), true, |_| -11),
            Err(TxRefusal::Busy)
        );
        kt_assert_eq!(account.queued(), 0);
        kt_assert_eq!(q.queue.is_stopped(), true);
        kt_assert_eq!(module_netif_tx_quiesce(OWNER, TOKEN, index), 0);
        kt_assert_eq!(module_netif_tx_reset(OWNER, TOKEN, index, false), 0);
        kt_assert_eq!(
            q.send_with(&frame, meta, &mut None, true, |_| 0),
            Err(TxRefusal::Dropped)
        );
        kt_assert_eq!(module_netif_tx_reset(OWNER, TOKEN, index, true), -19);
        TestResult::Pass
    })();
    __remove_module_device_for_test(TOKEN);
    result
}
narf_kernel_test::kernel_test_in!("bus/module-tx", smoke_module_tx_queue);
