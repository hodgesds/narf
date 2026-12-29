// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.4-rc5): drivers/dma/dmaengine.c,
// drivers/dma/dmaengine.h, drivers/dma/virt-dma.c, drivers/dma/virt-dma.h.
//   https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/dma/dmaengine.c
//   https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/dma/virt-dma.c
// Linux kernel credits: see LICENSES.md.

//! Provider side: the [`Provider`] trait a DMA controller driver
//! implements, the registry of [`DmaDevice`]s, and the per-channel
//! descriptor queues the core runs for every provider.
//!
//! Linux splits this between `dmaengine.c` (device registry,
//! channel allocation, cookies) and the optional `virt-dma` helper
//! most modern drivers use (submitted → issued → active lists,
//! cookie completion, callback dispatch outside the lock). NARF
//! folds virt-dma into the core: every provider gets the same
//! queue discipline, so a provider only translates a
//! [`Transfer`] into hardware state ([`Provider::prepare`]) and
//! starts one descriptor at a time on an idle channel
//! ([`Provider::start`]), reporting the end through
//! [`DmaDevice::complete`] (or synchronously through
//! [`Started::Done`]).
//!
//! Locking: one IRQ-safe lock per channel. [`Provider::start`],
//! [`Provider::stop`], [`Provider::pause`], [`Provider::resume`]
//! and [`Provider::residue`] run with that lock held, so a
//! provider must not call back into the core from them (return
//! [`Started::Done`] instead), and must not hold a lock of its
//! own while it calls [`DmaDevice::complete`] or
//! [`DmaDevice::period_elapsed`] from its interrupt path.
//! Client callbacks and wakers always run with no core lock held.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::any::Any;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use core::task::Waker;

use narf_lib::shared_alloc::SharedAllocScope;
use narf_lib::sync::SharedRegistryLock;

use crate::types::{Caps, Cookie, Directions, DmaError, DmaStatus, SlaveConfig, Transfer, TxState};

/// Provider-private descriptor state built by [`Provider::prepare`]
/// (the driver's `struct xxx_desc` embedding `virt_dma_desc`).
/// Dropping it frees it; the core drops it once the transfer is
/// complete or aborted.
pub type HwDesc = Box<dyn Any + Send>;

/// Client completion callback (`dmaengine_desc_callback` with
/// `callback_result`). Runs once for a normal transfer, once per
/// period for a cyclic one, never after `terminate_all`, and
/// never with a core lock held.
pub type Callback = Arc<dyn Fn(Result<(), DmaError>) + Send + Sync>;

/// What [`Provider::start`] did.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Started {
    /// Hardware is running the descriptor; the provider reports
    /// the end through [`DmaDevice::complete`].
    Running,
    /// The provider finished the descriptor inside `start` (a
    /// polled engine, or a zero-latency path); the core completes
    /// it with this result and starts the next one.
    Done(Result<(), DmaError>),
}

/// Where a devicetree specifier points (`of_dma_xlate` result).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct Xlate {
    /// A specific channel, or `None` for "any free channel of
    /// this device" (`of_dma_xlate_by_chan_id` vs
    /// `dma_get_any_slave_channel`).
    pub channel: Option<u32>,
    /// Peripheral request line (DREQ / request id) the channel
    /// must be paced by, handed to [`Provider::set_request`].
    pub request: Option<u32>,
}

/// Static description of a DMA device (the capability fields of
/// Linux `struct dma_device`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProviderInfo {
    /// Device name, unique among registered devices
    /// (`dma_device.dev` name).
    pub name: String,
    /// Transaction types (`cap_mask`).
    pub caps: Caps,
    /// Supported directions (`directions`). MemToMem is implied by
    /// MEMCPY / MEMSET.
    pub directions: Directions,
    /// Number of channels, indexed `0..channels`.
    pub channels: u32,
    /// Longest single segment one descriptor may carry
    /// (`dma_get_max_seg_size`); longer memcpy/memset requests and
    /// longer scatter segments are refused with
    /// [`DmaError::Invalid`] rather than silently split.
    pub max_segment: u64,
    /// Devicetree `phandle` of the controller node, so consumers'
    /// `dmas` specifiers resolve to it (`of_dma_controller_register`).
    pub phandle: Option<u32>,
}

/// A DMA controller driver (the ops half of Linux `struct
/// dma_device`, with virt-dma's per-channel queues supplied by the
/// core).
pub trait Provider: Send + Sync + 'static {
    /// Translate a validated transfer into hardware descriptor
    /// state (`device_prep_*`). Must not touch the hardware: the
    /// descriptor may be dropped unsubmitted.
    fn prepare(&self, ch: u32, xfer: &Transfer) -> Result<HwDesc, DmaError>;

    /// Start `desc` on channel `ch`, which is idle
    /// (`vchan_issue_pending` → the driver's `start_xfer`).
    fn start(&self, ch: u32, desc: &mut HwDesc) -> Result<Started, DmaError>;

    /// Stop the channel's hardware now (`device_terminate_all`).
    fn stop(&self, ch: u32);

    /// Prepare channel resources when a client takes the channel
    /// (`device_alloc_chan_resources`).
    fn alloc_chan(&self, _ch: u32) -> Result<(), DmaError> {
        Ok(())
    }

    /// Release channel resources when the last client lets go
    /// (`device_free_chan_resources`).
    fn free_chan(&self, _ch: u32) {}

    /// Check a slave configuration against the hardware
    /// (`device_config`); the core stores it on success.
    fn check_config(&self, _ch: u32, _cfg: &SlaveConfig) -> Result<(), DmaError> {
        Ok(())
    }

    /// Pace channel `ch` by peripheral request line `request`
    /// (from a devicetree specifier).
    fn set_request(&self, _ch: u32, _request: u32) -> Result<(), DmaError> {
        Ok(())
    }

    /// Suspend the running transfer (`device_pause`).
    fn pause(&self, _ch: u32) -> Result<(), DmaError> {
        Err(DmaError::Unsupported)
    }

    /// Resume after [`Provider::pause`] (`device_resume`).
    fn resume(&self, _ch: u32) -> Result<(), DmaError> {
        Err(DmaError::Unsupported)
    }

    /// Bytes left on the running descriptor, when the hardware can
    /// tell (`device_tx_status` residue). `None` reports the whole
    /// descriptor as outstanding.
    fn residue(&self, _ch: u32, _desc: &HwDesc) -> Option<u64> {
        None
    }

    /// Decode a devicetree `dmas` specifier's argument cells
    /// (`of_dma_controller.of_dma_xlate`). The default takes one
    /// cell as a channel number, as `of_dma_xlate_by_chan_id`.
    fn xlate(&self, args: &[u32]) -> Result<Xlate, DmaError> {
        match args {
            [ch] => Ok(Xlate {
                channel: Some(*ch),
                request: None,
            }),
            _ => Err(DmaError::BadSpecifier),
        }
    }
}

/// One queued transaction (`virt_dma_desc`).
pub(crate) struct Desc {
    pub(crate) cookie: Cookie,
    pub(crate) hw: HwDesc,
    pub(crate) len: u64,
    pub(crate) cyclic: bool,
    pub(crate) callback: Option<Callback>,
}

/// Who holds a channel.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Holder {
    Free,
    /// One client, may configure and run slave transfers.
    Exclusive,
    /// Shared memcpy/memset offload users (`dma_find_channel`
    /// style public channels); the count of holders.
    Shared(u32),
}

/// How many failed or aborted cookies a channel remembers for
/// `tx_status`. Older failures report as complete, which is what
/// Linux reports for every finished cookie.
const FAILED_HISTORY: usize = 64;

pub(crate) struct ChanState {
    pub(crate) holder: Holder,
    pub(crate) config: Option<SlaveConfig>,
    pub(crate) request: Option<u32>,
    /// `chan->cookie`: the last cookie handed out.
    pub(crate) last_used: Cookie,
    /// `chan->completed_cookie`.
    pub(crate) last_done: Cookie,
    pub(crate) submitted: VecDeque<Desc>,
    pub(crate) issued: VecDeque<Desc>,
    pub(crate) active: Option<Desc>,
    pub(crate) paused: bool,
    failed: VecDeque<(Cookie, DmaError)>,
    waiters: Vec<Waker>,
}

impl ChanState {
    fn new() -> Self {
        Self {
            holder: Holder::Free,
            config: None,
            request: None,
            last_used: Cookie::MIN,
            last_done: Cookie::MIN,
            submitted: VecDeque::new(),
            issued: VecDeque::new(),
            active: None,
            paused: false,
            failed: VecDeque::new(),
            waiters: Vec::new(),
        }
    }

    fn record_failure(&mut self, cookie: Cookie, err: DmaError) {
        if self.failed.len() == FAILED_HISTORY {
            self.failed.pop_front();
        }
        self.failed.push_back((cookie, err));
    }

    pub(crate) fn failure(&self, cookie: Cookie) -> Option<DmaError> {
        self.failed
            .iter()
            .rev()
            .find(|(c, _)| *c == cookie)
            .map(|(_, e)| *e)
    }

    /// `dma_async_is_complete`: done once `last_done` has reached
    /// the cookie, or the cookie lies outside the handed-out window.
    fn window_complete(&self, cookie: Cookie) -> bool {
        !cookie.is_after(self.last_done) || cookie.is_after(self.last_used)
    }

    fn queued(&self, cookie: Cookie) -> Option<&Desc> {
        self.submitted
            .iter()
            .chain(self.issued.iter())
            .find(|d| d.cookie == cookie)
    }
}

/// Work to do once the channel lock is dropped.
#[derive(Default)]
pub(crate) struct Deferred {
    calls: Vec<(Callback, Result<(), DmaError>)>,
    wakers: Vec<Waker>,
}

impl Deferred {
    pub(crate) fn run(self) {
        for (cb, res) in self.calls {
            cb(res);
        }
        for w in self.wakers {
            w.wake();
        }
    }
}

/// A registered DMA device: the provider plus the core's
/// per-channel state (`struct dma_device` + its `dma_chan`s).
pub struct DmaDevice {
    pub(crate) id: u32,
    pub(crate) info: ProviderInfo,
    pub(crate) provider: Arc<dyn Provider>,
    /// What is queued on a channel by one domain is retired by another.
    pub(crate) chans: Vec<SharedRegistryLock<ChanState>>,
    pub(crate) gone: AtomicBool,
}

impl core::fmt::Debug for DmaDevice {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DmaDevice")
            .field("id", &self.id)
            .field("info", &self.info)
            .field("gone", &self.gone.load(Ordering::Relaxed))
            .finish()
    }
}

impl DmaDevice {
    /// The device's static description.
    pub fn info(&self) -> &ProviderInfo {
        &self.info
    }

    /// Registry id (`dma_device.dev_id`).
    pub fn id(&self) -> u32 {
        self.id
    }

    pub(crate) fn chan(&self, ch: u32) -> Result<&SharedRegistryLock<ChanState>, DmaError> {
        if self.gone.load(Ordering::Acquire) {
            return Err(DmaError::Gone);
        }
        self.chans.get(ch as usize).ok_or(DmaError::NoChannel)
    }

    /// The provider reports that channel `ch`'s running descriptor
    /// finished (`vchan_cookie_complete` from the driver's IRQ
    /// handler). Starts the next issued descriptor, then runs the
    /// finished one's callback and wakes waiters. A report with
    /// nothing running (a late interrupt after `terminate_all`) is
    /// ignored. For a cyclic descriptor, use
    /// [`DmaDevice::period_elapsed`]; a `complete` on one ends it.
    pub fn complete(&self, ch: u32, result: Result<(), DmaError>) {
        let Some(lock) = self.chans.get(ch as usize) else {
            return;
        };
        let mut deferred = Deferred::default();
        {
            let mut st = lock.lock();
            let Some(desc) = st.active.take() else {
                return;
            };
            finish(&mut st, desc, result, &mut deferred);
            self.kick(ch, &mut st, &mut deferred);
        }
        deferred.run();
    }

    /// The provider reports a period boundary on channel `ch`'s
    /// running cyclic descriptor (`vchan_cyclic_callback`): runs
    /// its callback, leaves it running.
    pub fn period_elapsed(&self, ch: u32) {
        let Some(lock) = self.chans.get(ch as usize) else {
            return;
        };
        let cb = {
            let st = lock.lock();
            match &st.active {
                Some(d) if d.cyclic => d.callback.clone(),
                _ => None,
            }
        };
        if let Some(cb) = cb {
            cb(Ok(()));
        }
    }

    /// Start issued descriptors while the channel is idle
    /// (`vchan_issue_pending` + the driver's start routine).
    /// Synchronous completions are finished here and the next one
    /// started, so one call drains a polled engine's queue.
    pub(crate) fn kick(&self, ch: u32, st: &mut ChanState, deferred: &mut Deferred) {
        while st.active.is_none() && !st.paused {
            let Some(mut desc) = st.issued.pop_front() else {
                break;
            };
            match self.provider.start(ch, &mut desc.hw) {
                Ok(Started::Running) => st.active = Some(desc),
                Ok(Started::Done(res)) => finish(st, desc, res, deferred),
                Err(e) => finish(st, desc, Err(e), deferred),
            }
        }
    }

    /// Abort everything on the channel (`device_terminate_all`):
    /// stop the hardware, drop every queued and running
    /// descriptor without running callbacks, mark their cookies
    /// [`DmaError::Aborted`] and wake waiters.
    pub(crate) fn terminate(&self, ch: u32, st: &mut ChanState, deferred: &mut Deferred) {
        self.provider.stop(ch);
        let mut dropped: Vec<Desc> = Vec::new();
        dropped.extend(st.active.take());
        dropped.extend(st.issued.drain(..));
        dropped.extend(st.submitted.drain(..));
        for d in dropped {
            st.record_failure(d.cookie, DmaError::Aborted);
            if d.cookie.is_after(st.last_done) {
                st.last_done = d.cookie;
            }
        }
        st.paused = false;
        deferred.wakers.append(&mut st.waiters);
    }

    /// Status of `cookie` on channel `ch` (`device_tx_status`).
    pub(crate) fn status(&self, ch: u32, st: &ChanState, cookie: Cookie) -> TxState {
        let base = |status, residue| TxState {
            status,
            last: st.last_done,
            used: st.last_used,
            residue,
        };
        if let Some(a) = &st.active {
            if a.cookie == cookie {
                let residue = self.provider.residue(ch, &a.hw).unwrap_or(a.len);
                let status = if st.paused {
                    DmaStatus::Paused
                } else {
                    DmaStatus::InProgress
                };
                return base(status, residue);
            }
        }
        if let Some(d) = st.queued(cookie) {
            return base(DmaStatus::InProgress, d.len);
        }
        if st.failure(cookie).is_some() {
            return base(DmaStatus::Error, 0);
        }
        if st.window_complete(cookie) {
            base(DmaStatus::Complete, 0)
        } else {
            // Assigned but neither queued nor finished: only the
            // gap between a submit and its queue insertion, which
            // the channel lock closes, so unreachable in practice.
            base(DmaStatus::InProgress, 0)
        }
    }

    /// Register a waker to run on the channel's next completion or
    /// abort.
    pub(crate) fn add_waiter(st: &mut ChanState, w: &Waker) {
        if !st.waiters.iter().any(|x| x.will_wake(w)) {
            st.waiters.push(w.clone());
        }
    }
}

/// Retire `desc` with `result`: advance the completed cookie,
/// remember failures, queue its callback and the waiters.
fn finish(st: &mut ChanState, desc: Desc, result: Result<(), DmaError>, deferred: &mut Deferred) {
    if desc.cookie.is_after(st.last_done) {
        st.last_done = desc.cookie;
    }
    if let Err(e) = result {
        st.record_failure(desc.cookie, e);
    }
    if let Some(cb) = desc.callback {
        deferred.calls.push((cb, result));
    }
    deferred.wakers.append(&mut st.waiters);
}

// ── Registry ───────────────────────────────────────────────────────

static DEVICES: SharedRegistryLock<Vec<Arc<DmaDevice>>> = SharedRegistryLock::new(Vec::new());
static NEXT_ID: AtomicU32 = AtomicU32::new(0);

/// Register a DMA device (`dma_async_device_register`, plus
/// `of_dma_controller_register` when `info.phandle` is set).
///
/// Refuses a device with no channels, no capabilities, a slave or
/// cyclic capability with no peripheral direction, a zero segment
/// limit, or a name or phandle already registered.
pub fn register(
    info: ProviderInfo,
    provider: Arc<dyn Provider>,
) -> Result<Arc<DmaDevice>, DmaError> {
    use crate::types::Direction;
    // Clients of any domain call through it, and completions come in from the
    // provider's interrupt.
    narf_memory::debug_assert_shared(&*provider);
    let _shared = SharedAllocScope::enter();
    let mut info = info.clone();
    if info.channels == 0 || info.caps.bits() & !Caps::PRIVATE.bits() == 0 || info.max_segment == 0
    {
        return Err(DmaError::Invalid);
    }
    if info.caps.contains(Caps::MEMCPY) || info.caps.contains(Caps::MEMSET) {
        let mut dirs: Vec<Direction> = Vec::new();
        for d in [
            Direction::MemToMem,
            Direction::MemToDev,
            Direction::DevToMem,
            Direction::DevToDev,
        ] {
            if d == Direction::MemToMem || info.directions.has(d) {
                dirs.push(d);
            }
        }
        info.directions = Directions::of(&dirs);
    }
    let peripheral =
        info.directions.has(Direction::MemToDev) || info.directions.has(Direction::DevToMem);
    if (info.caps.contains(Caps::SLAVE) || info.caps.contains(Caps::CYCLIC)) && !peripheral {
        return Err(DmaError::Invalid);
    }
    let mut devices = DEVICES.lock();
    if devices.iter().any(|d| {
        d.info.name == info.name || (info.phandle.is_some() && d.info.phandle == info.phandle)
    }) {
        return Err(DmaError::Busy);
    }
    let chans = (0..info.channels)
        .map(|_| SharedRegistryLock::new(ChanState::new()))
        .collect();
    let dev = Arc::new(DmaDevice {
        id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
        info,
        provider,
        chans,
        gone: AtomicBool::new(false),
    });
    devices.push(dev.clone());
    Ok(dev)
}

/// Unregister a device (`dma_async_device_unregister`): every
/// channel is terminated and later operations through channels
/// clients still hold fail with [`DmaError::Gone`].
pub fn unregister(dev: &Arc<DmaDevice>) {
    DEVICES.lock().retain(|d| !Arc::ptr_eq(d, dev));
    dev.gone.store(true, Ordering::Release);
    let mut deferred = Deferred::default();
    for (i, lock) in dev.chans.iter().enumerate() {
        let mut st = lock.lock();
        dev.terminate(i as u32, &mut st, &mut deferred);
        if st.holder != Holder::Free {
            dev.provider.free_chan(i as u32);
            st.holder = Holder::Free;
        }
    }
    deferred.run();
}

/// Snapshot of the registered devices, in registration order.
pub fn devices() -> Vec<Arc<DmaDevice>> {
    DEVICES.lock().clone()
}

/// The device registered under `name`.
pub fn device_by_name(name: &str) -> Option<Arc<DmaDevice>> {
    DEVICES.lock().iter().find(|d| d.info.name == name).cloned()
}

/// The device registered for devicetree `phandle`
/// (`of_dma_find_controller`).
pub fn device_by_phandle(phandle: u32) -> Option<Arc<DmaDevice>> {
    DEVICES
        .lock()
        .iter()
        .find(|d| d.info.phandle == Some(phandle))
        .cloned()
}
