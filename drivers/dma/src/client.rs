// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.4-rc5): drivers/dma/dmaengine.c,
// include/linux/dmaengine.h.
//   https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/dma/dmaengine.c
// Linux kernel credits: see LICENSES.md.

//! Client side: taking a channel, preparing and submitting
//! transactions, and waiting for them.
//!
//! The flow is Linux's: `request_*` a [`Channel`], `config` it for
//! slave work, `prep_*` a [`TxDescriptor`], optionally attach a
//! callback, `submit` it for a [`Cookie`], `issue_pending` to let
//! the hardware start, then poll [`Channel::tx_status`] or await
//! [`Channel::wait`]. Nothing runs until `issue_pending`.
//!
//! Channels are held exclusively (`dma_request_channel`) or shared
//! (`dma_find_channel`'s public memcpy channels). A shared channel
//! only does memcpy/memset and cannot be configured; a device
//! marked [`Caps::PRIVATE`] never hands out shared channels.
//! Dropping the last holder terminates the channel and frees its
//! resources (`dma_release_channel`).

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll};

use narf_lib::sync::with_shared_alloc;

use crate::engine::{self, Callback, Deferred, Desc, DmaDevice, Holder};
use crate::types::{
    Caps, Cookie, Direction, DmaError, DmaStatus, Segment, SlaveConfig, Transfer, TxState,
};

/// What a request filter sees about a candidate channel (the
/// arguments of a Linux `dma_filter_fn`).
#[derive(Copy, Clone, Debug)]
pub struct ChannelInfo<'a> {
    /// Owning device's name.
    pub device: &'a str,
    /// Channel index on the device.
    pub index: u32,
    /// Device capabilities.
    pub caps: Caps,
}

/// A held DMA channel (`struct dma_chan` plus the client's
/// reference). Dropping it releases the channel.
pub struct Channel {
    dev: Arc<DmaDevice>,
    ch: u32,
    shared: bool,
}

impl core::fmt::Debug for Channel {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Channel")
            .field("device", &self.dev.info().name)
            .field("index", &self.ch)
            .field("shared", &self.shared)
            .finish()
    }
}

/// Try to take channel `ch` of `dev`. Exclusive takes need a free
/// channel; shared takes need a free or already-shared one.
fn try_take(dev: &Arc<DmaDevice>, ch: u32, shared: bool) -> Result<Channel, DmaError> {
    let lock = dev.chan(ch)?;
    let mut st = lock.lock();
    let next = match (st.holder, shared) {
        (Holder::Free, false) => Holder::Exclusive,
        (Holder::Free, true) => Holder::Shared(1),
        (Holder::Shared(n), true) => Holder::Shared(n + 1),
        _ => return Err(DmaError::Busy),
    };
    if st.holder == Holder::Free {
        dev.provider.alloc_chan(ch)?;
    }
    st.holder = next;
    Ok(Channel {
        dev: dev.clone(),
        ch,
        shared,
    })
}

/// Take a free channel, exclusively, from the first device whose
/// capabilities cover `caps` and whose channel `filter` accepts
/// (`dma_request_channel(mask, fn, param)`).
pub fn request_channel(
    caps: Caps,
    filter: Option<&dyn Fn(&ChannelInfo<'_>) -> bool>,
) -> Result<Channel, DmaError> {
    let mut saw_match = false;
    for dev in engine::devices() {
        if !dev.info().caps.contains(caps) {
            continue;
        }
        for ch in 0..dev.info().channels {
            let info = ChannelInfo {
                device: &dev.info().name,
                index: ch,
                caps: dev.info().caps,
            };
            if let Some(f) = filter {
                if !f(&info) {
                    continue;
                }
            }
            saw_match = true;
            if let Ok(c) = try_take(&dev, ch, false) {
                return Ok(c);
            }
        }
    }
    Err(if saw_match {
        DmaError::Busy
    } else {
        DmaError::NoChannel
    })
}

/// Take channel `index` of the device named `device`, exclusively.
pub fn request_by_name(device: &str, index: u32) -> Result<Channel, DmaError> {
    let dev = engine::device_by_name(device).ok_or(DmaError::NoChannel)?;
    try_take(&dev, index, false)
}

/// A shared channel for opportunistic memcpy/memset offload
/// (`dma_find_channel(DMA_MEMCPY)`): among non-private devices that
/// cover `caps`, the free or shared channel with the fewest
/// holders, so offload spreads across channels. `caps` may only
/// name MEMCPY and MEMSET.
pub fn request_shared(caps: Caps) -> Result<Channel, DmaError> {
    if !(Caps::MEMCPY | Caps::MEMSET).contains(caps) || caps == Caps::NONE {
        return Err(DmaError::Invalid);
    }
    let mut best: Option<(u32, Arc<DmaDevice>, u32)> = None;
    for dev in engine::devices() {
        let c = dev.info().caps;
        if c.contains(Caps::PRIVATE) || !c.contains(caps) {
            continue;
        }
        for ch in 0..dev.info().channels {
            let Ok(lock) = dev.chan(ch) else { continue };
            let load = match lock.lock().holder {
                Holder::Free => 0,
                Holder::Shared(n) => n,
                Holder::Exclusive => continue,
            };
            if best.as_ref().is_none_or(|(l, _, _)| load < *l) {
                best = Some((load, dev.clone(), ch));
            }
        }
    }
    let (_, dev, ch) = best.ok_or(DmaError::NoChannel)?;
    try_take(&dev, ch, true)
}

impl Channel {
    /// Owning device.
    pub fn device(&self) -> &Arc<DmaDevice> {
        &self.dev
    }

    /// Channel index on the device.
    pub fn index(&self) -> u32 {
        self.ch
    }

    /// Whether this is a shared (memcpy offload) hold.
    pub fn is_shared(&self) -> bool {
        self.shared
    }

    /// Device capabilities.
    pub fn caps(&self) -> Caps {
        self.dev.info().caps
    }

    /// Longest segment one descriptor may carry
    /// (`dma_get_max_seg_size`).
    pub fn max_segment(&self) -> u64 {
        self.dev.info().max_segment
    }

    pub(crate) fn set_request(&self, request: u32) -> Result<(), DmaError> {
        let lock = self.dev.chan(self.ch)?;
        let mut st = lock.lock();
        self.dev.provider.set_request(self.ch, request)?;
        st.request = Some(request);
        Ok(())
    }

    /// Peripheral request line the channel is paced by, if a
    /// devicetree specifier set one.
    pub fn request_line(&self) -> Option<u32> {
        self.dev.chan(self.ch).ok().and_then(|l| l.lock().request)
    }

    /// Set the peripheral side for later slave and cyclic preps
    /// (`dmaengine_slave_config`). Exclusive channels only.
    pub fn config(&self, cfg: &SlaveConfig) -> Result<(), DmaError> {
        if self.shared {
            return Err(DmaError::Busy);
        }
        if !self.caps().contains(Caps::SLAVE) && !self.caps().contains(Caps::CYCLIC) {
            return Err(DmaError::Unsupported);
        }
        let lock = self.dev.chan(self.ch)?;
        let mut st = lock.lock();
        self.dev.provider.check_config(self.ch, cfg)?;
        st.config = Some(*cfg);
        Ok(())
    }

    fn slave_config(&self, dir: Direction, cap: Caps) -> Result<SlaveConfig, DmaError> {
        if self.shared {
            return Err(DmaError::Busy);
        }
        let info = self.dev.info();
        if !info.caps.contains(cap) || !info.directions.has(dir) {
            return Err(DmaError::Unsupported);
        }
        if !matches!(dir, Direction::MemToDev | Direction::DevToMem) {
            return Err(DmaError::Invalid);
        }
        self.dev
            .chan(self.ch)?
            .lock()
            .config
            .ok_or(DmaError::Invalid)
    }

    fn prep(&self, xfer: Transfer) -> Result<TxDescriptor, DmaError> {
        self.dev.chan(self.ch)?;
        // Taken by the provider's interrupt, and freed there.
        let hw = with_shared_alloc(|| self.dev.provider.prepare(self.ch, &xfer))?;
        Ok(TxDescriptor {
            dev: self.dev.clone(),
            ch: self.ch,
            len: xfer.len(),
            cyclic: xfer.is_cyclic(),
            hw: Some(hw),
            callback: None,
        })
    }

    fn check_len(&self, len: u64) -> Result<(), DmaError> {
        if len == 0 || len > self.max_segment() {
            Err(DmaError::Invalid)
        } else {
            Ok(())
        }
    }

    /// `dmaengine_prep_dma_memcpy`.
    pub fn prep_memcpy(&self, dst: u64, src: u64, len: u64) -> Result<TxDescriptor, DmaError> {
        if !self.caps().contains(Caps::MEMCPY) {
            return Err(DmaError::Unsupported);
        }
        self.check_len(len)?;
        self.prep(Transfer::Memcpy { dst, src, len })
    }

    /// `dmaengine_prep_dma_memset`.
    pub fn prep_memset(&self, dst: u64, value: u8, len: u64) -> Result<TxDescriptor, DmaError> {
        if !self.caps().contains(Caps::MEMSET) {
            return Err(DmaError::Unsupported);
        }
        self.check_len(len)?;
        self.prep(Transfer::Memset { dst, value, len })
    }

    /// `dmaengine_prep_slave_sg`, against the channel's
    /// configuration.
    pub fn prep_slave_sg(
        &self,
        segments: &[Segment],
        direction: Direction,
    ) -> Result<TxDescriptor, DmaError> {
        let config = self.slave_config(direction, Caps::SLAVE)?;
        if segments.is_empty() {
            return Err(DmaError::Invalid);
        }
        for s in segments {
            self.check_len(s.len)?;
        }
        self.prep(Transfer::SlaveSg {
            segments: segments.to_vec(),
            direction,
            config,
        })
    }

    /// `dmaengine_prep_dma_cyclic`: `buf_len` must be a whole,
    /// non-zero number of `period_len` periods, each within the
    /// segment limit.
    pub fn prep_cyclic(
        &self,
        buf: u64,
        buf_len: u64,
        period_len: u64,
        direction: Direction,
    ) -> Result<TxDescriptor, DmaError> {
        let config = self.slave_config(direction, Caps::CYCLIC)?;
        self.check_len(period_len)?;
        if buf_len == 0 || buf_len % period_len != 0 {
            return Err(DmaError::Invalid);
        }
        self.prep(Transfer::Cyclic {
            buf,
            buf_len,
            period_len,
            direction,
            config,
        })
    }

    /// Start submitted transactions (`dma_async_issue_pending`).
    pub fn issue_pending(&self) -> Result<(), DmaError> {
        let lock = self.dev.chan(self.ch)?;
        let mut deferred = Deferred::default();
        {
            let mut st = lock.lock();
            let moved: Vec<Desc> = st.submitted.drain(..).collect();
            st.issued.extend(moved);
            self.dev.kick(self.ch, &mut st, &mut deferred);
        }
        deferred.run();
        Ok(())
    }

    /// Status of `cookie` (`dmaengine_tx_status`).
    pub fn tx_status(&self, cookie: Cookie) -> Result<TxState, DmaError> {
        let lock = self.dev.chan(self.ch)?;
        let st = lock.lock();
        Ok(self.dev.status(self.ch, &st, cookie))
    }

    /// The error a finished cookie ended with, if the channel still
    /// remembers it.
    pub fn tx_error(&self, cookie: Cookie) -> Option<DmaError> {
        self.dev
            .chan(self.ch)
            .ok()
            .and_then(|l| l.lock().failure(cookie))
    }

    /// Abort every queued and running transaction
    /// (`dmaengine_terminate_sync`). Their callbacks do not run;
    /// their cookies report [`DmaStatus::Error`] /
    /// [`DmaError::Aborted`]. On a shared channel this would abort
    /// other holders' work, so it is refused.
    pub fn terminate_all(&self) -> Result<(), DmaError> {
        if self.shared {
            return Err(DmaError::Busy);
        }
        let lock = self.dev.chan(self.ch)?;
        let mut deferred = Deferred::default();
        {
            let mut st = lock.lock();
            self.dev.terminate(self.ch, &mut st, &mut deferred);
        }
        deferred.run();
        Ok(())
    }

    /// Suspend the running transfer (`dmaengine_pause`).
    pub fn pause(&self) -> Result<(), DmaError> {
        if self.shared {
            return Err(DmaError::Busy);
        }
        let lock = self.dev.chan(self.ch)?;
        let mut st = lock.lock();
        if st.active.is_some() {
            self.dev.provider.pause(self.ch)?;
        }
        st.paused = true;
        Ok(())
    }

    /// Resume after [`Channel::pause`] (`dmaengine_resume`), then
    /// start whatever was issued meanwhile.
    pub fn resume(&self) -> Result<(), DmaError> {
        let lock = self.dev.chan(self.ch)?;
        let mut deferred = Deferred::default();
        {
            let mut st = lock.lock();
            if !st.paused {
                return Ok(());
            }
            if st.active.is_some() {
                self.dev.provider.resume(self.ch)?;
            }
            st.paused = false;
            self.dev.kick(self.ch, &mut st, &mut deferred);
        }
        deferred.run();
        Ok(())
    }

    /// A future that resolves when `cookie` finishes: `Ok(())` on
    /// success, the transfer error, [`DmaError::Aborted`] after
    /// `terminate_all`, or [`DmaError::Gone`] if the device goes
    /// away. A cyclic cookie only resolves by abort.
    pub fn wait(&self, cookie: Cookie) -> Completion {
        Completion {
            dev: self.dev.clone(),
            ch: self.ch,
            cookie,
        }
    }

    /// Spin on [`Channel::tx_status`] until `cookie` leaves
    /// [`DmaStatus::InProgress`] or `polls` checks pass
    /// (`dma_sync_wait`). For contexts that cannot await; the
    /// completion still needs the provider's interrupt (or a
    /// polled provider) to arrive.
    pub fn wait_spin(&self, cookie: Cookie, polls: u64) -> Result<DmaStatus, DmaError> {
        for _ in 0..polls {
            let s = self.tx_status(cookie)?.status;
            if s != DmaStatus::InProgress {
                return Ok(s);
            }
            core::hint::spin_loop();
        }
        Ok(DmaStatus::InProgress)
    }
}

impl Drop for Channel {
    fn drop(&mut self) {
        let Some(lock) = self.dev.chans.get(self.ch as usize) else {
            return;
        };
        let mut deferred = Deferred::default();
        {
            let mut st = lock.lock();
            let last = match st.holder {
                Holder::Shared(n) if n > 1 => {
                    st.holder = Holder::Shared(n - 1);
                    false
                }
                Holder::Free => false,
                _ => true,
            };
            if last {
                self.dev.terminate(self.ch, &mut st, &mut deferred);
                st.holder = Holder::Free;
                st.config = None;
                st.request = None;
                if !self.dev.gone.load(core::sync::atomic::Ordering::Acquire) {
                    self.dev.provider.free_chan(self.ch);
                }
            }
        }
        deferred.run();
    }
}

/// A prepared transaction (`struct dma_async_tx_descriptor`).
/// Dropping it unsubmitted frees it.
pub struct TxDescriptor {
    dev: Arc<DmaDevice>,
    ch: u32,
    len: u64,
    cyclic: bool,
    hw: Option<engine::HwDesc>,
    callback: Option<Callback>,
}

impl core::fmt::Debug for TxDescriptor {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TxDescriptor")
            .field("device", &self.dev.info().name)
            .field("channel", &self.ch)
            .field("len", &self.len)
            .field("cyclic", &self.cyclic)
            .finish()
    }
}

impl TxDescriptor {
    /// Run `cb` when the transaction finishes (each period, for a
    /// cyclic one). The provider's interrupt runs it, so `cb` is shared memory
    /// (`narf_lib::sync::shared_arc`).
    pub fn with_callback(mut self, cb: Callback) -> Self {
        narf_memory::debug_assert_shared(&*cb);
        self.callback = Some(cb);
        self
    }

    /// Bytes the transaction moves (one lap, for cyclic).
    pub fn len(&self) -> u64 {
        self.len
    }

    /// Whether it moves no bytes (never true for a prepared one).
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Queue the transaction and assign its cookie
    /// (`dmaengine_submit`). It starts at the next
    /// `issue_pending`.
    pub fn submit(mut self) -> Result<Cookie, DmaError> {
        let lock = self.dev.chan(self.ch)?;
        let mut st = lock.lock();
        if st.holder == Holder::Free {
            return Err(DmaError::Gone);
        }
        let cookie = st.last_used.next();
        st.last_used = cookie;
        let hw = self.hw.take().ok_or(DmaError::Invalid)?;
        st.submitted.push_back(Desc {
            cookie,
            hw,
            len: self.len,
            cyclic: self.cyclic,
            callback: self.callback.take(),
        });
        Ok(cookie)
    }
}

/// Future returned by [`Channel::wait`].
pub struct Completion {
    dev: Arc<DmaDevice>,
    ch: u32,
    cookie: Cookie,
}

impl core::fmt::Debug for Completion {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Completion")
            .field("channel", &self.ch)
            .field("cookie", &self.cookie)
            .finish()
    }
}

impl Future for Completion {
    type Output = Result<(), DmaError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let lock = match self.dev.chan(self.ch) {
            Ok(l) => l,
            Err(e) => return Poll::Ready(Err(e)),
        };
        let mut st = lock.lock();
        match self.dev.status(self.ch, &st, self.cookie).status {
            DmaStatus::Complete => Poll::Ready(Ok(())),
            DmaStatus::Error => {
                Poll::Ready(Err(st.failure(self.cookie).unwrap_or(DmaError::Transfer)))
            }
            DmaStatus::InProgress | DmaStatus::Paused => {
                DmaDevice::add_waiter(&mut st, cx.waker());
                Poll::Pending
            }
        }
    }
}
