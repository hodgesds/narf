// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2000-2005 by David Brownell
// Copyright (C) 2003-2005 David Hollis <dhollis@davehollis.com>
// Copyright (C) 2003-2006 David Hollis <dhollis@davehollis.com>
// Copyright (C) 2005 Phil Chang <pchang23@sbcglobal.net>
// Linux sources for this file:
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/net/usb/usbnet.c
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/net/usb/asix_common.c
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/net/usb/asix_devices.c
// Modified 2026-12-24: rewritten in Rust for NARF; the transfers and the
// deferred work are tasks, with one transfer at a time on each endpoint.
// Linux kernel credits: see LICENSES.md#linux-kernel-credits.
// Modified 2026-12-26: requester-scoped DMA and CPU/device address separation.

//! The network interface over a [`Chip`].
//!
//! Four tasks serve an adapter. One owns the chip and with it every control
//! transfer: it carries out what the stack and `ethtool` ask for, follows the
//! link and clears halted endpoints. The others move the frames in and out,
//! and listen to the status endpoint.

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::future::poll_fn;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering};
use core::task::{Poll, Waker};
use narf_lib::tcb_arena::{TcbArc, TcbVec, TcbWeak};

use narf_drivers_net_core::publish::{self, IfName, LinkSample};
use narf_lib::sync::{shared_arc, IrqSafeSpinLock, SharedRegistryLock};
use narf_lib::waker_list::WakerList;
use narf_net::iface::{self, DeviceConfig, DeviceControl};
use narf_net::nic::{
    Diagnostic, LinkKsettings, LinkKsettingsSet, NicControl, Pause, SettingsBounds, WolInfo,
};
use narf_net::txq::{TxBackpressure, TxCharge, TxQueue, TxQueueGeometry, TxRefusal};
use narf_net::{Frame, RxMeta, TxMeta};
use narf_power::system_pm::{AsyncSystemPm, SystemPmFuture};
use narf_time::Deadline;

use super::chip::{burst, AsixError, Bus, Chip, Pipe};
use super::hw::{self, Family, Filter, Framer, Model};
use super::selftest;
use crate::device::UsbError;

const EIO: i32 = 5;
const EBUSY: i32 = 16;
const ENODEV: i32 = 19;
const EINVAL: i32 = 22;
const EDOM: i32 = 33;
const EOPNOTSUPP: i32 = 95;
const EADDRNOTAVAIL: i32 = 99;
const ETIMEDOUT: i32 = 110;

/// `ETH_HLEN`, and the tag that may follow it.
const HEADER: u32 = 14;
const VLAN: u32 = 4;
/// `TX_TIMEOUT_JIFFIES`.
const TX_TIMEOUT_NS: u64 = 5_000_000_000;
/// `THROTTLE_JIFFIES`.
const THROTTLE_MS: u64 = 125;
/// Between two looks at the PHY (`PHY_STATE_TIME`).
const LINK_MS: u64 = 1_000;
/// Transfers in a row before others get their turn.
const BUDGET: u32 = 64;
/// How long a transfer may be over without anyone hearing of it.
const BACKSTOP_MS: u64 = 250;

pub fn errno(e: AsixError) -> i32 {
    match e {
        AsixError::Usb(_) | AsixError::Short => EIO,
        AsixError::Timeout => ETIMEDOUT,
        AsixError::NoPhy | AsixError::Gone => ENODEV,
        AsixError::Invalid => EINVAL,
        AsixError::Unsupported => EOPNOTSUPP,
    }
}

// ── waiting ───────────────────────────────────────────────────────────

/// The tasks to wake when something changes.
#[derive(Debug)]
struct Wakers(WakerList);

impl Wakers {
    const fn new() -> Self {
        Self(WakerList::new())
    }
    fn add(&self, waker: &Waker) {
        self.0.add(waker);
    }
    /// Wake them all. Call after the change is there to be seen.
    fn wake(&self) {
        self.0.wake_all();
    }
    /// Wait until `ready` has something; `None` at the time `until`.
    async fn wait<T>(
        &self,
        until: Option<Deadline>,
        mut ready: impl FnMut() -> Option<T>,
    ) -> Option<T> {
        let mut nap = until.map(narf_time::sleep_until);
        poll_fn(|cx| {
            if let Some(found) = ready() {
                return Poll::Ready(Some(found));
            }
            self.add(cx.waker());
            // It may have come before the registration.
            if let Some(found) = ready() {
                return Poll::Ready(Some(found));
            }
            match &mut nap {
                Some(nap) => core::future::Future::poll(Pin::new(nap), cx).map(|()| None),
                None => Poll::Pending,
            }
        })
        .await
    }
}

// ── what is asked of the control task ─────────────────────────────────

/// An `ethtool` operation, or the machine going to sleep and waking.
#[derive(Clone, Debug)]
pub enum Ask {
    Settings,
    SetSettings(LinkKsettingsSet),
    Restart,
    Pause,
    SetPause(Pause),
    Monitor,
    SetMonitor(u8),
    ReadEeprom(u32, u32),
    WriteEeprom(u32, Vec<u8>),
    SelfTest,
    Suspend,
    Resume,
}

#[derive(Clone, Debug)]
pub enum Answer {
    Done,
    Settings(LinkKsettings),
    Pause(Pause),
    Monitor(u8),
    Bytes(Vec<u8>),
    Tests(Vec<Diagnostic>),
}

#[derive(Debug)]
struct Request {
    ask: Ask,
    answer: IrqSafeSpinLock<Option<Result<Answer, i32>>>,
    answered: Wakers,
}

impl Request {
    fn finish(&self, answer: Result<Answer, i32>) {
        self.answer.lock().get_or_insert(answer);
        self.answered.wake();
    }
    fn take(&self) -> Option<Result<Answer, i32>> {
        self.answer.lock().clone()
    }
}

/// What the interface is to be like. The control task makes it so.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Wanted {
    up: bool,
    mac: [u8; 6],
    mtu: u32,
    filter: Filter,
}

// ── the port ──────────────────────────────────────────────────────────

/// Where an adapter is plugged in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Place {
    pub controller: u8,
    pub slot: u8,
    /// The hub's slot and its port, behind a hub.
    pub hub: Option<(u8, u8)>,
}

/// Counts of what went wrong, for tests and the curious.
#[derive(Debug, Default)]
pub struct Troubles {
    /// Endpoints that halted and were cleared.
    pub halts: AtomicU64,
    /// Transfers with frames that made no sense.
    pub bad_transfers: AtomicU64,
    /// Pauses in the receiving because too much of it failed.
    pub pauses: AtomicU64,
    /// Transmit timeouts.
    pub timeouts: AtomicU64,
}

/// A bound adapter.
#[derive(Debug)]
pub struct Port {
    bus: Arc<dyn Bus>,
    pub model: Model,
    cookie: u64,
    pub place: Option<Place>,
    /// The station address the device came with.
    permanent: [u8; 6],
    ifname: IfName,
    wanted: IrqSafeSpinLock<Wanted>,
    /// Asked for from the control path, in its own domain.
    requests: SharedRegistryLock<VecDeque<Arc<Request>>>,
    /// There is something for the control task.
    control: Wakers,
    /// Something changed that decides whether transfers run.
    state: Wakers,
    /// The same for the task that sends, and frames for it.
    sending: Wakers,

    /// `EVENT_DEV_OPEN`.
    open: AtomicBool,
    carrier: AtomicBool,
    /// `EVENT_DEV_ASLEEP`.
    asleep: AtomicBool,
    removed: AtomicBool,
    /// Endpoints that halted (`EVENT_RX_HALT`, `EVENT_TX_HALT`,
    /// `EVENT_STS_SPLIT`), by [`bit`].
    halted: AtomicU8,
    /// Endpoints with a transfer on them.
    busy: AtomicU8,
    /// Give up what is being sent.
    abort_tx: AtomicBool,
    /// When a frame was last queued (`txq->trans_start`).
    queued_at: AtomicU64,
    mtu: AtomicU32,
    speed: AtomicU32,
    msglevel: AtomicU32,
    /// The status endpoint's last word: 0 none, 1 down, 2 up.
    told: AtomicU8,

    /// The frames to be sent, the first of them maybe on its way.
    /// Filled by the network stack in its domain, sent by the port's task.
    frames: SharedRegistryLock<VecDeque<Frame>>,
    txq: TcbArc<TxQueue>,
    pub selftest: selftest::Listener,
    pub troubles: Troubles,
}

/// Every bound adapter. Cookies are never used twice.
static PORTS: IrqSafeSpinLock<TcbVec<TcbArc<Port>>> = IrqSafeSpinLock::new(TcbVec::new());
static NEXT_COOKIE: AtomicU64 = AtomicU64::new(0);

pub fn ports() -> Vec<TcbArc<Port>> {
    PORTS.lock().iter().cloned().collect()
}

fn by_cookie(cookie: u64) -> Option<TcbArc<Port>> {
    PORTS.lock().iter().find(|p| p.cookie == cookie).cloned()
}

const fn bit(pipe: Pipe) -> u8 {
    match pipe {
        Pipe::In => 1,
        Pipe::Out => 2,
        Pipe::Status => 4,
    }
}

/// A pipe that is not still.
#[derive(Debug)]
struct Claim<'a> {
    port: &'a Port,
    pipe: Pipe,
}

impl Drop for Claim<'_> {
    fn drop(&mut self) {
        let bits = !bit(self.pipe);
        self.port.busy.fetch_and(bits, Ordering::AcqRel);
        self.port.state.wake();
    }
}

/// How a transfer ended that did not succeed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ended {
    /// It was taken back.
    Stopped,
    Failed(UsbError),
}

impl Port {
    pub fn name(&self) -> &'static str {
        self.ifname.get()
    }
    pub fn link_up(&self) -> bool {
        self.carrier.load(Ordering::Acquire)
    }
    pub fn station_address(&self) -> [u8; 6] {
        self.wanted.lock().mac
    }
    pub fn mtu(&self) -> u32 {
        self.mtu.load(Ordering::Relaxed)
    }
    pub fn is_open(&self) -> bool {
        self.open.load(Ordering::Acquire)
    }
    pub fn is_removed(&self) -> bool {
        self.removed.load(Ordering::Acquire)
    }
    fn gone(&self) -> Option<()> {
        self.is_removed().then_some(())
    }

    /// Have every task look at the state again.
    fn changed(&self) {
        self.state.wake();
        self.sending.wake();
    }
    fn wakers(&self, pipe: Pipe) -> &Wakers {
        match pipe {
            Pipe::Out => &self.sending,
            _ => &self.state,
        }
    }

    /// Whether there may be transfers of `pipe`.
    fn running(&self, pipe: Pipe) -> bool {
        self.is_open()
            && !self.is_removed()
            && !self.asleep.load(Ordering::Acquire)
            && self.halted.load(Ordering::Acquire) & bit(pipe) == 0
            // "kill URBs for reading packets to save bus bandwidth"
            && (pipe != Pipe::In || self.link_up())
    }
    /// Whether the transfer of `pipe` is to be given up.
    fn stopping(&self, pipe: Pipe) -> bool {
        !self.running(pipe) || pipe == Pipe::Out && self.abort_tx.load(Ordering::Acquire)
    }

    // ── transfers ─────────────────────────────────────────────────────

    /// Wait until transfers of `pipe` are to run. `false`: never again.
    async fn wait_running(&self, pipe: Pipe) -> bool {
        self.wakers(pipe)
            .wait(None, || {
                if self.is_removed() {
                    return Some(false);
                }
                self.running(pipe).then_some(true)
            })
            .await
            .unwrap_or(false)
    }

    /// Claim `pipe` for a transfer and what comes after it.
    fn claim(&self, pipe: Pipe) -> Claim<'_> {
        self.busy.fetch_or(bit(pipe), Ordering::AcqRel);
        Claim { port: self, pipe }
    }

    /// Run a transfer of a claimed pipe. One that has to stop is taken back.
    async fn transfer(
        &self,
        pipe: Pipe,
        data: &[u8],
        into: &mut [u8],
    ) -> core::result::Result<usize, Ended> {
        // After the claim, so whoever waits for the pipe to be still either
        // sees the claim or this sees why it must be.
        if self.stopping(pipe) {
            return Err(Ended::Stopped);
        }
        // One that could not be taken back is in the way.
        self.bus.stop(pipe).await.map_err(Ended::Failed)?;
        let length = into.len();
        self.bus.begin(pipe, data, length).map_err(Ended::Failed)?;
        let r = self.wait_transfer(pipe, into).await;
        if r.is_err() {
            if let Err(e) = self.bus.stop(pipe).await {
                self.say(format_args!("can't stop the transfer of {pipe:?}: {e:?}"));
            }
        }
        r
    }

    async fn wait_transfer(
        &self,
        pipe: Pipe,
        into: &mut [u8],
    ) -> core::result::Result<usize, Ended> {
        let mut nap: Option<(u64, narf_time::SleepUntil)> = None;
        let r = poll_fn(|cx| {
            // Registered first: what comes after the look wakes us.
            self.bus.watch(pipe, cx.waker());
            self.wakers(pipe).add(cx.waker());
            match self.bus.poll(pipe, into) {
                Ok(Some(n)) => return Poll::Ready(Ok(n)),
                Ok(None) => {}
                Err(e) => return Poll::Ready(Err(Ended::Failed(e))),
            }
            if self.stopping(pipe) {
                return Poll::Ready(Err(Ended::Stopped));
            }
            loop {
                let every = match self.bus.heard(pipe) {
                    true => BACKSTOP_MS,
                    false => 1,
                };
                if nap.as_ref().is_none_or(|(was, _)| *was != every) {
                    nap = Some((every, narf_time::sleep_ms(every)));
                }
                if let Some((_, nap)) = &mut nap {
                    if core::future::Future::poll(Pin::new(nap), cx).is_pending() {
                        return Poll::Pending;
                    }
                }
                nap = None;
                match self.bus.poll(pipe, into) {
                    Ok(Some(n)) => return Poll::Ready(Ok(n)),
                    Ok(None) => {}
                    Err(e) => return Poll::Ready(Err(Ended::Failed(e))),
                }
            }
        })
        .await;
        self.bus.unwatch(pipe);
        r
    }

    /// What a failed transfer calls for (`rx_complete`, `tx_complete`,
    /// `intr_complete`).
    async fn recover(&self, pipe: Pipe, e: UsbError) {
        if matches!(e, UsbError::StaleSlot) {
            // The device is gone; the hub will say so soon.
            self.nap(1_000).await;
            return;
        }
        if matches!(e, UsbError::Stall) || self.bus.halted(pipe) {
            // `EVENT_RX_HALT`, `EVENT_TX_HALT`.
            self.halted.fetch_or(bit(pipe), Ordering::AcqRel);
            self.control.wake();
            return;
        }
        if !matches!(e, UsbError::Babble) {
            self.nap(THROTTLE_MS).await;
        }
    }

    /// Sleep, unless the adapter goes away.
    async fn nap(&self, ms: u64) {
        let until = Some(Deadline::after_ms(ms));
        let _ = self.state.wait(until, || self.gone()).await;
    }

    // ── transmit ──────────────────────────────────────────────────────

    /// `TX_QLEN`.
    fn queue_len(&self) -> usize {
        // MAX_QUEUE_MEMORY / hard_mtu
        let frame = self.mtu.load(Ordering::Relaxed) + HEADER;
        (self.bus.queue_bytes() / frame as usize).clamp(4, usize::from(self.most_frames()))
    }
    fn most_frames(&self) -> u16 {
        // One descriptor of a ring stays empty.
        (self.txq.geometry().ring_len - 1) as u16
    }

    /// `usbnet_start_xmit`.
    // The frame goes back by value, as Linux leaves the sk_buff with the
    // qdisc.
    #[allow(clippy::result_large_err)]
    fn queue(&self, frame: Frame, wait: bool) -> Result<(), (TxRefusal, Option<Frame>)> {
        let len = frame.payload().len();
        let most = self.mtu.load(Ordering::Relaxed) + HEADER + VLAN;
        // Without a link the queue is `noop_qdisc`.
        let up = self.is_open() && self.link_up() && !self.is_removed();
        if !up || len == 0 || len > most as usize {
            return Err((TxRefusal::Dropped, None));
        }
        let room = self.queue_len();
        let first = {
            let mut frames = self.frames.lock();
            if frames.len() >= room {
                drop(frames);
                self.txq.refused();
                // The transfer that makes room may just have ended.
                self.wake_queue();
                return Err((TxRefusal::Busy, wait.then_some(frame)));
            }
            frames.push_back(frame);
            frames.len() == 1
        };
        self.queued_at
            .store(narf_time::monotonic_ns(), Ordering::Relaxed);
        self.txq.sent(len as u32, || {
            room.saturating_sub(self.frames.lock().len()) as u32
        });
        // With more in the queue, the task is on its way through it.
        if first {
            self.sending.wake();
        }
        Ok(())
    }

    /// Let the stack go on if there is room.
    fn wake_queue(&self) {
        if self.is_open() && self.frames.lock().len() < self.queue_len() {
            self.txq.wake();
        }
    }

    /// Drop what waits to be sent.
    fn drop_frames(&self) {
        let dropped = core::mem::take(&mut *self.frames.lock());
        if !dropped.is_empty() {
            iface::note_tx_dropped(self.name(), dropped.len() as u64);
        }
        self.txq.reset();
    }
    fn fail_frames(&self) {
        let failed = core::mem::take(&mut *self.frames.lock());
        iface::note_tx_errors(self.name(), failed.len() as u64);
        self.txq.reset();
        self.txq.run_wakeups();
    }

    /// A copy of `bytes`, as a frame.
    fn copy(bytes: &[u8]) -> Result<Frame, TxRefusal> {
        let buf = narf_io::alloc_staging(bytes.len().max(1), narf_lib::id::DomainId::DRIVER_0)
            .map_err(|_| TxRefusal::Dropped)?;
        let mut frame = Frame::new(buf, bytes.len() as u32);
        frame.payload_mut().copy_from_slice(bytes);
        Ok(frame)
    }

    // ── what is wanted ────────────────────────────────────────────────

    fn want(&self, change: impl FnOnce(&mut Wanted)) {
        change(&mut self.wanted.lock());
        self.control.wake();
    }

    fn request(&self, ask: Ask) -> Arc<Request> {
        let request = shared_arc(Request {
            ask,
            answer: IrqSafeSpinLock::new(None),
            answered: Wakers::new(),
        });
        self.requests.lock().push_back(request.clone());
        // `forget` answers what it finds; this may come after.
        if self.is_removed() {
            request.finish(Err(ENODEV));
        }
        self.control.wake();
        request
    }

    /// Have the control task do something and wait for it.
    async fn ask(&self, ask: Ask) -> Result<Answer, i32> {
        let request = self.request(ask);
        request
            .answered
            .wait(None, || request.take())
            .await
            .unwrap_or(Err(ETIMEDOUT))
    }

    /// The same from outside a task.
    fn ask_now(&self, ask: Ask, ms: u64) -> Result<Answer, i32> {
        let request = self.request(ask);
        let answered = || request.answer.lock().is_some();
        narf_scheduler::responsive_spin_until(answered, Deadline::after_ms(ms));
        request.take().unwrap_or(Err(ETIMEDOUT))
    }

    /// Take the port off the network. The tasks end by themselves.
    pub fn forget(&self) {
        if self.removed.swap(true, Ordering::AcqRel) {
            return;
        }
        let name = self.name();
        narf_power::system_pm::unregister_async_system_pm(name);
        iface::unregister(name);
        PORTS.lock().retain(|p| p.cookie != self.cookie);
        let left = core::mem::take(&mut *self.requests.lock());
        for request in left {
            request.finish(Err(ENODEV));
        }
        self.drop_frames();
        self.changed();
        self.control.wake();
    }

    fn say(&self, what: core::fmt::Arguments<'_>) {
        narf_console::write_str(&alloc::format!("  asix: {}: {what}\n", self.name()));
    }
}

// ── tasks ─────────────────────────────────────────────────────────────

/// `pkt_cnt` and `pkt_err`: receiving pauses when most of it fails.
#[derive(Debug, Default)]
struct ErrorRate {
    transfers: u32,
    errors: u32,
}

impl ErrorRate {
    /// Whether it is time for a pause.
    fn count(&mut self, failed: bool) -> bool {
        self.transfers += 1;
        if self.transfers > 30 {
            *self = Self::default();
            return false;
        }
        self.errors += u32::from(failed);
        self.errors > 20
    }
}

/// Hand a frame to the stack (`usbnet_skb_return`).
fn deliver(port: &Port, batch: &mut iface::RxBatch<'_>, frame: &mut [u8], errors: &mut u64) {
    if frame.len() < HEADER as usize {
        *errors += 1;
        return;
    }
    port.selftest.hear(frame);
    batch.receive_meta(frame, &RxMeta::default(), Some(0));
}

/// The frames that come in.
async fn receive(port: TcbArc<Port>) {
    let mut handle = iface::RxHandle::new(port.name());
    let mut framer = Framer::default();
    let mut rate = ErrorRate::default();
    let mut into: Vec<u8> = Vec::new();
    let mut in_a_row = 0;
    while port.wait_running(Pipe::In).await {
        let mtu = port.mtu.load(Ordering::Relaxed);
        let jumbo = port.model.family == Family::Ax88178;
        let size = if jumbo { burst(mtu).0 } else { 2048 };
        if into.len() != size {
            into = vec![0; size];
        }
        let claim = port.claim(Pipe::In);
        let r = port.transfer(Pipe::In, &[], &mut into).await;
        let failed = match r {
            Ok(n) => {
                let mut errors = 0;
                let bad = {
                    let mut batch = handle.batch();
                    if port.model.family == Family::Ax88172 {
                        if n != 0 {
                            deliver(&port, &mut batch, &mut into[..n], &mut errors);
                        }
                        false
                    } else {
                        let most = (mtu + HEADER + VLAN) as usize;
                        framer
                            .feed(&into[..n], most, jumbo, |frame| {
                                deliver(&port, &mut batch, frame, &mut errors);
                            })
                            .is_err()
                    }
                };
                if bad {
                    port.troubles.bad_transfers.fetch_add(1, Ordering::Relaxed);
                    errors += 1;
                }
                if errors != 0 {
                    iface::note_rx_errors(port.name(), errors);
                }
                // Another task may run before the next transfer ends, so
                // what this CPU coalesced goes up first.
                narf_net::tcp_stack::gro_flush();
                None
            }
            Err(Ended::Stopped) => {
                framer.reset();
                rate = ErrorRate::default();
                continue;
            }
            Err(Ended::Failed(e)) => {
                framer.reset();
                iface::note_rx_errors(port.name(), 1);
                if matches!(e, UsbError::Babble) {
                    iface::note_rx_overrun(port.name(), 1);
                }
                Some(e)
            }
        };
        drop(claim);
        if let Some(e) = failed {
            port.recover(Pipe::In, e).await;
        }
        if rate.count(failed.is_some()) {
            // `EVENT_RX_KILL`, until `usbnet_bh` has run.
            port.troubles.pauses.fetch_add(1, Ordering::Relaxed);
            rate = ErrorRate::default();
            port.nap(THROTTLE_MS).await;
        }
        in_a_row += 1;
        if in_a_row >= BUDGET {
            in_a_row = 0;
            narf_scheduler::yield_now().await;
        }
    }
}

/// The frames that go out.
async fn transmit(port: TcbArc<Port>) {
    let max_packet = port.bus.max_packet();
    let mut in_a_row = 0;
    while port.wait_running(Pipe::Out).await {
        if port.abort_tx.swap(false, Ordering::AcqRel) {
            // `usbnet_tx_timeout` takes back all there is.
            port.fail_frames();
            continue;
        }
        // The frame stays in the queue until it is sent, as it counts for
        // the room there is. Its bytes are copied out for the framing.
        let next = port
            .sending
            .wait(None, || {
                if port.stopping(Pipe::Out) {
                    return Some(None);
                }
                if port.frames.lock().is_empty() {
                    return None;
                }
                let claim = port.claim(Pipe::Out);
                let frames = port.frames.lock();
                let frame = frames.front()?.payload();
                let bytes = if port.model.family == Family::Ax88172 {
                    hw::bare(frame, max_packet)
                } else {
                    hw::wrap(frame, max_packet)
                };
                Some(Some((claim, bytes, frame.len())))
            })
            .await
            .flatten();
        let Some((claim, bytes, len)) = next else {
            continue;
        };
        let failed = match port.transfer(Pipe::Out, &bytes, &mut []).await {
            Ok(_) => None,
            // It is sent anew if the adapter was only asleep.
            Err(Ended::Stopped) => continue,
            Err(Ended::Failed(e)) => {
                iface::note_tx_errors(port.name(), 1);
                Some(e)
            }
        };
        let (sent, free) = {
            let mut frames = port.frames.lock();
            let sent = frames.pop_front();
            (sent, port.queue_len().saturating_sub(frames.len()))
        };
        drop(sent);
        port.txq.completed(1, len as u64, free as u32);
        drop(claim);
        if let Some(e) = failed {
            port.recover(Pipe::Out, e).await;
        }
        port.wake_queue();
        port.txq.run_wakeups();
        in_a_row += 1;
        if in_a_row >= BUDGET {
            in_a_row = 0;
            narf_scheduler::yield_now().await;
        }
    }
}

/// What the status endpoint says of the link (`asix_status`).
async fn listen(port: TcbArc<Port>) {
    let mut into = [0u8; 8];
    while port.wait_running(Pipe::Status).await {
        let claim = port.claim(Pipe::Status);
        let r = port.transfer(Pipe::Status, &[], &mut into).await;
        drop(claim);
        match r {
            Ok(n) if n >= into.len() => {
                let told = 1 + (into[2] & 1);
                let was = port.told.swap(told, Ordering::AcqRel);
                if was != told || port.link_up() != (told == 2) {
                    port.control.wake();
                }
            }
            Ok(_) | Err(Ended::Stopped) => {}
            Err(Ended::Failed(e)) => port.recover(Pipe::Status, e).await,
        }
    }
}

/// The task that owns the chip.
struct Controller {
    port: TcbArc<Port>,
    chip: Chip,
    /// What the chip was set to.
    now: Wanted,
    /// When to try and open it again, if it did not come up.
    again: Option<Deadline>,
}

impl Controller {
    /// `open` and the state the transfers go by, then tell the tasks.
    fn set_open(&self, open: bool) {
        self.port.open.store(open, Ordering::Release);
        self.port.changed();
    }

    /// Wait until no endpoint has a transfer.
    async fn wait_still(&self) {
        let still = || (self.port.busy.load(Ordering::Acquire) == 0).then_some(());
        let until = Some(Deadline::after_ms(5_000));
        let _ = self.port.state.wait(until, still).await;
    }

    fn publish(&self, link: LinkSample) {
        let port = &self.port;
        let was = port.carrier.swap(link.carrier, Ordering::AcqRel);
        let speed = link.speed_mbps.unwrap_or(0);
        let same = port.speed.swap(speed, Ordering::Relaxed) == speed;
        if was != link.carrier || !same {
            publish::publish_link(port.name(), link);
            port.changed();
        }
    }

    /// `usbnet_open`.
    async fn open(&mut self) {
        let port = self.port.clone();
        // The status endpoint speaks up again once it is listened to.
        port.told.store(0, Ordering::Release);
        port.abort_tx.store(false, Ordering::Release);
        if let Err(e) = self.chip.open().await {
            // Linux tells whoever wants it up. Here that has moved on.
            if self.again.is_none() && e != AsixError::Gone {
                port.say(format_args!("did not come up, trying again: {e:?}"));
            }
            self.again = Some(Deadline::after_ms(LINK_MS));
            return;
        }
        self.again = None;
        self.now.up = true;
        port.txq.reset();
        self.set_open(true);
        port.txq.run_wakeups();
    }

    /// `usbnet_stop`.
    async fn stop(&mut self) {
        self.now.up = false;
        self.again = None;
        self.set_open(false);
        self.wait_still().await;
        if let Err(e) = self.chip.close().await {
            if e != AsixError::Gone {
                self.port.say(format_args!("did not go down: {e:?}"));
            }
        }
        self.port.drop_frames();
        self.publish(LinkSample::DOWN);
    }

    /// Whether the chip is not what is wanted, and it is time to do something
    /// about it.
    fn behind(&self) -> bool {
        let wanted = self.port.wanted.lock();
        let now = &self.now;
        // One that did not come up waits a little.
        let waits = wanted.up && self.again.is_some_and(|at| !at.expired());
        wanted.up != (now.up || waits)
            || (wanted.mac, wanted.mtu) != (now.mac, now.mtu)
            || wanted.filter != now.filter
    }

    /// Make the chip what is wanted. Whether there was something to do.
    async fn catch_up(&mut self) -> bool {
        if !self.behind() {
            return false;
        }
        let wanted = self.port.wanted.lock().clone();
        if wanted.mac != self.now.mac {
            let r = self.chip.set_mac(wanted.mac).await;
            self.complain("set the address", r);
        }
        if wanted.filter != self.now.filter {
            let r = self.chip.set_filter(wanted.filter.clone()).await;
            self.complain("set the filter", r);
        }
        if wanted.mtu != self.now.mtu {
            let r = self.chip.set_mtu(wanted.mtu).await;
            self.complain("set the frame size", r);
        }
        let up = wanted.up;
        self.now = Wanted {
            up: self.now.up,
            ..wanted
        };
        if !up {
            self.again = None;
        }
        if up != self.now.up {
            if up {
                self.open().await;
            } else {
                self.stop().await;
            }
        }
        true
    }

    fn complain(&self, what: &str, r: Result<(), AsixError>) {
        match r {
            Ok(()) | Err(AsixError::Gone) => {}
            Err(e) => self.port.say(format_args!("could not {what}: {e:?}")),
        }
    }

    /// `usbnet_deferred_kevent`: clear what has halted.
    async fn clear_halts(&self) -> bool {
        let port = &self.port;
        let halted = port.halted.load(Ordering::Acquire);
        if halted == 0 {
            return false;
        }
        for pipe in [Pipe::In, Pipe::Out, Pipe::Status] {
            if halted & bit(pipe) == 0 {
                continue;
            }
            let r = port.bus.clear_halt(pipe).await;
            if let Err(e) = r {
                if !matches!(e, UsbError::StaleSlot) {
                    port.say(format_args!("can't clear the halt of {pipe:?}: {e:?}"));
                }
                // Not in a hurry to have it fail again.
                port.nap(THROTTLE_MS).await;
            }
            port.troubles.halts.fetch_add(1, Ordering::Relaxed);
            port.halted.fetch_and(!bit(pipe), Ordering::AcqRel);
            port.changed();
        }
        true
    }

    async fn carry_out(&mut self, ask: &Ask) -> Result<Answer, i32> {
        let chip = &mut self.chip;
        let done = |()| Answer::Done;
        match ask {
            Ask::Settings => chip.settings().await.map(Answer::Settings),
            Ask::SetSettings(ks) => chip.set_settings(ks).await.map(done),
            Ask::Restart => chip.restart_link().await.map(done),
            Ask::Pause => chip.pause().map(Answer::Pause),
            Ask::SetPause(p) => chip.set_pause(*p).await.map(done),
            Ask::Monitor => chip.read_monitor().await.map(Answer::Monitor),
            Ask::SetMonitor(bits) => chip.set_monitor(*bits).await.map(done),
            Ask::ReadEeprom(offset, len) => chip
                .regs
                .read_eeprom(*offset, *len)
                .await
                .map(Answer::Bytes),
            Ask::WriteEeprom(offset, data) => chip.regs.write_eeprom(*offset, data).await.map(done),
            Ask::SelfTest => {
                let passed = selftest::run(&self.port, chip).await;
                Ok(Answer::Tests(selftest::results(passed)))
            }
            Ask::Suspend => {
                self.port.asleep.store(true, Ordering::Release);
                self.port.changed();
                self.wait_still().await;
                let r = self.chip.suspend().await;
                self.publish(LinkSample::DOWN);
                if r.is_err() {
                    // The system stays awake, and doesn't resume this one.
                    let _ = self.wake_up().await;
                }
                r.map(done)
            }
            Ask::Resume => self.wake_up().await.map(done),
        }
        .map_err(errno)
    }

    async fn wake_up(&mut self) -> Result<(), AsixError> {
        let r = self.chip.resume().await;
        self.port.told.store(0, Ordering::Release);
        self.port.asleep.store(false, Ordering::Release);
        self.port.changed();
        r
    }

    /// Follow the link. `told`: what the status endpoint says, if it does.
    async fn follow_link(&mut self, told: Option<bool>) {
        match self.chip.check_link(told).await {
            Ok(link) => self.publish(link),
            Err(AsixError::Gone) => {}
            // `phy_error`: down until it answers again.
            Err(_) => self.publish(LinkSample::DOWN),
        }
    }

    fn next_request(&self) -> Option<Arc<Request>> {
        self.port.requests.lock().pop_front()
    }

    /// What the status endpoint said that is news.
    fn news(&self) -> Option<bool> {
        let port = &self.port;
        let link = match port.told.load(Ordering::Acquire) {
            0 => return None,
            told => told == 2,
        };
        let quiet = !port.is_open() || port.asleep.load(Ordering::Acquire);
        (!quiet && link != port.link_up()).then_some(link)
    }

    async fn run(mut self) {
        let port = self.port.clone();
        let mut due = Deadline::after_ms(0);
        let mut failed_news = None;
        while !port.is_removed() {
            if let Some(request) = self.next_request() {
                let answer = self.carry_out(&request.ask).await;
                request.finish(answer);
                continue;
            }
            if port.asleep.load(Ordering::Acquire) {
                let awake = || {
                    let any = !port.requests.lock().is_empty() || port.is_removed();
                    any.then_some(())
                };
                let _ = port.control.wait(None, awake).await;
                continue;
            }
            if self.catch_up().await {
                // The link is looked at as soon as the interface is up.
                due = Deadline::after_ms(0);
                continue;
            }
            if self.clear_halts().await {
                continue;
            }
            let news = self.news();
            if news.is_some() && news != failed_news {
                self.follow_link(news).await;
                // The chip may not agree; it is asked again when there is
                // other news, or in a second.
                failed_news = self.news();
                continue;
            }
            if due.expired() {
                due = Deadline::after_ms(LINK_MS);
                failed_news = None;
                if self.chip.polled() {
                    self.follow_link(None).await;
                }
                continue;
            }
            let something = || {
                let news = self.news();
                let any = port.is_removed()
                    || !port.requests.lock().is_empty()
                    || port.halted.load(Ordering::Acquire) != 0
                    || news.is_some() && news != failed_news
                    || self.behind();
                any.then_some(())
            };
            let _ = port.control.wait(Some(due), something).await;
        }
    }
}

// ── interfaces ────────────────────────────────────────────────────────

impl TxBackpressure for Port {
    fn tx_queue_count(&self) -> u16 {
        1
    }
    fn tx_queue(&self, q: u16) -> Option<TcbArc<TxQueue>> {
        (q == 0).then(|| self.txq.clone())
    }
    fn tx_select_queue(&self, _: &[u8]) -> u16 {
        0
    }
    fn tx_link_speed_mbps(&self) -> u32 {
        self.speed.load(Ordering::Relaxed)
    }
    fn try_xmit(&self, q: u16, frame: Frame, meta: TxMeta) -> Result<(), TxRefusal> {
        self.try_xmit_requeue(q, frame, meta).map_err(|(e, _)| e)
    }
    fn try_xmit_requeue(
        &self,
        _: u16,
        frame: Frame,
        _: TxMeta,
    ) -> Result<(), (TxRefusal, Option<Frame>)> {
        self.queue(frame, true)
    }
    fn try_xmit_copy(
        &self,
        q: u16,
        bytes: &[u8],
        meta: TxMeta,
        charge: Option<TxCharge>,
    ) -> Result<(), TxRefusal> {
        if self.txq.is_stopped() && self.is_open() {
            self.txq.refused();
            self.wake_queue();
            return Err(TxRefusal::Busy);
        }
        let mut frame = Self::copy(bytes)?;
        if let Some(charge) = charge {
            frame.set_tx_charge(charge);
        }
        self.try_xmit(q, frame, meta)
    }
}

fn send_copy(cookie: u64, frame: &[u8], _: TxMeta) -> Result<(), ()> {
    let port = by_cookie(cookie).ok_or(())?;
    port.send(frame).map_err(|_| ())
}

impl Port {
    /// Send a copy of `bytes`.
    pub fn send(&self, bytes: &[u8]) -> Result<(), TxRefusal> {
        let frame = Self::copy(bytes)?;
        self.queue(frame, false).map_err(|(e, _)| e)
    }
}

impl narf_net::watchdog::NetdevWatchdog for Port {
    fn tx_timed_out(&self, _now_cycles: u64) -> bool {
        let since = self.queued_at.load(Ordering::Relaxed);
        self.is_open()
            && self.link_up()
            && self.txq.is_stopped()
            && narf_time::monotonic_ns().saturating_sub(since) >= TX_TIMEOUT_NS
    }
    /// `usbnet_tx_timeout`.
    fn tx_timeout(&self) {
        self.troubles.timeouts.fetch_add(1, Ordering::Relaxed);
        self.abort_tx.store(true, Ordering::Release);
        self.sending.wake();
    }
}

impl AsyncSystemPm for Port {
    fn prepare_suspend(&self) -> SystemPmFuture<'_> {
        alloc::boxed::Box::pin(async move {
            // An adapter that doesn't answer doesn't keep the machine awake.
            let _ = self.ask(Ask::Suspend).await;
            Ok(())
        })
    }
    fn resume_from_suspend(&self) -> SystemPmFuture<'_> {
        alloc::boxed::Box::pin(async move {
            let _ = self.ask(Ask::Resume).await;
            Ok(())
        })
    }
}

/// Arena-backed `AsyncSystemPm` handle for a port; the port object itself
/// stays driver-private.
struct PortSystemPm(TcbArc<Port>);

impl AsyncSystemPm for PortSystemPm {
    fn prepare_suspend(&self) -> SystemPmFuture<'_> {
        self.0.prepare_suspend()
    }
    fn resume_from_suspend(&self) -> SystemPmFuture<'_> {
        self.0.resume_from_suspend()
    }
}

impl DeviceControl for Port {
    fn configure(&self, config: &DeviceConfig) -> Result<(), i32> {
        let old = self.wanted.lock().clone();
        let mut new = old.clone();
        if config.mac != old.mac {
            // `eth_prepare_mac_addr_change`.
            if old.up {
                return Err(EBUSY);
            }
            if config.mac[0] & 1 != 0 || config.mac == [0; 6] {
                return Err(EADDRNOTAVAIL);
            }
            new.mac = config.mac;
        }
        if config.mtu != old.mtu {
            new.mtu = self.check_mtu(config.mtu)?;
        }
        // There is one station address. A second one is found among
        // everything (`__dev_set_rx_mode`).
        let (unicast, multicast): (Vec<_>, Vec<_>) =
            config.addresses.iter().partition(|a| a.unicast);
        new.filter = Filter {
            promiscuous: config.promiscuous || !unicast.is_empty(),
            all_multicast: config.all_multicast,
            multicast: multicast.iter().map(|a| a.addr).collect(),
        };
        self.want(|w| {
            w.mac = new.mac;
            w.mtu = new.mtu;
            w.filter = new.filter;
        });
        self.mtu.store(new.mtu, Ordering::Release);
        // The size of a received transfer follows it.
        self.state.wake();
        Ok(())
    }
    fn nic(&self) -> Option<&dyn NicControl> {
        Some(self)
    }
}

impl Port {
    /// `usbnet_change_mtu` and `ax88178_change_mtu`: "no second zero-length
    /// packet read wanted after mtu-sized packets".
    fn check_mtu(&self, mtu: u32) -> Result<u32, i32> {
        let (most, tail) = match self.model.family {
            // What fits in the largest transfer.
            Family::Ax88178 => (hw::MAX_MTU_178, 4),
            _ => (1500, 0),
        };
        if mtu > most {
            return Err(EINVAL);
        }
        if (mtu + HEADER + tail) % self.bus.max_packet().max(1) as u32 == 0 {
            return Err(EDOM);
        }
        Ok(mtu)
    }
}

/// The time a few requests to the device may take.
const SOON_MS: u64 = 5_000;

/// `WAKE_PHY` and `WAKE_MAGIC`.
const WAKE_PHY: u32 = 1 << 0;
const WAKE_MAGIC: u32 = 1 << 5;

impl NicControl for Port {
    fn channels_supported(&self) -> bool {
        false
    }
    /// `netif_device_detach` in `usbnet_suspend`.
    fn device_present(&self) -> bool {
        !self.asleep.load(Ordering::Acquire) && !self.is_removed()
    }
    fn rss_supported(&self) -> bool {
        false
    }
    fn msglevel(&self) -> Result<u32, i32> {
        Ok(self.msglevel.load(Ordering::Relaxed))
    }
    fn set_msglevel(&self, level: u32) -> Result<(), i32> {
        self.msglevel.store(level, Ordering::Relaxed);
        Ok(())
    }
    fn permanent_mac(&self) -> Result<[u8; 6], i32> {
        Ok(self.permanent)
    }
    fn bounds(&self) -> SettingsBounds {
        SettingsBounds {
            wake_modes: WAKE_PHY | WAKE_MAGIC,
            other_channels: None,
            ..SettingsBounds::igc(1, false)
        }
    }
    fn link_ksettings(&self) -> Result<LinkKsettings, i32> {
        match self.ask_now(Ask::Settings, SOON_MS)? {
            Answer::Settings(s) => Ok(s),
            _ => Err(EIO),
        }
    }
    fn set_link_ksettings(&self, ks: &LinkKsettingsSet) -> Result<(), i32> {
        self.ask_now(Ask::SetSettings(*ks), SOON_MS).map(|_| ())
    }
    fn restart_link(&self) -> Result<(), i32> {
        self.ask_now(Ask::Restart, SOON_MS).map(|_| ())
    }
    fn pauseparam(&self) -> Result<Pause, i32> {
        if self.model.family != Family::Ax88772 {
            return Err(EOPNOTSUPP);
        }
        match self.ask_now(Ask::Pause, SOON_MS)? {
            Answer::Pause(p) => Ok(p),
            _ => Err(EIO),
        }
    }
    fn set_pauseparam(&self, pause: Pause) -> Result<(), i32> {
        self.ask_now(Ask::SetPause(pause), SOON_MS).map(|_| ())
    }
    /// `asix_get_wol`.
    fn wol(&self) -> Result<WolInfo, i32> {
        let bits = match self.ask_now(Ask::Monitor, SOON_MS) {
            Ok(Answer::Monitor(bits)) => bits,
            // "wolinfo->supported = 0"
            _ => return Ok(WolInfo::default()),
        };
        let or = |on: u8, wake| if bits & on != 0 { wake } else { 0 };
        Ok(WolInfo {
            supported: WAKE_PHY | WAKE_MAGIC,
            wolopts: or(hw::MONITOR_LINK, WAKE_PHY) | or(hw::MONITOR_MAGIC, WAKE_MAGIC),
            sopass: [0; 6],
        })
    }
    /// `asix_set_wol`.
    fn set_wol(&self, wol: WolInfo) -> Result<(), i32> {
        if wol.wolopts & !(WAKE_PHY | WAKE_MAGIC) != 0 {
            return Err(EINVAL);
        }
        let or = |wake, on: u8| if wol.wolopts & wake != 0 { on } else { 0 };
        let bits = or(WAKE_PHY, hw::MONITOR_LINK) | or(WAKE_MAGIC, hw::MONITOR_MAGIC);
        self.ask_now(Ask::SetMonitor(bits), SOON_MS)
            .map_err(|_| EINVAL)
            .map(|_| ())
    }
    fn nvm_info(&self) -> Result<(u32, u32), i32> {
        Ok((hw::EEPROM_LEN, hw::EEPROM_MAGIC))
    }
    /// `asix_get_eeprom`.
    fn nvm(&self, offset: u32, len: u32) -> Result<Vec<u8>, i32> {
        let end = offset.checked_add(len).ok_or(EINVAL)?;
        if len == 0 || end > hw::EEPROM_LEN {
            return Err(EINVAL);
        }
        match self.ask_now(Ask::ReadEeprom(offset, len), 4 * SOON_MS)? {
            Answer::Bytes(b) => Ok(b),
            _ => Err(EIO),
        }
    }
    /// `asix_set_eeprom`. Every word takes 20 ms.
    fn set_nvm(&self, magic: u32, offset: u32, data: &[u8]) -> Result<(), i32> {
        let len = u32::try_from(data.len()).map_err(|_| EINVAL)?;
        let end = offset.checked_add(len).ok_or(EINVAL)?;
        if len == 0 || end > hw::EEPROM_LEN || magic != hw::EEPROM_MAGIC {
            return Err(EINVAL);
        }
        self.ask_now(Ask::WriteEeprom(offset, data.to_vec()), 8 * SOON_MS)
            .map(|_| ())
    }
    /// `net_selftest`, which only the AX88772 has.
    fn diagnostics(&self, offline: bool) -> Result<Vec<Diagnostic>, i32> {
        if self.model.family != Family::Ax88772 {
            return Err(EOPNOTSUPP);
        }
        if !offline {
            // "Only offline tests are supported". This is also how their
            // names are learnt.
            return Ok(selftest::results([false; selftest::COUNT]));
        }
        match self.ask_now(Ask::SelfTest, 2 * SOON_MS)? {
            Answer::Tests(tests) => Ok(tests),
            _ => Err(EIO),
        }
    }
}

// ── binding ───────────────────────────────────────────────────────────

fn admin_hook(name: &str, up: bool) {
    if let Some(port) = ports().iter().find(|p| p.name() == name) {
        port.want(|w| w.up = up);
    }
}

/// `usbnet_probe`, once the chip is bound: the interface and its tasks. An
/// interface here is up from the start; the administrator may take it down.
pub fn publish_port(chip: Chip, place: Option<Place>, bus_info: String) -> TcbArc<Port> {
    let bus = chip.regs.bus.clone();
    let wanted = Wanted {
        up: false,
        mac: chip.mac,
        mtu: chip.mtu,
        filter: Filter::default(),
    };
    let most = (bus.queue_bytes() / (68 + HEADER as usize)).clamp(4, 1024) as u32;
    let port = TcbArc::new(Port {
        model: chip.model,
        cookie: NEXT_COOKIE.fetch_add(1, Ordering::Relaxed),
        place,
        permanent: chip.mac,
        ifname: IfName::new(),
        wanted: IrqSafeSpinLock::new(Wanted {
            up: true,
            ..wanted.clone()
        }),
        requests: SharedRegistryLock::new(VecDeque::new()),
        control: Wakers::new(),
        state: Wakers::new(),
        sending: Wakers::new(),
        open: AtomicBool::new(false),
        carrier: AtomicBool::new(false),
        asleep: AtomicBool::new(false),
        removed: AtomicBool::new(false),
        halted: AtomicU8::new(0),
        busy: AtomicU8::new(0),
        abort_tx: AtomicBool::new(false),
        queued_at: AtomicU64::new(0),
        mtu: AtomicU32::new(chip.mtu),
        speed: AtomicU32::new(0),
        // NETIF_MSG_DRV | NETIF_MSG_PROBE | NETIF_MSG_LINK
        msglevel: AtomicU32::new(7),
        told: AtomicU8::new(0),
        frames: SharedRegistryLock::new(VecDeque::new()),
        txq: TxQueue::new(TxQueueGeometry {
            ring_len: most + 1,
            max_frame_descs: 1,
        }),
        selftest: selftest::Listener::new(),
        troubles: Troubles::default(),
        bus,
    });

    let _setup = narf_net::iface::DriverSetup::begin();
    let name =
        publish::publish_netdev_with_context(chip.mac, port.cookie, send_copy, LinkSample::DOWN);
    port.ifname.set(name.clone());
    // Whoever looks for one goes by its name.
    PORTS.lock().push(port.clone());
    iface::set_driver_info(&name, "asix", Some("22-Dec-2011"), bus_info);
    let _ = iface::set_software_gro(&name, true);
    let _ = iface::set_tx_backpressure(&name, port.clone());
    let _ = iface::set_device_control(&name, port.clone());
    let _ = iface::set_open_stop(&name, admin_hook);
    narf_power::system_pm::register_async_system_pm(&name, TcbArc::new(PortSystemPm(port.clone())));

    let status = port.bus.has_status();
    narf_scheduler::spawn(
        Controller {
            port: port.clone(),
            chip,
            now: wanted,
            again: None,
        }
        .run(),
    );
    narf_scheduler::spawn(receive(port.clone()));
    narf_scheduler::spawn(transmit(port.clone()));
    if status {
        narf_scheduler::spawn(listen(port.clone()));
    }
    let weak: TcbWeak<dyn narf_net::watchdog::NetdevWatchdog> = TcbArc::downgrade(&port) as _;
    narf_net::watchdog::DevWatchdog::start_for_device(weak, TX_TIMEOUT_NS);
    port
}
