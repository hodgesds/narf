// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: drivers/md/dm.c (dm_submit_bio, __dm_suspend,
// dm_swap_table, __dm_resume, event_callback, dm_wait_event), v6.8.
// Linux kernel credits: see LICENSES.md.

//! The block device of a mapping: the table bound to it, the gate that
//! suspension closes on its I/O, and its events.

use alloc::boxed::Box;
use narf_lib::tcb_arena::{TcbArc, TcbWeak};
use alloc::sync::{Arc};
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use core::task::{Context, Poll};

use narf_block::dm::{EventSink, Limits, Table, TableError, SECTOR};
use narf_block::registry::{BlockCaps, BlockDeviceSync, BlockIoError, HeldBack};
use narf_block::BlockTopology;
use narf_lib::readiness::WaitQueue;
use narf_lib::sync::IrqSafeSpinLock;

use crate::FsError;

/// `dm_global_event_nr` and `dm_global_eventq`: what a poll of an armed
/// control descriptor watches.
pub(super) static GLOBAL_EVENT_NR: AtomicU32 = AtomicU32::new(0);
pub(super) static GLOBAL_EVENTS: WaitQueue = WaitQueue::new();

/// `dm_issue_global_event`.
pub(super) fn issue_global_event() {
    GLOBAL_EVENT_NR.fetch_add(1, Ordering::AcqRel);
    GLOBAL_EVENTS.wake(crate::POLL_IN);
}

/// A table bound to a mapping, with the limits it was bound with.
#[derive(Clone)]
struct Bound {
    table: Arc<Table>,
    limits: Limits,
    rotational: bool,
}

#[derive(Default)]
struct State {
    bound: Option<Bound>,
    /// New requests wait (`DMF_BLOCK_IO_FOR_SUSPEND`).
    blocked: bool,
    /// New requests wait and the table has none left (`DMF_SUSPENDED`).
    suspended: bool,
    /// Requests in the table.
    in_flight: u32,
}

/// See the module docs.
pub(super) struct LiveDevice {
    /// The device itself, for what outlives a borrow of it.
    this: TcbWeak<LiveDevice>,
    state: IrqSafeSpinLock<State>,
    /// `dm-<minor>`, once it is registered.
    name: IrqSafeSpinLock<Option<&'static str>>,
    removed: AtomicBool,
    /// Woken when I/O may enter again and when the last request leaves a
    /// suspended device (`md->wait`).
    gate: WaitQueue,
    event_nr: AtomicU32,
    events: WaitQueue,
}

impl core::fmt::Debug for LiveDevice {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DmBlockDevice").finish_non_exhaustive()
    }
}

/// One request in the table: it keeps a suspension waiting.
struct Request<'a>(&'a LiveDevice);

impl Drop for Request<'_> {
    fn drop(&mut self) {
        let drained = {
            let mut state = self.0.state.lock();
            state.in_flight -= 1;
            state.blocked && state.in_flight == 0
        };
        if drained {
            self.0.gate.wake(crate::POLL_IN);
        }
    }
}

/// A key for one wait on a queue of this module.
fn waiter_id() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// Until the device lets requests in, or is removed.
struct GateWait {
    live: TcbArc<LiveDevice>,
    id: u64,
}

impl Future for GateWait {
    type Output = ();
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let live = &self.live;
        let open = || if live.holds_back() { 0 } else { crate::POLL_IN };
        live.gate
            .arm(self.id, crate::POLL_IN, cx.waker(), open)
            .map(|_| ())
    }
}

impl Drop for GateWait {
    fn drop(&mut self) {
        self.live.gate.disarm(self.id);
    }
}

/// Until `ready`, which something waking `queue` makes true, or a signal
/// (`TASK_INTERRUPTIBLE`; `EINTR`).
struct SignalWait<'a, R> {
    queue: &'a WaitQueue,
    ready: R,
    id: u64,
    signals: crate::killable::SignalWatch,
}

impl<'a, R: Fn() -> bool> SignalWait<'a, R> {
    fn new(queue: &'a WaitQueue, ready: R) -> Self {
        Self {
            queue,
            ready,
            id: waiter_id(),
            signals: crate::killable::SignalWatch::new(),
        }
    }
}

impl<R: Fn() -> bool + Unpin> Future for SignalWait<'_, R> {
    type Output = Result<(), FsError>;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let ready = || if (this.ready)() { crate::POLL_IN } else { 0 };
        if this
            .queue
            .arm(this.id, crate::POLL_IN, cx.waker(), ready)
            .is_ready()
        {
            return Poll::Ready(Ok(()));
        }
        this.signals.arm(cx.waker());
        if this.signals.interrupted() {
            return Poll::Ready(Err(FsError::Interrupted));
        }
        this.signals.sleep_interruptible();
        Poll::Pending
    }
}

impl<R> Drop for SignalWait<'_, R> {
    fn drop(&mut self) {
        self.queue.disarm(self.id);
    }
}

/// Lets requests in again when a suspension does not come about.
struct Reopen<'a>(Option<&'a LiveDevice>);

impl Drop for Reopen<'_> {
    fn drop(&mut self) {
        if let Some(live) = self.0 {
            live.state.lock().blocked = false;
            live.gate.wake(crate::POLL_IN);
        }
    }
}

impl LiveDevice {
    /// A device without a table.
    pub(super) fn new() -> TcbArc<Self> {
        TcbArc::new_cyclic(|this| Self {
            this: this.clone(),
            state: IrqSafeSpinLock::new(State::default()),
            name: IrqSafeSpinLock::new(None),
            removed: AtomicBool::new(false),
            gate: WaitQueue::new(),
            event_nr: AtomicU32::new(0),
            events: WaitQueue::new(),
        })
    }

    /// Tell the device its registered name, which its uevents need.
    pub(super) fn set_name(&self, name: &'static str) {
        *self.name.lock() = Some(name);
    }

    /// The table in use (`dm_get_live_table`).
    pub(super) fn table(&self) -> Option<Arc<Table>> {
        self.state.lock().bound.as_ref().map(|b| b.table.clone())
    }

    fn bound(&self) -> Option<Bound> {
        self.state.lock().bound.clone()
    }

    /// `dm_suspended_md`.
    pub(super) fn is_suspended(&self) -> bool {
        self.state.lock().suspended
    }

    /// [`Self::remove`] was called.
    pub(super) fn is_removed(&self) -> bool {
        self.removed.load(Ordering::Acquire)
    }

    /// A request would wait now. Without a table it fails instead.
    fn holds_back(&self) -> bool {
        let state = self.state.lock();
        state.blocked && state.bound.is_some() && !self.is_removed()
    }

    /// Enter the table with a request, waiting out a suspension
    /// (`dm_submit_bio`). A caller drops the table before the [`Request`],
    /// so a drained device's old table has no holder left: bind them in this
    /// order.
    fn enter(&self) -> Result<(Request<'_>, Bound), BlockIoError> {
        loop {
            if self.is_removed() {
                return Err(BlockIoError::DeviceRemoved);
            }
            {
                let mut state = self.state.lock();
                // "mapping table unavailable, erroring io"
                let bound = state.bound.clone().ok_or(BlockIoError::DriverError)?;
                if !state.blocked {
                    state.in_flight += 1;
                    return Ok((Request(self), bound));
                }
            }
            // An async submitter waited in `held_back` before it came here.
            let live = self.this.upgrade().ok_or(BlockIoError::DeviceRemoved)?;
            crate::wait_sync(GateWait {
                live,
                id: waiter_id(),
            });
        }
    }

    /// Hold back new requests and wait for those in the table to finish
    /// (`__dm_suspend`). A signal ends the wait (`EINTR`) and lets requests
    /// in again. The caller has synced the filesystem on top.
    pub(super) async fn suspend(&self) -> Result<(), FsError> {
        self.state.lock().blocked = true;
        let mut reopen = Reopen(Some(self));
        SignalWait::new(&self.gate, || {
            self.is_removed() || self.state.lock().in_flight == 0
        })
        .await?;
        self.state.lock().suspended = true;
        reopen.0 = None;
        if let Some(table) = self.table() {
            table.postsuspend();
        }
        Ok(())
    }

    /// Let requests in again (`__dm_resume`). Refused without a table.
    pub(super) fn resume(&self) -> Result<(), FsError> {
        let mut state = self.state.lock();
        if state.bound.is_none() {
            return Err(FsError::InvalidData);
        }
        state.blocked = false;
        state.suspended = false;
        drop(state);
        self.gate.wake(crate::POLL_IN);
        Ok(())
    }

    /// Bind `table` in place of the present one (`dm_swap_table`). The
    /// device is suspended, or not in use yet. With `open`, something holds
    /// the device: its logical block size may not change then, because
    /// requests are numbered in blocks here, where Linux's bios are in
    /// sectors, and a holder goes on using the size it found.
    pub(super) fn bind(&self, table: Arc<Table>, open: bool) -> Result<(), TableError> {
        let present = self.bound();
        // "If the new table has no data devices, retain the existing
        // limits", so that wiping a table changes nothing for its users.
        let limits = match &present {
            Some(present) if table.has_no_data_devices() => present.limits,
            _ => table.calculate_limits()?,
        };
        let refuse = |message| {
            Err(TableError {
                target: None,
                message,
                errno: narf_block::dm_crypt::errno::EINVAL,
            })
        };
        if open
            && present.is_some_and(|present| {
                present.limits.logical_block_size != limits.logical_block_size
            })
        {
            return refuse("logical block size changes under an open device");
        }
        let live: TcbWeak<dyn EventSink> = self.this.clone();
        table.set_event_sink(Some(live));
        let bound = Bound {
            rotational: table.is_rotational(),
            limits,
            table,
        };
        let old = {
            let mut state = self.state.lock();
            // `remove` marks the device first and takes the table after.
            if self.is_removed() {
                drop(state);
                return refuse("device is gone");
            }
            state.bound.replace(bound)
        };
        if let Some(old) = old {
            old.table.set_event_sink(None);
        }
        Ok(())
    }

    /// Size in sectors (`dm_get_size`).
    pub(super) fn sectors(&self) -> u64 {
        self.bound().map_or(0, |b| b.table.sectors())
    }

    /// Fail all I/O from now on and drop the table.
    pub(super) fn remove(&self) {
        self.removed.store(true, Ordering::Release);
        self.gate.wake(crate::POLL_IN);
        // `__hash_remove`: whoever waits for an event learns of it.
        self.wake_table_event();
        let old = self.state.lock().bound.take();
        if let Some(old) = old {
            old.table.set_event_sink(None);
        }
    }

    /// `dm_table_event` of the bound table, if there is one.
    pub(super) fn wake_table_event(&self) {
        if self.table().is_some() {
            self.table_event();
        }
    }

    /// `dm_get_event_nr`.
    pub(super) fn event_nr(&self) -> u32 {
        self.event_nr.load(Ordering::Acquire)
    }

    /// `dm_wait_event`: until the event number is no longer `seen`, or a
    /// signal arrives (`EINTR`).
    pub(super) async fn wait_event(&self, seen: u32) -> Result<(), FsError> {
        SignalWait::new(&self.events, || self.event_nr() != seen).await
    }

    fn scale(bound: &Bound) -> u64 {
        u64::from(bound.limits.logical_block_size / 512)
    }

    /// `lba` and `blocks` of this device in sectors.
    fn sectors_of(bound: &Bound, lba: u64, blocks: u64) -> Result<(u64, u64), BlockIoError> {
        let scale = Self::scale(bound);
        let sector = lba.checked_mul(scale).ok_or(BlockIoError::OutOfRange)?;
        let sectors = blocks.checked_mul(scale).ok_or(BlockIoError::OutOfRange)?;
        Ok((sector, sectors))
    }

    fn write_with(&self, lba: u64, count: u16, data: &[u8], fua: bool) -> Result<(), BlockIoError> {
        let (_request, bound) = self.enter()?;
        if bound.table.is_read_only() {
            return Err(BlockIoError::ReadOnly);
        }
        let (sector, sectors) = Self::sectors_of(&bound, lba, count.into())?;
        let data = data
            .get(..sectors as usize * SECTOR)
            .ok_or(BlockIoError::BufferTooSmall)?;
        bound.table.write(sector, data, fua)
    }
}

impl EventSink for LiveDevice {
    /// `event_callback`.
    fn table_event(&self) {
        self.event_nr.fetch_add(1, Ordering::AcqRel);
        self.events.wake(crate::POLL_IN);
        issue_global_event();
    }
    fn uevent(&self, key: &str, value: &str) {
        let name = *self.name.lock();
        if let Some(name) = name {
            crate::sysfs::block_uevent(name, crate::uevent::UeventAction::Change, &[(key, value)]);
        }
    }
}

impl BlockDeviceSync for LiveDevice {
    fn lba_size(&self) -> u32 {
        self.bound().map_or(512, |b| b.limits.logical_block_size)
    }
    fn capacity(&self) -> u64 {
        self.bound()
            .map_or(0, |b| b.table.sectors() / Self::scale(&b))
    }
    /// Read-only by its table's mode, or because a device below refuses
    /// writes. Without a table nothing says so.
    fn is_read_only(&self) -> bool {
        self.table().is_some_and(|t| read_only(&t))
    }
    /// This device's suspension, else that of one it is mapped onto.
    fn held_back(&self) -> Option<HeldBack> {
        if self.holds_back() {
            return Some(Box::pin(GateWait {
                live: self.this.upgrade()?,
                id: waiter_id(),
            }));
        }
        self.table()?.devices().iter().find_map(|d| d.held_back())
    }
    fn is_suspended(&self) -> bool {
        self.holds_back()
            || self
                .table()
                .is_some_and(|t| t.devices().iter().any(|d| d.is_suspended()))
    }
    /// The registered devices below account the I/O that reaches them.
    fn accounts_process_io(&self) -> bool {
        true
    }
    fn read(&self, lba: u64, count: u16, out: &mut [u8]) -> Result<(), BlockIoError> {
        let (_request, bound) = self.enter()?;
        let (sector, sectors) = Self::sectors_of(&bound, lba, count.into())?;
        let out = out
            .get_mut(..sectors as usize * SECTOR)
            .ok_or(BlockIoError::BufferTooSmall)?;
        bound.table.read(sector, out)
    }
    fn write(&self, lba: u64, count: u16, data: &[u8]) -> Result<(), BlockIoError> {
        self.write_with(lba, count, data, false)
    }
    fn write_fua(&self, lba: u64, count: u16, data: &[u8]) -> Result<(), BlockIoError> {
        self.write_with(lba, count, data, true)
    }
    fn flush(&self) -> Result<(), BlockIoError> {
        let (_request, bound) = self.enter()?;
        bound.table.flush()
    }
    fn has_real_flush(&self) -> bool {
        self.table().is_some_and(|t| t.has_real_flush())
    }
    fn capabilities(&self) -> BlockCaps {
        self.table()
            .map_or_else(BlockCaps::default, |t| t.capabilities())
    }
    fn supports_trim(&self) -> bool {
        self.table()
            .is_some_and(|t| !t.is_read_only() && t.supports_discards())
    }
    fn topology(&self) -> BlockTopology {
        self.bound()
            .map_or_else(BlockTopology::default, |b| BlockTopology {
                // A mapping is as external as what it lies on.
                external: b.table.devices().iter().any(|d| {
                    let below = d.topology();
                    below.external || below.removable
                }),
                ..b.limits.topology(b.rotational)
            })
    }
    fn trim(&self, lba: u64, count: u64) -> Result<(), BlockIoError> {
        let (_request, bound) = self.enter()?;
        if bound.table.is_read_only() {
            return Err(BlockIoError::ReadOnly);
        }
        if !bound.table.supports_discards() {
            return Err(BlockIoError::DriverError);
        }
        let (sector, sectors) = Self::sectors_of(&bound, lba, count)?;
        bound.table.discard(sector, sectors)
    }
}

/// A table that takes no writes: loaded read-only, or over a device that
/// refuses them.
pub(super) fn read_only(table: &Table) -> bool {
    table.is_read_only() || table.devices().iter().any(|d| d.is_read_only())
}
