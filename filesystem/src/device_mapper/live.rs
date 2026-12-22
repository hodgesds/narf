// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: drivers/md/dm.c (dm_submit_bio, __dm_suspend,
// dm_swap_table, __dm_resume, event_callback, dm_wait_event), v6.8.
// Linux kernel credits: see LICENSES.md.

//! The block device of a mapping: the table bound to it, the gate that
//! suspension closes on its I/O, and its events.

use alloc::sync::Arc;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use core::task::{Context, Poll};

use narf_block::dm::{EventSink, Limits, Table, TableError, SECTOR};
use narf_block::registry::{BlockCaps, BlockDeviceSync, BlockIoError};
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
    /// Requests in the table.
    in_flight: u32,
}

/// See the module docs.
pub(super) struct LiveDevice {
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

impl Default for LiveDevice {
    fn default() -> Self {
        Self {
            state: IrqSafeSpinLock::new(State::default()),
            name: IrqSafeSpinLock::new(None),
            removed: AtomicBool::new(false),
            gate: WaitQueue::new(),
            event_nr: AtomicU32::new(0),
            events: WaitQueue::new(),
        }
    }
}

impl core::fmt::Debug for LiveDevice {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DmBlockDevice").finish_non_exhaustive()
    }
}

/// One request's hold on the table: it keeps a suspension waiting.
struct Request<'a> {
    live: &'a LiveDevice,
    bound: Bound,
}

impl Drop for Request<'_> {
    fn drop(&mut self) {
        let drained = {
            let mut state = self.live.state.lock();
            state.in_flight -= 1;
            state.blocked && state.in_flight == 0
        };
        if drained {
            self.live.gate.wake(crate::POLL_IN);
        }
    }
}

/// A key for one wait on a queue of this module.
fn waiter_id() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

impl LiveDevice {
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
        self.state.lock().blocked
    }

    /// Enter the table with a request, waiting out a suspension
    /// (`dm_submit_bio`).
    fn enter(&self) -> Result<Request<'_>, BlockIoError> {
        loop {
            if self.removed.load(Ordering::Acquire) {
                return Err(BlockIoError::DeviceRemoved);
            }
            {
                let mut state = self.state.lock();
                // "mapping table unavailable, erroring io"
                let bound = state.bound.clone().ok_or(BlockIoError::DriverError)?;
                if !state.blocked {
                    state.in_flight += 1;
                    return Ok(Request { live: self, bound });
                }
            }
            self.sleep_until(|live| live.removed.load(Ordering::Acquire) || !live.is_suspended());
        }
    }

    /// Sleep until `ready`, which something waking `gate` makes true.
    fn sleep_until(&self, ready: impl Fn(&Self) -> bool) {
        let id = waiter_id();
        crate::wait_sync(core::future::poll_fn(|cx| {
            self.gate
                .arm(id, crate::POLL_IN, cx.waker(), || {
                    if ready(self) {
                        crate::POLL_IN
                    } else {
                        0
                    }
                })
                .map(|_| ())
        }));
    }

    /// Hold back new requests and wait for those in the table to finish
    /// (`__dm_suspend`). The caller has synced the filesystem on top.
    pub(super) fn suspend(&self) {
        self.state.lock().blocked = true;
        self.sleep_until(|live| live.state.lock().in_flight == 0);
        if let Some(table) = self.table() {
            table.postsuspend();
        }
    }

    /// Let requests in again (`__dm_resume`). Refused without a table.
    pub(super) fn resume(&self) -> Result<(), FsError> {
        let mut state = self.state.lock();
        if state.bound.is_none() {
            return Err(FsError::InvalidData);
        }
        state.blocked = false;
        drop(state);
        self.gate.wake(crate::POLL_IN);
        Ok(())
    }

    /// Bind `table` in place of the present one (`dm_swap_table`). The
    /// device is suspended, or not in use yet.
    pub(super) fn bind(self: &Arc<Self>, table: Arc<Table>) -> Result<(), TableError> {
        let limits = table.calculate_limits()?;
        let live: Arc<dyn EventSink> = self.clone();
        table.set_event_sink(Some(Arc::downgrade(&live)));
        let bound = Bound {
            rotational: table.is_rotational(),
            limits,
            table,
        };
        let old = self.state.lock().bound.replace(bound);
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
    pub(super) fn wait_event(&self, seen: u32) -> EventWait<'_> {
        EventWait {
            live: self,
            seen,
            id: waiter_id(),
            signals: crate::killable::SignalWatch::new(),
        }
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
        let request = self.enter()?;
        let bound = &request.bound;
        if bound.table.is_read_only() {
            return Err(BlockIoError::ReadOnly);
        }
        let (sector, sectors) = Self::sectors_of(bound, lba, count.into())?;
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

/// The future of [`LiveDevice::wait_event`].
pub(super) struct EventWait<'a> {
    live: &'a LiveDevice,
    seen: u32,
    id: u64,
    signals: crate::killable::SignalWatch,
}

impl Future for EventWait<'_> {
    type Output = Result<(), FsError>;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let live = this.live;
        let seen = this.seen;
        let ready = || {
            if live.event_nr() != seen {
                crate::POLL_IN
            } else {
                0
            }
        };
        if live
            .events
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

impl Drop for EventWait<'_> {
    fn drop(&mut self) {
        self.live.events.disarm(self.id);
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
    /// The registered devices below account the I/O that reaches them.
    fn accounts_process_io(&self) -> bool {
        true
    }
    fn read(&self, lba: u64, count: u16, out: &mut [u8]) -> Result<(), BlockIoError> {
        let request = self.enter()?;
        let (sector, sectors) = Self::sectors_of(&request.bound, lba, count.into())?;
        let out = out
            .get_mut(..sectors as usize * SECTOR)
            .ok_or(BlockIoError::BufferTooSmall)?;
        request.bound.table.read(sector, out)
    }
    fn write(&self, lba: u64, count: u16, data: &[u8]) -> Result<(), BlockIoError> {
        self.write_with(lba, count, data, false)
    }
    fn write_fua(&self, lba: u64, count: u16, data: &[u8]) -> Result<(), BlockIoError> {
        self.write_with(lba, count, data, true)
    }
    fn flush(&self) -> Result<(), BlockIoError> {
        self.enter()?.bound.table.flush()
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
            .map_or_else(BlockTopology::default, |b| b.limits.topology(b.rotational))
    }
    fn trim(&self, lba: u64, count: u64) -> Result<(), BlockIoError> {
        let request = self.enter()?;
        let bound = &request.bound;
        if bound.table.is_read_only() {
            return Err(BlockIoError::ReadOnly);
        }
        if !bound.table.supports_discards() {
            return Err(BlockIoError::DriverError);
        }
        let (sector, sectors) = Self::sectors_of(bound, lba, count)?;
        bound.table.discard(sector, sectors)
    }
}

/// A table that takes no writes: loaded read-only, or over a device that
/// refuses them.
pub(super) fn read_only(table: &Table) -> bool {
    table.is_read_only() || table.devices().iter().any(|d| d.is_read_only())
}
