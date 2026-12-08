// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Filesystem sync before a sleep transition and the device-PM async
//! switch: Linux `kernel/power/main.c` (`ksys_sync_helper`,
//! `pm_sleep_fs_sync`, `sync_on_suspend_enabled`, `pm_async_enabled`).
//!
//! [`pm_sleep_fs_sync`] queues one system-wide sync
//! ([`narf_filesystem::sync_all::sync_all`], Linux `ksys_sync`) as its own
//! task, the `pm_fs_sync_work` item, and waits for it, checking every
//! `PM_FS_SYNC_WAKEUP_RESOLUTION` jiffies for a pending wakeup event, which
//! abandons the wait (`-EBUSY`) while the sync itself runs on. Suspend
//! (S3 and s2idle) runs it when [`sync_on_suspend_enabled`]
//! (`/sys/power/sync_on_suspend`); hibernation always does.

use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use core::task::{Context, Poll};

use narf_lib::readiness::WaitQueue;

/// `sync_on_suspend_enabled = !IS_ENABLED(CONFIG_SUSPEND_SKIP_SYNC)`.
static SYNC_ON_SUSPEND: AtomicBool = AtomicBool::new(true);

/// `pm_async_enabled`: 1 unless `pm_async=off`; a written value wins.
static PM_ASYNC: AtomicU32 = AtomicU32::new(u32::MAX);

/// `pm_fs_sync_count`: queued or running syncs.
static SYNC_COUNT: AtomicU32 = AtomicU32::new(0);
/// `work_pending(&pm_fs_sync_work)`: a sync queued that has not started.
static SYNC_QUEUED: AtomicBool = AtomicBool::new(false);
/// `pm_fs_sync_wait`.
static SYNC_WAIT: WaitQueue = WaitQueue::new();
/// Ids for the waiters on [`SYNC_WAIT`].
static NEXT_WAITER: AtomicU64 = AtomicU64::new(1);

/// `PM_FS_SYNC_WAKEUP_RESOLUTION`: how often, in jiffies, the wait checks
/// for a wakeup event.
const PM_FS_SYNC_WAKEUP_RESOLUTION: u64 = 5;

/// `sync_on_suspend_enabled`: whether suspend syncs the filesystems first.
pub fn sync_on_suspend_enabled() -> bool {
    SYNC_ON_SUSPEND.load(Ordering::Acquire)
}

/// `sync_on_suspend_store`'s update.
pub fn set_sync_on_suspend(enabled: bool) {
    SYNC_ON_SUSPEND.store(enabled, Ordering::Release);
}

/// `pm_async_enabled` (`pm_async=off` on the command line clears it).
///
/// LINUX-GAP: the switch is kept and shown but gates nothing. Linux
/// suspends a device asynchronously only when it opted in
/// (`dev->power.async_suspend`, `device_enable_async_suspend`) and orders
/// that work by the device tree and device links (`dpm_wait_for_superior`,
/// `dpm_wait_for_subordinate`). NARF's device-PM registry
/// ([`crate::device_pm`]) is a flat registration-ordered list of callbacks
/// that run on the boot CPU with interrupts gated and must not sleep; it
/// has no parent/child or supplier links to order concurrent callbacks by,
/// so no device is async and every pass runs in order, which is what Linux
/// does with this switch at either value for devices that did not opt in.
pub fn pm_async_enabled() -> u32 {
    match PM_ASYNC.load(Ordering::Acquire) {
        u32::MAX => u32::from(narf_boot::args().value("pm_async") != Some("off")),
        v => v,
    }
}

/// `pm_async_store`'s update (0 or 1).
pub fn set_pm_async(value: u32) {
    PM_ASYNC.store(value.min(1), Ordering::Release);
}

/// Syncs queued or running (`pm_fs_sync_count`), for tests.
pub fn syncs_in_flight() -> u32 {
    SYNC_COUNT.load(Ordering::Acquire)
}

/// `queue_work(pm_fs_sync_wq, &pm_fs_sync_work)` unless one is queued and
/// not yet running: back-to-back sleeps queue a second sync behind a
/// running one, so the latest data is synced right before the sleep.
fn queue_sync() {
    if SYNC_QUEUED.swap(true, Ordering::AcqRel) {
        return;
    }
    SYNC_COUNT.fetch_add(1, Ordering::AcqRel);
    narf_scheduler::spawn(async {
        SYNC_QUEUED.store(false, Ordering::Release);
        ksys_sync_helper().await;
        // `atomic_dec_and_test(&pm_fs_sync_count)` → `wake_up`.
        if SYNC_COUNT.fetch_sub(1, Ordering::AcqRel) == 1 {
            SYNC_WAIT.wake(1);
        }
    });
}

/// `ksys_sync_helper`: `ksys_sync` with its duration on the console.
pub async fn ksys_sync_helper() {
    let start = narf_time::wall::monotonic_ns();
    let _ = narf_filesystem::sync_all::sync_all().await;
    let ms = narf_time::wall::monotonic_ns().saturating_sub(start) / 1_000_000;
    narf_console::write_str(&alloc::format!(
        "PM: Filesystems sync: {}.{:03} seconds\n",
        ms / 1000,
        ms % 1000
    ));
}

/// `pm_sleep_fs_sync`: sync every filesystem before a sleep transition;
/// `Err` (`-EBUSY`) when a wakeup event is pending before the sync is
/// done, which leaves the sync running.
///
/// LINUX-GAP: Linux first clears `pm_abort_suspend` (`pm_wakeup_clear(0)`);
/// NARF keeps no such count — the pending check is the wakeup-count one
/// ([`narf_bus::wakeup_count::pm_wakeup_pending`]).
pub async fn pm_sleep_fs_sync() -> Result<(), ()> {
    queue_sync();
    loop {
        if SYNC_COUNT.load(Ordering::Acquire) == 0 {
            return Ok(());
        }
        if narf_bus::wakeup_count::pm_wakeup_pending() {
            return Err(());
        }
        // wait_event_timeout(pm_fs_sync_wait, pm_fs_sync_completed(),
        //                    PM_FS_SYNC_WAKEUP_RESOLUTION)
        SyncWait::new().await;
    }
}

/// One `wait_event_timeout` round: ready at the sync's completion wake or
/// after [`PM_FS_SYNC_WAKEUP_RESOLUTION`] jiffies, whichever is first.
struct SyncWait {
    id: u64,
    timeout: narf_time::timer::TimeoutHandle,
    polled: bool,
}

impl SyncWait {
    fn new() -> Self {
        Self {
            id: NEXT_WAITER.fetch_add(1, Ordering::Relaxed),
            timeout: narf_time::timer::TimeoutHandle::new(0),
            polled: false,
        }
    }
}

impl Future for SyncWait {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = self.get_mut();
        if this.polled {
            // Woken by the completion or the timeout (or spuriously): the
            // caller checks again.
            return Poll::Ready(());
        }
        this.polled = true;
        let _ = SYNC_WAIT.arm(this.id, 1, cx.waker(), || 0);
        this.timeout.arm(
            narf_time::timer::jiffies() + PM_FS_SYNC_WAKEUP_RESOLUTION,
            cx.waker(),
        );
        if SYNC_COUNT.load(Ordering::Acquire) == 0 {
            return Poll::Ready(());
        }
        Poll::Pending
    }
}

impl Drop for SyncWait {
    fn drop(&mut self) {
        SYNC_WAIT.disarm(self.id);
    }
}

#[cfg(feature = "kernel-test")]
#[path = "pm_sync_tests.rs"]
mod tests;
