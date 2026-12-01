//! Decisions the module build (`ath11k.ko`, `iface_module.rs`) takes,
//! kept free of the KABI so the built-in kernel tests can pin them against
//! Linux. The module binds only WCN6855 (`pci_kabi.rs`), so the hardware
//! facts here are that chip's `ath11k_hw_params` entry (Linux
//! `drivers/net/wireless/ath/ath11k/core.c`, `ATH11K_HW_WCN6855_HW21`,
//! core.c:489-578).

use super::mac::Disconnect;
use super::mac_frame as frame;

/// What the station reports once a firmware restart completed.
///
/// WCN6855 has `.support_fw_mac_sequence = true` (core.c:571): the
/// firmware owns the 802.11 sequence counter, which restarts from zero
/// with the firmware, so the AP would discard the station's frames as
/// duplicates. Linux `ath11k_mac_op_reconfig_complete` (mac.c:9284-9288)
/// therefore calls `ieee80211_hw_restart_disconnect` for every up STA vif,
/// and mac80211's work runs `ieee80211_sta_connection_lost(sdata,
/// WLAN_REASON_UNSPECIFIED, true)` (mlme.c:8907-8913): a locally generated
/// deauthentication that cfg80211 reports to userspace, which reconnects.
/// A station that was not associated reports nothing.
pub fn restart_disconnect(sta_up: bool, bssid: [u8; 6]) -> Option<Disconnect> {
    sta_up.then_some(Disconnect {
        reason: frame::WLAN_REASON_UNSPECIFIED,
        from_ap: false,
        deauth: true,
        bssid,
    })
}

/// `narf_register_device_pm` events and the in-progress answer
/// (`modules/src/module_pm.rs`).
pub mod pm {
    /// Prepare for system sleep; `arg` is the ACPI target (0, 3, 4).
    pub const SUSPEND: u32 = 1;
    /// Undo a completed SUSPEND.
    pub const RESUME: u32 = 2;
    /// Reboot or power-off.
    pub const SHUTDOWN: u32 = 3;
    /// "Started or still running; call again."
    pub const IN_PROGRESS: i32 = 1;
}

const EBUSY: i32 = -16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PmOp {
    Idle,
    Running(u32),
    Done(u32, i32),
}

/// The module side of the polled suspend/resume protocol: the kernel calls
/// the device PM callback again about every millisecond while it answers
/// [`pm::IN_PROGRESS`]. The first call for a phase starts its work (on the
/// module's executor), which reports its errno through [`Self::finish`];
/// the next call collects it. A call for another phase while one is still
/// running is `-EBUSY` (a retryable suspend abort, `module_pm.rs`).
#[derive(Debug)]
pub struct PolledPm {
    state: crate::ath11k::platform::IrqSafeSpinLock<PmOp>,
}

impl PolledPm {
    pub const fn new() -> Self {
        Self {
            state: crate::ath11k::platform::IrqSafeSpinLock::new(PmOp::Idle),
        }
    }

    /// One callback for `event`. `start` runs once per phase, without the
    /// state lock held, and must lead to exactly one [`Self::finish`].
    pub fn poll(&self, event: u32, start: impl FnOnce()) -> i32 {
        {
            let mut state = self.state.lock();
            match *state {
                PmOp::Idle => *state = PmOp::Running(event),
                PmOp::Running(e) if e == event => return pm::IN_PROGRESS,
                PmOp::Done(e, rc) if e == event => {
                    *state = PmOp::Idle;
                    return rc;
                }
                _ => return EBUSY,
            }
        }
        start();
        // The work may have completed synchronously.
        let mut state = self.state.lock();
        match *state {
            PmOp::Done(e, rc) if e == event => {
                *state = PmOp::Idle;
                rc
            }
            _ => pm::IN_PROGRESS,
        }
    }

    /// The phase's work ended with `rc` (0 or a negative errno). Ignored
    /// unless that phase is the one running.
    pub fn finish(&self, event: u32, rc: i32) {
        let mut state = self.state.lock();
        if *state == PmOp::Running(event) {
            *state = PmOp::Done(event, rc);
        }
    }
}

impl Default for PolledPm {
    fn default() -> Self {
        Self::new()
    }
}

/// The module TX pump's wakeup. Built in, `ieee80211_subif_start_xmit`
/// queues a frame and mac80211's `wake_tx_queue` → `drv_tx` runs at once
/// (dp_tx.c). A module's stack callback cannot run the transmit (it is
/// async and the callback is synchronous), so it rings this doorbell and
/// the pump, parked on [`Doorbell::wait`] while its queue is empty, runs at
/// the executor's next pass instead of re-arming a 1 ms timer forever.
#[derive(Debug)]
pub struct Doorbell {
    rung: core::sync::atomic::AtomicBool,
    waker: crate::ath11k::platform::IrqSafeSpinLock<Option<core::task::Waker>>,
}

impl Doorbell {
    pub const fn new() -> Self {
        Self {
            rung: core::sync::atomic::AtomicBool::new(false),
            waker: crate::ath11k::platform::IrqSafeSpinLock::new(None),
        }
    }

    /// Work arrived: wake the waiter (or let the next wait return at once).
    pub fn ring(&self) {
        self.rung.store(true, core::sync::atomic::Ordering::Release);
        let waker = self.waker.lock().take();
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    /// Completes once [`Self::ring`] was called after the previous wait.
    pub fn wait(&self) -> DoorbellWait<'_> {
        DoorbellWait(self)
    }
}

impl Default for Doorbell {
    fn default() -> Self {
        Self::new()
    }
}

/// [`Doorbell::wait`]'s future.
#[derive(Debug)]
#[must_use = "futures do nothing unless polled"]
pub struct DoorbellWait<'a>(&'a Doorbell);

impl core::future::Future for DoorbellWait<'_> {
    type Output = ();
    fn poll(
        self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<()> {
        use core::sync::atomic::Ordering;
        let bell = self.0;
        if bell.rung.swap(false, Ordering::AcqRel) {
            return core::task::Poll::Ready(());
        }
        *bell.waker.lock() = Some(cx.waker().clone());
        // A ring between the swap and the store either saw no waker and
        // left the bit, or took the waker we just stored.
        if bell.rung.swap(false, Ordering::AcqRel) {
            return core::task::Poll::Ready(());
        }
        core::task::Poll::Pending
    }
}
