// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/realtek/rtlwifi/. See LICENSES.md.

//! Logical publication leases for replacement of a retained native owner.
//! Leases hold no lock through a stack callback. A closed generation must
//! drain them before its frontend can admit a replacement hardware owner.
use super::station::{Admission, Error};
use crate::platform::lib::{mutex::Mutex, sync::IrqSafeSpinLock};
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, AtomicUsize, Ordering};

pub(super) struct Lifecycle {
    pub(super) control: Mutex<()>,
    pub(super) channel: AtomicU8,
    generation: AtomicU64,
    publications: AtomicUsize,
    pub(super) rebuilding: AtomicBool,
    pub(super) suspended: AtomicBool,
    pub(super) inactive: AtomicBool,
    pub(super) sleep_complete: AtomicBool,
    pub(super) activity_ms: AtomicU64,
    pub(super) pm_requests: Mutex<()>,
    pub(super) pm_preparing: AtomicBool,
    pub(super) pm_rollback: AtomicBool,
    /// RTL8821AE `wiphy->wowlan_config` (cfg80211 keeps it across the
    /// fresh generations this device publishes).
    pub(super) wowlan: IrqSafeSpinLock<Option<narf_wireless::WowlanConfig>>,
    /// Set once for a published native RTL8821AE (`wo_wlan_mode` is
    /// static in `rtl8821ae/sw.c`); every other chip advertises nothing.
    pub(super) wowlan_capable: AtomicBool,
    /// The last WoWLAN resume's `_rtl8821ae_get_wakeup_reason`.
    pub(super) wakeup: IrqSafeSpinLock<Option<super::super::rtl8821ae::wow::WakeReason>>,
}

impl Lifecycle {
    pub(super) fn new() -> Self {
        Self::with_channel(1)
    }
    /// A lifecycle starting on `channel`: the cold bring-up channel for
    /// the function's band (an RTL8192DE dual-dual MAC0 function starts
    /// on 36, every other function on 1). The channel is the provision
    /// default only; an explicit retune still goes through
    /// `allow_channel`, so an explicit channel-1 request on a 5 GHz
    /// function is refused, never remapped.
    pub(super) fn with_channel(channel: u8) -> Self {
        Self {
            control: Mutex::new(()),
            channel: AtomicU8::new(channel),
            generation: AtomicU64::new(1),
            publications: AtomicUsize::new(0),
            rebuilding: AtomicBool::new(false),
            suspended: AtomicBool::new(false),
            inactive: AtomicBool::new(false),
            sleep_complete: AtomicBool::new(false),
            activity_ms: AtomicU64::new(0),
            pm_requests: Mutex::new(()),
            pm_preparing: AtomicBool::new(false),
            pm_rollback: AtomicBool::new(false),
            wowlan: IrqSafeSpinLock::new(None),
            wowlan_capable: AtomicBool::new(false),
            wakeup: IrqSafeSpinLock::new(None),
        }
    }
    pub(super) fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }
    /// Caller holds Admission::publication and the async control mutex.
    /// Generation exhaustion is terminal; an old operation is never relabelled.
    pub(super) fn advance(&self) -> Result<u64, Error> {
        self.generation
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |generation| {
                generation.checked_add(1)
            })
            .map(|generation| generation + 1)
            .map_err(|_| Error::State)
    }
    pub(super) fn lease<'a>(
        &'a self,
        admission: &Admission,
        expected: u64,
    ) -> Option<PublicationLease<'a>> {
        let _gate = admission.publication.lock();
        if admission.closed.load(Ordering::Acquire) || self.generation() != expected {
            return None;
        }
        self.publications
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |count| {
                count.checked_add(1)
            })
            .ok()?;
        Some(PublicationLease { lifecycle: self })
    }
    /// Admission is already closed. This waits for synchronous callbacks and
    /// TX queue publications that entered before close; it does not drive or
    /// infer a hardware/DMA completion. No lock crosses the cooperative yield.
    pub(super) async fn drain_publications(&self) -> Result<(), Error> {
        let deadline = crate::platform::time::Deadline::after_ms(1000);
        while self.publications.load(Ordering::Acquire) != 0 {
            if deadline.expired() {
                return Err(Error::Timeout);
            }
            crate::platform::scheduler::yield_now().await;
        }
        Ok(())
    }
}

pub(super) struct PublicationLease<'a> {
    lifecycle: &'a Lifecycle,
}
impl Drop for PublicationLease<'_> {
    fn drop(&mut self) {
        self.lifecycle.publications.fetch_sub(1, Ordering::Release);
    }
}
