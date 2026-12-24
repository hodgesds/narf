// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.

//! Monitor mode in the module build, for both radios: the netdev side of
//! the built-in `monitor_device.rs` (Gen3) and `mvm_monitor_device.rs`
//! (Gen2) over the `WIFI` host's `SET_IFTYPE` / `SET_MONITOR_CHANNEL`
//! events and the `narf_netif_*` link-layer and AF_PACKET capture exports,
//! the path `mt76.ko` uses.
//!
//! Linux iwlwifi sets `WANT_MONITOR_VIF` and never pairs a monitor with
//! another interface, so the netdev switches its single role while down
//! (`cfg80211_change_iface`), moving the netdev to the radiotap link layer,
//! keeps the selected channel (`local->monitor_chanreq`, cfg80211's first
//! channel by default) and starts the native listener on administrative UP.
//! The capture token is the kernel's (`narf_netif_monitor_begin`), taken
//! only after the listener's firmware receipts, as built in. Injection is
//! carried through the KABI monitor-TX hook
//! (`narf_netif_monitor_enable_tx`): radiotap transmits on the monitor
//! netdev reach the radio callback bound to the capture generation and
//! buffer into the same `monitor_session::InjectQueue` the built-in hook
//! uses, drained by the service step onto the monitor station queue. A
//! listener whose emission program is refused stays receive-only: no hook
//! is registered and transmits drop, as mac80211's refusal drops them.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use narf_wireless::monitor::Channel;
use narf_wireless::WirelessError;

use super::super::monitor_session::InjectQueue;
use super::super::monitor_wire;
use super::kernel::narf_lib::sync::IrqSafeSpinLock;

mod ffi {
    unsafe extern "C" {
        pub fn narf_netif_link_state(dev: u64, ifindex: u32, out_state: *mut u32) -> i32;
        pub fn narf_netif_set_link_layer(dev: u64, ifindex: u32, layer: u32) -> i32;
        pub fn narf_netif_monitor_begin(dev: u64, ifindex: u32, out_token: *mut u64) -> i32;
        pub fn narf_netif_monitor_frame(dev: u64, token: u64, frame: *const u8, len: usize) -> i32;
        pub fn narf_netif_monitor_end(dev: u64, token: u64) -> i32;
        pub fn narf_netif_monitor_enable_tx(dev: u64, token: u64, callback: usize) -> i32;
    }
}

/// `WIFI` v2 events (`module_host.rs`).
pub(super) const EVENT_SET_IFTYPE: u32 = 0x05;
pub(super) const EVENT_SET_MONITOR_CHANNEL: u32 = 0x06;
/// `WirelessModes::MONITOR`.
pub(super) const MODE_MONITOR: u32 = 4;

/// `narf_netif_link_state` bits.
const LINK_UP: u32 = 1;
const LINK_CARRIER: u32 = 1 << 1;
const LINK_RADIOTAP: u32 = 1 << 2;
/// `narf_netif_set_link_layer` values.
const LAYER_ETHERNET: u32 = 0;
const LAYER_RADIOTAP: u32 = 1;

const STATION: u32 = 2;
const EBUSY: i32 = -16;
const EINVAL: i32 = -22;
const EOPNOTSUPP: i32 = -95;

/// The netdev's monitor state (the built-in `monitor_session::Host`).
pub(super) struct Host {
    /// The listener's firmware consumers are present
    /// (`monitor_session::supported` / `Owner::monitor_capable`).
    pub capable: bool,
    ifindex: u32,
    /// `NL80211_IFTYPE_STATION` (2) or `NL80211_IFTYPE_MONITOR` (6).
    iftype: AtomicU32,
    channel: IrqSafeSpinLock<Option<Channel>>,
    /// The kernel's capture token, held while the listener runs.
    token: IrqSafeSpinLock<Option<u64>>,
    /// A native start failed for this administrative UP: retry only after
    /// DOWN or a new channel selection, never in a service loop.
    refused: AtomicBool,
    /// Injected frames from the KABI monitor-TX hook, drained by the
    /// service step (`monitor_session::drain_injection`).
    pub inject_queue: InjectQueue,
}

impl Host {
    pub fn boxed(capable: bool, ifindex: u32) -> Box<Self> {
        Box::new(Self {
            capable,
            ifindex,
            iftype: AtomicU32::new(STATION),
            channel: IrqSafeSpinLock::new(None),
            token: IrqSafeSpinLock::new(None),
            refused: AtomicBool::new(false),
            inject_queue: InjectQueue::new(),
        })
    }

    /// The netdev is in monitor mode.
    pub fn active(&self) -> bool {
        self.iftype.load(Ordering::Acquire) == monitor_wire::IFTYPE
    }

    /// The netdev's admin/carrier/link-layer bits; zero when the query
    /// fails, so a failed query reads as down.
    fn link_state(&self) -> u32 {
        let mut state = 0u32;
        // SAFETY: `state` is a live local; no pointer is retained.
        let rc = unsafe { ffi::narf_netif_link_state(super::device(), self.ifindex, &mut state) };
        if rc == 0 {
            state
        } else {
            0
        }
    }

    /// `NL80211_CMD_SET_INTERFACE` into or out of MONITOR (`set_iftype`
    /// built in): down-only, refused while `busy` (associated, scanning,
    /// suspended or a pending restart) or while a capture runs. Entering
    /// selects cfg80211's default chandef unless one is kept. The link
    /// layer switch bumps the netdev's packet generation.
    pub fn set_mode(&self, bytes: &[u8], busy: bool, default: Option<Channel>) -> i32 {
        let Ok(word) = <[u8; 4]>::try_from(bytes) else {
            return EINVAL;
        };
        let mode = u32::from_le_bytes(word);
        let entering = mode == monitor_wire::IFTYPE;
        if !(mode == STATION || entering && self.capable) {
            return EOPNOTSUPP;
        }
        if busy || self.token.lock().is_some() || self.link_state() & (LINK_UP | LINK_CARRIER) != 0
        {
            return EBUSY;
        }
        if self.active() == entering {
            return 0;
        }
        let layer = if entering {
            LAYER_RADIOTAP
        } else {
            LAYER_ETHERNET
        };
        // SAFETY: no pointer crosses; `dev`/`ifindex` are this module's own.
        let rc = unsafe { ffi::narf_netif_set_link_layer(super::device(), self.ifindex, layer) };
        if rc != 0 {
            return rc;
        }
        if entering {
            let mut channel = self.channel.lock();
            if channel.is_none() {
                *channel = default;
            }
        }
        self.refused.store(false, Ordering::Release);
        self.iftype.store(mode, Ordering::Release);
        0
    }

    /// `set_monitor_channel` built in: `frequency u32 | width u32 |
    /// center1 u32 | center2 u32`, validated by `plan` against the radio's
    /// NVM (`monitor_wire::Plan`, `cfg80211_chandef_usable`), retained
    /// while down.
    pub fn set_channel(
        &self,
        bytes: &[u8],
        plan: impl FnOnce(Channel) -> Result<monitor_wire::Plan, WirelessError>,
    ) -> i32 {
        if bytes.len() != 16 {
            return EINVAL;
        }
        let word = |at: usize| {
            u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
        };
        let channel = Channel {
            frequency_mhz: word(0),
            width: word(4),
            center1_mhz: word(8),
            center2_mhz: word(12),
        };
        if !self.capable || !self.active() {
            return EOPNOTSUPP;
        }
        if self.token.lock().is_some() || self.link_state() & LINK_UP != 0 {
            return EBUSY;
        }
        match plan(channel) {
            Ok(_) => {}
            Err(WirelessError::NotSupported) => return EOPNOTSUPP,
            Err(_) => return EINVAL,
        }
        *self.channel.lock() = Some(channel);
        self.refused.store(false, Ordering::Release);
        0
    }

    pub fn channel(&self) -> Option<Channel> {
        *self.channel.lock()
    }

    /// The built-in pump's `want`: monitor mode, administratively UP on the
    /// radiotap link layer. Not wanted also clears a refusal.
    pub fn wanted(&self) -> bool {
        let want = self.active()
            && self.link_state() & (LINK_UP | LINK_RADIOTAP) == LINK_UP | LINK_RADIOTAP;
        if !want {
            self.refused.store(false, Ordering::Release);
        }
        want
    }

    pub fn refused(&self) -> bool {
        self.refused.load(Ordering::Acquire)
    }

    pub fn refuse(&self) {
        self.refused.store(true, Ordering::Release);
    }

    /// Begin AF_PACKET publication after the listener's receipts
    /// (`begin_monitor_rx` built in), and, when the listener installed an
    /// emission program (`injecting`), register `tx_callback` as the
    /// generation's injection hook (`enable_monitor_tx` built in). A
    /// refused hook leaves the capture receive-only. `false` when the
    /// kernel refused the capture itself.
    pub fn begin(
        &self,
        injecting: bool,
        tx_callback: extern "C" fn(u64, *const u8, usize) -> i32,
    ) -> bool {
        let mut token = 0u64;
        // SAFETY: `token` is a live local.
        let rc =
            unsafe { ffi::narf_netif_monitor_begin(super::device(), self.ifindex, &mut token) };
        if rc != 0 {
            super::netdev::log(format_args!("monitor publication refused ({rc})"));
            return false;
        }
        *self.token.lock() = Some(token);
        if injecting && self.inject_queue.open().is_some() {
            // SAFETY: `tx_callback` is this module's own text; the kernel
            // retires the hook with the capture generation.
            let rc = unsafe {
                ffi::narf_netif_monitor_enable_tx(super::device(), token, tx_callback as usize)
            };
            if rc != 0 {
                super::netdev::log(format_args!(
                    "monitor injection hook refused ({rc}); receive-only"
                ));
                self.inject_queue.close();
            }
        }
        true
    }

    /// The KABI injection callback body: buffer one radiotap frame for
    /// the current capture generation. Refused while no emission program
    /// is installed or after the listener retired.
    pub fn inject_frame(&self, frame: &[u8]) -> i32 {
        match self.inject_queue.inject_current(frame) {
            Ok(()) => 0,
            Err(()) => EOPNOTSUPP,
        }
    }

    /// Retire the capture token (`end_monitor_rx`) and its injection
    /// generation.
    pub fn end(&self) {
        self.inject_queue.close();
        let token = self.token.lock().take();
        if let Some(token) = token {
            // SAFETY: `token` is a handle this module's begin call returned.
            let _ = unsafe { ffi::narf_netif_monitor_end(super::device(), token) };
        }
    }

    /// Publish radiotap captures under the token. `false` when the kernel
    /// refused one (a stale token after a rebind or namespace move): the
    /// token is retired and the caller stops the listener.
    pub fn publish(&self, frames: Vec<Vec<u8>>) -> bool {
        let token = *self.token.lock();
        let Some(token) = token else {
            return frames.is_empty();
        };
        for frame in frames {
            // SAFETY: `frame` names `len` readable bytes for the call.
            let rc = unsafe {
                ffi::narf_netif_monitor_frame(super::device(), token, frame.as_ptr(), frame.len())
            };
            if rc != 0 {
                super::netdev::log(format_args!("monitor publication refused ({rc})"));
                self.end();
                return false;
            }
        }
        true
    }
}

/// cfg80211's default chandef: the first channel of the first band, 20 MHz
/// without HT (`default_monitor_channel` built in).
pub(super) fn default_channel(channels: &[u8]) -> Option<Channel> {
    let first = super::super::native_band::Channel::legacy(*channels.first()?)?;
    Some(Channel {
        frequency_mhz: first.frequency(),
        width: 0,
        center1_mhz: first.frequency(),
        center2_mhz: 0,
    })
}

#[cfg(any(test, feature = "kernel-test"))]
mod monitor_tx_tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_iwlwifi_ko_monitor_inject_queue_generation_fence() -> TestResult {
        let host = Host::boxed(true, 7);
        // No emission program: the queue is closed and refuses.
        if host.inject_frame(&[0u8; 32]) == 0 {
            return TestResult::Fail("closed injection queue accepted a frame");
        }
        if host.inject_queue.open().is_none() || host.inject_frame(&[0u8; 32]) != 0 {
            return TestResult::Fail("open injection queue refused a frame");
        }
        if host.inject_queue.next().is_none() {
            return TestResult::Fail("injected frame was not buffered");
        }
        host.end();
        if host.inject_frame(&[0u8; 32]) == 0 || host.inject_queue.next().is_some() {
            return TestResult::Fail("retired injection generation kept its queue");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/wireless/iwlwifi",
        smoke_iwlwifi_ko_monitor_inject_queue_generation_fence
    );
}
