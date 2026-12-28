// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! cfg80211's per-wiphy rfkill (`net/wireless/core.c`): every physical
//! radio is one `wlan` rfkill switch named `phyN`. A soft or hard block
//! shuts the radio's interfaces down (`cfg80211_rfkill_block_work` ->
//! `cfg80211_shutdown_all_interfaces`): a connected station disconnects
//! with a locally generated event, and nl80211 refuses new scans and
//! connections with -ERFKILL until the block is cleared. A driver reports
//! the radio's hardware block (kill switch, thermal shutdown) with
//! [`set_hw_blocked`] (`wiphy_rfkill_set_hw_state`); software cannot clear
//! it.
//!
//! The rfkill core and `/dev/rfkill` are a separate subsystem; the kernel
//! links this module to it with [`install`]. Without a backend no radio is
//! registered and nothing is ever blocked.
use alloc::{format, vec::Vec};
use narf_lib::sync::{IrqSafeSpinLock, SharedRegistryLock};

/// The rfkill core's registration entry points.
#[derive(Clone, Copy, Debug)]
pub struct Backend {
    /// Register a `wlan` radio named `name`; returns its rfkill index.
    pub register: fn(name: &str) -> usize,
    /// The radio is gone (its last interface unregistered).
    pub unregister: fn(index: usize),
    /// The radio's hardware block changed (`rfkill_set_hw_state`).
    pub set_hard: fn(index: usize, blocked: bool),
}

#[derive(Clone, Copy, Debug)]
struct Phy {
    wiphy: u64,
    handle: Option<usize>,
    /// The rfkill core's soft block.
    blocked: bool,
    /// The driver-reported hardware block.
    hard: bool,
}

static BACKEND: IrqSafeSpinLock<Option<Backend>> = IrqSafeSpinLock::new(None);
static PHYS: SharedRegistryLock<Vec<Phy>> = SharedRegistryLock::new(Vec::new());

/// Connect to the rfkill core and register every wiphy known so far.
pub fn install(backend: Backend) {
    *BACKEND.lock() = Some(backend);
    let pending: Vec<u64> = PHYS
        .lock()
        .iter()
        .filter(|phy| phy.handle.is_none())
        .map(|phy| phy.wiphy)
        .collect();
    for wiphy in pending {
        register_with(backend, wiphy);
    }
}

fn register_with(backend: Backend, wiphy: u64) {
    let name = format!(
        "phy{}",
        crate::registry::wiphy_index(wiphy).unwrap_or_default()
    );
    let handle = (backend.register)(&name);
    let hard = {
        let mut phys = PHYS.lock();
        let phy = phys.iter_mut().find(|phy| phy.wiphy == wiphy);
        phy.map(|phy| {
            phy.handle = Some(handle);
            phy.hard
        })
    };
    // A hardware state reported before registration (Linux keeps it in the
    // rfkill allocated by `wiphy_new`).
    if hard == Some(true) {
        (backend.set_hard)(handle, true);
    }
}

/// A wiphy's first interface registered (`wiphy_register` ->
/// `rfkill_register`).
pub(crate) fn wiphy_added(wiphy: u64) {
    {
        let mut phys = PHYS.lock();
        match phys.iter().find(|phy| phy.wiphy == wiphy) {
            // Already registered, or waiting for the core.
            Some(phy) if phy.handle.is_some() => return,
            // Known only from an early hardware report.
            Some(_) => {}
            None => phys.push(Phy {
                wiphy,
                handle: None,
                blocked: false,
                hard: false,
            }),
        }
    }
    let backend = *BACKEND.lock();
    if let Some(backend) = backend {
        register_with(backend, wiphy);
    }
}

/// A wiphy's last interface unregistered (`wiphy_unregister`).
pub(crate) fn wiphy_removed(wiphy: u64) {
    let removed = {
        let mut phys = PHYS.lock();
        let position = phys.iter().position(|phy| phy.wiphy == wiphy);
        position.map(|index| phys.remove(index))
    };
    let backend = *BACKEND.lock();
    if let (Some(phy), Some(backend)) = (removed, backend) {
        if let Some(handle) = phy.handle {
            (backend.unregister)(handle);
        }
    }
}

/// The rfkill core's switch for radio `handle` (`cfg80211_rfkill_set_block`).
/// Blocking disconnects every interface of the wiphy; returns false for an
/// unknown radio.
pub fn set_soft_blocked(handle: usize, blocked: bool) -> bool {
    let wiphy = {
        let mut phys = PHYS.lock();
        let Some(phy) = phys.iter_mut().find(|phy| phy.handle == Some(handle)) else {
            return false;
        };
        phy.blocked = blocked;
        phy.wiphy
    };
    if blocked {
        shut_down(wiphy);
    }
    true
}

/// `wiphy_rfkill_set_hw_state`: the driver reports its radio's hardware
/// block (RF-kill switch, thermal CT-kill). The rfkill core is told, and a
/// newly blocked radio shuts its interfaces down
/// (`cfg80211_rfkill_block_work`); clearing it brings nothing up. A report
/// before the wiphy's first interface registers is kept for registration.
pub fn set_hw_blocked(wiphy: u64, blocked: bool) {
    let (handle, shut) = {
        let mut phys = PHYS.lock();
        let index = match phys.iter().position(|phy| phy.wiphy == wiphy) {
            Some(index) => index,
            None => {
                phys.push(Phy {
                    wiphy,
                    handle: None,
                    blocked: false,
                    hard: false,
                });
                phys.len() - 1
            }
        };
        let phy = &mut phys[index];
        if phy.hard == blocked {
            return;
        }
        phy.hard = blocked;
        (phy.handle, blocked)
    };
    let backend = *BACKEND.lock();
    if let (Some(handle), Some(backend)) = (handle, backend) {
        (backend.set_hard)(handle, blocked);
    }
    if shut {
        narf_console::klog!("rfkill: wiphy {wiphy} hardware-blocked");
        shut_down(wiphy);
    }
}

/// Whether the wiphy is rfkill-blocked (soft or hard).
pub fn blocked(wiphy: u64) -> bool {
    PHYS.lock()
        .iter()
        .any(|phy| phy.wiphy == wiphy && (phy.blocked || phy.hard))
}

/// Whether WoWLAN may arm on this wiphy: an rfkill-blocked radio (soft
/// or hard) must not wake the host, so the suspend prepare paths check
/// this and fall back to the ordinary (cold) suspend instead of arming,
/// as mac80211's suspend does for a blocked interface.
pub fn wowlan_arm_allowed(wiphy: u64) -> bool {
    !blocked(wiphy)
}

/// Whether the driver reports a hardware block for the wiphy.
pub fn hw_blocked(wiphy: u64) -> bool {
    PHYS.lock().iter().any(|phy| phy.wiphy == wiphy && phy.hard)
}

/// `cfg80211_shutdown_all_interfaces` for a station: disconnect each
/// connected interface of `wiphy` from its own task (the switch may run in
/// a hotkey or sysfs context that must not wait for firmware), reporting
/// the locally generated disconnect wpa_supplicant expects.
fn shut_down(wiphy: u64) {
    for iface in crate::registry::list()
        .into_iter()
        .filter(|iface| iface.wiphy_id() == wiphy && iface.connected_bssid().is_some())
    {
        narf_console::klog!(
            "rfkill: wiphy {wiphy} blocked; disconnecting {} (reason 3)",
            iface.name()
        );
        crate::wiphy_work::spawn(wiphy, async move {
            if iface.disassociate().await.is_ok() && !iface.reports_disconnect_events() {
                // WLAN_REASON_DEAUTH_LEAVING, locally generated.
                crate::nl80211::notify_disconnect(iface.name(), 3, false);
            }
        });
    }
}

#[cfg(feature = "kernel-test")]
#[doc(hidden)]
pub fn __test_reset() {
    *BACKEND.lock() = None;
    PHYS.lock().clear();
}

#[cfg(feature = "kernel-test")]
#[path = "rfkill_tests.rs"]
mod tests;
