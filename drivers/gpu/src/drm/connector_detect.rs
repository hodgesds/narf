// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Driver connector detection for the DRM core's reprobe
//! (`drm_connector_funcs.detect`, Linux v7.4 `drm_probe_helper.c`) and the
//! `status` sysfs store built on it (`drm_sysfs.c::status_store`).
//!
//! A driver registers one [`ConnectorDetect`] per card. The core calls it
//! when a `status` write reprobes a connector that is not forced, as
//! `drm_helper_probe_single_connector_modes` calls `->detect` through
//! `drm_helper_probe_detect`. The callback runs without the card lock: it
//! senses the sink and, as the driver's own hotplug handling does,
//! publishes into the card what changed (status, EDID, modes), and wakes
//! its hotplug pass for anything it cannot publish synchronously. It
//! returns the status it sensed, or `None` when it sensed nothing beyond
//! what is now published. A sense that contradicts the published status
//! stands as the connector's status until the driver publishes a
//! different one (`Card::connector_detected_status`).
//!
//! A card without a callback, or one whose callback cannot sense (busy,
//! powered down), keeps the detection its driver last published.

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_filesystem::FsError;
use narf_lib::sync::IrqSafeSpinLock;

use super::card::ConnectorStatus;
use super::connector_state::ConnectorForce;

/// A card's `->detect`: called with a connector id, without the card lock.
pub type ConnectorDetect = Arc<dyn Fn(u32) -> Option<ConnectorStatus> + Send + Sync>;

/// The registered callbacks, by card index.
static DETECT: IrqSafeSpinLock<Vec<(u32, ConnectorDetect)>> = IrqSafeSpinLock::new(Vec::new());

/// Make `detect` card `card`'s connector detection, replacing any earlier.
pub fn set_connector_detect(card: u32, detect: ConnectorDetect) {
    let mut all = DETECT.lock();
    all.retain(|(c, _)| *c != card);
    all.push((card, detect));
}

/// Drop card `card`'s connector detection.
pub fn clear_connector_detect(card: u32) {
    DETECT.lock().retain(|(c, _)| *c != card);
}

/// Run card `card`'s `->detect` on `connector`. `None` without a callback
/// or a present card, or when the driver sensed nothing.
pub fn detect(card: u32, connector: u32) -> Option<ConnectorStatus> {
    if !crate::drm_registry::is_present(card) {
        return None;
    }
    let detect = DETECT
        .lock()
        .iter()
        .find(|(c, _)| *c == card)
        .map(|(_, d)| d.clone())?;
    detect(connector)
}

/// `status_store` on card `card`'s `connector` with the parsed keyword
/// (`None` for one it refuses): the force, the driver's `->detect` when
/// the reprobe will not be forced, then the reprobe. `Ok(true)` when the
/// reported status changed (the caller owes `HOTPLUG=1`); `ENODEV` when
/// the card or connector is gone.
pub fn status_store(
    card: u32,
    connector: u32,
    force: Option<ConnectorForce>,
) -> Result<bool, FsError> {
    let current = {
        let state = crate::drm_registry::mode_state(card).ok_or(FsError::NoDevice)?;
        let state = state.lock();
        state.connector(connector).map_err(|_| FsError::NoDevice)?;
        state.connector_force(connector)
    };
    // `drm_helper_probe_detect` runs only for a connector left unforced
    // (an unchanged force other than "detect" does not reprobe at all).
    let sensed = if force.unwrap_or(current) == ConnectorForce::Unspecified {
        detect(card, connector)
    } else {
        None
    };
    // The driver may have republished (even replaced) the card meanwhile.
    let state = crate::drm_registry::mode_state(card).ok_or(FsError::NoDevice)?;
    let changed = state
        .lock()
        .store_connector_force_sensed(connector, force, sensed)
        .ok_or(FsError::NoDevice)?;
    Ok(changed)
}
