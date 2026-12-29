// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The BR/EDR devices that ADD_DEVICE names (Linux `hdev->accept_list`): each
//! may connect while the controller is not connectable, for which the
//! controller goes on looking for pages as long as one of them has no link
//! (Linux v7.4 `hci_update_scan_sync`).

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use narf_lib::sync::SharedRegistryLock;

use super::{
    current_settings, issue, op, ADDR_BREDR, SETTING_BREDR, SETTING_CONNECTABLE,
    SETTING_DISCOVERABLE, SETTING_POWERED,
};

/// Write_Scan_Enable (Core 5.3 §7.3.14): look for inquiries, look for pages.
const SCAN_INQUIRY: u8 = 0x01;
const SCAN_PAGE: u8 = 0x02;

/// What is kept for one controller.
#[derive(Debug, Default)]
struct Accepted {
    /// Each device with the flags that SET_DEVICE_FLAGS gave it.
    devices: BTreeMap<[u8; 6], u32>,
    /// What Write_Scan_Enable said last.
    scan: u8,
}

static ACCEPTED: SharedRegistryLock<BTreeMap<u16, Accepted>> =
    SharedRegistryLock::new(BTreeMap::new());

/// Whether `bd` may connect to controller `index` at any time.
pub(crate) fn accepts(index: u16, bd: &[u8; 6]) -> bool {
    flags(index, bd).is_some()
}

/// The flags of the device `bd`, if there is one.
pub(super) fn flags(index: u16, bd: &[u8; 6]) -> Option<u32> {
    let accepted = ACCEPTED.lock();
    accepted.get(&index)?.devices.get(bd).copied()
}

/// Set the flags of the device `bd`. False when there is none.
pub(super) fn set_flags(index: u16, bd: &[u8; 6], flags: u32) -> bool {
    let mut accepted = ACCEPTED.lock();
    let device = accepted.get_mut(&index).and_then(|a| a.devices.get_mut(bd));
    device.map(|held| *held = flags).is_some()
}

/// Add the device `bd`. False when it is there already.
pub(super) fn add(index: u16, bd: [u8; 6]) -> bool {
    let mut accepted = ACCEPTED.lock();
    let devices = &mut accepted.entry(index).or_default().devices;
    devices.insert(bd, 0).is_none()
}

/// Remove the device `bd`. False when there is none.
pub(super) fn remove(index: u16, bd: &[u8; 6]) -> bool {
    let mut accepted = ACCEPTED.lock();
    let held = accepted.get_mut(&index);
    held.is_some_and(|a| a.devices.remove(bd).is_some())
}

/// Remove every device. Returns the mgmt addr_info of each.
pub(super) fn remove_all(index: u16) -> Vec<[u8; 7]> {
    let mut accepted = ACCEPTED.lock();
    let held = accepted.get_mut(&index).map(|a| &mut a.devices);
    held.map(core::mem::take)
        .unwrap_or_default()
        .into_keys()
        .map(|bd| {
            let mut info = [ADDR_BREDR; 7];
            info[..6].copy_from_slice(&bd);
            info
        })
        .collect()
}

/// What controller `index` is to look for with `settings`, while it has
/// BR/EDR links with `linked`.
fn scan_for(index: u16, settings: u32, linked: &[[u8; 6]]) -> u8 {
    let accepted = ACCEPTED.lock();
    let missing = accepted
        .get(&index)
        .is_some_and(|a| a.devices.keys().any(|bd| !linked.contains(bd)));
    let mut scan = 0;
    if settings & SETTING_CONNECTABLE != 0 || missing {
        scan |= SCAN_PAGE;
    }
    if settings & SETTING_DISCOVERABLE != 0 {
        scan |= SCAN_INQUIRY;
    }
    scan
}

/// The peers that controller `index` has BR/EDR links with.
fn linked(index: u16) -> Vec<[u8; 6]> {
    crate::pump::connections(index.into())
        .unwrap_or_default()
        .iter()
        .filter(|c| !c.le)
        .filter_map(|c| c.peer_addr.last_chunk::<6>().copied())
        .collect()
}

/// Write what the controller is to look for with `settings`, whether that
/// changes or not.
pub(super) fn apply_scan(index: u16, settings: u32) -> Result<(), u8> {
    let scan = scan_for(index, settings, &linked(index));
    issue(index, op::HCI_WRITE_SCAN_ENABLE, &[scan])?;
    note_scan(index, scan);
    Ok(())
}

/// The controller looks for `scan` from here on.
pub(super) fn note_scan(index: u16, scan: u8) {
    ACCEPTED.lock().entry(index).or_default().scan = scan;
}

/// What the controller is to look for now that it has BR/EDR links with
/// `linked`, if that is something else than before (Linux
/// `hci_update_scan_sync`).
pub(crate) fn scan_change(index: u16, linked: &[[u8; 6]]) -> Option<u8> {
    let settings = current_settings(index);
    let on = SETTING_POWERED | SETTING_BREDR;
    let known = ACCEPTED.lock().get(&index).map(|a| a.scan)?;
    let scan = scan_for(index, settings, linked);
    if settings & on != on || scan == known {
        return None;
    }
    note_scan(index, scan);
    Some(scan)
}

/// A device was added or removed.
pub(super) fn update_scan(index: u16) {
    if let Some(scan) = scan_change(index, &linked(index)) {
        let _ = issue(index, op::HCI_WRITE_SCAN_ENABLE, &[scan]);
    }
}

/// Forget the controller.
pub(super) fn forget(index: u16) {
    ACCEPTED.lock().remove(&index);
}

/// Test-only: forget all controllers.
pub(super) fn __test_reset() {
    ACCEPTED.lock().clear();
}
