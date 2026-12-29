// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The Class of Device (Linux v7.4 `set_dev_class`, `hci_update_class_sync`,
//! `__mgmt_power_off`). While a controller is on it has the class that
//! userspace gave with SET_DEV_CLASS, or none, and while it is off its class is
//! 0, of which the mgmt sockets are told.
//!
//! A class is least significant octet first, as it is sent: the minor device
//! class, the major one, and the service classes, of which mgmt names none.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use narf_filesystem::bluetooth::{publish_mgmt_event, MgmtSocket};
use narf_lib::sync::SharedRegistryLock;

use super::{
    class_of_dev_changed, cmd_complete, cmd_status, controller, current_settings, discoverable,
    ext_info, facts, issue, op, OP_SET_DEV_CLASS, SETTING_BREDR, SETTING_POWERED, STATUS_FAILED,
    STATUS_INVALID_INDEX, STATUS_INVALID_PARAMS, STATUS_NOT_SUPPORTED, STATUS_SUCCESS,
};

/// What SET_DEV_CLASS gave: the minor and the major device class (Linux
/// `hdev->minor_class`, `hdev->major_class`).
static CLASSES: SharedRegistryLock<BTreeMap<u16, [u8; 2]>> =
    SharedRegistryLock::new(BTreeMap::new());

/// Limited Discoverable Mode, bit 13 of the class.
const LIMITED: u8 = 0x20;

/// The class that controller `index` is to have.
fn wanted(index: u16) -> [u8; 3] {
    let [minor, mut major] = CLASSES.lock().get(&index).copied().unwrap_or_default();
    if discoverable::limited(index) {
        major |= LIMITED;
    }
    [minor, major, 0]
}

/// Tell every mgmt socket of `class`.
fn tell(index: u16, class: [u8; 3]) {
    publish_mgmt_event(&class_of_dev_changed(index, class));
    ext_info::changed(index, MgmtSocket::NONE);
}

/// Take over the class that a reset has left the controller with.
pub(super) fn read(index: u16) -> Result<(), u8> {
    let ret = issue(index, op::HCI_READ_CLASS_OF_DEVICE, &[])?;
    let class = ret.get(1..).and_then(|r| r.first_chunk::<3>());
    let ctrl = controller(index).ok_or(STATUS_INVALID_INDEX)?;
    ctrl.set_dev_class(*class.ok_or(STATUS_FAILED)?);
    Ok(())
}

/// The class to give to the controller, if that has another.
pub(crate) fn change(index: u16, settings: u32) -> Option<[u8; 3]> {
    let class = wanted(index);
    let differs = controller(index)?.info().dev_class != class;
    (differs && settings & SETTING_BREDR != 0).then_some(class)
}

/// The controller has the class `class` from now on: tell the mgmt sockets.
pub(crate) fn given(index: u16, class: [u8; 3]) {
    if let Some(ctrl) = controller(index) {
        ctrl.set_dev_class(class);
        tell(index, class);
    }
}

/// Give the controller its class if it has another, and tell the mgmt sockets
/// (Linux `hci_update_class_sync`).
pub(super) fn update(index: u16, settings: u32) -> Result<(), u8> {
    if let Some(class) = change(index, settings) {
        issue(index, op::HCI_WRITE_CLASS_OF_DEVICE, &class)?;
        given(index, class);
    }
    Ok(())
}

/// The controller is off, and has no class any more (Linux
/// `__mgmt_power_off`). As there, EXT_INFO_CHANGED still shows the one it had.
pub(super) fn power_off(index: u16) {
    let Some(ctrl) = controller(index) else {
        return;
    };
    if ctrl.info().dev_class != [0; 3] {
        tell(index, [0; 3]);
        ctrl.set_dev_class([0; 3]);
    }
}

/// SET_DEV_CLASS (0x000e, Linux `set_dev_class`): `major (1) + minor (1)`. The
/// answer is the class that the controller has: while it is off that is 0, and
/// it gets the new one at the power-on. One that refuses the class keeps the
/// one from before, which is the answer with the status then.
pub(super) fn set(index: u16, params: &[u8]) -> Vec<u8> {
    let refuse = |status| cmd_status(index, OP_SET_DEV_CLASS, status);
    let Some(ctrl) = controller(index) else {
        return refuse(STATUS_INVALID_INDEX);
    };
    let [major, minor, ..] = *params else {
        return refuse(STATUS_INVALID_PARAMS);
    };
    if facts::known(index).is_some_and(|f| !f.does_bredr()) {
        return refuse(STATUS_NOT_SUPPORTED);
    }
    // The format type 0, and no service class.
    if minor & 0x03 != 0 || major & 0xE0 != 0 {
        return refuse(STATUS_INVALID_PARAMS);
    }
    CLASSES.lock().insert(index, [minor, major]);
    let settings = current_settings(index);
    let status = if settings & SETTING_POWERED == 0 {
        STATUS_SUCCESS
    } else {
        update(index, settings).err().unwrap_or(STATUS_SUCCESS)
    };
    let class = ctrl.info().dev_class;
    cmd_complete(index, OP_SET_DEV_CLASS, status, &class)
}

/// Forget the controller.
pub(super) fn forget(index: u16) {
    CLASSES.lock().remove(&index);
}

/// Test-only: forget all controllers.
pub(super) fn __test_reset() {
    CLASSES.lock().clear();
}
