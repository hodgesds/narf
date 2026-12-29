// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! mgmt SET_SECURE_CONN (0x002d, Linux `set_secure_conn`): whether a
//! controller pairs with Secure Connections, and whether with nothing else.
//! A peer that does not do them gets LE legacy pairing, or in Secure
//! Connections Only mode none.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use narf_filesystem::bluetooth::MgmtSocket;
use narf_lib::sync::SharedRegistryLock;

use super::{
    cmd_complete, cmd_status, controller, current_settings, hci_status, issue, new_settings, op,
    publish_but, set_setting_bit, BringupError, OP_SET_SECURE_CONN, SETTING_BREDR, SETTING_LE,
    SETTING_POWERED, SETTING_SECURE_CONN, SETTING_SSP, STATUS_INVALID_INDEX, STATUS_INVALID_PARAMS,
    STATUS_NOT_SUPPORTED, STATUS_REJECTED, STATUS_SUCCESS,
};
use crate::smp::SecureConnections;

/// Controllers in Secure Connections Only mode (Linux `HCI_SC_ONLY`).
static SECURE_CONN_ONLY: SharedRegistryLock<BTreeSet<u16>> =
    SharedRegistryLock::new(BTreeSet::new());

/// See [`leaves_out_mitm`].
static NO_MITM: SharedRegistryLock<BTreeSet<u16>> = SharedRegistryLock::new(BTreeSet::new());

/// See [`forces_bredr_smp`].
static BREDR_SMP: SharedRegistryLock<BTreeSet<u16>> = SharedRegistryLock::new(BTreeSet::new());

/// What is known of [`capable`].
static CAPABLE: SharedRegistryLock<BTreeMap<u16, bool>> = SharedRegistryLock::new(BTreeMap::new());

/// What SET_SECURE_CONN has set for controller `index`.
pub(crate) fn secure_connections(index: u16) -> SecureConnections {
    if current_settings(index) & SETTING_SECURE_CONN == 0 {
        SecureConnections::Off
    } else if SECURE_CONN_ONLY.lock().contains(&index) {
        SecureConnections::Only
    } else {
        SecureConnections::On
    }
}

/// Whether controller `index` does LE (mgmt SET_LE).
pub(crate) fn low_energy(index: u16) -> bool {
    current_settings(index) & SETTING_LE != 0
}

/// Whether controller `index` itself does Secure Connections on BR/EDR
/// (Linux `lmp_sc_capable`). Its power-on has shown it; before the first one
/// its LMP features page 2 is read.
pub(super) fn capable(index: u16) -> bool {
    if let Some(known) = CAPABLE.lock().get(&index).copied() {
        return known;
    }
    // Status, page, last page, features.
    let page = issue(index, op::HCI_READ_LOCAL_EXTENDED_FEATURES, &[2]);
    let capable = page.is_ok_and(|p| p.get(1) == Some(&2) && p.get(4).is_some_and(|b| b & 1 != 0));
    CAPABLE.lock().insert(index, capable);
    capable
}

/// Whether controller `index` is known not to be [`capable`]. Asks it nothing.
pub(crate) fn lacks_bredr_secure(index: u16) -> bool {
    CAPABLE.lock().get(&index) == Some(&false)
}

/// Whether BR/EDR pairings of controller `index` use Secure Connections
/// (Linux `bredr_sc_enabled`).
pub(crate) fn bredr_secure(index: u16) -> bool {
    secure_connections(index) != SecureConnections::Off && capable(index)
}

/// Tell the controller whether to do Secure Connections on BR/EDR. One that
/// does not know the command does not do them, which is no failure.
pub(super) fn apply(index: u16, on: bool) -> Result<(), u8> {
    let ctrl = controller(index).ok_or(STATUS_INVALID_INDEX)?;
    let opcode = op::HCI_WRITE_SECURE_CONNECTIONS_HOST_SUPPORT;
    let capable = match ctrl.issue_command(opcode, &[u8::from(on)]) {
        Ok(_) => true,
        Err(BringupError::BadStatus { .. }) => false,
        Err(e) => return Err(hci_status(&e)),
    };
    CAPABLE.lock().insert(index, capable);
    Ok(())
}

/// SET_SECURE_CONN (Linux `set_secure_conn`): 0x00 off, 0x01 on, 0x02 on and
/// nothing else. NOT_SUPPORTED for a controller that does neither Secure
/// Connections on BR/EDR nor LE, REJECTED while one that does the first has
/// BR/EDR on and Simple Pairing off. Such a controller is told while it is
/// powered. The settings bit says whether they are on.
pub(super) fn set_secure_conn(index: u16, from: MgmtSocket, params: &[u8]) -> Vec<u8> {
    let refuse = |status| cmd_status(index, OP_SET_SECURE_CONN, status);
    if usize::from(index) >= controller::controller_count() {
        return refuse(STATUS_INVALID_INDEX);
    }
    let Some(&mode) = params.first() else {
        return refuse(STATUS_INVALID_PARAMS);
    };
    let capable = capable(index);
    if !capable && !low_energy(index) {
        return refuse(STATUS_NOT_SUPPORTED);
    }
    let settings = current_settings(index);
    let bredr = capable && settings & SETTING_BREDR != 0;
    if bredr && settings & SETTING_SSP == 0 {
        return refuse(STATUS_REJECTED);
    }
    let new = match mode {
        0 => SecureConnections::Off,
        1 => SecureConnections::On,
        2 => SecureConnections::Only,
        _ => return refuse(STATUS_INVALID_PARAMS),
    };
    let old = secure_connections(index);
    let on = new != SecureConnections::Off;
    let mut told = on != (old != SecureConnections::Off);
    if bredr && settings & SETTING_POWERED != 0 && new != old {
        let write = op::HCI_WRITE_SECURE_CONNECTIONS_HOST_SUPPORT;
        if let Err(status) = issue(index, write, &[u8::from(on)]) {
            return refuse(status);
        }
        told = true;
    }
    if new == SecureConnections::Only {
        SECURE_CONN_ONLY.lock().insert(index);
    } else {
        SECURE_CONN_ONLY.lock().remove(&index);
    }
    let settings = set_setting_bit(index, SETTING_SECURE_CONN, on);
    if told {
        publish_but(from, &new_settings(index, settings));
    }
    cmd_complete(
        index,
        OP_SET_SECURE_CONN,
        STATUS_SUCCESS,
        &settings.to_le_bytes(),
    )
}

/// Whether pairings that controller `index` asks for leave out the wish for
/// protection against a middleman (Linux `HCI_FORCE_NO_MITM`, debugfs
/// `force_no_mitm`).
pub(crate) fn leaves_out_mitm(index: u16) -> bool {
    NO_MITM.lock().contains(&index)
}

/// Set [`leaves_out_mitm`].
pub(crate) fn leave_out_mitm(index: u16, on: bool) {
    if on {
        NO_MITM.lock().insert(index);
    } else {
        NO_MITM.lock().remove(&index);
    }
}

/// Whether controller `index` has the Security Manager channel on BR/EDR
/// links whatever these are encrypted with (Linux `HCI_FORCE_BREDR_SMP`,
/// debugfs `force_bredr_smp`), for a controller that is not [`capable`].
pub(crate) fn forces_bredr_smp(index: u16) -> bool {
    BREDR_SMP.lock().contains(&index)
}

/// Set [`forces_bredr_smp`].
pub(crate) fn force_bredr_smp(index: u16, on: bool) {
    if on {
        BREDR_SMP.lock().insert(index);
    } else {
        BREDR_SMP.lock().remove(&index);
    }
}

/// Forget the controller.
pub(super) fn forget(index: u16) {
    SECURE_CONN_ONLY.lock().remove(&index);
    CAPABLE.lock().remove(&index);
    NO_MITM.lock().remove(&index);
    BREDR_SMP.lock().remove(&index);
}

/// Test-only: say whether controller `index` does Secure Connections on
/// BR/EDR.
#[cfg(any(test, feature = "kernel-test"))]
pub(crate) fn __test_set_capable(index: u16, capable: bool) {
    CAPABLE.lock().insert(index, capable);
}

/// Test-only: forget all modes.
pub(super) fn __test_reset() {
    SECURE_CONN_ONLY.lock().clear();
    CAPABLE.lock().clear();
    NO_MITM.lock().clear();
    BREDR_SMP.lock().clear();
}

/// Test-only: have controller `index` pair with `mode`, as if userspace had
/// set it before.
#[cfg(any(test, feature = "kernel-test"))]
pub(crate) fn __test_set_secure_conn(index: u16, mode: SecureConnections) {
    set_setting_bit(index, SETTING_SECURE_CONN, mode != SecureConnections::Off);
    let mut only = SECURE_CONN_ONLY.lock();
    if mode == SecureConnections::Only {
        only.insert(index);
    } else {
        only.remove(&index);
    }
}
