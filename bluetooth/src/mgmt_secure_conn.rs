// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! mgmt SET_SECURE_CONN (0x002d, Linux `set_secure_conn`): whether a
//! controller pairs with Secure Connections, and whether with nothing else.
//! A peer that does not do them gets LE legacy pairing, or in Secure
//! Connections Only mode none.

use alloc::collections::BTreeSet;
use alloc::vec::Vec;

use narf_filesystem::bluetooth::MgmtSocket;
use narf_lib::sync::IrqSafeSpinLock;

use super::{
    cmd_status, controller, current_settings, set_mode, EV_CMD_COMPLETE, OP_SET_SECURE_CONN,
    SETTING_LE, SETTING_SECURE_CONN, STATUS_INVALID_INDEX, STATUS_INVALID_PARAMS,
};
use crate::smp::SecureConnections;

/// Controllers in Secure Connections Only mode (Linux `HCI_SC_ONLY`).
static SECURE_CONN_ONLY: IrqSafeSpinLock<BTreeSet<u16>> = IrqSafeSpinLock::new(BTreeSet::new());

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

/// SET_SECURE_CONN: 0x00 off, 0x01 on, 0x02 on and nothing else. The setting
/// bit says whether they are on; the controller is told of that alone.
pub(super) fn set_secure_conn(index: u16, from: MgmtSocket, params: &[u8]) -> Vec<u8> {
    if usize::from(index) >= controller::controller_count() {
        return cmd_status(index, OP_SET_SECURE_CONN, STATUS_INVALID_INDEX);
    }
    let Some(&mode @ 0..=2) = params.first() else {
        return cmd_status(index, OP_SET_SECURE_CONN, STATUS_INVALID_PARAMS);
    };
    let on = u8::from(mode != 0);
    let reply = set_mode(
        index,
        from,
        OP_SET_SECURE_CONN,
        &[on],
        SETTING_SECURE_CONN,
        1,
    );
    // Anything else is a Command Status with the reason.
    if reply.starts_with(&EV_CMD_COMPLETE.to_le_bytes()) {
        let mut only = SECURE_CONN_ONLY.lock();
        if mode == 2 {
            only.insert(index);
        } else {
            only.remove(&index);
        }
    }
    reply
}

/// Test-only: forget all modes.
pub(super) fn __test_reset() {
    SECURE_CONN_ONLY.lock().clear();
}

/// Test-only: have controller `index` pair with `mode`, as if userspace had
/// set it before.
#[cfg(any(test, feature = "kernel-test"))]
pub(crate) fn __test_set_secure_conn(index: u16, mode: SecureConnections) {
    super::set_setting_bit(index, SETTING_SECURE_CONN, mode != SecureConnections::Off);
    let mut only = SECURE_CONN_ONLY.lock();
    if mode == SecureConnections::Only {
        only.insert(index);
    } else {
        only.remove(&index);
    }
}
