// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What a controller can do beyond what its bring-up reads (Linux v7.4
//! `hci_init_stage_sync`). It is asked once, at its first power-on or when
//! mgmt has to know before that, and never by the pump.

use alloc::collections::BTreeMap;

use narf_lib::sync::IrqSafeSpinLock;

use super::{issue, op};

/// LMP feature bit 5 (Vol 2 Part C §3.3), Role Switch, and bit 38, LE
/// (Linux `LMP_RSWITCH`, `LMP_LE`).
const LMP_ROLE_SWITCH: (usize, u8) = (0, 0x20);
const LMP_LE: (usize, u8) = (4, 0x40);

/// The LMP features of a controller, page 0.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Facts {
    pub(crate) lmp: [u8; 8],
}

impl Facts {
    fn has(&self, (octet, bit): (usize, u8)) -> bool {
        self.lmp[octet] & bit != 0
    }

    /// It can switch roles on a BR/EDR link (Linux `lmp_rswitch_capable`).
    pub(crate) fn switches_roles(&self) -> bool {
        self.has(LMP_ROLE_SWITCH)
    }

    /// It does LE (Linux `lmp_le_capable`).
    pub(crate) fn does_le(&self) -> bool {
        self.has(LMP_LE)
    }
}

static FACTS: IrqSafeSpinLock<BTreeMap<u16, Facts>> = IrqSafeSpinLock::new(BTreeMap::new());

/// What is known of controller `index`. Asks it nothing.
pub(crate) fn known(index: u16) -> Option<Facts> {
    FACTS.lock().get(&index).copied()
}

/// What controller `index` can do. The first call asks it, and waits.
pub(super) fn learn(index: u16) -> Facts {
    if let Some(facts) = known(index) {
        return facts;
    }
    let mut facts = Facts::default();
    // Status, features.
    if let Ok(ret) = issue(index, op::HCI_READ_LOCAL_SUPPORTED_FEATURES, &[]) {
        if let Some(lmp) = ret.get(1..).and_then(|r| r.first_chunk()) {
            facts.lmp = *lmp;
        }
    }
    FACTS.lock().insert(index, facts);
    facts
}

/// Forget the controller.
pub(super) fn forget(index: u16) {
    FACTS.lock().remove(&index);
}

/// Test-only: say what controller `index` can do.
#[cfg(any(test, feature = "kernel-test"))]
pub(crate) fn __test_set(index: u16, facts: Facts) {
    FACTS.lock().insert(index, facts);
}

/// Test-only: forget all controllers.
pub(super) fn __test_reset() {
    FACTS.lock().clear();
}
