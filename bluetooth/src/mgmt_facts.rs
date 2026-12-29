// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What a controller can do beyond what its bring-up reads (Linux v7.4
//! `hci_init_stage_sync`). It is asked once, at its first power-on or when
//! mgmt has to know before that, and never by the pump.

use alloc::collections::BTreeMap;

use narf_lib::sync::SharedRegistryLock;

use super::{controller, issue, op};

/// LMP feature bit 5 (Vol 2 Part C §3.3), Role Switch, bit 37, BR/EDR Not
/// Supported, and bit 38, LE (Linux `LMP_RSWITCH`, `LMP_NO_BREDR`, `LMP_LE`).
const LMP_ROLE_SWITCH: (usize, u8) = (0, 0x20);
const LMP_NO_BREDR: (usize, u8) = (4, 0x20);
const LMP_LE: (usize, u8) = (4, 0x40);

/// The LMP features of a controller, page 0, and how it advertises.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Facts {
    pub(crate) lmp: [u8; 8],
    /// The power that it advertises with, in dBm (Linux `adv_tx_power`), or
    /// 127 where it does not say.
    pub(crate) adv_tx_power: i8,
    /// To how many inquiry access codes it answers at once (Linux
    /// `hdev->num_iac`).
    pub(crate) access_codes: u8,
    /// How many advertising sets it has, and with that how many instances
    /// there may be (Linux `le_num_of_adv_sets`).
    pub(crate) adv_sets: u8,
}

/// The instances of a controller without advertising sets (Linux
/// `HCI_MAX_ADV_INSTANCES`).
pub(super) const MAX_INSTANCES: u8 = 5;

/// The most advertising sets that a controller can have (§7.8.58).
const MAX_SETS: u8 = 0xF0;

impl Default for Facts {
    fn default() -> Self {
        Self {
            lmp: [0; 8],
            // Linux `HCI_TX_POWER_INVALID`.
            adv_tx_power: 127,
            access_codes: 1,
            adv_sets: MAX_INSTANCES,
        }
    }
}

impl Facts {
    fn has(&self, (octet, bit): (usize, u8)) -> bool {
        self.lmp[octet] & bit != 0
    }

    /// It can switch roles on a BR/EDR link (Linux `lmp_rswitch_capable`).
    pub(crate) fn switches_roles(&self) -> bool {
        self.has(LMP_ROLE_SWITCH)
    }

    /// It does BR/EDR (Linux `lmp_bredr_capable`).
    pub(crate) fn does_bredr(&self) -> bool {
        !self.has(LMP_NO_BREDR)
    }

    /// It does LE (Linux `lmp_le_capable`).
    pub(crate) fn does_le(&self) -> bool {
        self.has(LMP_LE)
    }
}

/// Whether controller `index` advertises with the extended commands, and with
/// these alone (Linux `ext_adv_capable`).
pub(crate) fn extended_advertising(index: u16) -> bool {
    controller(index)
        .is_some_and(|c| crate::gap::supports_extended_advertising(&c.info().le_features))
}

static FACTS: SharedRegistryLock<BTreeMap<u16, Facts>> = SharedRegistryLock::new(BTreeMap::new());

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
    // Status, access codes (§7.3.43).
    if facts.does_bredr() {
        let codes = issue(index, op::HCI_READ_NUMBER_OF_SUPPORTED_IAC, &[]);
        if let Ok([_, codes, ..]) = codes.as_deref() {
            facts.access_codes = *codes;
        }
    }
    // Status, TX power (§7.8.6), or status, sets (§7.8.58). A controller with
    // LE Extended Advertising takes the former and the extended commands not
    // together (§3.1.1).
    if extended_advertising(index) {
        let sets = issue(
            index,
            op::HCI_LE_READ_NUMBER_OF_SUPPORTED_ADVERTISING_SETS,
            &[],
        );
        if let Ok([_, sets, ..]) = sets.as_deref() {
            facts.adv_sets = (*sets).min(MAX_SETS);
        }
    } else {
        let power = issue(index, op::HCI_LE_READ_ADVERTISING_CHANNEL_TX_POWER, &[]);
        if let Ok([_, power, ..]) = power.as_deref() {
            facts.adv_tx_power = *power as i8;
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
