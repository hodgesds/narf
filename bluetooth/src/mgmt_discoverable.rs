// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! SET_DISCOVERABLE (Linux v7.4 `set_discoverable`,
//! `hci_update_discoverable_sync`, `discov_off`): in general or for a limited
//! time, with a timeout that the pump keeps. In the limited mode the inquiry
//! access codes, the class of device and the Flags of SET_ADVERTISING say so.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use narf_filesystem::bluetooth::{publish_mgmt_event, MgmtSocket};
use narf_lib::sync::IrqSafeSpinLock;
use narf_time::Deadline;

use super::{
    adv_sets, advertise, advertising_mode, apply_advertising_with, apply_scan_enable, class,
    cmd_complete, cmd_status, current_settings, facts, issue, new_settings, op, privacy_mode,
    publish_but, set_setting_bit, DISCOVERING, OP_SET_DISCOVERABLE, PRIVACY_LIMITED, SETTING_BREDR,
    SETTING_CONNECTABLE, SETTING_DISCOVERABLE, SETTING_LE, SETTING_POWERED, STATUS_BUSY,
    STATUS_INVALID_INDEX, STATUS_INVALID_PARAMS, STATUS_NOT_POWERED, STATUS_REJECTED,
    STATUS_SUCCESS,
};
use crate::classic::{GIAC, LIAC};

/// What there is beyond the DISCOVERABLE setting.
#[derive(Clone, Copy, Debug, Default)]
struct State {
    /// The limited mode (Linux `HCI_LIMITED_DISCOVERABLE`).
    limited: bool,
    /// A timeout was given (Linux `hdev->discov_timeout`): a power-off ends
    /// it as well.
    timed: bool,
    /// When it is over.
    until: Option<Deadline>,
}

static STATES: IrqSafeSpinLock<BTreeMap<u16, State>> = IrqSafeSpinLock::new(BTreeMap::new());

fn with<R>(index: u16, f: impl FnOnce(&mut State) -> R) -> R {
    f(STATES.lock().entry(index).or_default())
}

/// Whether controller `index` is discoverable in the limited mode.
pub(super) fn limited(index: u16) -> bool {
    STATES.lock().get(&index).is_some_and(|s| s.limited)
}

/// When [`expire`] is to be asked.
pub(crate) fn next_timeout(index: u16) -> Option<Deadline> {
    STATES.lock().get(&index)?.until
}

/// End it after `seconds`, or not at all with 0. The pump looks at the time.
fn arm(index: u16, seconds: u16) {
    with(index, |s| {
        s.timed = seconds != 0;
        s.until = (seconds != 0).then(|| Deadline::after_ms(u64::from(seconds) * 1000));
    });
    crate::pump::kick(index as usize);
}

/// The time is over: this side is not discoverable any more, of which every
/// mgmt socket is told (Linux `discov_off`). True when the controller is to be
/// told of that.
pub(crate) fn expire(index: u16) -> bool {
    if !next_timeout(index).is_some_and(|until| until.expired()) {
        return false;
    }
    forget(index);
    let settings = set_setting_bit(index, SETTING_DISCOVERABLE, false);
    publish_mgmt_event(&new_settings(index, settings));
    true
}

/// SET_CONNECTABLE has switched it off, or a power-off if it had a timeout,
/// or the controller has gone.
pub(super) fn forget(index: u16) {
    STATES.lock().remove(&index);
}

/// What SET_ADVERTISING advertises makes way, and this side is not
/// discoverable from then on. The mgmt sockets are told when the time is over
/// (Linux `hci_pause_advertising_sync`).
pub(super) fn pause(index: u16) {
    let _ = set_setting_bit(index, SETTING_DISCOVERABLE, false);
    with(index, |s| {
        s.limited = false;
        s.timed = false;
    });
}

/// Whether a power-off ends it (Linux `hci_dev_close_sync`).
pub(super) fn is_timed(index: u16) -> bool {
    STATES.lock().get(&index).is_some_and(|s| s.timed)
}

/// Test-only: forget all controllers.
pub(super) fn __test_reset() {
    STATES.lock().clear();
}

/// Test-only: the time is over.
#[cfg(any(test, feature = "kernel-test"))]
pub(crate) fn __test_expire(index: u16) {
    with(index, |s| s.until = s.until.map(|_| Deadline::after_ms(0)));
}

/// SET_BONDABLE has changed the settings to `settings`: with limited privacy
/// the address of what SET_ADVERTISING shows depends on it while this side is
/// discoverable. The command does not fail for that (Linux `set_bondable`,
/// `hci_update_discoverable`).
pub(super) fn note_bondable(index: u16, settings: u32) {
    if advertising_mode(index) != 0
        && settings & SETTING_DISCOVERABLE != 0
        && privacy_mode(index) == PRIVACY_LIMITED
    {
        let _ = apply(index, settings);
    }
}

/// Have the controller do as `settings` say (Linux
/// `hci_update_discoverable_sync`).
fn apply(index: u16, settings: u32) -> Result<(), u8> {
    if settings & SETTING_BREDR != 0 {
        if settings & SETTING_DISCOVERABLE != 0 {
            write_access_codes(index)?;
        }
        apply_scan_enable(index, settings)?;
        class::update(index, settings)?;
    }
    // The instances have flags of their own.
    if advertising_mode(index) == 0 {
        return Ok(());
    }
    // With limited privacy the address depends on it as well.
    let limited = privacy_mode(index) == PRIVACY_LIMITED;
    let shown = if adv_sets::used(index) {
        adv_sets::show_flags(index, adv_sets::GLOBAL, settings)?;
        if limited {
            adv_sets::apply(index, adv_sets::GLOBAL, settings)
        } else {
            Ok(())
        }
    } else if let Some((opcode, params)) = advertise::new_flags(index, settings) {
        issue(index, opcode, &params).map(|_| ())
    } else if limited && !DISCOVERING.lock().contains_key(&index) {
        apply_advertising_with(index, settings)
    } else {
        // What goes on the air later shows it.
        Ok(())
    };
    match shown {
        // It waits for the end of a link.
        Err(STATUS_INVALID_PARAMS | STATUS_REJECTED) => Ok(()),
        shown => shown,
    }
}

/// The access codes whose inquiries are answered: in the limited mode the
/// limited one, and the general one if the controller takes two (Linux
/// `hci_write_iac_sync`).
fn write_access_codes(index: u16) -> Result<(), u8> {
    let codes: &[[u8; 3]] = if !limited(index) {
        &[GIAC]
    } else if facts::known(index).is_some_and(|f| f.access_codes >= 2) {
        &[LIAC, GIAC]
    } else {
        &[LIAC]
    };
    let mut params = alloc::vec![codes.len() as u8];
    params.extend(codes.iter().flatten());
    issue(index, op::HCI_WRITE_CURRENT_IAC_LAP, &params).map(|_| ())
}

/// SET_DISCOVERABLE (0x0006): `val (1) + timeout (2)`, in seconds: off, in
/// general, or in the limited mode, which needs a timeout. Only a controller
/// that is on takes one. Another timeout alone is no change of the settings.
pub(super) fn set(index: u16, from: MgmtSocket, params: &[u8]) -> Vec<u8> {
    let opcode = OP_SET_DISCOVERABLE;
    let refuse = |status| cmd_status(index, opcode, status);
    if (index as usize) >= crate::controller::controller_count() {
        return refuse(STATUS_INVALID_INDEX);
    }
    let [val, low, high, ..] = *params else {
        return refuse(STATUS_INVALID_PARAMS);
    };
    let settings = current_settings(index);
    if settings & (SETTING_LE | SETTING_BREDR) == 0 {
        return refuse(STATUS_REJECTED);
    }
    let timeout = u16::from_le_bytes([low, high]);
    if val > 2 || (val == 0 && timeout != 0) || (val == 2 && timeout == 0) {
        return refuse(STATUS_INVALID_PARAMS);
    }
    let powered = settings & SETTING_POWERED != 0;
    if !powered && timeout != 0 {
        return refuse(STATUS_NOT_POWERED);
    }
    if settings & SETTING_CONNECTABLE == 0 {
        return refuse(STATUS_REJECTED);
    }
    if crate::pump::advertising_is_paused(index as usize) {
        return refuse(STATUS_BUSY);
    }
    let answer =
        |settings: u32| cmd_complete(index, opcode, STATUS_SUCCESS, &settings.to_le_bytes());
    let on = val != 0;
    let was_on = settings & SETTING_DISCOVERABLE != 0;
    if !powered {
        let new = set_setting_bit(index, SETTING_DISCOVERABLE, on);
        if on != was_on {
            publish_but(from, &new_settings(index, new));
        }
        return answer(new);
    }
    let limited = val == 2;
    if on == was_on && limited == self::limited(index) {
        arm(index, timeout);
        return answer(settings);
    }
    let before = with(index, |s| {
        let new = State {
            limited,
            ..State::default()
        };
        core::mem::replace(s, new)
    });
    let new = if on {
        settings | SETTING_DISCOVERABLE
    } else {
        settings & !SETTING_DISCOVERABLE
    };
    if let Err(status) = apply(index, new) {
        with(index, |s| *s = before);
        return refuse(status);
    }
    let new = set_setting_bit(index, SETTING_DISCOVERABLE, on);
    arm(index, timeout);
    publish_but(from, &new_settings(index, new));
    answer(new)
}
