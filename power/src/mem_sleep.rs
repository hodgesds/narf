// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What a `mem` sleep request means: Linux `mem_sleep_current`
//! (`kernel/power/suspend.c`), shown and set through `/sys/power/mem_sleep`
//! (`kernel/power/main.c::mem_sleep_show` / `mem_sleep_store`).
//!
//! The choices are the suspend variants this kernel implements:
//! `s2idle` ([`crate::s2idle`]) and `deep` (ACPI S3, [`crate::suspend`]).
//! Linux's `shallow` (standby, S1) has no platform path here, so it is
//! never offered. [`resolve`] maps a `mem` request onto the chosen state
//! where requests enter the policy path ([`crate::sleep_request`]), as
//! Linux's `state_store` does (`if (state == PM_SUSPEND_MEM) state =
//! mem_sleep_current`).
//!
//! The default follows Linux: `mem_sleep_default=` on the command line
//! (`mem_sleep_default_setup`), else `deep` when S3 exists
//! (`suspend_set_ops`), except that a firmware declaring low-power S0 idle
//! with an attached LPS0 device defaults to `s2idle`
//! (`drivers/acpi/x86/s2idle.c::lps0_device_attach`).
//!
//! LINUX-GAP: Linux always lists `s2idle`. Here a variant counts only while it
//! can be entered ([`crate::s2idle::s2idle_available`] says why); with none,
//! nothing is listed and `mem` is not a state either.

use core::sync::atomic::{AtomicU8, Ordering};

use crate::sleep_request::SleepState;

/// A suspend variant `mem` can mean (`mem_sleep_states[]`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MemSleep {
    /// `PM_SUSPEND_TO_IDLE`, label `s2idle`.
    S2idle,
    /// `PM_SUSPEND_MEM`, label `deep`.
    Deep,
}

impl MemSleep {
    /// Every variant, in Linux's `PM_SUSPEND_MIN..PM_SUSPEND_MAX` order.
    pub const ALL: [MemSleep; 2] = [MemSleep::S2idle, MemSleep::Deep];

    /// The `mem_sleep_labels[]` entry.
    pub fn label(self) -> &'static str {
        match self {
            MemSleep::S2idle => "s2idle",
            MemSleep::Deep => "deep",
        }
    }

    /// Whether the platform offers this variant (`mem_sleep_states[i]`
    /// non-NULL): it can be entered now.
    pub fn supported(self) -> bool {
        match self {
            MemSleep::S2idle => crate::s2idle::s2idle_available(),
            MemSleep::Deep => crate::suspend::s3_available(),
        }
    }

    /// The sleep state a `mem` request becomes.
    pub fn target(self) -> SleepState {
        match self {
            MemSleep::S2idle => SleepState::Freeze,
            MemSleep::Deep => SleepState::Mem,
        }
    }

    fn encode(self) -> u8 {
        match self {
            MemSleep::S2idle => 1,
            MemSleep::Deep => 2,
        }
    }
}

/// The written choice: 0 until `/sys/power/mem_sleep` is written, then
/// [`MemSleep::encode`].
static CURRENT: AtomicU8 = AtomicU8::new(0);

/// Linux's boot-time `mem_sleep_current`.
pub fn default_mem_sleep() -> MemSleep {
    // mem_sleep_default= wins when the platform offers that state.
    let wanted = narf_boot::args().value("mem_sleep_default");
    if let Some(state) = MemSleep::ALL
        .into_iter()
        .find(|s| Some(s.label()) == wanted && s.supported())
    {
        return state;
    }
    let low_power_s0 = narf_acpi::fadt_pm().is_some_and(|fadt| fadt.low_power_s0);
    let prefer_s2idle = low_power_s0 && crate::lps0::attached() && MemSleep::S2idle.supported();
    if MemSleep::Deep.supported() && !prefer_s2idle {
        MemSleep::Deep
    } else {
        MemSleep::S2idle
    }
}

/// `mem_sleep_current`. A written choice that is no longer offered gives way
/// to the default.
pub fn current() -> MemSleep {
    let chosen = match CURRENT.load(Ordering::Acquire) {
        1 => Some(MemSleep::S2idle),
        2 => Some(MemSleep::Deep),
        _ => None,
    };
    chosen
        .filter(|state| state.supported())
        .unwrap_or_else(default_mem_sleep)
}

/// `mem_sleep_store`'s update: only an offered variant can be chosen
/// (`decode_suspend_state` matches `mem_sleep_states[]`, not the labels).
pub fn set(state: MemSleep) -> Result<(), ()> {
    if !state.supported() {
        return Err(());
    }
    CURRENT.store(state.encode(), Ordering::Release);
    Ok(())
}

/// A `mem` request becomes the chosen variant; anything else is unchanged.
pub fn resolve(state: SleepState) -> SleepState {
    match state {
        SleepState::Mem => current().target(),
        other => other,
    }
}

/// Drop a written choice, back to [`default_mem_sleep`].
#[doc(hidden)]
pub fn __reset_for_test() {
    CURRENT.store(0, Ordering::Release);
}
