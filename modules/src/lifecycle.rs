// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Module lifecycle state machine.
//!
//! Linux ref: `linux/include/linux/module.h::module_state` and
//! `linux/kernel/module/main.c::do_init_module` (`main.c:2845`).
//!
//! NARF state transitions are stricter and explicit-failure-only —
//! there's no fallback "module is dead but still in the list":
//!
//! ```text
//!  Loading ──init Ok──▶ Live ──rmmod──▶ Going ──exit────▶ Dead
//!     │                   │                                ▲
//!     └──init Err─────────┴── domain fault ──▶ Quarantined ┘
//! ```
//!
//! `Quarantined` is terminal until reboot: a contained
//! domain-enforcement fault (#4011 S2) abandoned the module's frames,
//! so its exit handler must never run and its image must never be
//! unmapped while registrations may still point into it. The call
//! gate and the provider pin both admit only `Live`, so a quarantined
//! module is unreachable; what it held is leaked, deliberately.

/// Fixed ABI for `narf_module_init`. Returns 0 on success, negative
/// error code on failure.
pub type ModuleInitFn = unsafe extern "C" fn() -> i32;

/// Fixed ABI for `narf_module_exit`.
pub type ModuleExitFn = unsafe extern "C" fn();

/// Module state.
///
/// Linux equivalent: `enum module_state` in `include/linux/module.h:364`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ModuleState {
    /// ELF parsed + memory allocated + relocations applied. The
    /// `init` function has not yet been called.
    Loading,
    /// `init` returned `Ok(0)`. Module is operational.
    Live,
    /// `rmmod` issued; `exit` is about to be (or is being) called.
    Going,
    /// `exit` returned. Memory pending free; refcount is 0.
    Dead,
    /// A contained domain-enforcement fault abandoned this module's
    /// frames. Never entered again, never unmapped; see module docs.
    Quarantined,
}

impl ModuleState {
    pub const fn as_str(self) -> &'static str {
        match self {
            ModuleState::Loading => "Loading",
            ModuleState::Live => "Live",
            ModuleState::Going => "Going",
            ModuleState::Dead => "Dead",
            ModuleState::Quarantined => "Quarantined",
        }
    }
}

/// Errors from a state transition attempt.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum LifecycleError {
    /// `init` returned a non-zero status code (the value is the
    /// returned i32).
    InitFailed(i32),
    /// `rmmod` issued while refcount > 0.
    Busy(usize),
    /// Transition request didn't match current state (e.g. tried to
    /// re-init a Live module).
    BadState { from: ModuleState, to: ModuleState },
    /// A contained domain-enforcement fault (#4011 S2) abandoned the
    /// entry point's frames; the module is `Quarantined`. Carries the
    /// faulting address for the log line.
    Faulted { addr: u64 },
}
