// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/mediatek/mt76/ See LICENSES.md.

//! System sleep for the module build (`mt76.ko`): the polled device-PM
//! protocol, kept free of the KABI so the built-in kernel tests can pin
//! it. Built in, the driver registers with the kernel's system-PM
//! coordinator directly. A module registers one polled C callback per
//! device instead (`narf_register_device_pm`, `modules/src/module_pm.rs`):
//! the first SUSPEND or RESUME call starts the work on the module
//! executor and returns [`IN_PROGRESS`]; the kernel calls again about
//! every millisecond until the work's result comes back. WoWLAN is not
//! carried by the module build: no wake configuration is advertised or
//! armed, so every suspend is the cold, non-WoW path and no wake source
//! is claimed (the wake side fails closed).

use crate::platform::IrqSafeSpinLock;

/// `narf_register_device_pm` events (`modules/src/module_pm.rs`).
pub mod event {
    /// Prepare for system sleep; the callback's `arg` is the target
    /// code (0 = S0Idle, 3 = S3, 4 = S4).
    pub const SUSPEND: u32 = 1;
    /// Undo a completed SUSPEND.
    pub const RESUME: u32 = 2;
    /// Reboot or power-off.
    pub const SHUTDOWN: u32 = 3;
}

/// SUSPEND / RESUME return: started or still running; call again.
pub const IN_PROGRESS: i32 = 1;

const EBUSY: i32 = -16;
const EINVAL: i32 = -22;

/// What one device-PM callback event asks the driver to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// Quiesce the radio for system sleep (cold, non-WoW).
    Suspend,
    /// Undo a completed suspend.
    Resume,
    /// Reboot or power-off; no built-in shutdown hook exists for this
    /// driver, so the module answers 0 and does nothing.
    Shutdown,
    /// Not a device-PM event: `-EINVAL`, nothing runs.
    Reject,
}

/// Map a callback event to its action. Unknown events fail closed.
pub fn action(event: u32) -> Action {
    match event {
        event::SUSPEND => Action::Suspend,
        event::RESUME => Action::Resume,
        event::SHUTDOWN => Action::Shutdown,
        _ => Action::Reject,
    }
}

/// The errno a rejected event answers.
pub const fn reject_errno() -> i32 {
    EINVAL
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PmOp {
    Idle,
    Running(u32),
    Done(u32, i32),
}

/// The module side of the polled suspend/resume protocol (the ath11k
/// `ko_policy::PolledPm` contract): the first call for a phase starts
/// its work, which reports its errno through [`Self::finish`]; the next
/// call collects it. A call for another phase while one is still
/// running is `-EBUSY` (a retryable suspend abort, `module_pm.rs`).
#[derive(Debug)]
pub struct PolledPm {
    state: IrqSafeSpinLock<PmOp>,
}

impl PolledPm {
    pub const fn new() -> Self {
        Self {
            state: IrqSafeSpinLock::new(PmOp::Idle),
        }
    }

    /// One callback for `event`. `start` runs once per phase, without
    /// the state lock held, and must lead to exactly one
    /// [`Self::finish`].
    pub fn poll(&self, event: u32, start: impl FnOnce()) -> i32 {
        {
            let mut state = self.state.lock();
            match *state {
                PmOp::Idle => *state = PmOp::Running(event),
                PmOp::Running(e) if e == event => return IN_PROGRESS,
                PmOp::Done(e, rc) if e == event => {
                    *state = PmOp::Idle;
                    return rc;
                }
                _ => return EBUSY,
            }
        }
        start();
        // The work may have completed synchronously.
        let mut state = self.state.lock();
        match *state {
            PmOp::Done(e, rc) if e == event => {
                *state = PmOp::Idle;
                rc
            }
            _ => IN_PROGRESS,
        }
    }

    /// The phase's work ended with `rc` (0 or a negative errno).
    /// Ignored unless that phase is the one running.
    pub fn finish(&self, event: u32, rc: i32) {
        let mut state = self.state.lock();
        if *state == PmOp::Running(event) {
            *state = PmOp::Done(event, rc);
        }
    }
}

impl Default for PolledPm {
    fn default() -> Self {
        Self::new()
    }
}

// mt76 gates its kernel tests on `builtin` (which already depends on
// narf-kernel-test), unlike siblings with a dedicated kernel-test feature.
#[cfg(feature = "builtin")]
#[path = "module_pm_tests.rs"]
mod tests;
