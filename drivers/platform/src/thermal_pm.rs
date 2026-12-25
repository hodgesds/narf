// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Suspend/resume lifecycle for the platform thermal/fan surface (#916).
//!
//! Before this module, no thermal-zone, fan, or EC component in
//! `drivers/platform` registered with `power::device_pm`, and the
//! thermal registry drives a cooling device only when its level
//! changes. A cooling level asserted before S3 was therefore never
//! re-applied after resume: firmware forgets the `_FSL` level across
//! S3, the next `_TMP` reading asks for the same level, and the fans
//! stay at whatever firmware left them at.
//!
//! This module registers one `device_pm` entry, `platform-thermal`:
//!
//! - **Suspend is a no-op.** There is nothing to quiesce: the
//!   zones' `monitor` task is executor-managed and quiesced by the S3
//!   phase machinery itself, and no driver holds state suspend
//!   must save — `AcpiFan`'s cached on/off flag is invalidated
//!   by resume (#1223), and `set_level` is otherwise a pure
//!   re-evaluation (`_FSL` / PWM duty) with no hardware
//!   snapshot to save.
//! - **Resume resets cached power state, then drives every device to
//!   its level again** (`power::thermal::resume_cooling`).
//!   The reset (#1223) drops each device's cached power state
//!   first, so a fan firmware powered off across S3 is driven back
//!   on instead of being skipped as already-on. A device that nobody
//!   ever asked anything of is not driven (no spurious
//!   `set_level(0)`).
//!
//! Handler context (see `power::device_pm`): handlers run on the
//! boot CPU with interrupts gated and must not schedule or sleep
//! on the scheduler. `resume_cooling` drives the devices without a
//! lock held, and with interrupts off a fan's `_FSL` / PWM evaluation
//! waits by polling, so it is safe here. No AML mutex is held by a
//! task that sleeps meanwhile: the freezer waits for every evaluation
//! to end before the system goes down
//! (`power::freezer::freeze_kernel_threads_within`). Device errors are
//! already swallowed by the fan drivers (`AcpiFan::call` ignores method
//! errors); without a thermal registry there is nothing to drive.
//!
//! Deliberately out of scope:
//!
//! - **EC**: the EC driver has no re-assertable state — its
//!   transaction gate is stateless serialisation, not a level —
//!   so no EC entry is registered.
//! - **Resume ordering**: the entry is registered at
//!   Stage::Subsys, so it resumes early in the forward fan-out.
//!   That is safe because `_FSL` evaluation needs only the AML
//!   interpreter and the EC port service — both persistent
//!   in-RAM services, not `device_pm` registrants — and early
//!   resume is desirable (fans back on before other devices).

use narf_power::device_pm::{register_device_pm, DeviceSuspendError};

/// Name under which the platform thermal surface registers with
/// `power::device_pm`. Registration is idempotent on name.
pub const PM_NAME: &str = "platform-thermal";

/// Register the platform thermal suspend/resume entry. Called
/// from the `platform-thermal-pm` Stage::Subsys initcall, after
/// the `acpi-thermal` and `acpi-fan` initcalls. Registration
/// itself only stores the handler pair; the thermal registry
/// only needs to exist at resume time, so this is safe to call
/// even before any zone or fan has registered.
pub fn register() {
    register_device_pm(PM_NAME, suspend, resume);
}

/// Suspend handler: nothing to quiesce (see module docs).
fn suspend() -> Result<(), DeviceSuspendError> {
    Ok(())
}

/// Resume handler: drive every cooling device to its level again, so
/// firmware's S3 amnesia does not leave the fans at the wrong speed, or
/// powered off (#1223). Every zone is then read again
/// (`acpi_thermal_complete`), in the monitor's task.
fn resume() -> Result<(), DeviceSuspendError> {
    let driven = narf_power::thermal::resume_cooling();
    narf_power::acpi_thermal::resume();
    match driven {
        Ok(()) | Err(narf_power::thermal::ThermalError::NotInitialised) => Ok(()),
        Err(_) => Err(DeviceSuspendError::DriverError),
    }
}
