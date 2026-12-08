// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The `firmware` sysfs provider: the `/sys/firmware` projections built
//! from what the boot handoff recorded (the ACPI tables come from the ACPI
//! crate instead, see [`super::firmware_acpi`]).

/// Publish every boot-handoff firmware projection.
pub(super) fn populate() {
    #[cfg(target_arch = "x86_64")]
    super::firmware_memmap::populate();
    super::firmware_efi::populate();
}
