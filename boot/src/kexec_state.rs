// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Staged-kexec-image state shared between the syscall surface
//! that stages an image (`userspace` `sys_kexec`), the execute
//! path (`reboot(LINUX_REBOOT_CMD_KEXEC)`), and sysfs
//! (`/sys/kernel/kexec_loaded`, Linux `kernel/kexec.c`).
//! The image itself — staging pages, copy list, purgatory —
//! is owned by the userspace handler; this is only the
//! publication bit, kept in `narf-boot` so `filesystem` can
//! read it without depending on `userspace`.

use core::sync::atomic::{AtomicBool, Ordering};

static LOADED: AtomicBool = AtomicBool::new(false);

/// Record whether a normal kexec image is staged. Called by
/// the staging path on load/unload; execute freezes the slot
/// before this can change again.
pub fn set_kexec_loaded(loaded: bool) {
    LOADED.store(loaded, Ordering::Release);
}

/// `/sys/kernel/kexec_loaded`: 1 only while an image is
/// actually staged in owned pages, never for a merely
/// validated request.
pub fn kexec_loaded() -> bool {
    LOADED.load(Ordering::Acquire)
}

/// `/sys/kernel/kexec_crash_loaded`: crash images are refused
/// by name at load, so this is honestly always false.
pub fn kexec_crash_loaded() -> bool {
    false
}
