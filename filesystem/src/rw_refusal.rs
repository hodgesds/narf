// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The most recent refused read-write mount, whatever the filesystem.
//!
//! A filesystem's write gate (btrfs `rw_gate`, ext4 `sb_state`) mounts a
//! filesystem it will not write read-only, or fails a read-write request
//! outright. Under `narf.disks=root-rw` the boot then stops with a banner,
//! and the banner has to say why. The refused mount usually returned an
//! error and left no instance to ask, so each gate records its line here.

use crate::tcb_map::ArenaString;
use alloc::string::String;

use narf_lib::sync::IrqSafeSpinLock;

static LAST: IrqSafeSpinLock<Option<ArenaString>> = IrqSafeSpinLock::new(None);

/// Remember `line`, the gate's full log line (it names the filesystem and
/// the reason).
pub fn record(line: &str) {
    *LAST.lock() = Some(ArenaString::copy_from_str(line));
}

/// The most recent refusal line, if any.
pub fn last() -> Option<String> {
    LAST.lock().as_ref().map(|s| String::from(s.as_str()))
}

#[doc(hidden)]
pub fn __clear_for_test() {
    *LAST.lock() = None;
}
