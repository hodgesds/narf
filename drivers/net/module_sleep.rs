// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! System sleep of a loadable wired driver with a datapath of its own, over
//! the KABI. The drivers on `module_platform.rs` get the same from there.

use core::sync::atomic::{AtomicBool, Ordering};

unsafe extern "C" {
    /// KSYMTAB: the `dev_pm_ops` of a function that the module is bound to.
    fn narf_register_device_pm(dev: u64, callback: usize, cookie: u64) -> i32;
}

/// The events of a [`Callback`].
pub const SUSPEND: u32 = 1;
pub const RESUME: u32 = 2;
/// A callback's answer when a pass still runs: the kernel calls again in a
/// millisecond.
pub const AGAIN: i32 = 1;

/// `callback(token, event, arg)`: 0 when done, [`AGAIN`], or a negative errno.
pub type Callback = extern "C" fn(u64, u32, u32) -> i32;

/// Have the kernel call `callback` around a system sleep.
pub fn register(token: u64, callback: Callback) -> Result<(), i32> {
    // SAFETY: the callback has the KABI signature and stays mapped until the
    // device goes.
    let rc = unsafe { narf_register_device_pm(token, callback as *const () as usize, token) };
    if rc == 0 {
        Ok(())
    } else {
        Err(rc)
    }
}

/// A pass that only one context makes at a time, held until the drop.
pub struct Claim<'a>(&'a AtomicBool);

/// Hold `flag`. `None` when another context does.
pub fn claim(flag: &AtomicBool) -> Option<Claim<'_>> {
    flag.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .ok()
        .map(|_| Claim(flag))
}

impl Drop for Claim<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}
