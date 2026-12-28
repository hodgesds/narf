// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux holds a mutex in the same places: page_mutex and reg_mutex in
// sound/pci/ac97/ac97_codec.c, src_mutex in sound/pci/ens1370.c.
// Linux kernel credits: see LICENSES.md.

//! A lock for work that waits on a codec.

use core::ops::{Deref, DerefMut};

use narf_lib::mutex::{Mutex, MutexGuard};
use narf_scheduler::sleep_pumps::{block_nested, NestedBlock};
use narf_scheduler::{preempt_disable, PreemptGuard};

/// A lock to hold across register accesses that a codec answers in its own
/// time: some microseconds each, and milliseconds from one that is not well.
/// Interrupts stay on, for the holder and for those who wait. An interrupt
/// handler must not take it.
#[derive(Debug)]
pub struct DeviceLock<T>(Mutex<T>);

/// Nothing takes the CPU over from the holder, or runs on top of a wait of
/// its: it might want the lock, and the holder would not go on.
pub struct DeviceGuard<'a, T> {
    // Dropped in this order.
    data: MutexGuard<'a, T>,
    _nested: NestedBlock,
    _preempt: PreemptGuard,
}

impl<T> DeviceLock<T> {
    pub const fn new(data: T) -> Self {
        Self(Mutex::new(data))
    }

    pub fn lock(&self) -> DeviceGuard<'_, T> {
        let preempt = preempt_disable();
        let nested = block_nested();
        let mut spins = 0u32;
        loop {
            if let Some(data) = self.0.try_lock() {
                return DeviceGuard {
                    data,
                    _nested: nested,
                    _preempt: preempt,
                };
            }
            core::hint::spin_loop();
            spins = spins.wrapping_add(1);
            if spins & 0xff == 0 {
                // The caller may have interrupts off.
                narf_lib::sync::service_masked_spin();
            }
        }
    }
}

impl<T: core::fmt::Debug> core::fmt::Debug for DeviceGuard<'_, T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::Debug::fmt(&**self, f)
    }
}

impl<T> Deref for DeviceGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.data
    }
}

impl<T> DerefMut for DeviceGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.data
    }
}
