// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux reference: kernel/locking/mutex.c, as drivers/acpi/power.c uses it
// (resource_lock, acpi_device_lock, acpi_wakeup_lock).
// Linux kernel credits: see LICENSES.md.

//! A mutex for kernel code that evaluates AML while it holds it.
//!
//! A state that a method changes, such as the reference count of an ACPI power
//! resource and its `_ON` and `_OFF`, has to stay locked across the method, and
//! the method may sleep. A spinlock cannot do that, and the interpreter lock
//! only orders the methods themselves.
//!
//! The holder and the waiters count as evaluating AML ([`crate::sync`]): a
//! system sleep does not park the CPU of one ([`crate::sync::stop_evaluations`]),
//! and what its methods notify is handled when it has let go, so that a handler
//! may take a lock too.
//!
//! A waiter with its own stack sleeps, any other looks again in a loop. The
//! holder may lock again.

use narf_lib::sync::SharedRegistryLock;

use crate::sync::{self, EvaluationScope, ExecutionOwner};
use crate::AmlError;

/// Longest wait. `mutex_lock` has no limit; this one is that of the
/// interpreter, for each of the few methods a holder runs.
const WAIT_MS: u64 = 2 * crate::interpreter::WAIT_MS;

#[derive(Clone, Copy, Debug)]
struct Holder {
    owner: ExecutionOwner,
    depth: u32,
    /// The CPU of a holder without a stack of its own.
    polled_on: Option<usize>,
}

/// See the module's text.
#[derive(Debug)]
pub struct SleepMutex {
    holder: SharedRegistryLock<Option<Holder>>,
}

impl Default for SleepMutex {
    fn default() -> Self {
        Self::new()
    }
}

/// The held mutex. Not `Send`: the holder is a task.
pub struct SleepMutexGuard<'a> {
    /// `None` for a task that was let in above the holder on the same stack.
    mutex: Option<&'a SleepMutex>,
    // Dropped after `drop` has let go.
    _evaluating: EvaluationScope,
}

impl core::fmt::Debug for SleepMutexGuard<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SleepMutexGuard").finish_non_exhaustive()
    }
}

impl SleepMutex {
    pub const fn new() -> Self {
        Self {
            holder: SharedRegistryLock::new(None),
        }
    }

    /// `mutex_lock`. `ExecutionLimit` when it was not free for a minute.
    pub fn lock(&self) -> Result<SleepMutexGuard<'_>, AmlError> {
        let evaluating = sync::begin_evaluation()?;
        let owner = sync::execution_owner();
        let polled_on = narf_scheduler::stackful::current_stackful_waker()
            .is_none()
            .then(narf_lib::percpu::current_cpu);
        let mut mine = None;
        sync::wait_until(u16::MAX, narf_time::Deadline::after_ms(WAIT_MS), || {
            mine = self.try_hold(owner, polled_on);
            Ok(mine.is_some())
        })?;
        Ok(SleepMutexGuard {
            mutex: (mine == Some(true)).then_some(self),
            _evaluating: evaluating,
        })
    }

    /// `Some(false)`: the holder is suspended below the caller on the same
    /// stack, because its wait polled the caller. It cannot let go before the
    /// caller returns ([`crate::interpreter::begin_method`] has the same case).
    fn try_hold(&self, owner: ExecutionOwner, polled_on: Option<usize>) -> Option<bool> {
        let mut holder = self.holder.lock();
        let Some(held) = holder.as_mut() else {
            *holder = Some(Holder {
                owner,
                depth: 1,
                polled_on,
            });
            return Some(true);
        };
        if held.owner == owner {
            held.depth += 1;
            return Some(true);
        }
        (polled_on.is_some() && held.polled_on == polled_on).then_some(false)
    }

    fn unlock(&self) {
        {
            let mut holder = self.holder.lock();
            let Some(held) = holder.as_mut() else {
                return;
            };
            held.depth -= 1;
            if held.depth != 0 {
                return;
            }
            *holder = None;
        }
        sync::released();
    }
}

impl Drop for SleepMutexGuard<'_> {
    fn drop(&mut self) {
        if let Some(mutex) = self.mutex {
            mutex.unlock();
        }
    }
}

#[cfg(feature = "kernel-test")]
#[path = "sleep_mutex_tests.rs"]
mod tests;
